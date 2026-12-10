import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import plugin, { checkWorkerGdbShellGuard } from '../plugin/index.mjs';
import { GdbSessionManager } from '../plugin/src/gdb/session-manager.mjs';
import { GDB_TOOL_NAMES } from '../plugin/src/gdb/tools.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const mcpEntry = path.resolve(here, '../plugin/src/gdb/mcp.mjs');

test('ctf-mode plugin registers all 7 gdb_* tools scoped strictly to worker role with invoke()', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'ctf-gdb-reg-'));
  const registered = new Map();
  let disposeFn = null;
  try {
    await plugin.setup(
      {
        workspaceRoot: root,
        registerTool(def, handler, options) {
          registered.set(def.name, { def, handler, options });
        },
        registerHook() {},
        registerContextProvider() {},
        registerCompletionGuard() {},
        onWorkerLifecycle() {},
        onDispose(fn) {
          disposeFn = fn;
        },
        reportStatus() {},
      },
      { board_port: 0, gdb_auto_patch_libc: true },
    );

    for (const name of GDB_TOOL_NAMES) {
      const entry = registered.get(name);
      assert.ok(entry, `expected ${name} to be registered by ctf plugin`);
      assert.equal(typeof entry.handler.invoke, 'function', `${name} must expose invoke()`);
      assert.deepEqual(entry.options, { scope: { kind: 'role', roles: ['worker'] } }, `${name} must be worker-scoped`);
    }
  } finally {
    await disposeFn?.();
    await rm(root, { recursive: true, force: true });
  }
});

test('checkWorkerGdbShellGuard blocks raw gdb, pwntools gdb.attach, manual glibc .deb, and patchelf without false positives', () => {
  // Blocked patterns
  for (const cmd of [
    'gdb -batch -ex "b main" ./pwn',
    'cd /workspace && gdb-multiarch ./vmlinux',
    'timeout 20 gdb ./pwn',
    'pwndbg ./ezheap',
    'gdbserver :1234 ./pwn',
    'python3 -c "from pwn import *; p=process(\'./pwn\'); gdb.attach(p)"',
    'curl -sL -O https://archive.ubuntu.com/ubuntu/pool/main/g/glibc/libc6_2.23-0ubuntu11.3_amd64.deb',
    'dpkg-deb -x libc6.deb ex',
    'patchelf --set-interpreter ./ld-2.23.so ./pwn',
  ]) {
    assert.ok(checkWorkerGdbShellGuard(cmd), `expected guard to block: ${cmd}`);
  }

  // Allowed legitimate commands
  for (const cmd of [
    'ls -la /workspace/.saturn-gdb-cache/patched/*/',
    'python3 kenv.py gdb-cmd vuln.ko --sections-file dump.txt',
    'which patchelf checksec file',
    'readelf -sW /workspace/libc.so.6 | grep system',
    'objdump -d -M intel /workspace/pwn | head -n 60',
    'python3 exp.py',
  ]) {
    assert.equal(checkWorkerGdbShellGuard(cmd), undefined, `expected guard to allow: ${cmd}`);
  }
});

test('embedded ctf-gdb-mcp stdio server responds to MCP initialize and tools/list', async () => {
  const child = spawn(process.execPath, [mcpEntry], { stdio: ['pipe', 'pipe', 'pipe'] });
  const rl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
  const responses = [];
  const nextMessage = () =>
    new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('MCP response timed out')), 5000);
      rl.once('line', (line) => {
        clearTimeout(timer);
        resolve(JSON.parse(line));
      });
    });

  try {
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }) + '\n');
    const initRes = await nextMessage();
    responses.push(initRes);
    assert.equal(initRes.id, 1);
    assert.equal(initRes.result.serverInfo.name, 'ctf-gdb-mcp');

    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }) + '\n');
    const listRes = await nextMessage();
    responses.push(listRes);
    assert.equal(listRes.id, 2);
    const names = listRes.result.tools.map((t) => t.name).sort();
    assert.deepEqual(names, [...GDB_TOOL_NAMES].sort());
  } finally {
    rl.close();
    child.kill('SIGTERM');
  }
});

const TEST_BINARY_DIR = process.env.SATURN_GDB_TEST_DIR;

test(
  'embedded GDB engine Docker end-to-end with /tmp noexec + auto_patch_libc',
  { skip: !TEST_BINARY_DIR },
  async () => {
    const cid = execFileSync(
      'docker',
      [
        'run',
        '-d',
        '--rm',
        '--cap-add=SYS_PTRACE',
        '--tmpfs',
        '/tmp:rw,noexec,nosuid,nodev,size=512m',
        '-v',
        `${TEST_BINARY_DIR}:/src:ro`,
        '--entrypoint',
        'sh',
        'ghcr.io/saturn-universe/saturn/saturn-sandbox:latest',
        '-c',
        'mkdir -p /workspace && cp /src/* /workspace/ && sleep 180',
      ],
      { encoding: 'utf8' },
    ).trim();
    await new Promise((r) => setTimeout(r, 500));

    const manager = new GdbSessionManager({ autoPatchLibc: true, allowLocalFallback: false });
    try {
      const snap = await manager.snapshot(
        {
          binary: '/workspace/pwn',
          breakpoints: ['pie+0xb27'],
          stdin: 'AAAA\nBBBB\n',
          views: ['regs', 'vmmap', 'memory'],
          addr: 'food',
          size: 16,
          timeout_ms: 15000,
        },
        { containerId: cid, runId: 'ctf-test-run', memberId: 'worker-1' },
      );
      assert.equal(snap.patch_info.patched, true);
      assert.match(snap.inspect.state.pc_loc, /^pie\+0xb27$/);
      assert.deepEqual(snap.inspect.auto_included_views, ['fmt_args']);
      assert.equal(snap.inspect.fmt_args.args.length, 64);
      assert.ok(snap.inspect.fmt_args.pointer_chains.length > 0);
      assert.ok(Array.isArray(snap.inspect.fmt_args.two_hop_chains));
      assert.ok(snap.inspect.memory.hexdump.includes('BBBB'));
    } finally {
      await manager.closeAll();
      try {
        execFileSync('docker', ['rm', '-f', cid], { stdio: 'ignore' });
      } catch {}
    }
  },
);
