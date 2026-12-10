import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { ensureBridgeInContainer, resolveWorkerContainer } from './container.mjs';

const RPC_PREFIX = '@@SATURN_GDB_RPC@@';
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const LOCAL_BRIDGE_PATH = path.join(__dirname, 'bridge.py');
const BRIDGE_SOURCE = readFileSync(LOCAL_BRIDGE_PATH, 'utf8');

class GdbProcessSession {
  constructor({ id, ownerKey, containerId, child }) {
    this.id = id;
    this.ownerKey = ownerKey;
    this.containerId = containerId;
    this.child = child;
    this.nextReqId = 1;
    this.pending = new Map();
    this.ready = false;
    this.closed = false;
    this.stderrBuf = '';

    this.readyPromise = new Promise((resolve, reject) => {
      this._resolveReady = resolve;
      this._rejectReady = reject;
    });

    const rl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
    this._rl = rl;
    rl.on('line', (line) => this._onLine(line));

    child.stderr?.on('data', (chunk) => {
      this.stderrBuf = (this.stderrBuf + chunk.toString('utf8')).slice(-4000);
    });

    child.on('error', (err) => {
      this._failAll(new Error(`GDB process error: ${err.message}`));
    });

    child.on('exit', (code, sig) => {
      this.closed = true;
      const msg = `GDB bridge exited (code=${code}, signal=${sig})${this.stderrBuf ? `: ${this.stderrBuf.trim()}` : ''}`;
      this._failAll(new Error(msg));
    });
  }

  _onLine(line) {
    const idx = line.indexOf(RPC_PREFIX);
    if (idx === -1) return;
    const raw = line.slice(idx + RPC_PREFIX.length);
    let msg;
    try {
      msg = JSON.parse(raw);
    } catch {
      return;
    }
    if (msg.ready) {
      this.ready = true;
      this._resolveReady?.(msg);
      return;
    }
    const pending = this.pending.get(msg.id);
    if (!pending) return;
    this.pending.delete(msg.id);
    clearTimeout(pending.timer);
    if (msg.ok) {
      pending.resolve(msg.result);
    } else {
      const errMsg = msg.error?.message || 'GDB bridge RPC error';
      const err = new Error(errMsg);
      err.gdbError = msg.error;
      pending.reject(err);
    }
  }

  _failAll(err) {
    if (!this.ready) {
      this._rejectReady?.(err);
    }
    for (const [, p] of this.pending) {
      clearTimeout(p.timer);
      p.reject(err);
    }
    this.pending.clear();
  }

  async waitReady(timeoutMs = 10000) {
    let timer;
    try {
      return await Promise.race([
        this.readyPromise,
        new Promise((_, reject) => {
          timer = setTimeout(() => reject(new Error(`GDB bridge startup timed out after ${timeoutMs}ms`)), timeoutMs);
        }),
      ]);
    } finally {
      clearTimeout(timer);
    }
  }

  async call(method, params = {}, timeoutMs = 20000) {
    if (this.closed) throw new Error('GDB session is already closed');
    const id = this.nextReqId++;
    const payload = JSON.stringify({ id, method, params }) + '\n';

    return await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`GDB RPC '${method}' timed out after ${timeoutMs}ms`));
      }, timeoutMs);

      this.pending.set(id, { resolve, reject, timer });
      try {
        this.child.stdin.write(payload);
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(err);
      }
    });
  }

  async close() {
    if (this.closed) return;
    try {
      await this.call('quit', {}, 2000);
    } catch {
      // Force kill below
    }
    try {
      this._rl?.close();
    } catch {}
    try {
      this.child.kill('SIGKILL');
    } catch {}
    this.closed = true;
  }
}

export class GdbSessionManager {
  constructor(options = {}) {
    this.dockerBin = options.dockerBin || 'docker';
    this.gdbBin = options.gdbBin || 'gdb';
    this.autoPatchLibc = options.autoPatchLibc ?? true;
    this.defaultTimeoutMs = options.defaultTimeoutMs ?? 15000;
    this.maxSessionsPerWorker = options.maxSessionsPerWorker ?? 3;
    this.allowLocalFallback = options.allowLocalFallback ?? true;
    this.sessions = new Map();
    this.injectedContainers = new Set();
  }

  async _spawnBridge({ ownerKey, containerId, localCwd }) {
    const id = `gdb_${randomUUID().slice(0, 8)}`;
    let child;
    if (containerId) {
      const remotePath = '/tmp/saturn_gdb_bridge.py';
      if (!this.injectedContainers.has(containerId)) {
        await ensureBridgeInContainer({
          containerId,
          bridgeSource: BRIDGE_SOURCE,
          remotePath,
          dockerBin: this.dockerBin,
        });
        this.injectedContainers.add(containerId);
      }
      child = spawn(
        this.dockerBin,
        ['exec', '-i', containerId, this.gdbBin, '-q', '-nx', '-ex', `source ${remotePath}`],
        { stdio: ['pipe', 'pipe', 'pipe'] },
      );
    } else if (this.allowLocalFallback) {
      child = spawn(
        this.gdbBin,
        ['-q', '-nx', '-ex', `source ${LOCAL_BRIDGE_PATH}`],
        { stdio: ['pipe', 'pipe', 'pipe'], cwd: localCwd || process.cwd() },
      );
    } else {
      throw new Error('No running Saturn Docker sandbox container found for this worker');
    }

    const session = new GdbProcessSession({ id, ownerKey, containerId, child });
    try {
      await session.waitReady(12000);
    } catch (err) {
      await session.close();
      throw err;
    }
    return session;
  }

  async _resolveTarget(scope = {}) {
    const containerId = await resolveWorkerContainer({
      runId: scope.runId,
      memberId: scope.memberId,
      dockerBin: this.dockerBin,
      explicitContainer: scope.containerId,
    });
    return {
      containerId,
      ownerKey: `${scope.runId || 'local'}:${scope.memberId || scope.agentSessionId || 'default'}`,
    };
  }

  _countForOwner(ownerKey) {
    let n = 0;
    for (const s of this.sessions.values()) {
      if (s.ownerKey === ownerKey && !s.closed) n++;
    }
    return n;
  }

  async open(params, scope = {}) {
    const { containerId, ownerKey } = await this._resolveTarget(scope);
    if (this._countForOwner(ownerKey) >= this.maxSessionsPerWorker) {
      throw new Error(`Max active GDB sessions (${this.maxSessionsPerWorker}) reached for this worker; close one with gdb_close first.`);
    }

    const session = await this._spawnBridge({
      ownerKey,
      containerId,
      localCwd: scope.localCwd,
    });
    this.sessions.set(session.id, session);

    const openParams = {
      ...params,
      auto_patch_libc: params.auto_patch_libc ?? this.autoPatchLibc,
    };
    try {
      const rpcTimeout = Math.max((params.timeout_ms ?? this.defaultTimeoutMs) + 45000, 60000);
      const res = await session.call('open', openParams, rpcTimeout);
      return { session_id: session.id, container_id: containerId || 'local', ...res };
    } catch (err) {
      this.sessions.delete(session.id);
      await session.close();
      throw err;
    }
  }

  async snapshot(params, scope = {}) {
    const { containerId, ownerKey } = await this._resolveTarget(scope);
    const session = await this._spawnBridge({
      ownerKey,
      containerId,
      localCwd: scope.localCwd,
    });
    const snapParams = {
      ...params,
      auto_patch_libc: params.auto_patch_libc ?? this.autoPatchLibc,
      timeout_ms: params.timeout_ms ?? this.defaultTimeoutMs,
    };
    try {
      const rpcTimeout = Math.max(snapParams.timeout_ms + 50000, 65000);
      const res = await session.call('snapshot', snapParams, rpcTimeout);
      return { container_id: containerId || 'local', ...res };
    } finally {
      await session.close();
    }
  }

  _getSession(sessionId, scope = {}) {
    const session = this.sessions.get(sessionId);
    if (!session || session.closed) {
      throw new Error(`GDB session not found or already closed: ${sessionId}`);
    }
    if (scope.runId) {
      const expectedOwner = `${scope.runId}:${scope.memberId || scope.agentSessionId || 'default'}`;
      if (session.ownerKey !== expectedOwner) {
        throw new Error(`GDB session ${sessionId} belongs to another worker`);
      }
    }
    return session;
  }

  async callSession(sessionId, method, params, scope = {}) {
    const session = this._getSession(sessionId, scope);
    const timeoutMs = Math.max((params?.timeout_ms ?? this.defaultTimeoutMs) + 5000, 20000);
    return await session.call(method, params, timeoutMs);
  }

  async close(sessionId, scope = {}) {
    const session = this._getSession(sessionId, scope);
    this.sessions.delete(sessionId);
    await session.close();
    return { session_id: sessionId, closed: true };
  }

  async closeForWorker(runId, memberId) {
    const prefix = `${runId}:${memberId}`;
    const targets = [];
    for (const [id, s] of this.sessions.entries()) {
      if (s.ownerKey === prefix) targets.push(id);
    }
    await Promise.all(
      targets.map(async (id) => {
        const s = this.sessions.get(id);
        this.sessions.delete(id);
        await s?.close();
      }),
    );
  }

  async closeAll() {
    const all = [...this.sessions.values()];
    this.sessions.clear();
    await Promise.all(all.map((s) => s.close()));
  }
}
