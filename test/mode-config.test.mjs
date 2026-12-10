import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { access, mkdtemp, readdir, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import plugin, { settingsFor } from '../plugin/index.mjs';

const execFileAsync = promisify(execFile);
const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, '..');
const MAX_PROMPT_BYTES = 16 * 1024;

function parseSections(text) {
  const sections = new Map();
  let current = '';
  let pending;
  const commit = (stripComment = false) => {
    if (!pending) return;
    if (!sections.has(current)) sections.set(current, new Map());
    const value = pending.lines.join('\n').trim();
    sections.get(current).set(pending.key, stripComment ? value.replace(/\s+#[^\n]*$/, '') : value);
    pending = undefined;
  };
  for (const line of text.split(/\r?\n/)) {
    if (pending?.mode === 'string') {
      pending.lines.push(line);
      if (line.includes('"""')) {
        pending.mode = undefined;
        commit();
      }
      continue;
    }
    if (pending?.mode === 'array') {
      pending.lines.push(line);
      if (line.includes(']')) {
        pending.mode = undefined;
        commit();
      }
      continue;
    }
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const header = /^\[\[(.+)\]\]$/.exec(trimmed) ?? /^\[(.+)\]$/.exec(trimmed);
    if (header) {
      commit();
      current = header[1];
      continue;
    }
    const kv = /^([A-Za-z0-9_]+)\s*=\s*(.*)$/.exec(line);
    if (!kv) continue;
    const [, key, rest] = kv;
    const value = rest.trim();
    if (value.startsWith('"""') && !value.slice(3).includes('"""')) {
      pending = { key, lines: [value], mode: 'string' };
      continue;
    }
    if (value.startsWith('[') && !value.includes(']')) {
      pending = { key, lines: [value], mode: 'array' };
      continue;
    }
    pending = { key, lines: [value], mode: undefined };
    commit(true);
  }
  commit();
  return sections;
}

const read = (sections, section, key) => {
  const table = sections.get(section);
  assert.ok(table, `Missing section [${section}]`);
  assert.ok(table.has(key), `Missing key ${key} in [${section}]`);
  return table.get(key);
};
const strip = (value) => value.replace(/^["']|["']$/g, '');
const num = (value) => Number(value.replaceAll('_', ''));
const flag = (value) => value === 'true';
const strings = (value) => [...value.matchAll(/"([^"]+)"/g)].map((m) => m[1]);

const modeText = await readFile(path.join(repo, 'mode.toml'), 'utf8');
const sections = parseSections(modeText);
const MODE = 'modes."ctf@1"';

it('declares Mode Bundle v1 metadata targeting Saturn >= 0.1.4-dev.3', () => {
  assert.equal(num(read(sections, 'bundle', 'schema_version')), 1);
  assert.equal(strip(read(sections, 'bundle', 'name')), 'ctf-mode');
  assert.equal(strip(read(sections, 'bundle', 'version')), '0.4.0');
  assert.equal(strip(read(sections, 'bundle', 'min_saturn_version')), '0.1.4-dev.3');
  assert.equal(strip(read(sections, 'bundle', 'license')), 'AGPL-3.0-only');
  assert.equal(strip(read(sections, 'bundle', 'homepage')), 'https://github.com/Saturn-Universe/ctf-mode');
  assert.equal(flag(read(sections, MODE, 'remote_write')), false);
});

it('externalizes all prompts into <=16 KiB UTF-8 Markdown files and covers dynamic stop-loss + wiki loop', async () => {
  const promptsTable = sections.get(`${MODE}.prompts`);
  assert.ok(promptsTable, 'Missing [modes."ctf@1".prompts]');
  assert.ok(!promptsTable.has('instructions'), 'mode.toml must use instructions_file instead of inline instructions');
  assert.equal(strip(read(sections, `${MODE}.prompts`, 'instructions_file')), './prompts/instructions.md');

  const mainSection = sections.get(`${MODE}.prompts.roles.main`);
  assert.ok(mainSection, 'Missing [[modes."ctf@1".prompts.roles.main]]');
  assert.ok(!mainSection.has('text'), 'main role prompt must use text_file instead of inline text');
  assert.equal(strip(read(sections, `${MODE}.prompts.roles.main`, 'text_file')), './prompts/main.md');

  const workerSection = sections.get(`${MODE}.prompts.roles.worker`);
  assert.ok(workerSection, 'Missing [[modes."ctf@1".prompts.roles.worker]]');
  assert.ok(!workerSection.has('text'), 'worker role prompt must use text_file instead of inline text');
  assert.equal(strip(read(sections, `${MODE}.prompts.roles.worker`, 'text_file')), './prompts/worker.md');

  const promptContents = {};
  for (const name of ['instructions.md', 'main.md', 'worker.md']) {
    const filePath = path.join(repo, 'prompts', name);
    const bytes = await readFile(filePath);
    assert.ok(bytes.byteLength > 0 && bytes.byteLength <= MAX_PROMPT_BYTES, `${name} exceeds 16 KiB (${bytes.byteLength} bytes)`);
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    assert.ok(!text.includes('\0'), `${name} contains NUL byte`);
    assert.ok(!text.includes('\r\n'), `${name} must use LF line endings`);
    assert.ok(text.length <= MAX_PROMPT_BYTES, `${name} exceeds 16384 characters`);
    promptContents[name] = text;
  }

  assert.ok(promptContents['instructions.md'].includes('UNTRUSTED DATA'));
  assert.ok(promptContents['main.md'].includes('team_steer_member'));
  assert.ok(promptContents['main.md'].includes('team_stop_member'));
  assert.ok(promptContents['main.md'].includes('ctf_export_writeup'));
  assert.ok(promptContents['main.md'].includes('assets/ctf-wiki-schema.md'));
  assert.ok(promptContents['main.md'].includes('BEFORE calling `spawn_team`'));
  assert.ok(promptContents['main.md'].includes('SANDBOX_CONFIG_INVALID'));
  assert.ok(promptContents['main.md'].includes('web_fetch'));
  assert.ok(promptContents['main.md'].includes('<available_skills>'));
  assert.ok(promptContents['main.md'].includes('ask_operator'));
  assert.ok(promptContents['main.md'].includes('never bundle multiple unrelated challenges'));
  assert.ok(promptContents['main.md'].includes('workerDiagnostics'));
  assert.ok(promptContents['main.md'].includes('<ctf_fact_ledger>'));
  assert.ok(promptContents['main.md'].includes('agent_first'));
  assert.ok(promptContents['main.md'].includes('effect: "unknown"'));
  assert.ok(promptContents['main.md'].includes('modelOutput'));
  assert.ok(promptContents['main.md'].includes('Docker sandbox or a Linux environment with standard analysis toolchains'));
  assert.ok(!promptContents['main.md'].includes('WSL2'));
  for (const ref of ['wiki-query@1', 'wiki-build@1', 'wiki-verify@1', 'wiki-dream@1']) {
    assert.ok(promptContents['main.md'].includes(ref), `main.md must reference ${ref}`);
  }
  assert.ok(promptContents['worker.md'].includes('<ctf_fact_ledger>'));
  assert.ok(promptContents['worker.md'].includes('wiki-query@1'));
  assert.ok(promptContents['worker.md'].includes('team_notify_parent'));
  assert.ok(promptContents['worker.md'].includes('team_steer_member'));
  assert.ok(promptContents['worker.md'].includes('skill(action="load"'));
  assert.ok(promptContents['worker.md'].includes('TOOL_UNAVAILABLE'));
  assert.ok(promptContents['worker.md'].includes('CHALLENGE_SCOPE_REQUIRED'));
  assert.ok(promptContents['worker.md'].includes('list_dir(".")'));
  assert.ok(promptContents['worker.md'].includes('wait_ms'));
  assert.ok(promptContents['worker.md'].includes('timeout_ms'));
  assert.ok(promptContents['main.md'].includes('ctf_kernel_bootstrap'));
  assert.ok(promptContents['worker.md'].includes('BINARY_FILE'));
  assert.ok(promptContents['worker.md'].includes('ctf_kernel_bootstrap'));
  assert.ok(promptContents['worker.md'].includes('kenv.py'));
  assert.ok(promptContents['worker.md'].includes('yield_ms'));
  for (const tool of ['file', 'strings', 'hexdump', 'binwalk']) {
    assert.ok(promptContents['worker.md'].includes(tool), `worker.md must mention ${tool}`);
  }
  assert.ok(promptContents['worker.md'].includes('timeout N'));
  assert.ok(promptContents['worker.md'].includes('ask_operator'));
  assert.ok(promptContents['worker.md'].includes('external-MCP-managed'));
  assert.ok(promptContents['worker.md'].includes('effect: "unknown"'));
  assert.ok(promptContents['worker.md'].includes('Docker sandbox or a Linux environment with standard analysis toolchains'));
  assert.ok(!promptContents['worker.md'].includes('WSL2'));
  assert.ok(promptContents['worker.md'].includes('Mandatory GDB-MCP debugging'));
  assert.ok(promptContents['worker.md'].includes('gdb-mcp-debugging'));
  assert.ok(promptContents['worker.md'].includes('gdb_open(mode="remote"'));
  assert.ok(promptContents['worker.md'].includes('gdb_close'));
  assert.ok(promptContents['main.md'].includes('gdb_snapshot`/`gdb_open'));
});

it('enforces role-level tool isolation for main and worker including run_process denial', () => {
  const tools = `${MODE}.tools`;
  assert.equal(flag(read(sections, tools, 'workspace_tools')), true);
  assert.equal(flag(read(sections, tools, 'builtin_agent_tools')), true);
  assert.equal(strip(read(sections, tools, 'permission_mode')), 'default');
  assert.deepEqual(strings(read(sections, tools, 'denied_tools')), ['run_readonly_command', 'run_process']);

  const mainDenied = strings(read(sections, `${MODE}.tools.roles.main`, 'denied_tools'));
  for (const tool of [
    'shell',
    'write_file',
    'edit_file',
    'apply_patch',
    'run_process',
    'start_process',
    'write_process',
    'stop_process',
    'sandbox_target_up',
    'sandbox_target_logs',
    'sandbox_target_down',
    'gdb_snapshot',
    'gdb_open',
    'gdb_break',
    'gdb_exec',
    'gdb_inspect',
    'gdb_eval',
    'gdb_close',
  ]) {
    assert.ok(mainDenied.includes(tool), `main must deny ${tool}`);
  }
  for (const kept of [
    'spawn_team',
    'team_steer_member',
    'team_stop_member',
    'ctf_export_writeup',
    'ctf_platform_connect',
    'ctf_platform_sync',
    'ctf_platform_submit',
    'ctf_board_init',
    'ctf_board_register',
    'ctf_scan_workspace',
    'ctf_board_status',
    'ctf_query_ledger',
    'ctf_kernel_bootstrap',
  ]) {
    assert.ok(!mainDenied.includes(kept), `main must keep ${kept}`);
  }

  const workerDenied = strings(read(sections, `${MODE}.tools.roles.worker`, 'denied_tools'));
  for (const tool of [
    'ctf_platform_connect',
    'ctf_platform_sync',
    'ctf_board_init',
    'ctf_board_register',
    'ctf_scan_workspace',
    'ctf_export_writeup',
  ]) {
    assert.ok(workerDenied.includes(tool), `worker must deny ${tool}`);
  }
  for (const kept of [
    'ctf_record_fact',
    'ctf_record_hypothesis',
    'ctf_query_ledger',
    'ctf_board_update',
    'ctf_platform_instance',
    'ctf_kernel_bootstrap',
    'gdb_snapshot',
    'gdb_open',
    'gdb_break',
    'gdb_exec',
    'gdb_inspect',
    'gdb_eval',
    'gdb_close',
    'shell',
    'sandbox_target_up',
    'skill',
  ]) {
    assert.ok(!workerDenied.includes(kept), `worker must keep ${kept}`);
  }
  const globalDenied = strings(read(sections, tools, 'denied_tools'));
  assert.ok(!globalDenied.includes('skill'), 'global denied_tools must not deny skill');
  assert.ok(!mainDenied.includes('skill'), 'main denied_tools must not deny skill');
  assert.ok(!sections.get(`${MODE}.tools.roles.worker`)?.has('allowed_tools'), 'worker role must not set a restrictive allowed_tools whitelist');
});

it('configures reasoning, team, runtime tuning, sandbox, and plugin grants consistently', async () => {
  assert.equal(strip(read(sections, `${MODE}.reasoning`, 'main_effort')), 'medium');
  assert.equal(strip(read(sections, `${MODE}.reasoning`, 'worker_effort')), 'medium');

  const team = `${MODE}.team`;
  assert.equal(flag(read(sections, team, 'async_coordinator')), true);
  assert.equal(num(read(sections, team, 'default_concurrency')), 3);
  assert.equal(num(read(sections, team, 'max_concurrency')), 5);
  assert.equal(num(read(sections, team, 'max_active_depth1')), 3);
  assert.equal(num(read(sections, team, 'max_depth')), 2);
  assert.equal(num(read(sections, team, 'worker_soft_checkpoint_ms')), 300000);
  assert.equal(num(read(sections, team, 'coordinator_poll_interval_ms')), 240000);

  const limits = `${MODE}.limits`;
  for (const zeroKey of [
    'max_model_attempts',
    'max_tool_calls',
    'max_steps',
    'max_total_tokens',
    'wall_time_ms',
    'subagent_wall_time_ms',
    'subagent_max_model_attempts',
  ]) {
    assert.equal(num(read(sections, limits, zeroKey)), 0);
  }
  assert.equal(num(read(sections, limits, 'model_timeout_ms')), 600000);
  assert.equal(num(read(sections, limits, 'stream_idle_timeout_ms')), 600000);
  assert.equal(num(read(sections, limits, 'request_total_timeout_ms')), 600000);
  assert.equal(num(read(sections, limits, 'tool_timeout_ms')), 1800000);
  assert.equal(num(read(sections, limits, 'shell_timeout_ms')), 300000);
  assert.equal(num(read(sections, limits, 'max_parallel_tools')), 4);

  const retry = `${MODE}.retry`;
  assert.equal(num(read(sections, retry, 'model_max_attempts_per_call')), 10);
  assert.equal(num(read(sections, retry, 'tool_max_attempts_per_call')), 3);
  assert.equal(strip(read(sections, retry, 'tool_outcome_policy')), 'agent_first');
  assert.equal(num(read(sections, retry, 'base_delay_ms')), 3000);
  assert.equal(num(read(sections, retry, 'max_delay_ms')), 30000);
  assert.equal(num(read(sections, retry, 'transport_base_delay_ms')), 2000);
  assert.equal(num(read(sections, retry, 'transport_max_delay_ms')), 30000);

  const compaction = `${MODE}.compaction`;
  assert.equal(flag(read(sections, compaction, 'enabled')), true);
  assert.equal(Number(read(sections, compaction, 'threshold_ratio')), 0.72);
  assert.equal(num(read(sections, compaction, 'min_recent_steps')), 4);
  assert.equal(num(read(sections, compaction, 'summary_timeout_ms')), 180000);

  const sandbox = `${MODE}.sandbox`;
  assert.equal(strip(read(sections, sandbox, 'backend')), 'docker');
  assert.equal(strip(read(sections, sandbox, 'scope')), 'per_run_and_worker');
  assert.equal(strip(read(sections, sandbox, 'image')), 'ghcr.io/saturn-universe/saturn/saturn-sandbox:latest');
  assert.equal(strip(read(sections, sandbox, 'network')), 'bridge');
  assert.equal(flag(read(sections, sandbox, 'kvm')), true);
  assert.deepEqual(strings(read(sections, sandbox, 'cap_add')), ['SYS_PTRACE']);
  assert.deepEqual(strings(read(sections, sandbox, 'snapshot_exclude')), [
    '.saturn-gdb-cache',
    'debs',
    'glibc223',
    'libcdir',
    'env',
    'run',
    '__pycache__',
  ]);
  assert.equal(strip(read(sections, sandbox, 'fallback_policy')), 'fail_closed');
  assert.equal(flag(read(sections, sandbox, 'allow_target_services')), true);
  assert.equal(flag(read(sections, sandbox, 'worker_allow_target_services')), true);
  assert.equal(num(read(sections, sandbox, 'max_targets_per_run')), 2);
  assert.equal(num(read(sections, sandbox, 'max_concurrent_containers')), 8);
  assert.deepEqual(strings(read(sections, sandbox, 'allowed_target_capabilities')), ['SYS_CHROOT']);

  const pluginSection = `${MODE}.plugins.ctf`;
  assert.equal(flag(read(sections, pluginSection, 'enabled')), true);
  assert.equal(strip(read(sections, pluginSection, 'entry')), './plugin/index.mjs');
  const allowed = strings(read(sections, pluginSection, 'allowed_tools'));
  const readOnly = strings(read(sections, pluginSection, 'read_only_tools'));
  const autoApprove = strings(read(sections, pluginSection, 'auto_approve_tools'));
  assert.ok(allowed.includes('ctf_export_writeup'));
  for (const gdbTool of ['gdb_snapshot', 'gdb_open', 'gdb_break', 'gdb_exec', 'gdb_inspect', 'gdb_eval', 'gdb_close']) {
    assert.ok(allowed.includes(gdbTool), `plugins.ctf.allowed_tools must include ${gdbTool}`);
    assert.ok(autoApprove.includes(gdbTool), `plugins.ctf.auto_approve_tools must include ${gdbTool}`);
  }
  assert.ok(readOnly.includes('gdb_inspect'), 'plugins.ctf.read_only_tools must include gdb_inspect');
  assert.ok(autoApprove.includes('ctf_export_writeup'));
  assert.ok(allowed.includes('ctf_kernel_bootstrap'));
  assert.ok(autoApprove.includes('ctf_kernel_bootstrap'));
  for (const t of [...readOnly, ...autoApprove]) {
    assert.ok(allowed.includes(t), `Plugin tool ${t} must be a subset of allowed_tools`);
  }

  assert.equal(strip(read(sections, `${MODE}.plugins.ctf.config`, 'wiki_raw_dir')), '.saturn-wiki/raw/ctf');
  assert.equal(settingsFor({}).wikiRawDir, '.saturn-wiki/raw/ctf');

  // Verify every declared plugin tool is registered by plugin/index.mjs
  const tempRoot = await mkdtemp(path.join(os.tmpdir(), 'ctf-mode-reg-'));
  const disposes = [];
  try {
    const registered = new Set();
    const noop = () => {};
    await plugin.setup(
      {
        pluginId: 'ctf',
        pluginVersion: plugin.version,
        workspaceRoot: tempRoot,
        logger: { info: noop, error: noop },
        registerTool: (def) => {
          registered.add(def.name);
          return noop;
        },
        registerHook: () => noop,
        registerContextProvider: noop,
        registerModelProfile: noop,
        onWorkerLifecycle: () => noop,
        reportStatus: noop,
        onDispose: (fn) => disposes.push(fn),
      },
      {},
    );
    const workerDenied = strings(read(sections, `${MODE}.tools.roles.worker`, 'denied_tools'));
    for (const toolName of [...allowed, ...workerDenied]) {
      assert.ok(registered.has(toolName), `${toolName} declared in mode.toml is not registered by plugin/index.mjs`);
    }
  } finally {
    for (const fn of disposes.reverse()) await fn();
    await rm(tempRoot, { recursive: true, force: true });
  }
});

it('provides a valid assets/ctf-wiki-schema.md compatible with knowledge-wiki', async () => {
  const schemaPath = path.join(repo, 'assets', 'ctf-wiki-schema.md');
  const text = await readFile(schemaPath, 'utf8');
  assert.ok(!text.includes('\r\n'), 'assets/ctf-wiki-schema.md must use LF');
  const fmMatch = /^---\n([\s\S]*?)\n---\n([\s\S]+)$/.exec(text);
  assert.ok(fmMatch, 'assets/ctf-wiki-schema.md must contain YAML frontmatter and body');
  const fm = fmMatch[1];
  const body = fmMatch[2];

  assert.match(fm, /^entityTypes:\s*\[technique,\s*vuln-pattern,\s*tool-trick,\s*component,\s*pitfall\]/m);
  assert.match(fm, /^tagTaxonomy:\s*\[pwn,\s*reverse,\s*web,\s*crypto,\s*forensics,\s*misc,\s*ai-ml\]/m);
  assert.match(fm, /^relationTypes:\s*\[exploits,\s*bypasses,\s*requires,\s*mitigated-by,\s*supersedes\]/m);
  for (const mapping of [
    'technique: concepts',
    'vuln-pattern: concepts',
    'tool-trick: decisions',
    'component: entities',
    'pitfall: conflicts',
  ]) {
    assert.ok(fm.includes(mapping), `Missing typeDirectories mapping: ${mapping}`);
  }
  assert.match(fm, /^minEntries:\s*1$/m);
  assert.match(fm, /^freshnessWarnDays:\s*90$/m);
  assert.ok(body.includes('ZERO secrets') || body.includes('flag'));

  // If sibling knowledge-wiki plugin is available locally, initialize a temp wiki using this schema
  const wikiPluginPath = path.resolve(repo, '..', 'saturn-plugin-knowledge-wiki', 'plugin', 'index.mjs');
  const hasWiki = await access(wikiPluginPath).then(() => true).catch(() => false);
  if (hasWiki) {
    const tmpWiki = await mkdtemp(path.join(os.tmpdir(), 'ctf-wiki-schema-test-'));
    try {
      const { stdout } = await execFileAsync(
        process.execPath,
        [wikiPluginPath, 'wiki_init', JSON.stringify({ schemaTemplatePath: schemaPath })],
        { cwd: tmpWiki },
      );
      const result = JSON.parse(stdout);
      assert.equal(result.initialized, true);
    } finally {
      await rm(tmpWiki, { recursive: true, force: true });
    }
  }
});

it('bundles only the dedicated gdb-mcp-debugging tool skill without shadowing generic domain skills', async () => {
  const skillsRoot = path.join(repo, 'skills');
  const entries = (await readdir(skillsRoot, { withFileTypes: true })).filter((d) => d.isDirectory()).map((d) => d.name);
  assert.deepEqual(entries, ['gdb-mcp-debugging']);
  for (const generic of ['pwn', 'reverse', 'web', 'crypto', 'forensics', 'misc', 'ctf']) {
    assert.ok(!entries.includes(generic), `built-in skills must not shadow generic domain skill "${generic}"`);
  }

  const skillDir = path.join(skillsRoot, 'gdb-mcp-debugging');
  const skillMd = await readFile(path.join(skillDir, 'SKILL.md'), 'utf8');
  assert.ok(!skillMd.includes('\r\n'), 'skills/gdb-mcp-debugging/SKILL.md must use LF');
  const fmMatch = /^---\n([\s\S]*?)\n---\n([\s\S]+)$/.exec(skillMd);
  assert.ok(fmMatch, 'SKILL.md must contain YAML frontmatter and body');
  assert.match(fmMatch[1], /^name:\s*gdb-mcp-debugging$/m);
  assert.match(fmMatch[1], /^description:\s*.+$/m);
  assert.ok(fmMatch[2].includes('gdb_snapshot'));
  assert.ok(fmMatch[2].includes('gdb_open'));
  assert.ok(fmMatch[2].includes('gdb_close'));
  assert.ok(fmMatch[2].includes('path="<path>"'), 'SKILL.md read_resource example must use path="<path>"');
  assert.ok(!fmMatch[2].includes('resource="<path>"'), 'SKILL.md must not use invalid resource="<path>" field');

  const expectedRefs = [
    'references/stack-and-fmt.md',
    'references/heap-debugging.md',
    'references/attach-and-core.md',
    'references/kernel-remote.md',
  ];
  for (const rel of expectedRefs) {
    assert.ok(skillMd.includes(rel), `SKILL.md must reference ${rel}`);
    const refText = await readFile(path.join(skillDir, rel), 'utf8');
    assert.ok(refText.trim().length > 0, `${rel} must be non-empty`);
    assert.ok(!refText.includes('\r\n'), `${rel} must use LF`);
  }
});

it('passes Saturn >= 0.1.3-dev.2 `saturn mode check` offline validation when checkout or global CLI is present', async (t) => {
  const candidates = [
    process.env.SATURN_ROOT,
    'F:\\Saturn-mode-bundle-v1',
    'F:\\Saturn',
  ].filter(Boolean);

  let cliEntry;
  for (const candidate of candidates) {
    const pkgPath = path.join(candidate, 'package.json');
    const distCli = path.join(candidate, 'apps', 'cli', 'dist', 'index.js');
    const hasBoth = await Promise.all([
      access(pkgPath).then(() => true).catch(() => false),
      access(distCli).then(() => true).catch(() => false),
    ]);
    if (!hasBoth[0] || !hasBoth[1]) continue;
    const pkg = JSON.parse(await readFile(pkgPath, 'utf8'));
    if (typeof pkg.version === 'string' && !pkg.version.startsWith('0.1.2')) {
      cliEntry = distCli;
      break;
    }
  }
  if (!cliEntry && process.env.APPDATA) {
    const globalCli = path.join(
      process.env.APPDATA,
      'npm',
      'node_modules',
      '@saturn-universe',
      'cli',
      'dist',
      'index.js',
    );
    if (await access(globalCli).then(() => true).catch(() => false)) {
      cliEntry = globalCli;
    }
  }
  if (!cliEntry) {
    t.skip('Saturn >= 0.1.3-dev.2 CLI build not found');
    return;
  }

  const { stdout, stderr } = await execFileAsync(process.execPath, [cliEntry, 'mode', 'check', repo]);
  assert.match(stdout, /^OK ctf-mode · ctf@1/m);
  assert.equal(stderr.trim(), '', `Expected zero warnings from saturn mode check, got: ${stderr}`);
});
