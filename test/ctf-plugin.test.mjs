import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { access, mkdir, mkdtemp, readFile, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import { createServer, request as httpRequest } from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, it } from 'node:test';
import { promisify } from 'node:util';
import { gzipSync } from 'node:zlib';
import plugin from '../plugin/index.mjs';
import { boardHtml } from '../plugin/src/view.mjs';

const execFileAsync = promisify(execFile);

const cleanups = [];
afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

function redactExportValue(value, secrets = []) {
  const orderedSecrets = [
    ...new Set(
      secrets.flatMap((secret) => {
        const trimmed = String(secret).trim();
        if (!trimmed) return [];
        return [
          secret,
          trimmed,
          encodeURIComponent(Buffer.from(trimmed).toString()),
          JSON.stringify(secret).slice(1, -1),
        ];
      }),
    ),
  ].sort((a, b) => b.length - a.length);

  const redactStr = (text) => {
    let out = text;
    for (const secret of orderedSecrets) {
      out = out.split(secret).join('[REDACTED]');
    }
    return out
      .replace(/(https?:\/\/)([^/@\s]+@)/gi, '$1[REDACTED]@')
      .replace(/\b(Bearer|Basic)\s+[^\s"'`,;]+/gi, '$1 [REDACTED]')
      .replace(/\b(sk-[A-Za-z0-9_-]{12,}|tvly-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{20,})\b/g, '[REDACTED]');
  };

  const walk = (node, depth = 0) => {
    if (typeof node === 'string') return redactStr(node);
    if (node === null || typeof node !== 'object') return node;
    if (depth >= 80) return '[TRUNCATED]';
    if (Array.isArray(node)) return node.map((item) => walk(item, depth + 1));
    return Object.fromEntries(
      Object.entries(node).map(([key, item]) => [
        redactStr(key),
        /^(?:authorization|proxy-authorization|x-api-key|api[_-]?key|token|secret|password|cookie)$/i.test(key)
          ? '[REDACTED]'
          : walk(item, depth + 1),
      ]),
    );
  };

  return walk(value);
}

function resolvePluginSessionPaths(workspaceRoot, sessionId, pluginId) {
  const safe = (v) => {
    const trimmed = String(v).trim();
    if (!trimmed || trimmed === '.' || trimmed === '..' || !/^[A-Za-z0-9._-]+$/u.test(trimmed) || trimmed.includes('..')) {
      throw new Error(`Invalid session path segment: "${v}"`);
    }
    return trimmed;
  };
  const sessionDir = path.join(path.resolve(workspaceRoot), '.saturn', 'sessions', safe(sessionId));
  return {
    sessionDir,
    assetsDir: path.join(sessionDir, 'assets'),
    pluginDataDir: path.join(sessionDir, 'plugins', safe(pluginId)),
  };
}

function matchSubset(actual, expected, at = 'root') {
  if (expected instanceof RegExp) {
    assert.match(String(actual), expected, `Expected ${at} to match ${expected}`);
    return;
  }
  if (Array.isArray(expected)) {
    assert.ok(Array.isArray(actual), `Expected ${at} to be an array`);
    assert.equal(actual.length, expected.length, `Expected ${at}.length to be ${expected.length}`);
    for (let i = 0; i < expected.length; i++) {
      matchSubset(actual[i], expected[i], `${at}[${i}]`);
    }
    return;
  }
  if (expected !== null && typeof expected === 'object') {
    assert.ok(actual !== null && typeof actual === 'object', `Expected ${at} to be an object`);
    for (const [k, v] of Object.entries(expected)) {
      matchSubset(actual[k], v, `${at}.${k}`);
    }
    return;
  }
  assert.deepEqual(actual, expected, `Mismatch at ${at}`);
}

async function host(root, config = {}, options = {}) {
  const handlers = new Map();
  const secrets = [];
  const reportedStatuses = [];
  const syncWorkspaceSubpathsCalls = [];
  const lifecycleListeners = new Set();
  const dispose = [];
  const logger = { info: () => {}, error: () => {} };
  await plugin.setup(
    {
      pluginId: 'ctf',
      pluginVersion: plugin.version,
      workspaceRoot: root,
      logger,
      registerSecret: (value) => secrets.push(value),
      redactValue: (value) => redactExportValue(value, secrets),
      reportStatus: (status) => reportedStatuses.push(status),
      syncWorkspaceSubpaths: async (_ctx, subpaths) => {
        syncWorkspaceSubpathsCalls.push([...subpaths]);
        return { synced: [...subpaths], skipped: [], partial: false };
      },
      resolveSessionPaths: (sessionId) => resolvePluginSessionPaths(root, sessionId, 'ctf'),
      onWorkerLifecycle: (listener) => {
        lifecycleListeners.add(listener);
        return () => lifecycleListeners.delete(listener);
      },
      resolveWorkspaceAssignment:
        options.resolveWorkspaceAssignment ??
        (async ({ agentSessionId }) => {
          if (String(agentSessionId) === 'main') return { role: 'main' };
          if (String(agentSessionId) === 'other') return { role: 'worker', workSubpath: 'task_02' };
          return {
            role: 'worker',
            workSubpath: String(agentSessionId) === 'helper' ? 'task_01/module' : 'task_01',
          };
        }),
      registerTool: (definition, handler) => {
        handlers.set(definition.name, handler);
        return () => handlers.delete(definition.name);
      },
      registerHook: () => {},
      registerContextProvider: () => {},
      registerModelProfile: () => {},
      onDispose: (cleanup) => dispose.push(cleanup),
    },
    config,
  );
  const stop = async () => {
    for (const cleanup of dispose.splice(0)) await cleanup();
  };
  cleanups.push(stop);
  return {
    stop,
    secrets,
    reportedStatuses,
    syncWorkspaceSubpathsCalls,
    handlers,
    async emitWorkerLifecycle(event) {
      for (const listener of lifecycleListeners) {
        await listener(event);
      }
    },
    async call(name, input = {}, agentSessionId = 'main', sessionId) {
      const context = {
        agentSessionId,
        agentId: agentSessionId,
        runId: 'run-1',
        ...(sessionId ? { sessionId } : {}),
        signal: AbortSignal.timeout(5_000),
        logger,
      };
      return (await handlers.get('ctf_' + name).invoke(input, context)).outcome;
    },
  };
}

async function workspace() {
  const root = await realpath(await mkdtemp(path.join(os.tmpdir(), 'ctf-plugin-')));
  cleanups.push(() => rm(root, { recursive: true, force: true }));
  return root;
}

async function mockHttp(listener) {
  const server = createServer(listener);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  cleanups.push(async () => {
    const stopped = new Promise((resolve) => server.close(() => resolve()));
    server.closeAllConnections();
    await stopped;
  });
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Expected loopback address');
  return 'http://127.0.0.1:' + address.port;
}

function payload(outcome) {
  assert.equal(outcome.status, 'success', JSON.stringify(outcome));
  return outcome.data;
}

async function waitForSse(reader, needle) {
  let buffer = '';
  while (true) {
    const { done, value } = await reader.read();
    if (done) throw new Error(`SSE stream closed before receiving ${needle}`);
    buffer += Buffer.from(value).toString();
    if (buffer.includes(needle)) return buffer;
  }
}

it('scans challenges, persists state across restarts, and shares a ledger only within a challenge', async () => {
  const root = await workspace();
  for (const name of ['task_01', 'task_02']) await mkdir(path.join(root, name));
  await writeFile(path.join(root, 'task_01', 'README.md'), 'Sample description');
  await writeFile(path.join(root, 'task_01', 'input.dat'), 'attachment');
  const a = await host(root, { max_active_challenges: 1, max_helpers_per_challenge: 1 });
  matchSubset(payload(await a.call('scan_workspace')), {
    challenges: [
      { id: 'task_01', description: 'Sample description', attachments: ['input.dat'], status: 'queued' },
      { id: 'task_02', status: 'queued' },
    ],
  });
  matchSubset(
    payload(
      await a.call(
        'board_update',
        { challengeId: 'task_01', status: 'running', worker: 'solver', helpers: ['helper'] },
        'worker',
      ),
    ),
    { worker: 'solver', status: 'running' },
  );
  matchSubset(await a.call('board_update', { challengeId: 'task_02', status: 'running' }), {
    error: { code: 'BOARD_SLOTS_FULL' },
  });
  matchSubset(await a.call('board_update', { challengeId: 'task_01', artifacts: ['../../escape'] }), {
    error: { code: 'INVALID_PATH' },
  });
  matchSubset(
    payload(
      await a.call(
        'record_fact',
        { category: 'asset', confidence: 'verified', summary: 'Input exists', evidence: 'input.dat' },
        'worker',
      ),
    ),
    { id: 'F1', type: 'fact' },
  );
  matchSubset(
    payload(
      await a.call(
        'record_hypothesis',
        { title: 'Evidence is complete', transition: 'Review the file list', status: 'open' },
        'helper',
      ),
    ),
    { id: 'H1', type: 'hypothesis' },
  );
  matchSubset(payload(await a.call('query_ledger', {}, 'helper')), {
    facts: [{ id: 'F1' }],
    hypotheses: [{ id: 'H1' }],
  });
  matchSubset(payload(await a.call('query_ledger', {}, 'other')), { facts: [], hypotheses: [] });
  matchSubset(await a.call('query_ledger', { challengeId: 'task_01' }, 'other'), {
    error: { code: 'CHALLENGE_SCOPE_REQUIRED' },
  });
  matchSubset(await a.call('query_ledger', { challengeId: '../task_01' }), {
    error: { code: 'INVALID_PATH' },
  });
  const jsonl = await readFile(path.join(root, '.saturn/plugins/ctf/ledgers/task_01.jsonl'), 'utf8');
  assert.deepEqual(
    jsonl
      .trim()
      .split('\n')
      .map((line) => JSON.parse(line).type),
    ['fact', 'hypothesis'],
  );
  await a.stop();
  const b = await host(root);
  matchSubset(payload(await b.call('board_status', {}, 'helper')), {
    challenges: [{ id: 'task_01', status: 'running' }],
  });
  matchSubset(payload(await b.call('query_ledger', { challengeId: 'task_01' })), {
    facts: [{ id: 'F1' }],
    hypotheses: [{ id: 'H1' }],
  });
});

it('serves the inline UI, board snapshots and live SSE and closes the stream on disposal', async () => {
  const root = await workspace();
  const a = await host(root);
  await mkdir(path.join(root, 'task_01'));
  await a.call('scan_workspace');
  const { url } = payload(await a.call('board_init', { title: 'Demo board' }));
  assert.match(url, /^http:\/\/127\.0\.0\.1:\d+$/);
  const landing = await fetch(url);
  assert.ok(landing.headers.get('content-security-policy').includes("'sha256-"));
  assert.ok((await landing.text()).includes('<canvas'));
  const snapshot = await (await fetch(url + '/api/board')).json();
  matchSubset(snapshot, { metadata: { title: 'Demo board' }, challenges: [{ status: 'queued' }] });
  const foreign = await fetch(url + '/api/board', { headers: { Origin: 'https://example.test' } });
  assert.equal(foreign.status, 403);

  const response = await fetch(url + '/api/events', { signal: AbortSignal.timeout(5000) });
  assert.ok(response.headers.get('content-type').includes('text/event-stream'));
  const reader = response.body.getReader();
  const first = Buffer.from((await reader.read()).value).toString();
  assert.ok(first.includes('"title":"Demo board"'));
  matchSubset(payload(await a.call('board_update', { challengeId: 'task_01', status: 'solved' })), {
    status: 'solved',
  });
  assert.ok(Buffer.from((await reader.read()).value).toString().includes('"status":"solved"'));
  const detail = await (await fetch(url + '/api/board?challengeId=task_01')).json();
  assert.deepEqual(detail.ledger, { facts: [], hypotheses: [] });
  await a.stop();
  await assert.rejects(fetch(url + '/api/board'));
  await reader.cancel().catch(() => {});
});

it('authenticates CTFd with the login nonce and rejects traversal and CAPTCHA responses', async () => {
  const root = await workspace();
  const a = await host(root);
  let attachment = '/files/hash/data.txt';
  let loginBody = '';
  const url = await mockHttp((req, res) => {
    const data = (value) => res.end(JSON.stringify({ success: true, data: value }));
    if (req.url === '/login' && req.method === 'GET') {
      res.setHeader('Set-Cookie', 'session=ctfd-initial-value; HttpOnly');
      return void res.end("<form><input value='fixture-nonce' name='nonce'></form>");
    }
    if (req.url === '/login' && req.method === 'POST') {
      req.on('data', (chunk) => {
        loginBody += chunk;
      });
      req.on('end', () => {
        res.writeHead(302, { Location: '/challenges', 'Set-Cookie': 'session=ctfd-signed-value; HttpOnly' }).end();
      });
      return;
    }
    if (req.headers.authorization === 'Token ctfd-captcha-fixture') return void res.writeHead(429).end();
    if (req.headers.cookie !== 'session=ctfd-signed-value') return void res.writeHead(401).end();
    if (req.url === '/api/v1/challenges') return void data([{ id: 1 }]);
    if (req.url === '/api/v1/challenges/1') {
      return void data({
        name: 'First',
        description: 'ctfd-signed-value',
        category: 'Misc',
        value: 100,
        files: [attachment],
      });
    }
    if (req.url === '/files/hash/data.txt') return void res.end('fixture bytes');
    res.writeHead(404).end();
  });
  matchSubset(
    payload(
      await a.call('platform_connect', {
        platform: 'ctfd',
        baseUrl: url,
        auth: { username: 'demo', password: 'ctfd-password-fixture' },
      }),
    ),
    { connected: true },
  );
  assert.equal(new URLSearchParams(loginBody).get('nonce'), 'fixture-nonce');
  assert.ok(a.secrets.includes('ctfd-password-fixture'));
  assert.ok(a.secrets.includes('ctfd-signed-value'));
  for (const location of ['/files/hash/%2e%2e/escape', '/files/hash/x%2Fy', 'http://another.test/file.txt']) {
    attachment = location;
    matchSubset(await a.call('platform_sync'), { error: { code: 'INVALID_PATH' } });
  }
  attachment = '/files/hash/data.txt';
  matchSubset(payload(await a.call('platform_sync')), { imported: 1 });
  assert.equal(await readFile(path.join(root, 'ctfd-1/attachments/data.txt'), 'utf8'), 'fixture bytes');
  assert.ok(!(await readFile(path.join(root, '.saturn/plugins/ctf/board.json'), 'utf8')).includes('ctfd-signed-value'));
  matchSubset(
    await a.call('platform_connect', {
      platform: 'ctfd',
      baseUrl: url,
      auth: { token: 'ctfd-captcha-fixture' },
    }),
    { error: { code: 'PLATFORM_CAPTCHA_REQUIRED' } },
  );
});

it('authenticates and imports GZCTF grouped tasks, and registers entire cookies and their values', async () => {
  const root = await workspace();
  const a = await host(root);
  const cookie = 'gz-auth=gz-session-fixture; other=gz-secondary-fixture';
  const url = await mockHttp((req, res) => {
    if (req.url === '/api/account/LogIn') {
      res.setHeader('Set-Cookie', [
        'gz-auth=gz-session-fixture; HttpOnly',
        'other=gz-secondary-fixture; HttpOnly',
      ]);
      return void res.end();
    }
    if (req.headers.cookie !== cookie) return void res.writeHead(403).end();
    if (req.url === '/api/game/7/Details')
      return void res.end(
        JSON.stringify({
          challenges: { Misc: [{ id: 5, solved: 4 }] },
          rank: { solvedChallenges: [{ id: 5, score: 10 }] },
        }),
      );
    if (req.url === '/api/game/7/challenges/5')
      return void res.end(
        JSON.stringify({
          title: 'Fixture',
          content: 'Read the file',
          score: 10,
          context: { url: '/assets/basic.zip' },
        }),
      );
    if (req.url === '/assets/basic.zip') return void res.end('example');
    res.writeHead(404).end();
  });
  matchSubset(
    payload(
      await a.call('platform_connect', {
        platform: 'gzctf',
        baseUrl: url,
        gameId: 7,
        auth: { username: 'demo', password: 'gz-password-fixture' },
      }),
    ),
    { connected: true },
  );
  matchSubset(
    payload(
      await a.call('platform_connect', {
        platform: 'gzctf',
        baseUrl: url,
        gameId: 7,
        auth: { cookie },
      }),
    ),
    { connected: true },
  );
  for (const s of [cookie, 'gz-session-fixture', 'gz-secondary-fixture']) {
    assert.ok(a.secrets.includes(s));
  }
  matchSubset(payload(await a.call('platform_sync')), { imported: 1 });
  matchSubset(payload(await a.call('board_status')), {
    challenges: [{ id: 'gzctf-7-5', status: 'solved', points: 10, attachments: ['attachments/basic.zip'] }],
  });
});

it('manages GZCTF dynamic instances with board/SSE sync and degrades cleanly for unsupported CTFd', async () => {
  const root = await workspace();
  const a = await host(root);
  let instanceActionCount = 0;
  const gzUrl = await mockHttp((req, res) => {
    if (req.headers.authorization !== 'Bearer gz-token-fixture') return void res.writeHead(401).end();
    if (req.url === '/api/game/7/Details') {
      return void res.end(JSON.stringify({ challenges: { Pwn: [{ id: 5 }] }, rank: { solvedChallenges: [] } }));
    }
    if (req.url === '/api/game/7/challenges/5') {
      return void res.end(JSON.stringify({ title: 'PwnBox', content: 'Connect and pwn', score: 250 }));
    }
    if (req.url === '/api/game/7/container/5' && req.method === 'POST') {
      instanceActionCount += 1;
      return void res.end(JSON.stringify({ entry: '10.10.10.2:31337', expectStopAt: '2026-11-27T13:00:00Z' }));
    }
    if (req.url === '/api/game/7/container/5/extend' && req.method === 'POST') {
      instanceActionCount += 1;
      return void res.end(JSON.stringify({ host: '10.10.10.2', port: 31337, expectStopAt: '2026-11-27T13:30:00Z' }));
    }
    if (req.url === '/api/game/7/container/5' && req.method === 'DELETE') {
      instanceActionCount += 1;
      return void res.writeHead(204).end();
    }
    res.writeHead(404).end();
  });

  matchSubset(
    payload(
      await a.call('platform_connect', {
        platform: 'gzctf',
        baseUrl: gzUrl,
        gameId: 7,
        auth: { token: 'gz-token-fixture' },
      }),
    ),
    { connected: true },
  );
  matchSubset(payload(await a.call('platform_sync')), { imported: 1 });

  const { url: boardUrl } = payload(await a.call('board_init', { title: 'GZCTF Event' }));
  const stream = await fetch(boardUrl + '/api/events', { signal: AbortSignal.timeout(5000) });
  const reader = stream.body.getReader();
  await reader.read();

  matchSubset(payload(await a.call('platform_instance', { challengeId: 'gzctf-7-5', action: 'start' })), {
    status: 'ok',
    supported: true,
    active: true,
    host: '10.10.10.2',
    port: 31337,
    entry: '10.10.10.2:31337',
    expiresAt: '2026-11-27T13:00:00.000Z',
  });
  await waitForSse(reader, '10.10.10.2:31337');

  matchSubset(payload(await a.call('platform_instance', { challengeId: 'gzctf-7-5', action: 'renew' })), {
    status: 'ok',
    supported: true,
    active: true,
    expiresAt: '2026-11-27T13:30:00.000Z',
  });
  await waitForSse(reader, '2026-11-27T13:30:00.000Z');

  matchSubset(payload(await a.call('platform_instance', { challengeId: 'gzctf-7-5', action: 'stop' })), {
    status: 'ok',
    supported: true,
    active: false,
  });
  await waitForSse(reader, '"active":false');
  assert.equal(instanceActionCount, 3);

  matchSubset(await a.call('platform_instance', { challengeId: 'gzctf-7-5', action: 'start' }, 'other'), {
    error: { code: 'CHALLENGE_SCOPE_REQUIRED' },
  });
  await reader.cancel().catch(() => {});

  const ctfdUrl = await mockHttp((req, res) => {
    if (req.headers.authorization !== 'Token ctfd-token-fixture') return void res.writeHead(401).end();
    if (req.url === '/api/v1/challenges') return void res.end(JSON.stringify({ success: true, data: [{ id: 2 }] }));
    if (req.url === '/api/v1/challenges/2') {
      return void res.end(
        JSON.stringify({
          success: true,
          data: { name: 'StaticWeb', description: 'No container', category: 'Web', value: 100, files: [] },
        }),
      );
    }
    res.writeHead(404).end();
  });
  matchSubset(
    payload(await a.call('platform_connect', { platform: 'ctfd', baseUrl: ctfdUrl, auth: { token: 'ctfd-token-fixture' } })),
    { connected: true },
  );
  matchSubset(payload(await a.call('platform_sync')), { imported: 1 });
  matchSubset(payload(await a.call('platform_instance', { challengeId: 'ctfd-2', action: 'start' })), {
    status: 'unsupported',
    supported: false,
    code: 'PLATFORM_UNSUPPORTED',
    challengeId: 'ctfd-2',
    platform: 'ctfd',
    action: 'start',
  });
});

it('enforces wrong-answer dedupe, rate limit, and auto_submit gating on CTFd and GZCTF submissions', async () => {
  const root = await workspace();
  const ctfdSecret = 'ctfd-submit-secret-fixture';
  const attempts = [];
  const ctfdUrl = await mockHttp((req, res) => {
    if (req.headers.authorization !== `Token ${ctfdSecret}`) return void res.writeHead(401).end();
    if (req.url === '/api/v1/challenges') return void res.end(JSON.stringify({ success: true, data: [{ id: 1 }] }));
    if (req.url === '/api/v1/challenges/1') {
      return void res.end(
        JSON.stringify({
          success: true,
          data: { name: 'Crypto1', description: 'Crack it', category: 'Crypto', value: 150, files: [] },
        }),
      );
    }
    if (req.url === '/api/v1/challenges/attempt' && req.method === 'POST') {
      let body = '';
      req.on('data', (chunk) => {
        body += chunk;
      });
      req.on('end', () => {
        const parsed = JSON.parse(body);
        attempts.push(parsed);
        if (parsed.submission === 'flag{real}') {
          return void res.end(
            JSON.stringify({ success: true, data: { status: 'correct', message: `Correct (${ctfdSecret})` } }),
          );
        }
        return void res.end(JSON.stringify({ success: true, data: { status: 'incorrect', message: 'Wrong' } }));
      });
      return;
    }
    res.writeHead(404).end();
  });

  const guarded = await host(root);
  matchSubset(
    payload(await guarded.call('platform_connect', { platform: 'ctfd', baseUrl: ctfdUrl, auth: { token: ctfdSecret } })),
    { connected: true },
  );
  matchSubset(payload(await guarded.call('platform_sync')), { imported: 1 });

  matchSubset(payload(await guarded.call('platform_submit', { challengeId: 'ctfd-1', answer: 'flag{wrong}' })), {
    submitted: false,
    code: 'CONFIRMATION_REQUIRED',
    title: 'Crypto1',
    preview: 'flag{wrong}',
  });
  assert.equal(attempts.length, 0);

  matchSubset(
    payload(await guarded.call('platform_submit', { challengeId: 'ctfd-1', answer: 'flag{wrong}', confirm: true })),
    { submitted: true, correct: false, status: 'incorrect' },
  );
  assert.equal(attempts.length, 1);

  matchSubset(
    payload(await guarded.call('platform_submit', { challengeId: 'ctfd-1', answer: '  flag{wrong}  ', confirm: true })),
    { submitted: false, code: 'DUPLICATE_WRONG_ANSWER' },
  );
  assert.equal(attempts.length, 1);

  const rateLimited = payload(
    await guarded.call('platform_submit', { challengeId: 'ctfd-1', answer: 'flag{second_try}', confirm: true }),
  );
  assert.equal(rateLimited.submitted, false);
  assert.equal(rateLimited.code, 'RATE_LIMITED');
  assert.equal(rateLimited.minIntervalMs, 5000);
  assert.ok(rateLimited.retryAfterMs > 0 && rateLimited.retryAfterMs <= 5000);
  assert.equal(attempts.length, 1);
  await guarded.stop();

  const autoHost = await host(root, { auto_submit: true, submit_min_interval_ms: 10 });
  matchSubset(
    payload(await autoHost.call('platform_connect', { platform: 'ctfd', baseUrl: ctfdUrl, auth: { token: ctfdSecret } })),
    { connected: true },
  );
  const { url: boardUrl } = payload(await autoHost.call('board_init', { title: 'CTFd Board' }));
  const stream = await fetch(boardUrl + '/api/events', { signal: AbortSignal.timeout(5000) });
  const reader = stream.body.getReader();
  await reader.read();

  const accepted = payload(await autoHost.call('platform_submit', { challengeId: 'ctfd-1', answer: 'flag{real}' }));
  matchSubset(accepted, { submitted: true, correct: true, status: 'correct', boardStatus: 'solved' });
  assert.ok(!accepted.message.includes(ctfdSecret));
  assert.ok(accepted.message.includes('[REDACTED]'));
  await waitForSse(reader, '"status":"solved"');
  matchSubset(payload(await autoHost.call('query_ledger', { challengeId: 'ctfd-1' })), {
    facts: [{ category: 'endpoint', confidence: 'verified' }],
  });
  assert.ok(!(await readFile(path.join(root, '.saturn/plugins/ctf/ledgers/ctfd-1.jsonl'), 'utf8')).includes(ctfdSecret));
  await reader.cancel().catch(() => {});
  await autoHost.stop();

  const gzSubmissions = [];
  const gzUrl = await mockHttp((req, res) => {
    if (req.headers.authorization !== 'Bearer gz-submit-token') return void res.writeHead(401).end();
    if (req.url === '/api/game/7/Details') {
      return void res.end(JSON.stringify({ challenges: { Misc: [{ id: 5 }] }, rank: { solvedChallenges: [] } }));
    }
    if (req.url === '/api/game/7/challenges/5' && req.method === 'GET') {
      return void res.end(JSON.stringify({ title: 'Sanity', content: 'Submit flag', score: 50 }));
    }
    if (req.url === '/api/game/7/challenges/5' && req.method === 'POST') {
      let body = '';
      req.on('data', (chunk) => {
        body += chunk;
      });
      req.on('end', () => {
        const parsed = JSON.parse(body);
        gzSubmissions.push(parsed);
        if (parsed.flag === 'flag{gz_ok}') return void res.end(JSON.stringify({ status: 'Accepted', message: 'Nice' }));
        return void res.end(JSON.stringify({ status: 'AlreadySolved', message: 'Already solved' }));
      });
      return;
    }
    res.writeHead(404).end();
  });

  const gzHost = await host(root, { auto_submit: true, submit_min_interval_ms: 0 });
  matchSubset(
    payload(
      await gzHost.call('platform_connect', {
        platform: 'gzctf',
        baseUrl: gzUrl,
        gameId: 7,
        auth: { token: 'gz-submit-token' },
      }),
    ),
    { connected: true },
  );
  matchSubset(payload(await gzHost.call('platform_sync')), { imported: 1 });
  matchSubset(payload(await gzHost.call('platform_submit', { challengeId: 'gzctf-7-5', answer: 'flag{gz_ok}' })), {
    submitted: true,
    correct: true,
    status: 'correct',
    boardStatus: 'solved',
  });
  matchSubset(payload(await gzHost.call('platform_submit', { challengeId: 'gzctf-7-5', answer: 'flag{gz_again}' })), {
    submitted: true,
    correct: true,
    status: 'already_solved',
    boardStatus: 'solved',
  });
  assert.deepEqual(gzSubmissions, [{ flag: 'flag{gz_ok}' }, { flag: 'flag{gz_again}' }]);
  matchSubset(payload(await gzHost.call('board_status', { challengeId: 'gzctf-7-5' })), {
    challenges: [{ id: 'gzctf-7-5', status: 'solved' }],
  });
});

it('authenticates CTF Plus via portal SSO, preserves Path=/ session cookie, syncs rich-text tasks & attachments, and handles instances & submissions', async () => {
  const root = await workspace();
  const a = await host(root, { auto_submit: true, submit_min_interval_ms: 0 });
  const portalToken = 'ctfplus-portal-token-fixture';
  const ssoTicket = 'ctfplus-sso-ticket-fixture';
  const sessionCookie = 'ctfplus-session-cookie-fixture';

  const portalUrl = await mockHttp((req, res) => {
    if (req.url === '/api/home/getPlatformVersion') {
      return void res.end(JSON.stringify({ code: 200, msg: 'OK', data: { captchaRequired: false } }));
    }
    if (req.url === '/api/user/userLogin' && req.method === 'POST') {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        const parsed = JSON.parse(body);
        if (parsed.account !== 'demo@example.test' || parsed.passWord !== 'ctfplus-pass-fixture') {
          return void res.end(JSON.stringify({ code: 400, msg: '账号或密码错误' }));
        }
        res.end(JSON.stringify({ code: 200, msg: 'OK', data: { token: portalToken } }));
      });
      return;
    }
    if (req.headers.authorization !== portalToken) return void res.writeHead(401).end();
    if (req.url === '/api/competition/getMyJoinedCompetitionList') {
      return void res.end(
        JSON.stringify({
          code: 200,
          msg: 'OK',
          data: { competitions: [{ id: '2116462668255596544', shortName: 'myctf2026', name: 'MYCTF 2026' }] },
        }),
      );
    }
    if (req.url === '/api/user/generateTmpLoginVerifyToken') {
      return void res.end(JSON.stringify({ code: 200, msg: 'OK', data: { token: ssoTicket } }));
    }
    res.writeHead(404).end();
  });

  const nodeUrl = await mockHttp((req, res) => {
    if (req.url === `/api/user/getBase?token=${encodeURIComponent(ssoTicket)}`) {
      res.setHeader('Set-Cookie', [
        `SessionStore=${sessionCookie}; Path=/; Max-Age=10800; HttpOnly`,
        'SessionStore=; Path=/api/user; Max-Age=0; HttpOnly',
        'SessionStore=; Path=/user; Max-Age=0; HttpOnly',
        'SessionStore=; Path=/api; Max-Age=0; HttpOnly',
      ]);
      return void res.end(JSON.stringify({ code: 200, msg: 'OK', data: { privilege: 1 } }));
    }
    if (req.headers.cookie !== `SessionStore=${sessionCookie}`) return void res.writeHead(401).end('token缺失，请重新登录');
    if (req.url === '/api/setting/getPartialMatchSetting') {
      return void res.end(
        JSON.stringify({
          code: 200,
          msg: 'OK',
          data: {
            match_setting: {
              match_name: 'MYCTF 2026',
              short_description: 'myctf2026',
              start_time: 1794186000,
              end_time: 1796547600,
            },
          },
        }),
      );
    }
    if (req.url === '/api/setting/getTagList') {
      return void res.end(
        JSON.stringify({
          code: 200,
          msg: 'OK',
          data: {
            tag_list: [
              { tag_id: 1, tag_name: 'Web', is_hidden: false },
              { tag_id: 2, tag_name: '无动态环境', is_hidden: true },
              { tag_id: 3, tag_name: 'Week1', is_hidden: false },
            ],
          },
        }),
      );
    }
    if (req.url === '/api/challenge/getChallengeList') {
      return void res.end(
        JSON.stringify({
          code: 200,
          msg: 'OK',
          data: { challenges: [{ challenge_id: 4, challenge_name: 'Jiantu', score: 208, is_solved: false }] },
        }),
      );
    }
    if (req.url === '/api/challenge/getChallengeDetailInfo') {
      return void res.end(
        JSON.stringify({
          code: 200,
          msg: 'OK',
          data: {
            challenge: {
              challenge_id: 4,
              challenge_name: 'Jiantu',
              short_des: JSON.stringify({
                type: 'doc',
                content: [{ type: 'paragraph', content: [{ type: 'text', text: 'Find the bug' }] }],
              }),
              hint: [{ hint_id: 1, challenge_id: 4, content: 'Check /api' }],
              tags: [
                { tag_id: 3, tag_name: 'Week1', is_hidden: false },
                { tag_id: 1, tag_name: 'Web', is_hidden: false },
                { tag_id: 2, tag_name: '动态环境', is_hidden: true },
              ],
              current_score: 208,
              is_solved: false,
              attachments: [
                { attachment_id: 0, attachment_name: 'challenge2.zip', attachment_path: 'v3765GZHaq5cMoTJIizr5Mw1' },
              ],
            },
          },
        }),
      );
    }
    if (req.url === '/api/file/v3765GZHaq5cMoTJIizr5Mw1') return void res.end('zip-fixture-bytes');
    if (req.url === '/api/challenge/startChallenge') {
      return void res.end(
        JSON.stringify({ code: 200, msg: 'OK', data: { address: '127.0.0.1:28080', rest_time: 1800, container_id: 'c-4' } }),
      );
    }
    if (req.url === '/api/challenge/delayChallenge') {
      return void res.end(JSON.stringify({ code: 200, msg: 'OK', data: { result: true } }));
    }
    if (req.url === '/api/challenge/userGetContainerList') {
      return void res.end(
        JSON.stringify({
          code: 200,
          msg: 'OK',
          data: { containers: [{ challenge_id: 4, address: '127.0.0.1:28080', container_delete_time: 1800000000 }] },
        }),
      );
    }
    if (req.url === '/api/challenge/stopChallenge') {
      return void res.end(JSON.stringify({ code: 200, msg: 'OK', data: { result: true } }));
    }
    if (req.url === '/api/challenge/submitFlag') {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        const parsed = JSON.parse(body);
        if (parsed.flag === 'flag{plus_ok}') return void res.end(JSON.stringify({ code: 200, msg: 'OK', data: { correct: true } }));
        res.end(JSON.stringify({ code: 400, msg: 'Flag错误' }));
      });
      return;
    }
    res.writeHead(404).end();
  });

  matchSubset(
    payload(
      await a.call('platform_connect', {
        platform: 'ctfplus',
        baseUrl: nodeUrl,
        portalBaseUrl: portalUrl,
        auth: { username: 'demo@example.test', password: 'ctfplus-pass-fixture' },
      }),
    ),
    {
      connected: true,
      platform: 'ctfplus',
      competition: { title: 'MYCTF 2026', subtitle: 'myctf2026', categories: ['Web'] },
    },
  );
  for (const s of ['ctfplus-pass-fixture', portalToken, ssoTicket, sessionCookie]) {
    assert.ok(a.secrets.includes(s));
  }

  matchSubset(payload(await a.call('platform_sync')), { imported: 1 });
  assert.equal(await readFile(path.join(root, 'ctfplus-4/attachments/challenge2.zip'), 'utf8'), 'zip-fixture-bytes');
  const desc = await readFile(path.join(root, 'ctfplus-4/platform-description.md'), 'utf8');
  assert.ok(desc.includes('Find the bug'));
  assert.ok(desc.includes('Check /api'));
  matchSubset(payload(await a.call('board_status')), {
    metadata: { title: 'MYCTF 2026', subtitle: 'myctf2026', categories: ['Web'] },
    challenges: [{ id: 'ctfplus-4', category: 'Web', points: 208, attachments: ['attachments/challenge2.zip'] }],
  });

  matchSubset(payload(await a.call('platform_instance', { challengeId: 'ctfplus-4', action: 'start' })), {
    active: true,
    host: '127.0.0.1',
    port: 28080,
    entry: '127.0.0.1:28080',
  });
  matchSubset(payload(await a.call('platform_instance', { challengeId: 'ctfplus-4', action: 'renew' })), {
    active: true,
    host: '127.0.0.1',
    port: 28080,
  });
  matchSubset(payload(await a.call('platform_instance', { challengeId: 'ctfplus-4', action: 'stop' })), { active: false });

  matchSubset(payload(await a.call('platform_submit', { challengeId: 'ctfplus-4', answer: 'flag{bad}' })), {
    submitted: true,
    correct: false,
    status: 'incorrect',
    message: 'Flag错误',
  });
  matchSubset(payload(await a.call('platform_submit', { challengeId: 'ctfplus-4', answer: 'flag{plus_ok}' })), {
    submitted: true,
    correct: true,
    status: 'correct',
    boardStatus: 'solved',
  });
});

it('supports CTF Plus official Agent API token mode', async () => {
  const root = await workspace();
  const a = await host(root, { auto_submit: true, submit_min_interval_ms: 0 });
  const agentToken = 'ctfplus-agent-token-fixture';
  const url = await mockHttp((req, res) => {
    if (req.headers.authorization !== `Bearer ${agentToken}`) return void res.writeHead(401).end();
    if (req.url === '/api/agent/v1/challenges/list') {
      return void res.end(
        JSON.stringify({ code: 200, msg: 'OK', data: { challenges: [{ challenge_id: 9, challenge_name: 'AgentTask', score: 100 }] } }),
      );
    }
    if (req.url === '/api/agent/v1/challenges/detail') {
      return void res.end(
        JSON.stringify({
          code: 200,
          msg: 'OK',
          data: {
            challenge: {
              challenge_id: 9,
              challenge_name: 'AgentTask',
              short_des: 'Agent mode challenge',
              current_score: 100,
              tags: [{ tag_name: 'Crypto', is_hidden: false }],
              attachments: [{ attachment_name: 'task.py', attachment_path: 'hash-task-py' }],
            },
          },
        }),
      );
    }
    if (req.url === '/api/agent/v1/attachments/download' && req.method === 'POST') return void res.end('print("flag")');
    if (req.url === '/api/agent/v1/runtimes/start' || req.url === '/api/agent/v1/runtimes/stop') {
      return void res.end(JSON.stringify({ code: 200, msg: 'OK', data: {} }));
    }
    if (req.url === '/api/agent/v1/runtimes/inspect') {
      return void res.end(
        JSON.stringify({
          code: 200,
          msg: 'OK',
          data: { expiresAt: 1800000000, endpoints: [{ host: '10.0.0.5', port: 9999, address: '10.0.0.5:9999' }] },
        }),
      );
    }
    if (req.url === '/api/agent/v1/submissions/flag') {
      return void res.end(JSON.stringify({ code: 200, msg: 'OK', data: { alreadySolved: true } }));
    }
    res.writeHead(404).end();
  });

  matchSubset(
    payload(await a.call('platform_connect', { platform: 'ctfplus', baseUrl: url, auth: { token: agentToken } })),
    { connected: true, platform: 'ctfplus' },
  );
  matchSubset(payload(await a.call('platform_sync')), { imported: 1 });
  assert.equal(await readFile(path.join(root, 'ctfplus-9/attachments/task.py'), 'utf8'), 'print("flag")');
  matchSubset(payload(await a.call('platform_instance', { challengeId: 'ctfplus-9', action: 'start' })), {
    active: true,
    host: '10.0.0.5',
    port: 9999,
  });
  matchSubset(payload(await a.call('platform_submit', { challengeId: 'ctfplus-9', answer: 'flag{agent}' })), {
    submitted: true,
    correct: true,
    status: 'already_solved',
    boardStatus: 'solved',
  });
});

it('enforces remote instance lease quota, idempotent start, cooldown, TTL expiry, and auto_stop_on_solve', async () => {
  const root = await workspace();
  let startCalls = 0;
  let renewCalls = 0;
  let stopCalls = 0;
  let failStop = false;
  let shortTtlMs;

  const url = await mockHttp((req, res) => {
    if (req.headers.authorization !== 'Bearer lease-token-fixture') return void res.writeHead(401).end();
    if (req.url === '/api/game/7/Details') {
      return void res.end(
        JSON.stringify({ challenges: { Pwn: [{ id: 5 }, { id: 6 }, { id: 7 }] }, rank: { solvedChallenges: [] } }),
      );
    }
    if (req.url?.startsWith('/api/game/7/challenges/')) {
      if (req.method === 'POST') return void res.end(JSON.stringify({ isCorrect: true }));
      const id = req.url.split('/').pop();
      return void res.end(JSON.stringify({ title: `Chall-${id}`, content: 'Solve it', score: 100 }));
    }
    const containerMatch = /^\/api\/game\/7\/container\/(\d+)(\/extend)?$/.exec(req.url ?? '');
    if (containerMatch) {
      const id = containerMatch[1];
      if (containerMatch[2] === '/extend' && req.method === 'POST') {
        renewCalls += 1;
        return void res.end(
          JSON.stringify({ host: `10.0.0.${id}`, port: 30000 + Number(id), expectStopAt: new Date(Date.now() + 600_000).toISOString() }),
        );
      }
      if (req.method === 'POST') {
        startCalls += 1;
        const ttl = shortTtlMs ?? 600_000;
        return void res.end(
          JSON.stringify({ entry: `10.0.0.${id}:${30000 + Number(id)}`, expectStopAt: new Date(Date.now() + ttl).toISOString() }),
        );
      }
      if (req.method === 'DELETE') {
        stopCalls += 1;
        if (failStop) return void res.writeHead(500).end('stop failed');
        return void res.writeHead(204).end();
      }
    }
    res.writeHead(404).end();
  });

  const a = await host(root, { auto_submit: true, submit_min_interval_ms: 0, instance_cooldown_ms: 150 });
  matchSubset(
    payload(
      await a.call('platform_connect', {
        platform: 'gzctf',
        baseUrl: url,
        gameId: 7,
        auth: { token: 'lease-token-fixture' },
      }),
    ),
    { connected: true },
  );
  matchSubset(payload(await a.call('platform_sync')), { imported: 3 });

  const initialBoard = payload(await a.call('board_status'));
  matchSubset(initialBoard.settings, { maxRemoteInstances: 1, instanceCooldownMs: 150, autoStopOnSolve: true });
  assert.equal(initialBoard.settings.perChallengeWallTimeMs, undefined);

  const { url: boardUrl } = payload(await a.call('board_init', { title: 'Lease Board' }));
  const stream = await fetch(boardUrl + '/api/events', { signal: AbortSignal.timeout(5000) });
  const reader = stream.body.getReader();
  await reader.read();

  matchSubset(payload(await a.call('platform_instance', { challengeId: 'gzctf-7-5', action: 'start' })), {
    status: 'ok',
    active: true,
    host: '10.0.0.5',
    port: 30005,
  });
  assert.equal(startCalls, 1);

  matchSubset(payload(await a.call('platform_instance', { challengeId: 'gzctf-7-5', action: 'start' })), {
    status: 'ok',
    reused: true,
    active: true,
    host: '10.0.0.5',
    port: 30005,
  });
  assert.equal(startCalls, 1);

  const quotaBlocked = payload(await a.call('platform_instance', { challengeId: 'gzctf-7-6', action: 'start' }));
  matchSubset(quotaBlocked, { status: 'blocked', code: 'REMOTE_QUOTA_EXCEEDED', maxRemoteInstances: 1 });
  assert.equal(quotaBlocked.activeLeases.length, 1);
  matchSubset(quotaBlocked.activeLeases[0], { challengeId: 'gzctf-7-5' });
  assert.equal(startCalls, 1);

  matchSubset(payload(await a.call('platform_instance', { challengeId: 'gzctf-7-5', action: 'renew' })), {
    status: 'ok',
    active: true,
    host: '10.0.0.5',
    port: 30005,
  });
  assert.equal(renewCalls, 1);

  matchSubset(payload(await a.call('platform_instance', { challengeId: 'gzctf-7-5', action: 'stop' })), {
    status: 'ok',
    active: false,
  });
  assert.equal(stopCalls, 1);
  await waitForSse(reader, '"active":false');

  const cooldownBlocked = payload(await a.call('platform_instance', { challengeId: 'gzctf-7-6', action: 'start' }));
  matchSubset(cooldownBlocked, { status: 'blocked', code: 'INSTANCE_COOLDOWN' });
  assert.ok(cooldownBlocked.retryAfterMs > 0 && cooldownBlocked.retryAfterMs <= 150);
  assert.equal(startCalls, 1);

  await new Promise((resolve) => setTimeout(resolve, 180));
  shortTtlMs = 80;
  matchSubset(payload(await a.call('platform_instance', { challengeId: 'gzctf-7-6', action: 'start' })), {
    status: 'ok',
    active: true,
    host: '10.0.0.6',
    port: 30006,
  });
  assert.equal(startCalls, 2);

  await new Promise((resolve) => setTimeout(resolve, 110));
  shortTtlMs = 600_000;
  matchSubset(payload(await a.call('platform_instance', { challengeId: 'gzctf-7-7', action: 'start' })), {
    status: 'ok',
    active: true,
    host: '10.0.0.7',
    port: 30007,
  });
  assert.equal(startCalls, 3);

  matchSubset(payload(await a.call('platform_submit', { challengeId: 'gzctf-7-7', answer: 'flag{ok_7}' })), {
    submitted: true,
    correct: true,
    boardStatus: 'solved',
    autoStopped: true,
  });
  assert.equal(stopCalls, 2);
  await waitForSse(reader, '"status":"solved"');

  await new Promise((resolve) => setTimeout(resolve, 180));
  matchSubset(payload(await a.call('platform_instance', { challengeId: 'gzctf-7-5', action: 'start' })), {
    status: 'ok',
    active: true,
  });
  failStop = true;
  matchSubset(payload(await a.call('platform_submit', { challengeId: 'gzctf-7-5', answer: 'flag{ok_5}' })), {
    submitted: true,
    correct: true,
    boardStatus: 'solved',
    autoStopped: false,
  });
  matchSubset(payload(await a.call('board_status', { challengeId: 'gzctf-7-5' })).challenges[0], {
    id: 'gzctf-7-5',
    status: 'solved',
  });
  await reader.cancel().catch(() => {});

  failStop = false;
  const b = await host(root, {
    auto_submit: true,
    submit_min_interval_ms: 0,
    max_remote_instances: 2,
    instance_cooldown_ms: 0,
    auto_stop_on_solve: false,
    per_challenge_wall_time_ms: 60_000,
  });
  matchSubset(
    payload(
      await b.call('platform_connect', {
        platform: 'gzctf',
        baseUrl: url,
        gameId: 7,
        auth: { token: 'lease-token-fixture' },
      }),
    ),
    { connected: true },
  );
  matchSubset(payload(await b.call('board_status')).settings, {
    maxRemoteInstances: 2,
    instanceCooldownMs: 0,
    autoStopOnSolve: false,
    perChallengeWallTimeMs: 60_000,
  });
  matchSubset(payload(await b.call('platform_instance', { challengeId: 'gzctf-7-5', action: 'start' })), {
    status: 'ok',
    active: true,
  });
  matchSubset(payload(await b.call('platform_instance', { challengeId: 'gzctf-7-6', action: 'start' })), {
    status: 'ok',
    active: true,
  });
  matchSubset(payload(await b.call('platform_instance', { challengeId: 'gzctf-7-7', action: 'start' })), {
    status: 'blocked',
    code: 'REMOTE_QUOTA_EXCEEDED',
    maxRemoteInstances: 2,
  });

  const stopCallsBefore = stopCalls;
  matchSubset(payload(await b.call('platform_submit', { challengeId: 'gzctf-7-6', answer: 'flag{ok_6}' })), {
    submitted: true,
    correct: true,
    boardStatus: 'solved',
    autoStopped: false,
  });
  assert.equal(stopCalls, stopCallsBefore);

  const c = await host(root, { per_challenge_wall_time_ms: 'unlimited' });
  assert.equal(payload(await c.call('board_status')).settings.perChallengeWallTimeMs, undefined);
});

it('auto-starts the board WebUI without ctf_board_init and falls back on EADDRINUSE', async () => {
  const root = await workspace();
  await mkdir(path.join(root, 'task_01'));

  const a = await host(root);
  const reportedUrl = a.reportedStatuses.at(-1)?.boardUrl;
  assert.match(reportedUrl, /^http:\/\/127\.0\.0\.1:\d+$/);
  const landing = await fetch(reportedUrl);
  assert.equal(landing.status, 200);
  assert.ok(landing.headers.get('content-security-policy').includes("'sha256-"));
  assert.equal(payload(await a.call('scan_workspace')).url, reportedUrl);
  assert.equal(payload(await a.call('board_status')).url, reportedUrl);
  await a.stop();
  assert.equal(a.reportedStatuses.at(-1), undefined);

  const blocker = createServer((_req, res) => res.end('occupied'));
  await new Promise((resolve) => blocker.listen(0, '127.0.0.1', resolve));
  cleanups.push(async () => {
    const closed = new Promise((resolve) => blocker.close(() => resolve()));
    blocker.closeAllConnections();
    await closed;
  });
  const occupiedPort = blocker.address().port;

  const b = await host(root, { board_port: occupiedPort });
  const fallbackUrl = b.reportedStatuses.at(-1)?.boardUrl;
  assert.match(fallbackUrl, /^http:\/\/127\.0\.0\.1:\d+$/);
  assert.notEqual(new URL(fallbackUrl).port, String(occupiedPort));
  assert.equal((await fetch(fallbackUrl + '/api/board')).status, 200);
});

it('enforces board_token auth with Bearer/query/Cookie, allows board_public_host, and publishes SSE on board writes', async () => {
  const root = await workspace();
  await mkdir(path.join(root, 'task_01'));
  await writeFile(path.join(root, 'task_01', 'README.md'), 'Alpha challenge');
  const token = 'board-secret-token-e5';
  const publicHost = 'board.example.com:8443';

  const platformBase = await mockHttp((req, res) => {
    const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (reqUrl.pathname === '/api/v1/challenges') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(
        JSON.stringify({ success: true, data: [{ id: 101, name: 'Remote Chall', category: 'web', value: 200, solves: 3 }] }),
      );
    }
    if (reqUrl.pathname === '/api/v1/challenges/101') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(
        JSON.stringify({ success: true, data: { id: 101, name: 'Remote Chall', description: 'Solve remote', files: [] } }),
      );
    }
    res.writeHead(404).end();
  });

  const a = await host(root, { board_token: token, board_public_host: publicHost });
  const boardUrl = a.reportedStatuses.at(-1)?.boardUrl;
  assert.match(boardUrl, /^http:\/\/127\.0\.0\.1:\d+$/);
  assert.ok(a.secrets.includes(token));
  assert.ok(!boardUrl.includes(token));

  for (const endpoint of ['/', '/api/board', '/api/events']) {
    assert.equal((await fetch(boardUrl + endpoint)).status, 401);
  }
  assert.equal((await fetch(boardUrl + '/api/board', { headers: { Authorization: 'Bearer wrong-token' } })).status, 401);
  assert.equal((await fetch(boardUrl + '/?token=wrong-token')).status, 401);

  const queryRes = await fetch(`${boardUrl}/?token=${encodeURIComponent(token)}`);
  assert.equal(queryRes.status, 200);
  const setCookie = queryRes.headers.get('set-cookie') ?? '';
  assert.ok(setCookie.includes(`saturn_board_token=${token}`));
  assert.ok(setCookie.includes('HttpOnly'));
  assert.ok(setCookie.includes('SameSite=Lax'));
  assert.ok(setCookie.includes('Path=/'));

  const cookieHeader = `saturn_board_token=${token}`;
  assert.equal((await fetch(boardUrl + '/api/board', { headers: { Cookie: cookieHeader } })).status, 200);

  const sseRes = await fetch(boardUrl + '/api/events', {
    headers: { Authorization: `Bearer ${token}` },
    signal: AbortSignal.timeout(5000),
  });
  assert.equal(sseRes.status, 200);
  const reader = sseRes.body.getReader();
  let sseBuffer = '';
  const readUntil = async (needle) => {
    while (true) {
      const sep = sseBuffer.indexOf('\n\n');
      if (sep >= 0) {
        const frame = sseBuffer.slice(0, sep);
        sseBuffer = sseBuffer.slice(sep + 2);
        if (frame.includes(needle)) return frame;
        continue;
      }
      const { value, done } = await reader.read();
      if (done) throw new Error(`SSE stream closed before receiving ${needle}`);
      sseBuffer += Buffer.from(value).toString();
    }
  };
  assert.ok((await readUntil('"revision":0')).includes('"revision":0'));

  payload(await a.call('scan_workspace'));
  assert.ok((await readUntil('"id":"task_01"')).includes('"id":"task_01"'));

  payload(await a.call('board_init', { title: 'Shared E5 Board' }));
  assert.ok((await readUntil('"title":"Shared E5 Board"')).includes('"title":"Shared E5 Board"'));

  payload(await a.call('board_update', { challengeId: 'task_01', status: 'running', worker: 'w1' }));
  assert.ok((await readUntil('"status":"running"')).includes('"status":"running"'));

  payload(await a.call('platform_connect', { platform: 'ctfd', baseUrl: platformBase, auth: { token: 'ptok' } }));
  payload(await a.call('platform_sync', { downloadAttachments: false }));
  assert.ok((await readUntil('"title":"Remote Chall"')).includes('"title":"Remote Chall"'));

  const parsedBoard = new URL(boardUrl);
  const proxyGet = (headers) =>
    new Promise((resolve, reject) => {
      const req = httpRequest(
        { hostname: '127.0.0.1', port: Number(parsedBoard.port), path: '/api/board', method: 'GET', headers },
        (res) => {
          let body = '';
          res.on('data', (chunk) => {
            body += chunk;
          });
          res.on('end', () => resolve({ status: res.statusCode ?? 0, body }));
        },
      );
      req.on('error', reject);
      req.end();
    });

  assert.equal((await proxyGet({ Host: publicHost, Origin: `https://${publicHost}`, Authorization: `Bearer ${token}` })).status, 200);
  assert.equal((await proxyGet({ Host: publicHost, Origin: `http://${publicHost}`, Cookie: cookieHeader })).status, 200);
  assert.equal((await proxyGet({ Host: 'evil.example.com', Authorization: `Bearer ${token}` })).status, 403);
  assert.equal((await proxyGet({ Host: publicHost, Origin: 'https://evil.example.com', Authorization: `Bearer ${token}` })).status, 403);

  const boardDisk = await readFile(path.join(root, '.saturn/plugins/ctf/board.json'), 'utf8');
  assert.ok(!boardDisk.includes(token));
  await reader.cancel().catch(() => {});
});

it('syncs enriched CTF Plus metadata, filters compact board_status, and invokes syncWorkspaceSubpaths', async () => {
  const root = await workspace();
  const a = await host(root, { auto_submit: true, submit_min_interval_ms: 0 });
  const nodeToken = 'ctfplus-node-token-compact';

  const nodeUrl = await mockHttp((req, res) => {
    if (req.url === `/api/user/getBase?token=${encodeURIComponent(nodeToken)}`) {
      res.setHeader('Set-Cookie', 'SessionStore=compact-cookie-fixture; Path=/; Max-Age=3600; HttpOnly');
      return void res.end(JSON.stringify({ code: 200, msg: 'OK', data: { privilege: 1 } }));
    }
    if (req.headers.cookie !== 'SessionStore=compact-cookie-fixture') return void res.writeHead(401).end();
    if (req.url === '/api/setting/getPartialMatchSetting') {
      return void res.end(JSON.stringify({ code: 200, msg: 'OK', data: { match_setting: { match_name: 'MYCTF Compact' } } }));
    }
    if (req.url === '/api/setting/getTagList') {
      return void res.end(
        JSON.stringify({
          code: 200,
          msg: 'OK',
          data: {
            tag_list: [
              { tag_id: 1, tag_name: 'Web', is_hidden: false },
              { tag_id: 2, tag_name: 'Misc', is_hidden: false },
              { tag_id: 3, tag_name: '动态环境', is_hidden: true },
            ],
          },
        }),
      );
    }
    if (req.url === '/api/challenge/getChallengeList') {
      return void res.end(
        JSON.stringify({
          code: 200,
          msg: 'OK',
          data: {
            challenges: [
              { challenge_id: 10, challenge_name: 'Signin', score: 50, is_solved: true, runtimeMode: 'none', difficulty: 1, tags: [{ tag_name: 'Misc', is_hidden: false }] },
              {
                challenge_id: 20,
                challenge_name: 'PortalWeb',
                score: 200,
                is_solved: false,
                runtimeMode: 'docker',
                difficulty: 3,
                stage_locked: true,
                locked_reason: 'Complete Week1 first',
                tags: [
                  { tag_name: 'Week2', is_hidden: false },
                  { tag_name: 'Web', is_hidden: false },
                  { tag_name: '动态环境', is_hidden: true },
                ],
              },
            ],
          },
        }),
      );
    }
    if (req.url === '/api/challenge/getChallengeDetailInfo') {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        const parsed = JSON.parse(body);
        if (parsed.id === '10') {
          return void res.end(
            JSON.stringify({
              code: 200,
              msg: 'OK',
              data: {
                challenge: {
                  challenge_id: 10,
                  challenge_name: 'Signin',
                  short_des: 'A'.repeat(200),
                  current_score: 50,
                  sum_solves: 312,
                  difficulty: 0,
                  runtimeMode: 'none',
                  is_docker: false,
                  is_solved: true,
                  tags: [{ tag_name: 'Misc', is_hidden: false }],
                  attachments: [{ attachment_name: 'readme.zip', attachment_path: 'hash-10' }],
                },
              },
            }),
          );
        }
        return void res.end(
          JSON.stringify({
            code: 200,
            msg: 'OK',
            data: {
              challenge: {
                challenge_id: 20,
                challenge_name: 'PortalWeb',
                short_des: 'B'.repeat(300),
                current_score: 200,
                sum_solves: 7,
                difficulty: 3,
                runtimeMode: 'docker',
                is_docker: true,
                is_solved: false,
                address: '10.1.2.3:8080, 10.1.2.4:9090',
                rest_time: 900,
                tags: [
                  { tag_name: 'Week2', is_hidden: false },
                  { tag_name: 'Web', is_hidden: false },
                  { tag_name: '动态环境', is_hidden: true },
                ],
                attachments: [],
              },
            },
          }),
        );
      });
      return;
    }
    if (req.url === '/api/file/hash-10') return void res.end('signin-zip-bytes');
    res.writeHead(404).end();
  });

  matchSubset(payload(await a.call('platform_connect', { platform: 'ctfplus', baseUrl: nodeUrl, auth: { token: nodeToken } })), {
    connected: true,
  });
  matchSubset(payload(await a.call('platform_sync', { downloadAttachments: true })), {
    imported: 2,
    synced: 2,
    downloadedAttachments: 1,
    mainWorkspaceSynced: true,
  });
  assert.deepEqual(a.syncWorkspaceSubpathsCalls, [['ctfplus-10', 'ctfplus-20']]);

  const compact = payload(await a.call('board_status', { compact: true }));
  assert.deepEqual(compact.summary, {
    total: 2,
    byStatus: { queued: 1, running: 0, solved: 1, blocked: 0 },
    byCategory: { Misc: 1, Web: 1 },
  });
  assert.equal(compact.challenges.length, 2);
  for (const ch of compact.challenges) assert.ok(!Object.hasOwn(ch, 'description'));

  const webOnly = payload(await a.call('board_status', { compact: true, category: 'web', status: 'queued' }));
  assert.equal(webOnly.challenges.length, 1);
  matchSubset(webOnly.challenges[0], {
    id: 'ctfplus-20',
    category: 'Web',
    solves: 7,
    difficulty: 3,
    runtimeMode: 'docker',
    hasContainer: true,
    tags: ['Week2', 'Web'],
    locked: true,
    lockedReason: 'Complete Week1 first',
    connection: { active: true, host: '10.1.2.3', port: 8080, entry: '10.1.2.3:8080' },
  });

  const single = payload(await a.call('board_status', { challengeId: 'ctfplus-10', compact: true }));
  matchSubset(single.challenges[0], { id: 'ctfplus-10', solves: 312, hasContainer: false, description: 'A'.repeat(200) });
});

it('filters ctf_platform_sync and ctf_board_init by categories/challengeIds and tracks worker lifecycle', async () => {
  const root = await workspace();
  const gameUrl = await mockHttp((req, res) => {
    const url = req.url ?? '';
    if (url === '/api/v1/challenges') {
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(
        JSON.stringify({
          success: true,
          data: [
            { id: 1, name: 'baby_pwn', category: 'Pwn', value: 100, solved_by_me: false },
            { id: 2, name: 'easy_rev', category: 'Reverse', value: 150, solved_by_me: false },
            { id: 3, name: 'easy_web', category: 'Web', value: 200, solved_by_me: false },
          ],
        }),
      );
    }
    const match = /^\/api\/v1\/challenges\/(\d+)$/.exec(url);
    if (match) {
      const id = Number(match[1]);
      const meta = {
        1: { name: 'baby_pwn', category: 'Pwn', value: 100 },
        2: { name: 'easy_rev', category: 'Reverse', value: 150 },
        3: { name: 'easy_web', category: 'Web', value: 200 },
      };
      const entry = meta[id];
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(
        JSON.stringify({
          success: true,
          data: { id, name: entry.name, category: entry.category, value: entry.value, description: `Description for ${entry.name}`, files: [], solved_by_me: false },
        }),
      );
    }
    res.writeHead(404).end();
  });

  const a = await host(root);
  payload(await a.call('platform_connect', { platform: 'ctfd', baseUrl: gameUrl, auth: { token: 'ctfd-scope-token' } }));
  const synced = payload(await a.call('platform_sync', { categories: ['pwn', 'reverse'] }));
  assert.equal(synced.imported, 2);
  assert.equal(synced.synced, 2);
  assert.deepEqual(payload(await a.call('board_status', { compact: true })).challenges.map((c) => c.id), ['ctfd-1', 'ctfd-2']);

  await assert.rejects(readFile(path.join(root, 'ctfd-3', 'platform-description.md'), 'utf8'));

  const fullSync = payload(await a.call('platform_sync'));
  assert.equal(fullSync.imported, 3);

  const scopedBoard = payload(await a.call('board_init', { title: 'ScopedCTF', categories: ['Pwn', 'Reverse'] }));
  assert.deepEqual(scopedBoard.board.challenges.map((c) => c.id), ['ctfd-1', 'ctfd-2']);
  assert.equal(payload(await a.call('board_status', { compact: true })).summary.total, 2);

  const singleScoped = payload(await a.call('board_init', { title: 'ScopedCTF', challengeIds: ['ctfd-1'] }));
  assert.deepEqual(singleScoped.board.challenges.map((c) => c.id), ['ctfd-1']);

  await a.call('platform_sync', { categories: ['pwn', 'reverse'] });
  await a.emitWorkerLifecycle({ runId: 'run-1', phase: 'started', memberId: 'pwn-1', parentMemberId: 'main', workSubpath: 'ctfd-1' });
  await a.emitWorkerLifecycle({ runId: 'run-1', phase: 'started', memberId: 'pwn-helper', parentMemberId: 'pwn-1', workSubpath: 'ctfd-1' });
  matchSubset(payload(await a.call('board_status', { challengeId: 'ctfd-1' })).challenges[0], {
    id: 'ctfd-1',
    status: 'running',
    worker: 'pwn-1',
    helpers: ['pwn-helper'],
  });

  await a.emitWorkerLifecycle({ runId: 'run-1', phase: 'completed', memberId: 'pwn-helper', parentMemberId: 'pwn-1', workSubpath: 'ctfd-1', status: 'completed' });
  await a.emitWorkerLifecycle({ runId: 'run-1', phase: 'completed', memberId: 'pwn-1', parentMemberId: 'main', workSubpath: 'ctfd-1', status: 'failed' });
  const afterFail = payload(await a.call('board_status', { challengeId: 'ctfd-1' })).challenges[0];
  assert.equal(afterFail.status, 'queued');
  assert.deepEqual(afterFail.helpers ?? [], []);

  await a.call('board_update', { challengeId: 'ctfd-2', status: 'solved', note: 'FLAG{ok}' });
  await a.emitWorkerLifecycle({ runId: 'run-1', phase: 'started', memberId: 'rev-2', parentMemberId: 'main', workSubpath: 'ctfd-2' });
  await a.emitWorkerLifecycle({ runId: 'run-1', phase: 'completed', memberId: 'rev-2', parentMemberId: 'main', workSubpath: 'ctfd-2', status: 'interrupted' });
  assert.equal(payload(await a.call('board_status', { challengeId: 'ctfd-2' })).challenges[0].status, 'solved');
});

it('renders only active running satellites on Saturn orbit in boardHtml while preserving selection anchor', async () => {
  assert.ok(boardHtml.includes("const orbiting = board.challenges.filter((item) => item.status === 'running');"));
  assert.ok(boardHtml.includes('positionPanel(center, center.r);'));
  assert.ok(!boardHtml.includes('hit = board.challenges.map'));
});

it('releases stale remote lease on stop when CTF Plus reports container already gone (未找到对应容器)', async () => {
  const root = await workspace();
  const nodeUrl = await mockHttp((req, res) => {
    if (req.url === '/api/user/getBase') return void res.end(JSON.stringify({ code: 200, msg: 'OK', data: { privilege: 1 } }));
    if (req.url === '/api/setting/getPartialMatchSetting') {
      return void res.end(
        JSON.stringify({ code: 200, msg: 'OK', data: { match_setting: { match_name: 'MYCTF 2026', short_description: 'myctf2026' } } }),
      );
    }
    if (req.url === '/api/challenge/getChallengeList') {
      return void res.end(
        JSON.stringify({
          code: 200,
          msg: 'OK',
          data: {
            challenges: [
              { challenge_id: 4, challenge_name: 'pwn46', score: 100, is_solved: false },
              { challenge_id: 5, challenge_name: 'pwn108', score: 120, is_solved: false },
            ],
          },
        }),
      );
    }
    if (req.url === '/api/challenge/getChallengeDetailInfo') {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        const parsed = JSON.parse(body || '{}');
        const id = Number(parsed.id ?? 4);
        res.end(
          JSON.stringify({
            code: 200,
            msg: 'OK',
            data: {
              challenge: {
                challenge_id: id,
                challenge_name: id === 4 ? 'pwn46' : 'pwn108',
                short_des: `Remote challenge ${id}`,
                tags: [{ tag_id: 1, tag_name: 'Pwn', is_hidden: false }],
                current_score: id === 4 ? 100 : 120,
                is_solved: false,
                is_docker: true,
                attachments: [],
              },
            },
          }),
        );
      });
      return;
    }
    if (req.url === '/api/challenge/startChallenge') {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        const parsed = JSON.parse(body || '{}');
        const port = Number(parsed.id ?? 4) === 4 ? 28046 : 28108;
        res.end(JSON.stringify({ code: 200, msg: 'OK', data: { address: `127.0.0.1:${port}`, rest_time: 1800, container_id: `c-${parsed.id}` } }));
      });
      return;
    }
    if (req.url === '/api/challenge/stopChallenge') return void res.end(JSON.stringify({ code: 500, msg: '未找到对应容器' }));
    res.writeHead(404).end();
  });

  const a = await host(root, { max_remote_instances: 1, instance_cooldown_ms: 0 });
  payload(await a.call('platform_connect', { platform: 'ctfplus', baseUrl: nodeUrl, auth: { cookie: 'SessionStore=ctfplus-stale-lease-cookie' } }));
  payload(await a.call('platform_sync'));

  matchSubset(payload(await a.call('platform_instance', { challengeId: 'ctfplus-4', action: 'start' })), {
    status: 'ok',
    active: true,
    entry: '127.0.0.1:28046',
  });
  matchSubset(payload(await a.call('platform_instance', { challengeId: 'ctfplus-5', action: 'start' })), {
    status: 'blocked',
    code: 'REMOTE_QUOTA_EXCEEDED',
  });
  matchSubset(payload(await a.call('platform_instance', { challengeId: 'ctfplus-4', action: 'stop' })), {
    status: 'ok',
    supported: true,
    action: 'stop',
    active: false,
    alreadyStopped: true,
    connection: { active: false },
  });

  const st4 = payload(await a.call('board_status', { challengeId: 'ctfplus-4' }));
  assert.equal(st4.remoteInstances.active.length, 0);
  assert.equal(st4.challenges[0].connection.active, false);

  matchSubset(payload(await a.call('platform_instance', { challengeId: 'ctfplus-5', action: 'start' })), {
    status: 'ok',
    active: true,
    entry: '127.0.0.1:28108',
  });
});

it('normalizes container-relative artifact paths in ctf_board_update while rejecting traversal outside challenge', async () => {
  const root = await workspace();
  await mkdir(path.join(root, 'chal_01', 'attachments'), { recursive: true });
  await writeFile(path.join(root, 'chal_01', 'README.md'), 'Reverse me', 'utf8');
  const a = await host(root);
  await a.call('scan_workspace');

  const updated = payload(
    await a.call('board_update', {
      challengeId: 'chal_01',
      artifacts: ['/workspace/solve.py', './attachments/out.txt', 'chal_01/exp.py', 'chal_01/./solve.py', 'nested\\dump.bin'],
    }),
  );
  assert.deepEqual(updated.artifacts, ['solve.py', 'attachments/out.txt', 'exp.py', 'nested/dump.bin']);

  for (const badPath of ['/etc/passwd', '/workspace/../etc/passwd', '../escape.py', '/workspace']) {
    matchSubset(await a.call('board_update', { challengeId: 'chal_01', artifacts: [badPath] }), {
      status: 'error',
      error: { code: 'INVALID_PATH' },
    });
  }
});

it('isolates session assets, boards, ledgers, connections, and leases under Option B paths and serves multi-session SSE WebUI', async () => {
  const root = await workspace();
  const baseUrl = await mockHttp(async (req, res) => {
    const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (reqUrl.pathname === '/api/v1/users/me') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return void res.end(JSON.stringify({ success: true, data: { id: 1, name: 'u' } }));
    }
    if (reqUrl.pathname === '/api/v1/challenges') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return void res.end(JSON.stringify({ success: true, data: [{ id: 101, name: 'iso-pwn', value: 100, category: 'Pwn' }] }));
    }
    if (reqUrl.pathname === '/api/v1/challenges/101') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return void res.end(
        JSON.stringify({
          success: true,
          data: { id: 101, name: 'iso-pwn', value: 100, category: 'Pwn', description: 'Isolated challenge body', files: ['/files/bin101?token=1'] },
        }),
      );
    }
    if (reqUrl.pathname === '/files/bin101') {
      res.writeHead(200);
      return void res.end('ELF-PAYLOAD');
    }
    res.writeHead(404).end();
  });

  const a = await host(root, { max_active_challenges: 2, max_remote_instances: 1 });
  payload(await a.call('platform_connect', { platform: 'ctfd', baseUrl, auth: { token: 'ctfd-token-a' } }, 'main', 'sess-a'));
  const syncedA = payload(await a.call('platform_sync', {}, 'main', 'sess-a'));
  assert.equal(syncedA.imported, 1);

  await assert.rejects(access(path.join(root, 'ctfd-101')));
  await access(path.join(root, '.saturn', 'sessions', 'sess-a', 'assets', 'ctfd-101', 'attachments', 'bin101'));
  await access(path.join(root, '.saturn', 'sessions', 'sess-a', 'plugins', 'ctf', 'board.json'));

  payload(await a.call('platform_connect', { platform: 'ctfd', baseUrl, auth: { token: 'ctfd-token-b' } }, 'main', 'sess-b'));
  payload(await a.call('platform_sync', {}, 'main', 'sess-b'));
  await a.call('board_init', { title: 'Board B' }, 'main', 'sess-b');

  await a.emitWorkerLifecycle({ phase: 'started', runId: 'run-a', sessionId: 'sess-a', memberId: 'w-a1', workSubpath: 'ctfd-101' });
  await a.emitWorkerLifecycle({
    phase: 'completed',
    runId: 'run-a',
    sessionId: 'sess-a',
    memberId: 'w-a1',
    workSubpath: 'ctfd-101',
    status: 'completed',
    usage: { inputTokens: 120, outputTokens: 30 },
  });

  const statusA = payload(await a.call('board_status', { challengeId: 'ctfd-101' }, 'main', 'sess-a'));
  const statusB = payload(await a.call('board_status', {}, 'main', 'sess-b'));
  matchSubset(statusA.challenges[0], { worker: 'w-a1', tokens: 150 });
  assert.equal(statusB.metadata.title, 'Board B');
  assert.equal(statusB.challenges[0].worker, undefined);

  const boardUrl = syncedA.url;
  const sessListRes = await fetch(`${boardUrl}/api/sessions`);
  assert.equal(sessListRes.status, 200);
  const sessList = await sessListRes.json();
  const ids = sessList.sessions.map((s) => s.id);
  assert.ok(ids.includes('sess-a') && ids.includes('sess-b'));

  const boardBRes = await fetch(`${boardUrl}/api/board?sessionId=sess-b`);
  assert.equal((await boardBRes.json()).sessionId, 'sess-b');

  const sseAc = new AbortController();
  const sseRes = await fetch(`${boardUrl}/api/events?sessionId=sess-a`, { signal: sseAc.signal });
  assert.equal(sseRes.status, 200);
  assert.equal(sseRes.headers.get('x-accel-buffering'), 'no');
  assert.ok(sseRes.headers.get('cache-control').includes('no-cache'));
  sseAc.abort();
});

it('serializes concurrent platform calls per session and per shared account lease pool without PLATFORM_BUSY', async () => {
  const root = await workspace();
  let inFlightStarts = 0;
  let maxConcurrentStarts = 0;
  let releaseFirstStart;
  const firstStartEntered = new Promise((resolve) => {
    releaseFirstStart = resolve;
  });
  let unblockFirstStart;
  const firstStartGate = new Promise((resolve) => {
    unblockFirstStart = resolve;
  });

  let submitDuringStart = false;
  let startCompleted = false;
  const baseUrl = await mockHttp(async (req, res) => {
    const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (reqUrl.pathname === '/api/v1/users/me') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return void res.end(JSON.stringify({ success: true, data: { id: 1, name: 'u' } }));
    }
    if (reqUrl.pathname === '/api/v1/challenges') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return void res.end(
        JSON.stringify({
          success: true,
          data: [
            { id: 101, name: 'pwn-1', value: 100, category: 'Pwn' },
            { id: 102, name: 'pwn-2', value: 200, category: 'Pwn' },
          ],
        }),
      );
    }
    if (reqUrl.pathname === '/api/v1/challenges/101' || reqUrl.pathname === '/api/v1/challenges/102') {
      const id = Number(reqUrl.pathname.split('/').pop());
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return void res.end(
        JSON.stringify({
          success: true,
          data: { id, name: `pwn-${id - 100}`, value: 100, category: 'Pwn', description: 'Container task', files: [] },
        }),
      );
    }
    if (reqUrl.pathname === '/api/v1/challenges/101/container' || reqUrl.pathname === '/api/v1/challenges/102/container') {
      if (req.method === 'POST') {
        inFlightStarts += 1;
        maxConcurrentStarts = Math.max(maxConcurrentStarts, inFlightStarts);
        if (reqUrl.pathname.includes('/101/')) {
          releaseFirstStart();
          await firstStartGate;
        }
        inFlightStarts -= 1;
        startCompleted = true;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return void res.end(
          JSON.stringify({ success: true, data: { host: '127.0.0.1', port: reqUrl.pathname.includes('/101/') ? 31337 : 31338 } }),
        );
      }
      if (req.method === 'DELETE') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return void res.end(JSON.stringify({ success: true, data: {} }));
      }
    }
    if (reqUrl.pathname === '/api/v1/challenges/attempt') {
      if (!startCompleted) submitDuringStart = true;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return void res.end(JSON.stringify({ success: true, data: { status: 'incorrect', message: 'nope' } }));
    }
    res.writeHead(404).end();
  });

  const a = await host(root, { max_active_challenges: 4, max_remote_instances: 1, submit_min_interval_ms: 0 });
  for (const sess of ['sess-q1', 'sess-q2']) {
    payload(await a.call('platform_connect', { platform: 'ctfd', baseUrl, auth: { token: 'shared-account-token' } }, 'main', sess));
    payload(await a.call('platform_sync', {}, 'main', sess));
  }

  const startQ1 = a.call('platform_instance', { challengeId: 'ctfd-101', action: 'start' }, 'main', 'sess-q1');
  await firstStartEntered;
  const submitQ1 = a.call('platform_submit', { challengeId: 'ctfd-102', answer: 'flag{wrong}', confirm: true }, 'main', 'sess-q1');
  const startQ2 = a.call('platform_instance', { challengeId: 'ctfd-102', action: 'start' }, 'main', 'sess-q2');

  await new Promise((resolve) => setTimeout(resolve, 40));
  unblockFirstStart();

  const [resStart1, resSubmit1, resStart2] = await Promise.all([startQ1, submitQ1, startQ2]);
  assert.equal(maxConcurrentStarts, 1);
  assert.equal(submitDuringStart, false);
  assert.equal(payload(resStart1).active, true);
  matchSubset(payload(resSubmit1), { submitted: true, status: 'incorrect' });
  matchSubset(payload(resStart2), { status: 'blocked', code: 'REMOTE_QUOTA_EXCEEDED' });
});

it('supports ctf_board_register, dispatchCount retryBudgetWarning, 0o600 connection auto-reconnect, and explicit HTTP 451 failure text', async () => {
  const root = await workspace();
  const authHeaders = [];
  let return451 = false;
  const baseUrl = await mockHttp(async (req, res) => {
    authHeaders.push(String(req.headers.authorization ?? ''));
    const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (return451) {
      res.writeHead(451, { 'Content-Type': 'text/plain' });
      return void res.end('Unavailable for legal reasons / blocked');
    }
    if (reqUrl.pathname === '/api/v1/users/me') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return void res.end(JSON.stringify({ success: true, data: { id: 1, name: 'u' } }));
    }
    if (reqUrl.pathname === '/api/v1/challenges/attempt') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return void res.end(JSON.stringify({ success: true, data: { status: 'incorrect', message: 'nope' } }));
    }
    if (reqUrl.pathname === '/api/v1/challenges') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return void res.end(JSON.stringify({ success: true, data: [{ id: 901 }] }));
    }
    if (reqUrl.pathname === '/api/v1/challenges/901') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return void res.end(
        JSON.stringify({
          success: true,
          data: { name: 'Remote 901', description: 'Remote task 901', category: 'Web', value: 100, files: [] },
        }),
      );
    }
    res.writeHead(404).end();
  });

  const a = await host(root, { max_active_challenges: 4, submit_min_interval_ms: 0 });
  const registered = payload(
    await a.call(
      'board_register',
      {
        challenges: [
          {
            id: 'ext-1',
            title: 'External Challenge 1',
            category: 'Web',
            points: 150,
            workSubpath: 'task_01',
            description: 'CLI benchmark task',
          },
        ],
      },
      'main',
      'sess-ext',
    ),
  );
  matchSubset(registered, { registered: 1, total: 1 });

  payload(
    await a.call(
      'record_fact',
      {
        challengeId: 'ext-1',
        category: 'target',
        confidence: 'verified',
        summary: 'Registered external challenge fact',
        evidence: 'ctfpc9n-cli challenge get ext-1',
      },
      'main',
      'sess-ext',
    ),
  );

  payload(await a.call('board_update', { challengeId: 'ext-1', status: 'running', worker: 'w1' }, 'main', 'sess-ext'));
  payload(await a.call('board_update', { challengeId: 'ext-1', status: 'queued' }, 'main', 'sess-ext'));
  payload(await a.call('board_update', { challengeId: 'ext-1', status: 'running', worker: 'w2' }, 'main', 'sess-ext'));

  const boardAfter = payload(await a.call('board_status', { challengeId: 'ext-1' }, 'main', 'sess-ext'));
  matchSubset(boardAfter.challenges[0], { id: 'ext-1', dispatchCount: 2, retryBudgetWarning: true });

  payload(
    await a.call(
      'platform_connect',
      { platform: 'ctfd', baseUrl, auth: { token: 'persisted-secret-token' } },
      'main',
      'sess-ext',
    ),
  );
  await a.stop();

  const b = await host(root, { max_active_challenges: 4, submit_min_interval_ms: 0 });
  const synced = payload(await b.call('platform_sync', {}, 'main', 'sess-ext'));
  assert.ok(synced);

  return451 = true;
  const blocked451 = await b.call(
    'platform_submit',
    { challengeId: 'ctfd-901', answer: 'flag{test}', confirm: true },
    'main',
    'sess-ext',
  );
  matchSubset(blocked451, {
    status: 'error',
    error: { code: 'PLATFORM_HTTP_ERROR', message: /do NOT retry/ },
  });
  assert.ok(authHeaders.some((h) => h.includes('persisted-secret-token')));
});

it('ctf_export_writeup renders sanitized Markdown corpus from challenge ledger and strips flags, tokens, and endpoints', async () => {
  const root = await workspace();
  await mkdir(path.join(root, 'task_01'));
  await writeFile(path.join(root, 'task_01', 'README.md'), 'Heap note challenge');

  const a = await host(root, { max_active_challenges: 2 });
  await a.call('scan_workspace');
  await a.call('board_init', { title: 'TestCTF 2026' });
  await a.call('board_update', {
    challengeId: 'task_01',
    title: 'Heap Note',
    category: 'Pwn',
    points: 300,
    status: 'running',
    worker: 'pwn-1',
  });

  await a.call(
    'record_fact',
    {
      challengeId: 'task_01',
      category: 'primitive',
      confidence: 'verified',
      summary: 'Double-free in tcache bin leaks heap base via nc 10.20.30.40 31337 and endpoint 192.168.1.9:1337',
      evidence: 'Observed output flag{real_secret_flag_123} and MYCTF2026{custom_flag_xyz} with Bearer eyJhbGciOiJIUzI1NiJ9.abcdefghijklmno.pqrstuvwxyz1234',
    },
    'worker',
  );
  await a.call(
    'record_fact',
    {
      challengeId: 'task_01',
      category: 'mitigation',
      confidence: 'inferred',
      summary: 'GLIBC 2.39 pointer mangling active; API token ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890 seen in env',
      evidence: 'checksec + env check with AKIAIOSFODNN7EXAMPLE',
    },
    'worker',
  );
  await a.call(
    'record_hypothesis',
    {
      challengeId: 'task_01',
      title: 'Direct __free_hook overwrite',
      transition: 'Overwrite __free_hook via tcache poisoning',
      status: 'falsified',
      outcome: 'Hook removed in glibc 2.34+',
      evidence: 'nm libc.so.6 shows no __free_hook symbol',
    },
    'worker',
  );
  await a.call(
    'record_hypothesis',
    {
      challengeId: 'task_01',
      title: 'House of Apple 2 via _IO_list_all',
      transition: 'Forge _IO_FILE_plus wide_data vtable and trigger exit()',
      status: 'verified',
      outcome: 'RCE achieved and captured CTF{another_leak_999}',
      evidence: 'Remote shell at 172.16.0.5:4444 returned uid=0',
    },
    'worker',
  );
  await a.call('board_update', { challengeId: 'task_01', status: 'solved' });

  const exported = payload(
    await a.call('export_writeup', {
      challenge: 'task_01',
      summary:
        'Bypass glibc 2.39 tcache safe-linking using FSOP; avoid __free_hook. Token=sk-proj-1234567890abcdefghij api_key=my_secret_api_key_9988',
    }),
  );

  assert.equal(exported.path, '.saturn-wiki/raw/ctf/TestCTF-2026/task_01.md');
  assert.equal(exported.wikiRawRef, 'raw/ctf/TestCTF-2026/task_01.md');
  assert.equal(exported.event, 'TestCTF-2026');
  assert.equal(exported.challengeId, 'task_01');
  assert.equal(exported.status, 'solved');
  assert.deepEqual(exported.exportedEntries, {
    facts: 2,
    verifiedFacts: 1,
    hypotheses: 2,
    falsifiedHypotheses: 1,
    total: 4,
  });
  assert.ok(exported.redactionCount >= 9);
  assert.ok(exported.redactionsByKind.flags >= 3);
  assert.ok(exported.redactionsByKind.tokens >= 3);
  assert.ok(exported.redactionsByKind.endpoints >= 3);
  assert.ok(exported.schemaTemplatePath.endsWith(path.join('assets', 'ctf-wiki-schema.md')));

  const content = await readFile(path.join(root, exported.path), 'utf8');
  assert.ok(content.includes('## Methodology Summary'));
  assert.ok(content.includes('## Verified Facts'));
  assert.ok(content.includes('## Inferred Facts'));
  assert.ok(content.includes('## Falsified Hypotheses & Pitfalls'));
  assert.ok(content.includes('## Verified & Open Hypotheses'));
  assert.ok(content.includes('[REDACTED_FLAG]'));
  assert.ok(content.includes('[REDACTED_TOKEN]'));
  assert.ok(content.includes('[REDACTED_ENDPOINT]'));

  for (const leaked of [
    'flag{real_secret_flag_123}',
    'MYCTF2026{custom_flag_xyz}',
    'CTF{another_leak_999}',
    'eyJhbGciOiJIUzI1NiJ9',
    'ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890',
    'AKIAIOSFODNN7EXAMPLE',
    'sk-proj-1234567890abcdefghij',
    'my_secret_api_key_9988',
    '10.20.30.40',
    '192.168.1.9:1337',
    '172.16.0.5:4444',
  ]) {
    assert.ok(!content.includes(leaked), `Exported writeup leaked secret/endpoint: ${leaked}`);
  }

  // overwrite: false rejects duplicate writeup
  matchSubset(
    await a.call('export_writeup', { challenge: 'task_01', overwrite: false }),
    { status: 'error', error: { code: 'FILE_EXISTS' } },
  );

  // Explicit event override & overwrite: true succeeds
  const customEvent = payload(
    await a.call('export_writeup', { challenge: 'task_01', event: 'CustomEvent', overwrite: true }),
  );
  assert.equal(customEvent.path, '.saturn-wiki/raw/ctf/CustomEvent/task_01.md');
});

it('ctf_export_writeup supports custom wiki_raw_dir, enforces role scope, and rejects path traversal and symlinks', async () => {
  const root = await workspace();
  await mkdir(path.join(root, 'task_01'));
  const a = await host(root, { wiki_raw_dir: 'docs/wiki/raw/ctf' });
  await a.call('scan_workspace');

  const exported = payload(await a.call('export_writeup', { challenge: 'task_01', event: 'Finals' }));
  assert.equal(exported.path, 'docs/wiki/raw/ctf/Finals/task_01.md');
  assert.equal(exported.wikiRawRef, 'raw/ctf/Finals/task_01.md');
  await access(path.join(root, 'docs', 'wiki', 'raw', 'ctf', 'Finals', 'task_01.md'));

  // Traversal in challenge or event is rejected
  for (const badChallenge of ['../task_01', '../../etc/passwd', '/abs/path', 'C:\\win\\path', 'task_01/..']) {
    matchSubset(await a.call('export_writeup', { challenge: badChallenge }), {
      status: 'error',
      error: { code: 'INVALID_PATH' },
    });
  }
  for (const badEvent of ['../escape', 'a/b', 'a\\b', '.hidden', 'CON']) {
    matchSubset(await a.call('export_writeup', { challenge: 'task_01', event: badEvent }), {
      status: 'error',
      error: { code: 'INVALID_PATH' },
    });
  }

  // Worker cannot export writeup directly
  matchSubset(await a.call('export_writeup', { challenge: 'task_01' }, 'worker'), {
    status: 'error',
    error: { code: 'CHALLENGE_SCOPE_REQUIRED' },
  });

  // Invalid wiki_raw_dir plugin configs fail fast
  for (const badDir of ['../outside', '/etc/wiki', 'C:\\wiki', '.git/hooks', '.saturn/raw', '.env/raw']) {
    await assert.rejects(host(root, { wiki_raw_dir: badDir }), /wiki_raw_dir/);
  }

  // Symlink escape inside output directory is rejected if symlinks are supported
  const outside = await mkdtemp(path.join(os.tmpdir(), 'ctf-outside-'));
  cleanups.push(() => rm(outside, { recursive: true, force: true }));
  let symlinkCreated = false;
  try {
    await symlink(outside, path.join(root, 'docs', 'wiki', 'raw', 'ctf', 'SymlinkEvent'), 'dir');
    symlinkCreated = true;
  } catch {
    // Windows without Developer Mode / admin privilege may disallow directory symlinks.
  }
  if (symlinkCreated) {
    matchSubset(await a.call('export_writeup', { challenge: 'task_01', event: 'SymlinkEvent' }), {
      status: 'error',
      error: { code: 'INVALID_PATH' },
    });
  }
});

it('returns actionable CHALLENGE_SCOPE_REQUIRED diagnostics for unbound, unregistered, and mismatched worker scopes', async () => {
  const root = await workspace();
  await mkdir(path.join(root, 'task_01'));
  const secretToken = 'secret-scope-leak-999';
  const a = await host(
    root,
    {},
    {
      resolveWorkspaceAssignment: async ({ agentSessionId }) => {
        switch (String(agentSessionId)) {
          case 'main':
            return { role: 'main' };
          case 'unbound':
            return { role: 'worker' };
          case 'unregistered':
            return { role: 'worker', workSubpath: 'firmware_01' };
          case 'worker':
            return { role: 'worker', workSubpath: 'task_01' };
          default:
            return { role: 'worker', workSubpath: 'task_01' };
        }
      },
    },
  );
  a.secrets.push(secretToken);

  // 1. Worker without workSubpath: ledger and board tools return clear missing-scope guidance
  for (const [tool, input] of [
    ['record_fact', { category: 'asset', confidence: 'verified', summary: 'Found bin', evidence: 'fw.bin' }],
    ['record_hypothesis', { title: 'SquashFS root', transition: 'Extract image', status: 'open' }],
    ['query_ledger', {}],
    ['board_status', {}],
    ['board_update', { challengeId: 'task_01', status: 'running' }],
  ]) {
    const res = await a.call(tool, input, 'unbound');
    matchSubset(res, { status: 'error', error: { code: 'CHALLENGE_SCOPE_REQUIRED' } });
    assert.ok(
      !res.error.message.includes('Unable to access the requested challenge ledger'),
      `${tool} must not swallow domain error message`,
    );
    assert.match(res.error.message, /no bound workSubpath/i);
    assert.match(res.error.message, /Do not retry/i);
    assert.match(res.error.message, /ctf_board_register/);
  }

  // 2a. Worker with workSubpath before any challenge is registered on the board
  const emptyBoardRes = await a.call('query_ledger', {}, 'unregistered');
  matchSubset(emptyBoardRes, { status: 'error', error: { code: 'CHALLENGE_SCOPE_REQUIRED' } });
  assert.match(emptyBoardRes.error.message, /no registered challenges yet/i);
  assert.match(emptyBoardRes.error.message, /workSubpath="firmware_01"/);
  assert.match(emptyBoardRes.error.message, /Do not retry/i);

  // 2b. Register task_01, then verify unregistered workSubpath does not leak unrelated challenge IDs
  payload(await a.call('scan_workspace'));
  const nonMatchingRes = await a.call(
    'record_fact',
    { category: 'target', confidence: 'verified', summary: 'ELF', evidence: 'file out' },
    'unregistered',
  );
  matchSubset(nonMatchingRes, { status: 'error', error: { code: 'CHALLENGE_SCOPE_REQUIRED' } });
  assert.match(nonMatchingRes.error.message, /no registered challenge on the board matches worker workSubpath="firmware_01"/i);
  assert.ok(!nonMatchingRes.error.message.includes('task_01'), 'must not leak unrelated challenge IDs');
  assert.match(nonMatchingRes.error.message, /Do not retry/i);

  // 3. Bound worker passing wrong challengeId gets exact bound challengeId guidance
  const mismatchFact = await a.call(
    'record_fact',
    { challengeId: 'task_02', category: 'target', confidence: 'verified', summary: 'Check', evidence: 'ok' },
    'worker',
  );
  matchSubset(mismatchFact, { status: 'error', error: { code: 'CHALLENGE_SCOPE_REQUIRED' } });
  assert.match(mismatchFact.error.message, /bound to challengeId="task_01"/);
  assert.match(mismatchFact.error.message, /workSubpath="task_01"/);
  assert.match(mismatchFact.error.message, /Omit challengeId or pass challengeId="task_01"/);

  // 4. Coordinator omitting challengeId preserves INVALID_INPUT message in ledger wrapper
  const mainMissingId = await a.call('query_ledger', {}, 'main');
  matchSubset(mainMissingId, { status: 'error', error: { code: 'INVALID_INPUT' } });
  assert.equal(mainMissingId.error.message, 'Provide the challengeId for this ledger operation.');

  // 5. Registered secret inside invalid challengeId is redacted in CHALLENGE_SCOPE_REQUIRED message
  const secretMismatch = await a.call('query_ledger', { challengeId: `bad-${secretToken}` }, 'worker');
  matchSubset(secretMismatch, { status: 'error', error: { code: 'CHALLENGE_SCOPE_REQUIRED' } });
  assert.ok(!secretMismatch.error.message.includes(secretToken));
  assert.ok(secretMismatch.error.message.includes('[REDACTED]'));
});

it('ctf_kernel_bootstrap materializes kenv.py with role/symlink guards and drives the minimalist kernel workflow', async () => {
  const root = await workspace();
  const chalDir = path.join(root, 'kchal_01');
  await mkdir(chalDir, { recursive: true });
  await writeFile(path.join(chalDir, 'README.md'), 'Minimal kernel challenge', 'utf8');

  const a = await host(
    root,
    {},
    {
      resolveWorkspaceAssignment: async ({ agentSessionId }) =>
        agentSessionId === 'main'
          ? { role: 'main' }
          : { role: 'worker', workSubpath: 'kchal_01' },
    },
  );
  payload(await a.call('scan_workspace'));

  // 1. Coordinator role requires challengeId, writes kenv.py pre-dispatch without containerInstall
  matchSubset(await a.call('kernel_bootstrap', {}, 'main'), {
    status: 'error',
    error: { code: 'INVALID_INPUT' },
  });
  const mainBoot = payload(await a.call('kernel_bootstrap', { challengeId: 'kchal_01' }, 'main'));
  assert.equal(mainBoot.written, true);
  assert.equal(mainBoot.containerInstall, undefined);
  await rm(path.join(chalDir, 'kenv.py'));

  // 2. Symlink at target path is rejected
  await writeFile(path.join(root, 'outside.py'), '# outside\n', 'utf8');
  await symlink(path.join(root, 'outside.py'), path.join(chalDir, 'kenv.py'));
  matchSubset(await a.call('kernel_bootstrap', {}, 'worker'), {
    status: 'error',
    error: { code: 'INVALID_PATH' },
  });
  await rm(path.join(chalDir, 'kenv.py'));

  // 3. Worker materializes kenv.py + receives containerInstall one-liner; second call is idempotent unless overwrite=true
  const first = payload(await a.call('kernel_bootstrap', {}, 'worker'));
  assert.equal(first.written, true);
  assert.equal(first.alreadyExists, false);
  assert.equal(first.path, 'kenv.py');
  assert.ok(first.bytes > 1000);
  assert.ok(typeof first.containerInstall === 'string' && first.containerInstall.includes('base64'));

  const second = payload(await a.call('kernel_bootstrap', {}, 'worker'));
  assert.equal(second.written, false);
  assert.equal(second.alreadyExists, true);
  assert.ok(typeof second.containerInstall === 'string');

  const overwritten = payload(await a.call('kernel_bootstrap', { overwrite: true }, 'worker'));
  assert.equal(overwritten.written, true);

  // 4. External Saturn 0.1.3+ sessionDir outside workspaceRoot works cleanly for board, ledger, and kernel_bootstrap
  const externalSessionBase = await workspace();
  const extSessionDir = path.join(externalSessionBase, 'sessions', 'sess-ext-1');
  const extHost = await host(
    root,
    {},
    {
      resolveSessionPaths: () => ({
        sessionDir: extSessionDir,
        assetsDir: path.join(extSessionDir, 'assets'),
        pluginDataDir: path.join(extSessionDir, 'plugins', 'ctf'),
      }),
      resolveWorkspaceAssignment: async ({ agentSessionId }) =>
        agentSessionId === 'main'
          ? { role: 'main' }
          : { role: 'worker', workSubpath: 'kchal_01' },
    },
  );
  const extScan = payload(await extHost.call('scan_workspace', {}, 'main', 'sess-ext-1'));
  assert.equal(extScan.challenges[0].id, 'kchal_01');
  const extFact = payload(
    await extHost.call(
      'record_fact',
      { category: 'target', confidence: 'verified', summary: 'Kernel ext4', evidence: 'file rootfs.img' },
      'worker',
      'sess-ext-1',
    ),
  );
  assert.equal(extFact.category, 'target');
  const extBoot = payload(await extHost.call('kernel_bootstrap', { challengeId: 'kchal_01' }, 'main', 'sess-ext-1'));
  assert.equal(extBoot.path, 'kenv.py');

  // 5. End-to-end kenv.py workflow (containerInstall, init+config, pack, run, gdb-cmd, chunk, clean) when python3 is available
  const hasPython = await execFileAsync('python3', ['--version'])
    .then(() => true)
    .catch(() => false);
  if (!hasPython) return;

  // Verify containerInstall materializes kenv.py inside a separate empty directory
  const isolatedDir = await workspace();
  await execFileAsync('sh', ['-c', first.containerInstall], { cwd: isolatedDir });
  await access(path.join(isolatedDir, 'kenv.py'));

  // Prepare synthetic kernel challenge assets: bzImage (gzipped ELF), rootfs.cpio.gz, config, run.sh
  const fakeElf = Buffer.concat([Buffer.from('\x7fELF'), Buffer.alloc(64, 0x90)]);
  const fakeBzImage = Buffer.concat([Buffer.alloc(32, 0), gzipSync(fakeElf)]);
  await writeFile(path.join(chalDir, 'bzImage'), fakeBzImage);
  await writeFile(
    path.join(chalDir, 'config'),
    [
      'CONFIG_STATIC_USERMODEHELPER=y',
      'CONFIG_STATIC_USERMODEHELPER_PATH=""',
      'CONFIG_RANDOMIZE_BASE=y',
      'CONFIG_SLAB_FREELIST_HARDENED=y',
      'CONFIG_IO_URING=y',
      '# CONFIG_KASAN is not set',
      '',
    ].join('\n'),
    'utf8',
  );
  await writeFile(
    path.join(chalDir, 'run.sh'),
    [
      '#!/bin/sh',
      'qemu-system-x86_64 \\',
      '  -enable-kvm \\',
      '  -m 64M \\',
      '  -cpu host,+smep,+smap \\',
      '  -kernel bzImage \\',
      '  -initrd rootfs.cpio.gz \\',
      '  -nographic \\',
      '  -append "console=ttyS0 oops=panic panic=1 kaslr quiet"',
      '',
    ].join('\n'),
    'utf8',
  );

  // Build a valid newc cpio.gz containing /init and /vuln.ko using python3
  const buildRootfsScript = `
import gzip, os, stat, sys
from pathlib import Path
src = Path(sys.argv[1])
out = Path(sys.argv[2])
def entry(name, mode, data, ino):
    nb = name.encode() + b'\\x00'
    hdr = f"070701{ino:08x}{mode:08x}{0:08x}{0:08x}{1:08x}{0:08x}{len(data):08x}{0:08x}{0:08x}{0:08x}{0:08x}{len(nb):08x}{0:08x}".encode()
    b = hdr + nb
    b += b'\\x00' * ((-len(b)) & 3)
    b += data
    b += b'\\x00' * ((-len(data)) & 3)
    return b
init_sh = b"""#!/bin/sh
mount -t proc proc /proc
insmod /vuln.ko
echo 1 > /proc/sys/kernel/kptr_restrict
setsid /bin/cttyhack setuidgid 1000 /bin/sh
"""
blob = b"".join([
    entry(".", stat.S_IFDIR | 0o755, b"", 1),
    entry("init", stat.S_IFREG | 0o755, init_sh, 2),
    entry("vuln.ko", stat.S_IFREG | 0o644, b"\\x7fELFMOD", 3),
    entry("TRAILER!!!", 0, b"", 4),
])
out.write_bytes(gzip.compress(blob))
`;
  await execFileAsync('python3', ['-c', buildRootfsScript, chalDir, path.join(chalDir, 'rootfs.cpio.gz')]);

  const initOut = await execFileAsync('python3', ['kenv.py', 'init', '--extract-vmlinux'], { cwd: chalDir });
  const initState = JSON.parse(initOut.stdout);
  assert.equal(initState.arch, 'x86_64');
  assert.equal(initState.kernel, 'bzImage');
  assert.equal(initState.rootfs, 'rootfs.cpio.gz');
  assert.equal(initState.rootfs_kind, 'cpio');
  assert.equal(initState.run_script, 'run.sh');
  assert.deepEqual(initState.rootfs_modules, ['vuln.ko']);
  assert.equal(initState.mitigations.kaslr, true);
  assert.equal(initState.mitigations.smep, true);
  assert.equal(initState.mitigations.smap, true);
  assert.equal(initState.kernel_config.usermodehelper_disabled, true);
  assert.equal(initState.kernel_config.flags.CONFIG_IO_URING, true);
  assert.equal(initState.kernel_config.flags.CONFIG_KASAN, false);
  assert.equal(initState.vmlinux.extracted, true);

  const startSh = await readFile(path.join(chalDir, 'start.sh'), 'utf8');
  assert.ok(startSh.includes('-r /dev/kvm'), 'start.sh must probe /dev/kvm dynamically');
  assert.ok(startSh.includes('rootfs.debug.cpio'));
  assert.ok(startSh.includes('nokaslr'));
  assert.ok(startSh.includes('qemu64,+smep,+smap'), 'host CPU must downgrade to qemu64 for TCG');

  const initDebug = await readFile(path.join(chalDir, 'init.debug'), 'utf8');
  assert.ok(initDebug.startsWith('#!/bin/sh\n'), 'init.debug must preserve shebang');
  assert.ok(initDebug.includes('insmod /vuln.ko'));
  assert.ok(initDebug.includes('/sys/module/vuln/sections'));

  // Pack (compile if compiler exists, else skip-compile) and verify real-mode init switch
  const packArgs = initState.compiler ? ['kenv.py', 'pack'] : ['kenv.py', 'pack', '--skip-compile'];
  const packOut = await execFileAsync('python3', packArgs, { cwd: chalDir });
  const packResult = JSON.parse(packOut.stdout);
  assert.equal(packResult.rootfs, 'rootfs.debug.cpio');
  assert.ok(packResult.rootfs_size > 0);
  if (initState.compiler) {
    assert.equal(packResult.compiled.gzip, 'exp.gz');
    assert.ok(packResult.compiled.gzip_size > 0);
  }

  await execFileAsync('python3', ['kenv.py', 'pack', '--skip-compile', '--mode', 'real'], { cwd: chalDir });
  const restoredInit = await readFile(path.join(chalDir, 'rootfs_debug', 'init'), 'utf8');
  assert.ok(restoredInit.includes('setuidgid 1000'));

  // PTY runner test against a mock guest shell script
  await writeFile(
    path.join(chalDir, 'mock_qemu.sh'),
    '#!/bin/sh\nprintf "\\033[32mBoot ok\\033[0m\\n~ $ "\nread -r line\nsh -c "$line"\n',
    'utf8',
  );
  const runOut = await execFileAsync(
    'python3',
    ['kenv.py', 'run', '--script', 'mock_qemu.sh', '--cmd', 'echo KENV_PTY_OK', '--timeout', '10'],
    { cwd: chalDir },
  );
  const runRes = JSON.parse(runOut.stdout);
  assert.equal(runRes.booted, true);
  assert.equal(runRes.timed_out, false);
  assert.ok(runRes.output_tail.includes('KENV_PTY_OK'));
  assert.ok(!runRes.output_tail.includes('\x1b['), 'ANSI escape sequences should be stripped');

  // gdb-cmd from sections dump
  const secFile = path.join(chalDir, 'sections.txt');
  await writeFile(
    secFile,
    '/sys/module/vuln/sections/.text:0xffffffffc0000000\n/sys/module/vuln/sections/.data:0xffffffffc0002000\n',
    'utf8',
  );
  const gdbOut = await execFileAsync(
    'python3',
    ['kenv.py', 'gdb-cmd', 'vuln.ko', '--sections-file', secFile],
    { cwd: chalDir },
  );
  const gdbRes = JSON.parse(gdbOut.stdout);
  assert.equal(gdbRes.gdb_ex, 'add-symbol-file vuln.ko 0xffffffffc0000000 -s .data 0xffffffffc0002000');

  // chunk upload helper
  const chunkTarget = initState.compiler ? 'exp.gz' : 'rootfs.cpio.gz';
  const chunkOut = await execFileAsync('python3', ['kenv.py', 'chunk', chunkTarget, '--json'], { cwd: chalDir });
  const chunkRes = JSON.parse(chunkOut.stdout);
  assert.equal(chunkRes.gzip, true);
  assert.ok(chunkRes.chunk_count >= 1);
  assert.ok(chunkRes.commands.at(-1).includes('gzip -d'));

  // clean removes temp files while keeping original assets and exp.c
  const cleanOut = await execFileAsync('python3', ['kenv.py', 'clean'], { cwd: chalDir });
  const cleanRes = JSON.parse(cleanOut.stdout);
  assert.ok(cleanRes.removed.includes('rootfs_debug'));
  assert.ok(cleanRes.removed.includes('rootfs.debug.cpio'));
  assert.ok(cleanRes.removed.includes('vmlinux'));
  await access(path.join(chalDir, 'run.sh'));
  await access(path.join(chalDir, 'rootfs.cpio.gz'));
  await access(path.join(chalDir, 'exp.c'));
});
