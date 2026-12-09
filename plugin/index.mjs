import { createHash } from 'node:crypto';
import { access, chmod, readdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';
import { createLedgerController } from './src/ledger.mjs';
import {
  atomicWrite,
  checkedDirectory,
  checkFile,
  createBoard,
  fail,
  safeSegment,
  scanWorkspace,
  STATUSES,
} from './src/board.mjs';
import {
  createInstanceLeaseManager,
  isContainerAlreadyGoneError,
  platformAdapter,
  resolveRemoteChallengeId,
  syncPlatform,
} from './src/platform/index.mjs';
import { createBoardService } from './src/server.mjs';
import {
  DEFAULT_WIKI_RAW_DIR,
  normalizeChallengeLookup,
  normalizeWikiRawDir,
  renderWriteupMarkdown,
  resolveContainedOutputPath,
  resolveEventSegment,
} from './src/writeup.mjs';

const source = { kind: 'plugin', sourceId: 'ctf' };
const string = { type: 'string', minLength: 1, maxLength: 4096 };
const count = { type: 'integer', minimum: 0, maximum: Number.MAX_SAFE_INTEGER };
const strings = { type: 'array', maxItems: 128, uniqueItems: true, items: string };
const challengeId = { ...string, maxLength: 180 };
const date = { ...string, maxLength: 64 };
const schema = (properties, required = []) => ({
  type: 'object',
  additionalProperties: false,
  properties,
  required,
});
const mainScope = { scope: { kind: 'role', roles: ['main'] } };
const good = (data, effect = 'none') => ({
  effect,
  outcome: { status: 'success', content: [{ type: 'text', text: JSON.stringify(data) }], data },
});
const bad = (error) => ({
  effect: 'none',
  outcome: {
    status: 'error',
    error: {
      code: typeof error.code === 'string' ? error.code : 'CTF_OPERATION_FAILED',
      message: error.message,
      retryable: false,
    },
  },
});

export function settingsFor(input = {}) {
  const values = {
    maxActiveChallenges: input.max_active_challenges ?? 3,
    maxHelpersPerChallenge: input.max_helpers_per_challenge ?? 2,
    boardPort: input.board_port ?? 0,
    submitMinIntervalMs: input.submit_min_interval_ms ?? 5_000,
    maxRemoteInstances: input.max_remote_instances ?? 1,
    instanceCooldownMs: input.instance_cooldown_ms ?? 30_000,
    coordinatorPollIntervalMs: input.coordinator_poll_interval_ms ?? 600_000,
  };
  for (const [key, value] of Object.entries(values)) {
    const allowingZero =
      key === 'boardPort' ||
      key === 'maxHelpersPerChallenge' ||
      key === 'submitMinIntervalMs' ||
      key === 'instanceCooldownMs' ||
      key === 'coordinatorPollIntervalMs';
    if (
      !Number.isSafeInteger(value) ||
      value < (allowingZero ? 0 : 1) ||
      (key === 'boardPort' && value > 65535) ||
      (key === 'maxRemoteInstances' && value > 16)
    )
      throw new Error(`Invalid ctf@1 setting: ${key}`);
  }
  const rawPerChallengeWall = input.per_challenge_wall_time_ms;
  let perChallengeWallTimeMs;
  if (
    rawPerChallengeWall !== undefined &&
    rawPerChallengeWall !== null &&
    rawPerChallengeWall !== 'unlimited' &&
    rawPerChallengeWall !== 0
  ) {
    if (!Number.isSafeInteger(rawPerChallengeWall) || rawPerChallengeWall < 1) {
      throw new Error('Invalid ctf@1 setting: perChallengeWallTimeMs');
    }
    perChallengeWallTimeMs = rawPerChallengeWall;
  }
  const autoSubmit = input.auto_submit ?? false;
  if (typeof autoSubmit !== 'boolean') throw new Error('Invalid ctf@1 setting: auto_submit');
  const autoStopOnSolve = input.auto_stop_on_solve ?? true;
  if (typeof autoStopOnSolve !== 'boolean') throw new Error('Invalid ctf@1 setting: auto_stop_on_solve');
  let boardToken;
  if (input.board_token !== undefined) {
    if (
      typeof input.board_token !== 'string' ||
      !input.board_token ||
      /[\0\r\n;\s]/u.test(input.board_token)
    ) {
      throw new Error('Invalid ctf@1 setting: board_token');
    }
    boardToken = input.board_token;
  }
  let boardPublicHost;
  if (input.board_public_host !== undefined) {
    if (
      typeof input.board_public_host !== 'string' ||
      !input.board_public_host.trim() ||
      /[\0\r\n\s/?#@]/u.test(input.board_public_host.trim())
    ) {
      throw new Error('Invalid ctf@1 setting: board_public_host');
    }
    const candidate = input.board_public_host.trim();
    let parsed;
    try {
      parsed = new URL(`http://${candidate}`);
    } catch {
      throw new Error('Invalid ctf@1 setting: board_public_host');
    }
    if (
      !parsed.host ||
      parsed.host.toLowerCase() !== candidate.toLowerCase() ||
      parsed.pathname !== '/' ||
      parsed.username ||
      parsed.password
    ) {
      throw new Error('Invalid ctf@1 setting: board_public_host');
    }
    boardPublicHost = parsed.host.toLowerCase();
  }
  const rawWikiDir = input.wiki_raw_dir ?? DEFAULT_WIKI_RAW_DIR;
  let wikiRawDir;
  try {
    wikiRawDir = normalizeWikiRawDir(rawWikiDir).normalized;
  } catch (error) {
    throw new Error(`Invalid ctf@1 setting: wiki_raw_dir (${error.message})`);
  }
  return {
    ...values,
    ...(perChallengeWallTimeMs !== undefined ? { perChallengeWallTimeMs } : {}),
    autoSubmit,
    autoStopOnSolve,
    wikiRawDir,
    ...(boardToken ? { boardToken } : {}),
    ...(boardPublicHost ? { boardPublicHost } : {}),
  };
}

function normalizeMetadata(patch) {
  for (const key of ['startTime', 'endTime']) {
    if (patch[key] === undefined) continue;
    if (
      !/^\d{4}-\d{2}-\d{2}T.*(?:Z|[+-]\d{2}:\d{2})$/iu.test(patch[key]) ||
      !Number.isFinite(Date.parse(patch[key]))
    )
      throw fail('INVALID_INPUT', 'Board times must use ISO 8601 with a timezone.');
    patch[key] = new Date(patch[key]).toISOString();
  }
  return patch;
}

function normalizeCategorySet(categories) {
  if (!Array.isArray(categories) || categories.length === 0) return undefined;
  const set = new Set(categories.map((cat) => String(cat).trim().toLowerCase()).filter(Boolean));
  return set.size > 0 ? set : undefined;
}

function matchesScopeFilters(item, categorySet, idSet) {
  const catOk =
    !categorySet ||
    [item.category, ...(Array.isArray(item.tags) ? item.tags : [])].some(
      (value) => typeof value === 'string' && value.trim() && categorySet.has(value.trim().toLowerCase()),
    );
  const idOk =
    !idSet || idSet.has(item.id) || (item.remoteId !== undefined && idSet.has(String(item.remoteId)));
  return catOk && idOk;
}

export default {
  id: 'ctf',
  version: '0.3.0',
  kind: 'saturn-registrar',
  apiVersion: 1,
  sdkVersion: '0.1.3-dev.2',
  async setup(api, config = {}) {
    const { boardToken, boardPublicHost, ...boardSettings } = settingsFor(config);
    if (boardToken) api.registerSecret?.(boardToken);
    const redact = api.redactValue ?? ((value) => value);
    const settings = boardSettings;
    const sessions = new Map();
    const pendingSessions = new Map();
    const leasePools = new Map();
    const sessionPlatformQueues = new Map();
    const leasePoolQueues = new Map();
    let lastActiveSessionId;

    const ledgerSanitizeRecord = (record) => {
      const entries = Object.entries(record).map(([key, value]) =>
        ['summary', 'evidence', 'title', 'authorRole', 'outcome', 'transition'].includes(key)
          ? [key, redact(value)]
          : [key, value],
      );
      return Object.fromEntries(entries);
    };

    function normalizeSessionId(raw) {
      if (typeof raw !== 'string') return 'default';
      const trimmed = raw.trim();
      return trimmed && trimmed !== 'legacy' ? trimmed : 'default';
    }

    function createSessionBoard(sessionId) {
      if (sessionId !== 'default' && api.resolveSessionPaths) {
        const paths = api.resolveSessionPaths(sessionId);
        return createBoard(api.workspaceRoot, boardSettings, redact, {
          sessionDir: paths.sessionDir,
          stateDir: paths.pluginDataDir,
          assetsRoot: paths.assetsDir,
        });
      }
      return createBoard(api.workspaceRoot, boardSettings, redact);
    }

    async function getSession(rawSessionId) {
      const sessionId = normalizeSessionId(rawSessionId);
      if (sessionId !== 'default') lastActiveSessionId = sessionId;
      const existing = sessions.get(sessionId);
      if (existing) return existing;
      const pending = pendingSessions.get(sessionId);
      if (pending) return pending;

      const task = (async () => {
        const board = await createSessionBoard(sessionId);
        const ledger = createLedgerController({
          workspaceRoot: board.root,
          logger: api.logger,
          ledgerDir: path.join(path.dirname(board.filename), 'ledgers'),
          filenameFor: (id) => `${id}.jsonl`,
          keyFor: safeSegment,
          sanitizeRecord: ledgerSanitizeRecord,
        });
        const ledgerHandlers = new Map();
        ledger.register({
          registerTool(definition, handler) {
            ledgerHandlers.set(definition.name, handler);
          },
          registerContextProvider() {},
        });
        const scope = {
          sessionId,
          board,
          ledger,
          ledgerHandlers,
          connection: undefined,
          wrongAnswers: new Map(),
          lastSubmitAt: undefined,
        };
        sessions.set(sessionId, scope);
        return scope;
      })().finally(() => {
        pendingSessions.delete(sessionId);
      });
      pendingSessions.set(sessionId, task);
      return task;
    }

    function leasePoolKey(input) {
      const auth = input.auth ?? {};
      const secretPart = auth.token || auth.cookie || `${auth.username ?? ''}:${auth.password ?? ''}`;
      return createHash('sha256')
        .update(`${input.platform}|${input.baseUrl}|${secretPart}`, 'utf8')
        .digest('hex')
        .slice(0, 16);
    }

    function leasePoolFor(input) {
      const fingerprint = leasePoolKey(input);
      let pool = leasePools.get(fingerprint);
      if (!pool) {
        pool = createInstanceLeaseManager({
          maxRemoteInstances: settings.maxRemoteInstances,
          instanceCooldownMs: settings.instanceCooldownMs,
        });
        leasePools.set(fingerprint, pool);
      }
      return pool;
    }

    function runQueued(queues, key, operation, signal) {
      if (signal?.aborted) {
        return Promise.reject(
          signal.reason instanceof Error
            ? signal.reason
            : Object.assign(new Error('Aborted'), { name: 'AbortError' }),
        );
      }
      const previous = queues.get(key) ?? Promise.resolve();
      const next = previous.then(() => {
        if (signal?.aborted) {
          throw signal.reason instanceof Error
            ? signal.reason
            : Object.assign(new Error('Aborted'), { name: 'AbortError' });
        }
        return operation();
      });
      const tail = next.then(
        () => undefined,
        () => undefined,
      );
      queues.set(key, tail);
      tail.finally(() => {
        if (queues.get(key) === tail) queues.delete(key);
      });
      return next;
    }

    async function prepareLedger(session, id) {
      await session.board.ledgerDirectory();
      await checkFile(session.ledger.ledgerPathFor(id));
    }

    async function readLedger(sessionId, id) {
      const session = await getSession(sessionId);
      await prepareLedger(session, id);
      const state = await session.ledger.loadState(id);
      return redact({ facts: [...state.facts.values()], hypotheses: [...state.hypotheses.values()] });
    }

    async function discoverDiskSessionIds() {
      const found = new Set(sessions.keys());
      const sessionsDir = path.join(api.workspaceRoot, '.saturn', 'sessions');
      try {
        for (const entry of await readdir(sessionsDir, { withFileTypes: true })) {
          if (!entry.isDirectory()) continue;
          const boardPath = path.join(sessionsDir, entry.name, 'plugins', 'ctf', 'board.json');
          if (
            await access(boardPath)
              .then(() => true)
              .catch(() => false)
          ) {
            found.add(entry.name);
          }
        }
      } catch {
        // No session directory yet.
      }
      const legacyBoardPath = path.join(api.workspaceRoot, '.saturn', 'plugins', 'ctf', 'board.json');
      if (
        await access(legacyBoardPath)
          .then(() => true)
          .catch(() => false)
      ) {
        found.add('default');
      }
      if (found.size === 0) found.add('default');
      return [...found];
    }

    const boardProvider = {
      getDefaultSessionId: () =>
        lastActiveSessionId ?? [...sessions.keys()].find((id) => id !== 'default') ?? 'default',
      listSessions: async () => {
        const ids = await discoverDiskSessionIds();
        const summaries = [];
        for (const id of ids) {
          try {
            const scope = await getSession(id);
            const snap = await scope.board.snapshot();
            const total = snap.challenges.length;
            const solved = snap.challenges.filter((c) => c.status === 'solved').length;
            const running = snap.challenges.filter((c) => c.status === 'running').length;
            if (total === 0 && id === 'default' && ids.length > 1) continue;
            summaries.push({
              id,
              title: snap.metadata?.title ?? 'Saturn',
              revision: snap.revision,
              total,
              solved,
              running,
            });
          } catch {
            // Skip unreadable session boards.
          }
        }
        return summaries;
      },
      getBoard: async (requestedSessionId) => {
        let targetId = requestedSessionId ? normalizeSessionId(requestedSessionId) : undefined;
        if (!targetId) {
          const all = await boardProvider.listSessions();
          targetId =
            lastActiveSessionId ?? all.find((entry) => entry.id !== 'default')?.id ?? all[0]?.id ?? 'default';
        }
        const scope = await getSession(targetId);
        return { sessionId: scope.sessionId, board: scope.board };
      },
      readLedger: (sessionId, id) => readLedger(sessionId, id),
      watchRoot: async () => api.workspaceRoot,
    };

    const service = createBoardService(boardProvider, settings.boardPort, undefined, api.logger, {
      ...(boardToken ? { boardToken } : {}),
      ...(boardPublicHost ? { boardPublicHost } : {}),
    });

    async function ensureBoardStarted({ failOnError = false } = {}) {
      try {
        const url = await service.start();
        api.reportStatus?.({ boardUrl: url });
        return url;
      } catch (error) {
        if (failOnError) throw error;
        api.logger.error(
          {
            code: 'CTF_BOARD_START_FAILED',
            message: redact(error instanceof Error && error.message ? error.message : 'Board start failed.'),
          },
          'Could not start the CTF board WebUI service',
        );
        return undefined;
      }
    }

    async function accessible(session, input, context, assignment) {
      const snapshot = await session.board.snapshot();
      assignment ??= await api.resolveWorkspaceAssignment?.(context);
      if (assignment?.role === 'main') {
        if (!input) return snapshot.challenges;
        safeSegment(input);
        const item = snapshot.challenges.find(({ id }) => id === input);
        if (item) return [item];
        throw fail('CHALLENGE_NOT_FOUND', 'Unknown challenge.');
      }
      const workSubpath = assignment?.workSubpath?.trim().replaceAll('\\', '/').replace(/\/+$/, '');
      if (!workSubpath) {
        throw fail(
          'CHALLENGE_SCOPE_REQUIRED',
          'Missing challenge scope: this worker has no bound workSubpath. Do not retry ledger or board calls; report findings directly or notify main to register the challenge (ctf_scan_workspace, ctf_platform_sync, or ctf_board_register) and spawn the worker with a matching workSubpath.',
        );
      }
      const assigned = snapshot.challenges.find(
        (item) => workSubpath === item.workSubpath || workSubpath.startsWith(item.workSubpath + '/'),
      );
      if (!assigned) {
        if (snapshot.challenges.length === 0) {
          throw fail(
            'CHALLENGE_SCOPE_REQUIRED',
            `Unregistered challenge scope: the board has no registered challenges yet (worker workSubpath="${workSubpath}"). Do not retry ledger or board calls; notify main to run ctf_scan_workspace, ctf_platform_sync, or ctf_board_register for "${workSubpath}" before dispatching, or continue analysis and report findings directly.`,
          );
        }
        throw fail(
          'CHALLENGE_SCOPE_REQUIRED',
          `Unregistered challenge scope: no registered challenge on the board matches worker workSubpath="${workSubpath}". Do not retry ledger or board calls; notify main to register "${workSubpath}" via ctf_board_register / ctf_scan_workspace or re-dispatch with a registered workSubpath.`,
        );
      }
      if (input !== undefined && assigned.id !== input) {
        throw fail(
          'CHALLENGE_SCOPE_REQUIRED',
          `Challenge scope mismatch: this worker is bound to challengeId="${assigned.id}" (workSubpath="${assigned.workSubpath}"), not "${input}". Omit challengeId or pass challengeId="${assigned.id}" instead of retrying with "${input}".`,
        );
      }
      return [assigned];
    }

    function invoke(handler, effect) {
      return {
        async invoke(input, context) {
          try {
            const session = await getSession(context?.sessionId);
            const data = redact(await handler(input, context, session));
            const resolvedEffect =
              typeof effect === 'function' ? effect(data) : effect === 'read' ? 'none' : 'applied';
            return good(data, resolvedEffect);
          } catch (error) {
            if (typeof error.code !== 'string' || /^[A-Z0-9_]+$/u.test(error.code) === false)
              return bad(fail('CTF_OPERATION_FAILED', 'The operation failed.'));
            return bad(fail(error.code, redact(error.message)));
          }
        },
      };
    }

    function register(name, description, inputSchema, effects, handler, options) {
      api.registerTool(
        {
          name,
          description,
          inputSchema,
          effects: effects === 'read' ? 'read' : 'non_idempotent_write',
          source,
          version: '1',
          supportsIdempotencyKey: false,
          supportsReconcile: false,
          concurrency: 'serial_per_run',
          timeoutMs: name.startsWith('ctf_platform_') ? 120_000 : 10_000,
        },
        invoke(handler, effects),
        options,
      );
    }

    // Reuse the ledger's validation, ID allocation, append order, and query semantics per session.
    const schemaLedger = createLedgerController({
      workspaceRoot: api.workspaceRoot,
      logger: api.logger,
      filenameFor: (id) => `${id}.jsonl`,
      keyFor: safeSegment,
    });
    schemaLedger.register({
      registerTool(definition) {
        const name = definition.name.replace(/^security_/, 'ctf_');
        api.registerTool(
          {
            ...definition,
            name,
            source,
            description: definition.description
              .replaceAll('current Run', 'selected challenge')
              .replaceAll('security_query_ledger', 'ctf_query_ledger'),
            inputSchema: {
              ...definition.inputSchema,
              properties: { ...definition.inputSchema.properties, challengeId },
            },
            effects: definition.effects === 'read' ? 'read' : 'non_idempotent_write',
            supportsIdempotencyKey: false,
          },
          {
            async invoke(input, context) {
              try {
                const session = await getSession(context?.sessionId);
                const { challengeId: requested, ...fields } = input;
                const assignment = await api.resolveWorkspaceAssignment?.(context);
                if (!requested && assignment?.role === 'main')
                  throw fail('INVALID_INPUT', 'Provide the challengeId for this ledger operation.');
                const [{ id }] = await accessible(session, requested, context, assignment);
                await prepareLedger(session, id);
                const handler = session.ledgerHandlers.get(definition.name);
                const value = await handler.invoke(fields, {
                  ...context,
                  runId: id,
                  checkpointSourceRunId: undefined,
                });
                if (value.effect === 'applied') void service.publish(session.sessionId);
                return redact(value);
              } catch (error) {
                if (
                  error?.ctfDomainError === true &&
                  typeof error.code === 'string' &&
                  /^[A-Z0-9_]+$/u.test(error.code)
                ) {
                  return bad(fail(error.code, redact(error.message)));
                }
                return bad(
                  fail(
                    typeof error?.code === 'string' && /^[A-Z0-9_]+$/u.test(error.code)
                      ? error.code
                      : 'CTF_LEDGER_FAILED',
                    'Unable to access the requested challenge ledger.',
                  ),
                );
              }
            },
          },
        );
      },
      registerContextProvider() {},
    });

    register(
      'ctf_scan_workspace',
      'Index challenge directories, descriptions, and attached files.',
      schema({}),
      'write',
      async (_input, _context, session) => {
        const url = await ensureBoardStarted();
        const scanRoot = session.board.assetsRoot ?? session.board.root;
        const snapshot = await session.board.merge(await scanWorkspace(scanRoot, api.workspaceRoot));
        void service.publish(session.sessionId);
        return { ...snapshot, ...(url ? { url } : {}) };
      },
      mainScope,
    );
    register(
      'ctf_board_init',
      'Set event metadata and open the local task board.',
      schema(
        {
          title: string,
          subtitle: string,
          startTime: date,
          endTime: date,
          categories: strings,
          challengeIds: strings,
        },
        ['title'],
      ),
      'write',
      async (input, _context, session) => {
        const url = await ensureBoardStarted({ failOnError: true });
        const { challengeIds, ...metadataInput } = input;
        const categorySet = normalizeCategorySet(metadataInput.categories);
        const idSet =
          Array.isArray(challengeIds) && challengeIds.length > 0
            ? new Set(challengeIds.map((id) => String(id).trim()).filter(Boolean))
            : undefined;
        const snapshot = await session.board.change((current) => {
          Object.assign(current.metadata, normalizeMetadata({ ...metadataInput }));
          if (Date.parse(current.metadata.startTime) > Date.parse(current.metadata.endTime))
            throw fail('INVALID_INPUT', 'The event cannot end before it starts.');
          if (categorySet || idSet) {
            current.challenges = current.challenges.filter((item) => {
              if (item.status === 'running' || item.status === 'solved') return true;
              return matchesScopeFilters(item, categorySet, idSet);
            });
          }
        });
        void service.publish(session.sessionId);
        return { url, board: snapshot };
      },
      mainScope,
    );
    register(
      'ctf_board_register',
      'Register external/CLI challenges onto the tracking board and ensure each workSubpath directory exists inside the workspace so spawn_team and per-challenge ledgers work without ctf_platform_sync.',
      schema(
        {
          challenges: {
            type: 'array',
            minItems: 1,
            maxItems: 500,
            items: schema(
              {
                id: challengeId,
                title: string,
                workSubpath: { type: 'string', minLength: 1, maxLength: 512 },
                category: string,
                points: count,
                description: { type: 'string', minLength: 1, maxLength: 32768 },
                hasContainer: { type: 'boolean' },
                status: {
                  type: 'string',
                  enum: STATUSES,
                  description: 'Initial challenge status. Allowed values: queued, running, solved, blocked.',
                },
              },
              ['id', 'title', 'workSubpath'],
            ),
          },
        },
        ['challenges'],
      ),
      'write',
      async (input, _context, session) => {
        const items = [];
        const seen = new Set();
        const dirRoot = session.board.root;
        for (const raw of input.challenges) {
          const id = safeSegment(String(raw.id ?? '').trim());
          if (seen.has(id)) throw fail('INVALID_INPUT', `Duplicate challenge id: ${id}`);
          seen.add(id);
          const title = String(raw.title ?? '').trim();
          if (!title) throw fail('INVALID_INPUT', `Challenge "${id}" requires a non-empty title.`);
          const subpath = String(raw.workSubpath ?? '')
            .trim()
            .replaceAll('\\', '/')
            .replace(/\/+$/, '');
          if (
            !subpath ||
            subpath.startsWith('/') ||
            /^[a-zA-Z]:/u.test(subpath) ||
            subpath.split('/').some((seg) => seg === '.saturn' || /^\.env(?:\..*)?$/iu.test(seg))
          ) {
            throw fail('INVALID_PATH', `Invalid workSubpath for challenge "${id}".`);
          }
          const segments = subpath.split('/');
          for (const seg of segments) safeSegment(seg);
          await checkedDirectory(dirRoot, segments, true);
          items.push({
            id,
            title,
            workSubpath: subpath,
            source: 'external',
            ...(typeof raw.category === 'string' && raw.category.trim()
              ? { category: raw.category.trim() }
              : {}),
            ...(raw.points !== undefined ? { points: raw.points } : {}),
            ...(typeof raw.description === 'string' && raw.description.trim()
              ? { description: raw.description }
              : {}),
            ...(raw.hasContainer !== undefined ? { hasContainer: raw.hasContainer } : {}),
            ...(raw.status ? { status: raw.status } : {}),
          });
        }
        const url = await ensureBoardStarted();
        const snapshot = await session.board.merge(items);
        void service.publish(session.sessionId);
        return {
          ...(url ? { url } : {}),
          revision: snapshot.revision,
          registered: items.length,
          total: snapshot.challenges.length,
        };
      },
      mainScope,
    );
    register(
      'ctf_board_status',
      'Read challenge progress and available scheduling capacity.',
      schema({
        challengeId,
        category: string,
        status: {
          type: 'string',
          enum: STATUSES,
          description: 'Optional status filter. Allowed values: queued, running, solved, blocked.',
        },
        compact: { type: 'boolean' },
      }),
      'read',
      async (input, context, session) => {
        const accessibleChallenges = await accessible(session, input.challengeId, context);
        const url = await ensureBoardStarted();
        const snapshot = await session.board.snapshot();
        const running = snapshot.challenges.filter((item) => item.status === 'running').length;
        const categoryFilter =
          typeof input.category === 'string' && input.category.trim()
            ? input.category.trim().toLowerCase()
            : undefined;
        let filtered = accessibleChallenges;
        if (categoryFilter) {
          filtered = filtered.filter(
            (item) =>
              typeof item.category === 'string' && item.category.trim().toLowerCase() === categoryFilter,
          );
        }
        if (input.status) {
          filtered = filtered.filter((item) => item.status === input.status);
        }
        const challenges = (
          input.compact === true && !input.challengeId
            ? filtered.map(({ description: _description, ...rest }) => rest)
            : filtered
        ).map((item) =>
          (item.dispatchCount ?? 0) >= 2 && item.status !== 'solved'
            ? { ...item, retryBudgetWarning: true }
            : item,
        );
        const byStatus = { queued: 0, running: 0, solved: 0, blocked: 0 };
        const byCategory = {};
        for (const item of snapshot.challenges) {
          if (item.status && Object.hasOwn(byStatus, item.status)) byStatus[item.status] += 1;
          const cat =
            typeof item.category === 'string' && item.category.trim()
              ? item.category.trim()
              : 'Uncategorized';
          byCategory[cat] = (byCategory[cat] ?? 0) + 1;
        }
        return {
          ...snapshot,
          ...(url ? { url } : {}),
          summary: {
            total: snapshot.challenges.length,
            byStatus,
            byCategory,
          },
          challenges,
          availableSlots: Math.max(0, settings.maxActiveChallenges - running),
          remoteInstances: {
            max: settings.maxRemoteInstances,
            active: session.connection?.leases.list(undefined, session.sessionId) ?? [],
          },
        };
      },
    );
    register(
      'ctf_board_update',
      'Update the tracking state and recorded assignment of a challenge.',
      schema(
        {
          challengeId,
          title: string,
          status: {
            type: 'string',
            enum: STATUSES,
            description: 'Challenge board status. Allowed values: queued, running, solved, blocked.',
          },
          category: string,
          points: count,
          worker: string,
          helpers: strings,
          elapsedMs: count,
          tokens: count,
          summary: string,
          artifacts: strings,
        },
        ['challengeId'],
      ),
      'write',
      async ({ challengeId: id, ...patch }, context, session) => {
        const [challenge] = await accessible(session, id, context);
        if (patch.artifacts) {
          const normalized = [];
          const seen = new Set();
          const subpathPrefix =
            typeof challenge.workSubpath === 'string' && challenge.workSubpath.trim()
              ? `${challenge.workSubpath.trim().replaceAll('\\', '/').replace(/\/+$/, '')}/`
              : undefined;
          for (const rawFile of patch.artifacts) {
            let file = String(rawFile ?? '')
              .trim()
              .replaceAll('\\', '/');
            if (/^\/workspace(?:\/|$)/u.test(file)) {
              file = file.replace(/^\/workspace\/+/u, '');
            }
            while (file.startsWith('./')) file = file.slice(2);
            if (subpathPrefix && file.startsWith(subpathPrefix)) {
              file = file.slice(subpathPrefix.length);
            }
            while (file.startsWith('./')) file = file.slice(2);
            if (!file || file.startsWith('/')) {
              throw fail('INVALID_PATH', 'Artifact paths must be relative to the challenge directory.');
            }
            try {
              for (const segment of file.split('/')) safeSegment(segment);
            } catch {
              throw fail('INVALID_PATH', 'Artifact paths must be relative to the challenge directory.');
            }
            if (!seen.has(file)) {
              seen.add(file);
              normalized.push(file);
            }
          }
          patch.artifacts = normalized;
        }
        await ensureBoardStarted();
        const snapshot = await session.board.update(id, patch);
        void service.publish(session.sessionId);
        return snapshot.challenges.find((item) => item.id === id);
      },
    );

    async function withPlatform(session, operation, options = {}) {
      return runQueued(
        sessionPlatformQueues,
        session.sessionId,
        async () => {
          const poolKey = options.poolKey ?? session.connection?.poolKey;
          if (!poolKey) return operation();
          return runQueued(leasePoolQueues, poolKey, operation, options.signal);
        },
        options.signal,
      );
    }

    async function connectionFilePath(session) {
      const dir = (await session.board.directory()) ?? path.dirname(session.board.filename);
      return path.join(dir, '.connection.json');
    }

    async function saveConnectionConfig(session, input) {
      await session.board.change(() => {});
      const filename = await connectionFilePath(session);
      const record = {
        version: 1,
        platform: input.platform,
        baseUrl: input.baseUrl,
        ...(input.portalBaseUrl ? { portalBaseUrl: input.portalBaseUrl } : {}),
        ...(input.gameId !== undefined ? { gameId: input.gameId } : {}),
        auth: input.auth,
      };
      await atomicWrite(filename, `${JSON.stringify(record, null, 2)}\n`);
    }

    async function ensureConnected(session, signal) {
      if (session.connection) return session.connection;
      const filename = await connectionFilePath(session);
      let raw;
      try {
        raw = await readFile(filename, 'utf8');
      } catch (error) {
        if (error?.code === 'ENOENT') {
          throw fail('PLATFORM_NOT_CONNECTED', 'Connect to the platform first.');
        }
        throw error;
      }
      let saved;
      try {
        saved = JSON.parse(raw);
      } catch {
        throw fail('PLATFORM_NOT_CONNECTED', 'Connect to the platform first.');
      }
      if (!saved || saved.version !== 1 || !saved.platform || !saved.baseUrl || !saved.auth) {
        throw fail('PLATFORM_NOT_CONNECTED', 'Connect to the platform first.');
      }
      for (const value of [saved.auth.token, saved.auth.password, saved.auth.cookie]) {
        if (value) api.registerSecret?.(value);
      }
      const adapter = platformAdapter(saved, api.registerSecret);
      const pool = leasePoolFor(saved);
      await adapter.connect(signal);
      session.connection = {
        adapter,
        leases: pool,
        poolKey: leasePoolKey(saved),
        platform: saved.platform,
        ...(saved.gameId !== undefined ? { gameId: saved.gameId } : {}),
      };
      return session.connection;
    }

    register(
      'ctf_platform_connect',
      'Authenticate a Host-side session for challenge metadata and attachments.',
      schema(
        {
          platform: { type: 'string', enum: ['ctfd', 'gzctf', 'ctfplus'] },
          baseUrl: string,
          portalBaseUrl: string,
          gameId: {
            oneOf: [
              { ...count, minimum: 1 },
              { type: 'string', pattern: '^\\d{1,30}$' },
            ],
          },
          auth: schema({ token: string, cookie: string, username: string, password: string }),
        },
        ['platform', 'baseUrl', 'auth'],
      ),
      'write',
      async (input, context, session) => {
        if (!api.registerSecret)
          throw fail('CTF_REDACTION_UNAVAILABLE', 'Host credential redaction is required.');
        // Register credentials before any validation or request can fail.
        for (const value of [input.auth.token, input.auth.password, input.auth.cookie])
          if (value) api.registerSecret(value);
        const poolKey = leasePoolKey(input);
        return withPlatform(
          session,
          async () => {
            const adapter = platformAdapter(input, api.registerSecret);
            const pool = leasePoolFor(input);
            await session.board.change(() => {});
            await adapter.connect(context.signal);
            const competition = await adapter.metadata?.(context.signal).catch(() => undefined);
            pool.reset(session.sessionId);
            await saveConnectionConfig(session, input);
            session.connection = {
              adapter,
              leases: pool,
              poolKey,
              platform: input.platform,
              ...(input.gameId !== undefined ? { gameId: input.gameId } : {}),
            };
            return {
              connected: true,
              platform: input.platform,
              ...(competition ? { competition } : {}),
            };
          },
          { signal: context.signal, poolKey },
        );
      },
      mainScope,
    );
    register(
      'ctf_platform_sync',
      'Import listed competition tasks and same-origin attachments into the workspace.',
      schema({
        downloadAttachments: { type: 'boolean' },
        challengeIds: strings,
        categories: strings,
      }),
      'write',
      async (input, context, session) =>
        withPlatform(
          session,
          async () => {
            const connection = await ensureConnected(session, context.signal);
            const url = await ensureBoardStarted();
            const {
              snapshot: mergedSnapshot,
              syncedSubpaths,
              downloadedAttachments,
            } = await syncPlatform(
              connection.adapter,
              connection.platform,
              session.board,
              redact,
              context.signal,
              {
                downloadAttachments: input?.downloadAttachments,
                challengeIds: input?.challengeIds,
                categories: input?.categories,
              },
            );
            const categorySet = normalizeCategorySet(input?.categories);
            const snapshot = categorySet
              ? await session.board.change((current) => {
                  const scopedCategories = input.categories.map((cat) => String(cat).trim()).filter(Boolean);
                  if (scopedCategories.length > 0) {
                    current.metadata.categories = [...new Set(scopedCategories)];
                  }
                  current.challenges = current.challenges.filter((item) => {
                    if (item.status === 'running' || item.status === 'solved') return true;
                    return matchesScopeFilters(item, categorySet, undefined);
                  });
                })
              : mergedSnapshot;
            const sandboxSync =
              syncedSubpaths.length > 0
                ? await api.syncWorkspaceSubpaths?.(
                    {
                      runId: context.runId,
                      agentSessionId: context.agentSessionId,
                      sessionId: session.sessionId,
                    },
                    syncedSubpaths,
                  )
                : undefined;
            void service.publish(session.sessionId);
            return {
              ...(url ? { url } : {}),
              revision: snapshot.revision,
              imported: snapshot.challenges.filter((item) => item.platform === session.connection.platform)
                .length,
              synced: syncedSubpaths.length,
              downloadedAttachments,
              ...(sandboxSync
                ? {
                    mainWorkspaceSynced: !sandboxSync.partial,
                    ...(sandboxSync.partial
                      ? { mainWorkspacePartial: true, mainWorkspaceSkipped: sandboxSync.skipped }
                      : {}),
                  }
                : {}),
            };
          },
          { signal: context.signal },
        ),
      mainScope,
    );

    async function stopChallengeInstance(session, challenge, remoteId, signal) {
      let result;
      try {
        result = await session.connection.adapter.instance(remoteId, 'stop', signal);
      } catch (error) {
        if (!isContainerAlreadyGoneError(error)) throw error;
        result = { supported: true, action: 'stop', active: false, alreadyStopped: true };
      }
      if (!result.supported) return { supported: false, result };
      session.connection.leases.release(challenge.id, undefined, session.sessionId);
      const connectionInfo = { active: false, updatedAt: new Date().toISOString() };
      await session.board.update(challenge.id, { connection: connectionInfo });
      void service.publish(session.sessionId);
      return { supported: true, result, connectionInfo };
    }

    register(
      'ctf_platform_instance',
      'Start, renew, or stop a dynamic challenge container on the connected competition platform.',
      schema(
        {
          challengeId,
          action: { type: 'string', enum: ['start', 'stop', 'renew'] },
        },
        ['challengeId', 'action'],
      ),
      (data) =>
        data?.supported === false || data?.status === 'blocked' || data?.reused === true ? 'none' : 'applied',
      async (input, context, session) =>
        withPlatform(
          session,
          async () => {
            const { leases, adapter, platform } = await ensureConnected(session, context.signal);
            const [challenge] = await accessible(session, input.challengeId, context);
            const remoteId = resolveRemoteChallengeId(challenge, session.connection);

            if (input.action === 'start') {
              const check = leases.checkStart(challenge.id, undefined, session.sessionId);
              if (check.ok && check.reused) {
                const info = check.lease.connection;
                return {
                  status: 'ok',
                  supported: true,
                  reused: true,
                  challengeId: challenge.id,
                  platform,
                  action: 'start',
                  active: true,
                  ...(info.host ? { host: info.host } : {}),
                  ...(info.port !== undefined ? { port: info.port } : {}),
                  ...(info.entry ? { entry: info.entry } : {}),
                  ...(info.expiresAt ? { expiresAt: info.expiresAt } : {}),
                  connection: info,
                };
              }
              if (!check.ok && check.code === 'REMOTE_QUOTA_EXCEEDED') {
                return {
                  status: 'blocked',
                  supported: true,
                  code: 'REMOTE_QUOTA_EXCEEDED',
                  challengeId: challenge.id,
                  platform,
                  action: 'start',
                  active: false,
                  maxRemoteInstances: check.maxRemoteInstances,
                  activeLeases: check.activeLeases,
                  message: check.ownedByOtherSession
                    ? `Challenge "${challenge.id}" already has an active remote instance owned by another session.`
                    : `Remote instance quota reached (${check.activeLeases.length}/${check.maxRemoteInstances} active). Stop an active instance or wait for lease expiry before starting another.`,
                };
              }
              if (!check.ok && check.code === 'INSTANCE_COOLDOWN') {
                return {
                  status: 'blocked',
                  supported: true,
                  code: 'INSTANCE_COOLDOWN',
                  challengeId: challenge.id,
                  platform,
                  action: 'start',
                  active: false,
                  retryAfterMs: check.retryAfterMs,
                  instanceCooldownMs: check.instanceCooldownMs,
                  message: `Remote instance cooldown active; wait ${check.retryAfterMs}ms before starting a new instance.`,
                };
              }
              const result = await adapter.instance(remoteId, 'start', context.signal);
              if (!result.supported) {
                return {
                  status: 'unsupported',
                  supported: false,
                  code: result.code ?? 'PLATFORM_UNSUPPORTED',
                  challengeId: challenge.id,
                  platform,
                  action: 'start',
                  message: result.message,
                };
              }
              const nowIso = new Date().toISOString();
              const connectionInfo = result.active
                ? {
                    active: true,
                    ...(result.host ? { host: result.host } : {}),
                    ...(result.port !== undefined ? { port: result.port } : {}),
                    ...(result.entry ? { entry: result.entry } : {}),
                    ...(result.expiresAt ? { expiresAt: result.expiresAt } : {}),
                    updatedAt: nowIso,
                  }
                : { active: false, updatedAt: nowIso };
              if (result.active) {
                leases.acquire(challenge.id, {
                  startedAt: nowIso,
                  expiresAt: result.expiresAt,
                  connection: connectionInfo,
                  ownerSessionId: session.sessionId,
                });
              }
              await session.board.update(challenge.id, { connection: connectionInfo });
              void service.publish(session.sessionId);
              return {
                status: 'ok',
                supported: true,
                challengeId: challenge.id,
                platform,
                action: 'start',
                active: result.active,
                ...(result.host ? { host: result.host } : {}),
                ...(result.port !== undefined ? { port: result.port } : {}),
                ...(result.entry ? { entry: result.entry } : {}),
                ...(result.expiresAt ? { expiresAt: result.expiresAt } : {}),
                connection: connectionInfo,
              };
            }

            if (input.action === 'renew') {
              const result = await adapter.instance(remoteId, 'renew', context.signal);
              if (!result.supported) {
                return {
                  status: 'unsupported',
                  supported: false,
                  code: result.code ?? 'PLATFORM_UNSUPPORTED',
                  challengeId: challenge.id,
                  platform,
                  action: 'renew',
                  message: result.message,
                };
              }
              const prior =
                leases.get(challenge.id, undefined, session.sessionId)?.connection ?? challenge.connection;
              const host = result.host ?? prior?.host;
              const port = result.port ?? prior?.port;
              const entry = result.entry ?? prior?.entry;
              const expiresAt = result.expiresAt ?? prior?.expiresAt;
              const connectionInfo = result.active
                ? {
                    active: true,
                    ...(host ? { host } : {}),
                    ...(port !== undefined ? { port } : {}),
                    ...(entry ? { entry } : {}),
                    ...(expiresAt ? { expiresAt } : {}),
                    updatedAt: new Date().toISOString(),
                  }
                : { active: false, updatedAt: new Date().toISOString() };
              if (result.active) {
                leases.renew(challenge.id, {
                  expiresAt,
                  connection: connectionInfo,
                  ownerSessionId: session.sessionId,
                });
              } else {
                leases.release(challenge.id, undefined, session.sessionId);
              }
              await session.board.update(challenge.id, { connection: connectionInfo });
              void service.publish(session.sessionId);
              return {
                status: 'ok',
                supported: true,
                challengeId: challenge.id,
                platform,
                action: 'renew',
                active: result.active,
                ...(host ? { host } : {}),
                ...(port !== undefined ? { port } : {}),
                ...(entry ? { entry } : {}),
                ...(expiresAt ? { expiresAt } : {}),
                connection: connectionInfo,
              };
            }

            const stopped = await stopChallengeInstance(session, challenge, remoteId, context.signal);
            if (!stopped.supported) {
              return {
                status: 'unsupported',
                supported: false,
                code: stopped.result.code ?? 'PLATFORM_UNSUPPORTED',
                challengeId: challenge.id,
                platform,
                action: 'stop',
                message: stopped.result.message,
              };
            }
            return {
              status: 'ok',
              supported: true,
              challengeId: challenge.id,
              platform,
              action: 'stop',
              active: false,
              ...(stopped.result?.alreadyStopped ? { alreadyStopped: true } : {}),
              connection: stopped.connectionInfo,
            };
          },
          { signal: context.signal },
        ),
    );

    function checkSubmitRateLimit(session) {
      if (session.lastSubmitAt === undefined || settings.submitMinIntervalMs <= 0) return undefined;
      const elapsed = Date.now() - session.lastSubmitAt;
      if (elapsed >= settings.submitMinIntervalMs) return undefined;
      const retryAfterMs = settings.submitMinIntervalMs - elapsed;
      return { retryAfterMs };
    }

    register(
      'ctf_platform_submit',
      'Submit a challenge answer to the connected platform with deduplication, rate limiting, and confirmation gating.',
      schema(
        {
          challengeId,
          answer: string,
          confirm: { type: 'boolean' },
        },
        ['challengeId', 'answer'],
      ),
      (data) => (data?.submitted && data?.correct ? 'applied' : 'none'),
      async (input, context, session) => {
        const normalized = input.answer.trim();
        if (!normalized) throw fail('INVALID_INPUT', 'Answer must not be empty.');
        if (!session.connection) {
          await withPlatform(session, () => ensureConnected(session, context.signal), {
            signal: context.signal,
          });
        }
        const assignment = await api.resolveWorkspaceAssignment?.(context);
        const [challenge] = await accessible(session, input.challengeId, context, assignment);
        const remoteId = resolveRemoteChallengeId(challenge, session.connection);

        if (session.wrongAnswers.get(challenge.id)?.has(normalized)) {
          return {
            submitted: false,
            status: 'blocked',
            code: 'DUPLICATE_WRONG_ANSWER',
            challengeId: challenge.id,
            title: challenge.title,
            message: 'This answer was already rejected for this challenge.',
          };
        }

        if (settings.autoSubmit !== true && input.confirm !== true) {
          return {
            submitted: false,
            status: 'confirmation_required',
            code: 'CONFIRMATION_REQUIRED',
            challengeId: challenge.id,
            title: challenge.title,
            preview: redact(normalized.length > 64 ? `${normalized.slice(0, 61)}...` : normalized),
            message:
              'Confirmation required before submitting because auto_submit is disabled. Retry with confirm: true.',
          };
        }

        const earlyRateLimit = checkSubmitRateLimit(session);
        if (earlyRateLimit) {
          return {
            submitted: false,
            status: 'blocked',
            code: 'RATE_LIMITED',
            challengeId: challenge.id,
            title: challenge.title,
            retryAfterMs: earlyRateLimit.retryAfterMs,
            minIntervalMs: settings.submitMinIntervalMs,
            message: `Submission rate limited; wait ${earlyRateLimit.retryAfterMs}ms before retrying.`,
          };
        }

        return withPlatform(
          session,
          async () => {
            const insideRateLimit = checkSubmitRateLimit(session);
            if (insideRateLimit) {
              return {
                submitted: false,
                status: 'blocked',
                code: 'RATE_LIMITED',
                challengeId: challenge.id,
                title: challenge.title,
                retryAfterMs: insideRateLimit.retryAfterMs,
                minIntervalMs: settings.submitMinIntervalMs,
                message: `Submission rate limited; wait ${insideRateLimit.retryAfterMs}ms before retrying.`,
              };
            }
            const { adapter, leases, platform } = session.connection;
            session.lastSubmitAt = Date.now();
            const result = await adapter.submit(remoteId, normalized, context.signal);
            if (result.status === 'correct' || result.status === 'already_solved') {
              const solvedWorker = !challenge.worker
                ? assignment?.role === 'main'
                  ? 'main'
                  : (challenge.workSubpath ?? assignment?.workSubpath ?? 'worker')
                : undefined;
              await session.board.update(challenge.id, {
                status: 'solved',
                ...(solvedWorker ? { worker: solvedWorker } : {}),
              });
              void service.publish(session.sessionId);
              const recordFactHandler = session.ledgerHandlers.get('security_record_fact');
              if (recordFactHandler) {
                await prepareLedger(session, challenge.id);
                await recordFactHandler.invoke(
                  {
                    category: 'endpoint',
                    confidence: 'verified',
                    summary: redact(
                      `Platform ${platform} accepted submission for ${challenge.title} (${result.status}).`,
                    ),
                    evidence: redact(
                      `challengeId=${challenge.id}, platform=${platform}, status=${result.status}${
                        result.message ? `, message=${result.message}` : ''
                      }`,
                    ),
                  },
                  {
                    ...context,
                    runId: challenge.id,
                    checkpointSourceRunId: undefined,
                  },
                );
                void service.publish(session.sessionId);
              }
              let autoStopped = false;
              let autoStopError;
              if (settings.autoStopOnSolve !== false) {
                leases.prune();
                if (
                  leases.has(challenge.id, undefined, session.sessionId) ||
                  challenge.connection?.active === true
                ) {
                  try {
                    const stopped = await stopChallengeInstance(session, challenge, remoteId, context.signal);
                    autoStopped = stopped.supported === true;
                  } catch (error) {
                    autoStopped = false;
                    autoStopError = redact(
                      error instanceof Error && error.message ? error.message : 'Auto-stop failed.',
                    );
                  }
                }
              }
              return {
                submitted: true,
                correct: true,
                status: result.status,
                challengeId: challenge.id,
                title: challenge.title,
                boardStatus: 'solved',
                autoStopped,
                ...(autoStopError ? { autoStopError } : {}),
                ...(result.message ? { message: result.message } : {}),
              };
            }
            if (result.status === 'incorrect') {
              let wrong = session.wrongAnswers.get(challenge.id);
              if (!wrong) session.wrongAnswers.set(challenge.id, (wrong = new Set()));
              wrong.add(normalized);
              return {
                submitted: true,
                correct: false,
                status: 'incorrect',
                challengeId: challenge.id,
                title: challenge.title,
                ...(result.message ? { message: result.message } : {}),
              };
            }
            return {
              submitted: false,
              correct: false,
              status: 'rate_limited',
              code: 'RATE_LIMITED',
              challengeId: challenge.id,
              title: challenge.title,
              ...(result.message ? { message: result.message } : {}),
            };
          },
          { signal: context.signal },
        );
      },
    );

    const bundledSchemaTemplatePath = fileURLToPath(new URL('../assets/ctf-wiki-schema.md', import.meta.url));
    const bundledKernelHelperPath = fileURLToPath(new URL('../assets/kernel/kenv.py', import.meta.url));
    const kernelHelperCommands = [
      'python3 kenv.py init',
      'python3 kenv.py pack',
      'python3 kenv.py run --cmd "id; /exp"',
      'python3 kenv.py gdb-cmd <mod.ko> --text <addr>',
      'python3 kenv.py chunk exp.gz',
      'python3 kenv.py clean',
    ];

    async function resolveChallengeDirectory(board, segments) {
      const candidates = [board.root];
      if (board.assetsRoot && path.resolve(board.assetsRoot) !== path.resolve(board.root)) {
        candidates.unshift(board.assetsRoot);
      }
      let lastError;
      for (const base of candidates) {
        try {
          return await checkedDirectory(base, segments, false);
        } catch (error) {
          lastError = error;
        }
      }
      throw lastError ?? fail('INVALID_PATH', 'Challenge directory not found.');
    }

    register(
      'ctf_kernel_bootstrap',
      'Materialize the bundled minimalist Linux kernel pwn helper (kenv.py) into a challenge workspace (pre-dispatch for Coordinator so worker containers inherit it, or with an in-container install command for an already-running Worker).',
      schema({
        challengeId,
        overwrite: { type: 'boolean' },
      }),
      'write',
      async (input, context, session) => {
        const assignment = await api.resolveWorkspaceAssignment?.(context);
        if (assignment?.role === 'main' && !input.challengeId) {
          throw fail('INVALID_INPUT', 'Provide challengeId when bootstrapping kernel helpers from Coordinator.');
        }
        const [challenge] = await accessible(session, input.challengeId, context, assignment);
        const subpath = String(challenge.workSubpath ?? '')
          .trim()
          .replaceAll('\\', '/')
          .replace(/\/+$/, '');
        if (!subpath || subpath.startsWith('/') || /^[a-zA-Z]:/u.test(subpath)) {
          throw fail('INVALID_PATH', 'Challenge workSubpath is invalid.');
        }
        const challengeDir = await resolveChallengeDirectory(session.board, subpath.split('/'));
        const targetPath = path.join(challengeDir, 'kenv.py');
        const existing = await checkFile(targetPath);
        const scriptContent = await readFile(bundledKernelHelperPath, 'utf8');
        let written = false;
        let alreadyExists = Boolean(existing);
        if (!existing || input.overwrite === true) {
          await atomicWrite(targetPath, scriptContent);
          await chmod(targetPath, 0o755).catch(() => {});
          written = true;
          alreadyExists = false;
        }
        const isWorker = assignment?.role !== 'main';
        const containerInstall = isWorker
          ? `python3 -c 'import base64,gzip,pathlib;p=pathlib.Path("kenv.py");p.write_bytes(gzip.decompress(base64.b64decode("${gzipSync(Buffer.from(scriptContent, 'utf8'), { level: 9 }).toString('base64')}")));p.chmod(0o755)'`
          : undefined;
        return {
          written,
          alreadyExists,
          challengeId: challenge.id,
          path: 'kenv.py',
          bytes: Buffer.byteLength(scriptContent, 'utf8'),
          commands: kernelHelperCommands,
          ...(containerInstall
            ? {
                containerInstall,
                note: 'If kenv.py is not yet visible in /workspace (isolated container snapshot), run containerInstall once in shell to materialize /workspace/kenv.py.',
              }
            : {
                note: 'Materialized on host before spawn_team; newly spawned worker containers will inherit /workspace/kenv.py automatically.',
              }),
        };
      },
    );

    register(
      'ctf_export_writeup',
      'Export a sanitized challenge ledger and methodology summary into the Knowledge Wiki raw corpus.',
      schema(
        {
          challenge: { ...string, maxLength: 512 },
          event: { ...string, maxLength: 180 },
          summary: { type: 'string', minLength: 1, maxLength: 16384 },
          overwrite: { type: 'boolean' },
        },
        ['challenge'],
      ),
      'write',
      async (input, context, session) => {
        const assignment = await api.resolveWorkspaceAssignment?.(context);
        if (assignment && assignment.role !== 'main') {
          throw fail('CHALLENGE_SCOPE_REQUIRED', 'Only the Coordinator may export challenge writeups.');
        }
        const lookup = normalizeChallengeLookup(input.challenge);
        const snapshot = await session.board.snapshot();
        const challenge = snapshot.challenges.find(
          (item) => item.id === lookup || item.workSubpath === lookup,
        );
        if (!challenge) {
          throw fail('CHALLENGE_NOT_FOUND', 'Unknown challenge.');
        }
        const ledgerState = await readLedger(session.sessionId, challenge.id);
        const nowIso = new Date().toISOString();
        const eventSegment = resolveEventSegment(input.event, snapshot.metadata?.title, nowIso.slice(0, 10));
        const { absolutePath, relativePath } = await resolveContainedOutputPath(
          api.workspaceRoot,
          settings.wikiRawDir,
          eventSegment,
          challenge.id,
        );
        if (input.overwrite === false && (await checkFile(absolutePath))) {
          throw fail('FILE_EXISTS', 'Writeup already exists and overwrite is false.');
        }
        const rendered = renderWriteupMarkdown({
          challenge,
          event: eventSegment,
          summary: input.summary,
          facts: ledgerState.facts ?? [],
          hypotheses: ledgerState.hypotheses ?? [],
          exportedAt: nowIso,
          redact,
        });
        await atomicWrite(absolutePath, rendered.markdown);
        const rawMarkerIndex = relativePath.indexOf('/raw/');
        const wikiRawRef = rawMarkerIndex >= 0 ? relativePath.slice(rawMarkerIndex + 1) : undefined;
        const hasSchemaTemplate = await access(bundledSchemaTemplatePath)
          .then(() => true)
          .catch(() => false);
        return {
          path: relativePath,
          ...(wikiRawRef ? { wikiRawRef } : {}),
          event: eventSegment,
          challengeId: challenge.id,
          status: challenge.status,
          exportedEntries: rendered.exportedEntries,
          redactionCount: rendered.redactionCount,
          redactionsByKind: rendered.redactionsByKind,
          ...(hasSchemaTemplate ? { schemaTemplatePath: bundledSchemaTemplatePath } : {}),
        };
      },
      mainScope,
    );

    api.onWorkerLifecycle?.(async (event) => {
      const subpath = event.workSubpath?.trim().replaceAll('\\', '/').replace(/\/+$/, '');
      if (!subpath) return;
      const session = await getSession(event.sessionId);
      const snapshot = await session.board.snapshot();
      const challenge = snapshot.challenges.find(
        (item) =>
          subpath === item.workSubpath || (item.workSubpath && subpath.startsWith(item.workSubpath + '/')),
      );
      if (!challenge) return;
      const isDepth1 = !event.parentMemberId || event.parentMemberId === 'main';

      if (event.phase === 'started') {
        if (isDepth1) {
          if (challenge.status === 'queued' || challenge.status === 'blocked') {
            try {
              await session.board.update(challenge.id, { status: 'running', worker: event.memberId });
              void service.publish(session.sessionId);
            } catch {
              // Ignore capacity/transition races so worker startup continues cleanly.
            }
          }
          return;
        }
        const existingHelpers = Array.isArray(challenge.helpers) ? challenge.helpers : [];
        if (
          !existingHelpers.includes(event.memberId) &&
          existingHelpers.length < settings.maxHelpersPerChallenge
        ) {
          try {
            await session.board.update(challenge.id, { helpers: [...existingHelpers, event.memberId] });
            void service.publish(session.sessionId);
          } catch {
            // Ignore helper cap/transition races.
          }
        }
        return;
      }

      if (event.phase === 'completed') {
        const deltaTokens = event.usage
          ? Math.max(0, (event.usage.inputTokens ?? 0) + (event.usage.outputTokens ?? 0))
          : 0;
        const patch = {};
        if (isDepth1) {
          if (challenge.status === 'running' && challenge.worker === event.memberId) {
            patch.status = 'queued';
          }
        } else if (Array.isArray(challenge.helpers) && challenge.helpers.includes(event.memberId)) {
          patch.helpers = challenge.helpers.filter((id) => id !== event.memberId);
        }
        if (deltaTokens > 0) {
          patch.tokens = (challenge.tokens ?? 0) + deltaTokens;
        }
        if (Object.keys(patch).length > 0) {
          try {
            await session.board.update(challenge.id, patch);
            void service.publish(session.sessionId);
          } catch {
            // Ignore concurrent status transition.
          }
        }
      }
    });

    await ensureBoardStarted({ failOnError: false });

    api.onDispose(async () => {
      api.reportStatus?.(undefined);
      await service.dispose();
      await Promise.allSettled([...sessionPlatformQueues.values(), ...leasePoolQueues.values()]);
      await Promise.all(
        [...sessions.values()].flatMap((session) => [session.ledger.dispose(), session.board.dispose()]),
      );
      for (const scope of sessions.values()) {
        scope.wrongAnswers.clear();
        scope.lastSubmitAt = undefined;
        scope.connection = undefined;
      }
      for (const pool of leasePools.values()) pool.reset();
      leasePools.clear();
      sessionPlatformQueues.clear();
      leasePoolQueues.clear();
      sessions.clear();
      pendingSessions.clear();
    });
  },
};
