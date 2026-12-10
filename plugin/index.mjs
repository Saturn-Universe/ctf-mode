import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { access, chmod, readdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';
import { createLedgerController, DEFAULT_LEDGER_MAX_BYTES, renderLedgerXml } from './src/ledger.mjs';
import {
  atomicWrite,
  checkedDirectory,
  checkFile,
  createBoard,
  fail,
  listTopLevelWorkspaceDirs,
  listWorkspaceRootFiles,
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
import { GdbSessionManager } from './src/gdb/session-manager.mjs';
import { registerGdbTools } from './src/gdb/tools.mjs';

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
const workerScope = { scope: { kind: 'role', roles: ['worker'] } };
const good = (data, effect = 'none') => ({
  effect,
  outcome: { status: 'success', content: [{ type: 'text', text: JSON.stringify(data) }], data },
});
const bad = (error, { retryable = false } = {}) => ({
  effect: 'none',
  outcome: {
    status: 'error',
    error: {
      code: typeof error.code === 'string' ? error.code : 'CTF_OPERATION_FAILED',
      message: error.message,
      retryable,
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
  const blockLiveWriteupSearch = input.block_live_writeup_search ?? true;
  if (typeof blockLiveWriteupSearch !== 'boolean') {
    throw new Error('Invalid ctf@1 setting: block_live_writeup_search');
  }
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
    blockLiveWriteupSearch,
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

const GENERIC_CHALLENGE_TITLES = new Set([
  'welcome',
  'sanity',
  'sanity check',
  'intro',
  'introduction',
  'misc',
  'miscellaneous',
  'web',
  'pwn',
  'crypto',
  'cryptography',
  'reverse',
  'forensics',
  'osint',
  'hardware',
  'blockchain',
  'warmup',
  'warm-up',
  'test',
  'demo',
]);

const WRITEUP_INTENT_RE =
  /\b(?:write[\s-]?ups?|wp|walkthrough|solution|solutions|solve\s+script|flag|challenge\s+source|challenges?\s+repo(?:sitory)?)\b|题解/iu;

function extractEventTokens(title, baseUrl) {
  const tokens = new Set();
  const addToken = (raw) => {
    if (typeof raw !== 'string') return;
    const cleaned = raw.trim().toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
    if (!cleaned) return;
    for (const part of cleaned.split(/\s+/)) {
      const stem = part.replace(/20\d\d$|^\d+$|^2\d$/g, '');
      const candidate = stem.length >= 4 ? stem : part;
      if (candidate.length >= 4 && !['ctf', 'ctfd', 'gzctf', 'saturn', 'chal', 'chals', 'play', 'www', 'http', 'https', 'com', 'org', 'net', 'edu', 'live', 'contest', 'event', 'challenge', 'challenges'].includes(candidate)) {
        tokens.add(candidate);
      }
    }
  };
  addToken(title);
  if (typeof baseUrl === 'string') {
    try {
      const host = new URL(baseUrl).hostname.toLowerCase();
      for (const label of host.split('.')) addToken(label);
    } catch {
      // Ignore malformed baseUrl.
    }
  }
  return [...tokens];
}

export function isLiveWriteupSearchQuery(query, { eventTokens = [], challengeTitles = [], currentYear = new Date().getUTCFullYear() } = {}) {
  if (typeof query !== 'string' || !query.trim()) return false;
  const normalized = query.toLowerCase();
  const compact = normalized.replace(/[^a-z0-9\u4e00-\u9fff]+/g, ' ').trim();
  const hasWriteupIntent = WRITEUP_INTENT_RE.test(normalized);
  const mentionsEvent = eventTokens.some((token) => normalized.includes(token));
  const mentionsChallenge = challengeTitles.some((title) => {
    if (title.length < 5 || GENERIC_CHALLENGE_TITLES.has(title)) return false;
    const slug = title.replace(/\s+/g, '-');
    return compact.includes(title) || normalized.includes(slug);
  });
  if (mentionsEvent && (hasWriteupIntent || mentionsChallenge || /\b(?:github|repo(?:sitory)?|source|challenges?)\b/iu.test(normalized))) {
    return true;
  }
  if (mentionsChallenge && hasWriteupIntent) {
    return true;
  }
  const hasCurrentYear = new RegExp(`\\b${currentYear}\\b`, 'u').test(normalized);
  if (hasCurrentYear && /\bctf\b/iu.test(normalized) && /\b(?:write[\s-]?ups?|walkthrough)\b|题解/iu.test(normalized)) {
    return true;
  }
  return false;
}

export function checkWorkerGdbShellGuard(command) {
  if (typeof command !== 'string' || !command.trim()) return undefined;
  const text = command;
  // Detect direct invocation of raw gdb / gdb-multiarch / pwndbg / gdbserver as a command
  // (at start of line or after shell command separators/wrappers, avoiding paths like .saturn-gdb-cache or `kenv.py gdb-cmd`).
  const rawGdbRe =
    /(?:^|[;&|\n`($]\s*|\b(?:timeout\s+\S+\s+|sudo\s+|env\s+(?:\S+=\S+\s+)*|exec\s+))(?:\/[^\s;&|]*\/)?(?:gdb-multiarch|gdbserver|pwndbg|gdb)(?=\s|$|[;&|])/mu;
  if (rawGdbRe.test(text)) {
    return 'Direct GDB invocation in shell/start_process is blocked in ctf@1. Use the built-in gdb_* MCP tools (gdb_snapshot, gdb_open, gdb_break, gdb_exec, gdb_inspect, gdb_eval, gdb_close) instead.';
  }
  // Detect pwntools gdb.attach / gdb.debug calls inside inline python commands
  if (/\bgdb\.(?:attach|debug)\s*\(/u.test(text)) {
    return 'Do not invoke pwntools gdb.attach()/gdb.debug() via shell. Use gdb_open(mode="launch"|"attach") + gdb_break + gdb_exec(action="continue") + gdb_inspect instead.';
  }
  // Detect manual glibc .deb downloads or manual patchelf invocations
  const manualLibcDebRe =
    /(?:libc6_[0-9][^/\s'"]*\.deb|pool\/main\/g\/glibc|old-releases\.ubuntu\.com\/ubuntu\/pool\/main\/g\/glibc|launchpad\.net\/[^\s'"]*libc6_|dpkg-deb\s+[^\n;|&]*libc)/iu;
  if (manualLibcDebRe.test(text)) {
    return 'Manual glibc .deb download/extraction in shell is blocked. Call gdb_snapshot (default auto_patch_libc: true) directly—it automatically fetches matching ld.so, patches the binary into /workspace/.saturn-gdb-cache/, and returns effective_binary for exp.py.';
  }
  const manualPatchelfRe =
    /(?:^|[;&|\n`($]\s*|\b(?:timeout\s+\S+\s+|sudo\s+))(?:\/[^\s;&|]*\/)?patchelf(?=\s+--|\s+-)/mu;
  if (manualPatchelfRe.test(text)) {
    return 'Manual patchelf in shell is blocked. Call gdb_snapshot (default auto_patch_libc: true) directly—it automatically patches bundled libc.so.6 + matching ld.so into /workspace/.saturn-gdb-cache/ and returns effective_binary for exp.py.';
  }
  return undefined;
}

export default {
  id: 'ctf',
  version: '0.4.0',
  kind: 'saturn-registrar',
  apiVersion: 1,
  sdkVersion: '0.1.4-dev.3',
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
    const runSessions = new Map();
    const sessionGrants = new Map();
    const sessionWakes = new Map();
    const workerStartedAt = new Map();
    const workerTerminations = new Map();
    const agentMemberIds = new Map();
    const activeDepth1BySubpath = new Map();
    const usedMemberIdsByRun = new Map();
    const ledgerTurnSnapshots = new Map();
    const mainSyncedRuns = new Set();
    const pendingMainSyncs = new Map();
    const gdbManager = new GdbSessionManager({
      autoPatchLibc: config.gdb_auto_patch_libc ?? true,
      defaultTimeoutMs: config.gdb_timeout_ms ?? 15000,
      maxSessionsPerWorker: config.gdb_max_sessions_per_worker ?? 3,
      dockerBin: config.gdb_docker_bin ?? 'docker',
      gdbBin: config.gdb_bin ?? 'gdb',
      allowLocalFallback: config.gdb_allow_local_fallback ?? true,
    });
    const MAX_LEDGER_TURN_SNAPSHOTS = 256;
    const COMPACT_SUMMARY_MAX_BYTES = 160;
    const MAIN_WORKSPACE_READ_TOOLS = new Set(['list_dir', 'glob', 'read_file', 'grep', 'view_image']);
    let lastActiveSessionId;

    function recordUsedMemberId(runId, memberId) {
      const normalizedId = typeof memberId === 'string' ? memberId.trim() : '';
      if (!runId || !normalizedId || normalizedId === 'main') return;
      let set = usedMemberIdsByRun.get(runId);
      if (!set) {
        if (usedMemberIdsByRun.size >= 256) {
          const oldest = usedMemberIdsByRun.keys().next().value;
          if (oldest !== undefined) usedMemberIdsByRun.delete(oldest);
        }
        set = new Set();
        usedMemberIdsByRun.set(runId, set);
      }
      set.add(normalizedId);
    }

    function collectUsedMemberIds(runId, challenges) {
      const used = new Set(runId ? usedMemberIdsByRun.get(runId) : undefined);
      if (Array.isArray(challenges)) {
        for (const item of challenges) {
          if (typeof item?.worker === 'string' && item.worker.trim() && item.worker.trim() !== 'main') {
            used.add(item.worker.trim());
          }
          if (Array.isArray(item?.workerHistory)) {
            for (const id of item.workerHistory) {
              if (typeof id === 'string' && id.trim() && id.trim() !== 'main') used.add(id.trim());
            }
          }
          if (Array.isArray(item?.helpers)) {
            for (const id of item.helpers) {
              if (typeof id === 'string' && id.trim() && id.trim() !== 'main') used.add(id.trim());
            }
          }
        }
      }
      return used;
    }

    function suggestFreshMemberId(id, usedSet) {
      const match = /^(.*?)(?:-(\d+))?$/u.exec(id);
      const base = (match?.[1] || id).slice(0, 56);
      let n = match?.[2] ? Number.parseInt(match[2], 10) + 1 : 2;
      while (usedSet.has(`${base}-${n}`) && n < 10_000) n += 1;
      return `${base}-${n}`;
    }

    function formatRegisteredSubpaths(subpaths, limit = 12) {
      const shown = subpaths.slice(0, limit).join(', ');
      const remaining = subpaths.length - limit;
      return remaining > 0
        ? `${shown}, ... (+${remaining} more; call ctf_board_status({ compact: true }) for the full list)`
        : shown;
    }

    function normalizeSubpath(value) {
      return typeof value === 'string' ? value.trim().replaceAll('\\', '/').replace(/\/+$/, '') : '';
    }

    function findChallengeByWorkSubpath(challenges, rawSubpath) {
      const subpath = normalizeSubpath(rawSubpath);
      if (!subpath || !Array.isArray(challenges)) return undefined;
      let bestPrefix;
      let bestPrefixLen = -1;
      for (const item of challenges) {
        const candidate = normalizeSubpath(item?.workSubpath);
        if (!candidate) continue;
        if (candidate === subpath) return item;
        if (subpath.startsWith(`${candidate}/`) && candidate.length > bestPrefixLen) {
          bestPrefix = item;
          bestPrefixLen = candidate.length;
        }
      }
      return bestPrefix;
    }

    function deduplicateNestedSubpaths(subpaths) {
      const normalized = [...new Set(subpaths.map(normalizeSubpath).filter(Boolean))].sort(
        (a, b) => a.length - b.length || a.localeCompare(b),
      );
      const result = [];
      for (const candidate of normalized) {
        if (result.some((parent) => candidate === parent || candidate.startsWith(`${parent}/`))) continue;
        result.push(candidate);
      }
      return result.sort((a, b) => a.localeCompare(b));
    }

    async function syncSubpathsToMainSandbox(context, sessionId, subpaths, { markRunSynced = false } = {}) {
      if (!api.syncWorkspaceSubpaths) return undefined;
      const unique = [...new Set(subpaths.map(normalizeSubpath).filter(Boolean))];
      if (unique.length === 0) return undefined;
      try {
        const result = await api.syncWorkspaceSubpaths(
          {
            runId: context?.runId,
            agentSessionId: context?.agentSessionId,
            sessionId,
          },
          unique,
        );
        if (markRunSynced && context?.runId) {
          if (mainSyncedRuns.size >= 256) {
            const oldest = mainSyncedRuns.values().next().value;
            if (oldest !== undefined) mainSyncedRuns.delete(oldest);
          }
          mainSyncedRuns.add(context.runId);
        }
        return result;
      } catch (error) {
        api.logger?.error?.(
          {
            code: 'CTF_MAIN_SANDBOX_SYNC_FAILED',
            message: redact(error instanceof Error && error.message ? error.message : 'Main sandbox sync failed.'),
          },
          'Failed to mirror local workspace subpaths into the main sandbox',
        );
        return undefined;
      }
    }

    async function ensureMainLocalWorkspaceSynced(request) {
      const runId = request?.runId;
      if (!api.syncWorkspaceSubpaths || !runId || mainSyncedRuns.has(runId)) return;
      const inflight = pendingMainSyncs.get(runId);
      if (inflight) {
        await inflight;
        return;
      }
      const task = (async () => {
        const sessionId = normalizeSessionId(request?.sessionId ?? runSessions.get(runId) ?? lastActiveSessionId);
        const scope = sessions.get(sessionId);
        const assetsRoot =
          scope?.board?.assetsRoot ??
          (sessionId !== 'default' && api.resolveSessionPaths ? api.resolveSessionPaths(sessionId)?.assetsDir : undefined);
        const candidates = [];
        if (assetsRoot && path.resolve(assetsRoot) !== path.resolve(api.workspaceRoot)) {
          candidates.push(...(await listTopLevelWorkspaceDirs(assetsRoot)));
        }
        candidates.push(...(await listTopLevelWorkspaceDirs(api.workspaceRoot, new Set(['sessions']))));
        const deduped = deduplicateNestedSubpaths(candidates);
        if (deduped.length === 0) {
          mainSyncedRuns.add(runId);
          return;
        }
        await syncSubpathsToMainSandbox(
          { runId, agentSessionId: request?.agentSessionId },
          sessionId,
          deduped,
          { markRunSynced: true },
        );
      })().finally(() => {
        pendingMainSyncs.delete(runId);
      });
      pendingMainSyncs.set(runId, task);
      await task;
    }

    function rememberLedgerTurnSnapshot(turnKey, text) {
      if (ledgerTurnSnapshots.size >= MAX_LEDGER_TURN_SNAPSHOTS && !ledgerTurnSnapshots.has(turnKey)) {
        const oldest = ledgerTurnSnapshots.keys().next().value;
        if (oldest !== undefined) ledgerTurnSnapshots.delete(oldest);
      }
      ledgerTurnSnapshots.set(turnKey, text);
    }

    function hasActiveTurnContinuation(input) {
      const surface = input?.state?.surface;
      if (!surface || !Array.isArray(surface.continuations) || !Array.isArray(surface.items)) return false;
      const activeMessages = new Map();
      for (const item of surface.items) {
        if (item?.active && item.message?.id) {
          activeMessages.set(item.message.id, item.message);
        }
      }
      return surface.continuations.some((block) => {
        if (!block?.active) return false;
        const message = activeMessages.get(block.assistantMessageId);
        return Boolean(message && message.turnId === input.turnId);
      });
    }

    function getActiveDepth1Set(sessionId, workSubpath, create = false) {
      let bySubpath = activeDepth1BySubpath.get(sessionId);
      if (!bySubpath) {
        if (!create) return undefined;
        bySubpath = new Map();
        activeDepth1BySubpath.set(sessionId, bySubpath);
      }
      let members = bySubpath.get(workSubpath);
      if (!members) {
        if (!create) return undefined;
        members = new Set();
        bySubpath.set(workSubpath, members);
      }
      return members;
    }

    function escapeXmlAttr(value) {
      return String(value ?? '')
        .replaceAll('&', '&amp;')
        .replaceAll('<', '&lt;')
        .replaceAll('>', '&gt;')
        .replaceAll('"', '&quot;')
        .replace(/[\r\n]+/g, ' ')
        .trim();
    }

    function clipTextUtf8(text, maxBytes) {
      if (Buffer.byteLength(text, 'utf8') <= maxBytes) return text;
      if (maxBytes <= 3) return '';
      let end = Math.min(text.length, maxBytes);
      while (end > 0 && Buffer.byteLength(text.slice(0, end), 'utf8') > maxBytes - 3) {
        end -= 1;
      }
      return `${text.slice(0, end)}...`;
    }

    function renderCoordinatorLedgerXml(entries, maxBytes = DEFAULT_LEDGER_MAX_BYTES) {
      if (!entries.length) return '';
      const openTag = '<ctf_fact_ledger scope="coordinator">';
      const closeTag = '</ctf_fact_ledger>';
      const note =
        'Note: Summary of recorded challenge facts/hypotheses across active workers. Call ctf_query_ledger({ challengeId }) before broadcasting conclusions or re-dispatching, and do not re-record facts already listed here.';
      const headerOverhead = Buffer.byteLength(`${openTag}\n${note}\n${closeTag}`, 'utf8');
      if (headerOverhead >= maxBytes) return '';
      const lines = [openTag, note];
      let used = headerOverhead;
      let truncated = false;
      for (const { challenge, state } of entries) {
        const facts = [...state.facts.values()];
        const hypotheses = [...state.hypotheses.values()];
        if (facts.length === 0 && hypotheses.length === 0) continue;
        const workerLabel = challenge.worker ? `, worker=${escapeXmlAttr(challenge.worker)}` : '';
        const sectionHeader = `[Challenge ${escapeXmlAttr(challenge.id)} | status=${escapeXmlAttr(challenge.status ?? 'queued')}${workerLabel} | facts=${facts.length}, hypotheses=${hypotheses.length}]`;
        const itemLines = [];
        for (const fact of facts.filter((f) => f.confidence === 'verified').slice(-8)) {
          const author = fact.authorRole && fact.authorRole !== 'unknown' ? ` by ${escapeXmlAttr(fact.authorRole)}` : '';
          itemLines.push(`- [${escapeXmlAttr(fact.id)}${author}] (${escapeXmlAttr(fact.category)}) ${clipTextUtf8(escapeXmlAttr(fact.summary), 280)}`);
        }
        for (const hyp of hypotheses.slice(-6)) {
          const author = hyp.authorRole && hyp.authorRole !== 'unknown' ? ` by ${escapeXmlAttr(hyp.authorRole)}` : '';
          itemLines.push(`- [${escapeXmlAttr(hyp.id)}${author}] (${escapeXmlAttr(hyp.status)}) ${clipTextUtf8(escapeXmlAttr(hyp.title), 240)}`);
        }
        if (itemLines.length === 0) {
          for (const fact of facts.slice(-4)) {
            const author = fact.authorRole && fact.authorRole !== 'unknown' ? ` by ${escapeXmlAttr(fact.authorRole)}` : '';
            itemLines.push(`- [${escapeXmlAttr(fact.id)}${author}] (${escapeXmlAttr(fact.category)}/inferred) ${clipTextUtf8(escapeXmlAttr(fact.summary), 240)}`);
          }
        }
        const blockText = [sectionHeader, ...itemLines].join('\n');
        const blockBytes = Buffer.byteLength(`\n${blockText}`, 'utf8');
        if (used + blockBytes <= maxBytes - 80) {
          lines.push(blockText);
          used += blockBytes;
        } else {
          truncated = true;
          break;
        }
      }
      if (lines.length <= 2) return '';
      if (truncated) {
        lines.push('Note: Additional ledger entries omitted to fit budget. Call ctf_query_ledger({ challengeId }) for full details.');
      }
      lines.push(closeTag);
      return lines.join('\n');
    }

    async function trackRunActivity(runId, rawSessionId) {
      if (!runId) return;
      const sessionId = normalizeSessionId(rawSessionId ?? runSessions.get(runId) ?? lastActiveSessionId);
      runSessions.set(runId, sessionId);
      if (api.bindCoordinatorWake) {
        try {
          sessionWakes.set(sessionId, api.bindCoordinatorWake(runId));
        } catch {
          // Ignore when called outside an active Run scope.
        }
      }
      if (api.createBoardActionGrant) {
        const cached = sessionGrants.get(sessionId);
        const expiresMs = cached ? Date.parse(cached.expiresAt) : 0;
        if (!cached || cached.runId !== runId || !Number.isFinite(expiresMs) || expiresMs - Date.now() < 120_000) {
          try {
            const issued = await api.createBoardActionGrant(runId);
            if (issued?.grant) {
              sessionGrants.set(sessionId, {
                runId,
                grant: issued.grant,
                expiresAt: issued.expiresAt,
              });
            }
          } catch {
            // Ignore when called outside an active Run scope or plugin is disposing.
          }
        }
      }
    }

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

    function resolveHostSessionDirs() {
      const dirs = new Set();
      if (api.resolveSessionPaths) {
        try {
          const probe = api.resolveSessionPaths('probe');
          if (probe?.sessionDir) {
            dirs.add(path.dirname(path.resolve(probe.sessionDir)));
          }
        } catch {
          // Ignore if host rejects probe segment.
        }
      }
      dirs.add(path.join(api.workspaceRoot, '.saturn', 'sessions'));
      return [...dirs];
    }

    async function discoverDiskSessionIds() {
      const found = new Set(sessions.keys());
      for (const sessionsDir of resolveHostSessionDirs()) {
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
      getBoardActionGrant: async (requestedSessionId) => {
        const targetId = requestedSessionId
          ? normalizeSessionId(requestedSessionId)
          : boardProvider.getDefaultSessionId();
        const entry = sessionGrants.get(targetId);
        if (!entry) return undefined;
        const expiresMs = Date.parse(entry.expiresAt);
        if (!Number.isFinite(expiresMs) || expiresMs <= Date.now()) {
          sessionGrants.delete(targetId);
          return undefined;
        }
        return entry;
      },
      watchRoot: async () => {
        if (api.resolveSessionPaths) {
          try {
            const probe = api.resolveSessionPaths('probe');
            if (probe?.sessionDir) {
              const dataRoot = path.dirname(path.dirname(path.resolve(probe.sessionDir)));
              if (existsSync(dataRoot)) {
                return dataRoot;
              }
            }
          } catch {
            // Fall back to workspaceRoot when session data root does not exist yet.
          }
        }
        return api.workspaceRoot;
      },
    };

    const service = createBoardService(boardProvider, settings.boardPort, undefined, api.logger, {
      ...(boardToken ? { boardToken } : {}),
      ...(boardPublicHost ? { boardPublicHost } : {}),
    });

    let disposed = false;
    async function ensureBoardStarted({ failOnError = false } = {}) {
      try {
        const url = await service.start();
        if (!disposed) api.reportStatus?.({ boardUrl: url });
        return url;
      } catch (error) {
        if (!disposed) api.reportStatus?.(undefined);
        if (failOnError) throw error;
        if (disposed) return;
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
      const assigned = findChallengeByWorkSubpath(snapshot.challenges, workSubpath);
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

    const RETRYABLE_SAFE_PLATFORM_TOOLS = new Set(['ctf_platform_sync']);
    function invoke(handler, effect, toolName = '') {
      return {
        async invoke(input, context) {
          try {
            const session = await getSession(context?.sessionId);
            await trackRunActivity(context?.runId, session.sessionId);
            const data = redact(await handler(input, context, session));
            const resolvedEffect =
              typeof effect === 'function' ? effect(data) : effect === 'read' ? 'none' : 'applied';
            return good(data, resolvedEffect);
          } catch (error) {
            if (typeof error.code !== 'string' || /^[A-Z0-9_]+$/u.test(error.code) === false)
              return bad(fail('CTF_OPERATION_FAILED', 'The operation failed.'));
            const retryable =
              error.code === 'PLATFORM_UNREACHABLE' &&
              (effect === 'read' || RETRYABLE_SAFE_PLATFORM_TOOLS.has(toolName));
            return bad(fail(error.code, redact(error.message)), { retryable });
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
        invoke(handler, effects, name),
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
        const isQueryTool = name === 'ctf_query_ledger';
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
              properties: {
                ...definition.inputSchema.properties,
                challengeId,
                ...(isQueryTool
                  ? {
                      includeRelated: {
                        type: 'boolean',
                        description:
                          'Include read-only verified facts from sibling challenges sharing identical attachments (default true when relatedChallenges exist).',
                      },
                    }
                  : {}),
              },
            },
            effects: definition.effects === 'read' ? 'read' : 'non_idempotent_write',
            supportsIdempotencyKey: false,
          },
          {
            async invoke(input, context) {
              try {
                const session = await getSession(context?.sessionId);
                const { challengeId: requested, includeRelated, ...fields } = input;
                const assignment = await api.resolveWorkspaceAssignment?.(context);
                if (!requested && assignment?.role === 'main')
                  throw fail('INVALID_INPUT', 'Provide the challengeId for this ledger operation.');
                const [challenge] = await accessible(session, requested, context, assignment);
                const { id } = challenge;
                await prepareLedger(session, id);
                const handler = session.ledgerHandlers.get(definition.name);
                const forwardFields = { ...fields };
                if (
                  (name === 'ctf_record_fact' || name === 'ctf_record_hypothesis') &&
                  !(typeof forwardFields.author_role === 'string' && forwardFields.author_role.trim())
                ) {
                  const knownMemberId = context?.agentSessionId
                    ? agentMemberIds.get(context.agentSessionId)
                    : undefined;
                  forwardFields.author_role =
                    knownMemberId ||
                    (assignment?.role === 'main'
                      ? 'main'
                      : challenge.worker && challenge.worker !== 'main'
                        ? challenge.worker
                        : assignment?.workSubpath
                          ? `worker:${normalizeSubpath(assignment.workSubpath)}`
                          : 'worker');
                }
                const value = await handler.invoke(forwardFields, {
                  ...context,
                  runId: id,
                  checkpointSourceRunId: undefined,
                });
                if (
                  isQueryTool &&
                  includeRelated !== false &&
                  value?.outcome?.status === 'success' &&
                  Array.isArray(challenge.relatedChallenges) &&
                  challenge.relatedChallenges.length > 0
                ) {
                  const relatedVerifiedFacts = [];
                  for (const rel of challenge.relatedChallenges) {
                    try {
                      const peer = await readLedger(session.sessionId, rel.id);
                      const verified = (peer.facts ?? [])
                        .filter((fact) => fact.confidence === 'verified')
                        .slice(-20)
                        .map(({ id: fid, category, summary, evidence }) => ({
                          id: fid,
                          category,
                          summary,
                          ...(evidence ? { evidence } : {}),
                        }));
                      if (verified.length > 0) {
                        relatedVerifiedFacts.push({
                          challengeId: rel.id,
                          sharedAttachments: rel.sharedAttachments,
                          facts: verified,
                        });
                      }
                    } catch {
                      // Skip unreadable sibling ledgers.
                    }
                  }
                  if (relatedVerifiedFacts.length > 0 && value.outcome.data && typeof value.outcome.data === 'object') {
                    const augmented = redact({
                      ...value.outcome.data,
                      relatedVerifiedFacts,
                    });
                    return good(augmented, value.effect);
                  }
                }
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

    api.registerContextProvider?.(
      {
        id: 'ctf:fact-ledger',
        version: '1',
        phase: 'extensions',
        priority: 20,
        required: false,
        timeoutMs: 2000,
        async collect(input) {
          const empty = {
            providerId: 'ctf:fact-ledger',
            version: '1',
            prompt: [],
            background: [],
            tools: [],
            relevantTurnIds: [],
          };
          if (disposed) return empty;
          const turnKey = `${input?.runId ?? ''}:${input?.agentSessionId ?? ''}:${input?.turnId ?? ''}`;
          let rendered;
          if (hasActiveTurnContinuation(input) && ledgerTurnSnapshots.has(turnKey)) {
            rendered = ledgerTurnSnapshots.get(turnKey);
          } else {
            try {
              const session = await getSession(input?.sessionId);
              const assignment = await api.resolveWorkspaceAssignment?.({
                runId: input?.runId,
                agentSessionId: input?.agentSessionId,
              });
              const snapshot = await session.board.snapshot();
              if (assignment?.role === 'worker') {
                const workSubpath = normalizeSubpath(assignment.workSubpath);
                const bound = workSubpath ? findChallengeByWorkSubpath(snapshot.challenges, workSubpath) : undefined;
                if (bound) {
                  const state = await session.ledger.loadState(bound.id);
                  rendered = redact(
                    renderLedgerXml(state, DEFAULT_LEDGER_MAX_BYTES, {
                      tagName: 'ctf_fact_ledger',
                      queryToolName: 'ctf_query_ledger',
                      challengeId: bound.id,
                    }),
                  );
                } else {
                  rendered = '';
                }
              } else if (assignment?.role === 'main') {
                // Skip coordinator prefix background injection until Saturn supports suffix placement
                // for plugin ContextProviders (Saturn#140): mutating initialBackground across main
                // turns triggers prefix_changed resets and invalidates the coordinator prompt cache.
                // Coordinator reads fresh ledger state via ctf_query_ledger (tail-appended tool output).
                rendered = '';
              } else {
                rendered = '';
              }
            } catch {
              rendered = '';
            }
            rememberLedgerTurnSnapshot(turnKey, rendered);
          }
          if (!rendered) return empty;
          return {
            ...empty,
            background: [
              {
                id: 'ctf:fact-ledger',
                source: 'ctf:fact-ledger',
                priority: 20,
                required: false,
                placement: 'suffix',
                text: rendered,
              },
            ],
          };
        },
      },
      { scope: { kind: 'global' } },
    );

    register(
      'ctf_scan_workspace',
      'Index local and session challenge directories (including category-nested folders and nested attachments) and mirror them into the coordinator workspace.',
      schema({}),
      'write',
      async (_input, context, session) => {
        const url = await ensureBoardStarted();
        const scanRoot = session.board.assetsRoot ?? session.board.root;
        const scanned = await scanWorkspace(scanRoot, api.workspaceRoot);
        const snapshot = await session.board.merge(scanned, { pruneSupersededContainers: true });
        const scannedSubpaths = deduplicateNestedSubpaths(scanned.map((item) => item.workSubpath));
        const sandboxSync =
          scannedSubpaths.length > 0
            ? await syncSubpathsToMainSandbox(context, session.sessionId, scannedSubpaths, { markRunSynced: true })
            : undefined;
        const rootFiles = await listWorkspaceRootFiles(api.workspaceRoot);
        void service.publish(session.sessionId);
        return {
          ...snapshot,
          ...(url ? { url } : {}),
          ...(rootFiles.length > 0 ? { rootFiles } : {}),
          ...(sandboxSync
            ? {
                mainWorkspaceSynced: !sandboxSync.partial,
                ...(sandboxSync.partial
                  ? { mainWorkspacePartial: true, mainWorkspaceSkipped: sandboxSync.skipped }
                  : {}),
              }
            : {}),
          workerPathHint:
            'Each worker sandbox mounts its assigned workSubpath directly at /workspace (refer to files relative to /workspace and do not prepend workSubpath in worker task prompts). In main, mirrored challenge folders live under /workspace/<workSubpath>.',
        };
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
        const registeredSubpaths = deduplicateNestedSubpaths(items.map((item) => item.workSubpath));
        const sandboxSync =
          registeredSubpaths.length > 0
            ? await syncSubpathsToMainSandbox(_context, session.sessionId, registeredSubpaths)
            : undefined;
        void service.publish(session.sessionId);
        return {
          ...(url ? { url } : {}),
          revision: snapshot.revision,
          registered: items.length,
          total: snapshot.challenges.length,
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
        const assignment = await api.resolveWorkspaceAssignment?.(context);
        const accessibleChallenges = await accessible(session, input.challengeId, context, assignment);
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
        const nowStatusMs = Date.now();
        const isCompactList = input.compact === true && !input.challengeId;
        const challenges = (
          isCompactList
            ? filtered.map(
                ({
                  description: _description,
                  attachmentHashes: _hashes,
                  rejectedHashes: _rejectedHashes,
                  attachments,
                  artifacts,
                  summary,
                  ...rest
                }) => {
                  const compactSummary =
                    typeof summary === 'string' && summary.trim()
                      ? clipTextUtf8(summary.replace(/\s+/g, ' ').trim(), COMPACT_SUMMARY_MAX_BYTES)
                      : undefined;
                  return {
                    ...rest,
                    ...(Array.isArray(attachments) && attachments.length > 0
                      ? { attachmentCount: attachments.length }
                      : {}),
                    ...(Array.isArray(artifacts) && artifacts.length > 0
                      ? { artifactCount: artifacts.length }
                      : {}),
                    ...(compactSummary ? { summary: compactSummary } : {}),
                  };
                },
              )
            : filtered.map(({ attachmentHashes: _hashes, rejectedHashes: _rejectedHashes, ...rest }) => rest)
        ).map((rawItem) => {
          const item =
            rawItem.status === 'running' && rawItem.startedAt
              ? {
                  ...rawItem,
                  elapsedMs: (rawItem.elapsedMs ?? 0) + Math.max(0, nowStatusMs - Date.parse(rawItem.startedAt)),
                }
              : rawItem;
          return (item.dispatchCount ?? 0) >= 2 && item.status !== 'solved'
            ? {
                ...item,
                retryBudgetWarning: true,
                reDispatchAudit: {
                  dispatchCount: item.dispatchCount,
                  ...(item.rejectedAttempts ? { rejectedAttempts: item.rejectedAttempts } : {}),
                  ...(Array.isArray(item.lockedHints) && item.lockedHints.length > 0
                    ? { lockedHintCount: item.lockedHints.length }
                    : {}),
                  ...(Array.isArray(item.relatedChallenges) && item.relatedChallenges.length > 0
                    ? { relatedChallengeIds: item.relatedChallenges.map((rel) => rel.id) }
                    : {}),
                  ...(!isCompactList
                    ? {
                        guidance:
                          'Multiple dispatches without solve: before repeating prior tactics, verify foundational assumptions (parser/wire format against binary, full coverage of all response IDs/fields, locked platform hints, or verified facts from related challenges).',
                      }
                    : {}),
                },
              }
            : item;
        });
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
        let workerDiagnostics;
        if (assignment?.role === 'main' && api.queryToolExecutions) {
          try {
            const page = await api.queryToolExecutions({ limit: 50 });
            const stats = new Map();
            const nowMs = Date.now();
            for (const [memberId, startedMs] of workerStartedAt.entries()) {
              stats.set(memberId, {
                memberId,
                settledCalls: 0,
                elapsedMs: Math.max(0, nowMs - startedMs),
                errorCount: 0,
                shellTimeouts: 0,
                unknownEffectCount: 0,
              });
            }
            for (const [memberId, termination] of workerTerminations.entries()) {
              if (!stats.has(memberId)) {
                stats.set(memberId, {
                  memberId,
                  settledCalls: 0,
                  errorCount: 0,
                  shellTimeouts: 0,
                  unknownEffectCount: 0,
                  lastStatus: termination.status,
                });
              } else {
                stats.get(memberId).lastStatus = termination.status;
              }
            }
            for (const record of page?.records ?? []) {
              if (record.role === 'main') continue;
              const key = record.memberId || record.agentSessionId;
              if (!key) continue;
              let entry = stats.get(key);
              if (!entry) {
                const startedMs = workerStartedAt.get(key);
                const termination = workerTerminations.get(key);
                entry = {
                  memberId: key,
                  settledCalls: 0,
                  ...(startedMs !== undefined ? { elapsedMs: Math.max(0, nowMs - startedMs) } : {}),
                  errorCount: 0,
                  shellTimeouts: 0,
                  unknownEffectCount: 0,
                  ...(termination ? { lastStatus: termination.status } : {}),
                };
                stats.set(key, entry);
              }
              entry.settledCalls += 1;
              if (record.effect === 'unknown') {
                entry.unknownEffectCount += 1;
              }
              if (record.outcome?.status && record.outcome.status !== 'success') {
                entry.errorCount += 1;
                const code = record.outcome.error?.code ?? record.outcome.status;
                if (record.toolName === 'shell' && code === 'TIMEOUT') {
                  entry.shellTimeouts += 1;
                }
                entry.lastError = {
                  toolName: record.toolName,
                  code,
                  ...(record.effect === 'unknown' ? { effect: 'unknown' } : {}),
                  ...(record.outcome.error?.message
                    ? { message: redact(String(record.outcome.error.message).slice(0, 200)) }
                    : {}),
                };
              }
            }
            const flagged = [...stats.values()].filter(
              (entry) =>
                entry.errorCount > 0 ||
                entry.unknownEffectCount > 0 ||
                (entry.lastStatus && entry.lastStatus !== 'completed') ||
                entry.settledCalls >= 25 ||
                (typeof entry.elapsedMs === 'number' && entry.elapsedMs >= 600_000),
            );
            if (flagged.length > 0) workerDiagnostics = flagged;
          } catch {
            // Diagnostics are best-effort and skipped outside an active Run scope.
          }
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
          ...(workerDiagnostics ? { workerDiagnostics } : {}),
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
        [],
      ),
      'write',
      async ({ challengeId: requestedId, ...patch }, context, session) => {
        const assignment = await api.resolveWorkspaceAssignment?.(context);
        if (!requestedId && assignment?.role === 'main') {
          throw fail('INVALID_INPUT', 'Provide the challengeId for this board update.');
        }
        const [challenge] = await accessible(session, requestedId, context, assignment);
        const id = challenge.id;
        if (
          assignment?.role === 'main' &&
          typeof patch.worker === 'string' &&
          patch.worker.trim().toLowerCase() === 'main'
        ) {
          delete patch.worker;
        }
        if (patch.status === 'solved' && challenge.platform && challenge.platformVerified !== true) {
          throw fail(
            'PLATFORM_VERIFICATION_REQUIRED',
            `Cannot mark platform challenge "${id}" solved via ctf_board_update before platform verification. Submit the flag with ctf_platform_submit first.`,
          );
        }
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
        baseUrl: saved.baseUrl,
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
              baseUrl: input.baseUrl,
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
              failedAttachments,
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
            if (sandboxSync && context?.runId) mainSyncedRuns.add(context.runId);
            void service.publish(session.sessionId);
            return {
              ...(url ? { url } : {}),
              revision: snapshot.revision,
              imported: snapshot.challenges.filter((item) => item.platform === session.connection.platform)
                .length,
              synced: syncedSubpaths.length,
              downloadedAttachments,
              ...(failedAttachments?.length ? { failedAttachments } : {}),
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
        ['action'],
      ),
      (data) =>
        data?.supported === false || data?.status === 'blocked' || data?.reused === true ? 'none' : 'applied',
      async (input, context, session) =>
        withPlatform(
          session,
          async () => {
            const { leases, adapter, platform } = await ensureConnected(session, context.signal);
            const assignment = await api.resolveWorkspaceAssignment?.(context);
            if (!input.challengeId && assignment?.role === 'main') {
              throw fail('INVALID_INPUT', 'Provide the challengeId for this instance operation.');
            }
            const [challenge] = await accessible(session, input.challengeId, context, assignment);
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
        ['answer'],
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
        if (!input.challengeId && assignment?.role === 'main') {
          throw fail('INVALID_INPUT', 'Provide the challengeId for this submission.');
        }
        const [challenge] = await accessible(session, input.challengeId, context, assignment);
        const remoteId = resolveRemoteChallengeId(challenge, session.connection);
        const answerFingerprint = createHash('sha256').update(normalized, 'utf8').digest('hex').slice(0, 16);

        if (
          session.wrongAnswers.get(challenge.id)?.has(normalized) ||
          (Array.isArray(challenge.rejectedHashes) && challenge.rejectedHashes.includes(answerFingerprint))
        ) {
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
                platformVerified: true,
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
              const prevHashes = Array.isArray(challenge.rejectedHashes) ? challenge.rejectedHashes : [];
              const nextHashes = prevHashes.includes(answerFingerprint)
                ? prevHashes
                : [...prevHashes.slice(-63), answerFingerprint];
              const revertPatch =
                challenge.status === 'solved' && challenge.platformVerified !== true ? { status: 'queued' } : {};
              await session.board.update(challenge.id, {
                ...revertPatch,
                rejectedAttempts: (challenge.rejectedAttempts ?? 0) + 1,
                rejectedHashes: nextHashes,
              });
              void service.publish(session.sessionId);
              return {
                submitted: true,
                correct: false,
                status: 'incorrect',
                challengeId: challenge.id,
                title: challenge.title,
                ...(revertPatch.status ? { boardStatus: revertPatch.status } : {}),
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

      registerGdbTools(
        api,
        gdbManager,
        (context) => ({
          runId: context?.runId,
          agentSessionId: context?.agentSessionId,
          memberId: context?.agentSessionId ? agentMemberIds.get(context.agentSessionId) : undefined,
          localCwd: api.workspaceRoot,
        }),
        { source, toolOptions: workerScope },
      );

      api.onWorkerLifecycle?.(async (event) => {
      await trackRunActivity(event.runId, event.sessionId);
      recordUsedMemberId(event.runId, event.memberId);
      if (event.phase === 'started') {
        workerStartedAt.set(event.memberId, Date.now());
        workerTerminations.delete(event.memberId);
      } else if (event.phase === 'completed') {
        workerStartedAt.delete(event.memberId);
        if (event.runId && event.memberId) {
          await gdbManager.closeForWorker(event.runId, event.memberId);
        }
        if (event.status === 'failed' || event.status === 'interrupted') {
          if (workerTerminations.size >= 256) {
            const oldest = workerTerminations.keys().next().value;
            if (oldest !== undefined) workerTerminations.delete(oldest);
          }
          workerTerminations.set(event.memberId, { status: event.status, at: Date.now() });
        } else {
          workerTerminations.delete(event.memberId);
        }
      }
      const subpath = event.workSubpath?.trim().replaceAll('\\', '/').replace(/\/+$/, '');
      if (!subpath) return;
      const session = await getSession(event.sessionId);
      const snapshot = await session.board.snapshot();
      const challenge = findChallengeByWorkSubpath(snapshot.challenges, subpath);
      if (!challenge) return;
      const isDepth1 = !event.parentMemberId || event.parentMemberId === 'main';

      if (event.phase === 'started') {
        if (isDepth1) {
          const canonicalSubpath = normalizeSubpath(challenge.workSubpath);
          if (canonicalSubpath) {
            getActiveDepth1Set(session.sessionId, canonicalSubpath, true).add(event.memberId);
          }
          if (challenge.status === 'queued' || challenge.status === 'blocked') {
            try {
              await session.board.update(challenge.id, { status: 'running', worker: event.memberId });
              void service.publish(session.sessionId);
            } catch {
              // Ignore capacity/transition races so worker startup continues cleanly.
            }
          } else if (challenge.status === 'running' && challenge.worker !== event.memberId) {
            try {
              await session.board.update(challenge.id, { worker: event.memberId });
              void service.publish(session.sessionId);
            } catch {
              // Ignore concurrent update races.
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
          const canonicalSubpath = normalizeSubpath(challenge.workSubpath);
          const activeSet = canonicalSubpath
            ? getActiveDepth1Set(session.sessionId, canonicalSubpath, false)
            : undefined;
          activeSet?.delete(event.memberId);
          const remaining = activeSet ? [...activeSet] : [];
          if (challenge.status === 'running') {
            if (remaining.length === 0) {
              patch.status = 'queued';
            } else if (challenge.worker === event.memberId || challenge.worker === 'main') {
              patch.worker = remaining[remaining.length - 1];
            }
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

    api.registerHook?.({
      id: 'ctf-policy-guard',
      async beforeModelRequest(request) {
        await trackRunActivity(request?.runId, request?.sessionId);
        return undefined;
      },
      async evaluateToolPermission(request, permission) {
        if (request?.agentSessionId && typeof request?.memberId === 'string' && request.memberId.trim()) {
          agentMemberIds.set(request.agentSessionId, request.memberId.trim());
        }
        if (request?.role === 'worker' && request?.runId && typeof request?.memberId === 'string') {
          recordUsedMemberId(request.runId, request.memberId);
        }
        if (permission.decision === 'deny') return permission;
        const toolName = request?.definition?.name;
        const args = request?.arguments;
        if (request?.role === 'main' && MAIN_WORKSPACE_READ_TOOLS.has(toolName)) {
          await ensureMainLocalWorkspaceSynced(request);
        }
        if (request?.role === 'worker' && (toolName === 'shell' || toolName === 'start_process') && args && typeof args === 'object') {
          const cmdStr =
            typeof args.command === 'string'
              ? args.command
              : Array.isArray(args.argv)
                ? args.argv.join(' ')
                : typeof args.cmd === 'string'
                  ? args.cmd
                  : '';
          const gdbGuardReason = checkWorkerGdbShellGuard(cmdStr);
          if (gdbGuardReason) {
            return { decision: 'deny', reason: gdbGuardReason };
          }
        }
        if (toolName === 'spawn_team' && args && typeof args === 'object') {
          const members = Array.isArray(args.members) ? args.members : [];
          const sessionId =
            (request?.sessionId ? normalizeSessionId(request.sessionId) : undefined) ??
            (request?.runId ? runSessions.get(request.runId) : undefined) ??
            lastActiveSessionId;
          const scope = sessionId ? sessions.get(sessionId) : [...sessions.values()][0];
          const snap = scope ? await scope.board.snapshot().catch(() => undefined) : undefined;
          const registeredChallenges = snap?.challenges ?? [];
          const usedMemberIds = collectUsedMemberIds(request?.runId, registeredChallenges);
          const seenBatchIds = new Set();
          for (const member of members) {
            const memberId = typeof member?.id === 'string' ? member.id.trim() : '';
            if (!memberId) continue;
            if (seenBatchIds.has(memberId)) {
              return {
                decision: 'deny',
                reason: `Duplicate worker ID "${memberId}" within the same spawn_team call. Every member ID must be unique.`,
              };
            }
            seenBatchIds.add(memberId);
            if (usedMemberIds.has(memberId)) {
              const suggestion = suggestFreshMemberId(memberId, usedMemberIds);
              return {
                decision: 'deny',
                reason: `Worker ID "${memberId}" was already used earlier in this run/session (reusing a member ID causes INVALID_TEAM_CONFIG and aborts the run). Retry spawn_team with a fresh unique ID such as "${suggestion}".`,
              };
            }
          }
          if (request?.role === 'main') {
            const ctfMembers = members.filter((member) => {
              const modeRef = typeof member?.modeRef === 'string' ? member.modeRef.trim() : '';
              return !modeRef || modeRef === 'ctf@1';
            });
            if (ctfMembers.length > 0) {
              const registeredSubpaths = registeredChallenges
                .map((item) => item.workSubpath)
                .filter((value) => typeof value === 'string' && value.length > 0);
              const batchSubpaths = new Map();
              for (const member of ctfMembers) {
                const memberLabel = typeof member?.id === 'string' && member.id.trim() ? member.id.trim() : 'worker';
                const subpath = normalizeSubpath(member?.workSubpath);
                if (!subpath) {
                  const hint =
                    registeredSubpaths.length > 0
                      ? ` Registered workSubpaths (${registeredSubpaths.length}): ${formatRegisteredSubpaths(registeredSubpaths)}.`
                      : ' Call ctf_scan_workspace, ctf_platform_sync, or ctf_board_register first.';
                  return {
                    decision: 'deny',
                    reason: `Worker "${memberLabel}" requires a non-empty workSubpath matching a registered challenge (SANDBOX_CONFIG_INVALID).${hint}`,
                  };
                }
                let canonicalSubpath = subpath;
                if (scope) {
                  if (registeredChallenges.length === 0) {
                    return {
                      decision: 'deny',
                      reason: `No challenges are registered on the board yet for workSubpath="${subpath}". Call ctf_scan_workspace, ctf_platform_sync, or ctf_board_register BEFORE calling spawn_team.`,
                    };
                  }
                  const matched = findChallengeByWorkSubpath(registeredChallenges, subpath);
                  if (!matched) {
                    return {
                      decision: 'deny',
                      reason: `Worker "${memberLabel}" workSubpath="${subpath}" does not match any registered challenge (available (${registeredSubpaths.length}): ${formatRegisteredSubpaths(registeredSubpaths)}). Register it first or pass a registered workSubpath.`,
                    };
                  }
                  canonicalSubpath = normalizeSubpath(matched.workSubpath) || subpath;
                }
                const firstInBatch = batchSubpaths.get(canonicalSubpath);
                if (firstInBatch) {
                  return {
                    decision: 'deny',
                    reason: `Do not spawn multiple concurrent Depth-1 workers ("${firstInBatch}" and "${memberLabel}") for the same challenge workSubpath="${canonicalSubpath}". Each worker gets an isolated sandbox copy (files are not shared) and duplicate Depth-1 workers waste tokens and split findings. Spawn 1 Depth-1 worker per challenge; that worker may spawn Depth-2 helpers if needed.`,
                  };
                }
                batchSubpaths.set(canonicalSubpath, memberLabel);
                const activeForSubpath = scope
                  ? getActiveDepth1Set(scope.sessionId, canonicalSubpath, false)
                  : undefined;
                if (activeForSubpath && activeForSubpath.size > 0) {
                  return {
                    decision: 'deny',
                    reason: `Challenge workSubpath="${canonicalSubpath}" already has an active Depth-1 worker (${[...activeForSubpath].join(', ')}). Do not spawn a second concurrent Depth-1 worker on the same challenge—use team_steer_member to guide it, wait for its report, or call team_stop_member before re-dispatching.`,
                  };
                }
              }
            }
          }
          if (request?.role === 'worker' && members.length > settings.maxHelpersPerChallenge) {
            return {
              decision: 'deny',
              reason: `Depth-2 helper dispatch (${members.length}) exceeds max_helpers_per_challenge (${settings.maxHelpersPerChallenge}).`,
            };
          }
        }
        if (toolName === 'web_fetch' && args && typeof args === 'object' && typeof args.url === 'string') {
          const boardUrl = service.getUrl();
          if (boardUrl) {
            try {
              if (new URL(args.url).origin === new URL(boardUrl).origin) {
                return {
                  decision: 'deny',
                  reason: 'Do not call web_fetch against the local CTF board WebUI.',
                };
              }
            } catch {
              // Ignore malformed URLs and let the tool validate them.
            }
          }
        }
        if (
          toolName === 'web_search' &&
          settings.blockLiveWriteupSearch &&
          args &&
          typeof args === 'object' &&
          typeof args.query === 'string'
        ) {
          const sessionId =
            (request?.runId ? runSessions.get(request.runId) : undefined) ?? lastActiveSessionId;
          const scope = sessionId ? sessions.get(sessionId) : [...sessions.values()][0];
          const snap = scope ? await scope.board.snapshot().catch(() => undefined) : undefined;
          const eventTokens = extractEventTokens(snap?.metadata?.title, scope?.connection?.baseUrl);
          const challengeTitles = (snap?.challenges ?? [])
            .map((item) =>
              typeof item.title === 'string'
                ? item.title.toLowerCase().replace(/[^a-z0-9\u4e00-\u9fff]+/g, ' ').trim()
                : '',
            )
            .filter(Boolean);
          if (isLiveWriteupSearchQuery(args.query, { eventTokens, challengeTitles })) {
            return {
              decision: 'deny',
              reason:
                'Live contest writeup/solution search is blocked (ongoing competitions have no public writeups). Search for generic technical primitives, protocols, libraries, or CVEs instead of the live event or challenge name.',
            };
          }
        }
        return permission;
      },
    });

    api.registerCompletionGuard?.('ctf-completion-guard', async ({ runId }) => {
      const sessionId = runSessions.get(runId) ?? lastActiveSessionId;
      if (!sessionId) return { kind: 'allow' };
      const scope = sessions.get(sessionId);
      const activeLeases = scope?.connection?.leases.list(undefined, sessionId) ?? [];
      if (activeLeases.length > 0) {
        const ids = activeLeases.map((entry) => entry.challengeId).join(', ');
        return {
          kind: 'continue',
          reason: `Active remote challenge instance(s) still running: ${ids}`,
          input: `Before completing the Run, release all remaining active remote challenge instances (${ids}) with ctf_platform_instance(action="stop").`,
        };
      }
      return { kind: 'allow' };
    });

    api.onDispose(async () => {
      disposed = true;
      api.reportStatus?.(undefined);
      await gdbManager.closeAll();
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
      runSessions.clear();
      sessionGrants.clear();
      sessionWakes.clear();
      workerStartedAt.clear();
      workerTerminations.clear();
      agentMemberIds.clear();
      activeDepth1BySubpath.clear();
      usedMemberIdsByRun.clear();
      ledgerTurnSnapshots.clear();
      mainSyncedRuns.clear();
      pendingMainSyncs.clear();
      sessions.clear();
      pendingSessions.clear();
    });

    api.reportStatus?.({ boardPending: true });
    void ensureBoardStarted();
  },
};
