import { randomUUID } from 'node:crypto';
import { lstat, mkdir, open, readdir, realpath, rename, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';

export const STATUSES = ['queued', 'running', 'solved', 'blocked'];
const transitions = {
  queued: ['running', 'blocked', 'solved'],
  running: ['queued', 'blocked', 'solved'],
  blocked: ['queued', 'running', 'solved'],
  solved: ['queued'],
};
const descriptionNames = ['README.md', 'description.md', 'challenge.md', 'description.txt', 'README.txt'];

export function fail(code, message) {
  const error = Object.assign(new Error(message), { code });
  Object.defineProperty(error, 'ctfDomainError', { value: true });
  return error;
}

export function safeSegment(segment) {
  if (
    typeof segment !== 'string' ||
    !segment ||
    segment.length > 180 ||
    /[<>:"/\\|?*\u0000-\u001f]/u.test(segment) ||
    /^[.]|[ .]$/u.test(segment) ||
    /^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:\.|$)/iu.test(segment)
  ) {
    throw fail('INVALID_PATH', 'Expected a portable file or directory name.');
  }
  return segment;
}

async function inspect(filename) {
  return lstat(filename, { throwIfNoEntry: false }).catch((error) => {
    if (error.code !== 'ENOENT') throw error;
  });
}

export async function checkedDirectory(root, segments, create = false) {
  let child = root;
  for (const segment of segments) {
    if (segment !== '.saturn') safeSegment(segment);
    child = path.join(child, segment);
    if (create)
      await mkdir(child).catch((error) => {
        if (error.code !== 'EEXIST') throw error;
      });
    if (!(await inspect(child))?.isDirectory()) throw fail('INVALID_PATH', 'Expected a real directory.');
  }
  return child;
}

export async function checkFile(filename) {
  const entry = await inspect(filename);
  if (entry && (!entry.isFile() || entry.nlink !== 1))
    throw fail('INVALID_PATH', 'Expected a regular file with a single link.');
  return entry;
}

export async function atomicWrite(filename, data) {
  await checkFile(filename);
  const temporary = path.join(path.dirname(filename), `.${randomUUID()}.tmp`);
  try {
    await writeFile(temporary, data, { flag: 'wx', mode: 0o600 });
    await rename(temporary, filename);
  } finally {
    await rm(temporary, { force: true });
  }
}

async function readDescription(filename) {
  await checkFile(filename);
  const file = await open(filename, 'r');
  try {
    const buffer = Buffer.alloc(32_768);
    const { bytesRead } = await file.read(buffer, 0, buffer.length, 0);
    return buffer.subarray(0, bytesRead).toString('utf8');
  } finally {
    await file.close();
  }
}

async function ensureContainedDir(root, candidate, createRoot = false) {
  if (createRoot) {
    await mkdir(root, { recursive: true });
  }
  const realRoot = await realpath(root);
  const resolved = path.resolve(candidate);
  const rel = path.relative(realRoot, resolved);
  if (rel && (rel.startsWith('..') || path.isAbsolute(rel))) {
    throw fail('INVALID_PATH', 'Directory escapes workspace root.');
  }
  const parts = rel ? rel.split(path.sep).filter(Boolean) : [];
  let current = realRoot;
  for (const segment of parts) {
    current = path.join(current, segment);
    await mkdir(current).catch((error) => {
      if (error.code !== 'EEXIST') throw error;
    });
    if (!(await inspect(current))?.isDirectory()) throw fail('INVALID_PATH', 'Expected a real directory.');
  }
  return current;
}

export async function scanWorkspace(root, extraUserRoot) {
  const directories = await readdir(root, { withFileTypes: true }).catch((error) => {
    if (error?.code === 'ENOENT') return [];
    throw error;
  });
  const items = [];
  const seenIds = new Set();
  const scanDir = async (baseDir, skipNames) => {
    const entries = await readdir(baseDir, { withFileTypes: true }).catch((error) => {
      if (error?.code === 'ENOENT') return [];
      throw error;
    });
    for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
      if (!entry.isDirectory() || entry.name.startsWith('.') || entry.name === 'node_modules') continue;
      if (skipNames?.has(entry.name)) continue;
      if (seenIds.has(entry.name)) continue;
      try {
        safeSegment(entry.name);
      } catch {
        continue; // Skip directories that cannot be represented by a portable challenge ID.
      }
      const directory = await checkedDirectory(baseDir, [entry.name]);
      const files = (await readdir(directory, { withFileTypes: true }))
        .filter((file) => file.isFile() && !file.name.startsWith('.'))
        .map((file) => file.name)
        .sort();
      const descriptionFile = descriptionNames.find((name) => files.includes(name));
      seenIds.add(entry.name);
      items.push({
        id: entry.name,
        title: entry.name,
        workSubpath: entry.name,
        ...(descriptionFile
          ? {
              descriptionFile,
              description: await readDescription(path.join(directory, descriptionFile)),
            }
          : {}),
        attachments: files.filter((file) => file !== descriptionFile),
      });
    }
  };
  await scanDir(root, directories.length ? undefined : undefined);
  if (extraUserRoot && path.resolve(extraUserRoot) !== path.resolve(root)) {
    await scanDir(extraUserRoot, new Set(['sessions']));
  }
  return items;
}

export async function createBoard(workspaceRoot, settings, redact, options = {}) {
  const root = await realpath(workspaceRoot);
  const sessionRoot = options.sessionDir ? path.resolve(options.sessionDir) : undefined;
  const stateBoundary = sessionRoot ?? root;
  const isInside = (base, target) => {
    const rel = path.relative(base, target);
    return !rel.startsWith('..') && !path.isAbsolute(rel);
  };
  const customStateDir = options.stateDir ? path.resolve(options.stateDir) : undefined;
  if (customStateDir) {
    const rel = path.relative(stateBoundary, customStateDir);
    if (!rel || !isInside(stateBoundary, customStateDir)) {
      throw fail('INVALID_PATH', 'Board stateDir must stay inside workspace or session root.');
    }
  }
  const customAssetsRoot = options.assetsRoot ? path.resolve(options.assetsRoot) : undefined;
  if (customAssetsRoot) {
    if (!isInside(stateBoundary, customAssetsRoot) && !isInside(root, customAssetsRoot)) {
      throw fail('INVALID_PATH', 'Board assetsRoot must stay inside workspace or session root.');
    }
  }
  // Create state on first use so starting a Host does not write plugin files.
  const parts = ['.saturn', 'plugins', 'ctf'];
  const stateDirectoryPath = customStateDir ?? path.join(root, ...parts);
  const assetsRoot = customAssetsRoot ?? root;
  const assetsBoundary = customAssetsRoot && isInside(root, customAssetsRoot) ? root : stateBoundary;
  const filename = path.join(stateDirectoryPath, 'board.json');
  const ledgersDirectoryPath = path.join(stateDirectoryPath, 'ledgers');
  let tail = Promise.resolve();

  async function ensureStateDir(create = false) {
    if (!customStateDir) {
      for (let length = 1; length <= parts.length; length++) {
        const current = path.join(root, ...parts.slice(0, length));
        if (create) {
          await mkdir(current).catch((error) => {
            if (error.code !== 'EEXIST') throw error;
          });
        }
        const entry = await inspect(current);
        if (!entry) return undefined;
        if (!entry.isDirectory()) throw fail('INVALID_PATH', 'Expected a real board directory.');
      }
      return stateDirectoryPath;
    }
    if (create) return ensureContainedDir(stateBoundary, stateDirectoryPath, Boolean(sessionRoot));
    const baseEntry = await inspect(stateBoundary);
    if (!baseEntry) return undefined;
    if (!baseEntry.isDirectory()) throw fail('INVALID_PATH', 'Expected a real board directory.');
    const realBase = await realpath(stateBoundary);
    const rel = path.relative(realBase, stateDirectoryPath);
    if (rel.startsWith('..') || path.isAbsolute(rel)) {
      throw fail('INVALID_PATH', 'Board stateDir must stay inside workspace or session root.');
    }
    const segments = rel.split(path.sep).filter(Boolean);
    let current = realBase;
    for (const seg of segments) {
      current = path.join(current, seg);
      const entry = await inspect(current);
      if (!entry) return undefined;
      if (!entry.isDirectory()) throw fail('INVALID_PATH', 'Expected a real board directory.');
    }
    return stateDirectoryPath;
  }

  async function snapshot() {
    try {
      if (!(await ensureStateDir(false))) return empty();
      if (!(await checkFile(filename))) return empty();
      const file = await open(filename, 'r');
      try {
        const value = JSON.parse(await file.readFile('utf8'));
        if (value.version !== 1 || !Array.isArray(value.challenges) || !value.metadata) {
          throw fail('INVALID_BOARD', 'Unsupported format in board.json.');
        }
        return { ...value, settings };
      } finally {
        await file.close();
      }
    } catch (error) {
      if (error instanceof SyntaxError) throw fail('INVALID_BOARD', 'Invalid JSON in board.json.');
      throw error;
    }
  }

  function empty() {
    return {
      version: 1,
      revision: 0,
      metadata: { title: path.basename(root) || 'Saturn' },
      settings,
      challenges: [],
    };
  }

  function change(mutate) {
    const pending = tail.then(async () => {
      const board = await snapshot();
      await mutate(board);
      const next = redact({ ...board, revision: board.revision + 1 });
      await ensureStateDir(true);
      await atomicWrite(filename, `${JSON.stringify(next, null, 2)}\n`);
      return next;
    });
    tail = pending.catch(() => {});
    return pending;
  }

  function merge(items) {
    return change((board) => {
      const byId = new Map(board.challenges.map((item) => [item.id, item]));
      for (const item of items) {
        const existing = byId.get(item.id);
        if (existing?.platform && !item.platform) {
          continue;
        }
        const merged = {
          ...existing,
          ...item,
          title: item.platform ? item.title : (existing?.title ?? item.title),
          status: item.status === 'solved' ? 'solved' : (existing?.status ?? 'queued'),
        };
        if (!item.descriptionFile) {
          delete merged.descriptionFile;
          delete merged.description;
        }
        byId.set(item.id, merged);
      }
      board.challenges = [...byId.values()];
    });
  }

  return {
    root,
    assetsRoot,
    filename,
    change,
    merge,
    directory: () => ensureStateDir(true),
    ensureAssetsRoot: () => ensureContainedDir(assetsBoundary, assetsRoot, Boolean(sessionRoot)),
    ledgerDirectory: () => ensureContainedDir(stateBoundary, ledgersDirectoryPath, Boolean(sessionRoot)),
    snapshot: async () => redact(await snapshot()),
    update(challengeId, patch) {
      return change((board) => {
        const challenge = board.challenges.find((item) => item.id === challengeId);
        if (!challenge) throw fail('CHALLENGE_NOT_FOUND', 'Unknown challenge.');
        if (patch.status && patch.status !== challenge.status) {
          if (!transitions[challenge.status]?.includes(patch.status))
            throw fail('INVALID_TRANSITION', 'Invalid challenge status transition.');
          if (patch.status === 'running') {
            if (
              board.challenges.filter((item) => item.status === 'running').length >=
              settings.maxActiveChallenges
            )
              throw fail('BOARD_SLOTS_FULL', 'All active challenge slots are in use.');
            challenge.startedAt = new Date().toISOString();
            if (patch.elapsedMs === undefined) challenge.elapsedMs = 0;
          } else if (challenge.status === 'running' && challenge.startedAt && patch.elapsedMs === undefined) {
            challenge.elapsedMs = Date.now() - Date.parse(challenge.startedAt);
          }
        }
        if (patch.helpers && patch.helpers.length > settings.maxHelpersPerChallenge)
          throw fail('TOO_MANY_HELPERS', 'Helper count exceeds the configured limit.');
        if (patch.status === 'running' || (typeof patch.worker === 'string' && patch.worker.trim())) {
          const history = Array.isArray(challenge.workerHistory) ? [...challenge.workerHistory] : [];
          const nextWorker =
            typeof patch.worker === 'string' && patch.worker.trim() ? patch.worker.trim() : undefined;
          let count = typeof challenge.dispatchCount === 'number' ? challenge.dispatchCount : history.length;
          if (nextWorker) {
            if (!history.includes(nextWorker)) {
              history.push(nextWorker);
              count = Math.max(count + 1, history.length);
            }
          } else if (patch.status === 'running' && challenge.status !== 'running') {
            count += 1;
          }
          if (history.length > 0) challenge.workerHistory = history;
          if (count > 0) challenge.dispatchCount = count;
        }
        Object.assign(challenge, patch);
      });
    },
    dispose: () => tail,
  };
}
