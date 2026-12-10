import { createHash, randomUUID } from 'node:crypto';
import { lstat, mkdir, open, readdir, readFile, realpath, rename, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';

const MIN_SHARED_ATTACHMENT_BYTES = 64;
const MAX_HASHED_ATTACHMENT_BYTES = 20 * 1024 * 1024;

export function computeRelatedChallenges(challenges) {
  const byHash = new Map();
  for (const item of challenges) {
    const hashes = item?.attachmentHashes;
    if (!hashes || typeof hashes !== 'object') continue;
    for (const [relPath, digest] of Object.entries(hashes)) {
      if (typeof digest !== 'string' || !digest) continue;
      let entries = byHash.get(digest);
      if (!entries) byHash.set(digest, (entries = []));
      entries.push({ id: item.id, name: path.posix.basename(String(relPath).replaceAll('\\', '/')) });
    }
  }
  const mapByChallenge = new Map();
  for (const entries of byHash.values()) {
    const uniqueIds = new Set(entries.map((entry) => entry.id));
    if (uniqueIds.size < 2) continue;
    for (const source of entries) {
      let peerMap = mapByChallenge.get(source.id);
      if (!peerMap) mapByChallenge.set(source.id, (peerMap = new Map()));
      for (const peer of entries) {
        if (peer.id === source.id) continue;
        let files = peerMap.get(peer.id);
        if (!files) peerMap.set(peer.id, (files = new Set()));
        files.add(peer.name);
      }
    }
  }
  for (const item of challenges) {
    const peerMap = mapByChallenge.get(item.id);
    if (peerMap && peerMap.size > 0) {
      item.relatedChallenges = [...peerMap.entries()]
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([id, files]) => ({ id, sharedAttachments: [...files].sort() }));
    } else {
      delete item.relatedChallenges;
    }
  }
}

export const STATUSES = ['queued', 'running', 'solved', 'blocked'];
const transitions = {
  queued: ['running', 'blocked', 'solved'],
  running: ['queued', 'blocked', 'solved'],
  blocked: ['queued', 'running', 'solved'],
  solved: ['queued'],
};
const descriptionNames = [
  'README.md',
  'description.md',
  'challenge.md',
  'description.txt',
  'README.txt',
  'platform-description.md',
];

const KNOWN_CATEGORY_NAMES = new Set([
  'web',
  'pwn',
  'crypto',
  'cryptography',
  'reverse',
  'rev',
  're',
  'reversing',
  'misc',
  'miscellaneous',
  'forensics',
  'forensic',
  'osint',
  'hardware',
  'hw',
  'iot',
  'blockchain',
  'bc',
  'mobile',
  'android',
  'ios',
  'ai',
  'ml',
  'ai-ml',
  'ppc',
  'cloud',
  'pentest',
  'stego',
  'steganography',
  'network',
  'net',
  'awd',
  'awdp',
  'realworld',
  'real-world',
  'warmup',
  'welcome',
  'binary',
  'exploit',
  'exploitation',
  'kernel',
  'firmware',
  'rf',
  'sdr',
  'radio',
  'game',
  'sandbox',
  'jail',
  'pyjail',
  'escape',
  'audit',
  'code-audit',
  'smart-contract',
  'web3',
  'defi',
  'algorithm',
  'math',
  'ics',
  'scada',
  'automotive',
  'coding',
  'programming',
  'scripting',
  'data',
  'datacon',
  'secops',
  'dfir',
  'incident',
  'threat',
  'malware',
  'crackme',
  'check-in',
  'checkin',
  'signin',
  'sign-in',
  'challenges',
  'chals',
  'tasks',
  'problems',
  'questions',
  '题目',
  '附件',
  '密码',
  '逆向',
  '杂项',
  '取证',
  '隐写',
  '漏洞',
  '渗透',
  '移动',
  '工控',
  '区块链',
  '人工智能',
  '安全杂项',
  '二进制',
]);

const INTERNAL_SUBDIR_NAMES = new Set([
  'src',
  'source',
  'sources',
  'dist',
  'build',
  'out',
  'output',
  'bin',
  'lib',
  'libs',
  'include',
  'inc',
  'attachments',
  'attachment',
  'files',
  'file',
  'assets',
  'static',
  'public',
  'templates',
  'views',
  'routes',
  'app',
  'server',
  'client',
  'backend',
  'frontend',
  'webroot',
  'www',
  'html',
  'css',
  'js',
  'scripts',
  'script',
  'tools',
  'utils',
  'config',
  'configs',
  'conf',
  'etc',
  'data',
  'db',
  'database',
  'logs',
  'log',
  'deploy',
  'docker',
  'env',
  'challenge',
  'chall',
  'chal',
  'service',
  'services',
  'bot',
  'admin',
  'api',
  'cmd',
  'pkg',
  'internal',
  'test',
  'tests',
  'spec',
  'docs',
  'doc',
  'images',
  'img',
  'media',
  'vendor',
  'third_party',
  'target',
  'obj',
  'release',
  'debug',
  'rootfs',
  'fs',
  'filesystem',
  'squashfs-root',
  'extracted',
  'unpacked',
  'patches',
  'patch',
  'exploit',
  'exp',
  'solve',
  'solution',
  'writeup',
  'wp',
]);

const PROJECT_MARKER_FILES = new Set([
  'dockerfile',
  'docker-compose.yml',
  'docker-compose.yaml',
  'compose.yml',
  'compose.yaml',
  'makefile',
  'cmakelists.txt',
  'package.json',
  'cargo.toml',
  'go.mod',
  'requirements.txt',
  'pyproject.toml',
  'setup.py',
  'pom.xml',
  'build.gradle',
]);

const IGNORED_DIR_NAMES = new Set(['node_modules', '__pycache__', '.git', '.saturn']);
const MAX_CONTAINER_DEPTH = 3;
const MAX_FILE_WALK_DEPTH = 8;
const MAX_FILES_PER_CHALLENGE = 500;
const MAX_HASHED_FILES_PER_CHALLENGE = 64;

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

async function canonicalizeTarget(targetPath) {
  const resolved = path.resolve(targetPath);
  const tail = [];
  let cursor = resolved;
  while (true) {
    try {
      const real = await realpath(cursor);
      return tail.length ? path.join(real, ...tail.reverse()) : real;
    } catch (error) {
      if (error?.code !== 'ENOENT') throw error;
      const parent = path.dirname(cursor);
      if (parent === cursor) return resolved;
      tail.push(path.basename(cursor));
      cursor = parent;
    }
  }
}

async function ensureRealDirectoryChain(targetDir) {
  const resolved = path.resolve(targetDir);
  const missing = [];
  let cursor = resolved;
  while (true) {
    const entry = await inspect(cursor);
    if (entry) {
      if (!entry.isDirectory()) throw fail('INVALID_PATH', 'Expected a real directory.');
      break;
    }
    const parent = path.dirname(cursor);
    if (parent === cursor) throw fail('INVALID_PATH', 'Expected a real directory.');
    missing.push(path.basename(cursor));
    cursor = parent;
  }
  let current = await realpath(cursor);
  for (const segment of missing.reverse()) {
    current = path.join(current, segment);
    await mkdir(current, { mode: 0o700 }).catch((error) => {
      if (error.code !== 'EEXIST') throw error;
    });
    if (!(await inspect(current))?.isDirectory()) throw fail('INVALID_PATH', 'Expected a real directory.');
  }
  return current;
}

async function ensureContainedDir(root, candidate, { createAnchor = false } = {}) {
  const realRoot = createAnchor ? await ensureRealDirectoryChain(root) : await realpath(root);
  const resolved = await canonicalizeTarget(candidate);
  const rel = path.relative(realRoot, resolved);
  if (rel && (rel.startsWith('..') || path.isAbsolute(rel))) {
    throw fail('INVALID_PATH', 'Directory escapes allowed root.');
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

function isKnownCategoryName(name) {
  return typeof name === 'string' && KNOWN_CATEGORY_NAMES.has(name.trim().toLowerCase());
}

function isInternalSubdirName(name) {
  return typeof name === 'string' && INTERNAL_SUBDIR_NAMES.has(name.trim().toLowerCase());
}

function isDescriptionFileName(name) {
  return descriptionNames.includes(name);
}

function isProjectMarkerFileName(name) {
  return typeof name === 'string' && PROJECT_MARKER_FILES.has(name.trim().toLowerCase());
}

function buildChallengeId(segments, seenIds) {
  const subpath = segments.join('/');
  const digest = createHash('sha256').update(subpath, 'utf8').digest('hex').slice(0, 8);
  let candidate = segments.length === 1 ? segments[0] : segments.join('--');
  if (candidate.length > 180) {
    candidate = `${candidate.slice(0, 171).replace(/[ .]+$/u, '')}-${digest}`;
  }
  if (seenIds.has(candidate)) {
    const base = candidate.length > 171 ? candidate.slice(0, 171).replace(/[ .]+$/u, '') : candidate;
    candidate = `${base}-${digest}`;
    let suffix = 2;
    while (seenIds.has(candidate)) {
      const tag = `-${digest}-${suffix}`;
      const prefix = candidate.slice(0, Math.max(1, 180 - tag.length)).replace(/[ .]+$/u, '');
      candidate = `${prefix}${tag}`;
      suffix += 1;
    }
  }
  return safeSegment(candidate);
}

function inferCategoryFromSegments(segments) {
  for (let i = segments.length - 2; i >= 0; i -= 1) {
    if (isKnownCategoryName(segments[i])) return segments[i];
  }
  if (segments.length >= 2) return segments[segments.length - 2];
  if (segments.length === 1 && isKnownCategoryName(segments[0])) return segments[0];
  return undefined;
}

async function collectFilesRecursive(directory) {
  const directFiles = [];
  const allFiles = [];
  let truncated = false;

  const walk = async (currentDir, relPrefix, depth) => {
    const entries = await readdir(currentDir, { withFileTypes: true }).catch((error) => {
      if (error?.code === 'ENOENT') return [];
      throw error;
    });
    const sorted = entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of sorted) {
      if (entry.name.startsWith('.') || IGNORED_DIR_NAMES.has(entry.name)) continue;
      if (entry.isFile()) {
        const relPath = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
        if (depth === 0) directFiles.push(entry.name);
        if (allFiles.length < MAX_FILES_PER_CHALLENGE) {
          allFiles.push(relPath);
        } else {
          truncated = true;
        }
      } else if (entry.isDirectory()) {
        if (depth + 1 > MAX_FILE_WALK_DEPTH) {
          truncated = true;
          continue;
        }
        const childDir = path.join(currentDir, entry.name);
        const info = await inspect(childDir);
        if (!info?.isDirectory()) continue;
        await walk(childDir, relPrefix ? `${relPrefix}/${entry.name}` : entry.name, depth + 1);
      }
    }
  };

  await walk(directory, '', 0);
  allFiles.sort((a, b) => a.localeCompare(b));
  directFiles.sort((a, b) => a.localeCompare(b));
  return { directFiles, allFiles, truncated };
}

function shouldDescendAsContainer(dirName, directFiles, subdirs, depth) {
  if (depth >= MAX_CONTAINER_DEPTH || subdirs.length === 0) return false;
  if (directFiles.some(isProjectMarkerFileName)) return false;
  const hasNonInternalSubdir = subdirs.some((name) => !isInternalSubdirName(name));
  if (!hasNonInternalSubdir) return false;
  if (directFiles.length === 0) return true;
  if (isKnownCategoryName(dirName) && directFiles.every(isDescriptionFileName)) return true;
  return false;
}

export async function listTopLevelWorkspaceDirs(root, skipNames) {
  const entries = await readdir(root, { withFileTypes: true }).catch((error) => {
    if (error?.code === 'ENOENT') return [];
    throw error;
  });
  const dirs = [];
  for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
    if (!entry.isDirectory() || entry.name.startsWith('.') || IGNORED_DIR_NAMES.has(entry.name)) continue;
    if (skipNames?.has(entry.name)) continue;
    try {
      safeSegment(entry.name);
      await checkedDirectory(root, [entry.name]);
    } catch {
      continue;
    }
    dirs.push(entry.name);
  }
  return dirs;
}

export async function listWorkspaceRootFiles(root) {
  const entries = await readdir(root, { withFileTypes: true }).catch((error) => {
    if (error?.code === 'ENOENT') return [];
    throw error;
  });
  return entries
    .filter((entry) => entry.isFile() && !entry.name.startsWith('.'))
    .map((entry) => entry.name)
    .sort((a, b) => a.localeCompare(b));
}

export async function scanWorkspace(root, extraUserRoot) {
  const items = [];
  const seenIds = new Set();
  const seenSubpaths = new Set();

  const indexLeafChallenge = async (directory, segments) => {
    const workSubpath = segments.join('/');
    if (seenSubpaths.has(workSubpath)) return;
    const { directFiles, allFiles } = await collectFilesRecursive(directory);
    const descriptionFile = descriptionNames.find((name) => directFiles.includes(name));
    const attachments = allFiles.filter((file) => file !== descriptionFile);
    const attachmentHashes = {};
    let hashedCount = 0;
    for (const file of attachments) {
      if (hashedCount >= MAX_HASHED_FILES_PER_CHALLENGE) break;
      const full = path.join(directory, ...file.split('/'));
      const stat = await inspect(full);
      if (stat?.isFile() && stat.size >= MIN_SHARED_ATTACHMENT_BYTES && stat.size <= MAX_HASHED_ATTACHMENT_BYTES) {
        const bytes = await readFile(full);
        attachmentHashes[file] = createHash('sha256').update(bytes).digest('hex');
        hashedCount += 1;
      }
    }
    const id = buildChallengeId(segments, seenIds);
    const category = inferCategoryFromSegments(segments);
    seenIds.add(id);
    seenSubpaths.add(workSubpath);
    items.push({
      id,
      title: segments[segments.length - 1],
      workSubpath,
      ...(category ? { category } : {}),
      ...(descriptionFile
        ? {
            descriptionFile,
            description: await readDescription(path.join(directory, descriptionFile)),
          }
        : {}),
      attachments,
      ...(Object.keys(attachmentHashes).length > 0 ? { attachmentHashes } : {}),
    });
  };

  const scanNode = async (baseDir, segments, depth) => {
    const directory = await checkedDirectory(baseDir, segments);
    const entries = await readdir(directory, { withFileTypes: true }).catch((error) => {
      if (error?.code === 'ENOENT') return [];
      throw error;
    });
    const directFiles = [];
    const subdirs = [];
    for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
      if (entry.name.startsWith('.') || IGNORED_DIR_NAMES.has(entry.name)) continue;
      if (entry.isFile()) {
        directFiles.push(entry.name);
      } else if (entry.isDirectory()) {
        try {
          safeSegment(entry.name);
        } catch {
          continue;
        }
        subdirs.push(entry.name);
      }
    }
    const dirName = segments[segments.length - 1];
    if (shouldDescendAsContainer(dirName, directFiles, subdirs, depth)) {
      for (const childName of subdirs) {
        await scanNode(baseDir, [...segments, childName], depth + 1);
      }
      return;
    }
    await indexLeafChallenge(directory, segments);
  };

  const scanDir = async (baseDir, skipNames) => {
    const entries = await readdir(baseDir, { withFileTypes: true }).catch((error) => {
      if (error?.code === 'ENOENT') return [];
      throw error;
    });
    for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
      if (!entry.isDirectory() || entry.name.startsWith('.') || IGNORED_DIR_NAMES.has(entry.name)) continue;
      if (skipNames?.has(entry.name)) continue;
      try {
        safeSegment(entry.name);
      } catch {
        continue; // Skip directories that cannot be represented by a portable challenge ID.
      }
      await scanNode(baseDir, [entry.name], 0);
    }
  };
  await scanDir(root, undefined);
  if (extraUserRoot && path.resolve(extraUserRoot) !== path.resolve(root)) {
    await scanDir(extraUserRoot, new Set(['sessions']));
  }
  return items;
}

export async function createBoard(workspaceRoot, settings, redact, options = {}) {
  const root = await realpath(workspaceRoot);
  const sessionAnchor = options.sessionDir ? await canonicalizeTarget(options.sessionDir) : undefined;
  const stateAnchor = sessionAnchor ?? root;
  const isInside = (base, target) => {
    const rel = path.relative(base, target);
    return !rel.startsWith('..') && !path.isAbsolute(rel);
  };
  const customStateDir = options.stateDir ? await canonicalizeTarget(options.stateDir) : undefined;
  if (customStateDir) {
    const rel = path.relative(stateAnchor, customStateDir);
    if (!rel || !isInside(stateAnchor, customStateDir)) {
      throw fail(
        'INVALID_PATH',
        sessionAnchor
          ? 'Board stateDir must stay inside session root.'
          : 'Board stateDir must stay inside workspace root.',
      );
    }
  }
  const customAssetsRoot = options.assetsRoot ? await canonicalizeTarget(options.assetsRoot) : undefined;
  if (customAssetsRoot) {
    if (!isInside(stateAnchor, customAssetsRoot) && !isInside(root, customAssetsRoot)) {
      throw fail(
        'INVALID_PATH',
        sessionAnchor
          ? 'Board assetsRoot must stay inside session root.'
          : 'Board assetsRoot must stay inside workspace root.',
      );
    }
  }
  // Create state on first use so starting a Host does not write plugin files.
  const parts = ['.saturn', 'plugins', 'ctf'];
  const stateDirectoryPath = customStateDir ?? path.join(root, ...parts);
  const assetsRoot = customAssetsRoot ?? root;
  const assetsAnchor = customAssetsRoot && isInside(root, customAssetsRoot) ? root : stateAnchor;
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
    if (create) {
      return ensureContainedDir(stateAnchor, stateDirectoryPath, {
        createAnchor: Boolean(sessionAnchor),
      });
    }
    const anchorEntry = await inspect(stateAnchor);
    if (!anchorEntry) return undefined;
    if (!anchorEntry.isDirectory()) throw fail('INVALID_PATH', 'Expected a real board directory.');
    const rel = path.relative(stateAnchor, stateDirectoryPath);
    const segments = rel.split(path.sep).filter(Boolean);
    let current = stateAnchor;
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

  function merge(items, options = {}) {
    return change((board) => {
      const byId = new Map(board.challenges.map((item) => [item.id, item]));
      if (options.pruneSupersededContainers && items.length > 0) {
        const scannedSubpaths = items
          .map((item) =>
            typeof item?.workSubpath === 'string' ? item.workSubpath.trim().replaceAll('\\', '/').replace(/\/+$/, '') : '',
          )
          .filter(Boolean);
        const incomingIds = new Set(items.map((item) => item.id));
        for (const [id, existing] of [...byId.entries()]) {
          if (incomingIds.has(id)) continue;
          if (existing?.platform || existing?.status === 'running' || existing?.status === 'solved') continue;
          if ((existing?.attachments?.length ?? 0) > 0 || existing?.description) continue;
          const existingSubpath =
            typeof existing?.workSubpath === 'string'
              ? existing.workSubpath.trim().replaceAll('\\', '/').replace(/\/+$/, '')
              : '';
          if (!existingSubpath) continue;
          if (scannedSubpaths.some((sub) => sub.startsWith(`${existingSubpath}/`))) {
            byId.delete(id);
          }
        }
      }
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
        if (item.platform && item.status === 'solved') {
          merged.platformVerified = true;
        }
        if (item.platform && !item.lockedHints) {
          delete merged.lockedHints;
        }
        if (item.attachments === undefined && existing?.attachments !== undefined) {
          merged.attachments = existing.attachments;
        }
        if (item.attachmentHashes === undefined && existing?.attachmentHashes !== undefined) {
          merged.attachmentHashes = existing.attachmentHashes;
        }
        if (!item.descriptionFile) {
          delete merged.descriptionFile;
          delete merged.description;
        }
        byId.set(item.id, merged);
      }
      board.challenges = [...byId.values()];
      computeRelatedChallenges(board.challenges);
    });
  }

  return {
    root,
    assetsRoot,
    filename,
    change,
    merge,
    directory: () => ensureStateDir(true),
    ensureAssetsRoot: () =>
      ensureContainedDir(assetsAnchor, assetsRoot, { createAnchor: Boolean(sessionAnchor) && assetsAnchor !== root }),
    ledgerDirectory: () =>
      ensureContainedDir(stateAnchor, ledgersDirectoryPath, { createAnchor: Boolean(sessionAnchor) }),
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
            if (patch.elapsedMs === undefined && challenge.elapsedMs === undefined) challenge.elapsedMs = 0;
          } else if (challenge.status === 'running' && challenge.startedAt && patch.elapsedMs === undefined) {
            const delta = Math.max(0, Date.now() - Date.parse(challenge.startedAt));
            challenge.elapsedMs = (challenge.elapsedMs ?? 0) + delta;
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
              const attachingToUnassignedRun =
                challenge.status === 'running' && !challenge.worker && history.length === 0 && count === 1;
              history.push(nextWorker);
              count = attachingToUnassignedRun
                ? Math.max(count, history.length)
                : Math.max(count + 1, history.length);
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
