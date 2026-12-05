import { createHash } from 'node:crypto';
import path from 'node:path';
import { atomicWrite, checkedDirectory, fail, safeSegment } from '../board.mjs';
import { ctfd } from './ctfd.mjs';
import { ctfplus } from './ctfplus.mjs';
import { gzctf } from './gzctf.mjs';
import { createTransport, numericId } from './http.mjs';
export { isContainerAlreadyGoneError } from './http.mjs';
export { createInstanceLeaseManager } from './lease.mjs';

/**
 * @typedef {object} PlatformAdapter
 * @property {(signal: AbortSignal) => Promise<void>} connect
 * @property {(signal: AbortSignal, options?: object) => Promise<object[]>} list
 * @property {(signal: AbortSignal) => Promise<object | undefined>} [metadata]
 * @property {(remoteId: string, action: 'start' | 'stop' | 'renew', signal: AbortSignal) => Promise<object>} instance
 * @property {(remoteId: string, answer: string, signal: AbortSignal) => Promise<object>} submit
 * @property {(resource: {name: string, url: URL}, signal: AbortSignal) => Promise<Buffer>} download
 */

export function resolveRemoteChallengeId(challenge, connection) {
  if (!challenge.platform || challenge.platform !== connection.platform) {
    throw fail(
      'PLATFORM_MISMATCH',
      `Challenge "${challenge.id}" is not bound to platform "${connection.platform}".`,
    );
  }
  if (connection.platform === 'ctfd') {
    const match = /^ctfd-(\d+)$/u.exec(challenge.id);
    return numericId(challenge.remoteId ?? match?.[1]);
  }
  if (connection.platform === 'gzctf') {
    const match = /^gzctf-(\d+)-(\d+)$/u.exec(challenge.id);
    if (match && connection.gameId !== undefined && match[1] !== String(connection.gameId)) {
      throw fail('PLATFORM_MISMATCH', `Challenge "${challenge.id}" belongs to a different GZCTF game.`);
    }
    return numericId(challenge.remoteId ?? match?.[2]);
  }
  if (connection.platform === 'ctfplus') {
    const match = /^ctfplus-(\d+)$/u.exec(challenge.id);
    return numericId(challenge.remoteId ?? match?.[1]);
  }
  throw fail('PLATFORM_INVALID_TYPE', 'Unsupported competition platform.');
}

/** @returns {PlatformAdapter} */
export function platformAdapter({ platform, baseUrl, auth, gameId, portalBaseUrl }, registerSecret, fetcher) {
  const transport = createTransport(baseUrl, auth, registerSecret, fetcher);
  const credentials = [auth.token, auth.cookie, auth.username && auth.password].filter(Boolean);
  if (credentials.length !== 1 || Boolean(auth.username) !== Boolean(auth.password))
    throw fail('PLATFORM_INVALID_AUTH', 'Supply a token, cookie, or username and password.');
  if (platform === 'ctfd') return ctfd(transport, auth);
  if (platform === 'gzctf') {
    if (!gameId) throw fail('PLATFORM_GAME_REQUIRED', 'GZCTF requires a game ID.');
    return gzctf(transport, auth, gameId);
  }
  if (platform === 'ctfplus') {
    return ctfplus(transport, auth, { baseUrl, gameId, portalBaseUrl, registerSecret, fetcher });
  }
  throw fail('PLATFORM_INVALID_TYPE', 'Unsupported competition platform.');
}

const SYNC_CONCURRENCY = 4;

export async function syncPlatform(adapter, platform, board, redact, signal, options = {}) {
  const meta = await adapter.metadata?.(signal).catch(() => undefined);
  const listOptions = options.challengeIds ? { challengeIds: options.challengeIds } : undefined;
  const allItems = await adapter.list(signal, listOptions);
  const categorySet =
    Array.isArray(options.categories) && options.categories.length
      ? new Set(options.categories.map((cat) => String(cat).trim().toLowerCase()).filter(Boolean))
      : undefined;
  const idSet =
    Array.isArray(options.challengeIds) && options.challengeIds.length
      ? new Set(options.challengeIds.map((id) => String(id).trim()).filter(Boolean))
      : undefined;
  const items = allItems.filter((item) => {
    const catOk =
      !categorySet ||
      [item.category, ...(Array.isArray(item.tags) ? item.tags : [])].some(
        (value) => typeof value === 'string' && value.trim() && categorySet.has(value.trim().toLowerCase()),
      );
    const idOk =
      !idSet || idSet.has(item.id) || (item.remoteId !== undefined && idSet.has(String(item.remoteId)));
    return catOk && idOk;
  });
  const downloadAttachments = options.downloadAttachments !== false;
  const merged = new Array(items.length);
  const failedAttachments = [];
  let downloadedAttachments = 0;
  let cursor = 0;

  const targetRoot = (await board.ensureAssetsRoot?.()) ?? board.assetsRoot ?? board.root;

  function renderPlatformDescription(item) {
    let text = item.description;
    if (typeof item.connectionInfo === 'string' && item.connectionInfo.trim()) {
      text += `\n\n## Connection\n\n\`${item.connectionInfo.trim()}\`\n`;
    }
    if (Array.isArray(item.hints) && item.hints.length > 0) {
      const lines = item.hints.map((hint, idx) => {
        const label = hint.title ? `${hint.title} (cost ${hint.cost ?? 0})` : `Hint ${idx + 1} (cost ${hint.cost ?? 0})`;
        return hint.content
          ? `- **${label}**: ${hint.content}`
          : `- **${label}**: [locked${hint.id !== undefined ? `, id=${hint.id}` : ''}]`;
      });
      text += `\n\n## Hints\n\n${lines.join('\n')}\n`;
    }
    return text;
  }

  async function processItem() {
    while (cursor < items.length) {
      const index = cursor++;
      signal.throwIfAborted();
      const { resources, hints, ...item } = items[index];
      if (typeof item.title !== 'string' || typeof item.description !== 'string')
        throw fail('PLATFORM_INVALID_RESPONSE', 'Invalid challenge title or description.');
      const names = new Set();
      for (const resource of resources) {
        const name = safeSegment(resource.name).normalize('NFC').toLowerCase();
        if (names.has(name)) throw fail('INVALID_PATH', 'Duplicate attachment names in a challenge.');
        names.add(name);
      }
      const directory = await checkedDirectory(targetRoot, [item.id], true);
      const descriptionFile = 'platform-description.md';
      await atomicWrite(path.join(directory, descriptionFile), redact(renderPlatformDescription(items[index])));
      let attachments;
      let attachmentHashes;
      if (downloadAttachments) {
        attachments = [];
        attachmentHashes = {};
        if (resources.length) {
          const attachmentDirectory = await checkedDirectory(directory, ['attachments'], true);
          for (const resource of resources) {
            try {
              const bytes = await adapter.download(resource, signal);
              await atomicWrite(path.join(attachmentDirectory, resource.name), bytes);
              const relPath = 'attachments/' + resource.name;
              attachments.push(relPath);
              if (bytes.length >= 64) {
                attachmentHashes[relPath] = createHash('sha256').update(bytes).digest('hex');
              }
              downloadedAttachments += 1;
            } catch (error) {
              if (signal.aborted || error?.code === 'INVALID_PATH') throw error;
              failedAttachments.push({
                challengeId: item.id,
                name: resource.name,
                code: typeof error?.code === 'string' ? error.code : 'DOWNLOAD_FAILED',
                message: redact(error instanceof Error && error.message ? error.message : 'Attachment download failed.'),
              });
            }
          }
        }
      }
      const lockedHints = Array.isArray(hints)
        ? hints
            .filter((hint) => hint && hint.locked === true)
            .map((hint) => ({
              ...(hint.id !== undefined && hint.id !== null ? { id: hint.id } : {}),
              ...(hint.title ? { title: hint.title } : {}),
              cost: typeof hint.cost === 'number' && Number.isFinite(hint.cost) ? hint.cost : 0,
            }))
        : [];
      merged[index] = {
        ...item,
        descriptionFile,
        ...(attachments !== undefined ? { attachments } : {}),
        ...(attachmentHashes && Object.keys(attachmentHashes).length > 0 ? { attachmentHashes } : {}),
        ...(lockedHints.length > 0 ? { lockedHints } : {}),
        platform,
        workSubpath: item.id,
      };
    }
  }

  const workerCount = Math.min(SYNC_CONCURRENCY, items.length);
  if (workerCount > 0) {
    await Promise.all(Array.from({ length: workerCount }, () => processItem()));
  }

  if (meta && Object.keys(meta).length) {
    await board.change((current) => {
      Object.assign(current.metadata, meta);
    });
  }
  const snapshot = await board.merge(merged);
  return {
    snapshot,
    syncedSubpaths: merged.map((entry) => entry.workSubpath),
    downloadedAttachments,
    failedAttachments,
  };
}
