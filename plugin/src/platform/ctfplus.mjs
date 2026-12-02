import { randomUUID } from 'node:crypto';
import { fail, safeSegment } from '../board.mjs';
import {
  checkCaptcha,
  createTransport,
  isContainerAlreadyGoneError,
  jsonResponse,
  normalizeContainerInfo,
  numericId,
} from './http.mjs';

const KNOWN_CATEGORIES = new Set([
  'web',
  'misc',
  'reverse',
  'pwn',
  'crypto',
  'ai安全',
  'ai',
  'mobile',
  'forensics',
  'iot',
  'blockchain',
  'osint',
  'hardware',
  'cloud',
  'awdp',
  'pentest',
]);

const DETAIL_CONCURRENCY = 6;

function unwrapEnvelope(payload, fallbackMsg) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw fail('PLATFORM_INVALID_RESPONSE', fallbackMsg);
  }
  if ('code' in payload && payload.code !== 200) {
    const msg =
      typeof payload.msg === 'string' && payload.msg.trim()
        ? payload.msg.trim()
        : typeof payload.message === 'string' && payload.message.trim()
          ? payload.message.trim()
          : fallbackMsg;
    if (payload.code === 401) throw fail('PLATFORM_AUTH_FAILED', msg);
    checkCaptcha(msg, payload.code);
    throw Object.assign(fail('PLATFORM_HTTP_ERROR', msg), {
      status: payload.code,
      apiCode: payload.code,
      apiMsg: msg,
    });
  }
  return 'data' in payload ? payload.data : payload;
}

function renderInline(nodes) {
  if (!Array.isArray(nodes)) return '';
  return nodes
    .map((node) => {
      if (!node || typeof node !== 'object') return '';
      if (node.type === 'text') return String(node.text ?? '');
      if (node.type === 'hardBreak') return '\n';
      if (node.content) return renderInline(node.content);
      return '';
    })
    .join('');
}

function renderRichNodes(nodes) {
  if (!Array.isArray(nodes)) return [];
  const blocks = [];
  for (const node of nodes) {
    if (!node || typeof node !== 'object') continue;
    if (node.type === 'paragraph') {
      const line = renderInline(node.content).trim();
      if (line) blocks.push(line);
    } else if (node.type === 'heading') {
      const level = Math.min(6, Math.max(1, Number(node.attrs?.level ?? 2) || 2));
      const line = renderInline(node.content).trim();
      if (line) blocks.push(`${'#'.repeat(level)} ${line}`);
    } else if (node.type === 'codeBlock') {
      const lang = typeof node.attrs?.language === 'string' ? node.attrs.language : '';
      const code = renderInline(node.content);
      blocks.push(`\`\`\`${lang}\n${code}\n\`\`\``);
    } else if (node.type === 'bulletList' || node.type === 'orderedList') {
      const items = Array.isArray(node.content) ? node.content : [];
      const lines = items
        .map((item, idx) => {
          const text = renderRichNodes(item.content).join('\n').trim();
          if (!text) return '';
          return node.type === 'orderedList' ? `${idx + 1}. ${text}` : `- ${text}`;
        })
        .filter(Boolean);
      if (lines.length) blocks.push(lines.join('\n'));
    } else if (node.type === 'blockquote') {
      const inner = renderRichNodes(node.content)
        .join('\n')
        .split('\n')
        .map((line) => `> ${line}`)
        .join('\n');
      if (inner) blocks.push(inner);
    } else if (node.content) {
      const nested = renderRichNodes(node.content).join('\n\n').trim();
      if (nested) blocks.push(nested);
    } else if (typeof node.text === 'string' && node.text.trim()) {
      blocks.push(node.text.trim());
    }
  }
  return blocks;
}

export function extractRichText(raw) {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  if (!trimmed) return '';
  if (trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && typeof parsed === 'object' && parsed.type === 'doc') {
        const rendered = renderRichNodes(parsed.content).join('\n\n').trim();
        return rendered || trimmed;
      }
    } catch {
      // Plain text that starts with '{'
    }
  }
  return trimmed;
}

function pickCategory(tags) {
  if (!Array.isArray(tags) || !tags.length) return 'Misc';
  const visible = tags
    .filter((tag) => tag && !tag.is_hidden && typeof tag.tag_name === 'string' && tag.tag_name.trim())
    .map((tag) => tag.tag_name.trim());
  const candidates = visible.length
    ? visible
    : tags
        .filter((tag) => tag && typeof tag.tag_name === 'string' && tag.tag_name.trim())
        .map((tag) => tag.tag_name.trim());
  const known = candidates.find((name) => KNOWN_CATEGORIES.has(name.toLowerCase()));
  if (known) return known;
  const nonWeek = candidates.find((name) => !/^week\s*\d+$/iu.test(name));
  return nonWeek ?? candidates[0] ?? 'Misc';
}

function parseNonNegativeInt(value) {
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) return value;
  if (typeof value === 'string' && /^\d+$/u.test(value.trim())) {
    const parsed = Number(value.trim());
    if (Number.isSafeInteger(parsed) && parsed >= 0) return parsed;
  }
  return undefined;
}

function extractVisibleTags(tags) {
  if (!Array.isArray(tags)) return [];
  const seen = new Set();
  const out = [];
  for (const tag of tags) {
    if (!tag || tag.is_hidden || typeof tag.tag_name !== 'string') continue;
    const name = tag.tag_name.trim();
    if (!name || seen.has(name)) continue;
    seen.add(name);
    out.push(name);
  }
  return out;
}

function normalizeDifficulty(value) {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value === 'string' && value.trim()) return value.trim();
  return undefined;
}

function normalizeAttachmentPath(rawPath) {
  if (typeof rawPath !== 'string' || !rawPath.trim() || /[\\\u0000-\u0020]/u.test(rawPath)) {
    throw fail('INVALID_PATH', 'Invalid CTF Plus attachment path.');
  }
  const clean = rawPath
    .trim()
    .replace(/^\/?api\/file\/?/iu, '')
    .replace(/^\/?file\/?/iu, '')
    .replace(/^\/+/u, '');
  if (!clean || clean.split('/').some((part) => part === '..' || part === '.')) {
    throw fail('INVALID_PATH', 'Invalid CTF Plus attachment path.');
  }
  return `api/file/${clean}`;
}

function toIsoTimestamp(value) {
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) return undefined;
  const ms = value < 1e12 ? value * 1000 : value;
  return new Date(ms).toISOString();
}

function resolvePortalBaseUrl(baseUrl, explicitPortalUrl) {
  if (typeof explicitPortalUrl === 'string' && explicitPortalUrl.trim()) {
    return explicitPortalUrl.trim();
  }
  const parsed = new URL(baseUrl);
  if (parsed.hostname.endsWith('.ctfplus.cn') && parsed.hostname !== 'www.ctfplus.cn') {
    return 'https://www.ctfplus.cn';
  }
  return baseUrl;
}

function discoverSubdomain(baseUrl) {
  const host = new URL(baseUrl).hostname.toLowerCase();
  const playMatch = /^([a-z0-9-]+)\.play\.ctfplus\.cn$/u.exec(host);
  if (playMatch) return playMatch[1];
  const nodeMatch = /^([a-z0-9-]+)\.ctfplus\.cn$/u.exec(host);
  if (nodeMatch && nodeMatch[1] !== 'www') return nodeMatch[1];
  return undefined;
}

async function runBounded(items, concurrency, worker) {
  const results = new Array(items.length);
  let cursor = 0;
  async function next() {
    while (cursor < items.length) {
      const index = cursor++;
      results[index] = await worker(items[index], index);
    }
  }
  const workers = Array.from({ length: Math.min(concurrency, items.length) }, () => next());
  await Promise.all(workers);
  return results;
}

function parseSubmitMessage(msg, alreadySolved = false) {
  const text = typeof msg === 'string' && msg.trim() ? msg.trim() : undefined;
  const lower = (text ?? '').toLowerCase();
  if (
    alreadySolved ||
    /already|已解出|重复解出|请勿重复提交|已经解决|通过该题/u.test(lower)
  ) {
    return { status: 'already_solved', ...(text ? { message: text } : {}) };
  }
  if (/rate|limit|频繁|冷却|稍后|too fast|cooldown/u.test(lower)) {
    return { status: 'rate_limited', ...(text ? { message: text } : {}) };
  }
  return { status: 'incorrect', ...(text ? { message: text } : {}) };
}

function normalizeStartContainer(data, action) {
  const endpoints =
    typeof data?.address === 'string'
      ? data.address
          .split(',')
          .map((part) => part.trim())
          .filter(Boolean)
      : [];
  const rawAddress = endpoints[0] ?? '';
  const restTime = Number(data?.rest_time ?? data?.restTime ?? 0);
  const expiresAt =
    Number.isFinite(restTime) && restTime > 0
      ? new Date(Date.now() + restTime * 1000).toISOString()
      : toIsoTimestamp(Number(data?.container_delete_time ?? data?.expiresAt ?? 0));
  const normalized = normalizeContainerInfo(
    {
      ...(rawAddress ? { entry: rawAddress } : {}),
      ...(expiresAt ? { expiresAt } : {}),
    },
    action,
  );
  return endpoints.length > 1 ? { ...normalized, endpoints } : normalized;
}

function buildSyncedChallengeMeta(detail, item, withActiveAddress = false) {
  const solves = parseNonNegativeInt(detail?.sum_solves ?? detail?.solves ?? item.sum_solves ?? item.solves);
  const difficulty = normalizeDifficulty(detail?.difficulty ?? item.difficulty);
  const runtimeRaw = detail?.runtimeMode ?? item.runtimeMode;
  const runtimeMode = typeof runtimeRaw === 'string' && runtimeRaw.trim() ? runtimeRaw.trim() : undefined;
  const hasContainer = Boolean(
    detail?.is_docker === true || runtimeMode === 'docker' || detail?.hasContainer === true,
  );
  const tags = extractVisibleTags(detail?.tags ?? item.tags);
  const locked = item.stage_locked === true;
  const lockedReason =
    typeof item.locked_reason === 'string' && item.locked_reason.trim() ? item.locked_reason.trim() : undefined;
  let connection;
  if (withActiveAddress && typeof detail?.address === 'string' && detail.address.trim()) {
    const info = normalizeStartContainer(detail, 'start');
    connection = {
      active: true,
      ...(info.host ? { host: info.host } : {}),
      ...(info.port !== undefined ? { port: info.port } : {}),
      ...(info.entry ? { entry: info.entry } : {}),
      ...(info.expiresAt ? { expiresAt: info.expiresAt } : {}),
      updatedAt: new Date().toISOString(),
    };
  }
  return {
    ...(solves !== undefined ? { solves } : {}),
    ...(difficulty !== undefined ? { difficulty } : {}),
    ...(runtimeMode ? { runtimeMode } : {}),
    hasContainer,
    ...(tags.length ? { tags } : {}),
    ...(locked ? { locked: true, ...(lockedReason ? { lockedReason } : {}) } : {}),
    ...(connection ? { connection } : {}),
  };
}

export function ctfplus(transport, auth, options = {}) {
  const { baseUrl, gameId, portalBaseUrl, registerSecret = () => {}, fetcher } = options;
  let mode = 'web';
  const agentHeaders = auth.token ? { Authorization: `Bearer ${auth.token}` } : {};

  async function apiJson(targetTransport, resource, { method = 'GET', headers = {}, body, signal } = {}) {
    const response = await targetTransport.request(resource, {
      method,
      headers: body !== undefined ? { 'Content-Type': 'application/json', ...headers } : headers,
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      signal,
    });
    return unwrapEnvelope(await jsonResponse(response), `CTF Plus returned an invalid response for ${resource}.`);
  }

  async function resolveCompetitionId(portal, portalHeaders, signal) {
    if (gameId !== undefined) return String(gameId);
    const slug = discoverSubdomain(baseUrl);
    const endpoints = [
      ['api/competition/getMyJoinedCompetitionList', { page: { page: 1, size: 50 } }],
      ['api/competition/getMyCreatedCompetitionList', { page: { page: 1, size: 50 } }],
      ['api/competition/getMyManagedCompetitionList', { page: { page: 1, size: 50 } }],
    ];
    const allCompetitions = [];
    for (const [endpoint, body] of endpoints) {
      try {
        const data = await apiJson(portal, endpoint, {
          method: 'POST',
          headers: portalHeaders,
          body,
          signal,
        });
        const list = Array.isArray(data?.competitions) ? data.competitions : [];
        for (const comp of list) allCompetitions.push(comp);
        if (slug) {
          const matched = list.find(
            (comp) => typeof comp?.shortName === 'string' && comp.shortName.toLowerCase() === slug,
          );
          if (matched?.id !== undefined) return String(matched.id);
        }
      } catch (error) {
        if (error.code === 'PLATFORM_AUTH_FAILED' || error.code === 'PLATFORM_CAPTCHA_REQUIRED') throw error;
      }
    }
    if (allCompetitions.length === 1 && allCompetitions[0]?.id !== undefined) {
      return String(allCompetitions[0].id);
    }
    throw fail(
      'PLATFORM_GAME_REQUIRED',
      'Unable to resolve CTF Plus competition ID for this host; provide gameId.',
    );
  }

  async function connectViaPortalToken(portal, mainToken, signal) {
    registerSecret(mainToken);
    const portalHeaders = { Authorization: mainToken };
    const competitionId = await resolveCompetitionId(portal, portalHeaders, signal);
    const ticketData = await apiJson(portal, 'api/user/generateTmpLoginVerifyToken', {
      method: 'POST',
      headers: portalHeaders,
      body: { competitionId },
      signal,
    });
    const ticket = ticketData?.token;
    if (typeof ticket !== 'string' || !ticket.trim()) {
      throw fail('PLATFORM_AUTH_FAILED', 'CTF Plus did not issue a competition SSO ticket.');
    }
    registerSecret(ticket);
    const baseData = await apiJson(transport, `api/user/getBase?token=${encodeURIComponent(ticket)}`, { signal });
    if (typeof baseData?.token === 'string' && baseData.token) registerSecret(baseData.token);
    transport.requireSession();
    mode = 'web';
  }

  async function inspectContainerEntry(remoteId, action, signal) {
    const data = await apiJson(transport, 'api/challenge/userGetContainerList', { signal });
    const list = Array.isArray(data?.containers) ? data.containers : [];
    const match = list.find((item) => String(item?.challenge_id ?? '') === String(remoteId));
    if (!match) {
      return normalizeContainerInfo({}, action);
    }
    return normalizeStartContainer(match, action);
  }

  return {
    async connect(signal) {
      if (auth.username) {
        const portal = createTransport(
          resolvePortalBaseUrl(baseUrl, portalBaseUrl),
          { username: auth.username, password: auth.password },
          registerSecret,
          fetcher,
        );
        try {
          const version = await apiJson(portal, 'api/home/getPlatformVersion', { signal });
          if (version?.captchaRequired) {
            throw fail(
              'PLATFORM_CAPTCHA_REQUIRED',
              'CTF Plus login requires graphical CAPTCHA. Use a valid Cookie or Token.',
            );
          }
        } catch (error) {
          if (error.code === 'PLATFORM_CAPTCHA_REQUIRED') throw error;
        }
        let loginData;
        try {
          loginData = await apiJson(portal, 'api/user/userLogin', {
            method: 'POST',
            body: { account: auth.username, passWord: auth.password },
            signal,
          });
        } catch (error) {
          if (/图形验证码|captcha/iu.test(String(error.message ?? ''))) {
            throw fail(
              'PLATFORM_CAPTCHA_REQUIRED',
              'CTF Plus login requires graphical CAPTCHA. Use a valid Cookie or Token.',
            );
          }
          throw error;
        }
        if (typeof loginData?.token !== 'string' || !loginData.token.trim()) {
          throw fail('PLATFORM_AUTH_FAILED', 'CTF Plus login did not return a session token.');
        }
        await connectViaPortalToken(portal, loginData.token, signal);
        return;
      }

      if (auth.cookie) {
        const baseData = await apiJson(transport, 'api/user/getBase', { signal });
        if (typeof baseData?.token === 'string' && baseData.token) registerSecret(baseData.token);
        mode = 'web';
        return;
      }

      if (auth.token) {
        try {
          await apiJson(transport, 'api/agent/v1/challenges/list', {
            method: 'POST',
            headers: agentHeaders,
            body: {},
            signal,
          });
          mode = 'agent';
          return;
        } catch (error) {
          if (error.code === 'PLATFORM_CAPTCHA_REQUIRED') throw error;
        }

        try {
          const baseData = await apiJson(transport, `api/user/getBase?token=${encodeURIComponent(auth.token)}`, {
            signal,
          });
          if (typeof baseData?.token === 'string' && baseData.token) registerSecret(baseData.token);
          transport.requireSession();
          mode = 'web';
          return;
        } catch {
          // Fall back to treating auth.token as a main-portal token.
        }

        const portal = createTransport(
          resolvePortalBaseUrl(baseUrl, portalBaseUrl),
          { token: auth.token },
          registerSecret,
          fetcher,
        );
        await connectViaPortalToken(portal, auth.token, signal);
      }
    },

    async metadata(signal) {
      if (mode === 'agent') return undefined;
      const settingData = await apiJson(transport, 'api/setting/getPartialMatchSetting', { signal });
      const setting = settingData?.match_setting ?? settingData;
      const startTime = toIsoTimestamp(Number(setting?.start_time ?? 0));
      const endTime = toIsoTimestamp(Number(setting?.end_time ?? 0));
      let categories = [];
      try {
        const tagData = await apiJson(transport, 'api/setting/getTagList', { signal });
        const seen = new Set();
        for (const tag of tagData?.tag_list ?? []) {
          if (!tag || tag.is_hidden || typeof tag.tag_name !== 'string') continue;
          const name = tag.tag_name.trim();
          if (!name || /^week\s*\d+$/iu.test(name) || seen.has(name)) continue;
          seen.add(name);
          categories.push(name);
        }
      } catch {
        categories = [];
      }
      return {
        ...(typeof setting?.match_name === 'string' && setting.match_name.trim()
          ? { title: setting.match_name.trim() }
          : {}),
        ...(typeof setting?.short_description === 'string' && setting.short_description.trim()
          ? { subtitle: setting.short_description.trim() }
          : {}),
        ...(startTime ? { startTime } : {}),
        ...(endTime ? { endTime } : {}),
        ...(categories.length ? { categories } : {}),
      };
    },

    async list(signal, listOptions = {}) {
      const requested = Array.isArray(listOptions.challengeIds)
        ? new Set(listOptions.challengeIds.map((id) => String(id).replace(/^ctfplus-/u, '')))
        : undefined;

      if (mode === 'agent') {
        const listData = await apiJson(transport, 'api/agent/v1/challenges/list', {
          method: 'POST',
          headers: agentHeaders,
          body: {},
          signal,
        });
        const rawList = Array.isArray(listData?.challenges) ? listData.challenges : [];
        const filtered = requested
          ? rawList.filter((item) => requested.has(String(item.challenge_id)))
          : rawList;
        return runBounded(filtered, DETAIL_CONCURRENCY, async (item) => {
          const remoteId = numericId(item.challenge_id);
          const detailData = await apiJson(transport, 'api/agent/v1/challenges/detail', {
            method: 'POST',
            headers: agentHeaders,
            body: { challengeId: Number(remoteId) },
            signal,
          });
          const detail = detailData?.challenge ?? detailData;
          const desc = extractRichText(detail?.short_des ?? item.short_des ?? '');
          const hints = (Array.isArray(detail?.hint) ? detail.hint : [])
            .map((h) => extractRichText(h?.content ?? ''))
            .filter(Boolean);
          const description = hints.length
            ? `${desc}\n\n## Hints\n${hints.map((h) => `- ${h}`).join('\n')}`.trim()
            : desc;
          return {
            id: `ctfplus-${remoteId}`,
            remoteId,
            title: String(detail?.challenge_name ?? item.challenge_name ?? `ctfplus-${remoteId}`),
            description,
            category: pickCategory(detail?.tags ?? item.tags),
            points: Number(detail?.current_score ?? item.score ?? 0),
            ...buildSyncedChallengeMeta(detail, item, false),
            ...(detail?.is_solved || item.is_solved ? { status: 'solved' } : {}),
            resources: (Array.isArray(detail?.attachments) ? detail.attachments : []).map((att) => ({
              ...transport.attachment(normalizeAttachmentPath(att.attachment_path), att.attachment_name),
              agentPayload: { challengeId: Number(remoteId), attachmentPath: String(att.attachment_path) },
            })),
          };
        });
      }

      const listData = await apiJson(transport, 'api/challenge/getChallengeList', {
        method: 'POST',
        body: {},
        signal,
      });
      const rawList = Array.isArray(listData?.challenges) ? listData.challenges : [];
      const filtered = requested
        ? rawList.filter((item) => requested.has(String(item.challenge_id)))
        : rawList;

      return runBounded(filtered, DETAIL_CONCURRENCY, async (item) => {
        const remoteId = numericId(item.challenge_id);
        const detailData = await apiJson(transport, 'api/challenge/getChallengeDetailInfo', {
          method: 'POST',
          body: { id: remoteId },
          signal,
        });
        const detail = detailData?.challenge ?? detailData;
        const desc = extractRichText(detail?.short_des ?? item.short_des ?? '');
        const hints = (Array.isArray(detail?.hint) ? detail.hint : [])
          .map((h) => extractRichText(h?.content ?? ''))
          .filter(Boolean);
        const description = hints.length
          ? `${desc}\n\n## Hints\n${hints.map((h) => `- ${h}`).join('\n')}`.trim()
          : desc;
        return {
          id: `ctfplus-${remoteId}`,
          remoteId,
          title: String(detail?.challenge_name ?? item.challenge_name ?? `ctfplus-${remoteId}`),
          description,
          category: pickCategory(detail?.tags ?? item.tags),
          points: Number(detail?.current_score ?? item.score ?? 0),
          ...buildSyncedChallengeMeta(detail, item, true),
          ...(detail?.is_solved || item.is_solved ? { status: 'solved' } : {}),
          resources: (Array.isArray(detail?.attachments) ? detail.attachments : []).map((att) =>
            transport.attachment(normalizeAttachmentPath(att.attachment_path), att.attachment_name),
          ),
        };
      });
    },

    async instance(remoteId, action, signal) {
      const id = numericId(remoteId);
      if (mode === 'agent') {
        const endpoint =
          action === 'start'
            ? 'api/agent/v1/runtimes/start'
            : action === 'renew'
              ? 'api/agent/v1/runtimes/extend'
              : action === 'stop'
                ? 'api/agent/v1/runtimes/stop'
                : null;
        if (!endpoint) throw fail('INVALID_INPUT', 'Unsupported instance action.');
        try {
          await apiJson(transport, endpoint, {
            method: 'POST',
            headers: agentHeaders,
            body: { challengeId: Number(id), requestId: randomUUID() },
            signal,
          });
        } catch (error) {
          if (action === 'stop' && isContainerAlreadyGoneError(error)) {
            return { ...normalizeContainerInfo({}, 'stop'), alreadyStopped: true };
          }
          throw error;
        }
        if (action === 'stop') return normalizeContainerInfo({}, 'stop');
        const inspect = await apiJson(transport, 'api/agent/v1/runtimes/inspect', {
          method: 'POST',
          headers: agentHeaders,
          body: { challengeId: Number(id) },
          signal,
        });
        const firstEp = Array.isArray(inspect?.endpoints) ? inspect.endpoints[0] : undefined;
        return normalizeContainerInfo(
          {
            ...(firstEp?.address ? { entry: firstEp.address } : {}),
            ...(firstEp?.host ? { host: firstEp.host } : {}),
            ...(firstEp?.port !== undefined ? { port: firstEp.port } : {}),
            ...(inspect?.expiresAt ? { expiresAt: inspect.expiresAt } : {}),
          },
          action,
        );
      }

      if (action === 'start') {
        const data = await apiJson(transport, 'api/challenge/startChallenge', {
          method: 'POST',
          body: { id },
          signal,
        });
        if (typeof data?.address === 'string' && data.address.trim()) {
          return normalizeStartContainer(data, 'start');
        }
        return inspectContainerEntry(id, 'start', signal);
      }
      if (action === 'renew') {
        await apiJson(transport, 'api/challenge/delayChallenge', {
          method: 'POST',
          body: { id },
          signal,
        });
        return inspectContainerEntry(id, 'renew', signal);
      }
      if (action === 'stop') {
        try {
          await apiJson(transport, 'api/challenge/stopChallenge', {
            method: 'POST',
            body: { id },
            signal,
          });
        } catch (error) {
          if (isContainerAlreadyGoneError(error)) {
            return { ...normalizeContainerInfo({}, 'stop'), alreadyStopped: true };
          }
          throw error;
        }
        return normalizeContainerInfo({}, 'stop');
      }
      throw fail('INVALID_INPUT', 'Unsupported instance action.');
    },

    async submit(remoteId, answer, signal) {
      const id = numericId(remoteId);
      if (mode === 'agent') {
        let payload;
        try {
          payload = await apiJson(transport, 'api/agent/v1/submissions/flag', {
            method: 'POST',
            headers: agentHeaders,
            body: { challengeId: Number(id), flag: answer, requestId: randomUUID() },
            signal,
          });
        } catch (error) {
          if (error.code === 'PLATFORM_HTTP_ERROR' && error.apiMsg) {
            return parseSubmitMessage(error.apiMsg);
          }
          throw error;
        }
        if (payload?.alreadySolved === true) {
          return {
            status: 'already_solved',
            ...(typeof payload.message === 'string' && payload.message.trim()
              ? { message: payload.message.trim() }
              : {}),
          };
        }
        if (payload?.correct === false || payload?.accepted === false || payload?.result === false) {
          return parseSubmitMessage(payload.message ?? payload.msg);
        }
        return {
          status: 'correct',
          ...(typeof payload?.message === 'string' && payload.message.trim()
            ? { message: payload.message.trim() }
            : {}),
        };
      }

      let raw;
      try {
        const response = await transport.request('api/challenge/submitFlag', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ challenge_id: Number(id), flag: answer }),
          signal,
        });
        raw = await jsonResponse(response);
      } catch (error) {
        if (error.code === 'PLATFORM_HTTP_ERROR' && error.responseText) {
          try {
            raw = JSON.parse(error.responseText);
          } catch {
            throw error;
          }
        } else {
          throw error;
        }
      }

      if (!raw || typeof raw !== 'object') {
        throw fail('PLATFORM_INVALID_RESPONSE', 'CTF Plus returned an invalid submission response.');
      }
      const code = 'code' in raw ? raw.code : 200;
      const msg =
        typeof raw.msg === 'string' && raw.msg.trim()
          ? raw.msg.trim()
          : typeof raw.message === 'string' && raw.message.trim()
            ? raw.message.trim()
            : undefined;
      if (code === 401) throw fail('PLATFORM_AUTH_FAILED', msg ?? 'Unauthorized');
      if (code !== 200) return parseSubmitMessage(msg);
      const data = 'data' in raw ? raw.data : raw;
      if (data?.alreadySolved === true || data?.already_solved === true) {
        return { status: 'already_solved', ...(msg ? { message: msg } : {}) };
      }
      if (data === false || data?.correct === false || data?.result === false || data?.is_correct === false) {
        return parseSubmitMessage(msg);
      }
      return { status: 'correct', ...(msg ? { message: msg } : {}) };
    },

    async download(resource, signal) {
      safeSegment(resource.name);
      if (mode === 'agent' && resource.agentPayload) {
        return transport.download(
          { ...resource, url: 'api/agent/v1/attachments/download' },
          { 'Content-Type': 'application/json', ...agentHeaders },
          signal,
          { method: 'POST', body: JSON.stringify(resource.agentPayload) },
        );
      }
      return transport.download(resource, {}, signal);
    },
  };
}
