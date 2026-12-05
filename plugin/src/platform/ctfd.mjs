import { fail } from '../board.mjs';
import {
  checkCaptcha,
  jsonResponse,
  normalizeContainerInfo,
  numericId,
  optionalJsonResponse,
} from './http.mjs';

export function extractCsrfNonce(html) {
  if (typeof html !== 'string' || !html) return undefined;
  const initMatch = /['"]?csrfNonce['"]?\s*[:=]\s*['"]([a-zA-Z0-9._-]{16,256})['"]/u.exec(html);
  if (initMatch?.[1]) return initMatch[1];
  for (const tag of html.match(/<input\b[^>]*>/gi) ?? []) {
    const attrs = Object.fromEntries(
      [...tag.matchAll(/([\w-]+)\s*=\s*["']([^"']*)["']/g)].map((match) => [
        match[1].toLowerCase(),
        match[2],
      ]),
    );
    if (attrs.name === 'nonce' && typeof attrs.value === 'string' && attrs.value.trim()) {
      return attrs.value.trim();
    }
  }
  return undefined;
}

export function ctfd(transport, auth) {
  const headers = auth.token ? { Authorization: `Token ${auth.token}` } : {};
  const challenges = 'api/v1/challenges';
  let csrfNonce;

  async function data(resource, signal) {
    const envelope = await jsonResponse(await transport.request(resource, { headers, signal }));
    if (!envelope?.success || envelope.data == null)
      throw fail('PLATFORM_INVALID_RESPONSE', 'CTFd returned an invalid response.');
    return envelope.data;
  }

  async function fetchCsrfNonce(signal, forceRefresh = false) {
    if (auth.token) return undefined;
    if (csrfNonce && !forceRefresh) return csrfNonce;
    for (const page of ['challenges', '']) {
      try {
        const html = await (await transport.request(page, { headers, signal })).text();
        const found = extractCsrfNonce(html);
        if (found) {
          csrfNonce = found;
          return csrfNonce;
        }
      } catch {
        // Ignore page fetch errors on minimal API-only instances and try fallback.
      }
    }
    return csrfNonce;
  }

  async function mutationRequest(resource, { method, body, contentType = 'application/json', signal }) {
    const buildHeaders = async (forceRefresh) => {
      const next = { ...headers };
      if (contentType && body !== undefined) next['Content-Type'] = contentType;
      if (!auth.token) {
        const nonce = await fetchCsrfNonce(signal, forceRefresh);
        if (nonce) next['CSRF-Token'] = nonce;
      }
      return next;
    };
    try {
      return await transport.request(resource, {
        method,
        headers: await buildHeaders(false),
        ...(body !== undefined ? { body } : {}),
        signal,
      });
    } catch (error) {
      if (!auth.token && error?.code === 'PLATFORM_HTTP_ERROR' && error.status === 403) {
        csrfNonce = undefined;
        const refreshed = await fetchCsrfNonce(signal, true);
        if (refreshed) {
          return await transport.request(resource, {
            method,
            headers: await buildHeaders(false),
            ...(body !== undefined ? { body } : {}),
            signal,
          });
        }
      }
      throw error;
    }
  }

  async function resolveHints(rawHints, signal) {
    if (!Array.isArray(rawHints) || rawHints.length === 0) return [];
    const resolved = [];
    for (const raw of rawHints) {
      if (!raw || typeof raw !== 'object') continue;
      const hintId = raw.id;
      const cost = typeof raw.cost === 'number' && Number.isFinite(raw.cost) ? raw.cost : 0;
      const title = typeof raw.title === 'string' && raw.title.trim() ? raw.title.trim() : undefined;
      let content = typeof raw.content === 'string' && raw.content.trim() ? raw.content.trim() : undefined;
      if (!content && cost === 0 && hintId !== undefined && hintId !== null) {
        try {
          const unlocked = await data(`api/v1/hints/${numericId(hintId)}`, signal);
          if (typeof unlocked?.content === 'string' && unlocked.content.trim()) {
            content = unlocked.content.trim();
          }
        } catch {
          try {
            await mutationRequest('api/v1/unlocks', {
              method: 'POST',
              body: JSON.stringify({ target: Number(numericId(hintId)), type: 'hints' }),
              signal,
            });
            const unlocked = await data(`api/v1/hints/${numericId(hintId)}`, signal);
            if (typeof unlocked?.content === 'string' && unlocked.content.trim()) {
              content = unlocked.content.trim();
            }
          } catch {
            // Leave free hint listed as locked if unlocking fails.
          }
        }
      }
      resolved.push({
        ...(hintId !== undefined && hintId !== null ? { id: hintId } : {}),
        ...(title ? { title } : {}),
        cost,
        ...(content ? { content } : { locked: true }),
      });
    }
    return resolved;
  }

  return {
    async connect(signal) {
      csrfNonce = undefined;
      if (auth.username) {
        const form = await (await transport.request('login', { signal })).text();
        checkCaptcha(form);
        const nonce = extractCsrfNonce(form);
        if (!nonce) throw fail('PLATFORM_AUTH_FAILED', 'CTFd login form has no nonce.');
        const response = await transport.request('login', {
          method: 'POST',
          body: new URLSearchParams({ name: auth.username, password: auth.password, nonce }),
          signal,
          allowLoginRedirect: true,
        });
        if (response.ok) {
          checkCaptcha(await response.text(), response.status);
          throw fail('PLATFORM_AUTH_FAILED', 'CTFd did not accept those credentials.');
        }
        transport.requireSession();
      }
      await data(challenges, signal);
      if (!auth.token) {
        await fetchCsrfNonce(signal, true);
      }
    },
    async list(signal, options = {}) {
      const list = await data(challenges, signal);
      if (!Array.isArray(list)) throw fail('PLATFORM_INVALID_RESPONSE', 'Expected a CTFd challenge list.');
      const idFilter =
        Array.isArray(options?.challengeIds) && options.challengeIds.length > 0
          ? new Set(options.challengeIds.map((value) => String(value).trim()).filter(Boolean))
          : undefined;
      const items = [];
      for (const item of list) {
        const remoteId = numericId(item.id);
        const challengeKey = `ctfd-${remoteId}`;
        if (idFilter && !idFilter.has(challengeKey) && !idFilter.has(remoteId)) {
          continue;
        }
        const detail = await data(`${challenges}/${remoteId}`, signal);
        const solves = detail.solves ?? item.solves;
        const connectionInfo =
          typeof detail.connection_info === 'string' && detail.connection_info.trim()
            ? detail.connection_info.trim()
            : undefined;
        const hasContainer =
          detail.type === 'dynamic_iac' ||
          detail.type === 'container' ||
          detail.type === 'whale' ||
          undefined;
        const hints = await resolveHints(detail.hints, signal);
        items.push({
          id: `ctfd-${remoteId}`,
          remoteId,
          title: detail.name,
          description: detail.description,
          category: detail.category,
          points: detail.value,
          ...(typeof solves === 'number' && Number.isSafeInteger(solves) && solves >= 0 ? { solves } : {}),
          ...(detail.solved_by_me || item.solved_by_me ? { status: 'solved' } : {}),
          ...(connectionInfo ? { connectionInfo } : {}),
          ...(hasContainer ? { hasContainer: true } : {}),
          ...(hints.length > 0 ? { hints } : {}),
          resources: (detail.files ?? []).map((file) =>
            transport.attachment(typeof file === 'string' ? file : file.url),
          ),
        });
      }
      return items;
    },
    async instance(remoteId, action, signal) {
      const id = numericId(remoteId);
      const challengePayload = JSON.stringify({ challenge_id: Number(id) });
      const challManagerPayload = JSON.stringify({ challengeId: Number(id) });
      const candidates =
        action === 'start'
          ? [
              { path: 'api/v1/containers', method: 'POST', body: challengePayload },
              { path: `${challenges}/${id}/container`, method: 'POST', body: '{}' },
              { path: 'api/v1/plugins/ctfd-chall-manager/instance', method: 'POST', body: challManagerPayload },
            ]
          : action === 'renew'
            ? [
                { path: 'api/v1/containers/renew', method: 'POST', body: challengePayload },
                { path: `${challenges}/${id}/container/renew`, method: 'POST', body: '{}' },
                { path: 'api/v1/plugins/ctfd-chall-manager/instance', method: 'PATCH', body: challManagerPayload },
              ]
            : action === 'stop'
              ? [
                  { path: 'api/v1/containers', method: 'DELETE', body: challengePayload },
                  { path: `${challenges}/${id}/container`, method: 'DELETE' },
                  { path: 'api/v1/plugins/ctfd-chall-manager/instance', method: 'DELETE', body: challManagerPayload },
                ]
              : null;
      if (!candidates) throw fail('INVALID_INPUT', 'Unsupported instance action.');

      for (const candidate of candidates) {
        try {
          const response = await mutationRequest(candidate.path, {
            method: candidate.method,
            ...(candidate.body !== undefined ? { body: candidate.body } : {}),
            signal,
          });
          const payload = await optionalJsonResponse(response);
          if (payload && typeof payload === 'object' && 'success' in payload && payload.success === false) {
            throw fail('PLATFORM_INVALID_RESPONSE', 'CTFd returned an invalid container response.');
          }
          let normalized = normalizeContainerInfo(payload, action);
          if (
            action !== 'stop' &&
            candidate.path === 'api/v1/plugins/ctfd-chall-manager/instance' &&
            !normalized.entry &&
            !normalized.host
          ) {
            try {
              const detailResp = await transport.request(
                `api/v1/plugins/ctfd-chall-manager/instance?challengeId=${encodeURIComponent(id)}`,
                { headers, signal },
              );
              const detailPayload = await optionalJsonResponse(detailResp);
              if (detailPayload && typeof detailPayload === 'object') {
                normalized = normalizeContainerInfo(detailPayload, action);
              }
            } catch {
              // Keep the initial normalized start/renew result if GET detail is unavailable.
            }
          }
          return normalized;
        } catch (error) {
          if (error.code === 'PLATFORM_HTTP_ERROR' && [404, 405, 501].includes(error.status)) {
            continue;
          }
          throw error;
        }
      }

      return {
        supported: false,
        code: 'PLATFORM_UNSUPPORTED',
        platform: 'ctfd',
        action,
        message: 'The connected CTFd instance does not expose a supported dynamic container endpoint.',
      };
    },
    async submit(remoteId, answer, signal) {
      const id = numericId(remoteId);
      const response = await mutationRequest(`${challenges}/attempt`, {
        method: 'POST',
        body: JSON.stringify({ challenge_id: Number(id), submission: answer }),
        signal,
      });
      const envelope = await jsonResponse(response);
      if (!envelope?.success || !envelope.data || typeof envelope.data !== 'object') {
        throw fail('PLATFORM_INVALID_RESPONSE', 'CTFd returned an invalid submission response.');
      }
      const message =
        typeof envelope.data.message === 'string' && envelope.data.message.trim()
          ? envelope.data.message.trim()
          : undefined;
      const rawStatus = String(envelope.data.status ?? '').trim().toLowerCase();
      if (rawStatus === 'correct') return { status: 'correct', ...(message ? { message } : {}) };
      if (rawStatus === 'already_solved')
        return { status: 'already_solved', ...(message ? { message } : {}) };
      if (rawStatus === 'incorrect') return { status: 'incorrect', ...(message ? { message } : {}) };
      if (['ratelimited', 'rate_limited', 'paused'].includes(rawStatus)) {
        return { status: 'rate_limited', ...(message ? { message } : {}) };
      }
      throw fail('PLATFORM_INVALID_RESPONSE', 'Unexpected CTFd submission response.');
    },
    download: (resource, signal) => transport.download(resource, headers, signal),
  };
}
