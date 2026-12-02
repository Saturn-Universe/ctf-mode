import { fail } from '../board.mjs';
import {
  checkCaptcha,
  jsonResponse,
  normalizeContainerInfo,
  numericId,
  optionalJsonResponse,
} from './http.mjs';

export function ctfd(transport, auth) {
  const headers = auth.token ? { Authorization: `Token ${auth.token}` } : {};
  const challenges = 'api/v1/challenges';

  async function data(resource, signal) {
    const envelope = await jsonResponse(await transport.request(resource, { headers, signal }));
    if (!envelope?.success || envelope.data == null)
      throw fail('PLATFORM_INVALID_RESPONSE', 'CTFd returned an invalid response.');
    return envelope.data;
  }

  return {
    async connect(signal) {
      if (auth.username) {
        const form = await (await transport.request('login', { signal })).text();
        checkCaptcha(form);
        const nonce = (form.match(/<input\b[^>]*>/gi) ?? [])
          .map((tag) =>
            Object.fromEntries(
              [...tag.matchAll(/([\w-]+)\s*=\s*["']([^"']*)["']/g)].map((match) => [
                match[1].toLowerCase(),
                match[2],
              ]),
            ),
          )
          .find((input) => input.name === 'nonce')?.value;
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
    },
    async list(signal) {
      const list = await data(challenges, signal);
      if (!Array.isArray(list)) throw fail('PLATFORM_INVALID_RESPONSE', 'Expected a CTFd challenge list.');
      const items = [];
      for (const item of list) {
        const remoteId = numericId(item.id);
        const detail = await data(`${challenges}/${remoteId}`, signal);
        const solves = detail.solves ?? item.solves;
        items.push({
          id: `ctfd-${remoteId}`,
          remoteId,
          title: detail.name,
          description: detail.description,
          category: detail.category,
          points: detail.value,
          ...(typeof solves === 'number' && Number.isSafeInteger(solves) && solves >= 0 ? { solves } : {}),
          ...(detail.solved_by_me || item.solved_by_me ? { status: 'solved' } : {}),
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
      const candidates =
        action === 'start'
          ? [
              { path: 'api/v1/containers', method: 'POST', body: challengePayload },
              { path: `${challenges}/${id}/container`, method: 'POST', body: '{}' },
            ]
          : action === 'renew'
            ? [
                { path: 'api/v1/containers/renew', method: 'POST', body: challengePayload },
                { path: `${challenges}/${id}/container/renew`, method: 'POST', body: '{}' },
              ]
            : action === 'stop'
              ? [
                  { path: 'api/v1/containers', method: 'DELETE', body: challengePayload },
                  { path: `${challenges}/${id}/container`, method: 'DELETE' },
                ]
              : null;
      if (!candidates) throw fail('INVALID_INPUT', 'Unsupported instance action.');

      for (const candidate of candidates) {
        try {
          const response = await transport.request(candidate.path, {
            method: candidate.method,
            headers: candidate.body ? { ...headers, 'Content-Type': 'application/json' } : headers,
            ...(candidate.body ? { body: candidate.body } : {}),
            signal,
          });
          const payload = await optionalJsonResponse(response);
          if (payload && typeof payload === 'object' && 'success' in payload && payload.success === false) {
            throw fail('PLATFORM_INVALID_RESPONSE', 'CTFd returned an invalid container response.');
          }
          return normalizeContainerInfo(payload, action);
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
      const response = await transport.request(`${challenges}/attempt`, {
        method: 'POST',
        headers: { ...headers, 'Content-Type': 'application/json' },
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
