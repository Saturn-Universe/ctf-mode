import { fail } from '../board.mjs';
import {
  checkCaptcha,
  jsonResponse,
  normalizeContainerInfo,
  numericId,
  optionalJsonResponse,
} from './http.mjs';

function parseSubmitStatus(payload) {
  const message =
    typeof payload?.message === 'string' && payload.message.trim() ? payload.message.trim() : undefined;
  if (typeof payload === 'boolean') return { status: payload ? 'correct' : 'incorrect' };
  if (!payload || typeof payload !== 'object') {
    throw fail('PLATFORM_INVALID_RESPONSE', 'Unexpected GZCTF submission response.');
  }
  if (payload.alreadySolved === true) return { status: 'already_solved', ...(message ? { message } : {}) };
  if (payload.correct === true || payload.accepted === true || payload.isCorrect === true) {
    return { status: 'correct', ...(message ? { message } : {}) };
  }
  if (payload.correct === false || payload.accepted === false || payload.isCorrect === false) {
    return { status: 'incorrect', ...(message ? { message } : {}) };
  }
  const raw = payload.status ?? payload.result ?? payload.answerResult ?? payload.type;
  if (typeof raw === 'boolean') {
    return { status: raw ? 'correct' : 'incorrect', ...(message ? { message } : {}) };
  }
  if (typeof raw === 'string') {
    const normalized = raw.trim().toLowerCase().replace(/[\s_-]+/g, '');
    if (['accepted', 'correct', 'solved', 'success'].includes(normalized)) {
      return { status: 'correct', ...(message ? { message } : {}) };
    }
    if (['alreadysolved', 'already', 'duplicate'].includes(normalized)) {
      return { status: 'already_solved', ...(message ? { message } : {}) };
    }
    if (['wronganswer', 'wrong', 'incorrect', 'failed'].includes(normalized)) {
      return { status: 'incorrect', ...(message ? { message } : {}) };
    }
    if (['ratelimited', 'paused'].includes(normalized)) {
      return { status: 'rate_limited', ...(message ? { message } : {}) };
    }
  }
  throw fail('PLATFORM_INVALID_RESPONSE', 'Unexpected GZCTF submission response.');
}

export function gzctf(transport, auth, gameId) {
  const game = numericId(gameId);
  const headers = auth.token ? { Authorization: `Bearer ${auth.token}` } : {};
  const gamePath = `api/game/${game}`;
  const data = async (resource, signal) =>
    jsonResponse(await transport.request(resource, { headers, signal }));
  const details = (signal) => data(`${gamePath}/Details`, signal);
  return {
    async connect(signal) {
      if (auth.username) {
        const response = await transport.request('api/account/LogIn', {
          method: 'POST',
          signal,
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ userName: auth.username, password: auth.password }),
        });
        checkCaptcha(await response.text(), response.status);
        transport.requireSession();
      }
      await details(signal);
    },
    async list(signal) {
      const result = await details(signal);
      if (!result?.challenges || typeof result.challenges !== 'object' || Array.isArray(result.challenges))
        throw fail('PLATFORM_INVALID_RESPONSE', 'Expected a GZCTF challenge list.');
      const solved = new Set(
        (result.rank?.solvedChallenges ?? []).map((challenge) => numericId(challenge.id)),
      );
      const items = [];
      for (const [category, challenges] of Object.entries(result.challenges)) {
        if (!Array.isArray(challenges))
          throw fail('PLATFORM_INVALID_RESPONSE', 'Expected a GZCTF category list.');
        for (const item of challenges) {
          const remoteId = numericId(item.id);
          const detail = await data(`${gamePath}/challenges/${remoteId}`, signal);
          const solves = item.acceptedCount ?? item.solves ?? detail.acceptedCount ?? detail.solves;
          items.push({
            id: `gzctf-${game}-${remoteId}`,
            remoteId,
            title: detail.title,
            description: detail.content,
            category,
            points: detail.score,
            ...(typeof solves === 'number' && Number.isSafeInteger(solves) && solves >= 0 ? { solves } : {}),
            ...(typeof item.type === 'string' && /dynamic/i.test(item.type) ? { hasContainer: true } : {}),
            ...(solved.has(remoteId) ? { status: 'solved' } : {}),
            resources: detail.context?.url ? [transport.attachment(detail.context.url)] : [],
          });
        }
      }
      return items;
    },
    async instance(remoteId, action, signal) {
      const id = numericId(remoteId);
      let endpoint;
      let method;
      if (action === 'start') {
        endpoint = `${gamePath}/container/${id}`;
        method = 'POST';
      } else if (action === 'renew') {
        endpoint = `${gamePath}/container/${id}/extend`;
        method = 'POST';
      } else if (action === 'stop') {
        endpoint = `${gamePath}/container/${id}`;
        method = 'DELETE';
      } else {
        throw fail('INVALID_INPUT', 'Unsupported instance action.');
      }
      const response = await transport.request(endpoint, { method, headers, signal });
      const payload = await optionalJsonResponse(response);
      return normalizeContainerInfo(payload, action);
    },
    async submit(remoteId, answer, signal) {
      const id = numericId(remoteId);
      const response = await transport.request(`${gamePath}/challenges/${id}`, {
        method: 'POST',
        headers: { ...headers, 'Content-Type': 'application/json' },
        body: JSON.stringify({ flag: answer }),
        signal,
      });
      return parseSubmitStatus(await jsonResponse(response));
    },
    download: (resource, signal) => transport.download(resource, headers, signal),
  };
}
