import { fail, safeSegment } from '../board.mjs';

const captcha =
  /(?:g-recaptcha|h-captcha|cf-turnstile|just a moment|attention required|captcha.{0,24}(?:required|failed|invalid)|token\s+validation\s+failed|verify (?:that )?you are human)/i;
const redirectStatuses = new Set([301, 302, 303, 307, 308]);
const maxAttachmentBytes = 64 * 1024 * 1024;
const maxDownloadRedirects = 5;

export function createTransport(baseUrl, auth, registerSecret, fetcher = fetch) {
  for (const value of [auth.token, auth.cookie, auth.password]) {
    if (typeof value === 'string' && value) registerSecret(value);
  }
  let base;
  try {
    base = new URL(baseUrl);
  } catch {
    throw fail('PLATFORM_INVALID_URL', 'Expected a valid HTTP(S) platform URL.');
  }
  if (
    !['http:', 'https:'].includes(base.protocol) ||
    base.username ||
    base.password ||
    base.search ||
    base.hash
  )
    throw fail(
      'PLATFORM_INVALID_URL',
      'Expected an HTTP(S) platform URL without embedded credentials or query.',
    );
  base.pathname = base.pathname.replace(/\/*$/, '/');
  const cookies = new Map();
  function saveCookiePart(part, cookiePath = '/') {
    const at = part.indexOf('=');
    if (at <= 0) return false;
    const name = part.slice(0, at).trim();
    const value = part.slice(at + 1).trim();
    const key = `${name}\0${cookiePath}`;
    if (value) {
      registerSecret(value);
      cookies.set(key, { name, value, path: cookiePath });
      return true;
    }
    cookies.delete(key);
    return false;
  }
  function saveSetCookie(header) {
    const segments = header.split(';');
    const first = segments[0] ?? '';
    const at = first.indexOf('=');
    if (at <= 0) return;
    const name = first.slice(0, at).trim();
    const value = first.slice(at + 1).trim();
    let cookiePath = '/';
    let expired = false;
    for (const rawAttr of segments.slice(1)) {
      const eq = rawAttr.indexOf('=');
      const attrName = (eq < 0 ? rawAttr : rawAttr.slice(0, eq)).trim().toLowerCase();
      const attrValue = eq < 0 ? '' : rawAttr.slice(eq + 1).trim();
      if (attrName === 'path' && attrValue.startsWith('/')) {
        cookiePath = attrValue;
      } else if (attrName === 'max-age' && /^-?\d+$/u.test(attrValue) && Number(attrValue) <= 0) {
        expired = true;
      } else if (attrName === 'expires') {
        const timestamp = Date.parse(attrValue);
        if (Number.isFinite(timestamp) && timestamp <= Date.now()) expired = true;
      }
    }
    const key = `${name}\0${cookiePath}`;
    if (!value || expired) {
      cookies.delete(key);
      return;
    }
    registerSecret(value);
    cookies.set(key, { name, value, path: cookiePath });
  }
  for (const part of (auth.cookie ?? '').split(';')) saveCookiePart(part);

  function cookieHeaderFor(pathname) {
    const reqPath = pathname || '/';
    const matched = [...cookies.values()]
      .filter(
        ({ path: cookiePath }) =>
          cookiePath === '/' ||
          reqPath === cookiePath ||
          (cookiePath.endsWith('/') ? reqPath.startsWith(cookiePath) : reqPath.startsWith(`${cookiePath}/`)),
      )
      .sort((a, b) => b.path.length - a.path.length);
    const seen = new Set();
    const pairs = [];
    for (const entry of matched) {
      if (seen.has(entry.name)) continue;
      seen.add(entry.name);
      pairs.push(`${entry.name}=${entry.value}`);
    }
    return pairs.join('; ');
  }

  function requireSession() {
    if (!cookies.size) throw fail('PLATFORM_AUTH_FAILED', 'The platform did not issue a session cookie.');
  }

  async function request(url, { method = 'GET', headers, body, signal, allowLoginRedirect = false } = {}) {
    const destination = url instanceof URL ? url : new URL(url, base);
    if (destination.origin !== base.origin || destination.username || destination.password)
      throw fail('PLATFORM_INVALID_URL', 'The platform resource must have the configured origin.');
    const requestHeaders = new Headers(headers);
    const cookieHeader = cookieHeaderFor(destination.pathname);
    if (cookieHeader) requestHeaders.set('cookie', cookieHeader);
    let response;
    try {
      const timeout = AbortSignal.timeout(20_000);
      response = await fetcher(destination, {
        method,
        headers: requestHeaders,
        body,
        redirect: 'manual',
        signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
      });
    } catch {
      throw fail('PLATFORM_UNREACHABLE', 'Unable to contact the platform.');
    }
    for (const header of response.headers.getSetCookie()) {
      registerSecret(header);
      saveSetCookie(header);
    }
    if (response.ok) return response;
    if (allowLoginRedirect && [302, 303].includes(response.status)) {
      const location = response.headers.get('location');
      const target = location ? new URL(location, destination) : undefined;
      await response.body?.cancel();
      if (target?.origin === base.origin && target.pathname !== destination.pathname) return response;
      throw fail('PLATFORM_AUTH_FAILED', 'Unexpected login redirect.');
    }
    if (redirectStatuses.has(response.status)) {
      await response.body?.cancel();
      throw fail('PLATFORM_REDIRECT', 'Unexpected redirect. Check the configured URL and session cookie.');
    }
    const text = [400, 401, 403, 429, 451, 503].includes(response.status)
      ? await response.text()
      : (await response.body?.cancel(), '');
    checkCaptcha(text, response.status);
    const message =
      response.status === 451
        ? 'Platform request returned HTTP 451 (access restricted or account blocked by platform; do NOT retry—stop platform calls and report immediately).'
        : response.status === 401
          ? 'Platform request returned HTTP 401 (authentication rejected; do NOT retry blindly without fresh credentials).'
          : response.status === 403
            ? 'Platform request returned HTTP 403 (forbidden; do NOT retry blindly).'
            : `Platform request returned HTTP ${response.status}.`;
    throw Object.assign(
      fail(response.status === 401 ? 'PLATFORM_AUTH_FAILED' : 'PLATFORM_HTTP_ERROR', message),
      { status: response.status, ...(text ? { responseText: text } : {}) },
    );
  }

  function attachment(location, preferredName) {
    if (typeof location !== 'string' || !location || /[\\\u0000-\u0020]/u.test(location))
      throw fail('INVALID_PATH', 'Invalid attachment URL.');
    const rawPath = location.split(/[?#]/u, 1)[0].replace(/^https?:\/\/[^/]+/iu, '');
    const parts = rawPath.split('/').filter(Boolean);
    let name;
    try {
      for (const part of parts) name = safeSegment(decodeURIComponent(part));
    } catch {
      throw fail('INVALID_PATH', 'Invalid attachment path.');
    }
    if (typeof preferredName === 'string' && preferredName.trim()) {
      try {
        name = safeSegment(preferredName.trim());
      } catch {
        // Keep the validated URL segment when the display name is not a portable filename.
      }
    }
    const url = new URL(location, base);
    if (!name || url.origin !== base.origin || url.username || url.password)
      throw fail('INVALID_PATH', 'Expected a named attachment on the configured platform origin.');
    return { name, url };
  }

  async function download(resource, headers, signal, { method = 'GET', body } = {}) {
    let currentUrl = resource.url instanceof URL ? resource.url : new URL(resource.url, base);
    let currentMethod = method;
    let currentBody = body;
    let response;
    for (let hop = 0; hop <= maxDownloadRedirects; hop++) {
      const sameOrigin = currentUrl.origin === base.origin;
      const requestHeaders = new Headers(sameOrigin ? headers : undefined);
      if (sameOrigin) {
        const cookieHeader = cookieHeaderFor(currentUrl.pathname);
        if (cookieHeader) requestHeaders.set('cookie', cookieHeader);
      } else {
        requestHeaders.delete('authorization');
        requestHeaders.delete('cookie');
      }
      try {
        const timeout = AbortSignal.timeout(20_000);
        response = await fetcher(currentUrl, {
          method: currentMethod,
          headers: requestHeaders,
          body: currentBody,
          redirect: 'manual',
          signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
        });
      } catch {
        throw fail('PLATFORM_UNREACHABLE', 'Unable to contact the platform.');
      }
      if (sameOrigin) {
        for (const header of response.headers.getSetCookie()) {
          registerSecret(header);
          saveSetCookie(header);
        }
      }
      if (redirectStatuses.has(response.status)) {
        const location = response.headers.get('location');
        await response.body?.cancel();
        if (!location || hop === maxDownloadRedirects) {
          throw fail('PLATFORM_REDIRECT', 'Attachment download exceeded redirect limit.');
        }
        let nextUrl;
        try {
          nextUrl = new URL(location, currentUrl);
        } catch {
          throw fail('PLATFORM_REDIRECT', 'Attachment download returned an invalid redirect URL.');
        }
        if (
          !['http:', 'https:'].includes(nextUrl.protocol) ||
          nextUrl.username ||
          nextUrl.password ||
          /\/login(?:\/|$)/iu.test(nextUrl.pathname)
        ) {
          throw fail(
            'PLATFORM_REDIRECT',
            'Unexpected redirect. Check the configured URL and session cookie.',
          );
        }
        currentUrl = nextUrl;
        if ([301, 302, 303].includes(response.status)) {
          currentMethod = 'GET';
          currentBody = undefined;
        }
        continue;
      }
      if (!response.ok) {
        const text = [400, 401, 403, 429, 451, 503].includes(response.status)
          ? await response.text()
          : (await response.body?.cancel(), '');
        checkCaptcha(text, response.status);
        throw Object.assign(
          fail(
            response.status === 401 ? 'PLATFORM_AUTH_FAILED' : 'PLATFORM_HTTP_ERROR',
            `Platform attachment download returned HTTP ${response.status}.`,
          ),
          { status: response.status, ...(text ? { responseText: text } : {}) },
        );
      }
      break;
    }
    const bytes = [];
    let size = 0;
    const reader = response.body?.getReader();
    if (!reader) throw fail('PLATFORM_INVALID_RESPONSE', 'Missing attachment body.');
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.byteLength;
        if (size > maxAttachmentBytes) throw fail('PLATFORM_ATTACHMENT_LIMIT', 'Attachment exceeds 64 MiB.');
        bytes.push(value);
      }
      return Buffer.concat(bytes, size);
    } finally {
      await reader.cancel().catch(() => {});
    }
  }

  return { request, requireSession, attachment, download };
}

export function checkCaptcha(text, status) {
  if (status === 429 || captcha.test(text))
    throw fail(
      'PLATFORM_CAPTCHA_REQUIRED',
      'The platform requested verification. Use a valid Cookie or Token.',
    );
}

export async function jsonResponse(response) {
  const text = await response.text();
  try {
    return JSON.parse(text);
  } catch {
    checkCaptcha(text, response.status);
    throw fail('PLATFORM_INVALID_RESPONSE', 'The platform did not return JSON.');
  }
}

export async function optionalJsonResponse(response) {
  const text = await response.text();
  if (!text.trim()) return undefined;
  try {
    return JSON.parse(text);
  } catch {
    checkCaptcha(text, response.status);
    throw fail('PLATFORM_INVALID_RESPONSE', 'The platform did not return JSON.');
  }
}

function parseEntryEndpoint(entry) {
  if (typeof entry !== 'string' || !entry.trim()) return {};
  const trimmed = entry.trim();
  if (/^https?:\/\//iu.test(trimmed)) {
    try {
      const parsed = new URL(trimmed);
      const port = parsed.port ? Number(parsed.port) : parsed.protocol === 'https:' ? 443 : 80;
      return {
        ...(parsed.hostname ? { host: parsed.hostname } : {}),
        ...(Number.isSafeInteger(port) && port >= 1 && port <= 65535 ? { port } : {}),
      };
    } catch {
      return {};
    }
  }
  const match = /^(?:nc\s+)?(\[[0-9a-fA-F:]+\]|[a-zA-Z0-9._-]+)(?::|\s+)(\d{1,5})\b/u.exec(trimmed);
  if (!match) return {};
  const port = Number(match[2]);
  return {
    host: match[1].replace(/^\[|\]$/g, ''),
    ...(Number.isSafeInteger(port) && port >= 1 && port <= 65535 ? { port } : {}),
  };
}

function normalizeExpiresAt(value) {
  if (typeof value === 'number' && Number.isFinite(value)) {
    const ms = value < 1e12 ? value * 1000 : value;
    return new Date(ms).toISOString();
  }
  if (typeof value === 'string' && value.trim()) {
    const trimmed = value.trim();
    if (/^\d+(?:\.\d+)?$/u.test(trimmed)) {
      const num = Number(trimmed);
      if (Number.isFinite(num)) {
        const ms = num < 1e12 ? num * 1000 : num;
        return new Date(ms).toISOString();
      }
    }
    const parsed = Date.parse(trimmed);
    if (Number.isFinite(parsed)) return new Date(parsed).toISOString();
  }
  return undefined;
}

export function normalizeContainerInfo(payload, action) {
  if (action === 'stop') {
    return { supported: true, action: 'stop', active: false };
  }
  let raw = payload && typeof payload === 'object' ? payload : undefined;
  if (raw && typeof raw.data === 'object' && raw.data !== null) raw = raw.data;
  if (raw && typeof raw.container === 'object' && raw.container !== null) raw = raw.container;
  if (raw && typeof raw.result === 'object' && raw.result !== null) raw = raw.result;

  const entryRaw = [
    raw?.entry,
    raw?.connectionInfo,
    raw?.connection_info,
    raw?.url,
    raw?.address,
    raw?.connect,
    raw?.endpoint,
    raw?.link,
    raw?.target,
  ].find((value) => typeof value === 'string' && value.trim().length > 0);
  let entry = entryRaw?.trim();
  const hostRaw = [raw?.host, raw?.ip, raw?.hostname, raw?.domain].find(
    (value) => typeof value === 'string' && value.trim().length > 0,
  );
  let host = hostRaw?.trim();
  let port;
  if (typeof raw?.port === 'number' && Number.isSafeInteger(raw.port) && raw.port >= 1 && raw.port <= 65535) {
    port = raw.port;
  } else if (typeof raw?.port === 'string' && /^\d{1,5}$/u.test(raw.port.trim())) {
    const parsedPort = Number(raw.port.trim());
    if (parsedPort >= 1 && parsedPort <= 65535) port = parsedPort;
  }

  if (entry && (!host || port === undefined)) {
    const parsed = parseEntryEndpoint(entry);
    host ??= parsed.host;
    port ??= parsed.port;
  }
  if (!entry && host && port !== undefined) {
    entry = `${host}:${port}`;
  }
  const expiresAt = normalizeExpiresAt(
    raw?.expectStopAt ??
      raw?.expiresAt ??
      raw?.expireTime ??
      raw?.expiredAt ??
      raw?.expires_at ??
      raw?.until ??
      raw?.exp,
  );

  return {
    supported: true,
    action,
    active: true,
    ...(host ? { host } : {}),
    ...(port !== undefined ? { port } : {}),
    ...(entry ? { entry } : {}),
    ...(expiresAt ? { expiresAt } : {}),
  };
}

export function isContainerAlreadyGoneError(error) {
  if (!error || error.code !== 'PLATFORM_HTTP_ERROR') return false;
  if (error.status === 404) return true;
  const msg = String(error.apiMsg ?? error.message ?? '');
  return /未找到|不存在|未启动|已关闭|已销毁|not\s*found|no\s*(?:running|active)?\s*container|not\s*running/i.test(
    msg,
  );
}

export function numericId(value) {
  if (!/^\d+$/u.test(String(value)) || !Number.isSafeInteger(Number(value)) || Number(value) < 1)
    throw fail('PLATFORM_INVALID_RESPONSE', 'Expected a positive numeric platform ID.');
  return String(Number(value));
}
