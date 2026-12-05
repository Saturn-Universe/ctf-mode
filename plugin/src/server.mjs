import { createHash, timingSafeEqual } from 'node:crypto';
import { watch } from 'node:fs';
import { createServer } from 'node:http';
import { basename as pathBasename } from 'node:path';
import { boardHtml, clientScript, styles } from './view.mjs';

const hash = (value) => `'sha256-${createHash('sha256').update(value).digest('base64')}'`;
const csp = `default-src 'none'; script-src ${hash(clientScript)}; style-src ${hash(styles)}; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'`;
// Avoid WHATWG Fetch restricted ports when binding an OS-assigned ephemeral port so browsers and fetch clients can connect.
const BROWSER_UNSAFE_PORTS = new Set([
  1719, 1720, 1723, 2049, 3659, 4045, 4190, 5060, 5061, 6000, 6566, 6665, 6666, 6667, 6668, 6669, 6697, 10080,
]);
const BOARD_COOKIE_NAME = 'saturn_board_token';

function parseCookie(header, name) {
  if (typeof header !== 'string' || !header) return undefined;
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq <= 0) continue;
    if (part.slice(0, eq).trim() === name) return part.slice(eq + 1).trim();
  }
  return undefined;
}

export function createBoardService(boardOrProvider, port, readLedgerLegacy, logger, options = {}) {
  const isSingleBoard = typeof boardOrProvider?.snapshot === 'function';
  const provider = isSingleBoard
    ? {
        getDefaultSessionId: () => 'default',
        listSessions: async () => [
          { id: 'default', title: (await boardOrProvider.snapshot()).metadata?.title },
        ],
        getBoard: async () => ({ sessionId: 'default', board: boardOrProvider }),
        readLedger: async (_sessionId, challengeId) => readLedgerLegacy(challengeId),
        watchRoot: () => boardOrProvider.directory(),
      }
    : boardOrProvider;

  const clients = new Set();
  const boardToken = options.boardToken;
  const boardPublicHost = options.boardPublicHost?.toLowerCase();
  const expectedTokenDigest = boardToken
    ? createHash('sha256').update(boardToken, 'utf8').digest()
    : undefined;
  let server;
  let watcher;
  let heartbeat;
  let pollTimer;
  let starting;
  let disposed = false;
  let url;

  function isAuthorizedToken(candidate) {
    if (!expectedTokenDigest || typeof candidate !== 'string' || !candidate) return false;
    const actual = createHash('sha256').update(candidate, 'utf8').digest();
    return timingSafeEqual(actual, expectedTokenDigest);
  }

  function authorizeRequest(req, res, requestUrl) {
    if (!expectedTokenDigest) return true;
    const authHeader = typeof req.headers.authorization === 'string' ? req.headers.authorization : undefined;
    const bearerMatch = authHeader?.match(/^Bearer\s+(.+)$/iu);
    if (bearerMatch && isAuthorizedToken(bearerMatch[1].trim())) {
      return true;
    }
    const queryToken = requestUrl.searchParams.get('token');
    if (queryToken && isAuthorizedToken(queryToken)) {
      res.setHeader('Set-Cookie', `${BOARD_COOKIE_NAME}=${boardToken}; HttpOnly; SameSite=Lax; Path=/`);
      return true;
    }
    const cookieToken = parseCookie(req.headers.cookie, BOARD_COOKIE_NAME);
    if (cookieToken && isAuthorizedToken(cookieToken)) {
      return true;
    }
    res.setHeader('WWW-Authenticate', 'Bearer realm="saturn-board"');
    json(res, 401, { error: 'UNAUTHORIZED' });
    return false;
  }

  function isAllowedHostAndOrigin(req) {
    if (!url || typeof req.headers.host !== 'string') return false;
    const localHost = new URL(url).host.toLowerCase();
    const requestHost = req.headers.host.toLowerCase();
    if (requestHost !== localHost && (!boardPublicHost || requestHost !== boardPublicHost)) return false;
    if (req.headers.origin) {
      const origin = req.headers.origin.toLowerCase();
      const allowedOrigins = new Set([
        url.toLowerCase(),
        ...(boardPublicHost ? [`http://${boardPublicHost}`, `https://${boardPublicHost}`] : []),
      ]);
      if (!allowedOrigins.has(origin)) return false;
    }
    return true;
  }

  function sendClient(entry, message) {
    if (!entry.res.write(message)) {
      clients.delete(entry);
      entry.res.destroy();
    }
  }

  const encode = (value) => `data: ${JSON.stringify(value)}\n\n`;

  async function snapshotFor(requestedSessionId) {
    const resolved = await provider.getBoard(requestedSessionId);
    if (!resolved?.board) return undefined;
    const snap = await resolved.board.snapshot();
    return { sessionId: resolved.sessionId, snapshot: { ...snap, sessionId: resolved.sessionId } };
  }

  async function publish(targetSessionId) {
    if (!clients.size) return;
    try {
      const cache = new Map();
      for (const entry of [...clients]) {
        const key = entry.requestedSessionId ?? '__default__';
        if (targetSessionId && entry.resolvedSessionId && entry.resolvedSessionId !== targetSessionId) {
          continue;
        }
        let payload = cache.get(key);
        if (!payload) {
          payload = await snapshotFor(entry.requestedSessionId);
          if (payload) cache.set(key, payload);
        }
        if (!payload) continue;
        const versionKey = `${payload.sessionId}:${payload.snapshot.revision}`;
        if (targetSessionId === '__poll__' && entry.lastVersionKey === versionKey) continue;
        entry.resolvedSessionId = payload.sessionId;
        entry.lastVersionKey = versionKey;
        sendClient(entry, encode(payload.snapshot));
      }
    } catch {
      logger.error({ code: 'CTF_BOARD_READ_FAILED' }, 'Could not publish the board');
    }
  }

  function json(response, status, value) {
    response.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
    response.end(JSON.stringify(value));
  }

  function requestedSessionFrom(requestUrl) {
    const raw = requestUrl.searchParams.get('sessionId') ?? requestUrl.searchParams.get('session');
    return typeof raw === 'string' && raw.trim() ? raw.trim() : undefined;
  }

  async function request(req, res) {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    if (!isAllowedHostAndOrigin(req)) {
      return json(res, 403, { error: 'INVALID_BOARD_ORIGIN' });
    }
    if (req.method !== 'GET') {
      res.setHeader('Allow', 'GET');
      return json(res, 405, { error: 'METHOD_NOT_ALLOWED' });
    }
    const requestUrl = new URL(req.url, url);
    if (!authorizeRequest(req, res, requestUrl)) return;
    if (requestUrl.pathname === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': csp });
      return res.end(boardHtml);
    }
    if (requestUrl.pathname === '/api/sessions') {
      const sessions = await provider.listSessions();
      return json(res, 200, { sessions, defaultSessionId: provider.getDefaultSessionId() });
    }
    if (requestUrl.pathname === '/api/board-grant') {
      const requestedSessionId = requestedSessionFrom(requestUrl);
      const grant = await provider.getBoardActionGrant?.(requestedSessionId);
      if (!grant) return json(res, 404, { error: 'NO_ACTIVE_RUN' });
      return json(res, 200, grant);
    }
    if (requestUrl.pathname === '/api/board') {
      const requestedSessionId = requestedSessionFrom(requestUrl);
      const result = await snapshotFor(requestedSessionId);
      if (!result) return json(res, 404, { error: 'SESSION_NOT_FOUND' });
      const { sessionId, snapshot: value } = result;
      const id = requestUrl.searchParams.get('challengeId');
      if (id === null) return json(res, 200, value);
      if (!value.challenges.some((item) => item.id === id))
        return json(res, 404, { error: 'CHALLENGE_NOT_FOUND' });
      return json(res, 200, { ...value, ledger: await provider.readLedger(sessionId, id) });
    }
    if (requestUrl.pathname === '/api/events') {
      if (clients.size >= 32) return json(res, 503, { error: 'TOO_MANY_CLIENTS' });
      const requestedSessionId = requestedSessionFrom(requestUrl);
      const initialResult = await snapshotFor(requestedSessionId);
      if (!initialResult) return json(res, 404, { error: 'SESSION_NOT_FOUND' });
      if (disposed || res.destroyed) return res.destroy();
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-transform',
        Connection: 'keep-alive',
        'X-Accel-Buffering': 'no',
      });
      const entry = {
        res,
        requestedSessionId,
        resolvedSessionId: initialResult.sessionId,
        lastVersionKey: `${initialResult.sessionId}:${initialResult.snapshot.revision}`,
      };
      res.on('close', () => clients.delete(entry));
      clients.add(entry);
      sendClient(entry, encode(initialResult.snapshot));
      return;
    }
    return json(res, 404, { error: 'NOT_FOUND' });
  }

  function createHttpServer() {
    return createServer((req, res) => {
      void request(req, res).catch(() => {
        if (res.headersSent) res.destroy();
        else json(res, 500, { error: 'CTF_BOARD_READ_FAILED' });
      });
    });
  }

  function listenOn(targetServer, listenPort) {
    return new Promise((resolve, reject) => {
      const onError = (error) => {
        targetServer.removeListener('listening', onListening);
        reject(error);
      };
      const onListening = () => {
        targetServer.removeListener('error', onError);
        resolve();
      };
      targetServer.once('error', onError);
      targetServer.once('listening', onListening);
      targetServer.listen(listenPort, '127.0.0.1');
    });
  }

  async function bindEphemeralServer() {
    const rejected = [];
    try {
      for (let attempt = 0; attempt < 16; attempt++) {
        const candidate = createHttpServer();
        await listenOn(candidate, 0);
        const assignedPort = candidate.address()?.port;
        if (!BROWSER_UNSAFE_PORTS.has(assignedPort) || attempt === 15) {
          return candidate;
        }
        rejected.push(candidate);
      }
    } finally {
      await Promise.all(
        rejected.map((candidate) =>
          candidate.listening ? new Promise((resolve) => candidate.close(resolve)) : Promise.resolve(),
        ),
      );
    }
  }

  return {
    getUrl: () => url,
    start() {
      if (disposed) throw new Error('Board service is closed.');
      return (starting ??= (async () => {
        const directory = await provider.watchRoot();
        if (disposed) throw new Error('Board service is closed.');
        if (port === 0) {
          server = await bindEphemeralServer();
        } else {
          server = createHttpServer();
          try {
            await listenOn(server, port);
          } catch (error) {
            if (error?.code !== 'EADDRINUSE') throw error;
            logger.info(
              { code: 'CTF_BOARD_PORT_IN_USE', requestedPort: port },
              'Configured board port is in use; falling back to an ephemeral port',
            );
            if (server.listening) {
              await new Promise((resolve) => server.close(resolve));
            }
            if (disposed) throw new Error('Board service is closed.');
            server = await bindEphemeralServer();
          }
        }
        if (disposed) {
          await new Promise((resolve) => server.close(resolve));
          throw new Error('Board service is closed.');
        }
        try {
          if (directory) {
            try {
              watcher = watch(directory, { recursive: true }, (_event, filename) => {
                if (!filename || pathBasename(filename) === 'board.json') void publish();
              });
            } catch {
              watcher = watch(directory, (_event, filename) => {
                if (!filename || filename === 'board.json') void publish();
              });
            }
            watcher.on('error', () =>
              logger.error({ code: 'CTF_BOARD_WATCH_FAILED' }, 'Board watcher failed'),
            );
          }
          heartbeat = setInterval(() => {
            for (const entry of clients) sendClient(entry, ': heartbeat\n\n');
          }, 15_000);
          heartbeat.unref?.();
          pollTimer = setInterval(() => {
            if (clients.size > 0) void publish('__poll__');
          }, 3_000);
          pollTimer.unref?.();
          url = `http://127.0.0.1:${server.address().port}`;
          logger.info({ code: 'CTF_BOARD_STARTED', url, requestedPort: port }, 'CTF board WebUI listening');
          return url;
        } catch (error) {
          watcher?.close();
          clearInterval(heartbeat);
          clearInterval(pollTimer);
          await new Promise((resolve) => server.close(resolve));
          throw error;
        }
      })().catch((error) => {
        starting = undefined;
        throw error;
      }));
    },
    publish,
    async dispose() {
      disposed = true;
      await starting?.catch(() => {});
      watcher?.close();
      clearInterval(heartbeat);
      clearInterval(pollTimer);
      for (const entry of clients) entry.res.destroy();
      clients.clear();
      if (server?.listening) {
        const closing = new Promise((resolve) => server.close(resolve));
        server.closeAllConnections();
        await closing;
      }
    },
  };
}
