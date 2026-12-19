// Authenticated Streamable HTTP. Local send/status/consent-code access is never routed over HTTP.
import http from 'node:http';

function answer(res, status, payload) {
  if (res.headersSent || res.destroyed) return;
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(payload === undefined ? '' : JSON.stringify(payload));
}
async function readBody(req) {
  let size = 0;
  const chunks = [];
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 32768) throw Error('size');
    chunks.push(chunk);
  }
  return new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks));
}

export function createHttpServer({ origin, hub, auth, enabled }) {
  const parsed = new URL(origin);
  let windowStart = 0,
    hits = 0;
  async function dispatch(req, res) {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('X-Frame-Options', 'DENY');
    if (!enabled()) return answer(res, 503);
    if (Date.now() - windowStart > 60000) {
      windowStart = Date.now();
      hits = 0;
    }
    if (++hits > 240) return answer(res, 429);
    // The tunnel must preserve the original host or forward to a fixed loopback address.
    if (
      ![parsed.host, '127.0.0.1:' + req.socket.localPort, 'localhost:' + req.socket.localPort].includes(
        req.headers.host,
      ) ||
      !req.url.startsWith('/') ||
      req.url.startsWith('//') ||
      req.url.includes('\\') ||
      req.url.length > 8192
    )
      return answer(res, 400);
    if (
      req.headers.origin &&
      req.headers.origin !== origin &&
      !(req.url === '/mcp' && req.headers.origin === 'https://chatgpt.com')
    )
      return answer(res, 403);
    if (!['POST', 'GET'].includes(req.method)) return answer(res, 405);
    if (Number(req.headers['content-length']) > 32768) return answer(res, 413);
    const url = new URL(req.url, origin);
    if (url.origin !== origin) return answer(res, 400);
    const rpc = url.pathname === '/mcp';
    if (rpc) {
      if (url.search || url.hash) return answer(res, 400);
      if (req.method !== 'POST') {
        res.setHeader('Allow', 'POST');
        // A plain browser visit is not an MCP session. Keep HTTP 405 for clients
        // without SSE support and explain where to paste this endpoint to people.
        if (req.method === 'GET' && /\btext\/html\b/i.test(req.headers.accept || '')) {
          res.writeHead(405, {
            'Content-Type': 'text/html; charset=utf-8',
            'Content-Security-Policy':
              "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
          });
          return res.end(
            '<!doctype html><html lang="zh-CN"><meta charset="utf-8">' +
              '<meta name="viewport" content="width=device-width, initial-scale=1"><title>Dot MCP Bridge · MCP 地址</title>' +
              '<main><h1>请将这个地址填入 ChatGPT</h1><p>这是应用的 MCP 服务器地址，直接浏览不会建立连接。</p>' +
              '<ol><li>在 ChatGPT 的插件菜单中添加自定义 MCP 服务器。</li>' +
              '<li>将地址栏中的完整网址填到服务器 URL，保留末尾的 /mcp，选择 OAuth。</li>' +
              '<li>由 ChatGPT 发起授权后，再在同一域名的授权页面输入本机验证码。</li></ol>' +
              '<p>不要把验证码发到聊天中。若确认码过期，请在本机重启服务后重新发起授权。</p></main></html>',
          );
        }
        return answer(res, 405);
      }
      if (!auth.authorized(req)) {
        res.setHeader('WWW-Authenticate', auth.challenge);
        return answer(res, 401, { error: 'unauthorized' });
      }
      if (!/^application\/json(?:;|$)/i.test(req.headers['content-type'] || '')) return answer(res, 415);
    }
    let body;
    try {
      body = await readBody(req);
    } catch {
      return answer(res, 400);
    }
    if (!enabled()) return answer(res, 503);
    if (!rpc) return auth.handle(req, res, url, body);
    if (!auth.authorized(req)) {
      res.setHeader('WWW-Authenticate', auth.challenge);
      return answer(res, 401, { error: 'unauthorized' });
    }
    let request;
    try {
      request = JSON.parse(body);
    } catch {
      return answer(res, 400, {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: 'Parse error' },
      });
    }
    if (
      request?.jsonrpc === '2.0' &&
      request.id === undefined &&
      typeof request.method === 'string' &&
      request.method.startsWith('notifications/')
    )
      return answer(res, 202);
    const result = await hub.rpc(request);
    answer(res, 200, result);
  }
  const server = http.createServer(
    { maxHeaderSize: 16384, headersTimeout: 12000, requestTimeout: 18000 },
    (req, res) => {
      dispatch(req, res).catch(() => {
        answer(res, 500, { error: 'unavailable' });
      });
    },
  );
  server.maxConnections = 24;
  server.maxRequestsPerSocket = 100;
  server.setTimeout(20000, (socket) => socket.destroy());

  return {
    listen(port) {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen({ host: '127.0.0.1', port, exclusive: true }, () => resolve(server.address().port));
      });
    },
    async close() {
      const done = new Promise((resolve) => server.close(resolve));
      server.closeAllConnections();
      await done;
    },
  };
}
