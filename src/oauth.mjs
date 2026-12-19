// A single local owner, one grant, and one fixed OAuth callback. The host
// persists grant metadata, token digests and the refresh family key encrypted.
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

const CALLBACK = 'https://chatgpt.com/connector_platform_oauth_redirect';
const SCOPE = 'bridge.chat';
const GRANTS = ['authorization_code', 'refresh_token'];
const COOKIE = '__Host-dot-mcp-bridge';
const MINUTE = 60000,
  ACCESS = 30 * MINUTE,
  REFRESH = 30 * 86400_000;
const random = () => randomBytes(32).toString('base64url');
const digest = (s) => createHash('sha256').update(s).digest('base64url');
const equal = (a, b) =>
  typeof a === 'string' &&
  typeof b === 'string' &&
  Buffer.byteLength(a) === Buffer.byteLength(b) &&
  timingSafeEqual(Buffer.from(a), Buffer.from(b));
const isDigest = (s) =>
  typeof s === 'string' &&
  /^[A-Za-z0-9_-]{43}$/.test(s) &&
  Buffer.from(s, 'base64url').toString('base64url') === s;
const signedId = /^[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{43}$/;
const mac = (key, nonce) => createHmac('sha256', key).update(nonce).digest('base64url');
function mint(key) {
  const nonce = random();
  return nonce + '.' + mac(key, nonce);
}
function verifies(key, value) {
  if (typeof value !== 'string' || !signedId.test(value)) return false;
  const [nonce, tag] = value.split('.');
  return isDigest(nonce) && equal(mac(key, nonce), tag);
}

function form(params) {
  const fields = Object.create(null);
  for (const [key, value] of params) {
    if (Object.hasOwn(fields, key)) return null;
    fields[key] = value;
  }
  return fields;
}
function allowedScope(scope) {
  if (scope === undefined) return true;
  if (typeof scope !== 'string') return false;
  const parts = scope.split(' ');
  return parts.includes(SCOPE) && parts.every((x) => x === SCOPE || x === 'offline_access');
}
function json(res, status, data) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(data));
}
function reject(res, error = 'invalid_request', status = 400) {
  json(res, status, { error });
}
function redirect(res, state, params) {
  // Only called after verifying the exact redirect URI and a registered client.
  const target = new URL(CALLBACK);
  target.search = new URLSearchParams({ ...params, state }).toString();
  res.writeHead(303, { Location: target.href });
  res.end();
}

const style = `body{margin:0 auto;padding:7vh 20px;max-width:27rem;font:16px/1.6 system-ui;color:#393350;background:#f6f4ff}
main{padding:24px;border-radius:22px;background:white;box-shadow:0 8px 30px #56418d16}
h1{font-size:1.25rem;margin:0}p{font-size:.93rem}strong{color:#985014}
input,button{font:inherit;padding:.65rem;border:1px solid #c4bcdd;border-radius:10px}
input{display:block;box-sizing:border-box;width:100%;margin:6px 0 18px;letter-spacing:.08em}
button{background:white;color:#403364;cursor:pointer;padding-inline:1rem}
button:first-of-type{color:white;background:#654ea8;border-color:#654ea8}`;
function consentPage(res, csrf, replacing, wrong) {
  // No client text, OAuth state, submitted values, external resources or JS.
  const hash = createHash('sha256').update(style).digest('base64');
  res.writeHead(200, {
    'Content-Type': 'text/html; charset=utf-8',
    'Content-Security-Policy': `default-src 'none'; style-src 'sha256-${hash}'; frame-ancestors 'none'; base-uri 'none'; form-action 'self' https://chatgpt.com`,
  });
  res.end(`<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>连接 Dot MCP Bridge</title>
<style>${style}</style><main><h1>允许 ChatGPT 连接 Dot MCP Bridge？</h1>
<p>订阅后，ChatGPT 可以接收应用发来的文本，并向应用发送回复。如果应用启用通知，ChatGPT 还可以向它发送进度和提醒。</p>
<p>连接可自动续期，直到你撤销授权或连续 30 天未刷新。</p>
${replacing ? '<p><strong>确认新连接后，将断开原连接并清除原订阅。</strong></p>' : ''}
<p>仅在你刚从自己的 ChatGPT 发起连接，并确认当前域名属于你的应用时继续。请勿把确认码发到聊天中。</p>
${wrong ? '<p role="alert"><strong>确认码有误，请重新输入。</strong></p>' : ''}
<form method="post" action="/oauth/authorize" autocomplete="off">
<input type="hidden" name="csrf" value="${csrf}">
<label>应用显示的 16 位确认码<input type="password" name="consentCode" autocomplete="one-time-code" required minlength="16" maxlength="16" pattern="[0-9A-F]{16}"></label>
<button name="decision" value="allow">同意连接</button> <button name="decision" value="deny" formnovalidate>取消</button>
</form></main></html>`);
}

export function createDotAuth({
  origin,
  consentCode,
  load,
  save,
  onRevoke,
  registrationKey,
  now = Date.now,
}) {
  const base = new URL(origin);
  if (
    base.protocol !== 'https:' ||
    base.origin !== origin ||
    typeof consentCode !== 'string' ||
    !/^[0-9A-F]{16}$/.test(consentCode)
  )
    throw Error('Invalid OAuth settings');
  const resource = origin + '/mcp';
  const metadata = origin + '/.well-known/oauth-protected-resource/mcp';
  const challenge = `Bearer resource_metadata="${metadata}", scope="${SCOPE}"`;
  const issuer = {
    issuer: origin,
    authorization_endpoint: origin + '/oauth/authorize',
    registration_endpoint: origin + '/oauth/register',
    token_endpoint: origin + '/oauth/token',
    revocation_endpoint: origin + '/oauth/revoke',
    authorization_response_iss_parameter_supported: true,
    token_endpoint_auth_methods_supported: ['none'],
    revocation_endpoint_auth_methods_supported: ['none'],
    code_challenge_methods_supported: ['S256'],
    response_types_supported: ['code'],
    grant_types_supported: GRANTS,
    scopes_supported: [SCOPE, 'offline_access'],
  };
  // All DCR clients share one immutable policy. Authenticate their random IDs
  // across service restarts without storing unauthenticated registrations.
  if (
    registrationKey !== undefined &&
    (!Buffer.isBuffer(registrationKey) || registrationKey.length !== 32)
  )
    throw Error('Invalid registration key');
  const dcrKey = createHmac('sha256', registrationKey ?? randomBytes(32))
    .update('Dot-MCP-Bridge/dcr-client-id/v1\0' + origin)
    .digest();
  const forms = new Map();
  const consentUntil = now() + 15 * MINUTE;
  let confirmation = digest(consentCode),
    attempts = 5,
    pending = null,
    grant = load();
  consentCode = null;
  // Without a stable registration key only the encrypted store's previously
  // approved client survives restart (useful for embedded or in-memory hosts).
  const approved = registrationKey === undefined && grant?.issuer === origin ? grant.client : null;
  const clientValid = (id) =>
    verifies(dcrKey, id) || (typeof id === 'string' && signedId.test(id) && equal(id, approved));

  function revoke() {
    if (!grant) return;
    grant = null;
    try {
      save(null);
    } finally {
      onRevoke();
    }
  }
  function active() {
    if (
      grant &&
      (grant.issuer !== origin ||
        grant.resource !== resource ||
        grant.scope !== SCOPE ||
        !clientValid(grant.client) ||
        !isDigest(grant.family) ||
        !isDigest(grant.refresh) ||
        !Number.isSafeInteger(grant.refreshUntil) ||
        grant.refreshUntil <= now())
    )
      revoke();
    return Boolean(grant);
  }
  function authorized(req) {
    const token = /^Bearer +([A-Za-z0-9_-]{43})$/i.exec(req.headers.authorization ?? '')?.[1];
    return Boolean(
      token &&
        active() &&
        Number.isSafeInteger(grant.accessUntil) &&
        now() < grant.accessUntil &&
        equal(digest(token), grant.access),
    );
  }

  function register(res, body) {
    let data;
    try {
      data = JSON.parse(body);
    } catch {
      return reject(res, 'invalid_client_metadata');
    }
    if (
      !Array.isArray(data?.redirect_uris) ||
      data.redirect_uris.length !== 1 ||
      data.redirect_uris[0] !== CALLBACK
    )
      return reject(res, 'invalid_redirect_uri');
    const types = data.grant_types ?? GRANTS;
    if (
      (data.token_endpoint_auth_method !== undefined && data.token_endpoint_auth_method !== 'none') ||
      (data.response_types !== undefined &&
        (!Array.isArray(data.response_types) ||
          data.response_types.length !== 1 ||
          data.response_types[0] !== 'code')) ||
      !Array.isArray(types) ||
      !types.includes('authorization_code') ||
      types.some((t) => !GRANTS.includes(t)) ||
      !allowedScope(data.scope)
    )
      return reject(res, 'invalid_client_metadata');
    json(res, 201, {
      client_id: mint(dcrKey),
      client_id_issued_at: Math.floor(now() / 1000),
      redirect_uris: [CALLBACK],
      grant_types: GRANTS,
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
      scope: data.scope ?? SCOPE,
    });
  }
  function prompt(res, flow, wrong = false) {
    const csrf = random(),
      cookie = random();
    for (const [key, item] of forms) if (item.until <= now()) forms.delete(key);
    if (forms.size >= 32) forms.delete(forms.keys().next().value);
    forms.set(csrf, { ...flow, cookie: digest(cookie) });
    res.setHeader(
      'Set-Cookie',
      `${COOKIE}=${cookie}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=300`,
    );
    consentPage(res, csrf, active(), wrong);
  }
  function authorize(res, p) {
    if (!p || !clientValid(p.client_id) || p.redirect_uri !== CALLBACK) return reject(res);
    const state = p.state;
    const fail = (error) => redirect(res, state ?? '', { iss: origin, error });
    if (!state || state.length > 4096 || /[^\x20-\x7e]/.test(state))
      return redirect(res, '', { iss: origin, error: 'invalid_request' });
    if (p.response_type !== 'code') return fail('unsupported_response_type');
    if (p.resource !== resource) return fail('invalid_target');
    if (!allowedScope(p.scope)) return fail('invalid_scope');
    if (
      p.code_challenge_method !== 'S256' ||
      !isDigest(p.code_challenge) ||
      (p.response_mode !== undefined && p.response_mode !== 'query')
    )
      return fail('invalid_request');
    if (!confirmation || !attempts || now() >= consentUntil) return fail('access_denied');
    prompt(res, {
      client: p.client_id,
      state,
      pkce: p.code_challenge,
      until: Math.min(now() + 5 * MINUTE, consentUntil),
    });
  }
  function consent(req, res, p) {
    const cookies = (req.headers.cookie ?? '')
      .split(';')
      .map((x) => x.trim())
      .filter((x) => x.startsWith(COOKIE + '='));
    const flow = forms.get(p.csrf);
    if (
      req.headers.origin !== origin ||
      !flow ||
      flow.until <= now() ||
      cookies.length !== 1 ||
      !equal(digest(cookies[0].slice(COOKIE.length + 1)), flow.cookie)
    )
      return reject(res, 'access_denied', 403);
    forms.delete(p.csrf);
    res.setHeader('Set-Cookie', `${COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0`);
    const deny = () => redirect(res, flow.state, { iss: origin, error: 'access_denied' });
    if (p.decision !== 'allow' || !confirmation || !attempts || now() >= consentUntil) return deny();
    if (!equal(digest(p.consentCode ?? ''), confirmation)) {
      if (--attempts > 0) return prompt(res, flow, true);
      confirmation = null;
      forms.clear();
      return deny();
    }
    confirmation = null;
    forms.clear();
    const code = random();
    pending = { client: flow.client, pkce: flow.pkce, code: digest(code), until: now() + 2 * MINUTE };
    redirect(res, flow.state, { iss: origin, code });
  }
  function issue(res, record) {
    const access = random();
    // A MAC identifies any spent refresh token from this grant without keeping
    // an ever-growing list. Forged tokens cannot force revocation.
    const refresh = mint(record.family);
    const updated = {
      ...record,
      access: digest(access),
      refresh: digest(refresh),
      accessUntil: now() + ACCESS,
      refreshUntil: now() + REFRESH,
    };
    save(updated);
    grant = updated;
    json(res, 200, {
      access_token: access,
      token_type: 'Bearer',
      expires_in: ACCESS / 1000,
      refresh_token: refresh,
      scope: SCOPE,
    });
  }
  function token(res, p) {
    if (!clientValid(p.client_id)) return reject(res, 'invalid_client');
    if (p.resource !== resource) return reject(res, 'invalid_target');
    if (!allowedScope(p.scope)) return reject(res, 'invalid_scope');
    const invalid = () => reject(res, 'invalid_grant');
    if (p.grant_type === 'authorization_code') {
      if (
        p.redirect_uri !== CALLBACK ||
        !isDigest(p.code) ||
        !/^[A-Za-z0-9._~-]{43,128}$/.test(p.code_verifier ?? '')
      )
        return invalid();
      const code = digest(p.code),
        pkce = digest(p.code_verifier);
      if (grant?.client === p.client_id && equal(code, grant.code) && equal(pkce, grant.pkce)) {
        revoke();
        return invalid();
      }
      if (
        !pending ||
        pending.client !== p.client_id ||
        !equal(code, pending.code) ||
        pending.until <= now() ||
        !equal(pkce, pending.pkce)
      )
        return invalid();
      pending = null;
      revoke();
      return issue(res, {
        issuer: origin,
        resource,
        scope: SCOPE,
        client: p.client_id,
        code,
        pkce,
        family: random(),
      });
    }
    if (p.grant_type !== 'refresh_token') return reject(res, 'unsupported_grant_type');
    if (!active() || p.client_id !== grant.client || !verifies(grant.family, p.refresh_token))
      return invalid();
    if (!equal(digest(p.refresh_token), grant.refresh)) {
      revoke();
      return invalid();
    }
    issue(res, grant);
  }
  function handle(req, res, url, body) {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'same-origin');
    const path = url.pathname;
    if (req.method === 'GET') {
      if (
        path === '/.well-known/oauth-protected-resource' ||
        path === '/.well-known/oauth-protected-resource/mcp'
      )
        return json(res, 200, {
          resource,
          authorization_servers: [origin],
          scopes_supported: [SCOPE],
          bearer_methods_supported: ['header'],
        });
      if (path === '/.well-known/oauth-authorization-server') return json(res, 200, issuer);
      if (path === '/oauth/authorize') return authorize(res, form(url.searchParams));
    }
    if (
      req.method !== 'POST' ||
      !['/oauth/register', '/oauth/authorize', '/oauth/token', '/oauth/revoke'].includes(path)
    )
      return reject(res, 'not_found', 404);
    if (url.search || req.headers.authorization) return reject(res);
    const type = (req.headers['content-type'] ?? '').split(';')[0].trim().toLowerCase();
    if (path === '/oauth/register' && type === 'application/json') return register(res, body);
    if (path === '/oauth/register' || type !== 'application/x-www-form-urlencoded')
      return reject(res, 'invalid_request', 415);
    const p = form(new URLSearchParams(body));
    if (!p || 'client_secret' in p || 'client_assertion' in p) return reject(res);
    if (path === '/oauth/authorize') return consent(req, res, p);
    if (path === '/oauth/token') return token(res, p);
    if (!p.token || !clientValid(p.client_id)) return reject(res);
    if (
      active() &&
      p.client_id === grant.client &&
      (equal(digest(p.token), grant.access) || equal(digest(p.token), grant.refresh))
    )
      revoke();
    res.writeHead(200);
    res.end();
  }
  return { handle, authorized, active, challenge };
}
