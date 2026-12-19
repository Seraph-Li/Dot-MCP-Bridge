import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { createDotAuth } from '../src/oauth.mjs';

const origin = 'https://bridge.example',
  resource = origin + '/mcp';
const redirect_uri = 'https://chatgpt.com/connector_platform_oauth_redirect';
const verifier = randomBytes(40).toString('base64url');
const challenge = createHash('sha256').update(verifier).digest('base64url');
const state = 'local+state/with?query=1&2';
const bearer = (token) => ({ headers: { authorization: 'Bearer ' + token } });
const query = (params) => new URLSearchParams(params).toString();

function fixture({ registrationKey = randomBytes(32), issuer = origin } = {}) {
  let time = 100000,
    stored = null,
    revoked = 0,
    consentCode,
    auth;
  function restart() {
    consentCode = randomBytes(8).toString('hex').toUpperCase();
    auth = createDotAuth({
      origin: issuer,
      consentCode,
      registrationKey,
      now: () => time,
      load: () => structuredClone(stored),
      save: (value) => {
        stored = structuredClone(value);
      },
      onRevoke: () => {
        revoked++;
      },
    });
  }
  restart();
  // Deliberately no HTTP socket, browser, system settings, vault or real keys.
  function send(path, body, headers = {}) {
    const reply = {
      headers: {},
      setHeader(k, v) {
        this.headers[k] = v;
      },
      writeHead(status, h) {
        this.status = status;
        Object.assign(this.headers, h);
      },
      end(text = '') {
        this.text = text;
        if (text && this.headers['Content-Type']?.startsWith('application/json'))
          this.data = JSON.parse(text);
      },
    };
    const req = {
      method: body === undefined ? 'GET' : 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', ...headers },
    };
    auth.handle(req, reply, new URL(path, origin), body ?? '');
    assert.equal(reply.headers['Cache-Control'], 'no-store');
    assert.equal(reply.text.includes(consentCode), false);
    assert.equal(JSON.stringify(reply.headers).includes(consentCode), false);
    return reply;
  }
  const register = (extra = {}) =>
    send(
      '/oauth/register',
      JSON.stringify({
        redirect_uris: [redirect_uri],
        token_endpoint_auth_method: 'none',
        grant_types: ['authorization_code', 'refresh_token'],
        ...extra,
      }),
      { 'content-type': 'application/json; charset=utf-8' },
    );
  const client_id = register().data.client_id;
  const begin = (extra = {}, suffix = '') =>
    send(
      '/oauth/authorize?' +
        query({
          client_id,
          redirect_uri,
          resource: issuer + '/mcp',
          state,
          code_challenge: challenge,
          code_challenge_method: 'S256',
          response_type: 'code',
          scope: 'bridge.chat offline_access',
          ...extra,
        }) +
        suffix,
    );
  function approve(page, values = {}, headers = {}) {
    const csrf = /name="csrf" value="([^"]+)"/.exec(page.text)?.[1];
    const cookie = page.headers['Set-Cookie'].split(';')[0];
    return send('/oauth/authorize', query({ csrf, decision: 'allow', consentCode, ...values }), {
      cookie,
      origin,
      ...headers,
    });
  }
  const exchange = (code, extra = {}) =>
    send(
      '/oauth/token',
      query({
        grant_type: 'authorization_code',
        client_id,
        resource,
        redirect_uri,
        code,
        code_verifier: verifier,
        ...extra,
      }),
    );
  const refresh = (refresh_token, extra = {}) =>
    send(
      '/oauth/token',
      query({ grant_type: 'refresh_token', client_id, resource, refresh_token, ...extra }),
    );
  function complete() {
    const code = callback(approve(begin())).get('code');
    const result = exchange(code);
    assert.equal(result.status, 200);
    return { ...result.data, code };
  }
  return {
    send,
    register,
    begin,
    approve,
    exchange,
    refresh,
    complete,
    restart,
    client_id,
    tick: (ms) => {
      time += ms;
    },
    get auth() {
      return auth;
    },
    get revoked() {
      return revoked;
    },
    get stored() {
      return stored;
    },
  };
}
function callback(reply) {
  assert.equal(reply.status, 303);
  const url = new URL(reply.headers.Location);
  assert.equal(url.origin + url.pathname, redirect_uri);
  assert.equal(url.searchParams.get('iss'), origin);
  assert.equal(url.searchParams.get('state'), state);
  return url.searchParams;
}

test('Discovery advertises public DCR, PKCE, exact issuer and bridge resource', () => {
  const f = fixture();
  const issuer = f.send('/.well-known/oauth-authorization-server').data;
  assert.equal(issuer.issuer, origin);
  assert.deepEqual(issuer.token_endpoint_auth_methods_supported, ['none']);
  assert.equal(issuer.authorization_response_iss_parameter_supported, true);
  assert.deepEqual(issuer.code_challenge_methods_supported, ['S256']);
  assert.deepEqual(issuer.scopes_supported, ['bridge.chat', 'offline_access']);
  const metadata = f.send('/.well-known/oauth-protected-resource/mcp').data;
  assert.equal(metadata.resource, resource);
  assert.deepEqual(metadata.authorization_servers, [origin]);
  assert.deepEqual(metadata.scopes_supported, ['bridge.chat']);
  assert.deepEqual(f.send('/.well-known/oauth-protected-resource').data, metadata);
  assert.match(
    f.auth.challenge,
    /resource_metadata="https:\/\/bridge\.example\/\.well-known\/oauth-protected-resource\/mcp"/,
  );
  assert.equal(f.send('/unknown').status, 404);
  assert.equal(f.register({ redirect_uris: [redirect_uri + '?open=1'] }).status, 400);
  assert.equal(f.register({ redirect_uris: [redirect_uri, origin] }).status, 400);
  assert.equal(f.register({ token_endpoint_auth_method: 'client_secret_basic' }).status, 400);
  assert.equal(f.register({ grant_types: ['implicit'] }).status, 400);
  assert.equal(f.register({ scope: 'other.chat' }).status, 400);
  const result = f.register();
  assert.equal(result.status, 201);
  assert.notEqual(result.data.client_id, f.client_id);
  assert.equal(result.data.client_secret, undefined);
  assert.equal(f.stored, null);
  assert.throws(() => createDotAuth({ origin: 'http://bridge.example', consentCode: '0'.repeat(16) }));
});

test('Invalid clients and compromised redirects stay local, protocol errors carry iss and state', () => {
  const f = fixture();
  for (const response of [
    f.begin({ client_id: 'bad' }),
    f.begin({ redirect_uri: redirect_uri + '/' }),
    f.begin({}, '&state=duplicate'),
  ]) {
    assert.equal(response.status, 400);
    assert.equal(response.headers.Location, undefined);
  }
  for (const extra of [
    { code_challenge_method: 'plain' },
    { resource: resource + '/' },
    { code_challenge: 'bad' },
    { response_type: 'token' },
    { scope: 'bridge.chat admin' },
    { resource: '' },
  ]) {
    assert.ok(callback(f.begin(extra)).has('error'));
  }
  assert.equal(f.auth.active(), false);
});

test('A DCR ID survives restart with no grant or anonymous writes and is bound to the deployment key and issuer', () => {
  const registrationKey = randomBytes(32);
  const f = fixture({ registrationKey });
  const { client_id } = f;
  f.restart();
  assert.equal(f.begin().status, 200);
  assert.equal(f.stored, null);
  assert.equal(fixture().begin({ client_id }).status, 400);
  const other = fixture({ registrationKey, issuer: 'https://other.example' });
  assert.equal(other.begin().status, 200);
  assert.equal(other.begin({ client_id }).status, 400);
  const altered = (client_id[0] === 'a' ? 'b' : 'a') + client_id.slice(1);
  assert.equal(f.begin({ client_id: altered }).status, 400);
  const tokens = f.complete();
  assert.equal(f.refresh(client_id).status, 400);
  assert.equal(f.auth.authorized(bearer(tokens.access_token)), true);
  for (const key of [null, 'x'.repeat(32), Buffer.alloc(31), Buffer.alloc(33)])
    assert.throws(() => fixture({ registrationKey: key }), /Invalid registration key/);
});

test('Browser consent binds a one-time form to the TLS cookie, origin and explicit decision', () => {
  const f = fixture(),
    page = f.begin();
  assert.equal(page.status, 200);
  assert.match(page.text, /Dot MCP Bridge/);
  assert.match(page.headers['Set-Cookie'], /^__Host-dot-mcp-bridge=/);
  assert.match(page.headers['Set-Cookie'], /Secure; HttpOnly; SameSite=Strict/);
  assert.match(page.headers['Content-Security-Policy'], /frame-ancestors 'none'/);
  assert.equal(page.text.includes(state), false);
  for (const headers of [
    { origin: origin + '.invalid' },
    { origin: undefined },
    { cookie: '' },
    { cookie: f.begin().headers['Set-Cookie'] },
  ]) {
    assert.equal(f.approve(page, {}, headers).status, 403);
  }
  assert.equal(f.approve(page, { csrf: 'bad' }).status, 403);
  assert.equal(callback(f.approve(page, { decision: 'deny' })).get('error'), 'access_denied');
  assert.equal(f.approve(page).status, 403);
  const expired = f.begin();
  f.tick(5 * 60000);
  assert.equal(f.approve(expired).status, 403);
  f.tick(10 * 60000);
  assert.equal(callback(f.begin()).get('error'), 'access_denied');
  assert.equal(f.auth.active(), false);
});

test('Five consent failures exhaust all forms, with no echo and no per-session reset', () => {
  const f = fixture(),
    previous = f.begin();
  let page = f.begin();
  for (let i = 0; i < 5; i++) {
    const old = page;
    page = f.approve(old, { consentCode: 'not-a-valid-code' });
    assert.equal(page.text.includes('not-a-valid-code'), false);
    assert.equal(f.approve(old).status, 403);
    if (i === 1) page = f.begin();
  }
  assert.equal(callback(page).get('error'), 'access_denied');
  assert.equal(f.approve(previous).status, 403);
  assert.equal(callback(f.begin()).get('error'), 'access_denied');
});

test('The one-time code requires S256, exact public client, scope, resource and callback', () => {
  const f = fixture(),
    page = f.begin();
  const code = callback(f.approve(page)).get('code');
  assert.equal(f.approve(page).status, 403);
  assert.equal(callback(f.begin()).get('error'), 'access_denied');
  assert.equal(f.auth.active(), false);
  for (const extra of [
    { client_id: f.register().data.client_id },
    { redirect_uri: redirect_uri + '/' },
    { resource: origin },
    { code_verifier: '-'.repeat(52) },
    { scope: 'admin' },
    { client_secret: 'x' },
    { resource: '' },
  ]) {
    assert.equal(f.exchange(code, extra).status, 400);
  }
  const issued = f.exchange(code).data;
  assert.equal(issued.scope, 'bridge.chat');
  assert.ok(f.auth.authorized(bearer(issued.access_token)));
  assert.equal(f.auth.authorized(bearer(issued.refresh_token)), false);
  assert.equal(f.auth.authorized(bearer(issued.access_token + ' ')), false);
  assert.equal(f.auth.authorized({ headers: {} }), false);
  for (const value of [code, verifier, issued.access_token, issued.refresh_token])
    assert.ok(!JSON.stringify(f.stored).includes(value));
  f.restart();
  assert.ok(f.auth.authorized(bearer(issued.access_token)));
  assert.equal(f.exchange(code).data.error, 'invalid_grant');
  assert.equal(f.auth.active(), false);
  assert.equal(f.revoked, 1);
  const another = callback(f.approve(f.begin())).get('code');
  f.tick(120000);
  assert.equal(f.exchange(another).status, 400);
});

test('Refresh rotation survives restart, rejects forgery and revokes on spent-token reuse', () => {
  const f = fixture(),
    first = f.complete();
  f.tick(first.expires_in * 1000);
  assert.equal(f.auth.authorized(bearer(first.access_token)), false);
  assert.equal(f.auth.active(), true);
  assert.equal(f.refresh(first.refresh_token, { resource: origin }).status, 400);
  const forged = randomBytes(32).toString('base64url') + first.refresh_token.slice(43);
  assert.equal(f.refresh(forged).status, 400);
  const second = f.refresh(first.refresh_token).data;
  assert.notEqual(second.refresh_token, first.refresh_token);
  const third = f.refresh(second.refresh_token).data;
  f.restart();
  assert.ok(f.auth.authorized(bearer(third.access_token)));
  assert.equal(f.refresh(first.refresh_token).data.error, 'invalid_grant');
  assert.equal(f.auth.active(), false);
  assert.equal(f.revoked, 1);
  assert.equal(f.stored, null);
});

test('Replacing, explicitly revoking or expiring authorization drops the original subscription', () => {
  const f = fixture(),
    first = f.complete();
  f.restart();
  const review = f.begin();
  assert.match(review.text, /清除原订阅/);
  const code = callback(f.approve(review)).get('code');
  assert.ok(f.auth.authorized(bearer(first.access_token)));
  const second = f.exchange(code).data;
  assert.equal(f.revoked, 1);
  assert.equal(f.auth.authorized(bearer(first.access_token)), false);
  assert.equal(f.refresh(first.refresh_token).status, 400);
  assert.ok(f.auth.authorized(bearer(second.access_token)));
  const revoke = (token) => f.send('/oauth/revoke', query({ token, client_id: f.client_id }));
  assert.equal(revoke('unknown').status, 200);
  assert.equal(f.revoked, 1);
  assert.equal(revoke(second.refresh_token).status, 200);
  assert.equal(f.revoked, 2);
  assert.equal(f.auth.active(), false);
  const other = fixture();
  other.complete();
  other.tick(30 * 86400_000);
  assert.equal(other.auth.active(), false);
  assert.equal(other.revoked, 1);
});

test('Aborting or timing out replacement leaves the original grant usable', () => {
  const f = fixture(),
    original = f.complete();
  f.restart();
  const denied = f.approve(f.begin(), { decision: 'deny' });
  assert.equal(callback(denied).get('error'), 'access_denied');
  const replacement = callback(f.approve(f.begin())).get('code');
  f.tick(2 * 60000);
  assert.equal(f.exchange(replacement).data.error, 'invalid_grant');
  assert.equal(f.revoked, 0);
  assert.ok(f.auth.authorized(bearer(original.access_token)));
  f.restart();
  assert.equal(f.refresh(original.refresh_token).status, 200);
});

test('Refreshing extends the idle window, and expiry clears stored authorization only once', () => {
  const f = fixture(),
    original = f.complete(),
    day = 86400_000;
  f.tick(29 * day);
  const rotated = f.refresh(original.refresh_token);
  assert.equal(rotated.status, 200);
  f.restart();
  f.tick(29 * day);
  assert.equal(f.auth.active(), true);
  assert.equal(f.auth.authorized(bearer(rotated.data.access_token)), false);
  f.tick(day);
  assert.equal(f.refresh(rotated.data.refresh_token).data.error, 'invalid_grant');
  assert.equal(f.auth.active(), false);
  assert.equal(f.stored, null);
  assert.equal(f.revoked, 1);
});
