// Public API plus a real loopback MCP client. No account, tunnel or network
// callback is used. Read the OAuth redirect as data, never navigate to it.
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { startBridge } from '../src/index.mjs';

const origin = 'https://memo.example.org';
const resource = origin + '/mcp';
const redirect_uri = 'https://chatgpt.com/connector_platform_oauth_redirect';
const scope = 'bridge.chat';
const subscription = {
  name: 'memo.message',
  arguments: {},
  delivery: { mode: 'webhook', url: 'https://receiver.example.org/updates' },
};
const json = (data, headers = {}) => ({
  method: 'POST',
  headers: { 'content-type': 'application/json', ...headers },
  body: JSON.stringify(data),
});
const form = (data, headers = {}) => ({ method: 'POST', headers, body: new URLSearchParams(data) });

async function authorize(request, consentCode) {
  const registered = await request(
    '/oauth/register',
    json({
      redirect_uris: [redirect_uri],
      token_endpoint_auth_method: 'none',
      scope,
    }),
  );
  assert.equal(registered.status, 201);
  const { client_id } = await registered.json();
  assert.ok(client_id);
  const code_verifier = randomBytes(32).toString('base64url');
  const code_challenge = createHash('sha256').update(code_verifier).digest('base64url');
  const query = new URLSearchParams({
    client_id,
    redirect_uri,
    resource,
    code_challenge,
    code_challenge_method: 'S256',
    state: 'demo',
    scope,
    response_type: 'code',
  });
  const prompt = await request('/oauth/authorize?' + query);
  assert.equal(prompt.status, 200);
  const html = await prompt.text();
  assert.ok(!html.includes(consentCode));
  const csrf = /name="csrf" value="([^"]+)"/.exec(html)?.[1];
  assert.ok(csrf);
  const cookie = prompt.headers.get('set-cookie').split(';')[0];
  const consent = await request(
    '/oauth/authorize',
    form({ csrf, decision: 'allow', consentCode }, { origin, cookie }),
  );
  assert.equal(consent.status, 303);
  const target = new URL(consent.headers.get('location'));
  assert.equal(target.origin + target.pathname, redirect_uri);
  assert.equal(target.searchParams.get('state'), 'demo');
  const code = target.searchParams.get('code');
  assert.ok(code);
  const response = await request(
    '/oauth/token',
    form({
      grant_type: 'authorization_code',
      client_id,
      redirect_uri,
      resource,
      code,
      code_verifier,
    }),
  );
  assert.equal(response.status, 200);
  const token = await response.json();
  assert.ok(token.access_token && token.refresh_token);
  assert.equal(token.scope, scope);
  return { client_id, ...token };
}

async function fixture(t, options = {}) {
  const parent = fs.realpathSync(os.tmpdir());
  const dir = fs.mkdtempSync(path.join(parent, 'dot-bridge-test-'));
  const key = randomBytes(32);
  const secret = 'whsec_' + randomBytes(32).toString('base64');
  const outgoing = [],
    incoming = [],
    checks = [];
  const delivery = {
    async verifyCallback(sub) {
      checks.push(sub.url);
      return sub.url === subscription.delivery.url && sub.secret === secret;
    },
    async sendEvent(sub, event) {
      assert.equal(sub.url, subscription.delivery.url);
      outgoing.push(event);
      return { accepted: true, status: 202 };
    },
  };
  const start = () =>
    startBridge({
      origin,
      dir,
      key,
      namespace: 'memo',
      port: 0,
      delivery,
      async onMessage({ kind, text, eventId }) {
        incoming.push({ kind, text, eventId });
      },
      ...options,
    });
  let bridge,
    token,
    id = 0;
  t.after(async () => {
    await bridge?.close();
    if (path.dirname(dir) === parent && path.basename(dir).startsWith('dot-bridge-test-')) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
  bridge = await start();
  const request = (route, init = {}) =>
    fetch('http://127.0.0.1:' + bridge.port + route, {
      ...init,
      redirect: 'manual',
      signal: AbortSignal.timeout(5000),
    });
  const authenticated = (method, params = {}) =>
    request(
      '/mcp',
      json(
        { jsonrpc: '2.0', id: ++id, method, params },
        { authorization: 'Bearer ' + token.access_token },
      ),
    );
  async function rpc(method, params) {
    const response = await authenticated(method, params);
    assert.equal(response.status, 200);
    const data = await response.json();
    assert.equal(data.error, undefined);
    return data.result;
  }
  return {
    get bridge() {
      return bridge;
    },
    request,
    authenticated,
    rpc,
    outgoing,
    incoming,
    checks,
    async connect() {
      token = await authorize(request, bridge.consentCode);
    },
    subscribe: () =>
      rpc('events/subscribe', { ...subscription, delivery: { ...subscription.delivery, secret } }),
    notify: (args) => rpc('tools/call', { name: 'memo_notify', arguments: args }),
    revoke: () =>
      request('/oauth/revoke', form({ client_id: token.client_id, token: token.refresh_token })),
    async restart(closeOptions) {
      await bridge.close(closeOptions);
      bridge = await start();
    },
  };
}

test('OAuth discovery, subscription, round trip, deduplication, restart and local revocation', async (t) => {
  const f = await fixture(t, { allowNotifications: true });
  const { consentCode, endpoint } = f.bridge;
  assert.equal(endpoint, resource);
  assert.equal(f.bridge.eventName, 'memo.message');
  assert.equal(f.bridge.toolName, 'memo_notify');
  assert.match(consentCode, /^[0-9A-F]{16}$/);
  assert.ok(!JSON.stringify(f.bridge).includes(consentCode));
  assert.equal(f.bridge.status().authorized, false);
  assert.equal((await f.bridge.send('offline')).status, 'offline');
  const visit = await f.request('/mcp', { headers: { accept: 'text/html' } });
  assert.equal(visit.status, 405);
  assert.equal(visit.headers.get('allow'), 'POST');
  assert.ok(!(await visit.text()).includes(consentCode));
  const discovery = await f.request('/mcp', json({}));
  assert.equal(discovery.status, 401);
  assert.match(discovery.headers.get('www-authenticate'), /oauth-protected-resource/);
  assert.equal((await f.request('/mcp', json({}, { origin: 'https://other.example' }))).status, 403);
  const meta = await (await f.request('/.well-known/oauth-protected-resource/mcp')).json();
  assert.equal(meta.resource, resource);
  assert.ok(meta.scopes_supported.includes(scope));
  await f.connect();
  assert.equal(f.bridge.status().authorized, true);
  assert.equal(f.bridge.status().subscribed, false);
  assert.equal((await f.bridge.send('no subscription')).status, 'offline');
  assert.deepEqual((await f.rpc('initialize')).capabilities, { tools: {}, events: {} });
  assert.deepEqual(
    (await f.rpc('events/list')).events.map((e) => e.name),
    ['memo.message'],
  );
  assert.deepEqual(
    (await f.rpc('tools/list')).tools.map((tool) => tool.name),
    ['memo_notify'],
  );
  assert.ok((await f.subscribe()).id);
  assert.deepEqual(f.checks, [subscription.delivery.url]);
  assert.equal(f.bridge.status().subscribed, true);
  assert.equal((await f.bridge.send('   ')).status, 'invalid');
  const { status, messageId } = await f.bridge.send('本机回环测试');
  assert.equal(status, 'accepted');
  assert.match(messageId, /^msg_/);
  assert.equal(f.outgoing.length, 1);
  assert.equal(f.outgoing[0].name, 'memo.message');
  assert.deepEqual(f.outgoing[0].data, { message_id: messageId, text: '本机回环测试' });
  assert.deepEqual(f.incoming, []); // A webhook acknowledgement is not a reply.
  const reply = { kind: 'reply', eventId: messageId, text: '已收到' };
  assert.equal((await f.notify({ ...reply, eventId: 'unknown' })).isError, true);
  assert.equal((await f.notify(reply)).isError, false);
  assert.equal((await f.notify(reply)).isError, false);
  assert.deepEqual(f.incoming, [reply]);
  await f.restart();
  assert.notEqual(f.bridge.consentCode, consentCode);
  assert.ok(f.bridge.status().authorized && f.bridge.status().subscribed);
  assert.equal((await f.notify(reply)).isError, false);
  assert.deepEqual(f.incoming, [reply]);
  const followup = await f.bridge.send('重启后继续');
  assert.equal(followup.status, 'accepted');
  assert.notEqual(followup.messageId, messageId);
  const second = { kind: 'reply', eventId: followup.messageId, text: '第二条已收到' };
  assert.equal((await f.notify(second)).isError, false);
  const alert = { kind: 'attention', eventId: 'task-1', text: '任务完成' };
  assert.equal((await f.notify(alert)).isError, false);
  assert.deepEqual(f.incoming, [reply, second, alert]);
  await f.rpc('events/unsubscribe', subscription);
  assert.ok(f.bridge.status().authorized && !f.bridge.status().subscribed);
  assert.equal((await f.notify(alert)).isError, true);
  await f.subscribe();
  assert.equal((await f.notify(second)).isError, true); // No cross-subscription replies.
  await f.restart({ revoke: true });
  assert.equal(f.bridge.status().authorized, false);
  assert.equal(f.bridge.status().subscribed, false);
  assert.equal((await f.authenticated('ping')).status, 401);
  assert.equal(f.outgoing.length, 2);
});

test('default permissions only allow correlated replies; OAuth revocation persists', async (t) => {
  const f = await fixture(t);
  await f.connect();
  await f.subscribe();
  const { messageId } = await f.bridge.send('hello');
  for (const kind of ['attention', 'progress', 'error', 'complete']) {
    assert.equal((await f.notify({ kind, eventId: messageId, text: 'no' })).isError, true);
  }
  const reply = { kind: 'reply', eventId: messageId, text: 'hello back' };
  assert.equal((await f.notify(reply)).isError, false);
  assert.deepEqual(f.incoming, [reply]);
  assert.equal((await f.revoke()).status, 200);
  assert.equal((await f.authenticated('ping')).status, 401);
  assert.equal((await f.bridge.send('after revocation')).status, 'offline');
  await f.restart();
  assert.equal(f.bridge.status().authorized, false);
  assert.equal(f.bridge.status().subscribed, false);
  assert.equal(f.outgoing.length, 1);
});

test('a failed application callback is retryable without exposing its exception', async (t) => {
  let attempts = 0;
  const f = await fixture(t, {
    async onMessage() {
      if (++attempts === 1) throw new Error('private application details');
    },
  });
  await f.connect();
  await f.subscribe();
  const { messageId } = await f.bridge.send('test retry');
  const reply = { kind: 'reply', eventId: messageId, text: 'ok' };
  const failed = await f.notify(reply);
  assert.equal(failed.isError, true);
  assert.ok(!JSON.stringify(failed).includes('private application details'));
  assert.equal((await f.notify(reply)).isError, false);
  assert.equal((await f.notify(reply)).isError, false);
  assert.equal(attempts, 2);
});

test('concurrent calls with the same ID share one application callback', async (t) => {
  let attempts = 0;
  const f = await fixture(t, {
    async onMessage() {
      attempts++;
      await delay(40); // Simulate an asynchronous write while the other calls arrive.
    },
  });
  await f.connect();
  await f.subscribe();
  const { messageId } = await f.bridge.send('same message');
  const reply = { kind: 'reply', eventId: messageId, text: 'once' };
  const results = await Promise.all(Array.from({ length: 6 }, () => f.notify(reply)));
  assert.equal(attempts, 1);
  assert.ok(results.every((result) => result.isError === false));
  const receipts = results.map((result) => JSON.parse(result.content[0].text));
  assert.equal(receipts.filter((item) => item.duplicate === false).length, 1);
  assert.equal(receipts.filter((item) => item.duplicate === true).length, 5);
});
