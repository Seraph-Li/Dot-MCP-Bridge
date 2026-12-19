import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { Readable } from 'node:stream';
import { createHmac } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import { createDelivery, validateCallbackUrl, validateSigningSecret } from '../src/delivery.mjs';

// No network, configuration or real credentials. Both DNS and HTTPS are injected.
const secret = (bytes = 32, n = 1) => 'whsec_' + Buffer.alloc(bytes, n).toString('base64');
const sub = {
  principal: 'user_1',
  url: 'https://events.example.com:8443/inbox/?token=example',
  id: 'sub_1',
  secret: secret(),
};
const event = {
  eventId: 'evt_1',
  name: 'message.created',
  timestamp: '2026-09-30T12:34:56.123Z',
  data: { text: '例子 🐉\n一条消息' },
  cursor: null,
};
const v4 = { family: 4, address: '93.184.216.34' },
  v6 = { family: 6, address: '2606:4700:4700::1111' };
const echo = ({ body }) => JSON.stringify({ challenge: JSON.parse(body).challenge });
function fixture({ lookup = async () => [v4], reply = echo, timeoutMs = 1000 } = {}) {
  const sent = [],
    resolved = [];
  function request(options, receive) {
    const req = new EventEmitter();
    req.destroy = () => {
      req.destroyed = true;
    };
    req.end = (body) => {
      const post = { body, options, req };
      sent.push(post);
      queueMicrotask(() => {
        if (req.destroyed) return;
        const result = reply(post);
        if (result === undefined) return;
        if (result instanceof Error) {
          req.emit('error', result);
          return;
        }
        const { status = 200, chunks = [] } =
          typeof result === 'string' ? { chunks: [Buffer.from(result)] } : result;
        const res = Readable.from(chunks);
        res.statusCode = status;
        post.res = res;
        receive(res);
      });
    };
    return req;
  }
  const mockLookup = async (...args) => {
    resolved.push(args);
    return lookup(...args);
  };
  return { ...createDelivery({ lookup: mockLookup, request, timeoutMs }), sent, resolved };
}

function assertSigned({ options, body }, keys = [sub.secret]) {
  const h = options.headers,
    time = h['webhook-timestamp'],
    id = h['webhook-id'];
  assert.equal(options.method, 'POST');
  assert.equal(h['Content-Type'], 'application/json');
  assert.equal(h['Content-Length'], body.length);
  assert.equal(h['X-MCP-Subscription-Id'], sub.id);
  assert.match(time, /^\d+$/);
  assert.ok(Math.abs(Number(time) - Date.now() / 1000) < 3);
  const signed = Buffer.concat([Buffer.from(id + '.' + time + '.'), body]);
  const expected = keys.map(
    (key) =>
      'v1,' +
      createHmac('sha256', Buffer.from(key.slice(6), 'base64'))
        .update(signed)
        .digest('base64'),
  );
  assert.equal(h['webhook-signature'], expected.join(' '));
  assert.ok(!JSON.stringify(h).includes(sub.secret));
}

test('bad transport options fail during setup, before any event is queued', () => {
  for (const options of [{ lookup: null }, { request: 1 }]) {
    assert.throws(() => createDelivery(options), { reason: 'invalid_transport', retryable: false });
  }
  for (const timeoutMs of [-1, 0, 1.5, NaN, 10001]) {
    assert.throws(() => createDelivery({ timeoutMs }), { reason: 'invalid_timeout', retryable: false });
  }
});

test('rejects ambiguous callback URLs, private, mapped and special IP literals before DNS', async () => {
  const { sendEvent, verifyCallback, resolved, sent } = fixture();
  for (const url of [
    null,
    '',
    '/callback',
    'http://events.example.com',
    'https://user:pass@events.example.com',
    'https://@events.example.com',
    'https://events.example.com/#',
    'https://events.example.com:0',
    'https://events.example.com\\@localhost',
    'https://events.example.com/a\nb',
    'https://events.example.com/' + 'x'.repeat(8192),
    ...[
      'localhost',
      'foo.localhost.',
      'local',
      'service.local',
      'foo.home.arpa',
      'foo.internal',
      '0',
      '0.1.2.3',
      '10.1.1.1',
      '0177.0.0.1',
      '127.1',
      '0x7f000001',
      '2130706433',
      '100.64.0.1',
      '169.254.169.254',
      '168.63.129.16',
      '172.31.255.255',
      '192.168.1.2',
      '192.0.0.1',
      '192.0.2.10',
      '192.88.99.1',
      '198.18.0.1',
      '198.51.100.1',
      '203.0.113.1',
      '224.0.0.1',
      '255.255.255.255',
      '[::]',
      '[::1]',
      '[::ffff:7f00:1]',
      '[64:ff9b::a00:1]',
      '[fe80::1]',
      '[fc00::1]',
      '[ff00::1]',
      '[2001::1]',
      '[2001:db8::1]',
      '[2002::1]',
      '[3fff::1]',
    ].map((host) => 'https://' + host + '/cb'),
  ]) {
    assert.throws(() => validateCallbackUrl(url), { reason: /^(invalid_url|unsafe_address)$/ });
    await assert.rejects(verifyCallback({ ...sub, url }), { code: -32015 });
    await assert.rejects(sendEvent({ ...sub, url }, event), { reason: /^(invalid_url|unsafe_address)$/ });
  }
  assert.equal(sent.length + resolved.length, 0);
  assert.equal(
    validateCallbackUrl('HTTPS://Events.Example.Com:443/cb?q=a%2Fb'),
    'https://events.example.com/cb?q=a%2Fb',
  );
});

test('the signing key is canonical Base64 with the whsec_ prefix and 24–64 decoded bytes', async () => {
  const { verifyCallback, resolved } = fixture();
  for (const size of [24, 25, 26, 32, 48, 64]) assert.equal(validateSigningSecret(secret(size)), true);
  for (const value of [
    null,
    0,
    'whsec_',
    secret().slice(6),
    secret(23),
    secret(65),
    secret() + '=',
    secret() + '\r',
    secret().replace('AQ', '@!'),
    secret().slice(0, -1),
    'whsec_' + 'A'.repeat(33),
    'whsec_' + 'A'.repeat(33) + 'B==',
  ]) {
    assert.throws(() => validateSigningSecret(value), { reason: 'invalid_secret' });
    await assert.rejects(verifyCallback({ ...sub, secret: value }), {
      code: -32015,
      data: { reason: 'invalid_secret' },
    });
  }
  assert.equal(resolved.length, 0);
});

test('signed challenge is single-use and the cache is scoped to normalized callback URL and principal', async () => {
  const { verifyCallback, sent } = fixture({
    reply: (post) => {
      const body = Buffer.from(echo(post));
      return { status: 201, chunks: [body.subarray(0, 10), body.subarray(10)] };
    },
  });
  assert.equal(await verifyCallback(sub), true);
  assert.equal(await verifyCallback({ ...sub, id: 'sub_other' }), true);
  assert.equal(sent.length, 1);
  await assert.rejects(verifyCallback({ ...sub, secret: 'invalid' }), { code: -32015 });
  await assert.rejects(verifyCallback({ ...sub, principal: '' }), { code: -32015 });
  await verifyCallback({ ...sub, principal: 'user_2' });
  await verifyCallback({ ...sub, url: sub.url + '2' });
  assert.equal(sent.length, 3);
  const ids = new Set(),
    challenges = new Set();
  for (const post of sent) {
    assertSigned(post);
    const data = JSON.parse(post.body),
      id = post.options.headers['webhook-id'];
    assert.match(id, /^msg_verification_/);
    assert.deepEqual(Object.keys(data).sort(), ['challenge', 'type']);
    assert.equal(data.type, 'verification');
    assert.match(data.challenge, /^[a-zA-Z0-9_-]{32,}$/);
    ids.add(id);
    challenges.add(data.challenge);
  }
  assert.equal(ids.size, 3);
  assert.equal(challenges.size, 3);
});

test('another bridge cannot reuse a cached challenge and cancellation overrides a cache hit', async () => {
  const first = fixture(),
    second = fixture({ reply: () => ({ status: 503 }) });
  await first.verifyCallback(sub);
  await assert.rejects(second.verifyCallback(sub), { code: -32015, reason: 'challenge_failed' });
  await assert.rejects(first.verifyCallback(sub, { signal: AbortSignal.abort() }), {
    code: -32015,
    reason: 'cancelled',
  });
  assert.equal(first.sent.length, 1);
  assert.equal(second.sent.length, 1);
});

test('a stale or oversized echo, malformed bytes, redirects and error statuses never activate verification', async () => {
  let lastChallenge;
  const replies = [
    (post) => {
      lastChallenge = echo(post);
      return 'invalid json';
    },
    () => lastChallenge,
    () => JSON.stringify({ challenge: {} }),
    (post) => ({ status: 307, chunks: [Buffer.from(echo(post))] }),
    (post) => ({ status: 503, chunks: [Buffer.from(echo(post))] }),
    (post) => ({ chunks: [Buffer.alloc(8192, 32), Buffer.from(echo(post))] }),
    (post) => ({
      chunks: [
        Buffer.from(echo(post).slice(0, -1) + ',"noise":"'),
        Buffer.from([255]),
        Buffer.from('"}'),
      ],
    }),
  ];
  const { verifyCallback, sent } = fixture({ reply: (post) => (replies.shift() ?? echo)(post) });
  while (replies.length) {
    await assert.rejects(verifyCallback(sub), { code: -32015, data: { reason: 'challenge_failed' } });
    assert.equal(sent.at(-1).req.destroyed, true);
  }
  assert.equal(await verifyCallback(sub), true);
  assert.equal(sent.length, 8);
});

test('every connection checks every address, including on DNS changes after a successful challenge', async () => {
  let answers = [v6, v4];
  const { verifyCallback, sendEvent, sent, resolved } = fixture({ lookup: async () => answers });
  await verifyCallback(sub);
  const options = sent[0].options;
  assert.deepEqual(resolved[0], ['events.example.com', { all: true, verbatim: true }]);
  assert.equal(options.agent, false);
  assert.equal(options.hostname, v4.address);
  assert.equal(options.family, 4);
  assert.equal(options.port, 8443);
  assert.equal(options.path, '/inbox/?token=example');
  assert.equal(options.headers.Host, 'events.example.com:8443');
  assert.equal(options.servername, 'events.example.com');
  assert.equal(options.rejectUnauthorized, true);
  assert.ok(options.maxHeaderSize <= 16384);
  assert.equal(
    options.checkServerIdentity(v4.address, { subjectaltname: 'DNS:events.example.com' }),
    undefined,
  );
  assert.ok(
    options.checkServerIdentity(v4.address, { subjectaltname: 'IP Address:' + v4.address }) instanceof
      Error,
  );
  for (const bad of [
    { family: 4, address: '192.168.0.1' },
    { family: 6, address: '::ffff:a00:1' },
    { family: 6, address: 'fe80::1%7' },
    { family: 4, address: '127.1' },
    { family: 6, address: v4.address },
    null,
  ]) {
    answers = [v4, bad];
    await assert.rejects(sendEvent(sub, event), { reason: 'unsafe_address', retryable: false });
    await assert.rejects(verifyCallback({ ...sub, principal: 'different' }), {
      code: -32015,
      reason: 'unsafe_address',
    });
  }
  answers = [];
  await assert.rejects(sendEvent(sub, event), { reason: 'dns_failed', retryable: true });
  assert.equal(sent.length, 1);
  answers = [v6];
  await sendEvent(sub, event);
  assert.equal(sent[1].options.hostname, v6.address);
  assert.equal(sent[1].options.family, 6);
  assert.equal(sent[1].options.servername, 'events.example.com');
});

test('public IP literals are pinned directly with TLS identity checks and no IP-valued SNI', async () => {
  const { sendEvent, sent, resolved } = fixture();
  await sendEvent({ ...sub, url: 'https://[' + v6.address + ']/cb' }, event);
  await sendEvent({ ...sub, url: 'https://' + v4.address + '/cb' }, event);
  assert.equal(resolved.length, 0);
  for (const [i, ip] of [v6, v4].entries()) {
    const options = sent[i].options;
    assert.equal(options.hostname, ip.address);
    assert.equal(options.servername, '');
    assert.equal(
      options.checkServerIdentity('ignore', { subjectaltname: 'IP Address:' + ip.address }),
      undefined,
    );
  }
});

test('the exact UTF-8 event is signed once per attempt, with both signatures only during rotation', async () => {
  const { sendEvent, sent } = fixture();
  const previousSecret = secret(24, 2);
  for (const window of [60000, 0]) {
    const next = { ...sub, previousSecret, previousSecretUntil: Date.now() + window };
    const result = await sendEvent(next, event);
    assert.deepEqual(result, { accepted: true, status: 200, retryable: false });
    const post = sent.at(-1);
    assert.equal(post.options.headers['webhook-id'], event.eventId);
    assert.deepEqual(post.body, Buffer.from(JSON.stringify(event)));
    assertSigned(post, window ? [sub.secret, previousSecret] : [sub.secret]);
  }
  assert.deepEqual(sent[0].body, sent[1].body);
});

test('invalid envelopes, header injection, oversize data and control messages fail before DNS', async () => {
  const { sendEvent, sent, resolved } = fixture();
  for (const bad of [
    null,
    { ...event, type: 'verification' },
    { ...event, eventId: 'bad\r\nX: header' },
    { ...event, cursor: undefined },
    { ...event, timestamp: '2026-10-01' },
    { ...event, data: [] },
    { ...event, data: 1n },
  ]) {
    await assert.rejects(sendEvent(sub, bad), { reason: 'invalid_event' });
  }
  await assert.rejects(sendEvent({ ...sub, id: 'sub\r\nX: header' }, event), {
    reason: 'invalid_subscription',
  });
  await assert.rejects(sendEvent({ ...sub, name: 'different' }, event), { reason: 'invalid_event' });
  await assert.rejects(sendEvent(sub, { ...event, data: { text: '龙'.repeat(90000) } }), {
    reason: 'payload_too_large',
  });
  assert.equal(resolved.length, 0);
  const exact = structuredClone(event);
  exact.data.text += 'x'.repeat(262144 - Buffer.byteLength(JSON.stringify(exact)));
  assert.equal((await sendEvent(sub, exact)).accepted, true);
  assert.equal(sent[0].body.length, 262144);
  exact.data.text += 'x';
  await assert.rejects(sendEvent(sub, exact), { reason: 'payload_too_large' });
  assert.equal(sent.length, 1);
});

test('only 2xx is accepted, redirects are never followed and 410/413 are permanent', async () => {
  for (const status of [200, 202, 204, 299, 301, 307, 308, 400, 401, 408, 410, 413, 429, 500, 503]) {
    const { sendEvent, sent } = fixture({ reply: () => ({ status }) });
    assert.deepEqual(await sendEvent(sub, event), {
      accepted: status < 300,
      status,
      retryable: [408, 429, 500, 503].includes(status),
    });
    assert.equal(sent.length, 1);
    assert.equal(sent[0].res.destroyed, true);
  }
});

test('the same deadline bounds DNS and the request, and late DNS results cannot start a POST', async () => {
  let finish;
  const dns = fixture({
    timeoutMs: 25,
    lookup: () =>
      new Promise((resolve) => {
        finish = resolve;
      }),
  });
  await assert.rejects(dns.verifyCallback(sub), {
    code: -32015,
    data: { reason: 'timeout' },
    retryable: true,
  });
  finish([v4]);
  await delay(5);
  assert.equal(dns.sent.length, 0);
  const request = fixture({ timeoutMs: 25, reply: () => undefined });
  await assert.rejects(request.sendEvent(sub, event), { reason: 'timeout', retryable: true });
  assert.equal(request.sent[0].req.destroyed, true);
});

test('cancelling a pending lookup prevents both the POST and verification cache updates', async () => {
  let resolveDns;
  const controller = new AbortController();
  const client = fixture({
    lookup: () =>
      resolveDns
        ? [v4]
        : new Promise((resolve) => {
            resolveDns = resolve;
          }),
  });
  const result = client.verifyCallback(sub, { signal: controller.signal });
  controller.abort();
  await assert.rejects(result, { code: -32015, reason: 'cancelled' });
  resolveDns([v4]);
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(client.sent.length, 0);
  assert.equal(await client.verifyCallback(sub), true);
  assert.equal(client.sent.length, 1);
});

test('revocation cancels pending work and errors never include the upstream reason or callback details', async () => {
  const controller = new AbortController(),
    { signal } = controller;
  const aborting = fixture({ reply: () => controller.abort(Error(sub.secret)) });
  await assert.rejects(aborting.sendEvent(sub, event, { signal }), {
    reason: 'cancelled',
    retryable: false,
  });
  await assert.rejects(aborting.verifyCallback(sub, { signal }), { code: -32015, reason: 'cancelled' });
  assert.equal(aborting.sent.length, 1);
  assert.equal(aborting.sent[0].req.destroyed, true);
  const secretError = Error(sub.url + ' ' + sub.secret + ' ' + event.data.text);
  for (const options of [
    {
      lookup: async () => {
        throw secretError;
      },
    },
    { reply: () => secretError },
    { reply: () => Object.assign(secretError, { code: 'ERR_TLS_CERT_ALTNAME_INVALID' }) },
  ]) {
    const { verifyCallback } = fixture(options);
    await assert.rejects(verifyCallback(sub), (error) => {
      assert.equal(error.code, -32015);
      const text = error.stack + JSON.stringify(error);
      for (const value of [sub.url, sub.secret, event.data.text, 'token=example'])
        assert.ok(!text.includes(value));
      return true;
    });
  }
});
