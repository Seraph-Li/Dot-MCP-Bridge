import assert from 'node:assert/strict';
import test from 'node:test';
import { createEventHub } from '../src/hub.mjs';

// All state, delivery, app publication, elapsed time and backoff stay in memory.
const start = Date.parse('2026-10-01T12:00:00Z'),
  maxTTL = 30 * 86400000;
const eventName = 'dot.message',
  url = 'https://events.example.com/inbox/1';
const signingKey = (n) => 'whsec_' + Buffer.alloc(32, n).toString('base64');
const destination = { mode: 'webhook', url, secret: signingKey(1) };
const params = { name: eventName, arguments: {}, delivery: destination, cursor: null };
const message = { id: 'a'.repeat(32), text: '来自应用的一条消息 🐉' };
const reply = { kind: 'reply', eventId: 'msg_' + message.id, text: '收到了' };
const ok = { status: 202, accepted: true, retryable: false };
const transient = { status: 503, accepted: false, retryable: true };
function gate() {
  let release;
  const wait = new Promise((resolve) => {
    release = resolve;
  });
  return { wait, release };
}
function fixture(store = new Map(), time = start) {
  const f = {
    store,
    time,
    enabled: true,
    changes: 0,
    checks: [],
    attempts: [],
    waits: [],
    published: [],
    verify: async () => true,
    deliver: async () => ok,
    beforePublish: async () => {},
    pause: async () => {},
  };
  const receipts = new Set();
  f.hub = createEventHub({
    store,
    allowNotifications: true,
    now: () => f.time,
    enabled: () => f.enabled,
    changed: () => f.changes++,
    delivery: {
      async verifyCallback(sub, { signal }) {
        f.checks.push({ sub: structuredClone(sub), signal });
        return f.verify(sub, signal);
      },
      async sendEvent(sub, event, { signal }) {
        f.attempts.push({ sub: structuredClone(sub), event: structuredClone(event), signal });
        return f.deliver(sub, event, signal);
      },
    },
    async sleep(ms, _, { signal }) {
      f.waits.push(ms);
      await f.pause(signal);
      if (signal.aborted) throw Error('cancelled');
      f.time += ms;
    },
    async publish(data, permitted, receiptId) {
      await f.beforePublish();
      if (!permitted()) throw Error('cancelled');
      if (receipts.has(receiptId)) return { duplicate: true };
      receipts.add(receiptId);
      f.published.push(data);
      return { duplicate: false };
    },
  });
  let id = 0;
  f.rpc = (method, body) => f.hub.rpc({ jsonrpc: '2.0', id: ++id, method, params: body });
  f.subscribe = (overrides = {}) => f.rpc('events/subscribe', { ...params, ...overrides });
  f.stop = (target = url) =>
    f.rpc('events/unsubscribe', {
      name: eventName,
      arguments: {},
      delivery: { mode: 'webhook', url: target },
    });
  f.send = (data = message, owner = f.hub.current()?.owner) => f.hub.send(data, owner);
  f.notify = async (args) => {
    const { result } = await f.rpc('tools/call', { name: 'dot_notify', arguments: args });
    const output = JSON.parse(result.content[0].text);
    assert.equal(result.isError, !output.ok);
    return output;
  };
  return f;
}

test('discovery advertises only the app event and scoped notification tool', async () => {
  const f = fixture();
  const init = await f.rpc('initialize', { protocolVersion: '2025-03-26' });
  assert.equal(init.result.protocolVersion, '2025-03-26');
  assert.deepEqual(init.result.capabilities, { tools: {}, events: {} });
  assert.deepEqual((await f.rpc('ping')).result, {});
  const { events } = (await f.rpc('events/list')).result;
  assert.deepEqual(
    events.map((e) => e.name),
    [eventName],
  );
  assert.deepEqual(events[0].delivery, ['webhook']);
  assert.deepEqual(events[0].payloadSchema.required, ['message_id', 'text']);
  assert.equal(events[0].payloadSchema.additionalProperties, false);
  const { tools } = (await f.rpc('tools/list')).result;
  assert.deepEqual(
    tools.map((t) => t.name),
    ['dot_notify'],
  );
  assert.deepEqual(tools[0].securitySchemes, [{ type: 'oauth2', scopes: ['bridge.chat'] }]);
  assert.equal((await f.rpc('unknown')).error.code, -32601);
  assert.equal((await f.hub.rpc({ id: {}, method: 'ping', jsonrpc: '2.0' })).error.code, -32600);
  assert.equal((await f.rpc('events/subscribe', null)).error.code, -32602);
  assert.equal((await f.notify(reply)).error, 'subscription_required');
  assert.equal(f.checks.length + f.attempts.length + f.published.length, 0);
});

test('invalid filters, malformed delivery fields and disabled access never reach verification', async () => {
  const f = fixture();
  for (const args of [
    { name: 'other' },
    { arguments: { other: 1 } },
    { arguments: [] },
    { cursor: 'not-supported' },
    { delivery: null },
    { delivery: { ...destination, mode: 'polling' } },
    { delivery: { ...destination, secret: 'bad' } },
    { ttlMs: 0 },
    { ttlMs: -1 },
    { ttlMs: 1.5 },
    { ttlMs: '1' },
    { ttlMs: Number.MAX_SAFE_INTEGER + 1 },
  ])
    assert.equal((await f.subscribe(args)).error.code, -32602);
  for (const invalid of [
    'http://events.example.com',
    'https://127.0.0.1/cb',
    'https://name:pass@events.example.com',
  ]) {
    const { error } = await f.subscribe({ delivery: { ...destination, url: invalid } });
    assert.equal(error.code, -32015);
    assert.equal(error.data.reason, 'invalid_url');
  }
  f.enabled = false;
  assert.equal((await f.subscribe()).error.code, -32002);
  assert.equal(f.checks.length, 0);
  assert.equal(f.hub.current(), null);
});

test('a verified lease survives restart, uses a stable identity and never exposes its owner or secret', async () => {
  const f = fixture();
  const { result } = await f.subscribe();
  const sub = f.hub.current();
  assert.match(result.id, /^sub_[a-f0-9]{64}$/);
  assert.deepEqual(result, {
    id: sub.id,
    refreshBefore: new Date(start + maxTTL).toISOString(),
    cursor: null,
    truncated: false,
  });
  assert.equal(sub.principal, f.store.get('principal'));
  assert.equal(f.checks[0].sub.owner, sub.owner);
  assert.equal(f.changes, 1);
  assert.equal(await f.send(), 'accepted');
  f.hub.close();
  assert.equal(f.hub.current(), null);
  assert.equal(await f.send(message, sub.owner), 'offline');
  const restarted = fixture(f.store, start + 1000);
  assert.ok(restarted.hub.matches(sub.owner));
  assert.equal(await restarted.send(), 'duplicate');
  assert.equal(restarted.attempts.length, 0);
  const grant = await restarted.subscribe({
    delivery: { ...destination, url: 'https://EVENTS.EXAMPLE.COM:443/inbox/1' },
    ttlMs: null,
  });
  assert.equal(grant.result.id, result.id);
  assert.equal(Date.parse(grant.result.refreshBefore), restarted.time + maxTTL);
  assert.equal(restarted.hub.current().owner, sub.owner);
  assert.notEqual((await fixture().subscribe()).result.id, sub.id);
  assert.equal(JSON.stringify([...f.store]).includes(message.text), false);
});

test('renewal preserves ownership and bounds both TTL and the old signing key window', async () => {
  const f = fixture();
  const first = await f.subscribe({ ttlMs: 5000 });
  assert.equal(Date.parse(first.result.refreshBefore), start + 5000);
  const owner = f.hub.current().owner;
  f.time += 4000;
  const newKey = { ...destination, secret: signingKey(2) };
  const rotated = await f.subscribe({ delivery: newKey, ttlMs: maxTTL * 2 });
  assert.equal(rotated.result.id, first.result.id);
  const sub = f.hub.current();
  assert.equal(sub.owner, owner);
  assert.equal(sub.expires, f.time + maxTTL);
  assert.equal(sub.secret, newKey.secret);
  assert.equal(sub.previousSecret, destination.secret);
  assert.equal(sub.previousSecretUntil, f.time + 120000);
  f.time += 60000;
  await f.subscribe({ delivery: newKey });
  assert.equal(f.hub.current().previousSecretUntil, sub.previousSecretUntil);
  f.time += 60000;
  await f.subscribe({ delivery: newKey });
  assert.equal(f.hub.current().previousSecret, undefined);
  assert.equal(f.hub.current().previousSecretUntil, undefined);
});

test('failed challenges cannot install a lease or replace a previously verified key', async () => {
  const f = fixture();
  f.verify = async () => false;
  assert.equal((await f.subscribe()).error.data.reason, 'challenge_failed');
  assert.equal(f.hub.current(), null);
  assert.equal(f.changes, 0);
  f.verify = async () => true;
  await f.subscribe();
  const before = structuredClone(f.hub.current());
  for (const reason of ['timeout', destination.secret, url]) {
    f.verify = async () => {
      throw Object.assign(Error(destination.secret), { reason });
    };
    const response = await f.subscribe({ delivery: { ...destination, secret: signingKey(2) } });
    assert.deepEqual(response.error, {
      code: -32015,
      message: 'CallbackEndpointError',
      data: { reason: reason === 'timeout' ? 'timeout' : 'challenge_failed' },
    });
    assert.deepEqual(f.hub.current(), before);
    assert.deepEqual(f.store.get('subscription'), before);
  }
});

test('one pending challenge excludes concurrent refreshes and other destinations until cancellation settles', async () => {
  const f = fixture(),
    challenge = gate(),
    other = { ...destination, url: url + '-other' };
  f.verify = () => challenge.wait;
  const first = f.subscribe();
  const contenders = await Promise.all(
    Array.from({ length: 12 }, (_, i) => f.subscribe({ delivery: i % 2 ? destination : other })),
  );
  assert.ok(contenders.every((answer) => answer.error.code === -32001));
  assert.equal(f.checks.length, 1);
  assert.equal(f.hub.current(), null);
  await f.stop(other.url);
  assert.equal(f.checks[0].signal.aborted, false);
  await f.stop();
  assert.equal(f.checks[0].signal.aborted, true);
  challenge.release(true); // Simulate a late success even though the transport was cancelled.
  assert.equal((await first).error.code, -32002);
  assert.equal(f.hub.current(), null);
  f.verify = async () => true;
  assert.ok((await f.subscribe({ delivery: other })).result);
  assert.equal((await f.subscribe()).error.code, -32001);
  await f.stop();
  assert.equal(f.hub.current().url, other.url);
  assert.deepEqual((await f.stop(other.url)).result, {});
  assert.deepEqual((await f.stop(other.url)).result, {});
  assert.equal(f.hub.current(), null);
});

test('a new challenge after expiry cannot be cancelled by cleanup of the previous lease', async () => {
  const f = fixture();
  await f.subscribe({ ttlMs: 1000 });
  const old = f.hub.current();
  f.time += 1000;
  assert.equal(f.hub.current(), null);
  assert.equal(await f.send(message, old.owner), 'offline');
  assert.equal((await f.notify(reply)).error, 'subscription_required');
  const challenge = gate();
  f.verify = () => challenge.wait;
  const renewed = f.subscribe();
  f.hub.expire();
  assert.equal(f.checks.at(-1).signal.aborted, false);
  challenge.release(true);
  assert.equal((await renewed).result.id, old.id);
  assert.notEqual(f.hub.current().owner, old.owner);
  f.time += maxTTL;
  f.hub.expire();
  assert.equal(f.store.get('subscription'), null);
});

test('a revoked, closed, disabled or expired lease cannot be revived by an in-flight renewal', async () => {
  for (const action of ['revoke', 'close', 'disable', 'expire']) {
    const f = fixture(),
      challenge = gate();
    await f.subscribe({ ttlMs: 1000 });
    const old = f.hub.current();
    f.verify = () => challenge.wait;
    const renewing = f.subscribe({ delivery: { ...destination, secret: signingKey(2) } });
    if (action === 'revoke') await f.stop();
    if (action === 'close') f.hub.close();
    if (action === 'disable') f.enabled = false;
    if (action === 'expire') f.time += 1000;
    challenge.release(true);
    assert.equal((await renewing).error.code, -32002);
    assert.equal(f.hub.current(), null);
    assert.notEqual(f.store.get('subscription')?.secret, signingKey(2));
    assert.equal(await f.send(message, old.owner), 'offline');
  }
});

test('app messages are delivered once, are correlated to replies, and cannot cross subscriptions', async () => {
  const f = fixture();
  await f.subscribe();
  const old = f.hub.current();
  assert.equal(await f.send(message, 'wrong-owner'), 'offline');
  for (const bad of [
    { id: 'a' },
    { text: '' },
    { text: '   ' },
    { text: 1 },
    { text: 'A'.repeat(2001) },
  ]) {
    assert.equal(await f.send({ ...message, ...bad }), 'invalid');
  }
  assert.equal((await f.notify(reply)).error, 'unknown_message');
  const responses = await Promise.all(Array.from({ length: 12 }, () => f.send()));
  assert.equal(responses.filter((r) => r === 'accepted').length, 1);
  assert.equal(responses.filter((r) => r === 'duplicate').length, 11);
  assert.equal(f.attempts.length, 1);
  assert.deepEqual(f.attempts[0].event, {
    eventId: reply.eventId,
    name: eventName,
    timestamp: new Date(start).toISOString(),
    data: { message_id: reply.eventId, text: message.text },
    cursor: null,
  });
  assert.deepEqual(await f.notify(reply), { ok: true, duplicate: false });
  assert.deepEqual(await f.notify(reply), { ok: true, duplicate: true });
  for (const kind of ['progress', 'attention', 'complete', 'error']) {
    assert.equal((await f.notify({ ...reply, kind, eventId: 'step1' })).duplicate, false);
  }
  assert.equal(f.published.length, 5);
  for (const bad of [
    { kind: 'other' },
    { eventId: 'bad id' },
    { text: 'x'.repeat(501) },
    { text: '  ' },
    { path: 'elsewhere' },
  ]) {
    assert.equal((await f.notify({ ...reply, ...bad })).error, 'invalid_message');
  }
  await f.stop();
  await f.subscribe();
  assert.equal(await f.send(message, old.owner), 'offline');
  assert.equal((await f.notify(reply)).error, 'unknown_message');
  assert.equal(await f.send(), 'accepted');
  assert.equal((await f.notify(reply)).duplicate, false);
  assert.equal(f.published.at(-1).eventId, reply.eventId);
  assert.equal(f.published.length, 6);
});

test('the receipt window is bounded and contains no transcripts', async () => {
  const f = fixture();
  await f.subscribe();
  const data = (i) => ({ id: i.toString(16).padStart(32, '0'), text: 'app-private-text-' + i });
  for (let i = 0; i < 132; i++) assert.equal(await f.send(data(i)), 'accepted');
  const recent = f.store.get('recent');
  assert.equal(recent.length, 128);
  assert.equal(recent[0].id, 'msg_' + data(4).id);
  assert.equal(JSON.stringify(recent).includes('app-private-text'), false);
  assert.equal(await f.send(data(131)), 'duplicate');
});

test('revocation cancels outstanding HTTP and prevents a queued reply from reaching the app', async () => {
  const f = fixture(),
    network = gate(),
    publication = gate();
  await f.subscribe();
  f.deliver = () => network.wait;
  f.beforePublish = () => publication.wait;
  const outbound = f.send(),
    inbound = f.notify({ ...reply, kind: 'progress' });
  await f.stop();
  assert.equal(f.attempts[0].signal.aborted, true);
  network.release(ok);
  publication.release();
  assert.equal(await outbound, 'offline');
  assert.equal((await inbound).error, 'delivery_failed');
  assert.equal(f.published.length, 0);
  assert.equal(f.waits.length, 0);
});

test('retryable HTTP and network failures back off, reuse the event and pick up a rotated key', async () => {
  const f = fixture();
  await f.subscribe();
  f.deliver = async () => {
    switch (f.attempts.length) {
      case 1:
        return { status: 429, retryable: true };
      case 2:
        throw Object.assign(Error('timeout'), { retryable: true });
      case 3:
        return transient;
      default:
        return ok;
    }
  };
  f.pause = async () => {
    if (f.waits.length === 1) await f.subscribe({ delivery: { ...destination, secret: signingKey(2) } });
  };
  assert.equal(await f.send(), 'accepted');
  assert.deepEqual(f.waits, [1000, 2000, 4000]);
  assert.equal(f.attempts.length, 4);
  assert.equal(f.attempts[0].sub.secret, signingKey(1));
  assert.equal(f.attempts[1].sub.secret, signingKey(2));
  for (const attempt of f.attempts) assert.deepEqual(attempt.event, f.attempts[0].event);
});

test('attempts are bounded, 410 drops the lease, and permanent failures never retry', async () => {
  for (const [response, result, count] of [
    [transient, 'unconfirmed', 4],
    [{ status: 410, retryable: true }, 'expired', 1],
    [{ status: 413, retryable: true }, 'unconfirmed', 1],
    [{ status: 400, retryable: false }, 'unconfirmed', 1],
    [Error(destination.secret), 'unconfirmed', 1],
  ]) {
    const f = fixture();
    await f.subscribe();
    f.deliver = async () => {
      if (response instanceof Error) throw response;
      return response;
    };
    assert.equal(await f.send(), result);
    assert.equal(f.attempts.length, count);
    assert.equal(f.waits.length, count - 1);
    assert.equal(f.hub.current() === null, result === 'expired');
  }
});

test('a late 410 cannot cancel a renewed subscription', async () => {
  const f = fixture(),
    late = gate();
  await f.subscribe();
  f.deliver = () => late.wait;
  const sent = f.send();
  await f.subscribe({ delivery: { ...destination, secret: signingKey(2) } });
  late.release({ status: 410, accepted: false });
  assert.equal(await sent, 'unconfirmed');
  assert.equal(f.hub.current().secret, signingKey(2));
});

test('expiry or withdrawal during backoff prevents the next attempt', async () => {
  for (const action of ['expire', 'withdraw', 'close']) {
    const f = fixture();
    await f.subscribe({ ttlMs: 1000 });
    f.deliver = async () => transient;
    let pauseSignal;
    f.pause = async (signal) => {
      pauseSignal = signal;
      if (action === 'withdraw') await f.stop();
      if (action === 'close') f.hub.close();
    };
    assert.equal(await f.send(), 'offline');
    assert.equal(pauseSignal.aborted, action !== 'expire');
    assert.deepEqual(f.waits, [1000]);
    assert.equal(f.attempts.length, 1);
  }
});
