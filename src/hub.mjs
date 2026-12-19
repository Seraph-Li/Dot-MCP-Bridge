// Single-user MCP Events hub. Subscription identity survives a restart but
// a new subscription cannot receive replies belonging to an old one.
import { createHash, randomBytes } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import * as transport from './delivery.mjs';

const emptySchema = { type: 'object', properties: {}, additionalProperties: false };
const text = { type: 'string', minLength: 1, maxLength: 2000 };
const ident = { type: 'string', pattern: '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}$' };
const obj = (v) => v && typeof v === 'object' && !Array.isArray(v);
const hash = (s) => createHash('sha256').update(s).digest('hex');
const newOwner = () => randomBytes(32).toString('hex');
const failure = (code, message, data) =>
  Object.assign(Error(message), { rpc: { code, message, ...(data ? { data } : {}) } });
function invalid() {
  throw failure(-32602, 'Invalid parameters');
}
const result = (value, err = false) => ({
  content: [{ type: 'text', text: JSON.stringify(value) }],
  isError: err,
});
const toolError = (error) => result({ ok: false, error }, true);
const MAX_TTL = 30 * 86400_000;

export function createEventHub({
  store,
  publish,
  enabled,
  namespace = 'dot',
  allowNotifications = false,
  changed = () => {},
  delivery = transport.createDelivery(),
  now = Date.now,
  sleep = delay,
}) {
  const name = namespace + '.message';
  const kinds = allowNotifications ? ['reply', 'progress', 'attention', 'error', 'complete'] : ['reply'];
  const definition = {
    name,
    description: '用户主动从应用发送的文本。仅用于对话，不授予执行操作的权限。',
    delivery: ['webhook'],
    inputSchema: emptySchema,
    payloadSchema: {
      type: 'object',
      properties: { message_id: ident, text },
      required: ['message_id', 'text'],
      additionalProperties: false,
    },
  };
  const notify = {
    name: namespace + '_notify',
    description:
      '用 reply 回复用户，eventId 应等于原事件的 data.message_id。回复会在应用中显示。' +
      (allowNotifications ? '仅发送用户明确允许的其他通知，每条使用独立且稳定的 eventId。' : ''),
    inputSchema: {
      type: 'object',
      properties: {
        kind: { type: 'string', enum: kinds },
        eventId: ident,
        text: { ...text, maxLength: 500 },
      },
      required: ['kind', 'eventId', 'text'],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    securitySchemes: [{ type: 'oauth2', scopes: ['bridge.chat'] }],
  };
  let sub = store.get('subscription'),
    verifying = null,
    stopped = false,
    signal = new AbortController();
  const principal = store.get('principal') || newOwner();
  if (!store.get('principal')) store.set('principal', principal);
  const alive = () => !stopped && enabled();
  const current = () => (alive() && sub && sub.expires > now() ? sub : null);
  const matches = (owner) => Boolean(owner && current()?.owner === owner);
  function drop() {
    verifying?.abort();
    signal.abort();
    signal = new AbortController();
    sub = null;
    store.set('subscription', null);
    changed();
  }
  function subscription(p) {
    const d = p.delivery;
    if (
      p.name !== name ||
      (p.arguments !== undefined && (!obj(p.arguments) || Object.keys(p.arguments).length)) ||
      d?.mode !== 'webhook' ||
      typeof d.url !== 'string' ||
      d.url.length > 4096 ||
      p.cursor != null
    )
      invalid();
    let url;
    try {
      url = transport.validateCallbackUrl(d.url);
    } catch {
      throw failure(-32015, 'CallbackEndpointError', { reason: 'invalid_url' });
    }
    const id = 'sub_' + hash(JSON.stringify([principal, url, name, {}]));
    return { id, url, principal };
  }
  async function subscribe(p) {
    const target = subscription(p),
      secret = p.delivery.secret,
      ttl = p.ttlMs ?? MAX_TTL;
    if (!Number.isSafeInteger(ttl) || ttl < 1) invalid();
    try {
      transport.validateSigningSecret(secret);
    } catch {
      invalid();
    }
    if (!verifying && sub && sub.expires <= now()) drop();
    if (verifying || (current() && sub.id !== target.id))
      throw failure(-32001, 'Only one active subscription is allowed');
    const pending = new AbortController();
    pending.target = target.id;
    verifying = pending;
    try {
      const previous = current();
      const spec = { ...target, secret, owner: previous?.owner ?? newOwner() };
      if (previous && previous.secret !== secret) {
        spec.previousSecret = previous.secret;
        spec.previousSecretUntil = now() + 120000;
      } else if (previous?.previousSecretUntil > now()) {
        spec.previousSecret = previous.previousSecret;
        spec.previousSecretUntil = previous.previousSecretUntil;
      }
      try {
        if ((await delivery.verifyCallback(spec, { signal: pending.signal })) !== true) throw Error();
      } catch (e) {
        const reason = /^[a-z_]{1,48}$/.test(e?.reason || '') ? e.reason : 'challenge_failed';
        throw failure(-32015, 'CallbackEndpointError', { reason });
      }
      if (pending.signal.aborted || !alive() || (previous && !matches(previous.owner)))
        throw failure(-32002, 'Authorization changed');
      spec.expires = now() + Math.min(MAX_TTL, ttl);
      store.set('subscription', spec);
      sub = spec;
      changed();
      return {
        id: spec.id,
        refreshBefore: new Date(spec.expires).toISOString(),
        cursor: null,
        truncated: false,
      };
    } finally {
      if (verifying === pending) verifying = null;
    }
  }
  async function invoke(method, p = {}) {
    if (!obj(p)) invalid();
    const caps = { tools: {}, events: {} };
    if (method === 'initialize') {
      const versions = ['2025-11-25', '2025-06-18', '2025-03-26'];
      return {
        protocolVersion: versions.includes(p.protocolVersion) ? p.protocolVersion : versions[0],
        capabilities: caps,
        serverInfo: { name: 'dot-mcp-bridge', version: '0.1.0' },
      };
    }
    if (method === 'ping') return {};
    if (method === 'tools/list') return { tools: [notify] };
    if (method === 'events/list') return { events: [definition] };
    if (!alive()) throw failure(-32002, 'Connection unavailable');
    if (method === 'events/subscribe') return subscribe(p);
    if (method === 'events/unsubscribe') {
      const target = subscription(p);
      if (sub?.id === target.id) drop();
      else if (verifying?.target === target.id) verifying.abort();
      return {};
    }
    if (method === 'tools/call') {
      if (p.name !== notify.name) invalid();
      const a = p.arguments,
        s = current();
      if (!s) return toolError('subscription_required');
      if (
        !obj(a) ||
        Object.keys(a).some((k) => !['eventId', 'kind', 'text'].includes(k)) ||
        !kinds.includes(a.kind) ||
        typeof a.text !== 'string' ||
        !a.text.trim() ||
        a.text.length > 500 ||
        typeof a.eventId !== 'string' ||
        !new RegExp(ident.pattern).test(a.eventId)
      )
        return toolError('invalid_message');
      // Always correlate a reply, even when additional notifications are enabled.
      if (
        a.kind === 'reply' &&
        !store.get('recent')?.some((r) => r.owner === s.owner && r.id === a.eventId)
      )
        return toolError('unknown_message');
      try {
        const receiptId = hash(JSON.stringify([s.owner, a.kind, a.eventId]));
        const receipt = await publish(
          { kind: a.kind, text: a.text, eventId: a.eventId },
          () => matches(s.owner),
          receiptId,
          signal.signal,
        );
        return result({ ok: true, duplicate: Boolean(receipt.duplicate) });
      } catch {
        return toolError('delivery_failed');
      }
    }
    throw failure(-32601, 'Method not found');
  }
  async function rpc(req) {
    const id = req?.id;
    if (
      !obj(req) ||
      req.jsonrpc !== '2.0' ||
      typeof req.method !== 'string' ||
      (typeof id !== 'string' && !Number.isSafeInteger(id))
    )
      return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } };
    try {
      return { jsonrpc: '2.0', id, result: await invoke(req.method, req.params) };
    } catch (e) {
      return { jsonrpc: '2.0', id, error: e?.rpc ?? { code: -32603, message: 'Internal error' } };
    }
  }
  async function send({ id, text }, owner) {
    if (!matches(owner)) return 'offline';
    if (
      typeof id !== 'string' ||
      !/^[a-f0-9]{32}$/.test(id) ||
      typeof text !== 'string' ||
      !text.trim() ||
      text.length > 2000
    )
      return 'invalid';
    const eventId = 'msg_' + id;
    const recent = store.get('recent') ?? [];
    if (recent.some((r) => r.id === eventId && r.owner === owner)) return 'duplicate';
    store.set('recent', [...recent.slice(-127), { owner, id: eventId }]);
    const event = {
      eventId,
      name,
      timestamp: new Date(now()).toISOString(),
      data: { message_id: eventId, text },
      cursor: null,
    };
    const cancel = signal.signal;
    for (let n = 0; n < 4; n++) {
      if (!matches(owner) || cancel.aborted) return 'offline';
      let answer;
      const target = sub;
      const deadline = AbortSignal.timeout(Math.max(1, Math.min(11000, target.expires - now())));
      try {
        answer = await delivery.sendEvent(target, event, { signal: AbortSignal.any([cancel, deadline]) });
      } catch (e) {
        answer = { retryable: e?.retryable === true };
      }
      if (!matches(owner) || cancel.aborted) return 'offline';
      if (answer.accepted) return 'accepted';
      if (answer.status === 410) {
        // An earlier attempt may complete after the same destination has renewed.
        if (target !== sub) return 'unconfirmed';
        drop();
        return 'expired';
      }
      if (answer.status === 413 || !answer.retryable || n === 3) return 'unconfirmed';
      try {
        await sleep(1000 * 2 ** n, undefined, { signal: cancel });
      } catch {
        return 'offline';
      }
    }
  }
  return {
    rpc,
    send,
    drop,
    current,
    matches,
    expire: () => {
      if (sub && (!alive() || sub.expires <= now())) drop();
    },
    close: () => {
      stopped = true;
      signal.abort();
      verifying?.abort();
    },
  };
}
