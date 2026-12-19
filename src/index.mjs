import { randomBytes } from 'node:crypto';
import { createDotAuth } from './oauth.mjs';
import { createEventHub } from './hub.mjs';
import { createHttpServer } from './http.mjs';
import { lockProfile, openEventVault } from './vault.mjs';

// The host provides a callback instead of a platform-specific inbox. Persist
// subscription-scoped receipts only after acceptance. Share concurrent work.
function receiver(store, onMessage) {
  const pending = new Map();
  return async function publish(message, allowed, id, signal) {
    if (!allowed()) throw Error('Delivery cancelled');
    if (store.get('receipts')?.includes(id)) return { duplicate: true };
    if (pending.has(id)) {
      await pending.get(id);
      return { duplicate: true };
    }
    const task = Promise.resolve().then(async () => {
      if (!allowed()) throw Error('Delivery cancelled');
      await onMessage(message, { signal });
      if (!allowed()) throw Error('Delivery cancelled');
      const receipts = store.get('receipts') ?? [];
      store.set('receipts', [...receipts.slice(-255), id]);
    });
    pending.set(id, task);
    try {
      await task;
      return { duplicate: false };
    } finally {
      pending.delete(id);
    }
  };
}

/** Start a loopback MCP server for one owner and one active subscription. */
export async function startBridge({
  origin,
  dir,
  key,
  port = 0,
  namespace = 'dot',
  allowNotifications = false,
  onMessage,
  delivery,
}) {
  const parsed = new URL(origin);
  if (
    parsed.protocol !== 'https:' ||
    parsed.origin !== origin ||
    parsed.port ||
    parsed.username ||
    parsed.password
  )
    throw Error('Expected an HTTPS origin without path or port');
  if (typeof namespace !== 'string' || !/^[a-z][a-z0-9_]{0,31}$/.test(namespace))
    throw Error('Invalid namespace');
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw Error('Invalid port');
  if (typeof onMessage !== 'function' || typeof allowNotifications !== 'boolean')
    throw Error('Invalid message handler or notification setting');
  if (!Buffer.isBuffer(key) || key.length !== 32) throw Error('Expected a 32-byte key');
  const unlock = lockProfile(dir);
  const secret = Buffer.from(key);
  let closed = false,
    closing,
    revoking;
  try {
    const store = openEventVault(dir, secret, origin, namespace);
    const consentCode = randomBytes(8).toString('hex').toUpperCase();
    const auth = createDotAuth({
      origin,
      consentCode,
      registrationKey: secret,
      load: () => store.get('auth'),
      save: (grant) => store.set('auth', grant),
      onRevoke: () => hub.drop(),
    });
    const hub = createEventHub({
      store,
      namespace,
      allowNotifications,
      delivery,
      enabled: () => !closed && auth.active(),
      publish: receiver(store, onMessage),
    });
    hub.expire();
    const server = createHttpServer({ origin, hub, auth, enabled: () => !closed });
    const actualPort = await server.listen(port);

    function status() {
      const sub = hub.current();
      return {
        authorized: !closed && auth.active(),
        subscribed: Boolean(sub),
        expiresAt: sub ? new Date(sub.expires).toISOString() : null,
        closed,
      };
    }

    async function send(text) {
      if (typeof text !== 'string' || !text.trim() || text.length > 2000)
        return { status: 'invalid', messageId: null };
      const sub = hub.current();
      if (!sub) return { status: 'offline', messageId: null };
      const id = randomBytes(16).toString('hex');
      const status = await hub.send({ id, text }, sub.owner);
      return { status, messageId: 'msg_' + id };
    }

    function close({ revoke = false } = {}) {
      if (typeof revoke !== 'boolean') throw Error('Invalid revoke setting');
      if (closing) {
        if (revoke && !revoking)
          return Promise.reject(
            Error('Already closed without revocation. Reopen the profile to revoke.'),
          );
        return closing;
      }
      revoking = revoke;
      closed = true;
      closing = Promise.resolve().then(async () => {
        hub.close();
        try {
          await server.close();
          if (revoke) store.clear();
        } finally {
          secret.fill(0);
          unlock();
        }
      });
      return closing;
    }

    const bridge = {
      port: actualPort,
      endpoint: origin + '/mcp',
      eventName: namespace + '.message',
      toolName: namespace + '_notify',
      status,
      send,
      close,
    };
    // Keep one-time codes out of JSON and normal object inspection.
    Object.defineProperty(bridge, 'consentCode', { get: () => (closed ? '' : consentCode) });
    return Object.freeze(bridge);
  } catch (error) {
    secret.fill(0);
    unlock();
    throw error;
  }
}
