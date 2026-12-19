// https://developers.openai.com/plugins/build/mcp-events
// Callers own authentication, filtering, subscription lifetime and retry scheduling.
import { createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { lookup as resolveHost } from 'node:dns/promises';
import { request as httpsRequest } from 'node:https';
import { BlockList, isIP } from 'node:net';
import { checkServerIdentity } from 'node:tls';

const MAX_BODY = 256 * 1024,
  MAX_ECHO = 8192,
  CACHE_MS = 5 * 60 * 1000,
  CACHE_SIZE = 128;
const digest = (value) => createHash('sha256').update(value).digest();
const validId = (id) => typeof id === 'string' && /^[\x21-\x7e]{1,256}$/.test(id);
const transient = (status) => [408, 425, 429].includes(status) || (status >= 500 && status < 600);

// Do not pass through upstream messages, stacks, addresses, URL tokens or response bodies.
class DeliveryError extends Error {
  constructor(reason, retryable = false) {
    super(reason);
    this.reason = reason;
    this.retryable = retryable;
  }
}
const safeError = (err) =>
  err instanceof DeliveryError ? err : new DeliveryError('connection_failed', true);

const excluded = new BlockList(),
  globalV6 = new BlockList();
globalV6.addSubnet('2000::', 3, 'ipv6');
for (const range of [
  '0.0.0.0/8',
  '10.0.0.0/8',
  '100.64.0.0/10',
  '127.0.0.0/8',
  '169.254.0.0/16',
  '172.16.0.0/12',
  '192.0.0.0/24',
  '192.0.2.0/24',
  '192.88.99.0/24',
  '192.168.0.0/16',
  '198.18.0.0/15',
  '198.51.100.0/24',
  '203.0.113.0/24',
  '224.0.0.0/3',
  '2001::/23',
  '2001:db8::/32',
  '2002::/16',
  '3fff::/20',
]) {
  const [address, prefix] = range.split('/');
  excluded.addSubnet(address, Number(prefix), isIP(address) === 6 ? 'ipv6' : 'ipv4');
}
excluded.addAddress('168.63.129.16'); // Azure platform virtual address.

function checkAddress(address, family) {
  if (
    typeof address !== 'string' ||
    address.includes('%') ||
    !family ||
    isIP(address) !== family ||
    (family === 6 && !globalV6.check(address, 'ipv6')) ||
    excluded.check(address, family === 6 ? 'ipv6' : 'ipv4')
  )
    throw new DeliveryError('unsafe_address');
}
const hostOf = (url) => url.hostname.replace(/^\[|\]$/g, '');

// Syntactic checks are safe to use when identifying an unsubscribe request.
// A successful result never substitutes for checking DNS immediately before a POST.
export function validateCallbackUrl(value) {
  const authority =
    typeof value === 'string' && value.length <= 8192 && /^https:\/\/([^/?#]+)/i.exec(value);
  if (!authority || authority[1].includes('@') || /[\s\\#\x00-\x1f\x7f]/u.test(value))
    throw new DeliveryError('invalid_url');
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new DeliveryError('invalid_url');
  }
  if (
    url.protocol !== 'https:' ||
    url.username ||
    url.password ||
    url.port === '0' ||
    url.href.length > 8192
  )
    throw new DeliveryError('invalid_url');
  const host = hostOf(url),
    family = isIP(host);
  if (family) checkAddress(host, family);
  else {
    const name = host.replace(/\.$/, '');
    if (
      name.length > 253 ||
      !name.includes('.') ||
      name.split('.').some((label) => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label)) ||
      /(?:^|\.)(?:localhost|local|lan|internal|home\.arpa|onion)$/i.test(name)
    )
      throw new DeliveryError('unsafe_address');
  }
  return url.href;
}

export function validateSigningSecret(secret) {
  if (typeof secret !== 'string' || !/^whsec_[a-zA-Z0-9+/]{32,86}={0,2}$/.test(secret))
    throw new DeliveryError('invalid_secret');
  const encoded = secret.slice(6),
    key = Buffer.from(encoded, 'base64');
  try {
    if (key.length < 24 || key.length > 64 || key.toString('base64') !== encoded)
      throw new DeliveryError('invalid_secret');
    return true;
  } finally {
    key.fill(0);
  }
}

function subscription(input) {
  const { id, url, secret, previousSecret, previousSecretUntil } = input ?? {};
  if (!validId(id)) throw new DeliveryError('invalid_subscription');
  validateSigningSecret(secret);
  if (previousSecret != null) {
    if (!Number.isSafeInteger(previousSecretUntil)) throw new DeliveryError('invalid_subscription');
    if (previousSecretUntil > Date.now()) validateSigningSecret(previousSecret);
  }
  return { id, url: new URL(validateCallbackUrl(url)), secret, previousSecret, previousSecretUntil };
}

function sign(secret, id, time, body) {
  const key = Buffer.from(secret.slice(6), 'base64');
  try {
    return (
      'v1,' +
      createHmac('sha256', key)
        .update(id + '.' + time + '.')
        .update(body)
        .digest('base64')
    );
  } finally {
    key.fill(0);
  }
}
function headers(sub, id, body) {
  const now = Date.now(),
    time = String(Math.floor(now / 1000));
  const signatures = [sign(sub.secret, id, time, body)];
  if (sub.previousSecret && sub.previousSecret !== sub.secret && sub.previousSecretUntil > now)
    signatures.push(sign(sub.previousSecret, id, time, body));
  return {
    'Content-Type': 'application/json',
    'Content-Length': body.length,
    Host: sub.url.host,
    'webhook-id': id,
    'webhook-timestamp': time,
    'webhook-signature': signatures.join(' '),
    'X-MCP-Subscription-Id': sub.id,
  };
}
function encodeEvent(event, name) {
  let body;
  try {
    body = Buffer.from(JSON.stringify(event));
  } catch {
    throw new DeliveryError('invalid_event');
  }
  if (body.length > MAX_BODY) throw new DeliveryError('payload_too_large');
  // Check the actual serialized envelope, including the id covered by the signature.
  const value = JSON.parse(body);
  if (
    !validId(value?.eventId) ||
    typeof value.name !== 'string' ||
    !value.name.trim() ||
    (name !== undefined && value.name !== name) ||
    typeof value.timestamp !== 'string' ||
    !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/.test(value.timestamp) ||
    !Number.isFinite(Date.parse(value.timestamp)) ||
    value.cursor !== null ||
    Object.keys(value).length !== 5 ||
    !value.data ||
    typeof value.data !== 'object' ||
    Array.isArray(value.data)
  )
    throw new DeliveryError('invalid_event');
  return { body, id: value.eventId };
}

async function resolvePublic(host, lookup) {
  const family = isIP(host);
  if (family) return { address: host, family }; // Already checked by validateCallbackUrl.
  let answers;
  try {
    answers = await lookup(host, { all: true, verbatim: true });
  } catch {
    throw new DeliveryError('dns_failed', true);
  }
  if (!Array.isArray(answers) || !answers.length) throw new DeliveryError('dns_failed', true);
  for (const result of answers) checkAddress(result?.address, result?.family);
  return answers.find((result) => result.family === 4) ?? answers[0];
}

// A single deadline covers DNS, TCP/TLS and the echo body. Resolving DNS after
// cancellation must never start a request. No redirects, proxy or pooled sockets.
function post(transport, sub, { id, body, challenge }, signal) {
  return new Promise((resolve, reject) => {
    let req,
      res,
      settled = false;
    const timer = setTimeout(() => finish(new DeliveryError('timeout', true)), transport.timeoutMs);
    const cancel = () => finish(new DeliveryError('cancelled'));
    function finish(error, result) {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener('abort', cancel);
      res?.destroy();
      req?.destroy();
      if (error) reject(safeError(error));
      else resolve(result);
    }
    function failed(error) {
      const tls = /^(?:CERT_|DEPTH_ZERO_|SELF_SIGNED_|UNABLE_TO_|ERR_TLS_|ERR_SSL_)/.test(error?.code);
      finish(new DeliveryError(tls ? 'tls_failed' : 'connection_failed', !tls));
    }
    function receive(response) {
      if (settled) {
        response.destroy();
        return;
      }
      res = response;
      res.on('error', failed);
      res.once('aborted', failed);
      const status = res.statusCode;
      if (!Number.isInteger(status) || status < 200 || status > 599) return failed();
      const accepted = status < 300,
        retryable = transient(status);
      // Ordinary delivery is acknowledged by headers alone. Never buffer a reply.
      if (!challenge) return finish(null, { accepted, status, retryable });
      if (!accepted) return finish(new DeliveryError('challenge_failed', retryable));
      const chunks = [];
      let size = 0;
      res.on('data', (chunk) => {
        if (settled) return;
        size += chunk.length;
        if (size > MAX_ECHO) return finish(new DeliveryError('challenge_failed'));
        chunks.push(chunk);
      });
      res.once('end', () => {
        if (settled) return;
        try {
          const echo = JSON.parse(
            new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)),
          );
          if (
            typeof echo?.challenge === 'string' &&
            timingSafeEqual(digest(echo.challenge), digest(challenge))
          )
            return finish(null, true);
        } catch {
          /* malformed echo */
        }
        finish(new DeliveryError('challenge_failed'));
      });
    }
    async function start() {
      const { url } = sub,
        host = hostOf(url);
      const { address, family } = await resolvePublic(host, transport.lookup);
      if (settled) return;
      // Connect to the checked IP directly. The Host header, SNI and certificate
      // check all remain bound to the callback identity supplied at subscription.
      req = transport.request(
        {
          method: 'POST',
          protocol: 'https:',
          hostname: address,
          family,
          port: Number(url.port || 443),
          path: url.pathname + url.search,
          headers: headers(sub, id, body),
          agent: false,
          servername: isIP(host) ? '' : host,
          rejectUnauthorized: true,
          maxHeaderSize: 16384,
          checkServerIdentity: (_, cert) => checkServerIdentity(host, cert),
        },
        receive,
      );
      req.on('error', failed);
      req.end(body);
    }
    if (signal?.aborted) return cancel();
    signal?.addEventListener('abort', cancel, { once: true });
    start().catch((error) => finish(safeError(error)));
  });
}

// One cache per factory. Inject DNS and HTTPS only from trusted host code.
export function createDelivery({ lookup = resolveHost, request = httpsRequest, timeoutMs = 10000 } = {}) {
  if (typeof lookup !== 'function' || typeof request !== 'function')
    throw new DeliveryError('invalid_transport');
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 10000)
    throw new DeliveryError('invalid_timeout');
  const transport = { lookup, request, timeoutMs },
    cache = new Map();
  async function verifyCallback(input, { signal } = {}) {
    try {
      const sub = subscription(input),
        principal = input.principal;
      if (typeof principal !== 'string' || !principal.trim())
        throw new DeliveryError('invalid_subscription');
      if (signal?.aborted) throw new DeliveryError('cancelled');
      const key = digest(JSON.stringify([principal, sub.url.href])).toString('hex');
      if (cache.get(key) > Date.now()) return true;
      const challenge = randomBytes(32).toString('base64url');
      const body = Buffer.from(JSON.stringify({ type: 'verification', challenge }));
      await post(transport, sub, { id: 'msg_verification_' + randomUUID(), body, challenge }, signal);
      cache.delete(key);
      if (cache.size >= CACHE_SIZE) cache.delete(cache.keys().next().value);
      cache.set(key, Date.now() + CACHE_MS);
      return true;
    } catch (error) {
      const err = safeError(error);
      err.code = -32015;
      err.data = { reason: err.reason };
      throw err;
    }
  }
  async function sendEvent(input, event, { signal } = {}) {
    try {
      return await post(transport, subscription(input), encodeEvent(event, input.name), signal);
    } catch (error) {
      throw safeError(error);
    }
  }
  return { verifyCallback, sendEvent };
}

export const { verifyCallback, sendEvent } = createDelivery();
