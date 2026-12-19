import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createInterface } from 'node:readline';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { openEventVault } from '../src/vault.mjs';
import { createDotAuth } from '../src/oauth.mjs';

const entry = new URL('../examples/stdio.mjs', import.meta.url);
const origin = 'https://notes.example.org';

function fixture(t, stallDNS = false) {
  const dir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'bridge-stdio-'));
  const key = randomBytes(32);
  const start = { op: 'start', origin, dir, keyBase64: key.toString('base64'), namespace: 'notes' };
  // Simulate an in-flight webhook without ever resolving or connecting to a host.
  const args = stallDNS
    ? [
        '--input-type=module',
        '-e',
        `
    import dns from 'node:dns/promises';
    import {syncBuiltinESMExports} from 'node:module';
    dns.lookup = () => new Promise(() => {});
    syncBuiltinESMExports();
    await import(${JSON.stringify(entry.href)});
  `,
      ]
    : [fileURLToPath(entry)];
  const child = spawn(process.execPath, args, { windowsHide: true });
  const done = once(child, 'close');
  const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  let stderr = '';
  child.stderr.on('data', (chunk) => {
    stderr += chunk;
  });
  t.after(async () => {
    child.stdin.end();
    if (child.exitCode === null) child.kill();
    await done;
    fs.rmSync(dir, { recursive: true, force: true });
    assert.equal(stderr, '');
  });
  const read = async () => {
    const { value } = await lines.next();
    assert.ok(value && !value.includes(start.keyBase64) && !value.includes(dir));
    return JSON.parse(value);
  };
  const write = (cmd) => child.stdin.write(JSON.stringify(cmd) + '\n');
  const ask = (cmd) => {
    write(cmd);
    return read();
  };
  return { child, done, key, dir, start, ask, write, read };
}

test(
  'stdio requires pipes and returns metadata separately from confirmation',
  { timeout: 8000 },
  async (t) => {
    const nonpipe = spawnSync(process.execPath, [fileURLToPath(entry)], {
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
      timeout: 4000,
    });
    assert.equal(nonpipe.status, 1);
    const f = fixture(t);
    assert.deepEqual(await f.ask({ op: 'code' }), { type: 'error', code: 'not_started' });
    const ready = await f.ask(f.start);
    assert.ok(ready.port > 0);
    assert.deepEqual(ready, {
      type: 'ready',
      port: ready.port,
      endpoint: origin + '/mcp',
      eventName: 'notes.message',
      toolName: 'notes_notify',
    });
    assert.equal((await f.ask(f.start)).code, 'already_started');
    const code = await f.ask({ op: 'code' });
    assert.equal(code.type, 'code');
    assert.match(code.consentCode, /^[0-9A-F]{16}$/);
    assert.deepEqual(await f.ask({ op: 'status' }), {
      type: 'status',
      authorized: false,
      subscribed: false,
      expiresAt: null,
      closed: false,
    });
    const bytes = Buffer.from('{"op":"send","text":"对话"}\r\n');
    f.child.stdin.write(bytes.subarray(0, -5));
    f.child.stdin.write(bytes.subarray(-5));
    assert.deepEqual(await f.read(), { type: 'sent', status: 'offline', messageId: null });
    assert.equal((await f.ask({ op: 'send', text: 'x'.repeat(2001) })).status, 'invalid');
    assert.deepEqual(await f.ask({ op: 'close', revoke: true }), { type: 'closed' });
    assert.deepEqual(await f.done, [0, null]);
    assert.deepEqual(fs.readdirSync(f.dir), []);
  },
);

test(
  'stdio constrains input, rejects injected options and releases the lock',
  { timeout: 8000 },
  async (t) => {
    const f = fixture(t);
    for (const cmd of [
      null,
      { op: 'toString' },
      { ...f.start, delivery: {} },
      { ...f.start, onMessage: true },
    ])
      assert.deepEqual(await f.ask(cmd), { type: 'error', code: 'invalid_command' });
    for (const cmd of [
      { ...f.start, origin: 'http://localhost' },
      { ...f.start, keyBase64: f.start.keyBase64.slice(0, -1) },
    ])
      assert.deepEqual(await f.ask(cmd), { type: 'error', code: 'start_failed' });
    assert.deepEqual(fs.readdirSync(f.dir), []);
    await f.ask(f.start);
    assert.equal((await f.ask({ op: 'close', revoke: 1 })).code, 'invalid_command');
    f.child.stdin.write(Buffer.from([0xff, 10]));
    assert.equal((await f.read()).code, 'invalid_command');
    f.child.stdin.write('x'.repeat(16385));
    assert.equal((await f.read()).code, 'line_too_long');
    assert.deepEqual(await f.done, [1, null]);
    assert.deepEqual(fs.readdirSync(f.dir), ['events.vault']);
  },
);

test(
  'stdio forwards inbound messages and EOF interrupts a pending send',
  { timeout: 8000 },
  async (t) => {
    const f = fixture(t, true);
    // Seed an isolated restart fixture with a real DCR ID. OAuth consent and
    // subscription verification are covered separately in integration.test.mjs.
    const store = openEventVault(f.dir, f.key, origin, 'notes');
    const auth = createDotAuth({
      origin,
      registrationKey: f.key,
      load: () => null,
      consentCode: randomBytes(8).toString('hex').toUpperCase(),
    });
    let client;
    auth.handle(
      { method: 'POST', headers: { 'content-type': 'application/json' } },
      {
        setHeader() {},
        writeHead() {},
        end(body) {
          client = JSON.parse(body).client_id;
        },
      },
      new URL('/oauth/register', origin),
      JSON.stringify({
        redirect_uris: ['https://chatgpt.com/connector_platform_oauth_redirect'],
      }),
    );
    const access = randomBytes(32).toString('base64url'),
      expires = Date.now() + 60000;
    store.set('auth', {
      issuer: origin,
      resource: origin + '/mcp',
      scope: 'bridge.chat',
      client,
      access: createHash('sha256').update(access).digest('base64url'),
      accessUntil: expires,
      family: randomBytes(32).toString('base64url'),
      refresh: randomBytes(32).toString('base64url'),
      refreshUntil: expires,
    });
    store.set('subscription', {
      id: 'test',
      expires,
      owner: 'test',
      url: 'https://receiver.example.org/',
      secret: 'whsec_' + randomBytes(32).toString('base64'),
    });
    const { port } = await f.ask({ ...f.start, allowNotifications: true });
    const message = { kind: 'attention', text: '第一行\n第二行', eventId: 'demo' };
    const response = await fetch('http://127.0.0.1:' + port + '/mcp', {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer ' + access },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { name: 'notes_notify', arguments: message },
      }),
    });
    assert.equal((await response.json()).result.isError, false);
    assert.deepEqual(await f.read(), { type: 'message', ...message });
    f.write({ op: 'send', text: 'pending' });
    assert.equal((await f.ask({ op: 'send', text: 'busy' })).code, 'busy');
    f.child.stdin.end();
    assert.deepEqual(await f.done, [0, null]);
    assert.deepEqual(fs.readdirSync(f.dir), ['events.vault']);
  },
);
