import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { startBridge } from 'dot-mcp-bridge';

function profile(t) {
  const dir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'bridge-profile-'));
  const options = { origin: 'https://notes.example.org', dir, key: randomBytes(32), onMessage() {} };
  const opened = [];
  t.after(async () => {
    for (const bridge of opened) await bridge.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  return {
    dir,
    vault: path.join(dir, 'events.vault'),
    async start(extra = {}) {
      const bridge = await startBridge({ ...options, ...extra });
      opened.push(bridge);
      return bridge;
    },
  };
}

test('invalid options fail before profile creation', async (t) => {
  const f = profile(t);
  for (const options of [
    { origin: 'http://notes.example.org' },
    { origin: 'https://notes.example.org/' },
    { origin: 'https://notes.example.org:443' },
    { origin: 'https://a:b@notes.example.org' },
    { dir: 'relative' },
    { dir: path.parse(f.dir).root },
    { namespace: 'Bad Name' },
    { namespace: 'x'.repeat(33) },
    { key: randomBytes(31) },
    { port: 65536 },
    { port: '8080' },
    { allowNotifications: 'true' },
    { onMessage: null },
  ])
    await assert.rejects(f.start(options));
  assert.deepEqual(fs.readdirSync(f.dir), []);
});

test('profile is exclusive and old handles cannot revoke a replacement', async (t) => {
  const f = profile(t);
  const one = await f.start();
  assert.equal(one.eventName, 'dot.message');
  assert.equal(one.toolName, 'dot_notify');
  assert.equal(JSON.stringify(one).includes(one.consentCode), false);
  await assert.rejects(f.start(), /locked/);
  await Promise.all([one.close(), one.close()]);
  assert.ok(one.status().closed);
  assert.equal(one.consentCode, '');
  assert.equal((await one.send('hi')).status, 'offline');
  const two = await f.start();
  await assert.rejects(one.close({ revoke: true }), /without revocation/);
  assert.ok(fs.existsSync(f.vault));
  await two.close({ revoke: true });
  assert.deepEqual(fs.readdirSync(f.dir), []);
});

test('vault rejects a different key, app, origin or modified file without overwriting it', async (t) => {
  const f = profile(t);
  await (await f.start()).close();
  const bytes = fs.readFileSync(f.vault);
  for (const extra of [
    { namespace: 'notes' },
    { key: randomBytes(32) },
    { origin: 'https://other.example.org' },
  ]) {
    await assert.rejects(f.start(extra));
    assert.deepEqual(fs.readFileSync(f.vault), bytes);
  }
  bytes[30] ^= 1;
  fs.writeFileSync(f.vault, bytes);
  await assert.rejects(f.start());
  assert.deepEqual(fs.readFileSync(f.vault), bytes);
  assert.deepEqual(fs.readdirSync(f.dir), ['events.vault']);
});

test('failed port binding releases the profile and local control methods are not HTTP routes', async (t) => {
  const first = profile(t),
    second = profile(t);
  const app = await first.start();
  await assert.rejects(second.start({ port: app.port }), { code: 'EADDRINUSE' });
  await second.start();
  const url = 'http://127.0.0.1:' + app.port;
  const request = (route) =>
    fetch(url + route, {
      headers: { accept: 'text/html' },
      redirect: 'manual',
      signal: AbortSignal.timeout(5000),
    });
  const page = await request('/mcp');
  assert.equal(page.status, 405);
  const html = await page.text();
  assert.ok(html.includes('自定义 MCP') && !html.includes(app.consentCode));
  for (const route of ['/code', '/status', '/send', '/close']) {
    const response = await request(route);
    assert.equal(response.status, 404);
    assert.ok(!(await response.text()).includes(app.consentCode));
  }
});
