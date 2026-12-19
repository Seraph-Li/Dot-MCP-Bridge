// Start as a child process with private stdin/stdout pipes. The parent owns
// the key and the UI. Never put either the key or the consent code in logs.
import { Socket } from 'node:net';
import { stdin, stdout } from 'node:process';
import { startBridge } from 'dot-mcp-bridge';

const maxLine = 16 * 1024;
const fields = {
  start: ['origin', 'dir', 'keyBase64', 'port', 'namespace', 'allowNotifications'],
  status: [],
  code: [],
  send: ['text'],
  close: ['revoke'],
};

// Check the byte limit before decoding. A partial final line is never a command.
async function* lines() {
  const decoder = new TextDecoder('utf-8', { fatal: true });
  const buffer = Buffer.alloc(maxLine);
  let used = 0;
  for await (const chunk of stdin) {
    for (let offset = 0; offset < chunk.length; ) {
      const newline = chunk.indexOf(10, offset);
      const end = newline < 0 ? chunk.length : newline;
      if (used + end - offset > maxLine) {
        await failure('line_too_long');
        process.exitCode = 1;
        return;
      }
      used += chunk.copy(buffer, used, offset, end);
      offset = end + 1;
      if (newline < 0) break;
      let command;
      try {
        command = JSON.parse(decoder.decode(buffer.subarray(0, used)));
      } catch {
        command = null;
      }
      buffer.fill(0, 0, used);
      used = 0;
      yield command;
    }
  }
}

function emit(record) {
  return new Promise((resolve, reject) => {
    stdout.write(JSON.stringify(record) + '\n', (error) => (error ? reject(error) : resolve()));
  });
}
const failure = (code) => emit({ type: 'error', code });
const stop = () => stdin.destroy();

async function open({ origin, dir, keyBase64, port, namespace, allowNotifications }) {
  if (typeof keyBase64 !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(keyBase64))
    throw Error('Invalid key');
  const key = Buffer.from(keyBase64, 'base64');
  try {
    if (key.toString('base64') !== keyBase64) throw Error('Invalid key');
    return await startBridge({
      origin,
      dir,
      key,
      port,
      namespace,
      allowNotifications,
      onMessage({ kind, eventId, text }) {
        return emit({ type: 'message', kind, eventId, text });
      },
    });
  } finally {
    key.fill(0);
  }
}

async function run() {
  let bridge,
    sending = false,
    stopping = false,
    close;
  try {
    for await (const cmd of lines()) {
      if (
        typeof cmd?.op !== 'string' ||
        !Object.hasOwn(fields, cmd.op) ||
        Object.keys(cmd).some((k) => k !== 'op' && !fields[cmd.op].includes(k))
      ) {
        await failure('invalid_command');
      } else if (cmd.op === 'start') {
        if (bridge) {
          await failure('already_started');
          continue;
        }
        try {
          bridge = await open(cmd);
        } catch {
          await failure('start_failed');
          continue;
        }
        const { port, endpoint, eventName, toolName } = bridge;
        await emit({ type: 'ready', port, endpoint, eventName, toolName });
      } else if (!bridge) {
        await failure('not_started');
      } else if (cmd.op === 'code') {
        await emit({ type: 'code', consentCode: bridge.consentCode });
      } else if (cmd.op === 'status') {
        await emit({ type: 'status', ...bridge.status() });
      } else if (cmd.op === 'close') {
        if (cmd.revoke !== undefined && typeof cmd.revoke !== 'boolean') {
          await failure('invalid_command');
          continue;
        }
        close = { revoke: cmd.revoke };
        break;
      } else if (sending) {
        await failure('busy');
      } else {
        // Never block the reader on an outbound webhook. EOF/close must cancel
        // outstanding delivery, including retries, by closing the bridge.
        sending = true;
        bridge
          .send(cmd.text)
          .then(
            (result) => !stopping && emit({ type: 'sent', ...result }),
            () => !stopping && failure('send_failed'),
          )
          .catch(stop)
          .finally(() => {
            sending = false;
          });
      }
    }
  } finally {
    stopping = true;
    await bridge?.close(close);
    if (close) await emit({ type: 'closed' });
  }
}

// Windows exposes inherited pipes as Socket streams. Reject redirected files,
// character devices, terminals and TCP sockets.
if (![stdin, stdout].every((s) => s instanceof Socket && !s.isTTY && !s.remoteAddress)) {
  process.exitCode = 1;
} else {
  stdout.on('error', stop);
  for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.once(signal, stop);
  run().catch(() => {
    process.exitCode = 1;
  });
}
