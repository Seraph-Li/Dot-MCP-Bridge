// A disposable single-user instance. It never starts a public tunnel.
import { randomBytes } from 'node:crypto';
import { mkdtempSync, realpathSync, rmdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { startBridge } from 'dot-mcp-bridge';

const [origin, portText = '18759'] = process.argv.slice(2);
const check = origin === '--check';

async function main() {
  if (!check && (!origin || !process.stdin.isTTY || !process.stdout.isTTY)) {
    console.error('请在本机交互终端使用 npm run demo -- https://你的专用域名 18759');
    console.error('只做离线自检可使用 npm run demo -- --check');
    process.exitCode = 1;
    return;
  }
  const dir = mkdtempSync(join(realpathSync(tmpdir()), 'dot-bridge-demo-'));
  const key = randomBytes(32);
  let bridge, input;
  try {
    bridge = await startBridge({
      origin: check ? 'https://demo.invalid' : origin,
      dir,
      key,
      port: check ? 0 : Number(portText),
      namespace: 'memo',
      onMessage({ text }) {
        // Never interpret control characters from a message as terminal commands.
        const clean = text.replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ');
        console.log('\nDot › ' + clean);
        input?.prompt(true);
      },
    });
    if (check) {
      const response = await fetch('http://127.0.0.1:' + bridge.port + '/mcp', {
        method: 'POST',
        redirect: 'manual',
        signal: AbortSignal.timeout(5000),
      });
      await response.text();
      if (response.status !== 401 || (await bridge.send('test')).status !== 'offline')
        throw Error('Check failed');
      console.log('本机自检通过。未授权请求被拒绝，离线消息未发送。');
      return;
    }
    console.log('本机地址  127.0.0.1:' + bridge.port);
    console.log('MCP 地址  ' + bridge.endpoint);
    console.log('使用 OAuth + 动态客户端注册。授权时在这里输入 /code 查看确认码。');
    console.log('在 Dot 中订阅 memo.message，用 memo_notify 回复，eventId 使用 data.message_id。');
    console.log('输入 /status 查看连接，/quit 退出并撤销本次本机授权。其余文字将发送给 Dot。');
    input = createInterface({ input: process.stdin, output: process.stdout, prompt: '你 › ' });
    const stop = () => input.close();
    input.on('SIGINT', stop);
    process.once('SIGTERM', stop);
    input.prompt();
    for await (const line of input) {
      const text = line.trim();
      if (text === '/quit') break;
      if (text === '/code') console.log('仅在本人发起的授权页面填写，勿分享或截图。', bridge.consentCode);
      else if (text === '/status') console.log(bridge.status());
      else if (text.startsWith('/')) console.log('可用命令 /status  /code  /quit');
      else if (text) console.log('投递结果', (await bridge.send(text)).status);
      input.prompt();
    }
    process.off('SIGTERM', stop);
  } finally {
    input?.close();
    key.fill(0);
    await bridge?.close({ revoke: true });
    rmdirSync(dir);
  }
}

main().catch(() => {
  console.error('演示失败。请检查 HTTPS 根地址、可用端口和临时目录。');
  process.exitCode = 1;
});
