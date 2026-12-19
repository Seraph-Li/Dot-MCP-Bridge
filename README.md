# Dot MCP Bridge

**给自己的插件加一个能和 ChatGPT Dot 双向收发消息的入口。** 应用调用 `send(text)`，订阅该事件的 Dot 通过工具把短回复送回 `onMessage`。每条回复都带原消息 ID，应用可以把它显示在正确的对话气泡里。

这是一个单用户 Node.js 库，没有第三方运行时依赖。可以嵌入桌面应用、编辑器扩展或本地服务。Python、C# 等宿主可通过[子进程管道](docs/stdio.md)接入。无需安装 GPT娘、运行额外的 Codex 对话或提供 OpenAI API Key。

[本地演示](#本地演示) · [接入自己的插件](#接入自己的插件) · [连接真实-dot](docs/connect.md) · [接口与运行边界](docs/api.md) · [项目来源](NOTICE.md)

## 工作方式

```mermaid
sequenceDiagram
    participant App as 你的插件
    participant Bridge as Dot MCP Bridge
    participant Dot as ChatGPT Dot
    Dot->>Bridge: OAuth 授权并订阅 memo.message
    App->>Bridge: send("把通知写得简短一些")
    Bridge->>Dot: 签名 webhook，包含文本与消息 ID
    Dot-->>Bridge: 接收事件
    Bridge-->>App: accepted 和 messageId
    Dot->>Bridge: memo_notify，携带同一 ID
    Bridge-->>App: onMessage({kind, text, eventId})
```

`accepted` 只代表 webhook 收到了事件。**回复到达的标志是 `onMessage` 被调用**。Dot 异步处理，可能要等一段时间，也可能没有回复。库不会读取其他对话、获取历史记录或执行电脑命令。

真实连接需要允许自定义 MCP 和事件订阅的 ChatGPT 账号，以及该服务独占的、可从云端访问的 HTTPS 域名。域名可指向受信任的反向代理或隧道。库仅监听 `127.0.0.1`，不会自动开通公网入口。参见 [OpenAI MCP Events](https://developers.openai.com/plugins/build/mcp-events) 和 [OAuth 接入说明](https://developers.openai.com/plugins/build/auth)。

## 本地演示

准备 **Node.js 22 或更高版本**。下面的命令无需登录、安装依赖或启动隧道。

```sh
git clone --branch v0.1.0 https://github.com/Seraph-Li/Dot-MCP-Bridge.git
cd Dot-MCP-Bridge
npm test
npm run demo -- --check
```

`npm test` 在本机走完 OAuth、订阅、模拟投递、回复、去重、重启和撤销。`--check` 检查未授权请求与离线行为。要让自己的 Dot 回复，请继续阅读[真实连接指南](docs/connect.md)。

## 接入自己的插件

从 GitHub 安装固定版本。在应用项目目录下执行以下命令。

```sh
npm install https://github.com/Seraph-Li/Dot-MCP-Bridge/archive/refs/tags/v0.1.0.tar.gz
```

在 Node.js 主进程使用 ESM。下面的函数由你的插件调用。`dir` 是应用预先创建的独立私有目录，`key` 是宿主从系统密钥存储读取的 32 字节随机 Buffer。首次使用可用 `randomBytes(32)` 生成一次并妥善保存，重启后加载同一份。

```js
import { startBridge } from 'dot-mcp-bridge';

export async function attachDot({ origin, dir, key, showReply }) {
  const bridge = await startBridge({
    origin, dir, key, port: 18759, namespace: 'memo',
    async onMessage({ eventId, text }, { signal }) {
      if (!signal.aborted) await showReply(eventId, text);
    }
  });

  return {
    endpoint: bridge.endpoint,
    showLocalCode: () => bridge.consentCode,
    status: () => bridge.status(),
    send: text => bridge.send(text),
    stop: () => bridge.close(),
    disconnect: () => bridge.close({ revoke: true })
  };
}
```

- 把 `endpoint` 填到 ChatGPT 的自定义 MCP 设置。只在本人发起授权时，向本机用户显示 `showLocalCode()` 返回的确认码。
- 让 Dot 订阅 `memo.message` 并用 `memo_notify` 回复。[这里有可以直接复制的订阅说明](docs/connect.md#让-dot-订阅)。
- 等到 `status().subscribed` 为真，才启用发送。使用返回的 `messageId` 和回调中的 `eventId` 关联消息。应用应允许回调与发送结果先后到达。
- 正常退出用 `stop()`，用户选择撤销时直接用 `disconnect()`。默认仅允许回复。如需进度与提醒，先取得用户同意，再显式开启 `allowNotifications`。

完整示例见 [examples/chat.mjs](examples/chat.mjs)。[接口文档](docs/api.md)列出了状态、长度限制、持久化和重试语义。类型声明随包提供。

## 来源与致谢

**特别感谢 [T7moris](https://github.com/T7moris) 和 [GPT-Niang](https://github.com/T7moris/GPT-Niang) 的贡献者。** 原作者开发的 Windows 桌面挂件是这一功能最初的使用场景。直连模块来自 [GPT-Niang-Dot](https://github.com/Seraph-Li/GPT-Niang-Dot)，现已独立，可以在其他应用中使用。

Seraph-Li 发起项目并参与原挂件实机联调。**ChatGPT 通过 Codex 主导直连设计、实现、测试和独立库的开发。** 原挂件曾完成真实 Dot 双向联调。本库的自动化测试使用本机客户端和模拟回调，接入自己的账号仍需要单独验收。

社区项目，采用 [MIT 许可](LICENSE)。参见[来源与署名](NOTICE.md)。
