# Node.js 接口

入口为 `import { startBridge } from 'dot-mcp-bridge'`。用法见[快速接入](../README.md#接入自己的插件)和 [TypeScript 声明](../src/index.d.mts)。使用 TypeScript 的项目需要有适配 Node.js 的类型定义。

## 启动选项

`await startBridge(options)` 在 `127.0.0.1` 启动独立的 MCP HTTP 服务。宿主负责进程生命周期和 HTTPS 入口。采用 [Streamable HTTP 的 initialize 流程](https://developers.openai.com/plugins/build/mcp-events)，提供 JSON 响应、事件发现、订阅、退订和一个短文本工具。当前版本面向单用户，每个实例只支持一个有效授权和一个订阅目标。

| 参数 | 用法 |
| --- | --- |
| `origin` | 专用 HTTPS 根地址，使用规范化小写域名，无路径、端口或尾斜杠。 |
| `dir` | 已创建的私有目录，传规范化的绝对路径，路径各级不能有符号链接。可用 `fs.realpathSync` 获取实际路径。 |
| `key` | 独立的 32 字节随机 Buffer。首次生成后由宿主保存在系统密钥存储，后续启动载入同一值。库复制该值。 |
| `onMessage(message, { signal })` | 必填，可返回 Promise。将消息交给本地应用，若处理失败应抛出异常。 |
| `port` | 默认 0，由系统分配。固定转发时传入选好的端口。 |
| `namespace` | 默认 `dot`，匹配 `^[a-z][a-z0-9_]{0,31}$`。例如 `memo` 会生成 `memo.message` 与 `memo_notify`。 |
| `allowNotifications` | 默认 `false`，只接受关联回复。显式启用后还会接受 `progress`、`attention`、`error` 和 `complete`。 |

不要将来自网页、模型或网络请求的对象直接展开为启动参数。仅由可信宿主决定存储目录、网络配置和回调。不要让多个用户共用同一实例。

## 返回的连接对象

- `endpoint`、`port`、`eventName` 和 `toolName` 分别是公网 MCP 地址、本机端口、订阅事件名及回传工具名。
- `consentCode` 是本次启动生成的本机确认码。不要记录、上传或返回给网页调用方。仅用户本人发起连接时在可信本机界面短暂显示，授权后隐藏。属性值本身不能判断是否已过期或已使用。
- `status()` 返回 `{ authorized, subscribed, expiresAt, closed }`。`authorized` 表示有有效的本地授权记录。`subscribed` 表示有未过期的已验证订阅，无法证明公网链路实时在线。`expiresAt` 是订阅到期的 ISO 8601 时间或 `null`。
- `await send(text)` 仅在有活动订阅时投递，不离线排队。返回 `{ status, messageId }`。无效输入或发送前离线时，`messageId` 为 `null`，开始发送后可能有 ID 但无法确认是否送达。存储错误等本地异常会使 Promise 被拒绝。
- `await close()` 停止进程内服务，保留授权和订阅以便恢复。`await close({ revoke: true })` 停服并清除本地加密状态，需在第一次关闭时指定。旧句柄不能撤销之后重开的实例。还需按需在 ChatGPT 端退订、断开插件并停止外部转发。

| `send` 结果 | 应用如何处理 |
| --- | --- |
| `accepted` | 回调端已接收，等待 `onMessage`。 |
| `offline` | 不在线、订阅不可用或投递中断。先检查原对话和连接状态。 |
| `invalid` | 要求非空白字符串，最多 2000 个 UTF-16 代码单元。 |
| `unconfirmed` | 无法确认，先核对 Dot 对话再决定是否重发。 |
| `expired` | 当前回调返回 HTTP 410，需重新订阅。 |
| `duplicate` | 已登记相同出站 ID，不再发送。常规调用会自动生成独立 ID。 |

## 收发示例与重试

以 `memo` 为例，发送事件的 `data` 形如以下 JSON。

```json
{"message_id":"msg_0123456789abcdef0123456789abcdef","text":"把通知写短一些"}
```

Dot 调用 `memo_notify`，应用的 `onMessage` 收到同样的字段。

```json
{"kind":"reply","eventId":"msg_0123456789abcdef0123456789abcdef","text":"明早九点见。"}
```

- `reply` 只能引用当前订阅最近 128 个出站 ID。其他通知可主动送达，须另用稳定 ID。ID 用英文字母或数字起头，之后允许字母、数字、下划线、点、冒号、短横线，总长最多 96 个字符。所有入站正文为非空白字符串，最多 500 个 UTF-16 代码单元。
- 发送遇到可重试网络错误最多退避重试三次，复用原事件 ID。再次调用 `send` 会生成新 ID。事件不支持历史回放。
- 同一订阅下相同的 `kind` 和 `eventId` 视为同一条。并发重投共享一次处理，成功后保留最近 256 个去重摘要。回调抛错时不会记作已处理。若应用写入数据后在保存摘要前崩溃，仍可能再次收到相同消息。关键操作需应用自行实现幂等。
- 在异步写入前检查 `signal.aborted`。断开和退订会通知进行中的回调取消，已经发生的外部操作无法撤回。仅把消息当作普通文本，避免直接插入 HTML 或执行其中的命令。

## 持久化与权限

`events.vault` 使用 AES-256-GCM 保存授权、订阅、签名材料和有限的消息标识，绑定 `origin` 与 `namespace`，库不保存聊天正文。应用自己的界面、聊天服务和 HTTPS 转发方可能留有记录。只向本机账户授予目录访问权限。不要将密钥与状态文件放在一起。状态文件损坏、密钥或域名不一致时启动会失败，请勿覆盖原文件。

本机目录由 `.bridge.lock` 防止重复启动。正常退出应等待 `close()` 完成。进程异常终止后请先确认原进程不存在，再处理残留锁。授权令牌有效期 30 分钟，刷新期限滚动 30 天，订阅最长 30 天且可续订。确认码限制仅在授权阶段生效。

服务只提供授权、发现和 MCP 请求。入站 HTTP 请求体上限 32 KiB，单实例每分钟最多处理 240 个请求。回调使用 HTTPS、签名与验证挑战，限制目标地址，拒绝重定向。公网代理应当配置合理的访问控制和日志脱敏。
