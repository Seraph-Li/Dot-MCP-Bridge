# 用 Python、C# 等宿主接入

[examples/stdio.mjs](../examples/stdio.mjs) 是可选的本机子进程适配器。远端仍使用 MCP Events 和 HTTPS。这里的 stdin/stdout 是宿主私有的逐行 JSON 协议，只用于应用与子进程之间。

## 启动与收发

1. 使用 Node.js 22+，把 `node` 和 `examples/stdio.mjs` 的路径作为独立参数启动，不通过 shell。为 stdin 和 stdout 分配专用管道，不重定向到终端或文件。禁止把密钥放在命令参数里。
2. 用 UTF-8 写入一个 JSON 对象，加 LF，刷新管道。每行不超过 16 KiB。命令逐条发送，持续读取 stdout，将随时可能出现的 `message` 单独分发。
3. `start` 指定的目录、授权与网络条件见[Node 接口](api.md)。`keyBase64` 是宿主保管的随机 32 字节密钥的标准 Base64 编码，含结尾的 `=`。不同应用应使用不同密钥和目录。

| 请求 op | 请求字段 | 响应 type 及字段 |
| --- | --- | --- |
| `start` | 必填 `origin, dir, keyBase64`，可选 `port, namespace, allowNotifications` | `ready` 带 `port, endpoint, eventName, toolName` |
| `code` | 无 | `code` 带 `consentCode`。仅在可信的本机界面显示。 |
| `status` | 无 | `status` 带 `authorized, subscribed, expiresAt, closed` |
| `send` | `text` | `sent` 带 `status, messageId` |
| `close` | 可选布尔值 `revoke`，默认 false | `closed` 后子进程退出 |
| 主动回传 | 无需发出请求 | `message` 带 `kind, eventId, text` |

错误返回 `{"type":"error","code":"..."}`。可能的错误有 `invalid_command`、`not_started`、`already_started`、`start_failed`、`busy`、`send_failed`、`line_too_long`。超长行会结束进程。父进程关闭管道或要求关闭时，正在发送的请求可能中断。管道写入成功即视为交付，应用仍需自行处理展示和持久化。不要保存完整管道日志。

## 最小 Python 示例

在检出的仓库根目录执行。只验证本机启动、离线发送和退出，不打开隧道，不连接真实账号。真实部署时请保持读循环，在独立的输入通道处理 UI 操作，并将临时目录与密钥换成可恢复的私有配置。

```python
import base64, json, secrets, subprocess, tempfile
from pathlib import Path

with tempfile.TemporaryDirectory() as tmp, subprocess.Popen(
    ["node", "examples/stdio.mjs"],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE,
    text=True, encoding="utf-8",
) as proc:
    def ask(op, **fields):
        proc.stdin.write(json.dumps(dict(op=op, **fields)) + "\n")
        proc.stdin.flush()
        for line in proc.stdout:
            item = json.loads(line)
            if item["type"] == "message":
                # 在这里将文本作为普通数据交给 UI。
                continue
            if item["type"] == "error":
                raise RuntimeError(item["code"])
            return item
        raise EOFError("bridge stopped")

    try:
        ready = ask("start", origin="https://demo.invalid",
                    dir=str(Path(tmp).resolve()),
                    keyBase64=base64.b64encode(secrets.token_bytes(32)).decode())
        print(ready["eventName"], ask("status")["subscribed"])
        print(ask("send", text="hello")["status"])
        ask("close", revoke=True)
    finally:
        proc.stdin.close()
        proc.wait(timeout=5)
```
