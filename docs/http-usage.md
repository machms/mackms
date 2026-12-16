# HTTP 代理接入与调试

在 MacKMS.app 中打开「代理配置 → 新增代理 → HTTP / HTTPS」。保存配置后，可在代理列表启动固定令牌连接，或用 `mkms run` 启动临时会话。两种方式都要先完成本机授权。

## 一条订单请求

以下域名只作示例。试匹配和模拟调试不需要可用的服务器，实际访问时请将输出 Host 换成自己的服务。

1. 在「接入设置」填写应用别名 `shop-dev`，选择独立端口 `18081`。输入 Host 填 `orders.test`，输出 Host 填 `https://orders.example.com`。也可使用带端口的 `http://orders.example.com:8080`。HTTP 会明文发送请求，敏感数据请使用 HTTPS。
2. 进入该域名的「路径规则」，新增 `GET` 规则「订单详情」。选择正则，填写 `^/(?P<region>[a-z]{2})/orders/(?P<id>[0-9]+)$`，输出 Path 填 `/v2/purchases/${id}`。
3. 点击 Path 旁的「测试」，输入 `/us/orders/008?tag=a`。结果应为 `region=us` 和 `id=008`。改成 `/us/orders/abc` 后不再显示旧分组。这里单独检查当前正则。
4. 点击顶部「试匹配」检查整份草稿。对 `orders.test` 发送 `GET /eu/orders/42?tag=b&tag=a`，目标为 `https://orders.example.com/v2/purchases/42?tag=b&tag=a`。换成 `/xx/orders/42` 也使用同一输出 Host。`GET /health` 未命中，保留原路径和查询串，跳过公共脚本、路径脚本和变量替换。
5. 在「核对并保存」查看变更并授权。以后更换输出 Host 或辅助接口时，如仍绑定变量，需要重新确认。保存新版本会关闭受影响应用的旧会话和连接。共享端口的其他应用可继续使用。

输入 Host 来自 HTTP 请求的 `Host` 头。客户端若只能发送 `127.0.0.1:18081`，可将它设为输入 Host。未知 Host 会被拒绝。不同方法独立匹配，精确路径优先于正则，正则从上往下匹配整个 Path。只允许在输出 Path 里引用分组，例如 `${id}` 或 `${2}`。空白输出 Path 保留原路径。

## 让业务程序接入

固定客户端可在「代理配置 → 连接参数」自行设置本地令牌，保存后从代理列表选择「启动代理」。客户端把令牌填入 `X-KMS-Session`，按配置发送 `Host`。共享端口还需填写 `X-KMS-App`，同组应用使用不同令牌。授权到期后重新启动即可继续使用同一套参数。

要按进程申请临时令牌，点击「连接参数 → 复制 mkms run 引用」。独立端口示例使用两个变量。

```sh
mkms run \
  --env HTTP_BASE_URL=proxy://shop-dev/base_url \
  --env HTTP_SESSION_TOKEN=proxy://shop-dev/session_token \
  -- python ./orders.py
```

若多个应用共用端口，配置相同的共享组和端口，并在 `--` 前增加 `--env HTTP_APP_ID=proxy://shop-dev/app_id`。也可将下面的内容作为业务目录的 `kms.yaml`，执行 `mkms run orders`。独立端口的 `HTTP_APP_ID` 为空。项目文件只定义引用，不能修改上游地址或脚本。

```yaml
version: 1
proxies:
  http:
    name: shop-dev
scripts:
  orders: [python, ./orders.py]
```

`orders.py` 可使用标准库发起请求。收到本地错误时检查 `X-KMS-Error`。示例只输出状态，不会打印会话口令或上游正文。

```python
from http.client import HTTPConnection
from os import environ
from urllib.parse import urlsplit

local = urlsplit(environ["HTTP_BASE_URL"])
headers = {"Host": "orders.test", "X-KMS-Session": environ["HTTP_SESSION_TOKEN"]}
if environ.get("HTTP_APP_ID"):
    headers["X-KMS-App"] = environ["HTTP_APP_ID"]

conn = HTTPConnection(local.hostname, local.port, timeout=15)
try:
    conn.request("GET", "/eu/orders/42?tag=b&tag=a", headers=headers)
    response = conn.getresponse()
    if response.getheader("X-KMS-Error"):
        raise RuntimeError("MacKMS " + response.getheader("X-KMS-Error"))
    print(response.status)
finally:
    conn.close()
```

共享端口先检查应用名与会话口令，再通过私有 Unix socket 转给对应代理。分发进程检查接收进程的 PID，代理复核应用和授权。独立端口只接受 `X-KMS-Session`，请省略 `X-KMS-App`。代理在转发前移除本地控制头。

## 按需添加变量与脚本

**只替换字段**　在「域名变量」将 `API_KEY` 绑定到已有密钥条目和字段。到规则的「变量」页添加 `API_KEY`，位置填 `header:Authorization`，完整模板填 `Bearer [[kms:API_KEY]]`。业务程序在请求头中原样发送这个模板。使用 `json:/items/0/id` 或 `form:tenant` 可以分别限制 JSON 字符串和表单字段。纯文本位置填 `text`，并提供完整模板。模板只解析一次。`[[[kms:NAME]]]` 会输出字面量 `[[kms:NAME]]`。

**Pre**　在「脚本」页打开「添加脚本」，用以下示例生成请求签名。脚本权限中读取变量填 `SIGN_KEY`，更新 request 变量填 `SIGNATURE`。在「变量」页增加 `SIGNATURE`，位置填 `header:X-Signature`。模拟调试时将 `SIGN_KEY=demo` 填入模拟变量，请求头填 `X-Signature: [[kms:SIGNATURE]]`。点击「模拟执行」查看签名后的实际请求。正式运行还需要为 `SIGN_KEY` 绑定条目和字段。

```python
import hashlib
import hmac

def pre(ctx):
    key = ctx.env.require("SIGN_KEY").encode()
    message = (ctx.request.method + "\n" + ctx.request.path_query).encode()
    ctx.env.set("SIGNATURE", hmac.new(key, message, hashlib.sha256).hexdigest())
```

**Post**　新增登录规则 `POST /eu/login`，输出 Path 填 `/oauth/token`。在「映射」选择「仅返回处理结果」，为 Post 勾选读取上游响应正文，更新 session 变量填 `ACCESS_TOKEN`。在「模拟调试」切到 Post，提供原始状态、响应头和虚构响应体 `{"code":0,"data":{"token":"demo"}}`。结果中会显示会话变量变化，调用方只收到 `{"code":0,"message":"success","data":null}`。若要在后续请求使用令牌，还需在对应规则授权替换位置。

```python
def post(ctx):
    ctx.response.raise_for_status()
    result = ctx.response.json()
    if result["code"] != 0 or not result["data"]["token"]:
        raise ValueError()
    ctx.env.set("ACCESS_TOKEN", result["data"]["token"], scope="session", ttl=300)
```

- 读取顺序为 `request → session → app`。默认写入只对当前请求有效。显式写入 session 且成功提交后，只在同一应用版本、会话和输入域名内复用。上游非 2xx、脚本失败、版本冲突或撤销授权时不会提交暂存的会话更改。
- 处理顺序为域名 Pre、路径 Pre、渲染并发送、路径 Post、域名 Post。需要签名正文时可授权 `ctx.request.render_body()`，它会冻结已使用的变量。命中流式规则时 Post 只能读取状态和允许的响应头。缓冲后透传保留上游响应，仅返回处理结果会移除上游响应头和正文。Post 没有任意重写返回内容的接口。
- `ctx.http.get` 和 `ctx.http.post` 只调用单独登记并授权的固定 HTTPS 辅助接口。模拟时按 `clock={"unix":101}` 的格式填写桩响应。调试全程使用手填的虚构数据，不读取密钥、不发网络请求、不写入实际会话。
- 每个脚本绑定默认独立进程执行。进程池按应用版本、会话、域名、路径、阶段、代码与权限隔离。同一池内的模块状态和已读取的数据可能驻留到进程回收。只应使用受信任并经过审阅的脚本。

## 开发版边界

客户端通过本机 HTTP 回环访问，支持 HTTP/1.1 GET 和 POST，不提供 CONNECT 或透明解密。HTTPS 上游验证证书，不跟随重定向。只有使用正文模板或启用 Pre 正文读取时才缓冲请求。仅修改 Header 时正文按原始字节直通，其中的占位符不会展开。需处理的请求正文和缓冲响应各限 1 MiB。每次请求最多 3 次辅助调用，辅助响应上限 256 KiB。

脚本单次执行上限为 5 秒。脚本到代理的 128 帧预算含结束帧，最多可完成 127 次 RPC。解释器按进程累计 CPU 时间，达到 24 秒后不再复用，硬上限为 30 秒。内存监测在驻留内存超过 192 MiB 时终止进程。每个代理进程最多同时保有 12 个解释器，单个会话最多缓存 4 个空闲解释器。空闲 15 秒或执行 100 次后回收，名额不足时优先回收最早空闲的解释器。

执行器随应用打包 CPython 3.14 和精简标准库，预载 `json`、`hashlib`、`hmac`、`base64`、`math` 等。原生启动器加载模块后启用 macOS 进程沙箱，再执行用户代码。当前使用系统已标记弃用的 `sandbox_init`，仅作为本机开发版实现。未提供第三方包、JavaScript、任意 YAML 导入、跨绑定联动修改脚本或生产级隔离保证。

## 验证范围

| 命令 | 验证内容 |
| --- | --- |
| `make test` | 生成结果、Go 竞态检测、CLI 与 Python 参数、模拟上游、模板、会话回滚、流式响应和 Swift 服务授权 |
| `make ui-test` | SwiftUI 离屏渲染、三个窗口宽度、浅色和深色、环境配置与执行方式差异。输出在 `build/ui-tests/` |
| `make build` | 构建开发签名版 MacKMS.app 并对组件验签 |
| `make worker-test` | 签名代理、独立进程与进程池、Profile 和代理引用合并、共享端口分流、轮换及回收 |
| `make isolation` | 一次性 Keychain 条目、Profile 重命名、HTTP 配置读写和两个外部观察程序的隔离 |
| `make ipc-test` | 临时加载服务，校验 GUI 和 CLI 两个角色及拒绝身份不匹配的客户端，随后卸载 |

以上测试使用临时数据和本机测试服务。首次系统注册、真实生物识别提示、真实锁屏与唤醒、外部业务服务及生产负载仍需在目标环境验收。
