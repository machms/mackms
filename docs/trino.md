# 用 Python 连接 Trino

Python 连接本机的 `http://127.0.0.1:18082`。MacKMS 验证本地凭据，默认通过 HTTPS（也可按需指定证书域名、指纹固定或显式明文 HTTP）连接指定的 Coordinator，并用上游用户名搭配密码、JWT 或无密码（`NONE`）进行认证。Python 进程只持有本地凭据。

## 新增代理

1. 在「代理配置 → 新增代理 → Trino」填写别名，例如 `dev-trino`。本地端口默认 `18082`。
2. 上游主机填写域名或 IPv4 地址，例如 `trino.example.com`。端口单独填写，默认 `8443`。上游默认使用 HTTPS 并校验服务器证书；使用私有证书或 IP/别名连接时，可填写「上游证书域名」`tls_server_name` 或固定服务器证书 SHA-256 指纹 `tls_cert_sha256`（详见[上游传输与 TLS 设置](user-guide.md#上游传输与-tls-设置)）。仅当 Coordinator 明确使用明文且网络可信时，才将 `upstream_transport` 设为 `plaintext`（`http://`）。TLS 握手失败不会自动降级为明文。
3. 填写上游用户名。新增表单默认选择 `PASSWORD`，请填写上游密码。使用 JWT 时，改选 `JWT` 并输入令牌内容，省略 `Bearer ` 前缀。Coordinator 无需上游密码时，可选择 `NONE`（仅发送 `X-Trino-User` 请求头，不发送 `Authorization`）。可选填 Catalog 和 Schema，客户端显式指定的值优先。
4. 保存后，在下方两种方式中选择一种。也可以用 `mkms proxy add dev-trino --type trino --port 18082` 创建配置。编辑已有代理时支持局部更新：未修改字段留空会自动保留；将 `auth` 改为 `NONE` 会自动清理已存密码或 JWT，将 `upstream_transport` 改为 `plaintext` 会自动清理证书域名和指纹。

保存失败时，可在原表单中修正后重试。取消后再次新增会清空上次输入。如果应用提示后台版本不一致，请先[更新后台服务](../README.md#更新应用和后台服务)。

本地连接采用明文 HTTP，请使用独立的本地口令，避免将回环请求交给系统代理或 SOCKS 代理。以下示例使用 [Trino Python 客户端](https://github.com/trinodb/trino-python-client/releases/tag/0.340.0)，可在项目的虚拟环境中运行 `python -m pip install 'trino==0.340.0'`。如果环境设置了 `SOCKS_PROXY`，请在启动示例前取消该设置。

## 方式一　固定账号和口令

在代理的「连接参数」里设置本地用户名和口令，保存后点击「启动代理」并选择授权时长或「持续运行至关机」。口令支持不含空格的可见 ASCII 字符。启动后可以直接运行 Python 脚本。

已有代理可以在同一窗口直接修改本地端口、用户名或口令。只改端口或用户名时，口令留空会保留旧值。保存后重新启动代理，并在客户端同步修改相应参数。示例使用默认端口 `18082`。

```python
from getpass import getpass

import requests
from trino.auth import BasicAuthentication
from trino.dbapi import connect

session = requests.Session()
session.trust_env = False
user = "local"  # 改成「连接参数」里的本地用户名
with connect(
    host="127.0.0.1",
    port=18082,
    user=user,
    http_scheme="http",
    http_session=session,
    auth=BasicAuthentication(user, getpass("MacKMS 本地口令 ")),
    allow_insecure_auth=True,
) as conn:
    cursor = conn.cursor()
    cursor.execute("SELECT 1")
    print(cursor.fetchall())
```

`allow_insecure_auth=True` 用于客户端到本机代理的 HTTP Basic 认证，只在连接本机时启用。上游默认校验 TLS 证书（除非显式选择明文 HTTP）。驱动要求启用本地 TLS 时，请改用支持本机 HTTP 的客户端。

## 方式二　临时会话令牌

将以下代码保存为 `query.py`。本地用户标签 `local` 不决定上游身份。代理会使用配置里的上游用户名。

```python
import os

import requests
from trino.dbapi import connect

session = requests.Session()
session.trust_env = False
with connect(
    host="127.0.0.1",
    port=int(os.environ["TRINO_PORT"]),
    user="local",
    http_scheme="http",
    http_session=session,
    http_headers={"X-KMS-Session": os.environ["TRINO_SESSION_TOKEN"]},
) as conn:
    cursor = conn.cursor()
    cursor.execute("SELECT 1")
    print(cursor.fetchall())
```

```sh
mkms run \
  --env TRINO_PORT=proxy://dev-trino/port \
  --env TRINO_SESSION_TOKEN=proxy://dev-trino/session_token \
  -- python ./query.py
```

该方式无需保存固定口令。主程序退出后授权失效。使用项目配置 `proxies.trino` 时，`TRINO_USERNAME` 和 `TRINO_PASSWORD` 也可以作为临时 Basic 凭据。`TRINO_PASSWORD` 和 `TRINO_SESSION_TOKEN` 是同一个临时值。每个请求只发送一种认证方式。

## 分页和取消

- 代理使用 [Trino Direct 协议](https://trino.io/docs/current/develop/client-protocol.html)。客户端可照常调用 `fetchone()`、`fetchmany()`、`fetchall()` 和 `cancel()`。
- 代理只替换响应顶层的 `nextUri` 和 `partialCancelUri`。本地链接仅对当前授权有效，保留原查询串。不要手工拼接地址或将分页链接复制到其他会话。SQL、结果行和同名业务字段保持原样。`infoUri` 仍是上游提供的查询详情链接，可能显示集群地址。
- 代理仅接受与当前配置协议（默认 HTTPS，显式明文时为 HTTP）、主机和端口一致的标准排队、执行与部分取消地址。如果 Coordinator 位于反向代理之后，请确保它返回的地址与配置的协议和外部地址一致。跨域链接、协议不匹配（含 HTTPS 配置下的 HTTP 降级）、重定向和查询 ID 变化都会被拒绝。
- 完成、取消、授权撤销或本地链接闲置 15 分钟后，旧链接失效。上游可能更早结束闲置查询。端口只提供查询协议，不代理 Web UI、管理接口或对象存储下载。
- 每页解压后最多 16 MiB，整个查询可以有多页。代理不协商 Spooling。若执行写入语句时发生网络或响应处理错误，请先检查上游执行状态，避免重复提交。

## 调试日志

在「正在运行」里点击代理右侧的终端图标，打开「调试日志」。开关只对当前实例生效，覆盖它的全部会话。可以清空、跟随最新日志或暂停跟随以便选中文本。

- **连接与转发**　按连接编号查看认证、转发、上游 HTTP 状态、耗时、每页解压后的字节数及是否还有下一页。网络错误只显示类别，例如 `dns`、`tls_certificate` 和 `timeout`。上游 TLS 证书校验或记录解析失败时，本地错误码 `42003` 也会直接返回对应失败分类（如 `hostname mismatch`、`unknown authority`、`fingerprint mismatch` 或提示检查 `upstream_transport` 与端口）。分页地址和请求头不会写入日志。
- **含 SQL 和结果**　需再次确认并通过系统认证。显示 SQL 前 4096 字节。每页最多展示 512 字节的结果、更新数、状态或错误消息。过大的错误对象会省略，`truncated=true` 表示片段被截断。长度以 UTF-8 字节计，日志里的换行等字符会转义。
- **关闭**　立即停止记录并清空缓存。点「完成」关闭窗口会继续记录。切换级别、锁屏、熄屏或停止代理也会清空日志，锁屏和熄屏同时关闭调试。解锁后如需继续排查，请手动开启。

日志仅保留在本机内存中，最多 256 条，整份快照最多 64 KiB。详细日志会尝试遮盖当前凭据的直接回显，SQL 字面量、查询结果和报错仍可能包含业务敏感数据。不要直接分享原始日志。

## SQL 拦截脚本

默认关闭。开启后，每条新提交的 SQL 在连接上游前经过检查。脚本只能允许或拒绝本次请求。分页、心跳和取消继续使用原有的会话校验，不重复运行脚本。

1. 在「代理配置」选择一个 Trino 代理，打开「连接参数 → SQL 拦截」。
2. 点击「创建示例」选择「只读查询」或「库表白名单」。也可以点击「打开脚本目录」，把自己的 Python 文件放入 `~/Library/Application Support/MacKMS/Interceptors/trino/`，点「刷新」后选中它。应用只运行选中的文件，不会覆盖同名示例。
3. 核对脚本内容并保存，重新启动该代理。脚本按启动时的内容执行。编辑同名文件后，点击「刷新 → 载入修改」，再次保存并启动。要取消拦截，选择「关闭」并保存。

[只读示例](../macos/Resources/Interceptors/read_only.py)允许受支持的查询。用[白名单示例](../macos/Resources/Interceptors/allowlist.py)时，把 `READ_SCHEMAS` 和 `READ_TABLES` 换成自己的库表全名。默认只允许读取 `hive.reports` 下的表和 `hive.sales.orders`。只有明确填写 `UPDATE_TABLES` 才允许更新指定表。只读查询可以不引用任何表，比如 `SELECT 1`。

### 用 MCP 编写和测试脚本

1. 打开「MacKMS → 设置…」或「连接参数 → SQL 拦截 → MCP…」，复制配置。使用支持本机 stdio 的 Agent，将 `mackms` 条目合并到已有的 MCP 设置中。需要分开填写时，命令使用「复制 mkms 路径」得到的绝对路径，参数只填 `mcp`。移动应用后需重新复制路径。
2. 让 Agent 使用模拟 SQL 编写和测试规则。Agent 会自行启动 `mkms mcp`，无需手动启动进程、配置模型密钥或运行 Trino 代理。
3. Agent 另存后，在「连接参数 → SQL 拦截」点「刷新」，选择新脚本并通过「查看脚本」核对源码和 SHA-256。保存并重新启动代理后才会使用新规则。

安装在「应用程序」时，支持 `mcpServers` 的客户端可使用以下配置。

```json
{
  "mcpServers": {
    "mackms": {
      "command": "/Applications/MacKMS.app/Contents/Helpers/mkms",
      "args": ["mcp"]
    }
  }
}
```

可以将下面这段话交给 Agent。

> 用 MacKMS 的 Trino 工具生成 reports_reader.py。允许 SELECT 1 和读取 hive.reports，禁止其中的 employee_salary，拒绝其他库和所有写操作。用模拟 SQL 覆盖正常查询、跨库 JOIN、子查询、CTE、UPDATE、DELETE 和 DROP。列出预期和实际结果，修正失败项后另存草稿。

| 工具 | 输入与结果 |
| --- | --- |
| `list_protocols` | 无参数。当前仅返回 `trino` |
| `get_script_spec` | 传 `protocol: "trino"`，读取入口、上下文和限制 |
| `get_script_examples` | 传 `protocol: "trino"`，读取应用自带的只读和白名单模板 |
| `analyze_request` | 传 `protocol`、`sql`，可附 `catalog` 和 `schema`。查看脚本实际收到的上下文，无法解析时返回 `unsupported` |
| `test_script` | 传 `protocol`、`source` 和 `cases`。每条样例都要写明 `expect`。全部符合预期时返回脚本的 `sha256` |
| `save_script` | 传 `protocol`、新文件名 `filename` 和最近通过测试的 `sha256`。仅保存当前连接测试过的那份源码，不接受路径或替换源码 |

以下是 `test_script` 的最小只读示例，允许查询任意表。需要限制库表时，请按上面的提示生成更严格的脚本。

```json
{
  "protocol": "trino",
  "source": "def intercept(ctx):\n    return ctx['operation'] == 'select'",
  "cases": [
    {"sql": "SELECT * FROM orders", "catalog": "hive", "schema": "reports", "expect": "allow"},
    {"sql": "DELETE FROM hive.reports.orders", "expect": "deny"}
  ]
}
```

每批支持 1–16 条样例，编码后的批次最多 2 MiB。这里的 Catalog 和 Schema 由样例提供，未填写时为空。每条样例的预期只能是 `allow` 或 `deny`。无法解析的 `unsupported` 和执行失败的 `error` 均算测试失败。语法或执行异常会在可用时给出错误行号。通过测试仅表示所给样例符合预期。

每次测试会替换本次连接中保留的脚本。成功保存一次或断开连接后，再保存要重新测试。同名文件不会被覆盖，可以换名重试。MCP 无权读取用户脚本、代理配置、密钥或调试日志，也不能启用规则。模拟过程在本机执行，Agent 仍可能将对话和工具结果发给模型提供商，请只使用虚构数据。

### 自定义规则

脚本提供 `def intercept(ctx)`。返回 `True` 放行，`False` 拒绝。在线拦截还可返回字符串 `"confirm"`，由本机用户单独批准本次请求。MCP 离线测试只接受布尔结果。以下规则对每张表分别检查，任意一张不符合都会被拒绝。

```python
def intercept(ctx):
    if ctx["operation"] != "select":
        return False
    return all(
        table == "hive.sales.orders" or table.rsplit(".", 1)[0] == "hive.reports"
        for table in ctx["tables"]
    )
```

| ctx 字段 | 内容 |
| --- | --- |
| `protocol`、`sql` | `trino` 和客户端提交的原始 SQL |
| `operation` | `select`、`insert`、`update`、`delete`、`merge` 或 `ddl`。查询类含 `TABLE`、`VALUES`。DDL 覆盖建表、删表、清空表、部分列变更、创建和删除视图或 Schema 等常见语句 |
| `catalog`、`schema` | 客户端指定的值优先，其次使用代理默认值，未指定时为空字符串 |
| `tables` | SQL 显式引用的表和视图，包含写入目标。使用小写的 `catalog.schema.table`。检查 JOIN、子查询、集合操作和非递归 CTE 中的实际来源 |
| `targets` | 写入或变更的表和视图全名。读操作、仅操作 Schema 的语句为空列表 |
| `schemas` | 涉及的 `catalog.schema` 列表。允许 Schema DDL 时需检查该字段，不能只用 `all(... for t in ctx["tables"])` 判断空列表 |

文件名由 1 至 64 个英文字母、数字、下划线或连字符加 `.py` 组成。只接受当前用户拥有的 UTF-8 普通文件，最大 64 KiB，不允许软链接、硬链接或其他用户可写的文件和目录。建议目录权限 `0700`，文件权限 `0600`。每次调用使用独立的本地 Python 沙箱，不能联网、读写文件或调用 HTTP 脚本的密钥接口。脚本异常、超时或并发超限时拒绝请求。启动时若脚本缺失、内容与保存的指纹不符或语法校验失败，代理无法启动。

### 兼容范围和排查

- 新提交的 SQL 上限为 256 KiB，最多 8192 个词法单元（包括空白、注释和结尾标记），括号深度最多 64 层。这些限制只在开启拦截时生效。请为非全限定表名设置足够的 Catalog 和 Schema。
- 不支持多语句、动态或预处理 SQL、`CALL`、`EXPLAIN`、表函数、限定名函数、递归 CTE 及无法解析的语法。部分客户端会用 `EXECUTE IMMEDIATE` 或预处理语句执行带参数查询，启用拦截后这些请求会失败。不要通过拼接外部输入来规避参数绑定。
- 本地错误码 `42007` 表示语句或上下文无法安全解析，`42008` 表示脚本拒绝，`42009` 表示脚本执行失败或繁忙。三者均未向 Coordinator 提交 SQL。
- 代理只检查语句显式引用的对象，不能展开视图定义、函数内部操作或连接器实际访问的资源。仍需在 Trino 服务端设置最小权限。
