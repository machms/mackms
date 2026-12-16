# 用 Python 连接 Trino

Python 连接本机的 `http://127.0.0.1:18082`。MacKMS 验证本地凭据，通过 HTTPS 连接指定的 Coordinator，并用上游用户名和密码或 JWT 进行认证。Python 进程只持有本地凭据。

## 新增代理

1. 在「代理配置 → 新增代理 → Trino」填写别名，例如 `dev-trino`。本地端口默认 `18082`。
2. 上游主机填写证书对应的域名或 IPv4 地址，例如 `trino.example.com`。端口单独填写，默认 `8443`。Coordinator 的证书必须受本机信任。
3. 填写上游用户名。选择 `PASSWORD` 时输入密码，选择 `JWT` 时只输入令牌内容，省略 `Bearer ` 前缀。可选填 Catalog 和 Schema，客户端显式指定的值优先。
4. 保存后，在下方两种方式中选择一种。也可以用 `mkms proxy add dev-trino --type trino --port 18082` 创建配置。

本地连接采用明文 HTTP，请使用独立的本地口令，避免将回环请求交给系统代理或 SOCKS 代理。以下示例使用 [Trino Python 客户端](https://github.com/trinodb/trino-python-client/releases/tag/0.340.0)，可在项目的虚拟环境中运行 `python -m pip install 'trino==0.340.0'`。如果环境设置了 `SOCKS_PROXY`，请在启动示例前取消该设置。

## 方式一　固定账号和口令

在代理的「连接参数」里设置本地用户名和口令，保存后点击「启动代理」并选择授权时长。口令支持不含空格的可见 ASCII 字符。启动后可以直接运行 Python 脚本。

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

`allow_insecure_auth=True` 用于客户端到本机代理的 HTTP Basic 认证，只在连接本机时启用。上游仍校验 TLS 证书。驱动要求启用本地 TLS 时，请改用支持本机 HTTP 的客户端。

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
- 代理仅接受配置的 HTTPS 主机和端口返回的标准排队、执行与部分取消地址。如果 Coordinator 位于反向代理之后，请确保它返回的地址与配置的外部 HTTPS 地址一致。跨域链接、HTTP 降级、重定向和查询 ID 变化都会被拒绝。
- 完成、取消、授权撤销或本地链接闲置 15 分钟后，旧链接失效。上游可能更早结束闲置查询。端口只提供查询协议，不代理 Web UI、管理接口或对象存储下载。
- 每页解压后最多 16 MiB，整个查询可以有多页。代理不协商 Spooling。若执行写入语句时发生网络或响应处理错误，请先检查上游执行状态，避免重复提交。
