# MacKMS 图文使用指南

MacKMS 把密钥和上游连接信息保存在这台 Mac 的钥匙串里。项目里可以只写引用，运行时再由你授权。首次使用时，建议先用一段测试文字完成密钥注入，整个过程不需要服务器。

先[安装和启用服务](#安装和启用服务)，再按你的用途选择操作。

| 我想做什么 | 从哪里开始 | 怎样确认成功 |
| --- | --- | --- |
| 给一个脚本提供 API 令牌 | [给一条命令注入密钥](#给一条命令注入密钥) | 终端显示 `BILLING_TOKEN 已就绪` |
| 每次运行都传入同一组变量 | [复用环境配置](#复用环境配置) | 用 `-p orders-dev` 一次读到两个变量 |
| 让 Redis 客户端只使用本地凭据 | [通过本机代理连接 Redis](#通过本机代理连接-redis) | 客户端收到 `PONG` |
| 预览请求会转发到哪个地址 | [离线测试 HTTP 路径](#离线测试-http-路径) | 看到改写后的完整 URL |

[查看和结束会话](#查看和结束会话) · [更新与常见问题](#更新与常见问题) · [全部协议和字段](protocols.md)

截图使用 MacKMS 简体中文界面和演示数据。如果示例别名已存在，请另取一个名字，并同步修改后面的引用。

## 安装和启用服务

1. 在 macOS 13 或更高版本上，从 [GitHub Releases](https://github.com/machms/mackms/releases) 下载与这台 Mac 匹配的发行版 DMG。可在「苹果菜单 → 关于本机」查看芯片。Apple 芯片对应 `arm64`，Intel 处理器对应 `x86_64`，以发布页提供的文件为准。
2. 打开 DMG，把 `MacKMS.app` 拖到「应用程序」。推出磁盘映像，再从「应用程序」打开 MacKMS。
3. 点击窗口中间的「启用后台服务」。若左下角显示「等待系统批准」，点击「打开登录项设置」，允许 MacKMS 在后台运行。

![首次启动时左下角显示服务未启用，窗口中央有启用后台服务按钮](screenshots/enable-service.png)

左下角出现绿色圆点和「服务在线」即可继续。「暂无正在运行的代理」是首次启动的正常状态。保存、注入和启动代理时，macOS 会要求本机身份验证。请核对操作内容，只批准自己发起的请求。

### 在终端使用 mkms

只用图形界面配置固定连接或测试 HTTP 路径时，可以跳过这一步。

在菜单栏选「MacKMS → 命令行工具 → 复制 mkms 安装命令」，粘贴到终端执行。脚本会创建 `~/.local/bin/mkms` 链接，无需 `sudo`。如果安装提示需要调整 `PATH`，先执行下面这行。使用 zsh 时也可以将它写入 `~/.zshrc`，让新终端继续生效。

```sh
export PATH="$HOME/.local/bin:$PATH"
```

运行以下两条命令，依次确认版本和后台服务状态。

```sh
mkms version
mkms status
```

## 给一条命令注入密钥

假设程序要从环境变量 `BILLING_TOKEN` 读取令牌。下面先用测试值验证流程。

### 保存一个字段

1. 点击左侧「密钥」，在右侧「全部密钥」页面点「新增密钥」。
2. 在「路径前缀」填 `dev`，在「密钥名称」填 `billing`。确认下方的引用为 `kms://dev/billing/token`。
3. 保留默认的字段名 `token`，在右侧输入测试文字 `demo-only`，点「保存」并完成验证。

<p align="center">
  <img src="screenshots/new-secret.png" width="520" alt="新增密钥表单提供路径前缀、密钥名称和默认字段 token">
</p>

在 `dev/billing` 这一行选择「复制引用 → token」，得到 `kms://dev/billing/token`。最后一段是字段名，前面是条目路径。列表只展示名称和字段。图中的第二条 `dev/maps` 在下一节才需要。

![密钥条目列表中每一行都有复制引用和编辑按钮](screenshots/secrets.png)

### 验证程序拿到了变量

在终端执行下面的命令。`--` 后面是要启动的程序。保留单引号，让新启动的 Shell 读取变量。

```sh
mkms run --env BILLING_TOKEN=kms://dev/billing/token -- \
  /bin/sh -c 'test -n "$BILLING_TOKEN" && echo "BILLING_TOKEN 已就绪"'
```

看到 **BILLING_TOKEN 已就绪**，说明程序收到了非空值。这个检查不会打印令牌。换成自己的程序时，保留 `--` 前面的映射，把 `--` 后面的部分换成程序的启动命令。

> **谁能读到密钥？** `kms://` 会把字段值交给目标程序，它的子进程也可能继承这个值。当前终端不会因这次运行而多出一个变量。请仅运行可信程序，程序写入日志或文件的内容无法通过锁定 MacKMS 撤回。

## 复用环境配置

当订单程序同时需要计费令牌和地图密钥时，可以把两条映射保存成一份 Profile。

1. 回到「全部密钥」，再建一条 `dev/maps`。将默认字段名改为 `api_key` 并保存一个测试值。
2. 点击侧栏「密钥」旁的「＋」，输入 `orders-dev`，点「创建」并验证。选中这个 Profile 后，右侧会显示密钥条目和映射。空 Profile 暂时不能运行。
3. 点「引用已有」，选 `dev/billing` 和 `token`，变量名填 `BILLING_TOKEN`，点「添加映射」。重复操作，将 `dev/maps` 的 `api_key` 映射到 `MAPS_API_KEY`。
4. 核对两行映射，点右下角「保存」并验证。切换 Profile 可以保留各自的映射草稿。「取消」只撤销未保存的映射修改，已经保存的密钥会保留。

若同一 Profile 在别处更新，先对比「未保存的草稿」和「最新版本」。可以放弃草稿，也可以继续编辑草稿，确认映射后再保存。草稿只在当前窗口内保留，锁定或失联时会清空。

![orders-dev 将两个条目的字段映射到 BILLING_TOKEN 和 MAPS_API_KEY，底部可复制命令](screenshots/profile.png)

**在项目下新建密钥**时，直接在 Profile 右侧点「新增密钥」。例如在 `orders-dev` 下输入 `database`，默认路径为 `orders-dev/database`。前缀可以改写或清空。要把字段传入程序，仍需添加并保存映射。跨前缀的映射会标注「引用」。重命名或删除 Profile 都会保留原密钥及其路径，可在「全部密钥」中找到。

界面中的 `python ./xx.py` 是示例启动命令。没有 Python 项目也可以直接验证这份配置。

```sh
mkms run -p orders-dev -- /bin/sh -c \
  'test -n "$BILLING_TOKEN" && test -n "$MAPS_API_KEY" && echo "两个变量均已就绪"'
```

以后换令牌时，点「全部密钥 → 编辑 → 替换」，录入新值并保存。Profile 只记录映射，下次启动程序就会使用新值。要清理练习数据，先删除示例 Profile，再删除自己创建的测试条目。

<a id="mysql-和-redis-的-tls-设置"></a>
## 上游传输与 TLS 设置

在「代理配置」中新增或编辑 MySQL、Redis、Kafka、Trino 或 S3 代理时，可按代理设置上游传输与证书校验。阿里云 OSS 固定使用 HTTPS。保存后重新启动代理即可生效。

- **本地 TLS**（仅 MySQL 和 Redis）位于「基本信息」，默认只接受明文。选择「允许 TLS 和明文」后，MySQL 客户端可用 `SSLRequest`，Redis 客户端可用 `rediss://`。同一回环端口仍接受明文。代理每次启动生成临时自签证书，请确认客户端的证书信任要求。CLI 对应 `local_tls=enabled`。
- **上游传输**（MySQL、Redis、Kafka、Trino、S3）位于「上游信息」，新旧配置都默认使用 TLS 并校验证书。CLI 的 `upstream_transport` 留空或填 `tls` 即可。编辑已有代理时只需修改变更项，未改动的字段和凭据留空会自动保留；可选字段可通过「清空」（保存前可「撤销」）清除，切换到明文等模式时会自动清理不兼容的旧字段。S3 的 `endpoint` 可填 `http://`、`https://` 或裸 `host:port`，实际传输协议由 `upstream_transport` 决定。TLS 握手失败不会自动降级为明文。

在「正在运行」打开调试日志并重连。`reason="tls_certificate"` 表示上游证书校验失败，可根据 `cause` 排查；Trino 的本地错误码 `42003` 也会返回证书或 TLS 记录异常分类。

| 日志 | 处理方法 |
| --- | --- |
| `hostname_mismatch` | 核对上游主机。通过 IP、别名或隧道连接时，在「上游证书域名」填证书包含的域名，如 `db.example.test`。该字段 `tls_server_name` 用于 TLS 握手和名称校验，连接地址保持不变。 |
| `unknown_authority` | 检查服务端证书链和本机对签发 CA 的信任。使用私有或自动生成的证书时，也可固定服务器证书指纹。 |
| `expired`、`not_yet_valid`、`incompatible_usage` | 检查时钟、证书有效期和服务器认证用途。必要时请管理员更换证书。 |
| `fingerprint_mismatch` | 暂停连接，通过可信渠道核对是否更换了证书。 |

**固定证书指纹**时，请管理员在服务器上对实际使用的服务器证书执行 `openssl x509 -in server-cert.pem -noout -sha256 -fingerprint`。核对后将等号右侧的 64 位十六进制值填入「上游证书 SHA-256 指纹」`tls_cert_sha256`，可保留字节间的冒号。不要填写 CA 指纹或私钥。此时代理只信任该服务器证书，仍校验有效期和用途。域名留空时以指纹确认身份，填写后还会验证域名。证书轮换后需重新核对并更新指纹。

**上游未启用 TLS** 时，先核对端口。`upstream.tls_failed` 仅表示 TLS 握手失败，`reason="tls_record"` 表示收到了无效的 TLS 记录（Trino 错误码 `42003` 也会提示检查 `upstream_transport` 和端口）。确认是明文端口且位于可信网络或加密隧道内，才选择「明文」或在 CLI 填 `plaintext`，此时不再需要证书域名和指纹（切换时会自动清理旧值）。明文上游会暴露查询、结果以及凭据（例如 [Redis AUTH 口令](https://redis.io/docs/latest/operate/oss_and_stack/management/security/#authentication)）。启用本地 TLS（仅 MySQL 和 Redis）只保护客户端到本机代理这一段。

## 通过本机代理连接 Redis

客户端只需要连接本机地址，MacKMS 负责用上游凭据连接 Redis。这个例子需要一个支持 TLS 的 Redis 服务，以及有权执行 `PING` 的账号。如果手头没有服务器，可以先[离线测试 HTTP 路径](#离线测试-http-路径)。

### 保存上游连接

1. 展开左侧的「代理配置」，选择「Redis」，在右侧点「新增 Redis 代理」。也可以在「代理配置」总览页点「新增代理」选择协议。
2. 别名填 `dev-redis`，访问策略选「口令认证」。记下**本地端口**，本例为 `16379`。如果已被占用，改用空闲端口，后续客户端也要相应修改。
3. 在「上游信息 · 仅代理」填写服务器证书对应的主机名、**上游端口**和密码。按需填写 ACL 用户名和数据库编号，再点「保存」。图中的 `cache.example.test` 是示例域名，请换成自己的服务器。

<p align="center">
  <img src="screenshots/redis-upstream.png" width="520" alt="Redis 新增代理表单，上方是本地端口 16379，下方是上游主机和上游端口 6379">
</p>

图形客户端可以用[固定连接](#固定连接)，命令行程序可以用[临时会话](#临时会话)。两种方式都使用「口令认证」。切换成「免密」会清除固定凭据，而且能访问该端口的其他本机程序也能使用这个代理。

### 固定连接

1. 在 `dev-redis` 这一行点「连接参数」。将本地用户名设为 `orders`，另设一个本地口令，点「保存」。请勿复用上游密码。

<p align="center">
  <img src="screenshots/redis-local.png" width="540" alt="连接参数显示本地地址 127.0.0.1:16379，固定账号为 orders，底部可以复制临时会话引用">
</p>

2. 回到「代理配置」。看到「固定口令」后，点「启动代理 → 30 分钟」并授权。

![dev-redis 已保存固定口令，启动代理菜单位于连接参数右侧](screenshots/proxies.png)

3. 「连接参数」的「客户端设置」会按协议生成可复制的连接内容：SSH 命令、MySQL 的 JDBC URL 和 Redis URL。内容使用当前填写的本地端口和本地用户名，不含口令。已配置默认数据库或数据库编号时会一并带入，未配置则省略。「正在运行」也提供「复制连接」。

   在 Redis 客户端中填主机 `127.0.0.1`、端口 `16379`、用户名 `orders` 和刚设置的**本地口令**。本机这段连接不启用 TLS，MacKMS 到上游的连接使用 TLS。
4. 在客户端执行 `PING`，应收到 `PONG`。如果已经安装 `redis-cli`，也可以用下面的命令验证，在提示出现后输入本地口令。

```sh
redis-cli -h 127.0.0.1 -p 16379 --user orders --askpass PING
```

### 临时会话

只用 `mkms run` 时，「连接参数」里的固定账号可以留空，也无需手动点「启动代理」。下面的命令使用 `proxy://` 获取本机地址和临时凭据，将口令直接放到 `redis-cli` 读取的 `REDISCLI_AUTH` 变量中。

```sh
mkms run \
  --env REDIS_HOST=proxy://dev-redis/host \
  --env REDIS_PORT=proxy://dev-redis/port \
  --env REDIS_USERNAME=proxy://dev-redis/username \
  --env REDISCLI_AUTH=proxy://dev-redis/password -- \
  /bin/sh -c 'exec redis-cli -h "$REDIS_HOST" -p "$REDIS_PORT" --user "$REDIS_USERNAME" PING'
```

收到 `PONG` 后命令退出，这次会话随之结束。长时间运行的命令最多持有会话 8 小时。要为自己的程序准备变量，可点「连接参数 → 复制 mkms run 引用」，按程序实际读取的变量名调整左侧名称。

## 查看和结束会话

展开「代理配置」下的协议，点击配置名可定位到右侧对应行。条目较多时可在侧栏上下滚动。运行中的配置名前有小绿点，停止后绿点消失。打开「正在运行」可查看本地地址。下图中的 `dev-redis` 有一个固定口令会话和一条连接。客户端断开后，连接数可以降到 0，授权仍可能有效。

![正在运行页面显示来源、连接数、本地地址和持续运行状态，右边有调试日志和管理菜单](screenshots/running.png)

| 目的 | 操作 | 影响 |
| --- | --- | --- |
| 停止某次命令的访问 | 「管理 → 撤销会话」并核对会话 ID | 只断开这个临时会话 |
| 结束固定口令访问 | 「管理 → 停止固定口令连接」 | 其他临时会话继续，固定连接参数保留 |
| 停止整个 Redis 代理 | 「管理 → 停止代理」或 `mkms proxy stop dev-redis` | 断开该代理的所有连接，保留配置 |
| 立即锁定并断开所有代理 | `mkms lock` | 撤销全部代理会话，解锁后需重新启动 |

**关闭窗口或锁定 Mac 屏幕，已授权的代理仍会运行。** 如果看到下图，点「解锁」可继续管理，点「停止所有代理」可立即断开。要退出后台服务，右击菜单栏里的 MacKMS 叠层图标，选「退出后台服务…」并确认。

![MacKMS 已锁定时仍提示代理正在运行，可选择停止所有代理或解锁](screenshots/locked.png)

## 离线测试 HTTP 路径

这个练习只检查转发地址，不需要真实服务器或密钥。试匹配不会发送请求，也不会执行脚本。

1. 打开「代理配置 → 新增代理 → HTTP / HTTPS」。在「接入设置」填写别名 `shop-dev`，选择「独立端口」，本例用 `18081`。
2. 将输入 Host 改为 `orders.test`，输出 Host 填 `https://orders.example.com`。点击「配置路径规则与脚本 → 新增规则」。
3. 规则名填「订单列表」，方法选 `GET`，匹配方式选「精确」，Path 填 `/orders`，输出 Path 填 `/v2/orders`。
4. 点右上角「试匹配」展开底部面板。填入 `orders.test`、`GET` 和 `/orders?page=2`，再点面板里的「试匹配」。

![订单列表规则将 /orders 改写为 /v2/orders，底部离线试匹配结果保留了 page=2](screenshots/http-route.png)

结果应显示「命中 · 订单列表」，目标为 `https://orders.example.com/v2/orders?page=2`。把路径换成 `/health` 再试一次，结果会变成「原样转发」，目标为 `https://orders.example.com/health`。**未命中路径规则仍会转发到已配置的输出 Host。**

练习结束可以关闭窗口并放弃草稿。要实际接入，请先换成自己的服务地址，再点「核对并保存 → 授权并保存」。客户端令牌、共享端口和脚本示例见 [HTTP 代理接入与调试](http-usage.md)。

## 更新与常见问题

从 `0.1.12-beta` 起，选择「MacKMS → 检查更新…」会从 `updates.machms.dev` 获取并验证签名清单。应用启动时不会自动检查。

有适用的新版时，点「下载更新」。可选择「保存 DMG…」稍后安装，也可先保存工作、结束依赖代理的任务，再点「安装并重启…」。确认后应用重新检查清单和安装包，验证通过后才停止代理并替换应用。更新后需要手动启动代理。

| 遇到的情况 | 处理方法 |
| --- | --- |
| 旧版提示 GitHub 限制访问 | 点「查看发布说明」，从 [GitHub Releases](https://github.com/machms/mackms/releases) 手动安装 `0.1.12-beta` 或更高版本，即可使用独立更新服务。 |
| `0.1.12-beta` 提示清单已过期 | 点「查看发布说明」，手动安装 `0.1.13-beta` 或更高版本。新版支持长期有效的签名清单。 |
| 更新已暂停，或清单验证失败 | 确认 Mac 日期和时间正确，稍后再点「重新检查」。暂停期间无法通过应用下载或安装更新。 |
| 终端找不到 `mkms` | 确认执行过安装命令，再检查 [PATH 设置](#在终端使用-mkms)。要移动应用，请先从「命令行工具」复制并执行卸载命令，移动后再重新安装命令行工具。 |
| 引用找不到或变量重复 | 用 `mkms secret info dev/billing` 检查字段名。检查 Profile、`--env`、引用文件和当前 Shell 中已有的引用，确保同一变量只声明一次。 |
| Redis 没有「启动代理」按钮 | 「口令认证」下先在「连接参数」保存本地用户名和口令。已经显示「停止直连」时，固定连接已获授权。 |
| Redis 连接失败 | 在「正在运行」核对端口和授权时间。确认客户端同时发送本地用户名和口令。点终端图标，选「连接与转发」，重试后查看日志。排查完毕将日志切回「关闭」，只关窗口仍会记录。 |
| 升级后提示服务未连接 | 先点「重新连接」。仍然失联时选「修复后台服务… → 修复并重启」。若提示版本不一致，选「更新后台服务 → 更新并重启」。修复或更新会断开所有代理。 |

## SSH 和业务录制

新增 SSH 代理后，可以运行 `mkms ssh 别名`。未填写主机指纹时，会检查本机的 `known_hosts`。在「审计记录」按代理名或事件搜索授权历史。在代理的「连接参数 → 业务载荷」中选择录制目录、范围和保留时间。默认关闭，启用后「正在运行」会显示红点。请先阅读 [SSH 接入、审计与录制](recording.md) 中的敏感信息说明。

更多用法见 [项目配置示例](examples/kms.yaml)、[Trino 连接与 SQL 拦截](trino.md) 和 [命令行参考](../README.md)。需要帮助时可联系 [help@machms.dev](mailto:help@machms.dev)，请勿附上真实密钥、口令或未脱敏的业务日志。
