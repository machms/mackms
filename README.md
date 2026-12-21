# MacKMS for macOS

**[图文使用指南](docs/user-guide.md)** · [下载 MacKMS](https://github.com/machms/mackms/releases)

原生 SwiftUI 应用和 `mkms` 命令行共用当前登录用户的后台服务 `kmsd`。可注入的密钥与仅供代理使用的连接配置分开管理。只有 `kmsd` 配有项目专属的 Data Protection Keychain 访问组。

[协议一览](docs/protocols.md) · [HTTP 使用说明](docs/http-usage.md) · [Trino 接入指南](docs/trino.md) · [许可证](LICENSE)

支持邮箱 `help@machms.dev`

## 首次使用

1. 打开 DMG，将 `MacKMS.app` 拖入 `Applications`，推出镜像后从「应用程序」打开。
2. 在应用里点「启用后台服务」。若系统要求确认，在「系统设置 → 通用 → 登录项与扩展」允许该后台项目。服务运行时，菜单栏会显示 MacKMS 的叠层图标。关闭管理窗口不会自动关掉已授权的代理。
3. 需要使用终端时，从菜单栏「MacKMS → 命令行工具 → 复制 mkms 安装命令」复制命令，在终端执行。安装到「应用程序」时，也可以直接运行下面的脚本。

```sh
/bin/bash /Applications/MacKMS.app/Contents/Resources/install-mkms.sh
```

安装脚本为当前用户创建 `~/.local/bin/mkms`，指向包内的签名工具。无需 `sudo`，在同一位置更新应用后链接继续生效。如果脚本提示调整 `PATH`，请执行 `export PATH="$HOME/.local/bin:$PATH"`。使用 zsh 时可将这一行加入 `~/.zshrc`，让新终端也能找到命令。旧版用户可移除此前手动添加的 `MacKMS.app/Contents/Helpers` 路径。

```sh
mkms version
mkms status
mkms open
```

管理界面的「密钥」用于添加密钥条目和环境配置（Profile）。「代理配置」用于保存完整的上游信息和本地访问策略。「正在运行」每两秒刷新一次，支持查看本地端口、来源、活动连接和最早到期时间，撤销单个会话或停止整个代理。保存、删除、注入、解锁和启动代理需经 macOS 本机身份验证。只在自己发起请求时批准。

### 更新应用和后台服务

在主应用菜单选择「MacKMS → 检查更新…」。从 `0.1.12-beta` 起，应用从 `updates.machms.dev` 获取签名清单和安装包。只有版本高于本机、系统版本和处理器架构都匹配时才提供下载。检查和下载期间，当前代理继续运行。

`0.1.13-beta` 起支持长期有效的签名清单。即使超过 30 天没有新版本，仍可正常检查更新。如果 `0.1.12-beta` 提示清单过期或验证失败，可点「查看发布说明」手动升级一次。

手动检查更新时会发送 MacKMS 版本、macOS 版本和处理器架构，用于统计版本分布。统计按检查次数汇总，不生成设备标识。下载和安装前复核均不发送这三个字段。

1. 点击「下载更新」。应用按本机架构选择 DMG，检查 SHA-256、Developer ID 签名和 Apple 公证。
2. 从可写的 `/Applications/MacKMS.app` 或 `~/Applications/MacKMS.app` 运行时，可点「安装并重启…」。先保存编辑内容并结束依赖代理的工作。确认后应用会重新验证签名清单和安装包，再替换应用并启动新版。先前启用的后台服务会重新注册，代理需手动启动。
3. 要稍后安装，或当前位置不支持直接更新，点「保存 DMG…」。关闭更新窗口会清理未另存的临时下载。

**手动安装**适用于旧版检查更新时遇到 GitHub 访问限制、当前目录不可写或直接更新失败。可点「查看发布说明」前往 [GitHub Releases](https://github.com/machms/mackms/releases) 下载对应架构的 DMG。退出主应用后，后台服务 `kmsd` 仍可继续运行。若菜单栏有 MacKMS 叠层图标，右击后选择「退出后台服务…」并确认。打开 DMG，替换「应用程序」里的 MacKMS，再从该目录打开。

旧版后台可能没有菜单栏图标。安装后根据窗口提示操作。

- **服务未连接**时，先点「重新连接」。仍然失联时，点「修复后台服务… → 修复并重启」，让系统重新注册新版服务。
- **后台版本不一致**时，点「更新后台服务 → 更新并重启」。如果显示「已锁定」，先解锁查看服务状态。
- **等待系统批准**时，点「打开登录项设置」，允许 MacKMS 在后台运行。

重新连接不会中断已有会话。退出、修复或更新后台服务都会停止所有代理并结束会话，保留已保存的密钥和配置。

### 卸载 mkms

移走应用前，从同一菜单选择「复制 mkms 卸载命令」并在终端执行，或运行以下命令。

```sh
/bin/bash /Applications/MacKMS.app/Contents/Resources/install-mkms.sh --uninstall
```

卸载只移除指向这份应用的链接。安装和卸载都保留同名文件、其他链接、Shell 配置、应用、后台服务和钥匙串数据。已安装的旧版缺少脚本时，可在源码根目录执行 `./scripts/install-mkms.sh` 或 `./scripts/install-mkms.sh --uninstall`，它们对应 `/Applications/MacKMS.app`。

## 语言和版本

MacKMS 支持简体中文和英文，默认跟随 macOS 的语言偏好。可在「系统设置 → 通用 → 语言与地区 → 应用程序」为 MacKMS 单独选择语言，重新打开应用后生效。后台的授权原因和错误提示跟随发起操作的客户端。密钥路径、配置名、脚本和环境变量名保持原样。

`mkms` 按 `LC_ALL`、`LC_MESSAGES`、`LANG` 的顺序读取第一个非空值。中文和英文分别使用对应语言，`C` 和 `POSIX` 使用英文。未设置或不支持的语言回退到系统偏好。只想临时切换一次时，可以这样运行。

```sh
LC_ALL=zh_CN.UTF-8 mkms help
LC_ALL=en_US.UTF-8 mkms help
```

可通过 `mkms version` 查看当前版本，两种语言下的命令语法和版本号一致。

## 只给一次命令注入

```sh
mkms secret add dev/billing --fields token
mkms secret list
mkms secret info dev/billing

# 检查本次执行是否拿到了变量，不打印内容
mkms run --env BILLING_TOKEN=kms://dev/billing/token -- \
  /bin/sh -c 'test -n "$BILLING_TOKEN"'

mkms secret update dev/billing --fields token
```

值通过终端隐藏输入或 GUI 安全输入框录入。`secret add` 默认字段为 `token`。多字段用 `--fields username,password`，只更新其中一个字段时可以单独指定。`info` 只显示字段引用。`mkms secret remove dev/billing` 会删除整个条目。

点击侧栏的「密钥」可查看全部条目，包括未关联 Profile 的密钥。在右侧点「新增密钥」即可创建。要删除单个字段，点条目右侧的「编辑」，在「可注入字段」中点击对应行的「删除」。保存前可以撤销。条目至少保留一个字段。若字段仍被环境配置或 HTTP 代理引用，请先修改相应映射或变量绑定。

`mkms run` 将引用解析到目标程序的环境中并执行 `execve`，父 Shell、同一终端的后续命令及并行命令不会继承这次注入。目标程序及其子进程可自行复制、打印和持久化密钥，调试器、具备系统权限的观察者也可能读到。已注入的值无法撤回，输出不会自动脱敏。请只执行可信程序和项目代码。要让应用始终拿不到上游凭据，使用仅代理条目。

### 复用环境配置（Profile）

点击侧栏「密钥」旁的「＋」新建 `orders-dev`，可先保存名称，再在右侧配置。此页新增密钥时会预填 `orders-dev/` 前缀，可修改或清空。点击「引用已有」能跨 Profile 使用同一条密钥，保留原路径。重命名 Profile 也会保留已有路径。

在「环境变量映射」中选择条目和字段，填写程序要读取的变量名。至少保存一条有效映射后，即可在任意工作目录按名称调用。配置只保存映射，后续运行会读取轮换后的字段。

| 条目路径 | 字段 | 环境变量名 |
| --- | --- | --- |
| `dev/billing` | `token` | `BILLING_TOKEN` |
| `dev/maps` | `api_key` | `MAPS_API_KEY` |

```sh
mkms run -p orders-dev -- python ./xx.py
```

`-p` 的完整写法是 `--profile`。`mkms` 读取分隔符 `--` 后启动 Python，脚本收到的 `sys.argv[0]` 是 `./xx.py`。可与 `--env`、`--env-file` 或已有引用合用。重复声明、缺少字段或授权取消会终止整个操作。删除 Profile 会保留密钥条目。`mkms run dev` 仍按项目文件中的脚本名运行。

## 代理配置与会话

展开侧栏的「代理配置」可按协议查看配置。点击协议可直接新增该类型的代理，点击配置名可定位到右侧对应行。列表较长时可上下滚动。名称左侧的绿点表示代理正在运行，停止后绿点消失。

代理监听 `127.0.0.1`，默认使用 `session`。以下示例使用命令行管理代理。新增时可省略 `--port`，使用该协议的[默认本地端口](docs/protocols.md)。表单中的 `port` 是远端端口，新建时回车可采用提示的默认值。数据库、Trino、Redis、Kafka 和对象存储上游默认使用 TLS 并校验证书。SSH 校验主机密钥。可选字段留空后回车。

MySQL、Redis、Kafka、Trino 和 S3 可配置[上游传输与 TLS 设置](docs/user-guide.md#上游传输与-tls-设置)（本地 TLS 仅适用于 MySQL 和 Redis；阿里云 OSS 固定使用 HTTPS）。只有上游端口明确不支持 TLS 且网络可信时才选择 `plaintext`。明文连接可能泄露数据和凭据。TLS 握手失败时代理不会自动改用明文。

```sh
mkms proxy add dev-db     --type mysql      --port 13306
mkms proxy add dev-trino  --type trino      --port 18082
mkms proxy add dev-cache  --type redis      --port 16379
mkms proxy add dev-shell  --type ssh        --port 12222
mkms ssh dev-shell
mkms proxy add dev-files  --type aliyun-oss --port 19000
mkms proxy add dev-bucket --type s3         --port 19001
mkms proxy add dev-events --type kafka      --port 19092
mkms proxy list
mkms proxy info dev-db
```

| 类型 | Keychain 保存的上游信息 | 会话模式下提供给应用的字段 |
| --- | --- | --- |
| `mysql` | 主机、端口、用户名、密码、可选默认库（客户端未指定库时使用） | `host`、`port`、`username`、`password` |
| `ssh` | 主机、端口、用户名、私钥或密码，可选主机指纹、跳板链和转发白名单 | `host`、`port`、`username`、`password` |
| `trino` | Coordinator 主机、端口、用户名、密码或 JWT（或无密码 `NONE`），可选默认 Catalog、Schema 及上游传输/TLS 设置 | `host`、`port`、`username`、`password`、`session_token` |
| `redis` | 主机、端口、可选 ACL 用户、密码、可选 DB 及上游/本地 TLS 设置 | `host`、`port`、`username`、`password` |
| `aliyun-oss` / `s3` | Endpoint、区域、桶、AK/SK，可选临时令牌和 RFC3339 到期时间（S3 可选上游传输/TLS 设置；OSS 固定 HTTPS） | `endpoint`、`bucket`、`access_key_id`、`secret_access_key`、`session_token` |
| `kafka` | 逗号分隔的全部 broker 地址、SASL 机制（或无认证 `NONE`）、用户名与密码（SASL 时必填）及上游传输/TLS 设置 | `bootstrap_servers`、`username`、`password` |
| `http` | 每个输入 Host 的固定输出地址、规则、变量引用与可选脚本 | `base_url`、`session_token`、共享端口的 `app_id` |

在「代理配置 → 新增代理 → HTTP / HTTPS」管理 HTTP 应用。独立端口默认 `18081`。每个输入 Host 只转发到一个带 `https://` 或 `http://` 的地址。只有 Path 可使用正则，未匹配时保留路径和查询串，跳过脚本与替换。明文 HTTP 只适用于无需保密的数据。详见[接入、模拟与验证](docs/http-usage.md)。

### 重命名代理

先停止该代理，在「代理配置」中点「重命名」并完成本机认证。也可以运行 `mkms proxy rename dev-cache team/cache`。上游凭据、本地口令、端口和规则会保留。新别名不能与现有密钥或代理重名，HTTP 应用别名不能包含斜杠。

改名后请同步更新外部命令、`proxy://` 引用、`kms.yaml` 或 `kms.toml`。共享 HTTP 端口的客户端还需更新 `X-KMS-App`。旧名不再指向这个代理。

### 在客户端保存固定连接参数

1. 在「代理配置」保存使用「口令认证」的代理，点击这一行的「连接参数」。填入自行设定的本地凭据。请勿复用上游账号和密码。
2. 在客户端配置一次本地地址和凭据。Redis、MySQL、SSH、Kafka、Trino 使用本地用户名和口令。Redis 需同时发送两者。Trino 使用 HTTP Basic，见 [Python 连接示例](docs/trino.md)。S3 和 OSS 可用本地 AK `mackms` 和自设令牌作为 SK。HTTP 及沿用旧接法的对象存储客户端将令牌填入 `X-KMS-Session` 请求头。HTTP 共享端口还需填写 `X-KMS-App`，同组的令牌不能重复。
3. 点击「启动代理」，选择 30 分钟、1 小时、8 小时或「持续运行至关机」并授权。到期后可用相同参数再次启动，无需执行 `mkms run`。点击「停止直连」只撤销固定口令对应的授权。

已创建的代理也可直接打开「连接参数」。本地地址固定为 `127.0.0.1`。端口、用户名、口令或令牌都能单独修改，无需重新填写上游信息。**已保存的口令或令牌留空会保留原值**，输入新值可替换，点击「清除」需单独确认。只用 `mkms run` 时可不设置固定凭据。

支持免密的协议可在同一窗口切换访问策略。切换为免密会清除固定凭据。S3 和 OSS 还可修改客户端桶名模式。HTTP 同一共享组须使用同一端口。独立 HTTP 应用改端口时，默认的回环输入 Host 随端口更新，自定义 Host 保留。

保存有效改动会停止这个代理，其他代理不受影响。重新启动后，请同步修改客户端使用的端口或凭据。

### 复制连接命令

SSH、MySQL 和 Redis 的「连接参数」会按当前本地端口、访问策略和本地用户名生成 `ssh user@127.0.0.1 -p 端口`、`jdbc:mysql://127.0.0.1:端口/库名` 或 `redis://127.0.0.1:端口/编号`，「正在运行」中也可「复制连接」。已配置默认数据库或编号时才会带入。内容不含任何口令、令牌、私钥或上游凭据。口令认证的 SSH 尚未设置固定账号时会提示补充。

### 用 mkms run 注入临时凭据

在「连接参数」中点击「复制 mkms run 引用」获取 `proxy://` 引用。每次启动都会生成独立的临时凭据，不会自动启用或导出固定口令。多个会话可以共用端口，主命令退出、撤销或满 8 小时后，该会话的连接会被关闭。最后一个会话结束后停止监听。应用保持前台运行，避免父进程启动后台任务后立即退出。

```sh
mkms run \
  --env DB_HOST=proxy://dev-db/host \
  --env DB_PORT=proxy://dev-db/port \
  --env DB_USERNAME=proxy://dev-db/username \
  --env DB_PASSWORD=proxy://dev-db/password \
  -- ./bin/orders
```

也可以在业务项目根目录使用以下三种形式。示例引用了 `dev/billing`、`dev-db`、`dev-cache`，按实际需求删减。测试验证三份示例会生成一致的变量映射。

- 使用 [引用文件示例](docs/examples/.env.kms.example)，保存为 `.env.kms` 后执行 `mkms run --env-file .env.kms -- ./bin/orders`。支持空行、整行注释和 `NAME=引用`。
- 使用 [YAML 项目配置](docs/examples/kms.yaml)，保存为 `kms.yaml` 后执行 `mkms run dev`。使用 `version: 1` 和 `proxies`。可以省略 `prefix`，例如 MySQL 默认生成 `DB_HOST`、`DB_PORT`、`DB_USERNAME` 和 `DB_PASSWORD`。
- 继续使用 [TOML 项目配置](docs/examples/kms.toml) 和 `mkms run dev`。沿用 `[proxy.mysql]` 和显式 `prefix = "DB"` 等写法。

`mkms run 脚本名` 要求当前目录只放一份 `kms.yaml` 或 `kms.toml`，同时存在时会拒绝执行。两种格式都只接受项目引用、代理别名、变量前缀和脚本。自定义变量名或同协议的多份配置使用 `env` 显式映射。脚本使用字符串或参数数组，带空格的参数请用数组。没有自动 Shell 展开。

已有环境中的完整 `kms://` 或 `proxy://` 引用也会参与解析。重复变量、缺失字段或无权引用任何一项时，整条命令取消。别名和字段名属于可见元数据，请勿包含真实地址、账号或密钥。

## 免密代理和日常操作

HTTP 和 Trino 始终需要认证。其他代理需显式配置为 `loopback` 才能免密启动。**所有能连接到该端口的本机程序都能借用该账号权限**。包括其他登录用户运行的程序。该模式适合可信开发机上无法传递临时口令的客户端。

```sh
# 只改本地策略，无需重新输入远端凭据
mkms proxy update dev-cache --access loopback
mkms proxy start dev-cache --access loopback --ttl 30m
mkms proxy status
mkms proxy restart dev-cache --ttl 15m
mkms proxy stop dev-cache
mkms proxy update dev-cache --access session
```

- `start` 可接多个别名。`restart` 仅允许一个正在运行的免密代理，并会断开现有连接。默认 30 分钟。可用 `--ttl` 指定 1 秒至 8 小时，或用 `--until-shutdown` 持续运行，例如 `mkms proxy start dev-cache --access loopback --until-shutdown`。两项不能同时使用。
- `mkms session list` 只列出会话 ID 和代理别名。使用 `mkms session revoke <ID>` 撤销。`mkms proxy stop --all` 关闭所有代理。
- `mkms proxy update dev-db` 支持局部更新：无额外参数时逐项提示，直接回车保留已配置项；使用 `--fields f1,f2` 仅更新指定上游字段（可选字段回车可清空）；带 `--port`、`--access` 或 `--bucket-mode` 时只更新指定的本地设置。切换模式（如改为 `plaintext`、Kafka `NONE`、Trino `NONE` 或切换 SSH 密码/私钥）会自动清理不兼容的旧字段。`mkms proxy remove dev-db` 删除条目。更新或删除会关闭相关代理。

### 熄屏、锁定与持续运行

| 操作 | 对已启动代理的影响 |
| --- | --- |
| 关闭管理窗口或退出 GUI | 后台继续运行 |
| 右击菜单栏叠层图标，选择「退出后台服务…」并确认 | 停止代理并退出 `kmsd`，保留系统注册。已打开的窗口暂停自动连接。点击「重新连接」、重新启动应用或执行需要服务的 `mkms` 命令会按需启动服务 |
| 熄屏或系统锁屏 | 锁定管理界面，所有已授权代理继续运行。短期授权仍按时到期，免密端口在锁屏期间仍可被本机程序使用 |
| 整机睡眠 | 睡眠期间无法保证网络可用，唤醒时立即清理过期授权。客户端可能需要重连 |
| 执行 `mkms lock` | 锁定 MacKMS、撤销所有会话并断开全部代理连接。已保存的配置保留。解锁后需要重新启动代理 |
| 切换用户、注销、关机或重启后台服务 | 停止所有代理，下一次登录不会自动启动 |

管理界面锁定时可直接点击「停止所有代理」。在 GUI 解锁或执行 `mkms unlock` 后可重新管理配置。「持续运行至关机」仅对本次启动生效，不延长上游凭据寿命。S3 和 OSS 使用 STS 时，代理授权最晚在临时凭据到期时结束。

### 审计和录制

在「审计记录」搜索授权、撤销、认证失败和配置变更。业务录制默认关闭，可在每个代理的「连接参数」里单独启用。运行时红点表示正在录制。锁屏后已授权的代理仍会录制，手动锁定会停止代理。详见 [SSH 接入、审计与录制](docs/recording.md)。

### 调试日志和 SQL 拦截

在「正在运行」点击代理行的终端图标，选择「连接与转发」查看运行日志。所有协议默认关闭日志。Trino 可单独授权「含 SQL 和结果」，显示 SQL、每页长度和结果片段。详细日志可能含敏感业务数据，仅在本机内存中保留。关闭窗口会继续记录，关闭日志、锁屏或停止代理会清空。

在 Trino 的「连接参数 → SQL 拦截」可创建只读和库表白名单示例，或从 `~/Library/Application Support/MacKMS/Interceptors/trino/` 选择自己的 Python 脚本。开启后解析失败或脚本未明确允许的语句不会送往上游。详见[调试与脚本配置](docs/trino.md#调试日志)。

### 用 Agent 编写 Trino 拦截脚本

打开「MacKMS → 设置…」，复制 MCP 配置到支持 stdio 的 Agent。也可指定应用内的 `mkms` 为命令，参数填 `mcp`。Agent 可读取内置示例、解析模拟 SQL、在本机沙箱测试脚本并另存新草稿，无需连接数据库或启用后台服务。

可以直接告诉 Agent「只允许查询 hive.reports，禁止访问其中的 employee_salary。请测试跨库 JOIN、子查询和写操作，并将通过测试的脚本另存为 reports_reader.py」。在「连接参数 → SQL 拦截」选择草稿，点击「查看脚本」核对，保存后重启代理。详见[接入配置和测试示例](docs/trino.md#用-mcp-编写和测试脚本)。

## 协议接入范围

代理默认保留业务名称和数据，处理认证、连接地址及必要的协议校验。Kafka 仍将 Broker 地址映射到本机，HTTP 路径改写和脚本按已配置的规则运行。

本地使用回环连接。MySQL 和 Redis 可开启本地 TLS，SSH 双端独立握手。TCP 端口不按客户端进程身份授权。会话口令在有效期内可由持有者使用。上游的授权范围仍由其账号权限决定。查询结果、错误内容或系统网络观测可能暴露上游身份，例如 `SELECT USER()`。

| 协议 | 本地接法和范围 |
| --- | --- |
| [SSH](docs/recording.md) | 支持交互终端、exec、SFTP 和跳板链。本地转发需逐个允许目标，拒绝反向转发、Agent 转发和 X11。 |
| MySQL | TCP，可选 `local_tls=enabled` 兼容 SSLRequest，支持本地 `mysql_native_password` 的驱动。免密使用 `kms` 和空密码。支持常用查询、事务和预处理协议，拒绝换用户、复制指令及 `LOCAL INFILE`。未覆盖所有 JDBC 和连接池组合。 |
| [Trino](docs/trino.md) | 本地 HTTP，默认 `127.0.0.1:18082`，固定账号或临时会话。上游默认 HTTPS（支持证书域名、指纹固定或显式明文 HTTP），支持密码、JWT 或无密码（`NONE`，仅发送 `X-Trino-User`）。使用 Direct 协议提交 SQL、分页、心跳和取消。分页地址按当前配置协议严格校验并绑定授权，暂不支持 Spooling。 |
| Redis | RESP2/3，首条 `AUTH` 或 `HELLO … AUTH`。免密可直接发命令。支持单节点和单一稳定入口，不支持原生 Cluster、Sentinel、重新认证或 `RESET`。 |
| 阿里云 OSS | 录入地域域名，例如 `oss-cn-hangzhou.aliyuncs.com`，区域填 `cn-hangzhou`。上游固定使用 HTTPS、真实桶域名与 OSS V4。 |
| S3 兼容服务 | 上游需支持 path-style 和 SigV4，可使用自定义端口。`endpoint` 支持 `http://`、`https://` 或裸 `host:port`，实际传输协议由 `upstream_transport` 决定（默认 TLS 并校验证书，支持证书域名、指纹固定或显式明文）。未逐家验证云厂商兼容性。 |
| Kafka | 配置须包含实际广播的每个 `host:port`，最多 32 个。第一个是本地 bootstrap，其余映射到动态回环端口。本地会话用 `SASL_PLAINTEXT` 和 `SCRAM-SHA-256`，免密用 `PLAINTEXT`。上游支持 `SASL_SSL`、`SASL_PLAINTEXT`、`SSL` 和 `PLAINTEXT`（默认 TLS 并校验证书，机制支持 `PLAIN`、`SCRAM-SHA-256`、`SCRAM-SHA-512` 或 `NONE`）。只开放部分生产、消费组和元数据协议版本，暂不支持事务与管理操作。 |

### S3 和阿里云 OSS 的客户端桶名

在「代理配置」中新增或编辑代理，选择「客户端桶名」。每个代理只允许访问配置中绑定的一个桶。假设上游桶为 `reports`，本地 Endpoint 为 `http://127.0.0.1:19001`，客户端使用 path-style 寻址。

| 选项 | 客户端路径示例 | ListObjectsV2 成功响应 |
| --- | --- | --- |
| 使用原桶名（新建默认） | `/reports/a.csv` | 原样返回响应体，客户端可见真实桶名 |
| 别名 files（实验性） | `/files/a.csv` | 仅将列表顶层的桶名改为 `files`，可能影响兼容性 |

也可以单独修改此选项，无需重新输入上游凭据。保存时会断开该代理的连接，重新启动后生效。

```sh
mkms proxy update dev-bucket --bucket-mode original
mkms proxy info dev-bucket
```

启用实验性别名使用 `--bucket-mode alias`。未记录模式的旧配置继续使用 `files`，更新其他设置时保留已有选择。`mkms run` 的 `proxy://dev-bucket/bucket` 自动提供所选桶名。固定连接的客户端需同步修改桶名。

会话模式支持[本地 AK/SK 签名](docs/recording.md#对象存储与-mysql)，也可沿用 `X-KMS-Session` 和 `session_token`。请显式配置本地凭据和区域，关闭自动区域发现。支持单对象读、查头、上传、Range 与 ListObjectsV2。暂不支持删除、分片、预签名 URL、`aws-chunked` 和回调。临时凭据到期后须更新。MacKMS 只通过 XPC 管理配置，对象存储转发保留原协议的 HTTP 方法与状态。

## 许可证

MacKMS 的原创代码以 [GNU 通用公共许可证第 3 版](LICENSE) 授权，仅适用第 3 版（`GPL-3.0-only`）。第三方依赖沿用各自的许可证。

MacKMS is licensed under the GNU General Public License, version 3 only (GPL-3.0-only). See [LICENSE](LICENSE) for the full terms and warranty disclaimer.
