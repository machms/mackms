# MacKMS for macOS

原生 SwiftUI 应用和 `mkms` 命令行共用当前登录用户的后台服务 `kmsd`。可注入的密钥与仅供代理使用的连接配置分开管理。只有 `kmsd` 配有项目专属的 Data Protection Keychain 访问组。

[协议一览](docs/protocols.md) · [HTTP 使用说明](docs/http-usage.md) · [新增协议指南](docs/develop-protocol.md) · [许可证](LICENSE)

支持邮箱 `help@machms.dev`

## 首次使用

1. 打开 DMG，将 `MacKMS.app` 拖入 `Applications`，推出镜像后从「应用程序」打开。开发时也可使用 `build/MacKMS.app`。
2. 在应用里点「启用后台服务」。若系统要求确认，在「系统设置 → 通用 → 登录项与扩展」允许该后台项目。关闭管理窗口不会自动关掉已授权的代理。
3. 命令行工具位于 `MacKMS.app/Contents/Helpers/mkms`。将同一份应用的工具目录加入当前终端的 `PATH`。从构建目录试用时，把第一行改为 `KMS_APP="$PWD/build/MacKMS.app"`。

```sh
KMS_APP=/Applications/MacKMS.app
export PATH="$KMS_APP/Contents/Helpers:$PATH"
mkms version
mkms status
mkms open
```

管理界面的「密钥」用于添加密钥条目和环境配置（Profile）。「代理配置」用于保存完整的上游信息和本地访问策略。「正在运行」每两秒刷新一次，支持查看本地端口、来源、活动连接和最早到期时间，撤销单个会话或停止整个代理。保存、删除、注入、解锁和启动代理需经 macOS 本机身份验证。只在自己发起请求时批准。

## 语言和版本

MacKMS 支持简体中文和英文，默认跟随 macOS 的语言偏好。可在「系统设置 → 通用 → 语言与地区 → 应用程序」为 MacKMS 单独选择语言，重新打开应用后生效。后台的授权原因和错误提示跟随发起操作的客户端。密钥路径、配置名、脚本和环境变量名保持原样。

`mkms` 按 `LC_ALL`、`LC_MESSAGES`、`LANG` 的顺序读取第一个非空值。中文和英文分别使用对应语言，`C` 和 `POSIX` 使用英文。未设置或不支持的语言回退到系统偏好。只想临时切换一次时，可以这样运行。

```sh
LC_ALL=zh_CN.UTF-8 mkms help
LC_ALL=en_US.UTF-8 mkms help
```

当前内测发行版的 `mkms version` 输出为 `mkms 0.1.0-beta`，开发构建为 `mkms 0.1.0-beta-dev`。两种语言下的命令语法和版本号一致。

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

要删除单个字段，打开「密钥 → 密钥条目 → 编辑」，在「可注入字段」中点击对应行的「删除」。保存前可以撤销。条目至少保留一个字段。若字段仍被环境配置或 HTTP 代理引用，请先修改相应映射或变量绑定。

`mkms run` 将引用解析到目标程序的环境中并执行 `execve`，父 Shell、同一终端的后续命令及并行命令不会继承这次注入。目标程序及其子进程可自行复制、打印和持久化密钥，调试器、具备系统权限的观察者也可能读到。已注入的值无法撤回，输出不会自动脱敏。请只执行可信程序和项目代码。要让应用始终拿不到上游凭据，使用仅代理条目。

### 复用环境配置（Profile）

在「密钥 → 环境配置（Profile）」新建 `orders-dev`。每行选择一个已保存的条目和字段，填写程序要读取的变量名。保存后即可在任意工作目录按名称调用。配置只保存映射，后续运行会读取轮换后的字段。

| 条目路径 | 字段 | 环境变量名 |
| --- | --- | --- |
| `dev/billing` | `token` | `BILLING_TOKEN` |
| `dev/maps` | `api_key` | `MAPS_API_KEY` |

```sh
mkms run -p orders-dev -- python ./xx.py
```

`-p` 的完整写法是 `--profile`。`mkms` 读取分隔符 `--` 后启动 Python，脚本收到的 `sys.argv[0]` 是 `./xx.py`。可与 `--env`、`--env-file` 或已有引用合用。重复声明、缺少字段或授权取消会终止整个操作。删除 Profile 会保留密钥条目。`mkms run dev` 仍按项目文件中的脚本名运行。

## 代理配置与会话

代理监听 `127.0.0.1`，默认使用 `session`。以下五种协议可用命令行管理。新增时可省略 `--port`，使用该协议的[默认本地端口](docs/protocols.md)。表单中的 `port` 是远端端口，新建时回车可采用提示的默认值。上游强制 TLS 并校验证书，请填写证书覆盖的主机名。可选字段留空后回车。

```sh
mkms proxy add dev-db     --type mysql      --port 13306
mkms proxy add dev-cache  --type redis      --port 16379
mkms proxy add dev-files  --type aliyun-oss --port 19000
mkms proxy add dev-bucket --type s3         --port 19001
mkms proxy add dev-events --type kafka      --port 19092
mkms proxy list
mkms proxy info dev-db
```

| 类型 | Keychain 保存的上游信息 | 会话模式下提供给应用的字段 |
| --- | --- | --- |
| `mysql` | 主机、端口、用户名、密码、可选默认库（客户端未指定库时使用） | `host`、`port`、`username`、`password` |
| `redis` | 主机、端口、可选 ACL 用户、密码、可选 DB | `host`、`port`、`username`、`password` |
| `aliyun-oss` / `s3` | Endpoint、区域、桶、AK/SK，可选临时令牌和 RFC3339 到期时间 | `endpoint`、`bucket`、`session_token` |
| `kafka` | 逗号分隔的全部 broker 地址、SASL 机制、用户名、密码 | `bootstrap_servers`、`username`、`password` |
| `http` | 每个输入 Host 的固定输出地址、规则、变量引用与可选脚本 | `base_url`、`session_token`、共享端口的 `app_id` |

在「代理配置 → 新增代理 → HTTP / HTTPS」管理 HTTP 应用。独立端口默认 `18081`。每个输入 Host 只转发到一个带 `https://` 或 `http://` 的地址。只有 Path 可使用正则，未匹配时保留路径和查询串，跳过脚本与替换。明文 HTTP 只适用于无需保密的数据。详见[接入、模拟与验证](docs/http-usage.md)。

### 在客户端保存固定连接参数

1. 在「代理配置」保存使用「口令认证」的代理，点击这一行的「连接参数」。填入自行设定的本地凭据。请勿复用上游账号和密码。
2. 在客户端配置一次本地地址和凭据。Redis、MySQL、Kafka 使用本地用户名和口令。Redis 需同时发送两者。HTTP、S3 和 OSS 将自设的令牌填入 `X-KMS-Session` 请求头。HTTP 共享端口还需填写 `X-KMS-App`，同组的令牌不能重复。
3. 点击「启动代理」，选择 30 分钟、1 小时或 8 小时并授权。到期后可用相同参数再次启动，无需执行 `mkms run`。点击「停止直连」只撤销固定口令对应的授权。

固定口令保存在本机 Keychain 中。保存后可以替换或清除，不能查看原值。修改连接参数会断开该代理的连接。切换为免密会清除固定口令。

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

只有显式配置为 `loopback` 的条目才能免密启动。**所有能连接到该端口的本机程序都能借用该账号权限**。包括其他登录用户运行的程序。该模式适合可信开发机上无法传递临时口令的客户端。

```sh
# 只改本地策略，无需重新输入远端凭据
mkms proxy update dev-cache --access loopback
mkms proxy start dev-cache --access loopback --ttl 30m
mkms proxy status
mkms proxy restart dev-cache --ttl 15m
mkms proxy stop dev-cache
mkms proxy update dev-cache --access session
```

- `start` 可接多个别名。`restart` 仅允许一个正在运行的免密代理，并会断开现有连接。默认 30 分钟，可设置 1 秒至 8 小时。
- `mkms session list` 只列出会话 ID 和代理别名。使用 `mkms session revoke <ID>` 撤销。`mkms proxy stop --all` 关闭所有代理。
- `mkms proxy update dev-db` 重新输入完整的上游配置。带 `--port`、`--access` 或 `--bucket-mode` 时只更新指定的本地设置。`mkms proxy remove dev-db` 删除条目。更新或删除会关闭相关代理。
- `mkms lock` 锁定服务并关闭代理，`mkms unlock` 重新授权。锁屏、系统睡眠和用户会话切换也会触发锁定。重新解锁不会自动恢复旧代理。

## 协议接入范围

代理默认保留业务名称和数据，处理认证、连接地址及必要的协议校验。Kafka 仍将 Broker 地址映射到本机，HTTP 路径改写和脚本按已配置的规则运行。

本地使用回环连接，不提供本地 TLS 或按业务进程身份授权。会话口令在有效期内可由持有者使用。上游的授权范围仍由其账号权限决定。查询结果、错误内容或系统网络观测可能暴露上游身份，例如 `SELECT USER()`。

| 协议 | 本地接法和范围 |
| --- | --- |
| MySQL | TCP，支持本地 `mysql_native_password` 的驱动。免密使用 `kms` 和空密码。支持常用查询、事务和预处理协议，拒绝换用户、复制指令及 `LOCAL INFILE`。未覆盖所有 JDBC 和连接池组合。 |
| Redis | RESP2/3，首条 `AUTH` 或 `HELLO … AUTH`。免密可直接发命令。支持单节点和单一稳定入口，不支持原生 Cluster、Sentinel、重新认证或 `RESET`。 |
| 阿里云 OSS | 录入地域域名，例如 `oss-cn-hangzhou.aliyuncs.com`，区域填 `cn-hangzhou`。上游使用真实桶域名与 OSS V4。 |
| S3 兼容服务 | 上游需支持 HTTPS、path-style 和 SigV4，可使用自定义端口。未逐家验证云厂商兼容性。 |
| Kafka | 配置须包含实际广播的每个 `host:port`，最多 32 个。第一个是本地 bootstrap，其余映射到动态回环端口。会话用 `SASL_PLAINTEXT` 和 `SCRAM-SHA-256`，免密用 `PLAINTEXT`。上游采用 `SASL_SSL` 和 `PLAIN` 或 `SCRAM-SHA-256/512`。只开放部分生产、消费组和元数据协议版本，暂不支持事务与管理操作。 |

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

会话模式需由请求拦截器添加 `X-KMS-Session`，值为 `session_token`。禁用 SDK 默认凭据链和自动区域发现。支持单对象读、查头、上传、Range 与 ListObjectsV2。暂不支持删除、分片、预签名 URL、`aws-chunked` 和回调。临时凭据到期后须更新。MacKMS 只通过 XPC 管理配置，对象存储转发保留原协议的 HTTP 方法与状态。

## 开发协议模块

[config/protocols.yaml](config/protocols.yaml) 是构建时的协议清单。每个协议在 `protocols/<module>/` 实现 Go 入口和测试。修改清单后运行 `make generate`，一次更新 CLI、SwiftUI、服务端校验所用的定义、静态注册表和[协议一览](docs/protocols.md)。详见[新增协议指南](docs/develop-protocol.md)。

应用运行时使用编译进签名组件的定义。业务项目的 `kms.yaml` 无法注册模块、修改 TLS 策略或覆盖 Keychain 中的上游目标。

## 构建与测试

需要 macOS 13 或更高版本、完整 Xcode、Go 1.26 和 CPython 3.14 的 macOS Framework。当前构建针对本机架构。构建脚本默认读取 `/Library/Frameworks/Python.framework/Versions/3.14`，可用 `KMS_PYTHON_ROOT` 指向对应目录。脚本执行器随应用打包，业务程序仍使用调用方指定的解释器。开发构建使用 Apple Development 签名，多团队环境可指定 `DEVELOPMENT_TEAM` 和 `SIGN_IDENTITY`。

制作 DMG 建议先运行 `brew install create-dmg uv`。检测到 `uv` 时，打包脚本会直接写入安装窗口布局，无需终端控制 Finder。打开镜像后，将左侧 MacKMS 拖到右侧 Applications 即可安装。单独运行 `make notarize` 会复用已有镜像，无需重新排版。

```sh
make generate       # 从 YAML 生成 Go、Swift 和文档
make check-generated # 检查生成结果是否已更新，不写文件
make build          # 自动生成后使用已有签名配置构建并验签应用和辅助进程
make dmg-preview    # 复用 build/MacKMS.app，生成未签名的 build/MacKMS-preview-<架构>.dmg
make dmg            # 重新构建并签名开发版 DMG，挂载验签后生成 SHA-256 校验文件
make test           # Go 竞态检测、CLI 与协议测试、Swift 授权逻辑
make ui-test        # 离屏渲染 SwiftUI 窗口，检查浅色与深色布局
make worker-test    # 验证签名代理、Profile、脚本、共享端口及会话回收
make isolation      # 随机测试条目，检查 Keychain 读写与隔离，完成后清理
make ipc-test       # 临时加载并卸载服务，验证 CLI 与 GUI 的 XPC 身份
```

开发版镜像和校验文件位于 `build/`，文件名包含 `-dev-`。开发描述文件受设备和有效期限制。

安装了 `uv` 时，`create-dmg` 生成可写镜像，打包脚本通过 `uv` 隔离加载固定版本的 `ds-store` 和 `mac-alias`，写入图标位置和背景，再压缩并验证。首次使用可能需要下载依赖。未安装 `uv` 或显式指定 `DMG_NO_FINDER=0` 时，由 Finder 自动化排版。若遇到 Apple 事件权限错误 `-1743`，安装 `uv` 后重试即可。可用 `DMG_NO_FINDER=1` 强制无 Finder 模式。

### 发行签名与 Apple 公证

在钥匙串中安装 [Developer ID Application](https://developer.apple.com/help/account/certificates/create-developer-id-certificates/) 证书及对应私钥，并在 Xcode 中安装 `dev.machms.<TeamID>.kmsd` 的 Developer ID 描述文件。构建时保持钥匙串解锁，允许访问 Apple 时间戳服务。脚本从描述文件选取证书。若有多个匹配项，可设置 `DEVELOPMENT_TEAM`、`RELEASE_PROFILE`（名称或 UUID）和 `RELEASE_IDENTITY`（证书 SHA-1 指纹）。

```sh
make release                            # 构建、签名、打包和挂载验签
make release-dmg                        # 复用已签名发行应用，只制包、签名镜像并验证，不提交公证
make release NOTARY_PROFILE=KMS-NOTARY  # 同时提交 Apple 公证并装订票据
make notarize                           # 单独公证已有发行镜像，默认配置名为 KMS-NOTARY
```

如果构建应用已成功，打包时才报错，可运行 `make release-dmg`。它会复用当前 `build/release/MacKMS.app`，不会编入之后的源码修改。验证通过后会替换同版本同架构的 DMG 及其校验文件。

`make release` 使用上次成功构建的 `build/release/MacKMS.app` 缓存 Python 组件。每个组件都按原架构核对代码、发行证书、签名、时间戳和 Hardened Runtime。内容未变且验签通过就复用，保留 Python 库的 x86_64 和 arm64 架构。仅改动 `kms_runner.py` 时，Python 部分只需重签 `kms-python`。首次构建、换证或移走上次的发行应用后，Python 组件需要重新签名。

换证后，先安装包含新证书的 `kmsd` 发行描述文件。多份描述文件并存时，可在项目根目录的 `.env.release` 中设置本机默认值，每行一个 `KEY=VALUE`，仅支持上述三个签名选项。同名描述文件请使用 UUID。该文件由 Git 忽略。命令行或环境中显式指定任一签名选项时，将整组忽略本地默认值。运行 `python3 -B -c 'from scripts.release import select_profile; print(select_profile())'` 可只读核对团队、证书指纹和描述文件 UUID。

首次配置时，在本机运行 `xcrun notarytool store-credentials KMS-NOTARY`，按提示保存凭据；已有同名配置时可直接复用。其他配置名通过 `NOTARY_PROFILE` 指定。公证会将签名后的 DMG 上传至 Apple。等待中断后可运行 `make notarize`，脚本根据镜像摘要和已保存的任务 ID 恢复等待。公证通过后还会验证票据、Gatekeeper 和镜像内的应用，重新生成校验文件。

发行应用位于 `build/release/MacKMS.app`。以 Apple Silicon 的 0.1.0 内测版为例，镜像为 `build/MacKMS-0.1.0-beta-arm64.dmg`，运行 `(cd build && shasum -a 256 -c MacKMS-0.1.0-beta-arm64.dmg.sha256)` 可校验镜像。对外分发前请确认最终公证和 Gatekeeper 验证均已通过。

### 开发环境验证

首次在其他开发环境构建且缺少匹配的描述文件时，`make provision` 允许 Xcode 联系 Apple 申请开发签名配置。该命令不带自动注册设备选项。`make ipc-test` 需要在登录用户桌面会话中执行，并且不能有同名服务正在使用。`make isolation` 需要本机已解锁。`redis-server` 存在时会额外运行无持久化、只开临时 Unix socket 的实例。

自动化覆盖 Profile 注入、HTTP 路由与脚本、共享端口、本地 Redis、TLS 协议测试服务、签名与访问组、会话管理及对象存储签名检查。更多驱动与服务、Kafka 多节点故障切换、真实阿里云 OSS、首次 GUI 注册及交互式认证仍需单独验收。

## 许可证

MacKMS 的原创代码以 [GNU 通用公共许可证第 3 版](LICENSE) 授权，仅适用第 3 版（`GPL-3.0-only`）。第三方依赖沿用各自的许可证。

MacKMS is licensed under the GNU General Public License, version 3 only (GPL-3.0-only). See [LICENSE](LICENSE) for the full terms and warranty disclaimer.
