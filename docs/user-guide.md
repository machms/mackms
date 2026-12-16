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

1. 选择「密钥 → 密钥条目」，点击「新增密钥」。已有条目时，点工具栏的「＋」。
2. 在「别名」填 `dev/billing`。点「添加字段」，输入字段名 `token`，点「确定」。
3. 回到表单，在 `token` 右侧输入测试文字 `demo-only`，点「保存」并完成验证。

<p align="center">
  <img src="screenshots/new-secret.png" width="520" alt="新增密钥表单，别名为 dev/billing，token 的值以圆点显示">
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

1. 回到「密钥条目」，再建一条 `dev/maps`，添加字段 `api_key` 并保存一个测试值。
2. 切换到「环境配置（Profile）」。首次使用可直接填写配置名 `orders-dev`，已有配置时先点「新增配置」。
3. 第一行选 `dev/billing` 和 `token`，变量名填 `BILLING_TOKEN`。点「添加映射」，第二行选 `dev/maps` 和 `api_key`，变量名填 `MAPS_API_KEY`。点「保存」并验证。

![orders-dev 将两个条目的字段映射到 BILLING_TOKEN 和 MAPS_API_KEY，底部可复制命令](screenshots/profile.png)

界面中的 `python ./xx.py` 是示例启动命令。没有 Python 项目也可以直接验证这份配置。

```sh
mkms run -p orders-dev -- /bin/sh -c \
  'test -n "$BILLING_TOKEN" && test -n "$MAPS_API_KEY" && echo "两个变量均已就绪"'
```

以后换令牌时，点「密钥条目 → 编辑 → 替换」，录入新值并保存。Profile 只记录映射，下次启动程序就会使用新值。要清理练习数据，先删除示例 Profile，再删除自己创建的测试条目。

## 通过本机代理连接 Redis

客户端只需要连接本机地址，MacKMS 负责用上游凭据连接 Redis。这个例子需要一个支持 TLS 的 Redis 服务，以及有权执行 `PING` 的账号。如果手头没有服务器，可以先[离线测试 HTTP 路径](#离线测试-http-路径)。

### 保存上游连接

1. 打开「代理配置 → 新增代理 → Redis」。已有配置时，点工具栏的「＋」选择协议。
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

3. 在 Redis 客户端中填主机 `127.0.0.1`、端口 `16379`、用户名 `orders` 和刚设置的**本地口令**。本机这段连接不启用 TLS，MacKMS 到上游的连接使用 TLS。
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

打开「正在运行」，找到代理名和本地地址。下图中的 `dev-redis` 有一个固定口令会话和一条连接。客户端断开后，连接数可以降到 0，授权仍可能有效。

![正在运行页面显示来源、连接数、本地地址和最早到期时间，右边有调试日志和管理菜单](screenshots/running.png)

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

在「MacKMS → 检查更新…」查看 GitHub 标记为 Latest 的版本。如有更新，可点「下载更新」。安装前先保存工作并结束依赖代理的任务，选择「安装并重启…」或「保存 DMG…」。更新后需要手动启动代理。

| 遇到的情况 | 处理方法 |
| --- | --- |
| 终端找不到 `mkms` | 确认执行过安装命令，再检查 [PATH 设置](#在终端使用-mkms)。要移动应用，请先从「命令行工具」复制并执行卸载命令，移动后再重新安装命令行工具。 |
| 引用找不到或变量重复 | 用 `mkms secret info dev/billing` 检查字段名。检查 Profile、`--env`、引用文件和当前 Shell 中已有的引用，确保同一变量只声明一次。 |
| Redis 没有「启动代理」按钮 | 「口令认证」下先在「连接参数」保存本地用户名和口令。已经显示「停止直连」时，固定连接已获授权。 |
| Redis 连接失败 | 在「正在运行」核对端口和授权时间。确认客户端同时发送本地用户名和口令。点终端图标，选「连接与转发」，重试后查看日志。排查完毕将日志切回「关闭」，只关窗口仍会记录。 |
| 升级后提示服务未连接 | 先点「重新连接」。仍然失联时选「修复后台服务… → 修复并重启」。若提示版本不一致，选「更新后台服务 → 更新并重启」。修复或更新会断开所有代理。 |

更多用法见 [项目配置示例](examples/kms.yaml)、[Trino 连接与 SQL 拦截](trino.md) 和 [命令行参考](../README.md)。需要帮助时可联系 [help@machms.dev](mailto:help@machms.dev)，请勿附上真实密钥、口令或未脱敏的业务日志。
