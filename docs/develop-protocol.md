# 新增协议

常规协议只需在 [config/protocols.yaml](../config/protocols.yaml) 中增加声明，并在 `protocols/<module>/` 中实现代理和测试。下面以虚构的 `example-db` 演示接入。已支持的类型见[内置协议一览](protocols.md)。

## 1. 声明协议

在已有的 `protocols:` 映射下添加以下条目。协议 ID 会保存在 Keychain 中，也用于 CLI 的 `--type` 和业务项目的 `proxies`。发布后如需改名，应先考虑旧配置的迁移。

```yaml
  example-db:
    name: Example DB
    module: example_db
    category: database
    icon: cylinder
    default_port: 15432
    env_prefix: EXAMPLE
    access_modes: [session]
    local_template: database
    description: 上游使用 TLS，主机名应与证书匹配。
    fields:
      - ref: host
      - {ref: port, default: 5432}
      - ref: username
      - ref: password
      - {key: database, label: 默认数据库, type: string}
```

- `module` 对应 Go 包目录。多个协议可以复用同一个入口。首个协议是 GUI 新增代理时的默认选择。
- `default_port` 是本地端口。`port` 字段的 `default` 是新建时建议的远端端口。只有非敏感端口可以声明默认值。不要写入真实凭据。
- `fields` 的声明顺序决定表单和 CLI 录入顺序。`ref` 引用公共字段，只能覆盖 `required` 和 `default`。内联字段使用 `key`、`label`、`type`。
- `access_modes` 省略时继承全局配置。仅支持会话时写 `[session]`，同时支持免密时写 `[session, loopback]`。新条目默认使用会话。
- 使用 `target: true` 标记地址、账号、区域及能改变凭据使用目标的字段（`host_list` 和 `endpoint` 类型要求声明该标记）。编辑已有代理支持局部更新，未修改的上游字段和凭据会自动保留，切换传输或认证模式时仅需确认或补填变更项，不再要求重新录入所有已配置字段；各协议字段定义见[内置协议一览](protocols.md)。使用 `sensitive: true` 标识凭据。上游文本始终隐藏输入，已保存的值不回显。

| 字段类型 | 规则 |
| --- | --- |
| `string`、`password` | 密码必须标记为敏感。可用 `pattern` 做整值校验，表达式须同时兼容 Go 与 Foundation |
| `port`、`integer` | 上游端口为 1 至 65535。整数用 `min` 声明下界，默认 0 |
| `select` | 提供非空 `options`，GUI 生成下拉框。仅供非敏感选项使用 |
| `host_list` | 逗号分隔的主机和端口列表，配置 `max_items` 和 `target: true` |
| `endpoint` | 使用 `pattern` 限制上游域名与可选端口，必须标记 `target: true` |
| `expiry` | 未来的 RFC3339 时间。用 `required_with: token` 表示填写令牌时必须提供 |

`local_template` 决定可用的 `proxy://别名/字段`。模板键是本地字段名，值只允许使用 `loopback_host`、`listen_port`、`session_id`、`session_secret`、`local_http_endpoint`、`local_bucket`、`local_address`。例如模板中 `password: session_secret` 交付的是本次会话的临时口令。服务按白名单向 [LocalSource](../macos/Shared/ProtocolSpec.swift) 传入本地连接参数。S3 和 OSS 新建时默认使用 `original`，服务向 `local_bucket` 传入已绑定的桶名。实验性别名模式和未记录模式的旧配置只返回 `files`。扩展值来源或字段类型需要同步更新生成器及对应的 Go、Swift 校验代码。

## 2. 实现 Go 模块

在 `protocols/example_db/proxy.go` 中导出 `Start`。以下示例展示单端口 TCP 入口，`serveClient` 由协议实现。

```go
package example_db

import (
    "net"

    "github.com/machms/mackms/internal/core"
)

func Start(r *core.Runtime, l net.Listener) error {
    core.ServeTCP(l, func(c net.Conn) { serveClient(r, c) })
    return nil
}
```

1. [运行时](../internal/core/runtime.go) 先校验配置并绑定主回环端口。HTTP 共享组中只有分发进程绑定回环端口，应用进程使用私有 Unix socket。模块通过 `r.Config.Values` 读取当前配置。启动时完成协议特有的检查。若需多端口，先调用 `r.ListenExtra()` 分配全部额外监听器，再开始接收连接。失败时返回错误，核心统一关闭全部监听器。
2. `Start` 返回 `nil` 后服务即认为启动成功。`core.ServeTCP` 在后台处理连接，设置握手期限并在处理函数返回时关闭连接。HTTP 模块在传入的监听器上启动服务器，按请求认证。所有监听器共享同一连接上限。
3. 本地认证调用 `r.Sessions.Authorize(c, id, secret)`。挑战应答协议可以先用 `Lookup` 取得临时口令，握手结束时仍须用原连接调用 `Authorize` 复核并绑定会话。撤销授权会断开对应连接。只有通过本地授权后才可使用上游凭据。
4. 上游连接使用 `r.DialTLS` 或将 `r.TLSConfig(host)` 交给驱动，目标由保存的配置确定。握手完成后按协议管理超时。模块负责关闭自己的上游连接，禁止向控制管道、日志和客户端返回原始凭据或内部异常。

单端口示例见 [Redis](../protocols/redis/proxy.go)，挑战应答见 [MySQL](../protocols/mysql/proxy.go)，多端口见 [Kafka](../protocols/kafka/proxy.go)。[OSS](../protocols/aliyun_oss/proxy.go) 和 [S3](../protocols/s3/proxy.go) 分别实现寻址及签名，共用[对象存储网关](../protocols/internal/objectstore/gateway.go)。

## 3. 生成、测试与构建

```sh
make generate
make check-generated
go test -race ./protocols/example_db/...
make test
make build
make worker-test
```

将模块测试放在同一包的 `*_test.go` 中，覆盖错误口令、成功转发、异常帧和上游断开等路径。测试使用临时回环端口与模拟上游。签名代理测试会遍历生成的目录，若新字段有特殊格式，可在 [ProtocolFixtures.swift](../scripts/ProtocolFixtures.swift) 提供无真实权限的测试值。

生成文件包括 [Go 字段定义](../internal/catalog/protocols_gen.go)、[Go 入口注册表](../internal/registry/registry_gen.go)、[Swift 字段定义](../macos/Shared/Protocols.generated.swift)和[协议文档](protocols.md)。这些文件随源码一起维护。`make test` 会检查生成结果，`make build` 会在编译前自动生成。修改清单需要重新构建签名应用。

业务项目中的 [kms.yaml](examples/kms.yaml) 仅供 `mkms run` 解析引用和脚本，不能向已安装的应用加载新模块。
