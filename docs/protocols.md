<!-- 由 make generate 根据 config/protocols.yaml 生成。请修改 YAML 后重新生成。 -->
# 内置协议一览

以下为新建配置时的默认值。代理默认使用会话模式，所有上游字段均由服务端保管。

| 类型 | 名称 | 模块 | 本地端口 | 变量前缀 | 访问策略 |
| --- | --- | --- | ---: | --- | --- |
| redis | Redis | [redis](../protocols/redis/) | 16379 | REDIS | session、loopback |
| mysql | MySQL | [mysql](../protocols/mysql/) | 13306 | DB | session、loopback |
| ssh | SSH | [sshproxy](../protocols/sshproxy/) | 12222 | SSH | session、loopback |
| trino | Trino | [trino](../protocols/trino/) | 18082 | TRINO | session |
| aliyun-oss | 阿里云 OSS | [aliyun_oss](../protocols/aliyun_oss/) | 19000 | OSS | session、loopback |
| s3 | S3 | [s3](../protocols/s3/) | 19001 | S3 | session、loopback |
| kafka | Kafka | [kafka](../protocols/kafka/) | 19092 | KAFKA | session、loopback |
| http | HTTP / HTTPS | [http_proxy](../protocols/http_proxy/) | 18081 | HTTP | session |

## Redis

默认校验上游 TLS 证书。本地可选 TLS，开启后同一端口也接受明文客户端。

| 上游字段 | 说明 | 类型 | 必填 |
| --- | --- | --- | --- |
| host | 上游主机 | string | 是 |
| port | 上游端口（默认 6379） | port | 是 |
| username | ACL 用户名 | string | 否 |
| password | 密码 | password | 是 |
| db | 数据库编号 | integer | 否 |
| upstream_transport | 上游传输（默认 TLS）（tls、plaintext） | select | 否 |
| tls_server_name | 上游证书域名 | string | 否 |
| tls_cert_sha256 | 上游证书 SHA-256 指纹 | string | 否 |
| local_tls | 本地 TLS（临时证书）（enabled、disabled） | select | 否 |

| 本地引用字段 | 默认环境变量 |
| --- | --- |
| host | REDIS_HOST |
| port | REDIS_PORT |
| username | REDIS_USERNAME |
| password | REDIS_PASSWORD |

## MySQL

默认校验上游 TLS 证书。本地可选 TLS，由客户端通过 SSLRequest 协商。

| 上游字段 | 说明 | 类型 | 必填 |
| --- | --- | --- | --- |
| host | 上游主机 | string | 是 |
| port | 上游端口（默认 3306） | port | 是 |
| username | 用户名 | string | 是 |
| password | 密码 | password | 是 |
| database | 默认数据库 | string | 否 |
| local_tls | 本地 TLS（临时证书）（enabled、disabled） | select | 否 |
| upstream_transport | 上游传输（默认 TLS）（tls、plaintext） | select | 否 |
| tls_server_name | 上游证书域名 | string | 否 |
| tls_cert_sha256 | 上游证书 SHA-256 指纹 | string | 否 |

| 本地引用字段 | 默认环境变量 |
| --- | --- |
| host | DB_HOST |
| port | DB_PORT |
| username | DB_USERNAME |
| password | DB_PASSWORD |

## SSH

使用密码或私钥。指纹留空时校验 known_hosts。默认允许终端、exec 和 SFTP，转发需指定目标。

| 上游字段 | 说明 | 类型 | 必填 |
| --- | --- | --- | --- |
| host | 上游主机 | string | 是 |
| port | 上游端口（默认 22） | port | 是 |
| username | 用户名 | string | 是 |
| password | 密码 | password | 否 |
| fingerprint | 主机 SHA256 指纹 | string | 否 |
| private_key | 私钥（PEM 或 Base64） | password | 否 |
| passphrase | 私钥口令 | password | 否 |
| certificate | SSH 用户证书 | password | 否 |
| jump_hosts | 跳板机链（JSON 数组） | password | 否 |
| shell | 交互终端（enabled、disabled） | select | 否 |
| exec | 远程命令（enabled、disabled） | select | 否 |
| sftp | 文件传输（enabled、disabled） | select | 否 |
| forwards | 转发白名单（host:port）（最多 32 项） | host_list | 否 |

| 本地引用字段 | 默认环境变量 |
| --- | --- |
| host | SSH_HOST |
| port | SSH_PORT |
| username | SSH_USERNAME |
| password | SSH_PASSWORD |

## Trino

本机使用 HTTP，在「连接参数」设置固定口令或使用 mkms run。上游默认使用 HTTPS 校验证书，支持密码、JWT 或无密码（NONE），也可按需选择明文。

| 上游字段 | 说明 | 类型 | 必填 |
| --- | --- | --- | --- |
| host | 上游主机 | string | 是 |
| port | 上游端口（默认 8443） | port | 是 |
| username | 用户名 | string | 是 |
| auth | 认证方式（PASSWORD、JWT、NONE） | select | 是 |
| password | 密码或 JWT | password | 否 |
| catalog | 默认 Catalog | string | 否 |
| schema | 默认 Schema | string | 否 |
| upstream_transport | 上游传输（默认 TLS）（tls、plaintext） | select | 否 |
| tls_server_name | 上游证书域名 | string | 否 |
| tls_cert_sha256 | 上游证书 SHA-256 指纹 | string | 否 |

| 本地引用字段 | 默认环境变量 |
| --- | --- |
| host | TRINO_HOST |
| port | TRINO_PORT |
| username | TRINO_USERNAME |
| password | TRINO_PASSWORD |
| session_token | TRINO_SESSION_TOKEN |

## 阿里云 OSS

Endpoint 填写地域域名，使用 STS 时还需填写 token 和 RFC3339 到期时间。

| 上游字段 | 说明 | 类型 | 必填 |
| --- | --- | --- | --- |
| endpoint | Endpoint | endpoint | 是 |
| region | 区域 | string | 是 |
| bucket | 桶名 | string | 是 |
| ak | AccessKey ID | string | 是 |
| sk | AccessKey Secret | password | 是 |
| token | STS 令牌 | password | 否 |
| expires | 令牌到期时间 | expiry | 填写 token 时 |

| 本地引用字段 | 默认环境变量 |
| --- | --- |
| endpoint | OSS_ENDPOINT |
| bucket | OSS_BUCKET |
| access_key_id | OSS_ACCESS_KEY_ID |
| secret_access_key | OSS_SECRET_ACCESS_KEY |
| session_token | OSS_SESSION_TOKEN |

## S3

填写支持路径风格寻址的服务地址（可附端口）。默认校验上游 TLS 证书，也可指定证书域名、指纹或显式选择明文。使用临时凭据时填写 RFC3339 过期时间。

| 上游字段 | 说明 | 类型 | 必填 |
| --- | --- | --- | --- |
| endpoint | Endpoint | endpoint | 是 |
| region | 区域 | string | 是 |
| bucket | 桶名 | string | 是 |
| ak | AccessKey ID | string | 是 |
| sk | AccessKey Secret | password | 是 |
| token | STS 令牌 | password | 否 |
| expires | 令牌到期时间 | expiry | 填写 token 时 |
| upstream_transport | 上游传输（默认 TLS）（tls、plaintext） | select | 否 |
| tls_server_name | 上游证书域名 | string | 否 |
| tls_cert_sha256 | 上游证书 SHA-256 指纹 | string | 否 |

| 本地引用字段 | 默认环境变量 |
| --- | --- |
| endpoint | S3_ENDPOINT |
| bucket | S3_BUCKET |
| access_key_id | S3_ACCESS_KEY_ID |
| secret_access_key | S3_SECRET_ACCESS_KEY |
| session_token | S3_SESSION_TOKEN |

## Kafka

brokers 填写所有允许的节点（host:port，英文逗号分隔）。默认校验上游 TLS 证书，支持 SASL 或无认证（NONE）及显式明文。

| 上游字段 | 说明 | 类型 | 必填 |
| --- | --- | --- | --- |
| brokers | Broker 地址列表（最多 32 项） | host_list | 是 |
| mechanism | SASL 认证机制（PLAIN、SCRAM-SHA-256、SCRAM-SHA-512、NONE） | select | 是 |
| username | 用户名 | string | 否 |
| password | 密码 | password | 否 |
| upstream_transport | 上游传输（默认 TLS）（tls、plaintext） | select | 否 |
| tls_server_name | 上游证书域名 | string | 否 |
| tls_cert_sha256 | 上游证书 SHA-256 指纹 | string | 否 |

| 本地引用字段 | 默认环境变量 |
| --- | --- |
| bootstrap_servers | KAFKA_BOOTSTRAP_SERVERS |
| username | KAFKA_USERNAME |
| password | KAFKA_PASSWORD |

## HTTP / HTTPS

在 MacKMS.app 配置固定输出 Host、Path 改写、变量和 Python 脚本。共享端口需携带 X-KMS-App。

| 本地引用字段 | 默认环境变量 |
| --- | --- |
| base_url | HTTP_BASE_URL |
| app_id | HTTP_APP_ID |
| session_token | HTTP_SESSION_TOKEN |
