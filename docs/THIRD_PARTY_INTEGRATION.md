# Flowie 第三方系统接入指南

本文说明第三方业务系统如何接入共享的 Flowie Control 和 Broker。接入方可以管理自己
Domain 内的用户、密码、Group 和 ACL，也可以让 MQTT 客户端使用已创建的身份连接 Broker。

共享 Broker 由 Auth service 返回用户所属 Domain，Control 按该 Domain 的已发布策略判定
Topic 操作。

独立 IoT 网关通过 **Domain Configuration** 在部署 YAML 中绑定一个 Domain 和 HTTPS 认证
服务。认证方管理设备身份，网关使用 **Domain Packages** 内已激活的 ACL。下游处理器通过
mTLS HTTPS 接收规则输出，并按自己的业务协议写库、告警或转发。 [IoT 下游接入](CONTROL_GUIDE.md#下游处理器接入)

## 身份与凭据边界

三类凭据用途不同，不能互换：

| 凭据 | 使用方 | 用途 | 发送位置 |
| --- | --- | --- | --- |
| Management session token | 第三方管理后端 | 增删改用户、密码、Group、Role 和 ACL | `/v2/control/rpc` 的 `Authorization: Bearer` |
| Service token | Flowie Broker 或其他受信服务 | 调用身份认证入口 | `/identity/authenticate` 的 bearer token |
| MQTT username/password | 设备或应用客户端 | MQTT CONNECT，然后 PUBLISH/SUBSCRIBE | MQTT CONNECT User Name 和 Password |

第三方系统修改 Auth/ACL 数据时必须先用自己的 Domain、管理账号和密码创建 Management session，
再用 session token 调 Management RPC。数据库生成的 service token 当前不授予 Management RPC
权限，也不是 MQTT 客户端密码。

`service_domain` 只定位 service principal 的凭据命名空间。它不限制 Broker 可以认证的业务
Domain，也不会自动加到 topic 前缀。拥有 `flowie_auth_client` 的 service
principal 是 Broker 级受信身份，应只分配给受控后端。

## 接入流程

```text
平台管理员
  -> 创建第三方 Domain 和初始管理账号
  -> 分配最小 Management role

第三方管理后端
  -> 使用 Domain + username/password 登录
  -> 使用 session token 调 Management RPC
  -> 创建 MQTT 用户、设置密码、维护 Group 和 ACL、发布策略

MQTT 客户端
  -> 使用 username/password 连接 Flowie Broker
  -> Broker 调 /identity/authenticate
  -> Broker 使用当前签名包里的 ACL 处理 CONNECT、SUBSCRIBE 和 PUBLISH
```

初始 Domain 和首个管理账号必须由 Flowie 的 `system` Domain 管理员或部署引导流程创建。第三方
系统不能在没有受信身份的情况下自助创建自己的信任根。

## 1. 配置管理账号

为每个第三方系统分配一个稳定 Domain ID，例如 `warehouse`。在该 Domain 创建专用管理 principal、
设置强密码，并按职责分配保留 Role：

| 管理需求 | 最小 Role |
| --- | --- |
| 只读查询 | `viewer` |
| 用户、Group 和成员关系 | `user_admin` |
| ACL 草稿和发布 | `policy_admin` |
| 密码、credential、Role、审计及全部 Domain 内管理 | `security_admin` |

Role 不隐式包含 `viewer`。需要写入和查询的集成必须同时分配相应写 Role 与 `viewer`。不要把
`system/admin` 或 `system_admin` 账号交给业务系统。

### 平台管理员通过 Dashboard 开通

平台管理员登录 `https://<flowie/control-host>/v2/control/dashboard` 后，按以下顺序操作：

1. 如果当前仍是空库 bootstrap 登录，先修改 `system/admin` 的公开初始密码并重新登录。
2. 在 Overview 选择 **Add domain**，创建第三方专属 Domain，然后在页面顶部切换到该 Domain。
3. 在 Users 选择 **Add user**，创建 Type 为 `human` 的专用管理账号。不要复用个人账号，也不要选择
   `service`；service principal 的 token 用于受信后端 endpoint，不是 Control 管理登录密码。
4. 对该 human 用户选择 **Set password**，首次设置必须选择 `create`，输入并确认至少 16 bytes 的
   密码。Control 不生成或回显人类密码；已有密码的轮换必须明确选择 `replace`，系统不会在
   `create` 冲突时自动改为覆盖。
5. 在 Roles 创建所需的保留 Role，再分配给该用户。只读集成为 `viewer`；用户/Group 管理通常为
   `viewer` + `user_admin`；策略管理通常为 `viewer` + `policy_admin`；只有第三方确实拥有整个 Domain
   管理权时才分配 `security_admin`。
6. 退出 `system/admin`，使用新 Domain、principal 和密码做一次独立登录验收，并确认看不到其他
   Domain。

普通第三方账号不会继承 bootstrap 账号的固定密码或自动改密状态。初始密码应由密码管理器生成，
通过与 Domain/principal 不同的受控通道交付，并在接入方完成保存后删除临时副本。

### 交付给第三方的接入资料

| 项目 | 示例/要求 |
| --- | --- |
| Control base URL | `https://control.example.com`；不得包含凭据、query 或 fragment |
| Management RPC URL | 默认 `/v2/control/rpc`；若部署修改了 `management.rpc_path`，交付完整实际 URL |
| Domain | `warehouse` |
| Principal | `warehouse-flowie/control`；不要交付 `system/admin` |
| 初始密码 | 单独安全交付，不写入邮件正文、工单日志或客户端配置仓库 |
| TLS trust | 受信 CA chain 与预期 hostname；客户端必须验证二者 |
| Role 范围 | 明确列出 `viewer`、`user_admin`、`policy_admin` 或 `security_admin` |
| Session 策略 | 当前 TTL、重新登录条件以及停用/撤权联系人 |

不要交付 Broker 的 service token。它只供 Broker 调用 `/identity/authenticate`，不能
登录 Dashboard 或 Management RPC。

### 第三方后端登录验收

管理后端通过同源 HTTPS 登录：

```http
POST /v2/control/login HTTP/1.1
Host: control.example.com
Origin: https://control.example.com
Content-Type: application/x-www-form-urlencoded

domain=warehouse&principal=warehouse-flowie/control&password=<url-encoded-password>
```

成功响应为 `303`。从 `Set-Cookie` 读取 `flowie_session` 的不透明值，后续作为 bearer token 使用：

```http
POST /v2/control/rpc HTTP/1.1
Host: control.example.com
Authorization: Bearer <flowie_session-value>
Content-Type: application/json

{"jsonrpc":"2.0","method":"control.system.status","params":{},"id":"status-1"}
```

Management session 有容量和 TTL 限制，并持久化在 Control 配置选择的 TurboDB Repository 中；Flowie
重启后，尚未过期且未撤销的 session 仍然有效。账号 disabled、Role 被移除、session 过期或被淘汰后，
请求立即失效。浏览器跨域应用应通过自己的后端调用 Flowie，不能把管理
密码或 session token 放到前端。

后端必须把 `303` 作为登录成功，并从 `Set-Cookie` 中提取名为 `flowie_session` 的 64 字符不透明值；
不要跟随跳转后再猜测登录结果，也不要解析 token。RPC 通常返回 HTTP `200`，调用方仍必须检查 JSON-RPC
响应中是 `result` 还是 `error`。收到 `-32001` 时重新登录；收到 `-32003` 时停止重试并检查 Domain 与
Role；写操作传输结果不确定时，以相同 `request_id` 重试，不得换 ID 猜测提交状态。

完整 method、参数、分页、幂等和错误码见
[MANAGEMENT_RPC_API.md](MANAGEMENT_RPC_API.md)。

## 2. 创建 MQTT 用户

创建用户和设置密码是两个独立写操作。每个写请求都要使用稳定且唯一的业务 `request_id`：

```json
{
  "jsonrpc": "2.0",
  "method": "control.user.create",
  "params": {
    "principal_id": "warehouse-device-202",
    "principal_type": "device",
    "request_id": "warehouse-device-202-create"
  },
  "id": "user-create-1"
}
```

```json
{
  "jsonrpc": "2.0",
  "method": "control.password.set",
  "params": {
    "principal_id": "warehouse-device-202",
    "new_password": "<16-or-more-byte-secret>",
    "mode": "create",
    "request_id": "warehouse-device-202-password-v1"
  },
  "id": "password-set-1"
}
```

Domain-scoped session 可以省略 `domain_id`，此时使用登录 Domain；也可显式发送相同 Domain。普通
Domain 管理账号不能选择其他 Domain。

MQTT 登录时：

- User Name 是 `principal_id`，例如 `warehouse-device-202`。
- Password 是通过 `control.password.set` 设置的原始密码。
- Client Identifier 是独立的 MQTT session/routing ID，不是用户名或凭据。
- 当前全局 username 解析要求一个 username 只对应一个 enabled Domain；跨 Domain 重名会 fail
  closed，因此接入方应使用全局唯一 username，例如 `warehouse-device-202`。

## 3. 使用签名发布管理 ACL

通过账户管理 RPC 建立 Role、Group 和 membership。将针对用户、角色或组的 ACL 规则写入
Domain 的签名发布包，同时加入 RulesForge 的规则和输入映射。通过 Domain Packages 上传、
校验并激活。规则变更和回滚均通过签名发布完成。

[ACL 语法](ACL_GRAMMAR.md) · [打包、签名与激活](CONTROL_GUIDE.md#使用签名发布包管理独立-broker)

## 4. 为 Broker 配置身份认证凭据

在 Control 创建 `principal_type: service` 的服务账号并分配 `flowie_auth_client`。
用 `control.credential.generate` 生成 token，将其写入网关的 `service_token_ref` 所引用的 secret。
网关将该 token 与服务账户的 Domain 和 ID 一起提交给 `POST /identity/authenticate`。
Control 返回注册设备的身份、Domain、组和角色。网关根据本地签名发布选择 ACL 代次。

[服务账户命令](MANAGEMENT_RPC_API.md#users-passwords-and-credentials) ·
[Domain 身份认证配置](CONTROL_GUIDE.md#domain-发布模式的-https-用户认证)

## 5. MQTT 客户端行为

客户端只需要 Broker 地址、username、password、client ID 和最终 topic 字符串，不需要 Domain、
service token、HTTP header 或 Auth/ACL JSON。最小 `config.yml` 例如：

```yaml
mqtt:
  broker: mqtts://broker.example.com:8883
  username: warehouse-device-202
  password: <mqtt-password>
  client_id: warehouse-device-202-runtime-1
  topic: warehouse/groups/china/east/operators/devices/warehouse-device-202/event
```

客户端应用读取这些字段，用 username/password/client ID 发送 CONNECT，然后直接用 `topic` 的完整
字符串执行 SUBSCRIBE/PUBLISH。客户端不根据 username、password 或 client ID 猜测 Domain，也不在
运行时拼接 topic；若部署系统需要按设备生成 topic，应在下发 `config.yml` 前完成模板渲染。password
只能进入 CONNECT，绝不能成为 topic 的一部分。生产部署还应通过客户端既有的 secret provider 注入
password，避免保存明文。

典型流程是：

1. MQTT CONNECT 发送 username/password/client ID。
2. Broker 通过 `/identity/authenticate` 获得 principal、Domain、Group 和 Role。
3. Broker 使用当前签名发布的 ACL 判定 CONNECT 和后续 SUBSCRIBE/PUBLISH。
4. ACL 默认拒绝；只有已发布规则允许的操作通过，匹配的显式 deny 优先。

客户端不能通过 topic、header 或 username 自行声明 Domain。Domain 来自通过 credential 校验的
Control 记录；客户端应用只负责对配置中的 topic 收发消息。

## Token 轮换与撤销

- Management session：过期后重新登录；不持久化到客户端设备。
- MQTT password：用 `control.password.set` 的 `replace` mode 更换。
- Service token：用 `control.credential.rotate` 更换，并原子更新 secret manager；确认新 token 生效
  后销毁旧值。
- Dashboard 的 **Issue token** 对尚无 credential 的 service principal 执行首次生成；已有 credential
  时执行轮换。页面不会保存明文，关闭、刷新或复制失败后只能再次签发新 token。
- 立即终止 service credential：调用 `control.credential.revoke` 或 disable principal。
- generate/rotate 的响应丢失时，不能通过重试取回同一明文；使用新的 `request_id` 再 rotate。

所有传输必须使用 HTTPS/TLS。token、密码和 session 不得进入 URL、日志、审计 payload 或错误
遥测。

## 接入验收清单

- Dashboard 已使用 `create` 为 human 管理账号设置首个密码，并以该账号独立登录成功。
- 交付资料不包含 `system/admin`、`system_admin` 或 Broker service token。
- 第三方管理账号只能访问自己的 Domain，且只有所需 Management Role。
- 后端验证 Control 证书链与 hostname，并把登录 `303` 和 JSON-RPC `result`/`error` 分别处理。
- Management session 过期、撤销、容量淘汰或收到 `-32001` 后会重新登录；普通进程重启不应使有效 session
  失效，`-32003` 不做无界重试。
- username 在所有 enabled Domain 中唯一。
- ACL topic 的首段与用户 Domain 一致，Group path 与数据库父链一致。
- 自定义 ACL 已先对所有实际主体执行 `control.policy.dry_run`，再保存、validate 并 publish，而不只是
  在前端做字符串校验或只保存到 draft。
- Broker 配置没有业务 `domain` 字段，只有 service credential 的 `service_domain`。
- Auth 与 ACL URL 分别为 `/identity/authenticate`。
- service token 只存在于 secret provider，MQTT 客户端未持有该 token。
- credential rotate/revoke、账号 disable、错误 Domain 和错误 token 均经过拒绝测试。
