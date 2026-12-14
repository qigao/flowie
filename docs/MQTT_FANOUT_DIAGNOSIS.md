# MQTT PUB/SUB 扇出诊断与设计评审

本文合并 2026-12-14 对 "PUB 时只有一个客户端收到" 的评审结论：先给出可复现的验证证据，
再给出实际的扇出链路、单收件人/零收件人的判定树，以及两处需要 ADR 的设计缺口。

适用范围：`flowie/core/src/endpoint.c` 的 managed-session 扇出（`flowie_fanout_*`）、
`flowie/server` 的两种 `on_message` 组合，以及 `flowie/cluster` 的 publish 复制边界。
不覆盖 `flowie_client` 的入站分发与 Workbench 客户端行为。

## 结论

- **事实：broker core 的扇出是 "全量扇出"，不是 "只发一个"。** 普通订阅遍历每个匹配
  filter 的全部成员并按 `session_id` 去重；只有 `$share/<group>/<filter>` 共享订阅
  每组只投一个。
- **事实：仓库自带的 1.0.10 构建证明了这一点**：`ENDURANCE-001` 中 36 条发布 × 2 个
  订阅者 = 72 次投递，断言全部通过。
- **推论：现场 "只有一个客户端收到" 必然落在以下三类之一**：① 共享订阅/慢订阅者/包长
  上限等单收件人分支；② 网关（Domain Release + RulesForge）组合下该 topic 根本不扇出；
  ③ cluster/external-session 组合没有把发布投给订阅者。

## 已执行的验证

构建来源：`build/flowie-1.0.10/windows-llvm-mingw-x64/bin`。`endpoint.c` 最后一次变更
是 `4771fdf`（早于 `v1.0.10` 标签 `d12dd78`），当前工作区无 C/C++ 源码改动（未提交改动
仅涉及 `AGENTS.md`、`HANDOFF.MD`、`docs/README.md`、删除 `NOTICE` 及几个 `*.json`
的格式化），因此该二进制覆盖的扇出代码与当前工作区一致。

```
test_flowie_mqtt_endurance.exe --no-color
  ENDURANCE-001 ... publications=36 deliveries=72
  ENDURANCE-002 ... takeovers=16 publications=32 deliveries=32
  ENDURANCE-006 ... rounds=16 exact=4 plus=16 hash=16 shared_a=8 shared_b=8
  10 passed, 561 assertions passed

test_flowie_transport_baseline.exe --no-color
  20 passed（loopback TCP/TLS/WS/WSS 全版本 QoS 基线）

flowie_server.exe --check --host 127.0.0.1 --port 18830
  → options are valid
flowie_server.exe --host 127.0.0.1 --port 18830
  → flowie_server: serving requires --config with a signed Domain release
flowie_server.exe --check --config <只有 endpoint 的最小 profile>
  → invalid configuration at $.profiles.*.domain_release:
    signed Domain release configuration is required
```

关键用例在 `flowie/core/tests/test_flowie_mqtt_endurance.c:837-893`（`ENDURANCE-001`
steady 阶段：两个订阅者 `clients[2]`、`clients[3]` 对每条发布都断言收到）以及
`1334-1480`（`ENDURANCE-006`：`shared_a/shared_b` 验证共享订阅每轮只投一个成员）。

## 扇出链路（事实）

| 阶段 | 位置 | 要点 |
| --- | --- | --- |
| 入站接纳 | `flowie/core/src/endpoint.c:6334-6560`、`5083-5195` | CONNECT 认证与会话建立在 `6334-6560`；PUBLISH 的 Topic Alias/ACL/retained 配额/inflight/settlement 在 `5083-5195`，失败不进应用 |
| 交给应用 | `endpoint.c:3453-3463`、`8067-8070` | `flowie_endpoint_core_create_ex` 强制要求 `on_message != NULL`（`8067-8070`）；入站 PUBLISH 由 `flowie_endpoint_core_dispatch` 同步交给 `on_message`（`5157-5159` 在启用安全时附加 `publish_context`） |
| 应用请求扇出 | `flowie/core/include/flowie.h:423` `flowie_endpoint_core_send_message` | 扇出由应用回调显式发起，不是 broker 隐式行为 |
| 排队为 fanout 请求 | `endpoint.c:7054-7087` | 标记 `FLOWIE_REPLY_PUBLISH_FANOUT`（`7054`）并通过 `flowie_reply_enqueue`（`7087`）进 endpoint reply queue |
| owner lane 执行 | `endpoint.c:4050-4062` → `3331` | `flowie_fanout_apply` 在单一执行 lane 串行 |
| 选目标 | `endpoint.c:2696-2842` | 普通订阅 `2725-2768`：全部成员 + 按 session 合并；共享订阅 `2769-2828`：round-robin 单成员 |
| 逐目标编码 | `endpoint.c:2956-3089` | `qos=min(发布, 订阅)`（2982），MQTT5 属性过滤 + Subscription Identifier 合并（2922-2954） |
| 批量准入 | `endpoint.c:3278-3329` | 先原子预留 endpoint 级 send budget，再逐连接入队 |
| 连接队列 | `endpoint.c:3978-4020`、`3836-3958` | 每连接 bounded queue + HWM + Receive Maximum |
| 慢消费者隔离 | `endpoint.c:2530-2561` | 超 HWM（`3993-3999`）或 inflight 配额（`3389-3395`）断开**该**连接，并按 2 的幂次抽样记录 `slow-subscriber-isolation` |

## 判定树：为什么只有（或没有）一个客户端收到

按命中概率排序。每项给出触发条件、代码证据、现场判别方法和处置方向。

### 1. `$share/<group>/<filter>` 共享订阅（设计预期，单收件人）

- 证据：`endpoint.c:2769-2828`；trie 会剥掉 share 前缀（`flowie/core/src/topic_index.c:112-121`）；
  全员离线时从轮询候选中挑一个有配额且未过期的持久成员（`endpoint.c:2811-2824`）。
- 判别：每次收到的是**不同**客户端之一；SUBACK 正常；日志无异常。
- 处置：若不是负载均衡意图，去掉 `$share/` 前缀。

### 2. 慢订阅者被隔离（生产最常见）

- 证据：`flowie_slow_subscriber_disconnect`（`endpoint.c:2530-2561`）有两处触发入口：
  ① per-connection `send_hwm_bytes` 字节预算超限（`endpoint.c:3993-3999`）；
  ② 每会话 `max_inflight_per_session` 配额耗尽返回 `SALTS_ENOSPC`
  （`endpoint.c:3046` → `3389-3395`）。`ENDURANCE-003`
  （`test_flowie_mqtt_endurance.c:1052-1101`）以 `max_inflight_per_session=1` 验证了后者
  （一个卡住的订阅者被隔离不影响健康订阅者）。
- 判别：检索 `Flowie.Endpoint` 的 `slow-subscriber-isolation` 日志，字段含
  `outbound_qos_inflight`、`client_receive_maximum`、`queued_replies`、
  `max_inflight_per_session`、`send_hwm_bytes`。**注意**：该日志按断开总数的 2 的幂次
  抽样输出（`(total & (total - 1u)) == 0u`，即第 1、2、4、8、16... 次，`endpoint.c:2547`），
  较长运行期后单次断开未必产生新日志，不可仅凭时间窗内无日志就排除该原因。
- 处置：调大 `send_hwm_bytes`/`max_inflight`，或修正客户端不读 socket / 不回 ACK。

### 3. 超过该订阅者的 Maximum Packet Size（静默跳过）

- 证据：`endpoint.c:3003-3005` 按 `client_maximum_packet_size` 限幅，编码失败时
  `3385-3388` 直接 `continue`，**不记日志**；文档同样声明该行为
  （`docs/ARCHITECTURE.md:371-378`）。
- 判别：抓 B 的 CONNECT 属性，或把 payload 降到其上限以下复测。
- 处置：实现侧补计数/日志（见 "其他发现"），业务侧约束 payload 或协商上限。

### 4. 离线且不可保留（QoS0 或 `session_expiry=0`）

- 证据：`endpoint.c:2990-2993`（`!online && (qos==0 || expiry==0)` → `ENOTCONN`），
  调用方 `3389-3396` 静默跳过。
- 判别：B 是否 clean session=1 / 会话过期 0；B 掉线期间发布必然收不到。
- 处置：持久会话 + 非零 Session Expiry + QoS ≥ 1。

### 5. 相同 Client ID 触发会话接管

- 证据：`endpoint.c:6472-6504`（检测到同 ID 在线连接；若启用 `security_enabled` 且两个
  连接主体不同，`6473-6483` 直接返回 CONNACK `0x87`/`0x05` 拒绝新连接而不触发接管）、
  `4210-4249`（fence 旧连接）。
- 判别：同一主体（或匿名模式）发起第二个 CONNECT 后，第一条连接会被关闭；**仅当旧连接
  为 MQTT 5 且无 post-CONNACK 发送积压时**会先收到 `0x8E DISCONNECT`
  （`endpoint.c:4230-4247`），MQTT 3.1/3.1.1 或存在发送积压的 MQTT 5 连接会直接断链。
  `ENDURANCE-002` 覆盖接管语义。
- 处置：为每个客户端使用唯一 Client ID（Workbench/自研压测脚本最容易踩到）。

### 6. `no_local` 排除了发布者自己

- 证据：`endpoint.c:2763`（普通订阅）、`2800`（共享订阅）。
- 判别：只差发布者自己那一条。

### 7. ACL / Domain 策略或订阅配额按主体不同

- 证据：SUBSCRIBE ACL 拒绝 `endpoint.c:4753-4764`（MQTT5 `0x87`、3.1.1 `0x80`、3.1 直接断链；
  超出 `max_subscriptions_per_session` 时 `4835-4842` 同样返回 MQTT5 `0x97` / 3.1.1 `0x80`）；
  PUBLISH ACL 拒绝 `5104-5116`（**仅 MQTT5 QoS 1/2** 返回 PUBACK/PUBREC `0x87`，
  MQTT5 QoS 0 与 MQTT 3.x 返回 `SALTS_EPERM` 直接断链）。
- 判别：打印 SUBACK reason code（以及 PUBLISH 后连接是否被断开）；核对两个客户端的
  principal 与激活 ACL 版本。
- 处置：修正 ACL/域主体或订阅上限；客户端要显式上报 SUBACK 失败，不要静默吞掉。

## 设计缺口 A（HIGH）：网关模式没有 MQTT egress

**事实链**

- `flowie/server/src/server.c:342-345`：不带 `--config` 不允许 serve（实测已确认）。
- `flowie/server/src/server.c:328` → `flowie/server/src/server_config.c:575-578`：
  配置加载要求 signed Domain release（`require_security=1`），实测最小 profile 被拒。
- `flowie/server/src/server.c:335-339`：即使配置了 release，也要求 rulesforge + queue。
- 因此**当前发布的唯一 serve 路径是 IoT 网关**：`flowie/server/src/server_runtime.c:196-199`
  在配置了 rulesforge 时用 `flowie_server_release_dispatch` 取代 `flowie_server_publish`
  （`server.c:34-43`）。
- `flowie/server/src/server_release.c:355-379` → `flowie/control/src/control_release_mqtt.c:280-305`
  （`*handled = 1`）：命中规则 source 或 watermark 的 PUBLISH 只入 journal，**不再扇出**；
  例外与拒绝分支包括：① 激活包仅含 ACL 而无 RulesForge Program（`active_processing == NULL`，
  `control_release_mqtt.c:290-293`）时，所有 topic 返回 `*handled = 0` 并回退全量扇出；
  ② 命中 source/watermark 且 `retain == 1` 的 PUBLISH 直接返回 `SALTS_EINVAL` 拒绝
  （`control_release_mqtt.c:295`）；③ Broker Will 报文（`FLOWIE_MQTT_MESSAGE_BROKER_WILL`，
  `server_release.c:358-359`）被显式豁免，即使主题等于 source 也会回退扇出。
- `flowie/server/src/rulesforge_pipeline.c:149-165`（sink 只构造 `tls://<authority>`）、
  `459-495`（`flowie_workflow_https_deliver`）：规则输出只有 HTTPS sink；
  `deploy/server/iot-gateway.yml.example:39-44` 也只有 `url: https://...`。
  `docs/ADR_DOMAIN_RELEASE.md:266-314` 已约定 RulesForge 输出走 mTLS HTTPS sinks，但未对
  "未命中 source 的 topic 回退到 MQTT 扇出" 给出显式契约。

**影响**：网关部署且激活含 RulesForge 的包时，命中规则 source 的普通 PUBLISH —— MQTT
订阅者一条都收不到（带 `retain=1` 则被拒绝）；未命中 source 的 topic、Will 报文或
ACL-only 包 —— 走 fallback 全量扇出，所有订阅者都收到。同一个 broker 上两类 topic 行为
相反，最容易与判定树第 2、3 项叠加后被误判成 "broker 只发一个"。

**建议**：在 `docs/ADR_DOMAIN_RELEASE.md` 明确非 source topic 的回退扇出语义，并将
"规则输出 → MQTT 主题" 做成显式 egress（复用 `flowie_endpoint_core_send_message`，并明确
ACL、限流、环路防护与 QoS 语义），或在配置校验和状态接口里明确拒绝/声明 "网关模式不支持
MQTT 互发"。不要用 "topic 是否等于某个 source" 隐式决定是否扇出。

## 设计缺口 B（HIGH）：cluster / external-session 模式没有扇出且缺少 fail-fast 拦截

**事实链**

- `flowie/core/include/flowie.h:290-320`（`flowie_endpoint_cluster_binding_t`）：外部会话
  owner 回调仅包含 `connect/command/settle/connection_lost/detach`；`flowie.h:200-233`
  定义命令枚举与动作结构。虽然 `flowie.h:260-267`（`flowie_endpoint_cluster_socket_port_t::apply_action`
  → `endpoint.c:5745-5763`）与 `flowie/cluster/src/cluster_peer_edge_action.c:18-116` 已具备
  "向单条连接异步下发原始 MQTT 报文" 的端口与编码，但缺少 "按 topic 匹配订阅成员、分配
  QoS/Packet ID 并路由到各节点连接" 的发布扇出编排。
- `flowie/core/src/endpoint.c:1750-1760` 与 `7022`：无会话管理模式（`!manage_sessions`）下
  `flowie_endpoint_core_send_message` 对 PUBLISH 返回 `SALTS_ENOTSUP`；**但 cluster binding
  强制要求 `config->manage_sessions = 1`（`1759`）**，且 `7022` 未检查
  `endpoint->cluster_enabled`。由于 cluster 模式下 CONNECT/SUBSCRIBE 全走外部 binding
  （`endpoint.c:6464-6470`、`6653`），本地 `endpoint->sessions` / `subscription_index` 始终
  为空，调用 `flowie_endpoint_core_send_message` 发送 PUBLISH **不会返回 `SALTS_ENOTSUP`**，
  而是放行进入 `flowie_fanout_apply` 匹配到 0 个目标并静默返回 `SALTS_OK`；若报文带
  `retain=1`，还会在 `endpoint.c:3356-3359` 误写本地 `retained_messages`。
- `endpoint.c:513-651`（索引重建）与 `2696-2842`（选择）只读本地
  `endpoint->sessions` / `subscription_index`，没有跨节点订阅成员的位置索引；
  `flowie/server` 当前尚未接入 `flowie/cluster`。
- `flowie/cluster/src/cluster_publish_router.c:161-204`、`flowie/cluster/include/cluster_publish_stream.h:18-19`：
  publish 事件只负责复制与 commit，没有 "commit 后触发按订阅者路由投递" 的接口。

**影响**：在 `cluster_enabled` 模式下，若应用回调沿用 `flowie_endpoint_core_send_message`
发起扇出，**连同节点订阅者都一条收不到**（静默 0 投递），且 retained 发布可能污染本地
状态；若由宿主各自拼凑局部投递，则在多节点部署时订阅者与发布者不在同一节点就无人投递，
表现为 "只有某台机器/某个连接收到"。当前状态应视为未实现，而不是偶发缺陷。

**建议**：先在 core 侧补 fail-fast（`endpoint.c:7022` 对 `!endpoint->manage_sessions ||
endpoint->cluster_enabled` 的 PUBLISH 返回 `SALTS_ENOTSUP`）并在配置层拒绝 "cluster 模式
+ 期望本地 MQTT pub/sub 扇出"；再在 `ADR_MQTT_CLUSTER_OWNERSHIP.md` 按 "订阅成员位置索引 +
提交后经 `socket_port.apply_action` / `edge_action` 按节点投递" 补充设计。

## 其他发现

- **MED（可观测性）**：`flowie_fanout_apply` 的 `EMSGSIZE`、离线 `ENOTCONN`、离线持久会话
  inflight 配额满的 `ENOSPC`（`slow == NULL`，`endpoint.c:3385-3397`），以及消息因
  `Message Expiry Interval` 过期被丢弃（`endpoint.c:3362-3364`、`3852-3862`）都是无日志
  静默跳过。建议加计数，并在 `GET /domains/{domain}/status` 暴露（该接口 delivery 字段目前
  返回 null，`docs/ARCHITECTURE.md:550`）。
- **MED（失败语义不一致）**：endpoint 级 send budget 失败会让整批 fanout 失败并关闭
  **发布者**连接（`endpoint.c:3278-3329` + `4058-4059`），而 per-connection HWM 只隔离
  慢订阅者。两种预算失败后果不同，排障时需区分。
- **MED（性能，未测量）**：每次发布都会新建 bitmap/hash/vec 三处结构
  （`endpoint.c:2707/2709/2716`），每个目标再单独分配编码缓冲并各自编码一次；
  扇出在单一 owner lane 串行（`docs/ARCHITECTURE.md:106-112`）。高订阅数下建议复用
  owner lane scratch，并对 "转发属性相同" 的目标共享编码结果；按仓库规范不给未测量的收益结论。
- **LOW（健壮性）**：`flowie/server/src/server.c:335` 直接解引用
  `flowie_server_config_release(...)->rulesforge`。该逻辑位于 `main()` 内部
  （`server.c:234-339`），当前固定以 `require_security=1` 调 `flowie_server_config_load`
  （`server.c:328`），该指针必然非空；若将来 `main()` 放开 `require_security=0` 或无
  `domain_release` 分支，这里会变成 NULL 解引用。建议显式判空后再报同一条错误。
- **LOW（派生索引）**：订阅索引更新失败时静默置 `subscription_index_valid = 0`
  （`endpoint.c:4831-4833`）并在下次扇出前全量重建（`2696-2706`），重建是
  O(总订阅数) 且无日志。符合 "派生索引" 设计，建议在 WARN 级别留一条重建记录。

## 建议的修复顺序与验收

1. **先分诊**：按判定树 1→7 依次排除；把命中的分支和对应日志/抓包固定到回归用例。
2. **补静默路径的可观测性**（不涉及公开 API）：`flowie_fanout_apply` 增加
   `skipped_size_limited` / `skipped_offline` / `skipped_offline_full` / `skipped_expired`
   计数与 DEBUG 日志，并在 `flowie/core/tests` 增加 "两个订阅者 + 不同 Maximum Packet Size /
   不同 QoS / 不同 session expiry" 的矩阵用例。
3. **A 与 B 补齐契约与 fail-fast**：A 在既有 `docs/ADR_DOMAIN_RELEASE.md` 中补齐非 source
   topic 回退扇出语义与是否引入 MQTT egress 的决策；B 先在 `endpoint.c:7022` 对
   `cluster_enabled` 的 PUBLISH fail-fast 返回 `SALTS_ENOTSUP`，并在
   `docs/ADR_MQTT_CLUSTER_OWNERSHIP.md` 明确 "未实现" 与后续跨节点扇出方案。
4. 验收以 `slate test --preset tests`（Windows 下可用 `--preset windows-llvm-mingw-x64`
   指定工具链）为准；core 用例归 `flowie/core/tests`，网关用例归 `flowie/server/tests`；
   涉及 `flowie/cluster` 的改动另需运行 `slate test --preset cluster`。

## 未验证范围

- 未在真实 TLS/WSS 现场、网关 + 真实签名包、多节点 TurboRaft 部署上复验。
- 未运行 `slate build`；本轮只执行既有 1.0.10 产物，仓库代码未改动。
- `ENDURANCE-001` 覆盖单机 managed-session，不覆盖 cluster 与网关 source topic 行为。

