# Flowie MQTT 测试矩阵

本文定义 Flowie MQTT broker/client 的增量测试计划。它补充
[`RELEASE_GATE.md`](RELEASE_GATE.md)，不扩大
[`ARCHITECTURE.md`](ARCHITECTURE.md) 声明的产品边界，也不把“已有若干成功用例”等同于
MQTT 规范符合性或生产稳定性。

## 基线与目标

当前基线按两种互斥持久化模式验证：standalone 使用 `Orm::C` SQLite repository；server/cluster
使用 TurboRaft committed state machine 和 WalStorage。release gate 不再把 Redis/PostgreSQL live
backend 当作 server/cluster 正确性的证据，也不允许 endpoint-local repository 与 server/cluster 同时存在。

已覆盖的行为范围包括协议、client、endpoint、standalone repository fault、TurboRaft
log/snapshot/state-machine recovery、真实 TCP/TLS/WS/WSS、BDD、ACL/RPC/dashboard 以及 Flowie Graph integration。现有测试已覆盖 MQTT 3.1/3.1.1/5、QoS 0/1/2、retained、
Will/Will Delay、session resume、Topic Alias、Subscription Identifier、Receive Maximum、
Enhanced AUTH、ACL、真实 TCP/TLS/WS/WSS 基本往返及 WS/WSS admission 安全边界。

可用 `slate test --preset tests --list` 枚举常规套件。各项复验结果以测试输出为准。与 Mosquitto 官方
broker suite 的场景分类相比，固定版本跨 broker 互操作、持续 sanitizer fuzz 和规定时长的长稳仍属于
独立执行环境。本矩阵使这些范围可逐项复验并进入分层 gate；已经进入 release gate 的子集仍按具体
测试证据界定。

首批实现已落在 `flowie/protocol/tests/test_flowie_mqtt_protocol_matrix.c`，并注册为
`test_flowie_mqtt_protocol_matrix`。它覆盖 MQTT-PROTO-001 的 fixed-header 组合、PROTO-005/008
的 VBI 与分片/粘包边界、PROTO-002/003/004/006 的 CONNECT/PUBLISH property 代表性矩阵及
PROTO-007 的 MQTT 5 flowie/control reason-code 合法集合，以及 PROTO-009 的 43 个 packet type/level
canonical round-trip；这些是对应 ID 的第一批可执行样本，不是
全部 packet/property 交叉积。该实现还修正了接收端 QoS 0 + DUP fixed-header 的协议边界。
当前矩阵已经扩展为 27 个 property specimen 与 15 个 packet/property 上下文的交叉验证。
`test_flowie_mqtt_protocol_corpus` 另外对 MQTT 3.1/3.1.1/5 固定 corpus 执行所有截断、逐 bit
变异和固定 seed 随机流，作为 MQTT-FUZZ-001/002/003 的 deterministic replay 层；它不替代
sanitizer 持续 fuzz job。

### Transport 发布范围与 TODO

当前 Flowie server 的发布基线仅为 **TCP/TLS/WS/WSS**。这四种 flowie/transport 必须通过真实连接、MQTT
QoS 0/1/2、异常关闭、资源回收及对应安全门禁；不能用 CNet 或 runtime adapter 的底层测试替代
Flowie endpoint/server 的端到端证据。

- **TODO — UDP**：CNet datagram 与 Flowie runtime adapter 的低层 round-trip 已验证，但 Flowie
  public endpoint 和 standalone server 尚未声明 UDP listener。进入发布范围前需先定义协议模型（例如
  MQTT-SN，而不是把标准 MQTT stream framing 直接套在 datagram 上）、配置/API、session/重传边界和
  端到端用例。
上述 TODO 不作为当前 Linux runbook 的成功条件，也不得标记为 Flowie server 已支持。

## 支持标签与验证证据

矩阵不使用程度状态。每个 ID 使用方括号标签声明适用范围：

- `[🪟]`、`[🐧]`：分别表示 Windows 与 Linux；平台标签表示可构建的支持范围，不等同于本轮通过。
- `[orm]`：需要 standalone TurboDB ORM SQLite repository。
- `[turboraft]`：需要 server/cluster TurboRaft log/snapshot 和 committed state machine。
- `[fixed-broker]`：需要固定版本的外部 MQTT broker/client。
- `[sanitizer]`、`[scheduled]`：分别需要 sanitizer job 或规定时长的调度任务。

只带平台标签的项目默认在对应 OS 的常规 gate 中始终执行，不需要额外的本机标签。

标签只有“有/没有”，不表达“一半实现”。实际结果独立记录，不能用一个平台的结果推定另一个平台。
执行结果必须来自当前 revision 的构建输出。Windows/Linux、fixed broker、sanitizer 与 scheduled
soak 分别记录；任何一个子集通过都不能推定其他环境通过。standalone repository 测试不能替代
server/cluster replay 测试，TurboRaft store 测试也不能替代 MQTT wire/owner 测试。

主要证据锚点：flowie/protocol matrix/corpus 对应 PROTO/FUZZ；session owner 与 endpoint integration
对应 OWNER/STORE；flowie/transport 与 client lifecycle 对应 NET；client mTLS、endpoint security 和 flowie/control
auth cache 对应 SEC；public HiveMQ/EMQX live suite 只作为可选公网连通性 smoke；release manifest 对应 GATE。

非目标：

- 不以测试伪造尚未声明的 broker 能力，例如 bridge、动态安全插件或共享集群 session owner。
- 不把 public MQTT endpoint 当作可复现的唯一互操作环境。
- 不要求 fuzz、soak 或故障注入进入每次提交的快速测试。
- 不以业务 Log 消息持久化代替 session、inflight、retained 或 pending Will 的事实源验证。

## 通用测试契约

每个下表 ID 是稳定的行为标识。实现时一个 `it(...)` 只验证一个可描述行为；矩阵行若包含多个
版本、报文类型或故障点，必须生成独立 TinyTest case 或以带名称的参数逐项报告，不能在首个失败
后隐藏其余组合。

所有测试遵守以下约束：

- 协议 oracle 同时检查 wire 结果、连接终态和 owner 状态；仅检查返回码不足以证明正确。
- parser 失败不得暴露未验证 span，`consumed` 不得超过输入长度，输出对象保持调用前的无效态。
- session owner 是连接、订阅、QoS、retained 和 Will 状态的唯一权威；Queue/store 只验证其明确
  拥有的记录。失败后必须从权威状态读取验证，不从日志推断。
- 真实网络测试中 TCP/TLS 使用 CNet，WS/WSS 使用 CHTTP WebSocket，并保持 flowie/transport 单 owner；不得用裸平台
  socket 绕过生产传输路径。
- 每例使用随机 client ID、topic prefix、数据库 namespace/schema；清理只删除该例资源。即使断言
  失败，也必须走 fixture teardown，关闭 socket、drain/stop owner 并释放证书和临时目录。
- 所有容量、随机种子、故障点和超时均显式记录。禁止依赖测试执行顺序、共享 retained topic 或
  固定 packet identifier。
- 测试断言使用 TinyTest typed assertions，不自定义 `main()`。不同故障域使用独立 executable，
  避免一个崩溃掩盖后续结果。

协议 correctness 向量使用编译期 C table，直接保存 binary input、MQTT version、expected result、
consumed bytes 与状态 oracle，避免 CSV/XML 对二进制、空值、嵌套 property 和分片序列的二次解析歧义。
fuzz corpus 使用原始 `.bin` 与独立 metadata；soak/benchmark 明细可使用 CSV。TinyTest 的执行结果通过
`--junit <file>` 输出 JUnit XML 给 CI，或通过 `--tap` 输出 TAP；XML 不作为测试向量输入。

建议的测试标签与时限如下。

| 标签 | 用途 | 默认时限 | Gate |
|---|---|---:|---|
| `mqtt-fast` | parser、codec、纯状态机 | 10 s/executable | 每次提交 |
| `mqtt-negative` | 非法输入与边界拒绝 | 20 s/executable | 每次提交 |
| `mqtt-flowie/transport` | 本地真实 CNet 传输 | 90 s/executable | 每次提交 |
| `mqtt-persistence` | 重启、CAS、故障点、真实 backend | 180 s/executable | release |
| `mqtt-security` | TLS/mTLS/auth/ACL 失败矩阵 | 180 s/executable | release |
| `mqtt-interop` | 固定版本的外部 broker/client | 300 s/executable | nightly/release |
| `mqtt-fuzz` | corpus replay 与 sanitizer fuzz | 由 job 指定 | nightly |
| `mqtt-soak` | 长稳、混沌与资源恢复 | 由 job 指定 | scheduled |

## A. 协议合法性与 parser

`flowie/protocol/tests/test_flowie_mqtt_protocol_matrix.c` 不打开网络，输入是完整或
分片 wire bytes，oracle 来自 MQTT 3.1、3.1.1、5 的对应规范与 Flowie 明确记录的 level 3 差异。

| ID | 优先级 | 支持/环境标签 | 前置条件与事件序列 | 预期 wire/错误 | 权威终态、隔离 | 标签/超时 |
|---|---|---|---|---|---|---|
| MQTT-PROTO-001 | HIGH | `[🪟][🐧]` | 对每种 packet type 枚举 fixed-header flags；输入一个合法 body | 仅规范允许的 flags 被接受；其余返回 flowie/protocol error | parser 无状态；失败输出不可读；逐 packet buffer | `mqtt-fast;mqtt-negative` / 10 s |
| MQTT-PROTO-002 | HIGH | `[🪟][🐧]` | 对 MQTT 5 packet type x property 建立允许矩阵 | 允许项解析成功；禁止项返回 flowie/protocol error | property view 仅借用当前输入；逐组合重置 | `mqtt-fast;mqtt-negative` / 10 s |
| MQTT-PROTO-003 | HIGH | `[🪟][🐧]` | 每个不可重复 property 出现两次；User Property 出现 0..limit 次 | 前者拒绝；后者在上限内接受，超限返回 resource/flowie/protocol error | 不保留部分 property；测试使用显式上限 | `mqtt-fast;mqtt-negative` / 10 s |
| MQTT-PROTO-004 | HIGH | `[🪟][🐧]` | Receive Maximum=0、Maximum Packet Size=0、Topic Alias=0 或超过协商上限 | range error；endpoint 映射为 MQTT 5 CONNACK/DISCONNECT `0x82`，已建连 Topic Alias 越界为 `0x94` | negotiated limits 不改变；每例新连接状态 | `mqtt-negative` / 20 s |
| MQTT-PROTO-005 | HIGH | `[🪟][🐧]` | VBI 使用截断、5 字节、溢出或非最短编码；分别放在 Remaining Length 和 property length | malformed packet；不得读过输入 | `consumed <= input_size`；guard bytes 保持不变 | `mqtt-negative` / 20 s |
| MQTT-PROTO-006 | HIGH | `[🪟][🐧]` | UTF-8 包含截断序列、NUL、surrogate、non-character；二进制/string 长度跨越尾部 | malformed packet；合法边界值 round-trip | 无借用 span 越界；每例独立 immutable input | `mqtt-negative` / 20 s |
| MQTT-PROTO-007 | HIGH | `[🪟][🐧]` | 枚举 CONNACK/PUBACK/PUBREC/PUBREL/PUBCOMP/SUBACK/DISCONNECT/AUTH reason code | packet/version 不允许的 code 被拒绝 | codec/parser 不保留 reason code | `mqtt-fast;mqtt-negative` / 10 s |
| MQTT-PROTO-008 | HIGH | `[🪟][🐧]` | 在 0、1、127、128、最大允许包和上限+1 处分片并拼包 | incomplete 与 complete 精确区分；粘包只消费第一帧长度 | framing buffer 是唯一 incomplete-byte owner；逐边界重建 | `mqtt-fast;mqtt-negative` / 20 s |
| MQTT-PROTO-009 | MED | `[🪟][🐧]` | 对每个成功解析的 packet 执行 encode -> parse -> encode | 规范化后的 bytes 和 typed fields 一致 | 中间 buffer 在下一轮前释放 | `mqtt-fast` / 20 s |
| MQTT-PROTO-010 | MED | `[🪟][🐧]` | level 3/4/5 CONNECT flowie/protocol-name/level 交叉组合，随后发送第二个 CONNECT | 仅 `MQIsdp/3`、`MQTT/4|5` 接受；第二 CONNECT 终止连接 | negotiated version 首包后不可变 | `mqtt-negative` / 20 s |

Endpoint 对 parser 分类的 wire oracle 必须独立断言：握手前能安全识别的 MQTT 5 CONNECT 错误返回对应
CONNACK reason，否则关闭；已建连 MQTT 5 协议错误在规范允许时发送 DISCONNECT；MQTT 3.x 无对应负
响应时直接关闭。测试不得把“关闭”与“发送错误包后关闭”视为同一个结果。

## B. Session owner 与 MQTT 状态机

从 [core 测试注册](../flowie/core/tests/module.json)中的现有 owner、session 和 repository 用例扩展。
所有事件通过 owner 公开或测试边界进入，
不可直接篡改内部字段制造终态。

| ID | 优先级 | 支持/环境标签 | 前置条件与事件序列 | 预期 wire/错误 | 权威终态、隔离 | 标签/超时 |
|---|---|---|---|---|---|---|
| MQTT-OWNER-001 | HIGH | `[🪟][🐧]` | QoS 1 PUBLISH 在 graph 成功、失败、超时和 ACK enqueue 失败点各执行一次 | 仅配置 settlement 达成后 PUBACK；失败不承诺 ACK | session inflight 为权威；已提交 Queue 记录不回滚，重投可重复 | `mqtt-fast;mqtt-negative` / 20 s |
| MQTT-OWNER-002 | HIGH | `[🪟][🐧]` | QoS 2 在 PUBLISH、PUBREC、PUBREL、PUBCOMP 前后断开并以同 session 重连 | reason/packet ID/DUP 符合阶段；完成一次业务 settlement | durable session inflight 阶段为权威；逐阶段新 namespace | `mqtt-fast;mqtt-persistence` / 60 s |
| MQTT-OWNER-003 | HIGH | `[🪟][🐧]` | 相同 client ID 建立第二连接，在旧连接 pending send/recv 时 takeover | 旧连接关闭，新 generation 独占 route；旧 completion 不可发到新连接 | session generation 为权威；等待旧 callback drain | `mqtt-flowie/transport;mqtt-negative` / 60 s |
| MQTT-OWNER-004 | HIGH | `[🪟][🐧]` | Receive Maximum=1，连续生成多条 outbound QoS 1/2，发送 PINGREQ 和 SUBSCRIBE，再逐条 ACK | 同时最多一个未完成的 PUBLISH。满窗口仍可收到 PINGRESP、SUBACK 和已有 QoS 2 交换的 PUBREL。QoS 1 在 PUBACK、QoS 2 在 PUBCOMP 后按序继续投递 | outbound inflight 为权威。断开并清空 session | `mqtt-fast` / 20 s |
| MQTT-OWNER-005 | HIGH | `[🪟][🐧]` | 达到 connection/session/subscription/inflight/retained/send HWM 后再加一项 | 返回版本可表达的 quota reason；无法表达时关闭；无 silent drop | 对应 owner count 不超过上限且失败项不存在 | `mqtt-negative` / 30 s |
| MQTT-OWNER-006 | HIGH | `[🪟][🐧]` | retained 新增、替换、零 payload 删除；订阅 RAP/RH/NL 组合 | retain flag 与投递次数符合 option；删除后新订阅无历史消息 | retained store 为权威；随机 topic 清理 | `mqtt-fast` / 30 s |
| MQTT-OWNER-007 | HIGH | `[🪟][🐧]` | persistent session 订阅后断开，期间发布，再以 Clean Start false/true 重连 | false 恢复并投递；true 丢弃旧 session；Session Present 正确 | session store 为权威；结束时显式 clean session | `mqtt-fast;mqtt-persistence` / 60 s |
| MQTT-OWNER-008 | HIGH | `[🪟][🐧]` | graceful DISCONNECT、网络丢失、takeover、Will Delay、session expiry 先后竞争 | 仅非正常断开按 deadline 发布一次 Will；取消条件不发布 | pending Will record 为权威；使用虚拟/可控时钟 | `mqtt-fast;mqtt-persistence` / 60 s |
| MQTT-OWNER-009 | MED | `[🪟][🐧]` | shared group 三订阅者含一个慢消费者，连续发布并触发其 HWM | 每条只选一个可用成员；慢成员不阻塞普通订阅者 | subscription index + per-session HWM；逐组随机前缀 | `mqtt-flowie/transport` / 90 s |
| MQTT-OWNER-010 | MED | `[🪟][🐧]` | overlapping filters、Subscription Identifier、No Local、`$SYS` 边界组合 | 每 session 的投递、QoS 合并和 identifier 列表精确 | subscription index 为权威；每例独立 session 集合 | `mqtt-fast` / 30 s |
| MQTT-OWNER-011 | MED | `[🪟][🐧]` | Message Expiry 跨 Queue 等待、session offline 和重启边界 | 过期消息不投递；剩余 expiry 单调减少 | record timestamp/expiry 为权威；使用可控时钟 | `mqtt-persistence` / 90 s |
| MQTT-OWNER-012 | MED | `[🪟][🐧]` | MQTT 3.1/3.1.1 publisher 向 MQTT 5 subscriber 发布，反向再测一次 | 5 -> 3.x 去 property；3.x -> 5 有空 property block；payload 不变 | 每个 subscriber negotiated version 为权威 | `mqtt-fast` / 30 s |
| MQTT-OWNER-013 | HIGH | `[🪟][🐧]` | 满额会话中入站 QoS 2 与出站 QoS 1 使用同一 Packet ID，保存 FSES 后恢复并重传 | 仅返回 PUBREC，两方向可独立完成。同方向重复 ID 仍拒绝 | `test_flowie_endpoint` 对照 B04 的 FSES 1.3 固定样本并检查字节一致性 | `mqtt-fast` / 20 s |

## C. 真实传输与生命周期

当前发布基线由已注册的 `flowie/core/tests/test_flowie_transport_baseline.c` 提供，并按 flowie/transport 生成具名
用例。测试使用仓库已有证书 fixture 与 CNet helper，验证真实握手和关闭，不以 YAML 解析成功代替
网络证据。更深的 framing、admission 和 shutdown 用例应继续迁移到当前 `flowie_endpoint_core` API。

| ID | 优先级 | 支持/环境标签 | 前置条件与事件序列 | 预期 wire/错误 | 权威终态、隔离 | 标签/超时 |
|---|---|---|---|---|---|---|
| MQTT-NET-001 | HIGH | `[🪟][🐧]` | TCP/TLS/WS/WSS x level 3/4/5：CONNECT、SUBSCRIBE、QoS 0/1/2 publish、UNSUBSCRIBE、PING、DISCONNECT | 每步收到版本正确的 ACK/投递；正常 EOF | connection/session owner 归零；每组合随机端口 | `mqtt-flowie/transport` / 90 s |
| MQTT-NET-002 | HIGH | `[🪟][🐧]` | TCP/TLS/WS/WSS 将两字节 Remaining Length 的 CONNECT 逐 byte 发送，再合并发送两个 PING | CONNECT 只完成一次；CONNACK 与两个 PINGRESP wire 结果、顺序正确 | 每个 flowie/transport 独立 endpoint；断开后 session load 归零 | `mqtt-flowie/transport;mqtt-negative` / 90 s |
| MQTT-NET-003 | HIGH | `[🪟][🐧]` | 每种 stream flowie/transport 单次 write 合并 CONNECT+两个 PING；owner lane 单次 write 合并两个 QoS1 PUBLISH，以及两个 PUBACK+PING | CONNACK/PINGRESP、publisher PUBACK 与 subscriber delivery 均按 packet 顺序生成，无丢帧或重复消费 | framing consumed 精确；ACK 后 inflight 释放，断开后 session 归零 | `mqtt-flowie/transport` / 90 s |
| MQTT-NET-004 | HIGH | `[🪟][🐧]` | pending recv、pending send、TLS handshake、WS close 各阶段触发 server stop | operation 以 shutdown/closed 结束，无 callback 访问已释放 owner | stop -> interrupt -> drain -> destroy 顺序；句柄回基线 | `mqtt-flowie/transport;mqtt-negative` / 90 s |
| MQTT-NET-005 | MED | `[🪟][🐧]` | client worker callback 内 enqueue 后续异步命令，再并发 destroy | accepted command 完成一次；拒收命令返回 shutdown；无死锁 | client worker 是状态 owner；join 后释放 context | `mqtt-flowie/transport` / 90 s |
| MQTT-NET-006 | HIGH | `[🪟][🐧]` | WS/WSS 精确/错误 path，`mqtt`/缺失/错误 token，携带合法 CONNECT 的 text frame，单帧/累计分片超限，非法 close；每次拒绝后连接合法 binary client | 仅精确 path、`mqtt` token 和 binary data 成功；text 返回 1003，超限返回 1009，非法 close 关闭 | 拒绝发生在 MQTT admission 前，flowie/protocol resource 的 session load 保持 0；listener 继续服务 | `mqtt-flowie/transport;mqtt-negative;mqtt-security` / 90 s |

`MQTT-NET-004` 已覆盖确定性 shutdown、Windows process handle 与 Linux `/proc/self/fd` 基线；TLS/WSS
在取基线前先完成一次 TLS backend warm-up，避免把全局一次性初始化误判为泄漏。

当前 `test_flowie_transport_baseline` 已注册到 `flowie-release`，并提供 TCP/TLS/WS/WSS × MQTT
3.1/3.1.1/5 × QoS 0/1/2 的真实 CONNECT、SUBSCRIBE、PUBLISH ACK、UNSUBSCRIBE、PING 和正常
DISCONNECT 证据。它只关闭 NET-001 的发布基线子集；NET-002..006 的 framing、异常 shutdown、资源
基线与 WS/WSS admission 仍需用当前 Core API 提供独立已注册结果。旧
Transport 场景以 [core Slate 注册](../flowie/core/tests/module.json)及实际执行结果为准。

## D. 持久化与故障注入

standalone 使用 `flowie/core/tests/test_flowie_protocol_repository.c` 验证 TurboDB ORM repository；
server/cluster 使用 `flowie/cluster/tests/test_flowie_cluster_raft_store.c` 与
`flowie/cluster/tests/test_flowie_cluster_state_machine.c` 验证 TurboRaft。故障注入必须位于 transaction、
Raft append/commit、snapshot/replay 边界，不能通过任意 sleep 猜测时序。

| ID | 优先级 | 支持/环境标签 | 前置条件与事件序列 | 预期 wire/错误 | 权威终态、隔离 | 标签/超时 |
|---|---|---|---|---|---|---|
| MQTT-STORE-001 | HIGH | `[🪟][🐧][orm]` | clone 后、commit 前注入失败，随后销毁并重建 endpoint | 无成功 ACK；重启后看不到未提交迁移 | ORM repository 为权威，旧 owner 未 swap | `mqtt-persistence;mqtt-negative` / 180 s |
| MQTT-STORE-002 | HIGH | `[🪟][🐧][orm]` | commit 成功后、owner swap/ACK enqueue/send 前分别失败 | repository 保留提交；客户端重投允许 at-least-once duplicate，不丢失 | committed row + revision 为权威 | `mqtt-persistence` / 180 s |
| MQTT-STORE-003 | HIGH | `[🪟][🐧][orm]` | 两个 generation 对同 session revision 提交 CAS | 仅一个成功；失败 generation 不覆盖新状态 | repository revision 为权威 | `mqtt-persistence;mqtt-negative` / 180 s |
| MQTT-STORE-004 | HIGH | `[🪟][🐧][orm]` | startup scan 遇到截断、未知版本、超限或字段冲突记录 | listener 启动前 fail fast，无 backend fallback | 原记录不被静默改写 | `mqtt-persistence;mqtt-negative` / 180 s |
| MQTT-RAFT-001 | HIGH | `[🪟][🐧][turboraft]` | 保存 term/vote、追加日志、生成快照后关闭并重开 | 完整恢复；损坏或 I/O 失败明确返回错误 | WalStorage 是 Raft 持久化唯一 owner | `turboraft;storage;recovery` / 180 s |
| MQTT-RAFT-002 | HIGH | `[🪟][🐧][turboraft]` | append 未提交 owner/PUBLISH entry，再推进 quorum commit | commit 前业务视图不变；commit 后恰好应用一次 | committed log/state machine 为业务事实源 | `turboraft;ownership;publish;recovery` / 180 s |
| MQTT-RAFT-003 | HIGH | `[🪟][🐧][turboraft]` | 从 snapshot + 后续 log 重建 owner directory | 派生索引与提交序列一致，无 ORM/Redis/PostgreSQL 读取 | owner directory 只读派生 | `turboraft;recovery` / 180 s |

## E. TLS、认证与 ACL

新增 `flowie/core/tests/test_flowie_security_integration.c`；HTTPS auth service 使用本地可编程 TLS fixture，禁止访问
生产服务。证书与 token 均为测试专用，日志断言要确认不会输出密码、token、Authentication Data 或私钥。

| ID | 优先级 | 支持/环境标签 | 前置条件与事件序列 | 预期 wire/错误 | 权威终态、隔离 | 标签/超时 |
|---|---|---|---|---|---|---|
| MQTT-SEC-001 | HIGH | `[🪟][🐧]` | 错误 CA、SAN mismatch、expired cert、证书/私钥不匹配、TLS 版本/套件不允许 | 握手失败，MQTT parser 不收到 CONNECT | TLS connection 无 session；每例独立 listener | `mqtt-security;mqtt-negative` / 180 s |
| MQTT-SEC-002 | HIGH | `[🪟][🐧]` | mTLS listener 分别接收无 client cert、非信任 cert、有效 cert | 前两者握手失败；有效证书得到 GmSSL `X509_verify_ok` 后才进入 CONNECT | verified identity 由 TLS owner 借给 auth；关闭后失效 | `mqtt-security` / 180 s |
| MQTT-SEC-003 | HIGH | `[🪟][🐧]` | HTTPS auth 返回 timeout、TLS error、非 2xx、错误 Content-Type、malformed/oversized JSON、错误 version/principal | MQTT 5 CONNACK `0x86` 或连接关闭；无 DB/anonymous fallback | SecurityRealm 不增加 principal；fixture 清空请求 | `mqtt-security;mqtt-negative` / 180 s |
| MQTT-SEC-004 | HIGH | `[🪟][🐧]` | Enhanced AUTH 缺失/错误 method、challenge data 越界、provider callback 失败、re-auth 改变 principal | AUTH/CONNACK/DISCONNECT 返回匹配 reason；owner change 关闭 | 原 session identity 不被部分刷新 | `mqtt-security;mqtt-negative` / 180 s |
| MQTT-SEC-005 | HIGH | `[🪟][🐧]` | default deny；publish/subscribe 每个 filter 混合 allow/deny，含 `#`、`+`、`$SYS` 与 containment 边界 | MQTT 5 返回逐操作 `0x87`；MQTT 3.x 按可表达能力拒绝/关闭；无 graph work | ACL generation + session principal 为判定输入 | `mqtt-security;mqtt-negative` / 120 s |
| MQTT-SEC-006 | MED | `[🪟][🐧]` | active session 期间发布新 ACL generation 或撤销 credential，随后 publish、subscribe、re-auth/reconnect | 行为严格符合已声明的 generation 生效点；不得混用两代规则 | published ACL bundle 是唯一事实源；测试后删除 root | `mqtt-security` / 180 s |
| MQTT-SEC-007 | MED | `[🪟][🐧]` | auth cache hit、TTL expiry、negative cache、provider unavailable、并发相同 credential | cache 命中不访问 provider；过期重新认证；失败默认 deny | provider result 为源、cache 为有界派生数据；使用计数 fixture | `mqtt-security` / 180 s |
| MQTT-SEC-008 | MED | `[🪟][🐧]` | WSS Origin 缺失/错误/允许值，仅当产品配置声明 Origin policy | 按显式 policy 接受或拒绝；未声明能力不得暗示校验 | WS handshake policy 为权威；每例新连接 | `mqtt-security;mqtt-flowie/transport` / 180 s |

## F. 跨实现互操作

MQTT 5 broker 一致性测试使用固定的 mqtt-lib 版本。Topic Alias 的正向用例和错误 CONNACK
的测试条件见 [MQTT 5 一致性测试说明](../interop/mqtt5-conformance/README.md)。

新增 `flowie/interop/` runner，固定 Mosquitto、EMQX、HiveMQ CE 的发布版本或 container digest；测试报告
记录 broker/client 版本、flowie/transport、MQTT level 和随机种子。public endpoint 只保留 smoke，不作为唯一证据。

| ID | 优先级 | 支持/环境标签 | 前置条件与事件序列 | 预期 wire/错误 | 权威终态、隔离 | 标签/超时 |
|---|---|---|---|---|---|---|
| MQTT-INTEROP-001 | MED | `[🪟][🐧][fixed-broker]` | Flowie client -> 固定 broker，level 4/5 x TCP/TLS/WS/WSS，执行 connect/sub/pub/unsub/disconnect | QoS 0/1/2 payload 与 ACK 完整；无 provider-specific waiver | 外部 broker namespace；容器销毁 | `mqtt-interop` / 300 s |
| MQTT-INTEROP-002 | MED | `[🪟][🐧][fixed-broker]` | Mosquitto CLI/library client -> Flowie，执行同一核心 trace | Flowie wire 与 session 终态符合版本契约 | Flowie session store；随机 namespace | `mqtt-interop` / 300 s |
| MQTT-INTEROP-003 | MED | `[🪟][🐧][fixed-broker]` | 双向测试 retained、persistent session、offline QoS、Will、message expiry | 重连后投递与 expiry 一致 | 各 broker 自身 store；每 trace 全新实例 | `mqtt-interop;mqtt-persistence` / 300 s |
| MQTT-INTEROP-004 | MED | `[🪟][🐧][fixed-broker]` | MQTT 5 properties、Topic Alias、Subscription Identifier、Response Topic/Correlation Data | 支持字段 byte-for-byte 保留；不支持组合明确跳过并记录能力 | wire capture + receiving client 为 oracle | `mqtt-interop` / 300 s |
| MQTT-INTEROP-005 | LOW | `[🪟][🐧][fixed-broker]` | level 3 TCP/TLS；WS/WSS 仅在对端支持 `mqtt` token 与该 dialect 时运行 | 支持时核心 trace 成功；能力不匹配显示 SKIP 而非 PASS | 不改变 Flowie 已声明的 token 边界 | `mqtt-interop` / 300 s |

## G. Fuzz、生成式测试与 corpus

新增独立 fuzz target，入口覆盖 framing、property block、CONNECT/PUBLISH/SUBSCRIBE/UNSUBSCRIBE/flowie/control
view。常规构建只运行固定 corpus replay；ASan/UBSan 或 Windows 对应 sanitizer job 执行持续 fuzz。

| ID | 优先级 | 支持/环境标签 | 输入生成 | 不变量 | 隔离与复现 | 标签 |
|---|---|---|---|---|---|---|
| MQTT-FUZZ-001 | HIGH | `[🪟][🐧][sanitizer]` | 任意 bytes -> framing/parser | 不崩溃、不越界、不 UAF；结果确定；`consumed <= size` | 保存最小化输入、seed、build profile | `mqtt-fuzz;mqtt-negative` |
| MQTT-FUZZ-002 | HIGH | `[🪟][🐧][sanitizer]` | 合法 packet AST 生成后随机破坏 property/length/UTF-8/flags | 成功则可重编码并复解析；失败不暴露 span | 每输入新 parser output | `mqtt-fuzz` |
| MQTT-FUZZ-003 | MED | `[🪟][🐧][sanitizer]` | 合法 packet stream 随机分片、合并、截断 | 完整前不消费成包，完整后与未分片结果一致 | 记录 chunk vector | `mqtt-fuzz` |
| MQTT-FUZZ-004 | MED | `[🪟][🐧]` | packet/state sequence model 生成 CONNECT 到 DISCONNECT 事件 | owner 不变量、packet ID uniqueness、HWM、ACK 前置条件始终成立 | 缩减为最小事件 trace | `mqtt-fuzz` |

初始 corpus 必须包含本矩阵 A 类的每个非法边界、各版本最小合法 packet、最大 VBI 边界、历史回归输入。
任何发现的 crash 或语义偏差先加入 deterministic regression，再修复实现。

## H. 单实例 Endurance、Soak、混沌与资源边界

这些用例使用独立 executable/job，不进入 `mqtt-fast`。单实例 endurance 记录 seed、客户端数、消息数、
有界历史容量、drain 终态和停止耗时；scheduled soak 另行记录持续时间、payload 分布、并发数、
P50/P95/P99、失败率、进程内存、线程/句柄数和 backend retry 次数。

`test_flowie_mqtt_endurance` 与旧 `test_flowie_mqtt_soak` 的隔离语义不同：前者在一个 broker 实例中
持续推进多客户端状态，后者反复启动子进程以验证独立 trace 和进程级资源释放。两者不能互相替代。
`FLOWIE_MQTT_ENDURANCE_MESSAGES` 调整 ENDURANCE-001 发布数（1..10000），
`FLOWIE_MQTT_ENDURANCE_TAKEOVERS` 调整 ENDURANCE-002 接管轮数（1..1000）；非法值使对应测试失败。

| ID | 优先级 | 支持/环境标签 | 负载与故障 | 验收条件 | 权威终态、清理 | 标签/建议时长 |
|---|---|---|---|---|---|---|
| MQTT-ENDURANCE-001 | MED | `[🪟][🐧]` | 单 broker 实例；MQTT 3.1.1/5 发布者与订阅者交错发送；持久订阅者离线后恢复 | 每生产者序列、跨版本 fan-out、Session Present 与离线重放准确；固定 seed 可复现 | 有界元数据历史；drain 后 connection/inflight/queue 为零，持久 session 保留 | `mqtt-endurance;mqtt-persistence` / 默认 32 条，门禁可配置至 10k |
| MQTT-ENDURANCE-002 | HIGH | `[🪟][🐧]` | 单 broker 实例；两个 MQTT 5 连接使用相同 Client ID，反复接管同一持久 session，并在每次接管前后发布 | replacement CONNACK 始终为 Session Present=1；旧 owner 收到 `0x8e`；接管前后 payload、生产者序列准确 | 始终只有一个 session 事实源；有界历史；drain 后 connection/inflight/queue 为零，session 保留 | `mqtt-endurance;mqtt-persistence` / 默认 16 轮，可配置至 1000 |
| MQTT-ENDURANCE-003 | HIGH | `[🪟][🐧]` | 单 broker 实例；MQTT 5 持久订阅者 Receive Maximum=1 且不确认首条 QoS 1，MQTT 3.1.1 健康订阅者正常确认 | 第二条消息触发慢连接隔离；健康连接继续准确接收后续 32 条消息，无跨客户端阻塞 | per-session inflight 配额；慢 session 保留供恢复；drain 后 connection/inflight/queue 为零 | `mqtt-endurance;mqtt-persistence` / 34 条发布 |
| MQTT-ENDURANCE-004 | HIGH | `[🪟][🐧]` | 单 broker 实例；MQTT 5 QoS 2 持久订阅者分别在收到 PUBLISH 未发 PUBREC、收到 PUBREL 未发 PUBCOMP 时断线重连 | 首次恢复重放相同 packet ID 的 DUP PUBLISH；第二次恢复重放 PUBREL；完成后无额外投递 | broker-owned outbound QoS 2 阶段为事实源；drain 后 connection/inflight/queue 为零，session 保留 | `mqtt-endurance;mqtt-persistence` / 2 次恢复 |
| MQTT-ENDURANCE-005 | HIGH | `[🪟][🐧]` | 单 broker 实例；异常断开后在 Will Delay 内以同 Client ID 重连；另一个连接设置 Will Delay 大于零且 Session Expiry=0 | 重连取消第一个 Will；第二个 Will 因 session 先 expiry 立即且仅发布一次 | pending Will/session deadline 为事实源；1.2 s 有界观察；drain 后 connection/inflight/queue 为零 | `mqtt-endurance;mqtt-persistence` / 2 个 Will 竞争 |
| MQTT-ENDURANCE-006 | HIGH | `[🪟][🐧]` | 单 broker 实例；exact、`+`、`#` 与双成员 shared group 并存，exact 在固定轮次 unsubscribe/resubscribe，topic A/B 交替发布 | exact 仅收到 4 个 active+A 交集；`+`/`#` 各收到全部 16 条；每条 shared publication 恰有一个成员收到 | subscription index 为路由事实源；每轮同步 ACK 与负交付观察；drain 后 connection/inflight/queue/session 为零 | `mqtt-endurance;mqtt-persistence` / 16 轮 |
| MQTT-ENDURANCE-007 | HIGH | `[🪟][🐧]` | 单 broker 实例同时保留未 PUBREC 的 QoS 2、离线 QoS 1、未 PUBACK inflight 和 delayed Will，再直接 stop | stop 在 3 s 上界内成功；不死锁、不依赖客户端补 ACK；connection/inflight/queue 为零 | task admission、session store 与 Salts executor 共同遵守 drain 协议；4 个持久 session 事实保留 | `mqtt-endurance;mqtt-persistence` / 4 类 admitted state |
| MQTT-ENDURANCE-008 | MED | `[🪟][🐧]` | MQTT 5 小包长上限、离线与离线满额、发布立即过期 | 超长 2、离线 3、离线满额 2、发布过期 1、投递过期 0 | 健康连接继续接收，停止后检查 Core 快照 | `mqtt-endurance;mqtt-persistence` |
| MQTT-ENDURANCE-009 | HIGH | `[🪟][🐧]` | SQLite 持久会话，两个订阅者仅一方携带标识符 1，端点上限 1024 字节 | 满长 PUBLISH 仅跳过扩展后超长的副本，缩短 2 字节后双方均收到，三条连接存活 | 满长 QoS 报文连同会话键能写入仓库 | `mqtt-endurance;mqtt-persistence` / QoS 0、1、2 |
| MQTT-ENDURANCE-010 | HIGH | `[🪟][🐧]` | SQLite，两个在线副本合计超过 1024 字节发送预算，另有一个离线会话 | 发布者断开，三个会话均无新投递，Packet ID 未推进 | 查询会话行并分别恢复会话，检查无意外重放 | `mqtt-endurance;mqtt-persistence` / QoS 1 |
| MQTT-ENDURANCE-011 | MED | `[🪟][🐧]` | SQLite，保留消息和重连重放超过客户端包长，另有一份离线投递过期 | 超长 2、投递过期 1、发布过期 0，后续小包正常 | 对照重连前后快照与实收消息 | `mqtt-endurance;mqtt-persistence` / QoS 1 |
| MQTT-ENDURANCE-012 | HIGH | `[🪟][🐧]` | SQLite，离线会话同时命中普通和共享订阅，仅一个 inflight 槽位 | 每轮仅重放一份，另一份计为离线满额 | 首轮确认后下一轮可复用同一槽位 | `mqtt-endurance;mqtt-persistence` / 2 轮 |
| MQTT-ENDURANCE-013 | HIGH | `[🪟][🐧]` | SQLite 触发器拒绝同批第二份写入，两个在线持久会话 | 整批失败计一次，两份投递及 Packet ID 同时回滚，重连无误投 | 直接查询仓库，解除故障后验证两个会话仍能接收新消息 | `mqtt-endurance;mqtt-persistence` / QoS 1 |
| MQTT-ENDURANCE-014 | HIGH | `[🪟][🐧]` | SQLite，同一离线会话已有投递，双重匹配的第二次更新发生版本冲突 | 整批失败计一次，前一条投递保留，失败批次无重放，下一批两个副本都能接收 | 检查多次更新同一会话时的撤销顺序及重连内容 | `mqtt-endurance;mqtt-persistence` / QoS 1 |
| MQTT-ENDURANCE-015 | HIGH | `[🪟][🐧]` | SQLite，先发三条 QoS 1，仅确认第一条再恢复会话 | 第二条先于第三条重放，两条均保留原 Packet ID 并设置 DUP | PUBACK 后等待 PINGRESP 再断开 | `mqtt-endurance;mqtt-persistence` |
| MQTT-ENDURANCE-016 | MED | `[🪟][🐧]` | MQTT 3.1、3.1.1 和 5 发布者，MQTT 5 订阅者的两个匹配过滤器使用相同标识符 | 从单个过滤器扩展为两个时，同一份 PUBLISH 中的标识符从一个增为两个 | 逐字节核对属性列表 | `mqtt-endurance;mqtt-persistence` |
| MQTT-ENDURANCE-017 | HIGH | `[🪟][🐧]` | SQLite，同一会话唯一槽位已有出站投递，客户端同时发布 QoS 1 和 2 | PUBACK 和 PUBREC 都返回 0x97，确认出站投递后可正常发布 | 同一连接检查报文类型、Packet ID 和原因码 | `mqtt-endurance;mqtt-persistence` |
| MQTT-ENDURANCE-018 | HIGH | `[🪟][🐧]` | 内存与 SQLite 分别验证纯 QoS 0 后向三个订阅者投递 QoS 1、0、2 | QoS 0 不消耗 Packet ID。提交后断开 QoS 1 对端，QoS 2 仍可完成，重连后 QoS 1 按原 ID 重放 | 逐份核对主题、载荷、DUP、ID 和握手 | `mqtt-endurance;mqtt-persistence` |
| MQTT-ENDURANCE-019 | HIGH | `[🪟][🐧]` | SQLite，订阅后重放一条保留消息，再发布一条实时消息 | 第一份设置 RETAIN 且 ID 为 1，第二份清除 RETAIN 且 ID 为 2 | 同一订阅者逐份确认 | `mqtt-endurance;mqtt-persistence` |
| MQTT-ENDURANCE-020 | HIGH | `[🪟][🐧]` | SQLite，旧连接持有唯一未确认 QoS 1 投递，另一连接用同一 Client ID 接管 | 旧连接收到 0x8e，新连接按原 ID 和 DUP 重放。PUBACK 后再次投递成功 | 核对 PINGRESP、会话数、连接和发送预算排空 | `mqtt-endurance;mqtt-persistence` |
| MQTT-ENDURANCE-021 | HIGH | `[🪟][🐧]` | SQLite 会话访问占用存储线程，端点取出离线 QoS 1 扇出后并发停止 | 停止完成时队列、连接和端点发送用量排空，重建端点后仅收到一份原消息 | 等待 CLOSING 后释放存储线程，恢复会话并核对 PUBACK 与 PINGRESP | `mqtt-endurance;mqtt-persistence` |
| MQTT-ENDURANCE-022 | MED | `[🪟][🐧]` | MQTT 5 订阅者给精确过滤器设置 No Local，再增加普通的重叠通配过滤器 | 自发消息先不回送，增加通配订阅后仅回送一份 QoS 0。其他发布者的匹配合并成一份 QoS 1 | 检查来源、负载、QoS 与 PINGRESP | `mqtt-endurance;mqtt-persistence` |
| MQTT-ENDURANCE-023 | HIGH | `[🪟][🐧]` | SQLite 恢复后比较 Retain Handling 0、1、2 | 只向符合要求的订阅重放，原 300 秒寿命重放时最多剩 120 秒 | 检查属性、RETAIN 和重复订阅 | `mqtt-endurance;mqtt-persistence` |
| MQTT-ENDURANCE-024 | HIGH | `[🪟][🐧]` | 保留消息已提交，SQLite 拒绝实时投递 | 旧会话恢复后无实时副本，新的订阅者收到保留消息 | 核对失败计数并重建端点 | `mqtt-endurance;mqtt-persistence` |
| MQTT-ENDURANCE-025 | HIGH | `[🪟][🐧]` | 删除首个保留主题，替换换入槽位的记录，再拒绝一次替换 | 只重放上次提交的值 | 通配订阅检查主题和负载 | `mqtt-endurance;mqtt-persistence` |
| MQTT-ENDURANCE-026 | HIGH | `[🪟][🐧]` | 同一 SQLite 文件连续三次打开，先确认保留值并留下未确认的实时副本 | 原会话收到同号 DUP，新会话收到 RETAIN，确认后再次重启无重复 | 每次排空并关闭仓库，检查投递存储失败计数 | `mqtt-endurance;mqtt-persistence` |
| MQTT-SOAK-001 | MED | `[🪟][🐧][scheduled]` | reconnect storm + 相同/不同 client ID takeover | 无死锁/UAF；拒绝明确；结束后 connection/session 数符合 expiry | owner counters；停止后等待 drain | `mqtt-soak` / 30 min |
| MQTT-SOAK-002 | MED | `[🪟][🐧][scheduled]` | 100k subscription add/remove 与并发 publish | topic index 结果正确，延迟无持续增长 | subscription owner；结束删除 sessions | `mqtt-soak` / 30 min |
| MQTT-SOAK-003 | HIGH | `[🪟][🐧][scheduled]` | 一个慢 subscriber + 多个正常 subscriber，填满 send HWM | 慢连接被隔离/拒绝，正常连接持续前进，无无界内存 | per-connection Queue/HWM；内存回基线 | `mqtt-soak` / 30 min |
| MQTT-SOAK-004 | HIGH | `[🪟][🐧][scheduled]` | TLS/WSS connect/disconnect loop，随机在 handshake/read/write/close 停止 | 无句柄、证书、socket、线程泄漏 | OS handle + allocator counters；实例销毁 | `mqtt-soak;mqtt-security` / 60 min |
| MQTT-SOAK-005 | HIGH | `[🪟][🐧][scheduled][turboraft]` | leader 切换、append/commit 超时、重启与 snapshot 恢复 | 无 commit 前应用或 silent ACK；重复仅出现在声明的 at-least-once 边界 | committed index + state-machine trace | `mqtt-soak;mqtt-persistence;turboraft` / 60 min |
| MQTT-SOAK-006 | MED | `[🪟][🐧][scheduled]` | ingress command queue 与 worker Disruptor 分别达到 HWM，同时触发 shutdown | fail fast，无任务泄漏，accepted/durable 状态可解释 | 各边界 counters；drain 后为零 | `mqtt-soak` / 30 min |

默认资源验收：warm-up 后 RSS 不持续单调增长；停止并完成 allocator/backend 延迟释放后，Flowie 自有
allocation、连接、session、route、pending command 和 CNet handle 回到 fixture 基线。具体数值阈值需先
由稳定 CI 主机建立 10 次基线，再以中位数和离散度固化，不能在代码中猜一个通用绝对值。

[扇出基准](../flowie/core/tests/benchmark_flowie_mqtt_fanout.c) 由 `benchmark` 预设单独注册，
使用和 Endurance 相同的[回环端点](../flowie/core/tests/test_mqtt_broker.h)。单订阅者分别走内存和
文件 SQLite，内存还覆盖 32 路扇出和一快一慢两个订阅者。慢端每四条发布才读取并确认，末批按实际条数排空。
用 `FLOWIE_BENCH_MESSAGES` 指定每场发布数，范围 1–10000，默认 1000，另预热 64 条。
`FANOUT_METRIC` 仅在逐条校验并排空后输出。进程高水位跨用例累积，内存对照需分别启动进程。
[实测与步骤](BROKER_CPP17_TODO.md#扇出基准)记录窗口、计时边界和样本量。

## I. 发布门禁与执行顺序

本节记录门禁设计。当前自动化范围见 [SDK 资格与产品发布要求](RELEASE_GATE.md)。

| ID | 优先级 | 支持/环境标签 | 检查 | 失败条件 | 标签/超时 |
|---|---|---|---|---|---|
| MQTT-GATE-001 | HIGH | `[🪟][🐧]` | 发布检查枚举 `flowie-release` 必需 live tests | 任一必需测试不存在或 `Disabled` 即失败，不允许以 0 tests 通过 | `flowie-release` / 10 s |
| MQTT-GATE-002 | HIGH | `[🪟][🐧][orm][turboraft][fixed-broker]` | release manifest 收集 test、label、owner/version、证书模式与结果 | 缺少 standalone ORM、TurboRaft store/state machine、固定 interop 或真实 TLS/mTLS 证据即失败 | `flowie-release` / 10 s |
| MQTT-GATE-003 | MED | `[🪟][🐧][scheduled][sanitizer]` | nightly corpus、soak 和 sanitizer 结果关联同一 revision | crash、sanitizer finding、资源单调增长或无法复现的缺失 seed 即失败 | scheduled job |

实施顺序：

1. **P0 / HIGH correctness**：MQTT-PROTO-001..008、OWNER-001..008、NET-001..004、
   STORE-001..007、SEC-001..005、FUZZ-001、GATE-001。先建立 flowie/protocol/state/persistence 的失败 oracle。
2. **P1 / MED compatibility**：补齐 owner 边界、provider-neutral persistence trace、本地 TLS/auth fixture、
   固定版本互操作与 corpus replay。
3. **P2 / operational assurance**：生成式 state model、soak/chaos、资源基线和 release manifest。

P0 完成标准不是用例文件存在，而是：所有 HIGH ID 有独立可筛选结果；`mqtt-fast` 无网络依赖且零失败；
本地 flowie/transport 使用真实 socket；standalone ORM fault contract 与 TurboRaft replay contract 均通过；错误路径的
wire、owner 和持久化三类断言同时成立。

## 多日订单与退款回放

**HIGH**　[服务端测试](../flowie/server/tests/test_flowie_server_runtime.c) 中的
`reconciles multi-day orders` 使用签名包、真实 RulesForge worker、MQTT TLS、
HTTPS 身份认证和 mTLS 接收端。仅在 `rulesforge-live` 和 `rulesforge-redis` 中注册。
[数据与预期结果](../flowie/server/tests/rulesforge_orders.h)按天生成，使用固定的七日金额表。

每天以 UTC 23:59:59.950 为起点，首日从 2023-12-31 开始。每批先向禁止的主题发一条
QoS 1 消息，要求收到 `0x87`。将同一订单发往允许的主题后必须正常入队。
订单 A、B、C、D 的事件偏移分别为 0、40、99、199 ms，到达顺序为 C、A、D、B。
四笔订单和六条水位线交替使用 QoS 1、2，每天交换起始 QoS。每满 31 天，
在下一批开始前断开并恢复同一持久会话，要求 `Session Present=1`。

每次推进水位线 `t`，测试独立求和 `(t - 100 ms, t]` 内的订单，金额使用 0.25 的整数倍。
退款以负数计。价格为窗口金额加 5，严格大于 30 才输出 `high`，否则输出 `normal`。
首日 A、B、C、D 分别为 10、15、0.25、25，预期如下。

| 水位偏移 | 窗口内订单 | 价格 | 输出 |
| ---: | --- | ---: | --- |
| 0 ms | A | 15 | normal |
| 40 ms | A、B | 30 | normal |
| 99 ms | A、B、C | 30.25 | high |
| 100 ms | B、C | 20.25 | normal |
| 140 ms | C | 5.25 | normal |
| 199 ms | D | 30 | normal |

每周第三天在 99 ms 水位返回一次 HTTP 503，其他投递返回 202。逐日检查请求顺序、
证书指纹、Domain、发布摘要、代次、目标和正文，拒收后后续投递必须继续。
接收端按请求序号独占槽位，复制非空投递标识。当天结果对齐后才发下一批，
关闭服务和接收端后检查所有标识互异，最多保留 21,960 个。SQLite 还要按序号逐行比对
保留的主题、原始消息、处理状态、投递标识、正文和 HTTP 状态。Redis 分支验证外部可见的
投递和顺序，队列内部状态由 [Redis 用例](../flowie/control/tests/test_flowie_control_release_redis.c)单独验证。

按[队列联调步骤](CONTROL_GUIDE.md#选择处理队列的存储)设置环境并构建两套预设后，可单独运行长回放。
`FLOWIE_TEST_RULESFORGE_DAYS` 默认为 7，只接受 1 到 3,660 的十进制整数。

```sh
set -eu
export FLOWIE_TEST_RULESFORGE_DAYS=1096
build/rf/live/bin/test_flowie_server_runtime --filter "reconciles multi-day"
build/rf/redis/bin/test_flowie_server_runtime --filter "reconciles multi-day"
```

| 业务日数 | 入队 | ACL 拒绝 | HTTP 202 | HTTP 503 | 恢复会话 | SQLite 保留序号 |
| ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 7 | 70 | 7 | 41 | 1 | 0 | 1–70 |
| 366 | 3,660 | 366 | 2,144 | 52 | 11 | 1–3,660 |
| 1,096 | 10,960 | 1,096 | 6,419 | 157 | 35 | 2,769–10,960 |

日数为 `N` 时，共发布 `11N` 条，入队 `10N` 条，投递 `6N` 次，
其中 `floor((N + 4) / 7)` 次返回 503。第 820 天超过 8,192 条历史上限。
每个场景仅启动一次服务。跨业务日回放不能证明进程长期运行无泄漏、主机掉电可恢复或跨区域网络稳定。

## 与现有测试的映射

以下映射记录当前直接证据，后续扩展继续复用相同 fixture，避免复制同一 happy path：

- AUTH、Topic Alias、Assigned Client Identifier、Receive Maximum 等属性的编解码及非法组合由
  [协议矩阵](../flowie/protocol/tests/test_flowie_mqtt_protocol_matrix.c)验证。Endpoint 行为和会话恢复
  证据按 [core Slate 注册](../flowie/core/tests/module.json)逐项核对。
- standalone repository commit 故障、重建恢复与二进制边界由 ORM harness 复用统一
  row/revision/故障契约覆盖。
- TCP/TLS/WS/WSS 的基本 CONNECT/SUBSCRIBE/QoS 0/1/2 PUBLISH/UNSUBSCRIBE/PING/DISCONNECT 已由
  已注册的 `flowie/core/tests/test_flowie_transport_baseline.c` 覆盖；更深的 TLS/mTLS 失败矩阵、半开握手
  shutdown、WS/WSS path/subprotocol/frame 负例只有在迁移为当前 API 的已注册测试后才计入 release
  evidence。
- standalone CONNECT commit 失败、无脏 session 重试、丢失 CONNACK 后重建恢复已在
  `flowie/core/tests/test_flowie_protocol_repository.c` 覆盖；QoS checkpoint、CAS、丢失 commit reply、损坏记录、
  expiry revision fencing 和二进制边界已经进入统一 trace。
- [单实例 Endurance](../flowie/core/tests/test_flowie_mqtt_endurance.c) 已在 Core 注册，覆盖路由变更、
  shared-group 单交付、关闭收敛和 SQLite 会话恢复。
  [会话索引测试](../flowie/core/tests/test_flowie_session_delivery_index.c) 验证过期清理后的顺序、
  Packet ID 索引及双向额度用满后的快照恢复。
- `flowie/cluster/tests/test_flowie_cluster_raft_store.c` 验证 term/vote、日志与快照恢复；
  `flowie/cluster/tests/test_flowie_cluster_state_machine.c` 验证 owner/PUBLISH 数据只在 commit 后应用。
- [Client 本地传输测试](../flowie/client/tests/test_flowie_mqtt_client_transport.c) 验证入站 QoS 2 去重、
  出站 QoS 1/2 各阶段恢复、别名处理、重连上限和 TCP/WS 保活。
  可选公网测试见 [client Slate 注册](../flowie/client/tests/module.json)。发布兼容性验证使用固定 Broker。

新增 Slate target 时，先沿用相邻 `module.json`、TinyTest fixture 和 CNet helper。只有 failure
domain 不同或需要 sanitizer/live backend 时才拆 executable。测试文件、证书、corpus 与 runner 都归属
对应 `tests/` 或 `interop/`，不得把 mock/stub 或测试数据放入生产头文件。

## 参考规范与一手测试集

- MQTT 5.0 specification: <https://docs.oasis-open.org/mqtt/mqtt/v5.0/mqtt-v5.0.html>
- MQTT 3.1.1 specification: <https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/mqtt-v3.1.1.html>
- MQTT 3.1/3.1.1 differences: <https://github.com/mqtt/mqtt.org/wiki/Differences-between-3.1.0-and-3.1.1>
- Mosquitto broker test inventory, pinned inspection revision `7b8aba105b77253309de24664bbae69d0cae3da0`:
  <https://github.com/eclipse-mosquitto/mosquitto/blob/7b8aba105b77253309de24664bbae69d0cae3da0/test/broker/test.py>
- Mosquitto broker test notes at the same revision:
  <https://github.com/eclipse-mosquitto/mosquitto/blob/7b8aba105b77253309de24664bbae69d0cae3da0/test/broker/readme.txt>
