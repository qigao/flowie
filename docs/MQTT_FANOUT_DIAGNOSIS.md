# MQTT PUB/SUB 扇出诊断与设计评审

遇到“发布后只有一个客户端收到”，先确认这条 PUBLISH 是否进入单机扇出，再看哪些会话
被选中、哪些副本获得发送预算。发布者收到 PUBACK 只能证明对应的入站处理进度。
确认订阅端实际收到，需要看该连接上的 PUBLISH 和相应 QoS 握手。

本文覆盖 Flowie Core 和 Server。客户端应用收到报文后的分发不在此范围内。

## 第一步　确认发布路径

| 入口 | 如何判断 | 预期结果 |
| --- | --- | --- |
| 单机 managed-session Core | 检查配置的 `on_message` 是否把完整 PUBLISH 交给 `flowie_endpoint_core_send_message` | `SALTS_OK` 表示端点接纳了异步命令，目标选择稍后进行。自定义回调可以自行消费消息 |
| 签名 Domain release | 核对活动 generation、ACL、source 和 watermark 映射，并检查 QoS 2 重复交换的准入回执 | 规则命中的输入交给 journal，输出走 HTTPS。命中的 retained 输入被拒绝。准入失败向上传播 |
| 未命中规则、仅 ACL 或 broker Will | 在 `flowie_server_release_dispatch` 检查 `rc == SALTS_OK && !handled` | 交给原回调。单机 Server 的回调向 Core 提交扇出，仍受会话及容量限制 |
| cluster 绑定或关闭 managed sessions | 对有效 PUBLISH 检查 Core 提交返回码 | 同步返回 `SALTS_ENOTSUP`。复制完成或 edge action 被接纳均不能证明已经向订阅者投递 |

网关先检查重复 QoS 2 的已存回执，再查询当前处理规则。不能为补发一份 MQTT 消息而
绕过 journal，也不能把已编码的 edge action 当作跨节点订阅路由。设计边界见
[Domain release 决策](ADR_DOMAIN_RELEASE.md#mqtt-routing-and-output-acknowledgement)和
[集群会话归属](ADR_MQTT_CLUSTER_OWNERSHIP.md#publish-and-subscriber-delivery)。

源码入口为 [Core API](../flowie/core/include/flowie.h)、
[Server 分派](../flowie/server/src/server_runtime.c)、
[发布准入](../flowie/server/src/server_release.c)和
[规则路由](../flowie/control/src/control_release_mqtt.c)。

## 第二步　核对在线会话和实际订阅

对照两端的 CONNECT、CONNACK、逐过滤器 SUBACK、发布主题和断开顺序。保留协议版本、
时间、协商限制与脱敏后的会话标识即可。下面的选择逻辑在
[endpoint.c](../flowie/core/src/endpoint.c) 的 `flowie_fanout_select`。

1. **会话接管**　相同 Client ID 在允许接管时只保留新连接。核对主体、Clean Start、
   Session Present 和会话过期时间。旧 MQTT 5 连接在允许发送终止包时可见 `0x8E`，
   也可能直接断开。连接成功不代表旧订阅仍存在。
2. **订阅被拒**　MQTT 5 分别检查未授权 `0x87`、配额耗尽 `0x97`。MQTT 3.1.1
   检查 `0x80`，3.1 可能只看到断开。发布侧 ACL 拒绝也会阻止应用分派，
   MQTT 5 QoS 1/2 可在 PUBACK 或 PUBREC 中报告 `0x87`。
3. **普通订阅**　检查实际主题和通配符，根通配符不覆盖 `$SYS`。同一会话的重叠匹配
   合并，保留适用的 Subscription Identifier。设置 `no_local` 的匹配排除发布会话自身。
   不同会话的普通匹配分别产生副本。
4. **共享订阅**　每个命中的 `$share/<group>/<filter>` 条目轮转选择至多一个成员。
   优先选在线成员。没有在线成员时，只有发布和订阅 QoS 均非零、会话仍有效且
   inflight 有空间的持久会话才有机会入选。同一会话还可以独立命中普通订阅。
   若两个客户端都要收到每条消息，分别使用普通订阅和不同的 Client ID。

## 第三步　区分跳过、慢连接隔离和整批失败

对已选目标，`flowie_fanout_delivery_build` 按收件人的协议版本重新编码，
投递 QoS 取发布与授予 QoS 的较小值。下表的跳过计数来自
[内部 Core 快照](../flowie/core/src/endpoint.h)。现场可按 `Flowie.Endpoint` 的日志定位，
这些快照字段没有全部进入公开 Queue Status。

| 证据 | 计量单位与触发点 | 核对项 |
| --- | --- | --- |
| `fanout_skipped_size_limited` | 每个超限副本。日志 `reason=size-limited`，阶段为 `fanout`、`retained`、`system` 或 `replay` | 比较完整出站包长、端点上限、当前连接 Maximum Packet Size。重连超限的待发 PUBLISH 在成功移除后计数 |
| `fanout_skipped_offline` | 已选目标离线且投递 QoS 为 0 或会话过期区间为 0 | 检查实际授予 QoS 和会话保留设置 |
| `fanout_skipped_offline_full` | 已选离线目标缺少 inflight 空位 | 检查未确认记录和每会话上限 |
| `fanout_skipped_expired` | 选目标前已过期的发布，每条发布计一次 | 检查 Message Expiry Interval 和处理时间 |
| `deliveries_expired` | 已形成的投递在 `drain`、`connect` 或 `replay` 阶段过期，按移除的副本数累加 | 一条发布可对应多个副本，不能与上一行相加推算丢失发布数 |
| `delivery_store_failures` | 每次向仓库提交新投递失败计一次，无论批内有多少副本 | 检查 `delivery-batch-failed` 的错误码、QoS 副本数及内存撤销状态。发送预算不足不计入此项 |
| `slow_subscriber_disconnects` | 在线连接发送高水位或会话 inflight 配额耗尽 | 比较 Queue Status、`slow-subscriber-isolation`、ACK 进度和 Receive Maximum。仅该连接被隔离 |

`fanout-skip` 使用 DEBUG，`slow-subscriber-isolation` 使用 WARN，按累计值为 2 的幂时抽样。
批量清理可以跨过抽样点。没有新增日志不能排除跳过。派生索引失效后在下次选择时
重建，`subscription-index-rebuild` 对成功重建抽样，失败记 WARN 并返回错误。

**HIGH　整批发送预算不足。** 端点预算为取默认值后的 `send_hwm_bytes × max_connections`，
乘积不能用 `size_t` 表示时注册返回 `SALTS_ERANGE`。
`flowie_fanout_batch_admit` 在为任何订阅者分配真实 Packet ID
或写入离线投递前，先为所有在线副本取得预算。任一预留失败，整批释放，命令失败，
发布连接可能关闭。已提交的 retained 记录独立保留。

**HIGH　投递写入失败。** 预算通过后，一次扇出的在线与离线 QoS 1/2 副本共用一个事务。
如果某次写入被拒或会话修订号冲突，仓库回滚本批，端点倒序恢复 Packet ID 和修订号。
上一次成功提交的投递保留。查找按累计次数为 2 的幂抽样的 ERROR 日志
`delivery-batch-failed stage=store`。若 `session_undo_status` 非零，需单独排查内存状态。
事务提交后发生的连接隔离仍受会话重放规则约束。详见[架构说明](ARCHITECTURE.md)。

## 复现与验收

**计算**　MQTT 5 主题 `end/m`、空属性、QoS 0、正文 1013 字节时，
完整包长为 `3 + 2 + 5 + 1 + 1013 = 1024` 字节。仅 B 订阅时带标识符 1，
转发给 B 需再加 2 字节。若端点上限为 1024，A 收到，B 的副本被跳过，
发布者保持连接。正文减少 2 字节后两端都能收到。QoS 1/2 的 Packet ID
占 2 字节，等长测试的正文改为 1011 和 1009 字节。

**验证入口**　在按 [README](../README.md) 恢复依赖的 Windows 工作区运行

```powershell
slate test --preset windows-llvm-mingw-x64 --build-dir build/fanout-admission --targets test_flowie_core test_flowie_mqtt_endurance test_flowie_protocol_repository test_flowie_transport_baseline
```

- [ENDURANCE-001、002、003、006](../flowie/core/tests/test_flowie_mqtt_endurance.c) 覆盖双订阅者、
  会话接管、慢连接和共享选择。008 检查实时跳过计数。
- 009 至 012 使用 SQLite 会话仓库，分别核对满长包、整批预算失败后的重连、
  保留消息及离线重放、同一会话多次匹配的容量。具体断言见[测试矩阵](MQTT_TEST_MATRIX.md)。
- 013 和 014 用 SQLite 触发器分别拒绝第二份写入、制造同一会话的修订号冲突。
  核对仓库状态、重连实收消息和下一批投递，区分整批回滚和正常重放。
- `test_flowie_core` 验证预算乘积边界、集群绑定下的 PUBLISH 立即报错。真实网关需额外核对
  签名包、活动规则和 journal。多节点行为需独立的集群环境验证。

