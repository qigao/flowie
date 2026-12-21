# Broker C++17 迁移 TODO

[设计与事务边界](ADR_BROKER_CPP17.md) · [MQTT 测试矩阵](MQTT_TEST_MATRIX.md) · [发布要求](RELEASE_GATE.md)

**当前进度**　已完成 20/21 项。集群适配保留 C。**R02** 已完成 Linux Clang x64 和 Windows LLVM-MinGW x64 本地验收及三机回归，仍需验证其余九个平台配置。
单实例回退演练已通过。SQLite 尾延迟波动较大，发布前需在稳定主机复核。

每项以编号跟踪。完成后将 `[ ]` 改成 `[x]`，在本页末尾补充修订或工作区标识、平台、命令、
结果和未覆盖范围。失败时保留未勾选状态并记录失败用例。回退后重新打开受影响的项目。
每阶段在合入前复跑本页四个基线目标及该阶段列明的目标。

## 0　迁移前基线

- [x] **B01 · MED** 核对 C++17 预设、`flowie` 共享库、C 链接声明和安装清单，确认无需新 SDK 或新 target。
- [x] **B02 · HIGH** 明确普通扇出与保留消息重放的共同提交点、借用失效点、撤销顺序和请求交接规则。见设计文档。
- [x] **B03 · HIGH** 在独立目录检查 Slate 注册、编译并执行四个基线目标，记录结果。
- [x] **B04 · HIGH** 在开始改源码前标记实际基线修订，保存同平台同配置下 `flowie` 的导出符号、安装头文件清单和运行库依赖。记录工具链、SDK 版本及 ABI 对照方法。工作区含未提交修改时，保留相应源差异，不能仅用 HEAD 标识基线。

## 1　提取 FanoutBatch

依赖 B04。修改范围为 [Core 源码](../flowie/core/src/endpoint.c)、[源文件清单](../flowie/core/module.json)
和 [Core 自有测试](../flowie/core/tests/module.json)。沿用同一套断言验证 C 和 C++ 两个修订。

- [x] **F01 · HIGH** 先在现有测试中补齐部分暂存失败、QoS 0 与 QoS 1/2 混排、仅 QoS 0、单条 retained 重放。检查失败后下一条 Packet ID、revision、发送预算和重连实收内容。
- [x] **F02 · MED** 在 `src/fanout_batch.h` 定义私有借用视图，批次按下标访问投递行，`endpoint.c` 适配会话和请求。确认 C 和 C++17 翻译单元均可包含该声明，无新安装头或公开导出。
- [x] **F03 · HIGH** 在 `src/fanout_batch.cpp` 完成预分配、顺序 stage、单次持久化、显式逆序 undo 和错误上报。两条调用路径同时切换，移除被替代的 C 事务循环。测试覆盖持久化开启和关闭。
- [x] **F04 · HIGH** 复跑基线，核对 ENDURANCE-010、013、014 的预算和事务语义。注入提交前失败与提交后单连接断开，确认无半批投递、无重复释放、存储失败按批计数。对照 B04，确认 ABI 不变后再扩大范围。

## 2　Session 和 DeliveryQueue

依赖 F04。保留 [session.h](../flowie/core/src/session.h) 的不透明句柄和已有函数签名。

- [x] **S01 · HIGH** 提取出站队列及派生 Packet ID 索引。覆盖中间 ACK、单项和批量过期、ID 回绕、队尾撤销、克隆和恢复。检查重放相对顺序及 DUP。
- [x] **S02 · HIGH** 收拢入站 QoS 1/2 交换和双向额度检查。验证重复 PUBLISH 不重复交付，区分配额不足 0x97 和超过 Receive Maximum 0x93，保留 MQTT 3.x 错误路径。
- [x] **S03 · HIGH** 迁移 Session 的 CONNECT、takeover、Will、到期及快照生命周期。旧修订写入后用新修订恢复，反向也需通过。验证现有 FSES 兼容样本、SQLite 会话和未完成 QoS 2 交换。额外执行 `test_flowie_core`、`test_flowie_orm_runtime`。

## 3　Endpoint 与连接生命周期

依赖 S03。保持 [flowie.h](../flowie/core/include/flowie.h) 的 C 调用者、owner lane 和 transport 回调约定。

- [x] **E01 · HIGH** 分离端点持有的会话目录、路由和连接状态。覆盖同一 Client ID 接管后旧连接回调迟到，检查新 generation 不受影响。
- [x] **E02 · HIGH** 对请求、引用计数报文和两级预算建立唯一释放路径。测试慢订阅者、入队失败、同步仓库调用期间停止和未完成 I/O 排空，检查队列、预算及连接计数回落。
- [x] **E03 · HIGH** 对照迁移前认证、ACL、Graph 准入、settlement 和 ACK 时序。执行 `test_flowie_ingress`、`test_flowie_security`、`test_flowie_transport_baseline`、`test_flowie_server_runtime` 和 `test_flowie_mqtt_client`，记录预设禁用项。

## 4　订阅索引与保留消息

依赖 E03。保持同一会话订阅记录为索引重建来源。

- [x] **T01 · MED** 拆分匹配与共享成员选择，复用既有 topic index。执行 `test_flowie_topic_index`，核对普通与共享订阅、No Local、MQTT 3.x 到 5 转发，以及相同订阅标识符的重复次数。
- [x] **T02 · HIGH** 分离 retained 更新、过期与重放。验证 Retain Handling、超限副本隔离、未过期报文剩余寿命、断线重放和独立提交边界。核对 ENDURANCE-009、011、015–017。

## 5　集群边界和发布

集群适配可以单独停在 C 实现。发布验证适用于每个实际交付的修订。

- [x] **C01 · HIGH** 执行 `test_flowie_cluster` 和 `test_flowie_core`。验证 cluster binding 或关闭 managed sessions 时有效 PUBLISH 同步返回 `SALTS_ENOTSUP`，无本地预算、retained 或订阅副作用。
- [x] **C02 · MED** 依据 [集群归属](ADR_MQTT_CLUSTER_OWNERSHIP.md) 记录现有 C 适配的保留或提取决定。若提取，只迁协调边界，使用 [cluster 预设](../flowie/cluster/tests/module.json) 在独立目录执行 `test_flowie_cluster_owner_projection`、`test_flowie_cluster_state_machine` 和 `test_flowie_cluster_raft_store`，核对提交和快照恢复。
- [x] **R01 · MED** 用相同负载、构建选项及存储配置对照分配次数、吞吐、p99 延迟和峰值内存。记录样本量、重复次数、波动和差异解释。功能测试不充当性能证据。
- [ ] **R02 · HIGH** 对照 B04，检查 C 导出、结构布局、运行库和安装产物。按发布要求完成原生平台构建、注册测试、安装及打包，确认 Android Client/Protocol 未引入 Broker 依赖。记录未运行的外部联测。
- [x] **R03 · HIGH** 演练停止准入、排空、回退上一通过修订及同一数据恢复，核对重放和事务计数。同步架构文档中的实际实现，并更新本页状态。

## 复验命令

在仓库根目录的 PowerShell 中执行。沿用仓库已恢复的 SDK 配置。迁移后把构建目录改为该阶段的独立目录，
保留基线产物。对照目标如有失败，先定位该步骤。

```powershell
$profileArgs = @('--preset', 'windows-llvm-mingw-x64', '--build-dir', 'build/broker-cpp17-baseline')
$targets = @('test_flowie_endpoint', 'test_flowie_session_delivery_index',
             'test_flowie_protocol_repository', 'test_flowie_mqtt_endurance')

slate graph @profileArgs --tests --targets @targets
if ($LASTEXITCODE -ne 0) { throw "slate graph failed ($LASTEXITCODE)" }
slate build @profileArgs --targets @targets
if ($LASTEXITCODE -ne 0) { throw "slate build failed ($LASTEXITCODE)" }
slate test @profileArgs --list --targets @targets
if ($LASTEXITCODE -ne 0) { throw "slate test --list failed ($LASTEXITCODE)" }
slate test @profileArgs --targets @targets
if ($LASTEXITCODE -ne 0) { throw "slate test failed ($LASTEXITCODE)" }
```

S03 使用 `build/broker-cpp17-session`，E02、E03 使用 `build/broker-cpp17-replies`。
T01 使用 `build/broker-cpp17-matching`，T02、C01 使用 `build/broker-cpp17-retained`。
扩大回归时设置对应目录，并在首次调用 Slate 前把以下目标加入 `$targets`。

```powershell
$targets += @(
    'test_flowie_mqtt_client', 'test_flowie_mqtt_client_contracts', 'test_flowie_mqtt_client_close_full',
    'test_flowie_core', 'test_flowie_transport_baseline', 'test_flowie_topic_index',
    'test_flowie_mqtt_protocol_matrix', 'test_flowie_mqtt_protocol_corpus', 'test_flowie_mqtt_protocol',
    'test_flowie_ingress', 'test_flowie_cluster', 'test_flowie_server_runtime',
    'test_flowie_server_config', 'test_flowie_security', 'test_flowie_orm_runtime'
)
```

## 验证记录

**2026-12-21 · B01–B03**　在 `e6ee50d` 基础上含未提交修复的工作区执行以上步骤。
Windows LLVM-MinGW x64，Slate 0.1.27。图生成与构建成功，列表包含四个目标。

| 目标 | 通过 | 失败 | 跳过 |
| --- | ---: | ---: | ---: |
| `test_flowie_endpoint` | 21 | 0 | 0 |
| `test_flowie_session_delivery_index` | 7 | 0 | 0 |
| `test_flowie_protocol_repository` | 8 | 0 | 0 |
| `test_flowie_mqtt_endurance` | 21 | 0 | 0 |
| **合计** | **57** | **0** | **0** |

**2026-12-21 · B04**　保存 `build/broker-cpp17-baseline/abi-before` 的修订、源码差异和新增夹具。
同一 Windows x64 工具链为 LLVM-MinGW Clang 23.1.4，Slate 0.1.27，
vcpkg-cache 0.1.9、Salts Base 0.1.17、CMeta 0.1.18、CHttp 0.2.9、TurboDB 0.1.18。
在两个独立目录分别运行 `slate install @profileArgs --target flowie --components runtime,dev --prefix <目录>/stage`。
使用 `llvm-readobj --coff-exports` 比较导出名和序号，`--coff-imports` 比较直接依赖 DLL 名，
按相对路径比较安装 include 树的 SHA-256。基线留在本地构建目录，避免把二进制或工作区补丁提交进仓库。

**2026-12-21 · F01–F04**　使用 `build/broker-cpp17-fanout` 和上面的四个目标。新增混合 QoS 和
retained 端到端测试后，原 C 实现通过 60 项。提取 C 边界并补充暂存失败测试后通过 63 项。
切换 C++17 后复验 63 项通过，0 失败，0 跳过（Endpoint 21、会话索引 10、仓库 8、Endurance 24）。
ENDURANCE-013 额外对照了回滚前后订阅者 revision，ENDURANCE-018/019 覆盖提交后掉线与单条 retained 重放。
注入第三个 QoS 副本失败时使用同一事务代码和可控的操作表，SQLite 真实回滚另由 ENDURANCE-013/014 验证。

初次安装发现两个额外的异常展开依赖。明确无异常调用契约后，导出名和序号 144 项、直接依赖 17 项、
安装头文件 691 项均与基线一致。验证范围限于上述 Windows 构建，未测跨版本恢复和性能差异。
在相同目录扩大到 19 个目标，305 项通过、0 失败。当前预设禁用的 RulesForge 外部联测 1 项跳过。

**2026-12-21 · S01**　[出站队列](../flowie/core/src/delivery_queue.cpp) 嵌入会话，沿用 CSTL 容器。
在 `build/broker-cpp17-queue` 重跑四个基线目标，65 项通过、0 失败、0 跳过。
新增检查覆盖游标越过 65535 后跳过已占用的 1、中间 PUBACK、克隆后按原序设置 DUP，
以及 revision 达上限时过期清理保持原队列。安装后按 B04 方法对照，三项清单均一致。

**2026-12-21 · S02**　[入站 QoS](../flowie/core/src/session_qos.cpp) 与出站队列共用会话额度。
在 `build/broker-cpp17-queue` 运行基线四个目标和 `test_flowie_transport_baseline`，
分别通过 23、12、8、24、20 项，共 87 项，0 失败、0 跳过。安装清单与 B04 一致。
传输用例检查 0x93，ENDURANCE-017 检查 0x97 与额度恢复，另覆盖 MQTT 3.1/3.1.1 的 `SALTS_ENOSPC`。

**HIGH · 恢复与回退**　修复前，同一会话中入站 QoS 2 和出站 QoS 1 使用相同 ID 时，
FSES 恢复返回 `SALTS_EPROTO`（-4042）。修复后按方向判重，满额重传只应答 PUBREC，
同方向重复仍拒绝。FSES 编码未改。原始 B04 读取器保留这个缺陷，回退应保留 S02 的独立修复。
新加接管用例在迁移生命周期前通过，`test_flowie_endpoint` 增至 24 项。

**2026-12-21 · S03**　[会话生命周期](../flowie/core/src/session_lifecycle.cpp) 在 C++17 内处理
CONNECT、接管、断开、到期、Will 与快照视图。C 保留分配、克隆、销毁及编解码。测试先拒绝重复的
Will Delay，再成功接管，核对旧 Will、二进制副本、generation 和完成次数。

- 在 `build/broker-cpp17-session` 生成图并核对注册的 19 个目标，构建并执行后共 311 项通过、
  0 失败。基线四个目标分别通过 25、12、8、24 项，另有 Core 13 项和 ORM Runtime 11 项通过。
  `test_flowie_server_runtime` 中原有的 RulesForge HTTPS/mTLS 外部联测标为 `xit`，跳过 1 项。
- 按 B04 安装 `runtime,dev` 共 744 个文件。导出及序号 144 项、直接依赖 17 项、
  include 树 691 个文件的路径与哈希分别和基线一致。
- 在同一进程分别加载 B04、S02、S03 三个安装目录的 `libflowie.dll`，调用
  `flowie_session_owner_record_restore` 与 `flowie_session_owner_record_encode` 交叉读写。
  [MQTT-OWNER-013](../flowie/core/tests/test_flowie.c) 固定了 B04 编码的 111 字节 FSES 1.3 样本，
  含订阅、等待 PUBREL 的入站 ID 2、等待 PUBACK 的出站 ID 1 和延迟 Will。
  B04 与 S03、S02 与 S03 双向重编码均逐字节一致。
- 把入站 ID 也改为 1 后，S02 与 S03 仍可双向互读。S03 能读 B04 编码的同号样本，
  B04 自读仍报 -4042。回退 S03 请使用保留判重修复的 S02。另用
  `flowie_session_owner_repository_snapshot` 和 `flowie_session_owner_repository_restore`
  交接类型化行，释放源行与源会话后重编码结果一致。
- SQLite 由本修订的正式测试覆盖。上述跨修订验证针对 FSES 与仓库行，未在不同修订之间切换运行中的数据库。
  仅验证 Windows LLVM-MinGW x64，其他平台、性能和发布演练留到 R01–R03。

**2026-12-21 · C02 前置检查（未完成）**　常规 Windows 预设已执行 `test_flowie_cluster`。
C02 的另外三个目标只在 `config=cluster` 下注册。执行
`slate graph --preset cluster --build-dir build/broker-cpp17-cluster --tests --targets test_flowie_cluster_owner_projection test_flowie_cluster_state_machine test_flowie_cluster_raft_store`
时，`turboraft_core` 报告 `provider.root requires an SDK directory`。本机 `TURBORAFT_ROOT`
指向的 0.3.4 SDK 目录缺失，三个目标均未构建或运行。参见 [SDK 约束](../README.md#upstream-dependency-versions)
与 [集群构建说明](FEATURE_TURBORAFT_CNET_CONTROL_PLANE.md#building-the-windows-llvm-mingw-sdk)。
恢复与当前 CNet 兼容的 LLVM-MinGW SDK 后复验，保留现有本机依赖选择。

**2026-12-21 · E01**　[端点目录](../flowie/core/src/endpoint_directory.cpp) 统一连接和会话登记、
网络句柄查询、路由绑定与撤销。接管提交时清除旧连接对会话的借用。
在 `build/broker-cpp17-directory` 执行四个基线目标及 Core 和 Transport Baseline，
分别通过 25、12、8、25、16、20 项，共 106 项，0 失败、0 跳过。
MQTT-OWNER-003 覆盖迟到关闭和 slot 复用，ENDURANCE-020 用 SQLite 验证未确认 QoS 1 在接管后
按原 ID 设置 DUP 重放及唯一槽位释放。B04 三项安装对比一致。

**2026-12-21 · E02**　[回复请求](../flowie/core/src/reply_request.cpp) 记录实际持有的两级预留、
终止计数和报文引用。连接入队失败不会误减另一条终止报文，端点销毁先排空连接再销毁总预算。
[Core 测试](../flowie/core/tests/test_flowie_core.c) 覆盖连接预算拒绝、满队列、报文切片与独立副本、
传输引用晚于请求释放。ENDURANCE-021 占用 SQLite 存储线程至端点取走离线扇出并开始停止，
核对停止后的队列、用量和连接数。重建端点并恢复会话后只收到一份 QoS 1 消息。
在 Windows LLVM-MinGW x64 执行 Core、Transport Baseline、MQTT Endurance，分别通过
19、20、26 项，0 失败、0 跳过。

**2026-12-21 · E03**　用 B04 的 `e6ee50d` 与 `source.patch` 对照端点的 14 个函数。
忽略空白与 `connection->link` 字段路径后，12 个函数相同。其余两个函数
`flowie_endpoint_session_prepare` 和 `flowie_endpoint_publish_complete` 通过活跃绑定判断接管、
拒绝旧连接再访问已移交会话。CONNECT 身份认证先于 ACL，PUBLISH 授权先于应用分发。
原有 accepted、durable 和 processed 判定保持不变。持久化 retained 的 settlement 排在扇出后，
本地 staged 会话提交成功后再入队 ACK。

Windows LLVM-MinGW x64 生成图、核对注册、构建并执行上述 19 个目标，319 项通过，0 失败。
Ingress 6、Security 3、Transport Baseline 20、Server Runtime 12、MQTT Client 41 项通过。
[Server Runtime](../flowie/server/tests/test_flowie_server_runtime.c) 中原有的 RulesForge HTTPS/mTLS
外部联测为 `xit`，跳过 1 项。安装 744 个文件，B04 导出及序号 144 项、直接依赖 17 项、
include 树 691 个路径与 SHA-256 均一致。未覆盖其他平台和性能。
另按 S03 方法复验 E03 与 B04、S02 的 FSES 和类型化行互读，结果及 B04 同号样本限制一致。

**2026-12-21 · T01**　在 `build/broker-cpp17-matching` 验证[订阅匹配器](../flowie/core/src/subscription_match.cpp)。
保留会话与端点持有的主题索引和共享游标。迁移前后同一组 Topic Index 5 项和 MQTT Endurance 28 项通过。
ENDURANCE-016 增加 MQTT 3.1 来源，ENDURANCE-022 覆盖 No Local 与重叠订阅。
Windows LLVM-MinGW x64 扩大回归 19 个目标中 321 项通过、0 失败，原有外部联测跳过 1 项。
首次安装新增 `libc++.dll`，定位到查询临时对象析构和异常展开。改为统一出口显式释放后，
安装 744 个文件，导出、直接依赖和头文件三项均恢复 B04 基线。
复跑四个基线目标与 Topic Index，含 T02 新用例共 80 项通过、0 失败、0 跳过。

**2026-12-21 · T02**　[保留消息表](../flowie/core/src/retained_store.cpp) 统一新增、替换、删除、
从仓库行恢复、清理过期项及重放匹配。实时扇出和保留副本共用同一期限。
在 Windows LLVM-MinGW x64 的 `build/broker-cpp17-retained` 生成图、构建、核对注册并执行
上述 19 个目标。共 324 项通过、0 失败、1 项原有的 RulesForge HTTPS/mTLS 外部联测跳过。
基线四个目标分别通过 25、12、8、31 项。

- ENDURANCE-023 验证 Retain Handling 0/1/2 及剩余寿命。024 验证存储拒绝实时投递后，
  旧订阅者恢复时没有该副本，新订阅者仍可从已提交的保留值重放。025 覆盖交换删除及替换失败。
  仓库替换在事务内删除再插入，故失败注入点选第二步 INSERT。
- ENDURANCE-021 在扩大回归时曾超时。连接数归零先于会话关闭修订落库，测试提前占用
  存储线程可能阻塞关闭。调整为先排空建会话的端点，恢复后才制造存储竞争，保留原有停止期限。
  此后另连续执行三轮 `slate test --preset windows-llvm-mingw-x64 --build-dir build/broker-cpp17-retained --targets test_flowie_mqtt_endurance`，每轮均通过 31 项、1082 个断言。
- 安装 744 个文件。导出名与序号 144 项、直接依赖 17 项、安装 include 树 691 个路径及哈希
  均与 B04 相同。按 S03 方法对照 B04、T01、T02，T01 与 T02 的 FSES 和类型化行双向互读，
  同号样本仍受 B04 自读限制。上述检查不覆盖运行中数据库的跨修订回退。

**2026-12-21 · C01、C02**　[Core 测试](../flowie/core/tests/test_flowie_core.c) 以有效的 MQTT 5
保留 PUBLISH 对比三种模式。1 字节预算下，本地托管返回 `SALTS_ENOSPC`，集群绑定与未托管均返回
`SALTS_ENOTSUP`，排空后会话数、队列、消息和字节计数为零。[入口](../flowie/core/src/endpoint.c)
先判断模式再创建请求，不触发本地保留和订阅操作。Core 与常规 Cluster 各通过 19 项。

[保留 C 集群适配的决定](ADR_MQTT_CLUSTER_OWNERSHIP.md#broker-implementation-boundary)
依据是本地索引及保留消息表依赖本地会话，集群提交与恢复由外部 owner 负责。
C02 完成范围仅为这项决定。本次未提取集群协调代码，未验证 TurboRaft 的提交、投影或快照，
三个专用目标仍缺上文记录的 SDK。

## 扇出基准

**2026-12-21 · R01**　Windows LLVM-MinGW x64，Clang 23.1.4，`-O2 -DNDEBUG`。
[正式基准](../flowie/core/tests/benchmark_flowie_mqtt_fanout.c) 与 Endurance 共享真实回环端点。
固定同一测试程序、25 个其他 DLL 和 SDK，只更换 `libflowie.dll`。
B04、T02 的 DLL SHA-256 前 16 位分别为 `E2C6FC6CA94CBB5D`、`085EA1F119572BB5`。
每个场景独立进程，按 B04→T02、T02→B04 交替。SQLite 每次使用新文件。

```powershell
$benchArgs = @('--preset', 'benchmark', '--compiler', 'llvm-mingw', '--build-dir', 'build/broker-cpp17-perf')
$bench = 'benchmark_flowie_mqtt_fanout'
slate graph @benchArgs --tests --targets $bench
if ($LASTEXITCODE) { throw 'graph failed' }
slate build @benchArgs --targets $bench
if ($LASTEXITCODE) { throw 'build failed' }
slate test @benchArgs --list --targets $bench
if ($LASTEXITCODE) { throw 'registration failed' }
slate test @benchArgs --targets $bench
if ($LASTEXITCODE) { throw 'benchmark failed' }
```

配对时把 `bin` 中的基准和依赖复制到两个独立目录，分别放入对应修订的 Broker DLL。
在各自目录用 `$env:FLOWIE_BENCH_MESSAGES` 设置下表发布数，执行
`.\benchmark_flowie_mqtt_fanout.exe --filter memory`，其余三种场景替换最后一个参数。
要求每次恰好一例通过、一行 `FANOUT_METRIC`。正式测试全跑四例时共用一个进程，峰值会累积。
四例合跑另以 65 条验证慢端末批，共 167 个断言。对 `memory` 单例输入 0、10001、12x 均在解析时
返回非零退出码且无指标。长批次仍受[注册目标](../flowie/core/tests/module.json)的 300 秒时限约束。

- 单发布者，MQTT 5，QoS 1，128 字节负载含序号，精确主题，订阅端 Receive Maximum 为 1。
  预热 64 条并用 PINGRESP 确认处理进度。发布端每次等待 PUBACK，按连接顺序读取副本。
  `slow` 中快端逐条确认，慢端每四条集中读取并确认。该场景使用内存仓库模式，不注入睡眠。
- 吞吐 = 完整验证的副本数 ÷ 实测秒数，包含向订阅连接提交 PUBACK。每条延迟始于编码发布前，
  截至读完该副本，包含此前的等待和顺序读取。每轮 p99 取实收延迟升序的第 ⌈0.99 × 副本数⌉ 项。
  停止后要求连接、在途消息与字节、回复队列、投递事务失败数均为零，持久会话数符合预期。
  峰值为采样时整个进程的工作集高水位，包含测试客户端和预热。结果不能推算 Broker 独立堆占用或饱和容量。

### 四组配对结果

四种场景各四组，共 32 个进程，实收并验证 181,120 个副本。表中为各版本中位数 B04 → T02。逐对计算 100 × (T02 ÷ B04 − 1)，
再取中位数并列出最小值至最大值。分组中位数的比值可能与配对变化方向不同。

| 场景 | 每轮发布 / 实收 | 副本/秒 | 配对变化 | p99 毫秒 | 配对变化 | 峰值 MiB | 配对变化 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| memory | 2000 / 2000 | 4352.7 → 4440.8 | -3.0%（-12.3% 至 8.0%） | 0.343 → 0.389 | 1.0%（-5.2% 至 82.7%） | 9.381 → 9.400 | 0.2%（0.1% 至 0.3%） |
| sqlite | 256 / 256 | 22.3 → 21.0 | -2.6%（-8.0% 至 20.3%） | 123.466 → 166.082 | 11.8%（-40.1% 至 177.4%） | 10.982 → 10.959 | -0.1%（-1.0% 至 0.1%） |
| wide | 512 / 16384 | 12533.9 → 12091.7 | 1.4%（-9.0% 至 12.1%） | 15.000 → 14.833 | -9.2%（-27.6% 至 11.9%） | 21.018 → 20.936 | -0.3%（-0.7% 至 0.1%） |
| slow | 2000 / 4000 | 5689.4 → 6854.9 | 16.6%（5.7% 至 33.4%） | 1.360 → 1.270 | -10.1%（-15.8% 至 1.2%） | 9.744 → 9.746 | 0.0%（-0.1% 至 0.1%） |

**MED** 文件 SQLite 的 p99 配对中位数增加 11.8%，四组依次为 +177.4%、−11.8%、−40.1%、+35.3%。
每轮 256 条时第 254 项决定 p99。首组吞吐提高但尾部变长，另两组方向反转。此前单订阅者试跑中，
SQLite 曾出现 2.09 秒的 p99，内存 p99 的配对中位数也曾增加 18.1%。试跑与最终四场景程序分开统计。
当前主机没有隔离并发任务和存储负载，无法将波动归因于语言、存储或某次代码变更。
慢端的四组吞吐都较高，其余场景的差异跨零。保留测量结果，不据此承诺提速或性能等价。
发布前在稳定主机按[测试矩阵](MQTT_TEST_MATRIX.md)复核，优先检查 SQLite 事务等待和尾部样本。

### 直接分配

在 B04 源快照与 T02 工作副本各自的临时工作树中，用相同 Slate 预设单独构建计数版。
仅统计 `flowie` 目标手写源文件中成功的 `malloc/calloc` 与返回非空的
`tstr_new/new_len/dup/dup_len/clone/from_v` 调用。按原调用结果原子累计次数和请求字节。
预热同步后读 A，再同步一次读 B，测量并同步后读 C。每次发布净值 = (C − 2B + A) ÷ 发布数，
其中 B − A 为一次同步的开销。分别测 64 和 128 次发布，单位结果完全相同。另以一次发布记录调用点。
不含库内二次分配、CNet、SQLite 和系统开销，字符串构造次数与底层堆分配次数分列。计数版不用于计时。

| 场景 | 直接堆分配次数，两个版本相同 | 字符串构造次数，两个版本相同 | 堆请求字节 B04 → T02 |
| --- | ---: | ---: | ---: |
| memory | 5 | 5 | 896 → 968 |
| sqlite | 21 | 13 | 3344 → 3448 |
| wide | 68 | 98 | 14112 → 14928 |
| slow | 8 | 8 | 1392 → 1488 |

[回复请求](../flowie/core/src/reply_request.h)显式保留两级预算归属与终止计数，单个请求 264 → 288 字节。
内存场景每次发布有 2 个控制或输入请求及每个订阅者 1 个投递请求，因此分别增加
3 × 24 = 72、34 × 24 = 816、4 × 24 = 96 字节。32 路的撤销记录仍为一次 2304 字节分配。
SQLite 另有四次会话对象创建，每次从 592 增至 600 字节，净增量为 72 + 4 × 8 = 104 字节。
这些是累计请求量，不能当成常驻增量。

## 回退演练

**2026-12-21 · R03**　[ENDURANCE-026](../flowie/core/tests/test_flowie_mqtt_endurance.c)
连续三次打开同一个临时 SQLite 文件，正式用例用当前二进制执行。单例复验命令为
`slate test --preset windows-llvm-mingw-x64 --build-dir build/broker-cpp17-retained --targets test_flowie_mqtt_endurance -- --filter ENDURANCE-026`。

另在临时工作树将此用例的三轮拆成三个进程，共用同一文件，每轮只运行对应阶段。
固定测试程序和其他 DLL，按 T02 → T01 → T02 更换独立构建目录的原始 `libflowie.dll`，
T01 的 SHA-256 前 16 位为 `DE3F7D648F2D5C5F`。三轮结束均停止准入，等待连接、在途消息、
字节和回复队列归零，再关闭仓库并以只读方式核对行和 `PRAGMA quick_check`。

| 阶段 | 实收与确认 | 会话 / 订阅 / 投递 / 保留行 | 原会话 revision / 报文游标 | 投递事务失败 | 排空 |
| --- | --- | --- | --- | ---: | ---: |
| T02 写入 | 确认保留值的实时副本 1，实时消息 2 保持未确认 | 1 / 1 / 1 / 1 | 9 / 2 | 0 | 25 ms |
| T01 回退 | 原会话只重放 2，DUP=1。新订阅收到保留值，RETAIN=1。均确认 | 2 / 2 / 0 / 1 | 12 / 2 | 0 | 21 ms |
| T02 再恢复 | 两个会话均恢复，PINGRESP 正常，无多余副本 | 2 / 2 / 0 / 1 | 14 / 2 | 0 | 16 ms |

三轮数据库检查均通过，入站 inflight 行均为零。事务失败计数对应 `delivery_store_failures`，
已提交结果通过行数和 revision 核对。仅覆盖单实例、同一 SQLite 布局和相邻两版，不覆盖集群、
跨格式降级或原始 B04 的同号 FSES 限制。测试未操作部署数据。

## 平台发布验证

**2026-12-21 · R02 · Windows 首轮检查**　对照 B04 和 T02 在 Windows LLVM-MinGW x64 下的
[Core 公开头](../flowie/core/include)与编译布局。按 Slate 的 `compile_commands.json` 复用
`endpoint.c`、`flowie.c`、`session.c`、`security.c` 和 `ingress.c` 的编译参数，
移除对象和依赖文件输出，使用 Clang `-Xclang -fdump-record-layouts-complete -fsyntax-only`。
公开头中 51 个具名 `flowie_*` 结构或联合均存在，两组字段偏移、大小和对齐一致。
结合 T02 的安装核验，144 项导出及序号、17 项直接依赖、691 个安装头文件哈希与 B04 相同。
上述结论只适用于这个平台和工具链。

按[原生 SDK 管线](../.github/workflows/native-sdk-pipeline.yml)执行以下命令。使用独立的
`stage-full` 保留只安装 Broker 的 `stage` 和迁移前基线。

```powershell
$dir = 'build/broker-cpp17-retained'
$nativeArgs = @('--preset', 'windows-llvm-mingw-x64', '--build-dir', $dir)
slate graph @nativeArgs --tests
if ($LASTEXITCODE) { throw 'graph failed' }
slate build @nativeArgs
if ($LASTEXITCODE) { throw 'build failed' }
slate test @nativeArgs --list
if ($LASTEXITCODE) { throw 'registration failed' }
slate test @nativeArgs
if ($LASTEXITCODE) { throw 'tests failed' }
```

首次完整构建成功，注册 60 个目标，首轮 57 个通过、3 个失败。不可据此认定平台达标。
`test_flowie_mqtt_endurance` 的 32 项、1133 个断言全部通过。以下保留各项单独复验结果。

- **HIGH** `test_flowie_workbench` 两次达到 240 秒时限。首轮首例耗时 210.39 秒，次轮在首例超时。
  临时工作树按步骤计时，筛选首例时约 30 秒，其中工作区创建和三次新增标签合计约 25.91 秒。
  直接运行时前六例通过，第七例超过四分钟仍未结束，在第 619 秒手动停止了本次诊断进程。
  曾调整[测试消息循环](../flowie/client/app/tests/test_window.cpp)，在分派消息后检查期限。
  八标签单例通过，但耗时 203.39 秒。全目标仍超时，并出现三次连接就绪断言失败。
  已撤回试验改动，未调整正式超时设置。用原逻辑分别筛选 `disables repeated tab closes`、
  `renders the Studio workspace` 和 `isolates identical topics`，三例均通过，共 25 个断言。
  这三例不代表全目标通过。后续完整目标复验见下文。
- **MED** `test_flowie_control_https_integration` 初次在身份请求期限内未收到响应。
  在普通进程优先级下与 Workbench 单独复验时，该目标通过，仍有一条请求期限日志。
  这不能排除共享主机负载对时间敏感测试的影响。
- **MED** `test_flowie_mqtt_soak` 首轮在慢订阅者序列报告线程数 1 → 3。
  修正[资源采样](../flowie/core/tests/test_flowie_mqtt_soak.c)后，保留 256 轮子进程测试、
  持续增长反例和每次 1000 ms 释放期限。以 `slate test @nativeArgs --filter test_flowie_mqtt_soak`
  复验，7 项、797 个断言通过。复现步骤见[排障记录](../HANDOFF.MD)。
- 默认预设跳过的 RulesForge HTTPS/mTLS 用例已在独立的 `rulesforge-live` 预设运行。
  按管线从 SDK 恢复回执设置 worker 与 provider 路径，执行
  `slate test --preset rulesforge-live --compiler llvm-mingw --build-dir build/broker-cpp17-live --target test_flowie_server_runtime`，
  13 项、554 个断言通过，零跳过。此结果不覆盖缺少 TurboRaft SDK 的三个专用目标。

首轮在测试失败状态下单独核验安装与归档。执行
`slate install @nativeArgs --components runtime,dev --prefix "$dir/stage-full"`，
再按原生管线调用 `check_installed_packages`、校验 PE x64、`slate fs pack` 和 `slate fs sha256`。
三个包的名称和版本匹配，Broker、Client 和 Workbench 架构正确。归档内 910 个文件逐一与
安装树核对 SHA-256，全部一致。未通过发布验收的本地包命名为
`unqualified-flowie-1.0.10-windows-llvm-mingw-x64.tar`，共 34,699,776 字节。
不作为可发布 SDK。

### 2026-12-21 · R02 · Linux Clang x64 与三机回归

EU 使用 Ubuntu 24.04、Slate 0.1.26、Clang 18.1.3 和 `x64-linux`。
构建输入为 `e6ee50d` 上的工作区快照，475 个文件，归档 SHA-256 为
`eb16debd7a2ae6eebf67f84732a8a2f77b9163c72c1ee0e66d7e24e4f44b2bdd`。
按 [Dockerfile.sdk](../deploy/server/Dockerfile.sdk) 恢复配套版本，随后离线构建。
复验时在已恢复 SDK 的源码根目录执行以下命令。

```bash
set -euo pipefail
p=(--preset linux-clang-x64 --build-dir build/qual)
slate graph "${p[@]}" --tests
slate build "${p[@]}"
slate test "${p[@]}" --list
slate test "${p[@]}"
FLOWIE_MQTT_ENDURANCE_TAKEOVERS=1000 build/qual/bin/test_flowie_mqtt_endurance --filter ENDURANCE-002
slate install "${p[@]}" --components runtime,dev --prefix build/qual/stage
```

- **HIGH** 首次安装因 TurboDB 和 SaltsUtils 重复提供 `libdata_bind.so` 失败。
  修正[依赖声明](../slates/Dependencies.json)后，原生和 `container` 预设均安装成功。
  通过管线的 `check_installed_packages` 和 ELF x64 核验。使用 `slate fs pack` 打包，
  838 个文件与安装树逐一一致，归档 26,189,312 字节，SHA-256 为
  `09d4257dfadcd7e97922bb89a6e12aadb73e768f0096678bb115339f5d7090d2`。
- **MED** 首轮复测的 013 访问仓库时返回 `SALTS_ENOBUFS`，全量测试中的 002
  在接管后校验首条消息时返回 `SALTS_EPROTO`。
  修正[耐久测试](../flowie/core/tests/test_flowie_mqtt_endurance.c)的执行顺序，
  详见[排障记录](../HANDOFF.MD)。最终 60 个注册目标全部通过。
  57 组 TinyTest 汇总为 628 项通过、0 失败、1 跳过，133,931 个断言，另有 3 个脚本目标。
- B04 取自基线修订加保存的 `source.patch` 和 SQLite 夹具。两版使用相同的 Linux
  依赖修正与工具链，分别安装 `--target flowie`。对比 `nm -D --defined-only`
  的 826 项符号名称和类型、`readelf -d` 的 11 项直接依赖、639 个安装头的 SHA-256，
  全部一致。两版均包含 Windows 基线的 144 个导出名。按前述 Clang 方法核对
  51 个公开结构或联合，字段偏移、大小和对齐均相同。
- 同步复验 Windows LLVM-MinGW x64 的四个目标和 Soak。前四个目标 64 项通过、1 项跳过，
  Soak 7 项通过。全量安装的 910 个文件与修正前的路径和内容一致。

三台主机使用同一个 Linux x64 测试镜像，归档 SHA-256 为
`3bb463a543fdc5b4b85e327bbc6c73adfa648cf59c1e4cc3d2e4772dd0463d34`。
在容器运行层增加以下四个测试程序和 `server_network_workers.yml` 夹具。
运行时使用 UID 10001、只读根目录、临时 `/tmp`、`--network none`、1.5 CPU 和 512 MiB 内存。

| 每台主机执行的目标 | EU | BJ | SH |
| --- | ---: | ---: | ---: |
| `flowie_server --check`，SQLite 内存库 | 通过 | 通过 | 通过 |
| `test_flowie_server_runtime` | 12 通过，1 跳过 | 12 通过，1 跳过 | 12 通过，1 跳过 |
| `test_flowie_protocol_repository` | 8 通过 | 8 通过 | 8 通过 |
| `test_flowie_session_delivery_index` | 12 通过 | 12 通过 | 12 通过 |
| `test_flowie_mqtt_endurance` | 32 通过 | 32 通过 | 32 通过 |
| 单独执行 1,000 轮接管，发布数 / 送达数 | 2,000 / 2,000 | 2,000 / 2,000 | 2,000 / 2,000 |

每台四个目标共 1,747 个断言。接管测试使用 seed `77293562579269`，停止后连接、
在途消息和队列均归零，保留一个持久会话。运行时用例在各自容器的回环接口上验证
签名 Domain 发布、MQTT TLS、HTTPS 身份认证和 ACL。默认预设跳过 RulesForge 外部联测。
直接启动服务缺少签名配置时按约定失败，未运行明文容量脚本、跨区域链路或生产部署。
以上为工作区验证，未发布 SDK 或镜像。

### 2026-12-21 · R02 · Windows Workbench 超时复验

在同一 Windows LLVM-MinGW x64 构建目录，用原有程序和 240 秒时限连续执行两次
`slate test @nativeArgs --filter test_flowie_workbench`。两次均为 52 项通过、0 失败、
0 跳过、1,117 个断言，分别耗时 46.65 秒和 37.91 秒。该结果仅覆盖 Workbench 目标。

| 单独筛选的用例 | 上次直接运行 | 本次单例复验 | 网络路径 |
| --- | ---: | ---: | --- |
| `keeps close buttons within visible tab headers` | 106.41 秒 | 3.42 秒 | 建立八个离线标签、调整窗口、检查按钮 |
| `closes an inactive tab by its own button` | 35.27 秒 | 2.27 秒 | 同进程 [RoutingBroker](../flowie/client/app/tests/routing_broker.h) 监听本机回环地址 |

**MED** [八标签用例](../flowie/client/app/tests/test_window.cpp)选择 `IDC_OPEN_CONNECTION_TAB`，
[打开标签](../flowie/client/app/src/main_workbench_menu.cpp)时传入 `connect_now=false`。
单例运行时对该进程采样 14 次，均未观察到 TCP 套接字。外部网络无法解释此用例的延迟。

修复前先将新增断言用于原实现。54 项中 51 项通过，以下 3 项失败。修复后分别用
`slate test @nativeArgs --filter test_flowie_workbench -- --filter "<用例名片段>"` 复验通过。

| 用例名片段 | 原实现 | 修复后 |
| --- | --- | --- |
| `checks readiness while` | 64 条消息全部取完后才判断条件 | 每批最多 16 条，分派后检查期限，队列未空也能检查就绪条件 |
| `keeps TLS controls` | TCP 空闲时 5 次定时器触发产生 10 次 CA 控件启用状态变化 | 变化为 0 次，切到 TLS 后仍可编辑 |
| `keeps close buttons within` | 缩放工作区时隐藏的第八个标签也参与布局 | 隐藏时尺寸保持不变，选中后与可见面板尺寸一致 |

[MQTT 面板](../flowie/client/app/src/main_window.cpp)保留每次会话轮询，按连接状态和操作
可用性的变化刷新控件。单测 `shows a rejected SUBACK` 验证订阅待确认时禁用发布，
收到拒绝后恢复发布。[工作区](../flowie/client/app/src/main_workbench.cpp)仅布局选中的面板。
保留原有 8 秒等待期限和 240 秒目标时限。修复后单独运行和在整套预设中运行该目标，
均为 54 项通过、0 失败、0 跳过、1,201 个断言，分别用时 31.16 秒和 31.08 秒。
主机负载有波动，这些结果无法单独量化各项修改对耗时的影响。

### Windows LLVM-MinGW x64 修复后全量回归

使用上文 `$nativeArgs` 依次执行 `slate graph`、`slate build`、`slate test --list`
和 `slate test`。60 个注册目标全部通过，包括 Workbench、Control HTTPS 和 MQTT Soak。
58 组 TinyTest 共 682 项通过、0 失败、1 跳过、135,123 个断言。
跳过的是默认配置未启用的 RulesForge 外部联测，本轮未重跑独立联测预设。

执行 `slate install @nativeArgs --components runtime,dev --prefix "$dir/wb-fix/stage"`，
核对安装清单和 PE x64 架构。与修复前的 910 个文件相比，只有
`bin/flowie_mqtt_workbench.exe` 和 `lib/libflowie_workbench_ui.a` 的内容改变。
使用 `slate fs pack` 生成本地归档，逐文件校验通过。归档大小 34,698,752 字节，
SHA-256 为 `573c176be7cc754ed967ad4f80bfdc49b6528f6e9b6faa7f8cc17de6d686724a`。
本次未触发远程 CI 或发布。

### 2026-12-21 · R02 · Linux x64 RulesForge 与 Redis 联测

**HIGH，已修复**　EU 首轮 `rulesforge-live` 失败 3 项。有效签名包校验返回 422。
Toad 插件复制到私有目录后，其相对库路径不再指向 SDK。镜像和
[网关示例](../deploy/server/iot-gateway.yml.example)改用[启动脚本](../deploy/server/flowie-rulesforge-worker.sh)，
仅在 worker 进程指定配套库路径。已有配置需按[部署说明](../deploy/server/README.md)更新。

核对 RulesForge 0.2.0 的 Linux Clang x64 发布清单、生产构建和归档摘要。
归档 SHA-256 为 `ba33ba781f46c69f8af93a5b94a731084710df1046323f2fad86e4da1a916f02`。
EU 复用已恢复的 SDK，按 [Dockerfile.sdk](../deploy/server/Dockerfile.sdk) 的构建、安装和
运行层生成镜像，核对脚本摘要。运行层的 `flowie_server --check` 和 4 项部署脚本测试均通过。
使用[联测命令](CONTROL_GUIDE.md#选择处理队列的存储)执行两个预设，另外在 EU 两个预设中均运行
`test_flowie_server_config`，包含网关示例解析，每次 8 项通过、101 个断言。

在运行层追加相同的测试程序、夹具和真实 SDK，核对三机镜像归档和文件层摘要。
以 UID 10001、只读根文件系统运行。每台按下表执行，共 33 项，0 失败、0 跳过、1,430 个断言。

| 预设和测试目标 | EU | BJ | SH | 每台断言 |
| --- | ---: | ---: | ---: | ---: |
| `rulesforge-live` · `test_flowie_server_runtime` | 13 | 13 | 13 | 554 |
| `rulesforge-redis` · `test_flowie_server_runtime` | 13 | 13 | 13 | 516 |
| `rulesforge-redis` · `test_flowie_control_release_redis` | 7 | 7 | 7 | 360 |

覆盖 MQTT TLS、HTTPS 身份认证、签名规则校验与激活、mTLS 输出、下游拒收、QoS 2 重放和
Redis FIFO。SQLite 路径另测重启恢复。每台使用独立 Redis 7.4.11，回环端口 16381，
AOF 开启，`appendfsync always`，`noeviction`。核对 `EVAL` 和 `WAITAOF` 调用均无失败。
测试数据位于临时文件系统，未验证 Redis 掉电恢复、跨区域链路或线上部署。

### 2026-12-21 · R02 · RulesForge 多日业务回放

[多日订单与退款回放](MQTT_TEST_MATRIX.md#多日订单与退款回放)已加入现有服务端目标。
在 Windows LLVM-MinGW x64 和 EU Linux Clang x64 上，`rulesforge-live` 默认七日场景
随服务端目标共 14 项通过、856 个断言。EU `rulesforge-redis` 为 14 项通过、818 个断言，
Redis 队列 7 项通过。Windows 普通预设仍为 12 项通过、1 项外部联测跳过。

| 单独筛选多日用例 | 业务日 | 入队 | 投递 | 其中 HTTP 503 | 恢复会话 | 断言 | 实际耗时 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Windows SQLite | 366 | 3,660 | 2,196 | 52 | 11 | 12,193 | 145.34 s |
| EU SQLite | 1,096 | 10,960 | 6,576 | 157 | 35 | 36,379 | 398.79 s |
| EU Redis | 1,096 | 10,960 | 6,576 | 157 | 35 | 36,379 | 282.78 s |

以上三轮均通过。每个业务日另有一次 ACL 拒绝。EU 的 SQLite 终态按序核对了
第 2,769 至 10,960 条记录，Redis 的 `EVAL` 和 `WAITAOF` 调用均无失败。
两组 EU 长回放在独立容器中并行执行，临时数据使用 tmpfs，耗时仅作运行记录。
本轮未在 BJ、SH 重跑新增场景。

### R02 剩余范围

**HIGH** [发布要求](RELEASE_GATE.md)覆盖 11 个配置。尚未验证 Windows x64 MSVC、
Windows ARM64 两个工具链、Linux x64 GCC、Linux ARM64 两个工具链、macOS ARM64 和两个 Android 配置。
`slate graph --preset android-x64 --build-dir build/broker-cpp17-android-x64 --targets flowie_client flowie_protocol`
及对应的 `android-arm64` 命令均在选择工具链时失败，`ANDROID_NDK_TOOLCHAIN_DIR` 未配置。
[Client](../flowie/client/module.json) 与 [Protocol](../flowie/protocol/module.json)
未声明 Broker 依赖，[Core](../flowie/core/module.json) 仅启用桌面平台。还要用匹配的 NDK 与 SDK
验证实际依赖图、安装包、ELF 架构及 16 KiB 对齐。本地未触发远程 CI 或发布。
