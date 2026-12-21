# Flowie 客户端开发指南

Flowie Client 是回调驱动的 C MQTT client。它支持 MQTT 3.1、3.1.1、5，以及 TCP、TLS、WS、WSS。
client 自己拥有 worker thread、有界 command queue，以及 TCP/TLS 所需的 CNet client 或 WS/WSS 所需的 CHTTP WebSocket client；调用方不需要驱动 event loop。

## 1. Slate 接入

从安装目录的 `share/slate/flowie_client/pkg.json` 导入客户端包，并在应用的 `private.deps`
中声明 `flowie_client`。完整配置见[根 README](../README.md#consume-the-installed-sdk)。

```powershell
slate build --preset release --target flowie_client
```

公开头文件是 `mqtt_client.h`。所有配置结构必须从对应 `*_INIT` 宏初始化。

`flowie_mqtt_publish` 是 Slate 构建中的单次 MQTT 5 mTLS 发布工具。按顺序传入主机、端口、CA 路径、客户端证书路径、私钥路径、认证主体、Client ID 和 Topic，通过标准输入传入最多 4096 字节的命令。工具使用 QoS 1，打印 `PUBACK` 及 MQTT 原因码，或打印 `ERROR` 及 Flowie 状态。发布被拒绝或 I/O 失败时以非零状态退出。PUBACK 表示 Broker 的协议回应，调用方需要通过自己的设备回执确认业务结果。
`stream_recv_buffer_bytes`、`socket_recv_buffer_bytes` 和 `socket_send_buffer_bytes` 的层次、
默认值与内存预算见 [Flowie 架构说明](ARCHITECTURE.md)。
其中 `stream_recv_buffer_bytes` 是 MQTT 解码缓存硬上限；两个 `socket_*_buffer_bytes` 会经
CNet 应用于 TCP/TLS，或经 CHTTP WebSocket 配置应用于 WS/WSS。socket buffer 为零时保留
操作系统默认值，超出平台 `int` 范围会在 client 初始化时返回 `SALTS_ERANGE`。

## 2. 完整最小示例

下面程序连接 MQTT 5 broker，订阅 `demo/#`，发布一条 QoS 1 消息，并在主线程等待用户退出。

```c
#include "mqtt_client.h"
#include <core/error.h>

#include <stdio.h>

static int on_message(flowie_mqtt_client_t *client,
                      const flowie_mqtt_publish_view_t *message,
                      void *user_data) {
  (void)client;
  (void)user_data;
  printf("message topic=%.*s payload=%.*s\n",
         (int)message->topic.size, (const char *)message->topic.data,
         (int)message->payload.size, (const char *)message->payload.data);
  return SALTS_OK;
}

static void on_complete(flowie_mqtt_client_t *client, int status,
                        const flowie_mqtt_control_packet_view_t *response,
                        void *user_data) {
  (void)client;
  (void)response;
  (void)user_data;
  if (status != SALTS_OK) fprintf(stderr, "MQTT operation failed: %d\n", status);
}

static void on_error(flowie_mqtt_client_t *client, int status, void *user_data) {
  (void)client;
  (void)user_data;
  fprintf(stderr, "MQTT background error: %d\n", status);
}

int main(void) {
  static uint8_t client_id[] = "flowie-client-1";
  static uint8_t filter[] = "demo/#";
  static uint8_t topic[] = "demo/hello";
  static uint8_t payload[] = "hello from Flowie";
  flowie_mqtt_client_topic_handler_t handler = {0};
  flowie_mqtt_client_config_t config = FLOWIE_MQTT_CLIENT_CONFIG_INIT;
  flowie_mqtt_connect_packet_t connect = FLOWIE_MQTT_CONNECT_PACKET_INIT;
  flowie_mqtt_subscription_t subscription = {0};
  flowie_mqtt_subscribe_packet_t subscribe = FLOWIE_MQTT_SUBSCRIBE_PACKET_INIT;
  flowie_mqtt_client_publish_topic_t publish_topic = {0};
  flowie_mqtt_client_publish_topic_vec_t publish =
      FLOWIE_MQTT_CLIENT_PUBLISH_TOPIC_VEC_INIT;
  flowie_mqtt_client_t *client = NULL;
  int rc;

  handler.filter = (flowie_mqtt_span_t){filter, sizeof(filter) - 1u};
  handler.on_message = on_message;
  config.host = "127.0.0.1";
  config.port = 1883;
  config.transport = FLOWIE_MQTT_CLIENT_TRANSPORT_TCP;
  config.topic_handlers =
      (flowie_mqtt_client_topic_handler_map_t){&handler, 1u};
  config.on_connect = on_complete;
  config.on_subscribe = on_complete;
  config.on_publish = on_complete;
  config.on_disconnect = on_complete;
  config.on_error = on_error;

  rc = flowie_mqtt_client_create(&config, &client);
  if (rc != SALTS_OK) return 1;

  connect.clean_start = 1u;
  connect.keep_alive = 30u;
  connect.client_id =
      (flowie_mqtt_span_t){client_id, sizeof(client_id) - 1u};
  subscription.filter = (flowie_mqtt_span_t){filter, sizeof(filter) - 1u};
  subscription.qos = 1u;
  subscribe.subscriptions = &subscription;
  subscribe.subscription_count = 1u;
  publish_topic.qos = 1u;
  publish_topic.topic = (flowie_mqtt_span_t){topic, sizeof(topic) - 1u};
  publish_topic.payload = (flowie_mqtt_span_t){payload, sizeof(payload) - 1u};
  publish.data = &publish_topic;
  publish.count = 1u;

  rc = flowie_mqtt_client_connect(client, &connect);
  if (rc == SALTS_OK) rc = flowie_mqtt_client_subscribe(client, &subscribe);
  if (rc == SALTS_OK) rc = flowie_mqtt_client_publish(client, &publish);
  if (rc != SALTS_OK) {
    fprintf(stderr, "command admission failed: %d\n", rc);
    flowie_mqtt_client_destroy(client);
    return 1;
  }

  puts("Press Enter to stop...");
  (void)getchar();
  (void)flowie_mqtt_client_disconnect(client, 0u, (flowie_mqtt_span_t){0});
  flowie_mqtt_client_destroy(client);
  return 0;
}
```

CONNECT、SUBSCRIBE、PUBLISH 会按有界 command queue 的顺序执行。API 返回 `SALTS_OK` 只表示命令已被
client 接管；协议或网络结果通过对应 callback 返回。

## 3. MQTT 版本

新建 client 默认选择 MQTT 5。由 `*_INIT` 宏初始化的 CONNECT、PUBLISH、SUBSCRIBE 和 UNSUBSCRIBE
packet，其 `version` 为 `FLOWIE_MQTT_VERSION_UNSPECIFIED`，提交时会继承 client 的选择。因此上面的
MQTT 5 示例不需要逐包填写版本。

需要 MQTT 3 时，在第一个上述 versioned command 被接管前显式选择版本；新项目优先使用 MQTT 3.1.1，
只在兼容旧 broker 时选择 MQTT 3.1：

```c
#include "mqtt_client.h"
#include <core/error.h>

int flowie_create_mqtt311(const flowie_mqtt_client_config_t *config,
                          flowie_mqtt_client_t **out) {
  int rc = flowie_mqtt_client_create(config, out);
  if (rc != SALTS_OK) return rc;
  rc = flowie_mqtt_client_set_version(*out, FLOWIE_MQTT_VERSION_3_1_1);
  if (rc != SALTS_OK) {
    flowie_mqtt_client_destroy(*out);
    *out = NULL;
  }
  return rc;
}
```

选择是 client 级单一事实源，并在首次成功接管 versioned command 后锁定：

- `FLOWIE_MQTT_VERSION_3_1`、`FLOWIE_MQTT_VERSION_3_1_1` 和
  `FLOWIE_MQTT_VERSION_5` 是仅有的可选具体版本。
- setter 对空 client、`UNSPECIFIED` 或不支持的值返回 `SALTS_EINVAL`；锁定后返回
  `SALTS_EALREADY`；shutdown 开始后返回 `SALTS_ESHUTDOWN`。
- packet 可继续显式填写版本，但必须与 client 选择一致；不一致的命令在入队前返回
  `SALTS_EPROTO`，不会自动降级或协商回退。
- 自动重连与 `refresh_connect` 也沿用同一选择；刷新后的 CONNECT 不得切换版本。

MQTT 3.x 不支持 MQTT 5 properties、AUTH 与 MQTT 5 reason-code 语义。packet-specific 字段仍由协议
encoder 严格校验；不要把 MQTT 5 packet 字段直接复用于 3.x。MQTT 5 路径继续支持 properties、完整
reason code、Enhanced AUTH，以及由 CONNACK 协商的发送能力限制。

## 4. MQTT 5 Enhanced AUTH

初始增强认证由 CONNECT properties 中的 Authentication Method 和可选 Authentication Data 启动。
配置 `on_auth_challenge` 后，broker 发来的 `AUTH 0x18` 会在 client worker thread 上同步调用该回调；
回调填写 `flowie_mqtt_client_auth_response_t`，client 在回调返回后立即编码并发送响应。

已连接会话通过 `flowie_mqtt_client_authenticate()` 发出 `AUTH 0x19` 启动 re-authentication，最终结果由
`on_auth` 返回。传入的 properties 是不含 property-length VBI 的 MQTT 5 property bytes，并且必须包含
与 CONNECT 相同的 Authentication Method。client 会复制这些 bytes，因此 API 返回后调用方可以释放或
复用原缓冲区。

认证状态遵循 fail-closed：challenge callback 缺失或返回错误、AUTH reason 非法、Authentication Method
缺失或改变、property 编码错误、超时和传输错误都会终止当前连接。challenge、response 和 completion 中
由 client 提供的 view 仅在对应 callback 内有效。callback 填入的 response properties 必须来自
`user_data` 所拥有的稳定缓冲区，并保持到该 client 的下一次 callback 开始；不能指向 callback 局部栈。
MQTT 3.1/3.1.1 调用 re-authentication 会通过 `on_auth` 返回 `SALTS_ENOTSUP`。

配置结构没有本地 ABI 版本号，也不接受历史布局；`size` 必须精确匹配当前完整结构。
client 选择的版本决定 CONNECT 协议级别；显式 packet 版本仅用于一致性校验，不能覆盖 client 选择。

## 5. 自动重连与 CONNECT token 刷新

`flowie_mqtt_client_create()` 保持原行为，不会自动重连。需要韧性策略时使用独立的
`flowie_mqtt_client_resilience_config_t`，避免扩展主配置结构造成静默 ABI 兼容问题：

```c
flowie_mqtt_client_resilience_config_t resilience =
    FLOWIE_MQTT_CLIENT_RESILIENCE_CONFIG_INIT;
resilience.initial_delay_ms = 250;
resilience.max_delay_ms = 30000;
resilience.max_attempts = 0; /* unlimited */
resilience.refresh_connect = refresh_connect;
resilience.on_reconnect = on_reconnect;

rc = flowie_mqtt_client_create_ex(&config, &resilience, &client);
```

策略保留当前重连所用 CONNECT 的一份深拷贝，并由 client worker thread 单线程推进。
已连接时执行重复 CONNECT 会通过 `on_connect` 返回 `SALTS_EALREADY`，不会替换现有重连凭据或重置退避。

- CONNACK `0x88`（Server unavailable）、`0x89`（Server busy）及瞬态网络错误按指数退避重连。
- TLS 握手成功后，对端异常断开可能返回 `SALTS_ECONNABORTED`。启用自动重连时，
  客户端按瞬态网络错误处理，原始错误仍由回调报告。TLS 握手安全失败不会触发自动重连。
- CONNACK 或 DISCONNECT `0x86`/`0x87` 先调用 `refresh_connect`；回调必须返回一份完整的新 CONNECT，
  client 会在回调返回后立即深拷贝它，并拒绝与 client 选择冲突的版本。输出 spans 必须来自稳定的
  `user_data` 存储或当前 CONNECT，并保持到该 client 的下一次回调开始；不能使用回调局部缓冲区。JWT bearer 放在 CONNECT password
  时，在这里替换 token。
- DISCONNECT `0x89` 普通重连；`0x8e`（Session taken over）、协议错误及永久认证拒绝不重连。
- 初始公开 CONNECT 仍只产生一次 `on_connect`；每次内部 attempt 由 `on_reconnect` 报告。
- `max_attempts` 限制一次掉线后的自动重连次数，0 表示不限制。若需重放未完成的 QoS 报文，
  等该次交换结束后再重置计数和退避，避免连续重放中断耗尽资源。

`refresh_connect` 和 `on_reconnect` 都运行在 client worker thread。回调不能执行阻塞网络 I/O；
刷新所需数据应提前准备，重型工作交给应用拥有的有界 worker pool。回调不能销毁同一个 client。
缓存的 CONNECT password/token 在替换和销毁时会清零。

`timeout_ms` 限制每条命令开始执行后的总时间，覆盖传输连接、AUTH、报文分片及 QoS 的所有响应阶段；
其他入站消息不会重置截止时间。排队时间和资源清理预算独立计算。回调不能被抢占，返回后会重新检查
剩余时间。空闲时，单次接收等待到期后 worker 继续轮询。

worker 从上次成功发送 MQTT 报文开始计算**保活间隔**。MQTT 5 CONNACK 的
Server Keep Alive 覆盖 CONNECT 的 `keep_alive`，协商值为 0 时关闭自动保活。
空闲到期后自动发送 PINGREQ，等待 PINGRESP 超过 `timeout_ms` 会关闭连接并报告错误。
自动保活不触发 `on_ping`，也不延长正在执行的命令的超时。

已有独立重连监督器的封装不应再启用 `create_ex`，否则会形成两个连接状态推进者。此类封装可在
`on_error` 或失败的 operation completion 回调内调用
`flowie_mqtt_client_server_disconnect_reason()`：MQTT 5 服务端 DISCONNECT 返回具体 reason，普通
EOF/传输错误返回 `SALTS_ENOENT`。该事件状态仅在当前 worker callback 内有效；回调外返回
`SALTS_EBUSY`，即使其他线程调用时该 worker 正在执行回调也一样。例如 `0x87` 可触发监督器重新
CONNECT 并恢复订阅，但初始 CONNACK 鉴权拒绝仍应按终止错误处理。

此机制与 MQTT enhanced authentication 不同：`flowie_mqtt_client_authenticate()` 的 AUTH `0x19`
用于已协商 Authentication Method 的协议内 re-auth；JWT 作为普通 CONNECT password 时使用上述
refresh-and-reconnect 路径，不能把新 password 塞进 AUTH packet。

## 6. TLS、WSS 与客户端 mTLS

TLS：

```c
flowie_mqtt_client_config_t config = FLOWIE_MQTT_CLIENT_CONFIG_INIT;
config.host = "broker.example.com";
config.port = 8883;
config.transport = FLOWIE_MQTT_CLIENT_TRANSPORT_TLS;
config.tls.ca_file = "broker-ca.pem";
config.tls.cert_file = "client.pem";
config.tls.key_file = "client-key.pem";
config.tls.key_password = key_provider_password;
```

WSS 使用相同 TLS 配置，并设置：

```c
config.transport = FLOWIE_MQTT_CLIENT_TRANSPORT_WSS;
config.port = 443;
config.path = "/mqtt";
```

安全边界：

- peer verification 始终开启，API 不允许关闭。
- `cert_file` 与 `key_file` 必须成对出现。
- 配置字符串在 `create` 时复制；调用方随后可以释放原字符串。
- client 销毁时会擦除内部私钥密码副本。
- 不要把私钥密码写进源码、日志或普通 YAML；从进程 secret provider 获取后临时传入。

## 7. Callback 与线程边界

所有 callback 在 client 自己的 worker thread 上执行：

- packet view、topic、payload、properties 和 response 只借用到 callback 返回。
- 需要延迟处理时必须复制数据，不能保存 view 指针。
- callback 内可以提交新命令。
- callback 内不能销毁同一个 client，也不要阻塞等待同一 client 的 callback。
- `flowie_mqtt_client_destroy()` 必须从 callback 外调用；它会停止 admission、取消 I/O、完成已接管命令并 join worker。

Topic handler 使用 MQTT filter；多个 filter 匹配时按配置顺序调用，首个非 `SALTS_OK` 返回会停止后续 handler。

## 8. 命令与错误语义

公开操作包括 CONNECT、PUBLISH、SUBSCRIBE、UNSUBSCRIBE、PING、AUTH 和 DISCONNECT。

- 立即返回错误：参数无效、状态不允许、缺少对应 callback、queue 已满或正在 shutdown。
- completion callback 错误：命令已接管后发生的 encode、协议、网络、timeout 或 broker 拒绝。
- error callback：不属于某个已接管命令的后台错误，例如 broker 非预期断开。

PUBLISH vector 是原子 admission：要么全部 topic 被接管，要么一个都不接管。每个 topic 按输入顺序产生
一次 `on_publish` callback。

同一 client 实例在 MQTT 5 的有效 Session Expiry Interval 非零或 MQTT 3.x
的 Clean Session 为 0 时，跨断线保留 QoS 状态。手动和自动重连**恢复会话**都要求 Client ID 相同、
未请求清理会话，且 CONNACK 的 Session Present 为 1。MQTT 3.1 没有这个标志，只能依赖
Client ID 和 Clean Session 判断。建立新会话或销毁 client 会清理旧状态，客户端不写磁盘。

- 重复的入站 QoS 2 PUBLISH 只重发 PUBREC，已成功处理的消息不再调用 handler。
- `on_connect` 或 `on_reconnect` 返回后，worker 先完成中断的出站 QoS 1/2 交换，再处理新命令。
  PUBLISH 沿用原报文标识符并设置 DUP。成功收到 PUBREC 后只重发 PUBREL。旧连接的 Topic Alias
  会替换为完整主题。QoS 0 不重放。
- 原命令的 `on_publish` 报告当次中断，后续协议重放不会再次调用它。网络错误时消息仍可能送达，
  应用自行重新提交前应考虑业务去重。重放再次断线时，由 `on_error` 报告后台错误。

MQTT 5 成功 CONNACK 中的 Maximum Packet Size、Maximum QoS、Retain Available 和 Topic Alias Maximum
会约束后续发送；违反 broker 声明的 PUBLISH 在发送前失败。当前 command worker 对 QoS 1/2 串行执行，
因此任一时刻最多只有一个发往 broker 的 QoS PUBLISH，天然不超过合法的 Receive Maximum 下限 1。

## 9. 容量建议

默认 command queue 为 64 条、4 MiB owned bytes，默认最大 packet 为 1 MiB。生产环境应按峰值请求和可接受
内存设置 `command_queue_capacity`、`command_queue_max_bytes`、`max_packet_size` 和
`max_inbound_qos2`，并将 queue-full 作为显式背压处理，不能无限重试。
重连期间还可能保留一条已经出队的 QoS 1/2 命令。持久会话首次使用出站 Topic Alias 时，
按 Broker 声明的上限分配索引，每个已绑定的别名持有一个主题名副本，连接关闭时释放索引。

真实 client 回归参考
[test_flowie_mqtt_client_transport.c](../flowie/client/tests/test_flowie_mqtt_client_transport.c)。

## 10. 空闲 CPU 与独立入站测量

Linux 的 `benchmark` 预设使用产品 Release 配置和 SDK。

```sh
slate test --preset benchmark --target benchmark_flowie_mqtt_progress
```

`-LE '^$'` 覆盖普通测试预设对 `benchmark` label 的排除。测试入口为
[benchmark_flowie_mqtt_progress.c](../flowie/client/tests/benchmark_flowie_mqtt_progress.c)，
发送端为单独启动的
[mqtt_progress_peer.c](../flowie/client/tests/mqtt_progress_peer.c)。
不需要外部 broker，TLS/WSS 使用既有测试 CA 并保持证书及主机名验证。

- TCP、TLS、WS、WSS 各执行 3 轮。每轮先记录 1 秒无 client 的进程 CPU 对照，
  CONNECT 完成并预热后记录 5 秒连接空闲 CPU。CPU 百分比为
  `100 × 客户端进程 CPU 时间 / 单调时钟墙上时间`，100% 表示占满一个核心，
  包括客户端的所有线程，不包括独立发送端进程。
- 每轮随后按绝对计划、7 ms 间隔发送 512 个 MQTT 5 QoS0 PUBLISH，payload 为 64 字节。
  CONNECT 后客户端不提交 PING、PUBLISH 或其他 MQTT 命令，入站进度完全由独立发送端触发。
  `keep_alive=0`，client `timeout_ms=30000`，以覆盖空闲窗口；这不是默认超时配置的测量。
- `SAMPLE` 行保留传输方式、轮次、序号、计划发送、首次发送尝试、验证完成后的接收时间，
  时间戳单位为单调时钟纳秒。接收端校验 topic、QoS、完整 payload 和 FIFO 序号。
- `METRIC` 分别报告源端 release lag、首次尝试到接收、计划发送到接收的 P50/P95/P99/最大值。
  发送接纳重试从首次尝试计时，重试有界且单独计数；源端迟到时按原计划追赶，可能形成短暂突发。

首次尝试到接收包含 Flowie Server 的发送接纳和调度、loopback 传输、TLS/WS 处理以及
MQTT Client 的解析和回调验证，不等同于单独的 CNet wake 开销。测量需同时记录 SDK/backend、
CPU 拓扑和亲和设置，保留每轮分布及源端迟到；不能把短测的 P99 当成最坏延迟保证，
也不能把计划发送速率当成吞吐容量。该测试不设置依赖机器速度的性能通过阈值。
