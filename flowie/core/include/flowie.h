#ifndef FLOWIE_H
#define FLOWIE_H

#include "flowie/export.h"
#include "flowie/execution.h"
#include "flowie/message.h"
#include "mqtt_protocol.h"
#include "flowie/mqtt_security.h"
#include "flowie/protocol_repository.h"
#include "flowie/security.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define FLOWIE_MQTT_SERVER_MODULE "protocol.mqtt.server"
#define FLOWIE_MQTT_PUBLISH_INGRESS_OPERATION "mqtt.publish.ingress"
#define FLOWIE_MQTT_PACKET_EGRESS_OPERATION "mqtt.packet.egress"

typedef struct flowie_endpoint_s flowie_endpoint_core_t;

#define FLOWIE_DEFAULT_MAX_PACKET_SIZE (1024u * 1024u)
#define FLOWIE_DEFAULT_MAX_CONNECTIONS 1024u
#define FLOWIE_DEFAULT_SEND_HWM_BYTES (1024u * 1024u)
#define FLOWIE_DEFAULT_RECV_BUFFER_SIZE (4u * 1024u)
#define FLOWIE_DEFAULT_NETWORK_COMMAND_BYTES (16u * 1024u * 1024u)
#define FLOWIE_DEFAULT_MAX_SUBSCRIPTIONS_PER_SESSION 1024u
#define FLOWIE_DEFAULT_MAX_INFLIGHT_PER_SESSION 64u
#define FLOWIE_MAX_CONNECTIONS_LIMIT UINT32_MAX
#define FLOWIE_MIN_COROUTINE_STACK_SIZE (64u * 1024u)
#define FLOWIE_MAX_COROUTINE_STACK_SIZE (8u * 1024u * 1024u)
#define FLOWIE_MIN_RECV_BUFFER_SIZE 1024u
#define FLOWIE_MAX_RECV_BUFFER_SIZE (1024u * 1024u)
#define FLOWIE_MAX_NETWORK_WORKERS 64u

typedef enum flowie_transport_e {
  FLOWIE_TRANSPORT_TCP = 1,
  FLOWIE_TRANSPORT_TLS,
  FLOWIE_TRANSPORT_UDP,
  FLOWIE_TRANSPORT_KCP,
  FLOWIE_TRANSPORT_WS,
  FLOWIE_TRANSPORT_WSS
} flowie_transport_t;

typedef enum flowie_network_policy_e {
  FLOWIE_NETWORK_ROUND_ROBIN = 0,
  FLOWIE_NETWORK_LEAST_CONNECTIONS = 1
} flowie_network_policy_t;

/** Per-subscriber overflow behavior for MQTT fan-out. */
typedef enum flowie_slow_subscriber_policy_e {
  FLOWIE_SLOW_SUBSCRIBER_POLICY_UNSPECIFIED = 0,
  /** Close only the saturated subscriber and continue the current fan-out batch. */
  FLOWIE_SLOW_SUBSCRIBER_DISCONNECT = 1
} flowie_slow_subscriber_policy_t;

typedef struct flowie_endpoint_config_s {
  size_t size;
  flowie_transport_t transport;
  /** Managed-session QoS ACK gates. All four typed settlement points are implemented. */
  flowie_protocol_settlement_policy_t settlement;
  const char *host;
  int port;
  /** WS/WSS request path; ignored by CNet transports. */
  const char *path;
  size_t max_packet_size;
  uint32_t max_connections;
  uint64_t timeout_ms;
  uint64_t recv_timeout_ms;
  int reuse_port;
  int tcp_keepalive;
  uint64_t tcp_keepalive_idle_ms;
  uint64_t tcp_keepalive_interval_ms;
  uint32_t tcp_keepalive_count;
  int linger;
  uint64_t linger_ms;
  /** Per-connection pending-send byte HWM. Exhaustion disconnects only that connection.
   * Registration returns SALTS_ERANGE if the effective HWM times max_connections
   * exceeds SIZE_MAX after defaults are applied. */
  size_t send_hwm_bytes;
  /** Non-zero enables endpoint-owned CONNECT/session/CONNACK processing. */
  int manage_sessions;
  size_t max_sessions;
  size_t max_subscriptions_per_session;
  size_t max_inflight_per_session;
  /** Independent endpoint-owned retained-message capacity. Zero selects max_sessions. */
  size_t max_retained_messages;
  /** Zero selects DISCONNECT; no other slow-subscriber policy is currently supported. */
  flowie_slow_subscriber_policy_t slow_subscriber_policy;
  /** Private Salts executor coroutine stack size. Zero selects the Salts default. */
  size_t coroutine_stack_size;
  /** Maximum inbound MQTT 5 Topic Alias accepted per connection. Zero disables aliases. */
  uint16_t topic_alias_maximum;
  /**
   * Capacity of each CNet user-space receive buffer.
   * 0 selects the 4 KiB component default.
   */
  size_t stream_recv_buffer_bytes;
  /** Aggregate queued send-command payload bytes; 0 selects 16 MiB. */
  size_t network_command_bytes;
  /** Requested OS SO_RCVBUF bytes for TCP/TLS/WS/WSS; 0 preserves the OS default. */
  size_t socket_recv_buffer_bytes;
  /** Requested OS SO_SNDBUF bytes for TCP/TLS/WS/WSS; 0 preserves the OS default. */
  size_t socket_send_buffer_bytes;
  /**
   * Client CA bundle for TLS/WSS. A non-empty value enables required client
   * certificate authentication; absent preserves server-auth-only TLS.
   */
  const char *tls_client_ca_file;
  /**
   * TCP/TLS or CHttp WS/WSS owners (0/1 selects one; maximum 64 and max_connections).
   * TCP/TLS divides connection and network_command_bytes budgets across owners;
   * each byte partition must hold max_packet_size. WS/WSS keeps one aggregate
   * Flowie wrapper mailbox and delegates execution lanes to CHttp. MQTT state
   * remains on the endpoint execution shard. UDP/KCP rejects multiple owners.
   */
  uint32_t network_workers;
  /** TCP/TLS/WS/WSS accept placement; least-connections includes pending admissions. */
  flowie_network_policy_t network_policy;
  /** 0 leaves scheduling to the OS; otherwise must equal the effective worker count. */
  uint32_t network_cpu_count;
  /**
   * Copied IDs, one per owner. Windows: group * 64 + processor; Linux/Android:
   * logical CPU below CPU_SETSIZE. Duplicates are allowed. Explicit binding on
   * other platforms returns ENOTSUP; unavailable CPUs fail endpoint start.
   * Explicit CPU binding is supported only for TCP/TLS, not WS/WSS.
   */
  uint32_t network_cpus[FLOWIE_MAX_NETWORK_WORKERS];
} flowie_endpoint_config_t;

#define FLOWIE_ENDPOINT_CONFIG_INIT                                                                \
  {sizeof(flowie_endpoint_config_t), FLOWIE_TRANSPORT_TCP,                                         \
   FLOWIE_PROTOCOL_SETTLEMENT_POLICY_INIT}

/**
 * Borrowed security capabilities for one managed endpoint.
 *
 * The provider context and realm must outlive the registered endpoint. Credentials
 * remain borrowed only during CONNECT authentication; Flowie copies only the
 * validated principal. `realm_channel` and `auth_method` are copied at registration.
 */
typedef struct flowie_endpoint_security_binding_s {
  size_t size;
  const char *realm_channel;
  const char *auth_method;
  const flowie_security_auth_provider_t *auth_provider;
  /** Required when MQTT 5 CONNECT carries Authentication Method. No basic-auth fallback occurs. */
  const flowie_security_enhanced_auth_provider_t *enhanced_auth_provider;
  flowie_security_realm_t *realm;
} flowie_endpoint_security_binding_t;

#define FLOWIE_ENDPOINT_SECURITY_BINDING_INIT                                                      \
  {sizeof(flowie_endpoint_security_binding_t), NULL, NULL, NULL, NULL, NULL}

/**
 * Borrowed V2 ORM repository for managed MQTT protocol facts and retained publications.
 * The repository remains caller-owned and belongs to the endpoint's serialized owner lane.
 */
typedef struct flowie_endpoint_persistence_binding_s {
  size_t size;
  /** Repository remains caller-owned and must outlive the registered endpoint. */
  flowie_protocol_repository_t *repository;
} flowie_endpoint_persistence_binding_t;

#define FLOWIE_ENDPOINT_PERSISTENCE_BINDING_INIT                                                   \
  {sizeof(flowie_endpoint_persistence_binding_t), NULL}

/** Maximum trusted proxy networks accepted by one endpoint binding. */
#define FLOWIE_ENDPOINT_PROXY_MAX_TRUSTED_PEERS 64u

/**
 * Trusted PROXY protocol v1/v2 admission for a TCP/TLS/WSS endpoint.
 *
 * Every direct peer must match one of the numeric IPv4/IPv6 CIDRs. Once this
 * binding is enabled, a valid PROXY v1 or v2 header is mandatory and is consumed
 * before plaintext MQTT framing or the TLS handshake. TCP is intended for a
 * protected listener behind a TLS-terminating proxy. Missing, malformed,
 * oversized, timed-out, or untrusted input is rejected before MQTT
 * authentication. Text v1 carries only addresses and ports; opaque TLVs are
 * available only with binary v2. Strings are copied at registration.
 */
typedef struct flowie_endpoint_proxy_binding_s {
  size_t size;
  const char *const *trusted_peer_cidrs;
  size_t trusted_peer_count;
  size_t max_header_bytes;
  uint64_t header_timeout_ms;
} flowie_endpoint_proxy_binding_t;

#define FLOWIE_ENDPOINT_PROXY_BINDING_INIT                                                         \
  {sizeof(flowie_endpoint_proxy_binding_t), NULL, 0u, 0u, 0u}

#define FLOWIE_ENDPOINT_CLUSTER_BINDING_ABI_V1 1u
#define FLOWIE_ENDPOINT_CLUSTER_BINDING_ABI_V2 2u
#define FLOWIE_ENDPOINT_CLUSTER_BINDING_ABI_V3 3u
#define FLOWIE_ENDPOINT_CLUSTER_BINDING_ABI_CURRENT FLOWIE_ENDPOINT_CLUSTER_BINDING_ABI_V3
#define FLOWIE_ENDPOINT_CLUSTER_DEFAULT_REQUEST_TIMEOUT_MS 5000u

/** Cluster-neutral post-CONNECT operation delegated to the MQTT session owner. */
typedef enum flowie_endpoint_cluster_command_e {
  FLOWIE_ENDPOINT_CLUSTER_COMMAND_NONE = 0,
  FLOWIE_ENDPOINT_CLUSTER_COMMAND_PUBLISH,
  FLOWIE_ENDPOINT_CLUSTER_COMMAND_SUBSCRIBE,
  FLOWIE_ENDPOINT_CLUSTER_COMMAND_UNSUBSCRIBE,
  FLOWIE_ENDPOINT_CLUSTER_COMMAND_ACK,
  FLOWIE_ENDPOINT_CLUSTER_COMMAND_DISCONNECT,
  /** Internal completion lane marker; command() must reject this value. */
  FLOWIE_ENDPOINT_CLUSTER_COMMAND_PUBLISH_SETTLE
} flowie_endpoint_cluster_command_t;

/**
 * Borrowed owner-produced socket action. `packet` is copied by the endpoint
 * before the callback returns. An empty packet is an explicit no-op or close.
 * For a PUBLISH command, DURABLE means a new publish event was committed and
 * must enter application dispatch; zero means duplicate/no application admission. A later
 * PUBLISH_SETTLE completion uses DURABLE only to report its fact commit.
 */
typedef struct flowie_endpoint_cluster_action_s {
  size_t size;
  uint32_t abi_version;
  flowie_mqtt_version_t mqtt_version;
  flowie_mqtt_span_t packet;
  uint8_t close_after_send;
  flowie_protocol_settlement_point_t settlement_point;
} flowie_endpoint_cluster_action_t;

#define FLOWIE_ENDPOINT_CLUSTER_ACTION_INIT                                                        \
  {sizeof(flowie_endpoint_cluster_action_t),                                                       \
   FLOWIE_ENDPOINT_CLUSTER_BINDING_ABI_CURRENT,                                                    \
   FLOWIE_MQTT_VERSION_UNSPECIFIED,                                                                \
   {NULL, 0u},                                                                                     \
   0u,                                                                                             \
   (flowie_protocol_settlement_point_t)0}

/** Runs at most once on the endpoint Salts executor owner shard after an accepted request. */
typedef void (*flowie_endpoint_cluster_complete_fn)(void *complete_ctx, int status,
                                                    const flowie_endpoint_cluster_action_t *action);

/**
 * Borrowed edge-observation metadata for CONNECT. Addresses are endpoint-derived;
 * proxy_tlvs contains the structurally validated opaque PROXY v2 TLV bytes. These
 * values are advisory and must never authorize ownership or fencing decisions.
 */
typedef struct flowie_endpoint_cluster_ingress_s {
  size_t size;
  uint32_t abi_version;
  const char *remote_address;
  const char *transport_peer_address;
  flowie_mqtt_span_t proxy_tlvs;
} flowie_endpoint_cluster_ingress_t;

#define FLOWIE_ENDPOINT_CLUSTER_INGRESS_INIT                                                       \
  {sizeof(flowie_endpoint_cluster_ingress_t),                                                      \
   FLOWIE_ENDPOINT_CLUSTER_BINDING_ABI_CURRENT,                                                    \
   NULL,                                                                                           \
   NULL,                                                                                           \
   {NULL, 0u}}

/** Endpoint-owned socket port retained by the server/cluster adapter until detach(). */
typedef struct flowie_endpoint_cluster_socket_port_s {
  size_t size;
  void *ctx;
  /** Idempotently fence this exact socket generation with Session Taken Over semantics. */
  int (*takeover_close)(void *ctx);
  /** Atomically copy/admit one independently ordered owner action. */
  int (*apply_action)(void *ctx, const flowie_endpoint_cluster_action_t *action);
} flowie_endpoint_cluster_socket_port_t;

#define FLOWIE_ENDPOINT_CLUSTER_SOCKET_PORT_INIT                                                   \
  {sizeof(flowie_endpoint_cluster_socket_port_t), NULL, NULL, NULL}

/**
 * External MQTT session-owner boundary for one managed endpoint.
 *
 * Request inputs are borrowed only for the call; an implementation returning
 * SALTS_OK must copy them and, after the request callback returns, invoke
 * completion exactly once on the endpoint's Salts executor owner shard. A non-OK return
 * must not invoke completion. `detach()` is
 * synchronous: after it returns, the adapter must never invoke a completion or
 * socket-port callback for that connection generation. The binding and its ctx
 * remain caller-owned and must outlive the registered endpoint. A successful
 * connect completion must contain exactly one CONNACK. For MQTT 5 success, the
 * endpoint preserves owner properties and appends its socket-limit, assigned
 * Client ID, and enhanced-auth properties; the owner must not emit duplicates
 * of those endpoint-owned properties. A PUBLISH command has connection-local
 * Topic Aliases expanded by the endpoint. A SUBSCRIBE command may contain only
 * the ACL-authorized subset; its SUBACK must contain one reason per submitted
 * entry in the same order, and the endpoint merges locally denied reasons.
 */
typedef struct flowie_endpoint_cluster_binding_s {
  size_t size;
  uint32_t abi_version;
  void *ctx;
  uint64_t request_timeout_ms;
  int (*connect)(void *ctx, uint64_t connection_id, uint64_t connection_generation,
                 const flowie_mqtt_connect_view_t *connect,
                 /** NULL when this endpoint has no security binding. */
                 const flowie_security_principal_t *principal,
                 const flowie_endpoint_cluster_ingress_t *ingress,
                 const flowie_endpoint_cluster_socket_port_t *socket_port,
                 flowie_endpoint_cluster_complete_fn complete, void *complete_ctx);
  int (*command)(void *ctx, uint64_t connection_id, uint64_t connection_generation,
                 flowie_endpoint_cluster_command_t command, flowie_mqtt_version_t mqtt_version,
                 flowie_mqtt_span_t client_id, flowie_mqtt_span_t packet,
                 flowie_endpoint_cluster_complete_fn complete, void *complete_ctx);
  /**
   * Forward one application settlement to the CONNECT-bound session owner. The
   * request carries the endpoint-local route generation; the adapter must map
   * it to the authoritative owner generation captured from CONNECT_BIND before
   * serializing it. A successful return accepts exactly one later completion.
   */
  int (*settle)(void *ctx, uint64_t connection_id, uint64_t connection_generation,
                flowie_mqtt_version_t mqtt_version, flowie_mqtt_span_t client_id,
                const flowie_protocol_settlement_request_t *settlement,
                flowie_endpoint_cluster_complete_fn complete, void *complete_ctx);
  /** Fire-and-forget abnormal loss; inputs must be copied before returning SALTS_OK. */
  int (*connection_lost)(void *ctx, uint64_t connection_id, uint64_t connection_generation,
                         flowie_mqtt_version_t mqtt_version, flowie_mqtt_span_t client_id);
  void (*detach)(void *ctx, uint64_t connection_id, uint64_t connection_generation);
} flowie_endpoint_cluster_binding_t;

#define FLOWIE_ENDPOINT_CLUSTER_BINDING_INIT                                                       \
  {sizeof(flowie_endpoint_cluster_binding_t),                                                      \
   FLOWIE_ENDPOINT_CLUSTER_BINDING_ABI_CURRENT,                                                    \
   NULL,                                                                                           \
   FLOWIE_ENDPOINT_CLUSTER_DEFAULT_REQUEST_TIMEOUT_MS,                                             \
   NULL,                                                                                           \
   NULL,                                                                                           \
   NULL,                                                                                           \
   NULL,                                                                                           \
   NULL}

/** Reserved channel name used for the composition root's standalone protocol store. */
/** Source-compatible name for integrations compiled against the former session-store contract. */
#define FLOWIE_IMPLICIT_LOCAL_SESSION_STORE_CHANNEL FLOWIE_IMPLICIT_PROTOCOL_STORE_CHANNEL

/** Optional capabilities injected into one endpoint without extending its config ABI. */
typedef struct flowie_endpoint_bindings_s {
  size_t size;
  const flowie_endpoint_security_binding_t *security;
  const flowie_endpoint_persistence_binding_t *persistence;
  const flowie_endpoint_proxy_binding_t *proxy;
  const flowie_endpoint_cluster_binding_t *cluster;
} flowie_endpoint_bindings_t;

#define FLOWIE_ENDPOINT_BINDINGS_V1_SIZE                                                           \
  (offsetof(flowie_endpoint_bindings_t, persistence) +                                             \
   sizeof(((flowie_endpoint_bindings_t *)0)->persistence))

#define FLOWIE_ENDPOINT_BINDINGS_V2_SIZE                                                           \
  (offsetof(flowie_endpoint_bindings_t, proxy) + sizeof(((flowie_endpoint_bindings_t *)0)->proxy))

#define FLOWIE_ENDPOINT_BINDINGS_V3_SIZE                                                           \
  (offsetof(flowie_endpoint_bindings_t, cluster) +                                                 \
   sizeof(((flowie_endpoint_bindings_t *)0)->cluster))

#define FLOWIE_ENDPOINT_BINDINGS_INIT {sizeof(flowie_endpoint_bindings_t), NULL, NULL, NULL, NULL}

/** Borrowed for one direct authenticated PUBLISH and its synchronous settlement. */
typedef struct flowie_direct_publish_context_s {
  const flowie_security_principal_t *principal;
  uuid_t qos2_exchange;
  void (*on_qos2_committed)(void *context, const uint8_t *exchange);
  void *commit_context;
} flowie_direct_publish_context_t;

/**
 * Direct application dispatch for one standalone MQTT endpoint Core.
 *
 * The message is borrowed for this same-lane call. Clone it before retaining it.
 * For a directly received authenticated PUBLISH, transport_context holds a borrowed
 * flowie_direct_publish_context_t for this call. Clear it on any retained copy.
 * The optional QoS 2 observer runs after local PUBREC state commits and before
 * sending the response. It must not stop or destroy the same Core.
 * Set result->status to the processing result and, when the configured MQTT
 * settlement policy requires ACCEPTED or DURABLE, set result->protocol_settlement
 * to the boundary actually completed. The callback must not stop or destroy the
 * same Core.
 */
typedef int (*flowie_endpoint_core_message_fn)(flowie_endpoint_core_t *endpoint,
                                               flowie_message_t *message,
                                               flowie_publish_result_t *result, void *ctx);

typedef struct flowie_endpoint_core_options_s {
  size_t size;
  flowie_endpoint_core_message_fn on_message;
  void *message_ctx;
} flowie_endpoint_core_options_t;

#define FLOWIE_ENDPOINT_CORE_OPTIONS_INIT {sizeof(flowie_endpoint_core_options_t), NULL, NULL}

/**
 * Create one standalone MQTT broker endpoint with a private Salts executor.
 *
 * The Core owns listener, sessions, subscriptions, retained state and bounded
 * send queues. Product composition is outside this library boundary.
 */
FLOWIE_C_API int flowie_endpoint_core_create(const char *name, const flowie_endpoint_config_t *config,
                                          const flowie_endpoint_core_options_t *options,
                                          flowie_endpoint_core_t **out);

/**
 * Create a direct Core with explicit Salts executor placement and optional bindings.
 * Borrowed resources remain caller-owned through
 * destruction. Security and persistence bindings are copied/retained according
 * to their individual contracts.
 */
FLOWIE_C_API int
flowie_endpoint_core_create_ex(const char *name, const flowie_endpoint_config_t *config,
                               const flowie_endpoint_core_options_t *options,
                               const flowie_execution_binding_t *execution,
                               const flowie_endpoint_bindings_t *bindings,
                               flowie_endpoint_core_t **out);

FLOWIE_C_API int flowie_endpoint_core_start(flowie_endpoint_core_t *endpoint);
FLOWIE_C_API int flowie_endpoint_core_stop(flowie_endpoint_core_t *endpoint);

/**
 * Submit one complete MQTT packet to a started endpoint. The caller keeps
 * ownership of message. The Core retains or copies asynchronous packet data.
 * Replies require a route on this endpoint. PUBLISH uses the publisher's
 * route or a valid MQTT origin for durable replay. For example, an on_message
 * callback can submit the original routed PUBLISH for local fan-out.
 * A valid PUBLISH requires managed sessions without a cluster binding, or
 * submission returns SALTS_ENOTSUP. SALTS_OK means the command was admitted.
 * Recipient selection, queue admission and MQTT acknowledgements follow later.
 * Invalid input, a stopped endpoint or exhausted budget returns an error.
 */
FLOWIE_C_API int flowie_endpoint_core_send_message(flowie_endpoint_core_t *endpoint,
                                                flowie_message_t *message);
FLOWIE_C_API void flowie_endpoint_core_destroy(flowie_endpoint_core_t *endpoint);

/**
 * Borrowed application ingress view produced at the protocol/data bridge.
 * `metadata` and `route` are copied values; topic, properties, and payload keep
 * the lifetime of the connection owner's receive buffer.
 */
typedef struct flowie_publish_message_view_s {
  size_t size;
  flowie_protocol_message_t metadata;
  flowie_protocol_route_t route;
  flowie_mqtt_span_t topic;
  flowie_mqtt_property_block_view_t properties;
  flowie_mqtt_span_t payload;
} flowie_publish_message_view_t;

#define FLOWIE_PUBLISH_MESSAGE_VIEW_INIT                                                           \
  {sizeof(flowie_publish_message_view_t), FLOWIE_PROTOCOL_MESSAGE_INIT,                        \
   FLOWIE_PROTOCOL_ROUTE_INIT}

/**
 * Build the MQTT PUBLISH protocol/data bridge value without allocation.
 * The caller supplies the protocol-owner route and current session generation.
 * Returns SALTS_OK, SALTS_EINVAL for ABI/route errors, or SALTS_EPROTO for an
 * invalid MQTT publish contract. Output is modified only on success.
 */
FLOWIE_C_API int flowie_publish_message_map(const flowie_mqtt_publish_view_t *publish,
                                         flowie_mqtt_version_t version, uint64_t owner_instance_id,
                                         uint64_t session_id, uint64_t session_generation,
                                         flowie_publish_message_view_t *out);

#ifdef __cplusplus
}
#endif

#endif /* FLOWIE_H */
