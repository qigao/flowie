#include "stl_error.h"

#include <cstl.h>

#include "flowie.h"

#include "connection_status.h"
#include "execution.h"
#include "io_policy.h"
#include "bitmap_index.h"
#include "build_version.h"
#include "cluster.h"
#include "connection.h"
#include "endpoint.h"
#include "endpoint_owner_lane.h"
#include "flowie/execution.h"
#include "ingress.h"
#include "protocol_repository.h"
#include "proxy_protocol.h"
#include "security/security.h"
#include "session.h"
#include "task_group.h"
#include "topic_index.h"
#include <cnet/websocket.h>
#include <core/error.h>
#include <core/fmt.h>
#include <core/platform.h>
#include <core/tlog.h>
#include <core/tstr.h>
#include <core/uuid.h>
#include <cstl.h>
#include <threads/threads.h>

#include <limits.h>
#include <stdio.h>

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define FLOWIE_EXPIRY_WAIT_MAX_MS UINT64_C(3600000)
#define FLOWIE_ENDPOINT_DEFAULT_TIMEOUT_MS 1000u
#ifndef FLOWIE_REPLY_SEND_BATCH_MAX_ITEMS
  #define FLOWIE_REPLY_SEND_BATCH_MAX_ITEMS 64u
#endif
#if FLOWIE_REPLY_SEND_BATCH_MAX_ITEMS == 0
  #error "FLOWIE_REPLY_SEND_BATCH_MAX_ITEMS must be greater than zero"
#endif
#define FLOWIE_PRIVATE_COROUTINE_AUXILIARY_HEADROOM 8u
#define FLOWIE_NET_COMPLETION_BATCH_CAPACITY 64u
#define FLOWIE_NET_POLL_SLICE_MS 1u
#define FLOWIE_MQTT_REASON_NOT_AUTHORIZED UINT8_C(0x87)
#define FLOWIE_MQTT_REASON_SERVER_UNAVAILABLE UINT8_C(0x88)
#define FLOWIE_MQTT_REASON_SERVER_BUSY UINT8_C(0x89)
#define FLOWIE_MQTT_CONNECT_RETURN_SERVER_UNAVAILABLE UINT8_C(0x03)
#define FLOWIE_MQTT_REASON_SESSION_TAKEN_OVER UINT8_C(0x8e)
#define FLOWIE_MQTT_REASON_QUOTA_EXCEEDED UINT8_C(0x97)
#define FLOWIE_MQTT_REASON_TOPIC_ALIAS_INVALID UINT8_C(0x94)
#define FLOWIE_MQTT_REASON_RECEIVE_MAXIMUM_EXCEEDED UINT8_C(0x93)
#define FLOWIE_CLUSTER_SUBACK_OWNER_REASON ((char)-1)

static atomic_uint_fast64_t flowie_next_endpoint_instance_id = 0u;

typedef struct flowie_endpoint_s flowie_endpoint_t;
typedef struct flowie_endpoint_session_s flowie_endpoint_session_t;
typedef struct flowie_endpoint_connection_s flowie_endpoint_connection_t;

typedef struct flowie_topic_alias_entry_s {
  uint16_t alias;
  tstr topic;
} flowie_topic_alias_entry_t;

typedef enum flowie_reply_request_kind_e {
  FLOWIE_REPLY_PACKET = 1,
  FLOWIE_REPLY_PROTOCOL_SETTLEMENT,
  FLOWIE_REPLY_PUBLISH_FANOUT
} flowie_reply_request_kind_t;

typedef struct flowie_reply_request_s {
  flowie_reply_request_kind_t kind;
  flowie_protocol_route_t route;
  flowie_protocol_settlement_request_t settlement;
  tstr packet;
  mem_buffer_t *packet_buffer;
  size_t packet_offset;
  size_t packet_size;
  struct flowie_reply_request_s *next;
  size_t reserved_bytes;
  size_t connection_reserved_bytes;
  int close_after_send;
  int preserve_on_terminal_error;
  int subscriber_delivery;
  int qos_delivery;
  int first_delivery_attempt;
  int broker_will;
  int durable_replay;
  uint64_t publisher_session_id;
  flowie_endpoint_session_t *delivery_session;
  uint16_t delivery_packet_id;
  uint64_t expiry_at_epoch_seconds;
  flowie_mqtt_version_t protocol_version;
} flowie_reply_request_t;

struct flowie_endpoint_connection_s {
  flowie_endpoint_t *endpoint;
  flowie_endpoint_owner_lane_t *runtime_owner;
  flowie_connection network;
  flowie_ingress_t *ingress;
  char remote_address[FLOWIE_NET_PEER_TEXT_CAPACITY];
  char transport_peer_address[FLOWIE_NET_PEER_TEXT_CAPACITY];
  char peer_certificate_sha256[CNET_TLS_PEER_CERTIFICATE_SHA256_CAPACITY];
  tstr proxy_tlvs;
  flowie_protocol_route_t route;
  flowie_mqtt_version_t version;
  flowie_endpoint_session_t *session;
  coro_executor_await_t cluster_await;
  tstr cluster_client_id;
  tstr mqtt_username;
  flowie_security_principal_t cluster_principal;
  flowie_endpoint_cluster_command_t cluster_pending_command;
  tstr cluster_subscribe_reasons;
  size_t cluster_subscribe_authorized_count;
  uint16_t cluster_subscribe_packet_id;
  int cluster_client_id_assigned;
  int cluster_publish_admit_application;
  int cluster_pending;
  int cluster_await_active;
  int cluster_status;
  int cluster_connected;
  int cluster_graceful_disconnect;
  int cluster_detached;
  deque_t send_queue;
  flowie_io_budget_t send_budget;
  int send_queue_initialized;
  int send_budget_initialized;
  int send_drain_active;
  int defer_reply_drain;
  int processing_input;
  int connack_admitted;
  int connack_sent;
  int closing;
  int final_stream_write_pending;
  int session_takeover;
  int close_when_replies_drain;
  int close_when_replies_drain_status;
  size_t terminal_reply_count;
  int settlement_pending;
  flowie_protocol_settlement_request_t pending_settlement;
  vec_t topic_aliases;
  hash_map_t topic_alias_index;
  uint32_t client_maximum_packet_size;
  uint16_t client_receive_maximum;
  uint16_t outbound_qos_inflight;
  uint64_t keep_alive_interval_ns;
  uint64_t keep_alive_deadline_ns;
  size_t queued_control_replies;
  int qos2_window_full_logged;
  int qos2_window_release_logged;
  void *enhanced_auth_exchange;
  tstr enhanced_auth_method;
  tstr pending_connect_packet;
  tstr enhanced_connack_method;
  tstr enhanced_connack_data;
  flowie_security_principal_t enhanced_principal;
  int enhanced_auth_complete;
  int enhanced_auth_reauth;
  int principal_expiry_pending;
  int topic_aliases_initialized;
};

static void flowie_connection_cluster_subscribe_reset(flowie_endpoint_connection_t *connection) {
  if (!connection) return;
  tstr_freep(&connection->cluster_subscribe_reasons);
  connection->cluster_subscribe_authorized_count = 0u;
  connection->cluster_subscribe_packet_id = 0u;
}

typedef struct flowie_subscription_member_s {
  flowie_endpoint_session_t *session;
  uint64_t session_id;
  uint8_t qos;
  uint8_t no_local;
  uint8_t retain_as_published;
  uint32_t subscription_identifier;
} flowie_subscription_member_t;

typedef struct flowie_subscription_entry_s {
  tstr filter;
  vec_t members;
  hash_map_t member_index;
  flowie_bitmap_index_t *session_ids;
  flowie_pattern_selector_t selector;
  flowie_topic_index_binding_t topic_binding;
  uint8_t shared;
  uint8_t active;
} flowie_subscription_entry_t;

typedef struct flowie_fanout_target_s {
  flowie_endpoint_session_t *session;
  uint8_t qos;
  uint8_t retain_as_published;
  vec_t *subscription_identifiers;
} flowie_fanout_target_t;

typedef struct flowie_fanout_delivery_s {
  flowie_endpoint_session_t *session;
  flowie_reply_request_t *request;
  uint16_t packet_id;
  uint8_t online;
} flowie_fanout_delivery_t;

typedef struct flowie_retained_message_s {
  tstr topic;
  tstr packet;
  flowie_mqtt_version_t version;
  uint64_t publisher_session_id;
  uint64_t expiry_at_epoch_seconds;
  uint64_t revision;
} flowie_retained_message_t;

struct flowie_endpoint_session_s {
  flowie_session_owner_t *owner;
  flowie_endpoint_owner_lane_t *runtime_owner;
  flowie_cluster_owner_token_t cluster_owner;
  flowie_endpoint_connection_t *connection;
  tstr client_id_owned;
  vstr client_id;
  flowie_security_principal_t principal;
  tstr security_resource;
  uint64_t principal_deadline_ns;
  uint64_t principal_expires_at;
  uint64_t expiry_deadline_ns;
  uint64_t expiry_at_epoch_seconds;
  uint64_t expiry_session_generation;
  uint64_t will_deadline_ns;
  uint64_t will_at_epoch_seconds;
  uint64_t will_session_generation;
  flowie_message_t *replaced_will;
  uint64_t replaced_will_deadline_ns;
  int replaced_will_dispatched;
  int will_transition_active;
};

struct flowie_endpoint_s {
  flowie_ingress_dispatch_fn ingress_dispatch;
  void *ingress_dispatch_ctx;
  flowie_endpoint_core_message_fn application_dispatch;
  void *application_dispatch_ctx;
  flowie_endpoint_owner_lane_t *owner_lanes;
  size_t owner_lane_count;
  vec_t clients;
  hash_map_t routes;
  vec_t sessions;
  hash_map_t session_index;
  vec_t subscription_index;
  vec_t subscription_free_slots;
  hash_map_t subscription_filter_index;
  flowie_topic_index_t subscription_topics;
  vec_t retained_messages;
  hash_map_t retained_index;
  tstr host;
  tstr path;
  tstr tls_client_ca_file;
  tstr security_realm_channel;
  tstr security_auth_method;
  flowie_transport_t transport;
  flowie_protocol_settlement_policy_t settlement;
  int port;
  size_t max_packet_size;
  size_t send_hwm_bytes;
  uint32_t max_connections;
  size_t max_sessions;
  size_t max_retained_messages;
  size_t max_subscriptions_per_session;
  size_t max_inflight_per_session;
  uint16_t topic_alias_maximum;
  flowie_slow_subscriber_policy_t slow_subscriber_policy;
  uint64_t instance_id;
  uint64_t next_route_id;
  uint64_t timeout_ms;
  uint64_t recv_timeout_ms;
  size_t stream_recv_buffer_bytes;
  size_t network_command_bytes;
  uint32_t network_workers;
  flowie_network_policy_t network_policy;
  uint32_t network_cpu_count;
  uint32_t network_cpus[FLOWIE_MAX_NETWORK_WORKERS];
  size_t socket_recv_buffer_bytes;
  size_t socket_send_buffer_bytes;
  int tcp_keepalive;
  uint64_t tcp_keepalive_idle_ms;
  uint64_t tcp_keepalive_interval_ms;
  uint32_t tcp_keepalive_count;
  int linger;
  uint64_t linger_ms;
  int reuse_port;
  int manage_sessions;
  int security_enabled;
  int enhanced_auth_enabled;
  int persistence_enabled;
  int cluster_enabled;
  flowie_security_auth_provider_t auth_provider;
  flowie_security_enhanced_auth_provider_t enhanced_auth_provider;
  flowie_security_realm_t *security_realm;
  flowie_protocol_repository_t *protocol_repository;
  flowie_endpoint_cluster_binding_t cluster_binding;
  flowie_cluster_runtime_t *cluster_runtime;
  flowie_proxy_protocol_policy_t *proxy_policy;
  int start_refs;
  int reply_refs;
  atomic_int started;
  atomic_int quiesced;
  atomic_int management_command_active;
  atomic_int last_management_status;
  atomic_uint_fast64_t generation;
  atomic_size_t sessions_current;
  atomic_size_t retained_current;
  atomic_uint_fast64_t slow_subscriber_disconnects;
  atomic_uint_fast64_t fanout_skipped_size_limited;
  atomic_uint_fast64_t fanout_skipped_offline;
  atomic_uint_fast64_t fanout_skipped_offline_full;
  atomic_uint_fast64_t fanout_skipped_expired;
  atomic_uint_fast64_t subscription_index_rebuilds;
  flowie_connection_status_t connection;
  flowie_task_group_t tasks;
  int task_sync_initialized;
  deque_t send_queue;
  sync_mutex_t send_queue_mutex;
  flowie_io_budget_t send_budget;
  int send_queue_initialized;
  int send_budget_initialized;
  int send_drain_active;
  int routes_initialized;
  int sessions_initialized;
  int subscription_index_initialized;
  int subscription_index_valid;
  int retained_initialized;
  coro_executor_await_t expiry_await;
  int expiry_await_active;
  int expiry_task_active;
};

static flowie_endpoint_owner_lane_t *flowie_endpoint_primary_owner(flowie_endpoint_t *endpoint) {
  flowie_endpoint_owner_lane_t *owner;
  if (endpoint == NULL || endpoint->owner_lanes == NULL || endpoint->owner_lane_count == 0u)
    return NULL;
  owner = &endpoint->owner_lanes[0];
  if (owner->endpoint != endpoint || owner->execution != &owner->execution_storage ||
      owner->server != &owner->server_storage || owner->index != 0u)
    return NULL;
  return owner;
}

static int flowie_owner_lane_valid(const flowie_endpoint_owner_lane_t *owner) {
  flowie_endpoint_t *endpoint;
  if (owner == NULL || (endpoint = owner->endpoint) == NULL || endpoint->owner_lanes == NULL ||
      endpoint->owner_lane_count == 0u)
    return 0;
  if (!flowie_owner_lane_is_member(owner, endpoint->owner_lanes, endpoint->owner_lane_count))
    return 0;
  return owner->execution == &owner->execution_storage && owner->server == &owner->server_storage;
}

static flowie_execution_t *flowie_endpoint_execution(flowie_endpoint_t *endpoint) {
  flowie_endpoint_owner_lane_t *owner = flowie_endpoint_primary_owner(endpoint);
  return owner != NULL ? owner->execution : NULL;
}

static flowie_server *flowie_endpoint_server(flowie_endpoint_t *endpoint) {
  flowie_endpoint_owner_lane_t *owner = flowie_endpoint_primary_owner(endpoint);
  return owner != NULL ? owner->server : NULL;
}

static flowie_execution_t *flowie_connection_execution(flowie_endpoint_connection_t *connection) {
  return connection != NULL && flowie_owner_lane_valid(connection->runtime_owner)
             ? connection->runtime_owner->execution
             : NULL;
}

static flowie_server *flowie_connection_server(flowie_endpoint_connection_t *connection) {
  return connection != NULL && flowie_owner_lane_valid(connection->runtime_owner)
             ? connection->runtime_owner->server
             : NULL;
}

static int flowie_reply_enqueue(flowie_endpoint_t *endpoint, flowie_reply_request_t *request);
static flowie_endpoint_connection_t *flowie_connection_find(flowie_endpoint_t *endpoint,
                                                            const flowie_protocol_route_t *route);
static void flowie_connection_close(flowie_endpoint_connection_t *connection, int status);
static int flowie_connection_reply_enqueue(flowie_endpoint_connection_t *connection,
                                           flowie_reply_request_t *request);
static int flowie_reply_wire_request_create(
    flowie_endpoint_t *endpoint, const flowie_protocol_route_t *route, flowie_mqtt_span_t packet,
    int subscriber_delivery, flowie_endpoint_session_t *delivery_session,
    uint16_t delivery_packet_id, uint64_t expiry_at_epoch_seconds, flowie_mqtt_version_t version,
    int close_after_send, flowie_reply_request_t **out);
static int flowie_reply_control_request_create(flowie_endpoint_t *endpoint,
                                               const flowie_protocol_route_t *route,
                                               const flowie_mqtt_control_packet_t *control,
                                               int close_after_send, int preserve_on_terminal_error,
                                               flowie_reply_request_t **out);
static int flowie_session_will_publish(flowie_endpoint_t *endpoint,
                                       flowie_endpoint_session_t *session);
static int flowie_will_message_dispatch(flowie_endpoint_t *endpoint, flowie_message_t *message);
static int flowie_connection_cluster_wait(flowie_endpoint_connection_t *connection);
static int
flowie_connection_cluster_submit_settlement(flowie_endpoint_connection_t *connection,
                                            const flowie_protocol_settlement_request_t *settlement);

static int flowie_allocate_endpoint_instance_id(uint64_t *out) {
  uint64_t current;
  if (!out) return SALTS_EINVAL;
  current = atomic_load_explicit(&flowie_next_endpoint_instance_id, memory_order_relaxed);
  for (;;) {
    if (current == UINT64_MAX) return SALTS_ERANGE;
    if (atomic_compare_exchange_weak_explicit(&flowie_next_endpoint_instance_id, &current,
                                              current + 1u, memory_order_relaxed,
                                              memory_order_relaxed)) {
      *out = current + 1u;
      return SALTS_OK;
    }
  }
}

static int flowie_private_coroutine_capacity(size_t max_connections, size_t *out) {
  if (!out || max_connections == 0u) return SALTS_EINVAL;
  if (max_connections > (SIZE_MAX - FLOWIE_PRIVATE_COROUTINE_AUXILIARY_HEADROOM) / 2u)
    return SALTS_ERANGE;
  /* Keep one bounded retired generation while socket close completion drains. */
  *out = max_connections * 2u + FLOWIE_PRIVATE_COROUTINE_AUXILIARY_HEADROOM;
  return SALTS_OK;
}

static size_t flowie_next_power_of_two(size_t value) {
  size_t result = 1u;
  while (result < value && result <= SIZE_MAX / 2u)
    result *= 2u;
  return result < value ? 0u : result;
}

static native_io_backend_kind flowie_native_io_backend(void) {
#if defined(_WIN32)
  return NATIVE_IO_BACKEND_IOCP;
#elif defined(__linux__)
  return NATIVE_IO_BACKEND_EPOLL;
#else
  return NATIVE_IO_BACKEND_KQUEUE;
#endif
}

static size_t flowie_session_key_hash(const void *key, size_t key_size, void *ctx) {
  const vstr *client_id = (const vstr *)key;
  (void)key_size;
  (void)ctx;
  return hash_bytes(client_id->data, client_id->len, NULL);
}

static bool flowie_session_key_equal(const void *left, const void *right, size_t key_size,
                                     void *ctx) {
  const vstr *a = (const vstr *)left;
  const vstr *b = (const vstr *)right;
  (void)key_size;
  (void)ctx;
  return a->len == b->len && (a->len == 0u || memcmp(a->data, b->data, a->len) == 0);
}

static flowie_endpoint_session_t *flowie_session_find(flowie_endpoint_t *endpoint,
                                                      flowie_mqtt_span_t client_id) {
  vstr key = vstr_from_buf((const char *)client_id.data, client_id.size);
  flowie_endpoint_session_t *const *found;
  if (!endpoint || !endpoint->sessions_initialized) return NULL;
  found = (flowie_endpoint_session_t *const *)hash_map_get_const(&endpoint->session_index, &key);
  return found ? *found : NULL;
}

static int flowie_subscription_is_shared(flowie_mqtt_span_t filter) {
  static const uint8_t prefix[] = "$share/";
  return filter.size > sizeof(prefix) - 1u && memcmp(filter.data, prefix, sizeof(prefix) - 1u) == 0;
}

static void flowie_subscription_entry_destroy(flowie_subscription_entry_t *entry) {
  if (!entry) return;
  flowie_bitmap_index_destroy(entry->session_ids);
  hash_map_destroy(&entry->member_index);
  vec_destroy(&entry->members);
  tstr_freep(&entry->filter);
  memset(entry, 0, sizeof(*entry));
}

static void flowie_subscription_entries_destroy(vec_t *entries) {
  if (!entries) return;
  for (size_t i = 0u; i < vec_size(entries); ++i) {
    flowie_subscription_entry_t *entry = (flowie_subscription_entry_t *)vec_at(entries, i);
    flowie_subscription_entry_destroy(entry);
  }
  vec_destroy(entries);
}

static flowie_subscription_entry_t *flowie_subscription_entry_lookup(vec_t *entries,
                                                                     hash_map_t *filter_index,
                                                                     flowie_mqtt_span_t filter,
                                                                     size_t *entry_index_out) {
  const vstr key = vstr_from_buf((const char *)filter.data, filter.size);
  const size_t *entry_index;
  flowie_subscription_entry_t *entry;
  if (entry_index_out) *entry_index_out = FLOWIE_TOPIC_INDEX_NO_ENTRY;
  if (!entries || !filter_index || !filter.data) return NULL;
  entry_index = (const size_t *)hash_map_get_const(filter_index, &key);
  if (!entry_index) return NULL;
  entry = (flowie_subscription_entry_t *)vec_at(entries, *entry_index);
  if (!entry || !entry->active || !entry->filter) return NULL;
  if (entry_index_out) *entry_index_out = *entry_index;
  return entry;
}

/** Rebuild the derived selector atomically; session owners remain the only subscription truth. */
static int flowie_subscription_index_rebuild(flowie_endpoint_t *endpoint) {
  vec_t staged = {0};
  vec_t staged_free_slots = {0};
  hash_map_t staged_filter_index = {0};
  flowie_topic_index_t staged_topics;
  int rc;
  if (!endpoint || !endpoint->manage_sessions || !endpoint->subscription_index_initialized)
    return SALTS_EINVAL;
  rc = flowie_stl_error(vec_init_bytes(&staged, sizeof(flowie_subscription_entry_t),
                                       _Alignof(flowie_subscription_entry_t), SIZE_MAX));
  if (rc != SALTS_OK) return rc;
  rc = flowie_stl_error(
      vec_init_bytes(&staged_free_slots, sizeof(size_t), _Alignof(size_t), SIZE_MAX));
  if (rc != SALTS_OK) {
    vec_destroy(&staged);
    return rc;
  }
  rc = flowie_stl_error(hash_map_init_bytes(
      &staged_filter_index, sizeof(vstr), _Alignof(vstr), sizeof(size_t), _Alignof(size_t),
      SIZE_MAX, flowie_session_key_hash, flowie_session_key_equal, NULL));
  if (rc != SALTS_OK) {
    vec_destroy(&staged_free_slots);
    vec_destroy(&staged);
    return rc;
  }
  rc = flowie_topic_index_init(&staged_topics);
  if (rc != SALTS_OK) {
    hash_map_destroy(&staged_filter_index);
    vec_destroy(&staged_free_slots);
    vec_destroy(&staged);
    return rc;
  }
  for (size_t session_index = 0u; session_index < vec_size(&endpoint->sessions); ++session_index) {
    flowie_endpoint_session_t *const *slot =
        (flowie_endpoint_session_t *const *)vec_at_const(&endpoint->sessions, session_index);
    flowie_session_snapshot_t snapshot = FLOWIE_SESSION_SNAPSHOT_INIT;
    if (!slot || !*slot) {
      rc = SALTS_EPROTO;
      goto fail;
    }
    rc = flowie_session_owner_snapshot((*slot)->owner, &snapshot);
    if (rc != SALTS_OK) goto fail;
    for (size_t subscription_index = 0u; subscription_index < snapshot.subscription_count;
         ++subscription_index) {
      flowie_session_subscription_t subscription = FLOWIE_SESSION_SUBSCRIPTION_INIT;
      flowie_subscription_member_t member;
      flowie_subscription_entry_t *entry;
      rc = flowie_session_owner_subscription_at((*slot)->owner, subscription_index, &subscription);
      if (rc != SALTS_OK) goto fail;
      entry = flowie_subscription_entry_lookup(&staged, &staged_filter_index, subscription.filter,
                                               NULL);
      if (!entry) {
        flowie_subscription_entry_t created;
        size_t created_index;
        vstr created_key;
        memset(&created, 0, sizeof(created));
        created.filter = tstr_new_len(subscription.filter.data, subscription.filter.size);
        if (!created.filter) {
          rc = SALTS_ENOMEM;
          goto fail;
        }
        rc = flowie_stl_error(vec_init_bytes(&created.members, sizeof(flowie_subscription_member_t),
                                             _Alignof(flowie_subscription_member_t), SIZE_MAX));
        if (rc != SALTS_OK) {
          tstr_free(created.filter);
          goto fail;
        }
        rc = flowie_stl_error(hash_map_init_bytes(
            &created.member_index, sizeof(uint64_t), _Alignof(uint64_t), sizeof(size_t),
            _Alignof(size_t), SIZE_MAX, hash_bytes, hash_key_equal, NULL));
        if (rc != SALTS_OK) {
          vec_destroy(&created.members);
          tstr_free(created.filter);
          goto fail;
        }
        rc = flowie_bitmap_index_create(endpoint->max_sessions, &created.session_ids);
        if (rc != SALTS_OK) {
          hash_map_destroy(&created.member_index);
          vec_destroy(&created.members);
          tstr_free(created.filter);
          goto fail;
        }
        created.shared = (uint8_t)flowie_subscription_is_shared(subscription.filter);
        created.active = 1u;
        rc = flowie_pattern_selector_init(&created.selector);
        if (rc != SALTS_OK) {
          flowie_subscription_entry_destroy(&created);
          goto fail;
        }
        {
          flowie_subscription_entry_t *old_entry = flowie_subscription_entry_lookup(
              &endpoint->subscription_index, &endpoint->subscription_filter_index,
              subscription.filter, NULL);
          if (old_entry) {
            const uint_fast64_t cursor =
                atomic_load_explicit(&old_entry->selector.cursor, memory_order_relaxed);
            atomic_store_explicit(&created.selector.cursor, cursor, memory_order_relaxed);
          }
        }
        rc = flowie_stl_error(vec_push(&staged, &created));
        if (rc != SALTS_OK) {
          flowie_bitmap_index_destroy(created.session_ids);
          hash_map_destroy(&created.member_index);
          vec_destroy(&created.members);
          tstr_free(created.filter);
          goto fail;
        }
        created_index = vec_size(&staged) - 1u;
        entry = (flowie_subscription_entry_t *)vec_at(&staged, created_index);
        if (!entry) {
          rc = SALTS_EPROTO;
          goto fail;
        }
        created_key = tstr_to_v(entry->filter);
        rc = flowie_stl_error(hash_map_put(&staged_filter_index, &created_key, &created_index));
        if (rc != SALTS_OK) goto fail;
      }
      memset(&member, 0, sizeof(member));
      member.session = *slot;
      member.session_id = snapshot.session_id;
      member.qos = subscription.qos;
      member.no_local = subscription.no_local;
      member.retain_as_published = subscription.retain_as_published;
      member.subscription_identifier = subscription.subscription_identifier;
      rc = flowie_stl_error(vec_push(&entry->members, &member));
      if (rc != SALTS_OK) goto fail;
      {
        size_t member_index = vec_size(&entry->members) - 1u;
        rc =
            flowie_stl_error(hash_map_put(&entry->member_index, &member.session_id, &member_index));
        if (rc != SALTS_OK) {
          (void)flowie_stl_error(vec_resize(&entry->members, member_index));
          goto fail;
        }
      }
      rc = flowie_bitmap_index_add(entry->session_ids, member.session_id);
      if (rc != SALTS_OK) goto fail;
    }
  }
  for (size_t entry_index = 0u; entry_index < vec_size(&staged); ++entry_index) {
    flowie_subscription_entry_t *entry =
        (flowie_subscription_entry_t *)vec_at(&staged, entry_index);
    flowie_mqtt_span_t filter;
    if (!entry || !entry->filter) {
      rc = SALTS_EPROTO;
      goto fail;
    }
    filter.data = (const uint8_t *)entry->filter;
    filter.size = tstr_len(entry->filter);
    rc =
        flowie_topic_index_insert_bound(&staged_topics, filter, entry_index, &entry->topic_binding);
    if (rc != SALTS_OK) goto fail;
  }
  flowie_topic_index_destroy(&endpoint->subscription_topics);
  hash_map_destroy(&endpoint->subscription_filter_index);
  vec_destroy(&endpoint->subscription_free_slots);
  flowie_subscription_entries_destroy(&endpoint->subscription_index);
  endpoint->subscription_topics = staged_topics;
  endpoint->subscription_filter_index = staged_filter_index;
  endpoint->subscription_free_slots = staged_free_slots;
  endpoint->subscription_index = staged;
  endpoint->subscription_index_initialized = 1;
  endpoint->subscription_index_valid = 1;
  return SALTS_OK;

fail:
  flowie_topic_index_destroy(&staged_topics);
  hash_map_destroy(&staged_filter_index);
  vec_destroy(&staged_free_slots);
  flowie_subscription_entries_destroy(&staged);
  endpoint->subscription_index_valid = 0;
  return rc;
}

static int flowie_subscription_member_add(flowie_subscription_entry_t *entry,
                                          flowie_endpoint_session_t *session, uint64_t session_id,
                                          const flowie_session_subscription_t *subscription) {
  flowie_subscription_member_t member;
  size_t member_index;
  int rc;
  if (!entry || !entry->active || !session || !subscription) return SALTS_EINVAL;
  memset(&member, 0, sizeof(member));
  member.session = session;
  member.session_id = session_id;
  member.qos = subscription->qos;
  member.no_local = subscription->no_local;
  member.retain_as_published = subscription->retain_as_published;
  member.subscription_identifier = subscription->subscription_identifier;
  rc = flowie_stl_error(vec_push(&entry->members, &member));
  if (rc != SALTS_OK) return rc;
  member_index = vec_size(&entry->members) - 1u;
  rc = flowie_stl_error(hash_map_put(&entry->member_index, &session_id, &member_index));
  if (rc != SALTS_OK) {
    (void)flowie_stl_error(vec_resize(&entry->members, member_index));
    return rc;
  }
  rc = flowie_bitmap_index_add(entry->session_ids, session_id);
  if (rc == SALTS_OK) return SALTS_OK;
  (void)flowie_stl_error(hash_map_remove(&entry->member_index, &session_id, NULL));
  (void)flowie_stl_error(vec_resize(&entry->members, member_index));
  return rc;
}

static int flowie_subscription_entry_init(flowie_subscription_entry_t *entry,
                                          flowie_mqtt_span_t filter, size_t max_members) {
  int rc;
  if (!entry || !filter.data || filter.size == 0u) return SALTS_EINVAL;
  memset(entry, 0, sizeof(*entry));
  entry->filter = tstr_new_len(filter.data, filter.size);
  if (!entry->filter) return SALTS_ENOMEM;
  rc = flowie_stl_error(vec_init_bytes(&entry->members, sizeof(flowie_subscription_member_t),
                                       _Alignof(flowie_subscription_member_t), SIZE_MAX));
  if (rc != SALTS_OK) goto fail;
  rc = flowie_stl_error(hash_map_init_bytes(&entry->member_index, sizeof(uint64_t),
                                            _Alignof(uint64_t), sizeof(size_t), _Alignof(size_t),
                                            SIZE_MAX, hash_bytes, hash_key_equal, NULL));
  if (rc != SALTS_OK) goto fail;
  rc = flowie_bitmap_index_create(max_members, &entry->session_ids);
  if (rc != SALTS_OK) goto fail;
  rc = flowie_pattern_selector_init(&entry->selector);
  if (rc != SALTS_OK) goto fail;
  entry->shared = (uint8_t)flowie_subscription_is_shared(filter);
  entry->active = 1u;
  return SALTS_OK;

fail:
  flowie_subscription_entry_destroy(entry);
  return rc;
}

static int flowie_subscription_member_upsert(flowie_endpoint_t *endpoint,
                                             flowie_endpoint_session_t *session,
                                             const flowie_session_subscription_t *subscription) {
  flowie_session_snapshot_t snapshot = FLOWIE_SESSION_SNAPSHOT_INIT;
  flowie_subscription_entry_t *entry;
  size_t entry_index = FLOWIE_TOPIC_INDEX_NO_ENTRY;
  size_t *member_index;
  int rc;
  if (!endpoint || !session || !subscription) return SALTS_EINVAL;
  if (!endpoint->subscription_index_valid) return SALTS_OK;
  rc = flowie_session_owner_snapshot(session->owner, &snapshot);
  if (rc != SALTS_OK) return rc;
  entry = flowie_subscription_entry_lookup(&endpoint->subscription_index,
                                           &endpoint->subscription_filter_index,
                                           subscription->filter, &entry_index);
  if (entry) {
    member_index = (size_t *)hash_map_get(&entry->member_index, &snapshot.session_id);
    if (member_index) {
      flowie_subscription_member_t *member =
          (flowie_subscription_member_t *)vec_at(&entry->members, *member_index);
      if (!member || member->session_id != snapshot.session_id) return SALTS_EPROTO;
      member->session = session;
      member->qos = subscription->qos;
      member->no_local = subscription->no_local;
      member->retain_as_published = subscription->retain_as_published;
      member->subscription_identifier = subscription->subscription_identifier;
      return SALTS_OK;
    }
    return flowie_subscription_member_add(entry, session, snapshot.session_id, subscription);
  }
  {
    flowie_subscription_entry_t created;
    flowie_subscription_entry_t *stored;
    vstr key;
    size_t free_count = vec_size(&endpoint->subscription_free_slots);
    int reused = free_count != 0u;
    rc = flowie_subscription_entry_init(&created, subscription->filter, endpoint->max_sessions);
    if (rc != SALTS_OK) return rc;
    rc = flowie_subscription_member_add(&created, session, snapshot.session_id, subscription);
    if (rc != SALTS_OK) {
      flowie_subscription_entry_destroy(&created);
      return rc;
    }
    if (reused) {
      const size_t *free_slot =
          (const size_t *)vec_at_const(&endpoint->subscription_free_slots, free_count - 1u);
      if (!free_slot) {
        flowie_subscription_entry_destroy(&created);
        return SALTS_EPROTO;
      }
      entry_index = *free_slot;
      stored = (flowie_subscription_entry_t *)vec_at(&endpoint->subscription_index, entry_index);
      if (!stored || stored->active) {
        flowie_subscription_entry_destroy(&created);
        return SALTS_EPROTO;
      }
      *stored = created;
      memset(&created, 0, sizeof(created));
      rc = flowie_stl_error(vec_pop(&endpoint->subscription_free_slots, NULL));
      if (rc != SALTS_OK) return rc;
    } else {
      rc = flowie_stl_error(vec_push(&endpoint->subscription_index, &created));
      if (rc != SALTS_OK) {
        flowie_subscription_entry_destroy(&created);
        return rc;
      }
      entry_index = vec_size(&endpoint->subscription_index) - 1u;
      stored = (flowie_subscription_entry_t *)vec_at(&endpoint->subscription_index, entry_index);
      memset(&created, 0, sizeof(created));
    }
    if (!stored) return SALTS_EPROTO;
    rc = flowie_topic_index_insert_bound(&endpoint->subscription_topics, subscription->filter,
                                         entry_index, &stored->topic_binding);
    if (rc != SALTS_OK) goto rollback_slot;
    key = tstr_to_v(stored->filter);
    rc = flowie_stl_error(hash_map_put(&endpoint->subscription_filter_index, &key, &entry_index));
    if (rc != SALTS_OK) {
      size_t moved = FLOWIE_TOPIC_INDEX_NO_ENTRY;
      size_t removed_position = stored->topic_binding.position;
      int remove_rc = flowie_topic_index_remove(&endpoint->subscription_topics,
                                                &stored->topic_binding, entry_index, &moved);
      if (remove_rc == SALTS_OK && moved != FLOWIE_TOPIC_INDEX_NO_ENTRY) {
        flowie_subscription_entry_t *moved_entry =
            (flowie_subscription_entry_t *)vec_at(&endpoint->subscription_index, moved);
        if (moved_entry) moved_entry->topic_binding.position = removed_position;
      }
      goto rollback_slot;
    }
    return SALTS_OK;

  rollback_slot:
    flowie_subscription_entry_destroy(stored);
    if (reused) {
      int restore_rc = flowie_stl_error(vec_push(&endpoint->subscription_free_slots, &entry_index));
      if (restore_rc != SALTS_OK) return restore_rc;
    } else {
      (void)flowie_stl_error(vec_resize(&endpoint->subscription_index, entry_index));
    }
    return rc;
  }
}

static int flowie_subscription_member_remove(flowie_endpoint_t *endpoint,
                                             flowie_endpoint_session_t *session,
                                             flowie_mqtt_span_t filter) {
  flowie_session_snapshot_t snapshot = FLOWIE_SESSION_SNAPSHOT_INIT;
  flowie_subscription_entry_t *entry;
  size_t entry_index = FLOWIE_TOPIC_INDEX_NO_ENTRY;
  size_t *member_index;
  size_t member_position;
  int rc;
  if (!endpoint || !session || !filter.data) return SALTS_EINVAL;
  if (!endpoint->subscription_index_valid) return SALTS_OK;
  rc = flowie_session_owner_snapshot(session->owner, &snapshot);
  if (rc != SALTS_OK) return rc;
  entry = flowie_subscription_entry_lookup(
      &endpoint->subscription_index, &endpoint->subscription_filter_index, filter, &entry_index);
  if (!entry) return SALTS_OK;
  member_index = (size_t *)hash_map_get(&entry->member_index, &snapshot.session_id);
  if (!member_index) return SALTS_OK;
  member_position = *member_index;
  if (vec_size(&entry->members) > 1u) {
    rc = flowie_stl_error(hash_map_remove(&entry->member_index, &snapshot.session_id, NULL));
    if (rc != SALTS_OK) return SALTS_EPROTO;
    rc = flowie_stl_error(vec_swap_remove(&entry->members, member_position, NULL));
    if (rc != SALTS_OK) return rc;
    if (member_position < vec_size(&entry->members)) {
      flowie_subscription_member_t *moved_member =
          (flowie_subscription_member_t *)vec_at(&entry->members, member_position);
      size_t *moved_index;
      if (!moved_member) return SALTS_EPROTO;
      moved_index = (size_t *)hash_map_get(&entry->member_index, &moved_member->session_id);
      if (!moved_index) return SALTS_EPROTO;
      *moved_index = member_position;
    }
    (void)flowie_bitmap_index_remove(entry->session_ids, snapshot.session_id);
    return SALTS_OK;
  }
  rc = flowie_stl_error(vec_push(&endpoint->subscription_free_slots, &entry_index));
  if (rc != SALTS_OK) return rc;
  {
    size_t moved_entry = FLOWIE_TOPIC_INDEX_NO_ENTRY;
    size_t removed_position = entry->topic_binding.position;
    vstr key = tstr_to_v(entry->filter);
    rc = flowie_topic_index_remove(&endpoint->subscription_topics, &entry->topic_binding,
                                   entry_index, &moved_entry);
    if (rc != SALTS_OK) return rc;
    if (moved_entry != FLOWIE_TOPIC_INDEX_NO_ENTRY) {
      flowie_subscription_entry_t *moved =
          (flowie_subscription_entry_t *)vec_at(&endpoint->subscription_index, moved_entry);
      if (!moved || !moved->active) return SALTS_EPROTO;
      moved->topic_binding.position = removed_position;
    }
    rc = flowie_stl_error(hash_map_remove(&endpoint->subscription_filter_index, &key, NULL));
    if (rc != SALTS_OK) return SALTS_EPROTO;
  }
  flowie_subscription_entry_destroy(entry);
  return SALTS_OK;
}

static int flowie_subscription_session_remove(flowie_endpoint_t *endpoint,
                                              flowie_endpoint_session_t *session) {
  flowie_session_snapshot_t snapshot = FLOWIE_SESSION_SNAPSHOT_INIT;
  int rc;
  if (!endpoint || !session) return SALTS_EINVAL;
  if (!endpoint->subscription_index_valid) return SALTS_OK;
  rc = flowie_session_owner_snapshot(session->owner, &snapshot);
  if (rc != SALTS_OK) return rc;
  for (size_t i = 0u; i < vec_size(&endpoint->subscription_index); ++i) {
    flowie_subscription_entry_t *entry =
        (flowie_subscription_entry_t *)vec_at(&endpoint->subscription_index, i);
    flowie_mqtt_span_t filter;
    if (!entry || !entry->active || !hash_map_contains(&entry->member_index, &snapshot.session_id))
      continue;
    filter.data = (const uint8_t *)entry->filter;
    filter.size = tstr_len(entry->filter);
    rc = flowie_subscription_member_remove(endpoint, session, filter);
    if (rc != SALTS_OK) return rc;
  }
  return SALTS_OK;
}

static void flowie_session_destroy(flowie_endpoint_session_t *session) {
  if (!session) return;
  if (session->replaced_will) {
    flowie_message_cleanup(session->replaced_will);
    free(session->replaced_will);
  }
  tstr_freep(&session->security_resource);
  tstr_freep(&session->client_id_owned);
  flowie_session_owner_destroy(session->owner);
  free(session);
}

static void flowie_session_remove_owned(flowie_endpoint_t *endpoint,
                                        flowie_endpoint_session_t *session) {
  size_t count;
  if (!endpoint || !session || !endpoint->sessions_initialized) return;
  if (flowie_subscription_session_remove(endpoint, session) != SALTS_OK)
    endpoint->subscription_index_valid = 0;
  (void)flowie_stl_error(hash_map_remove(&endpoint->session_index, &session->client_id, NULL));
  count = vec_size(&endpoint->sessions);
  for (size_t i = 0u; i < count; ++i) {
    flowie_endpoint_session_t **slot = (flowie_endpoint_session_t **)vec_at(&endpoint->sessions, i);
    if (!slot || *slot != session) continue;
    if (i + 1u < count) {
      flowie_endpoint_session_t *const *last =
          (flowie_endpoint_session_t *const *)vec_at_const(&endpoint->sessions, count - 1u);
      *slot = last ? *last : NULL;
    }
    (void)flowie_stl_error(vec_resize(&endpoint->sessions, count - 1u));
    break;
  }
  atomic_store_explicit(&endpoint->sessions_current, vec_size(&endpoint->sessions),
                        memory_order_release);
  flowie_session_destroy(session);
}

static void flowie_session_remove(flowie_endpoint_t *endpoint, flowie_endpoint_session_t *session) {
  flowie_session_remove_owned(endpoint, session);
}

static uint64_t flowie_security_now_epoch_seconds(void) {
  time_t now = time(NULL);
  return now < 0 ? 0u : (uint64_t)now;
}

static void flowie_retained_messages_destroy(flowie_endpoint_t *endpoint) {
  if (!endpoint || !endpoint->retained_initialized) return;
  for (size_t i = 0u; i < vec_size(&endpoint->retained_messages); ++i) {
    flowie_retained_message_t *message =
        (flowie_retained_message_t *)vec_at(&endpoint->retained_messages, i);
    if (!message) continue;
    tstr_freep(&message->topic);
    tstr_freep(&message->packet);
  }
  hash_map_destroy(&endpoint->retained_index);
  vec_destroy(&endpoint->retained_messages);
  atomic_store_explicit(&endpoint->retained_current, 0u, memory_order_release);
  endpoint->retained_initialized = 0;
}

static flowie_retained_message_t *flowie_retained_message_find(flowie_endpoint_t *endpoint,
                                                               flowie_mqtt_span_t topic,
                                                               size_t *index_out) {
  vstr key;
  size_t *index;
  if (!endpoint || !endpoint->retained_initialized || !topic.data || topic.size == 0u) return NULL;
  key.data = (const char *)topic.data;
  key.len = topic.size;
  index = (size_t *)hash_map_get(&endpoint->retained_index, &key);
  if (!index) return NULL;
  if (index_out) *index_out = *index;
  return (flowie_retained_message_t *)vec_at(&endpoint->retained_messages, *index);
}

static int flowie_retained_message_remove_memory(flowie_endpoint_t *endpoint,
                                                 flowie_mqtt_span_t topic) {
  flowie_retained_message_t removed;
  flowie_retained_message_t *moved;
  size_t index;
  size_t count;
  vstr key;
  int rc;
  if (!endpoint || !endpoint->retained_initialized) return SALTS_EINVAL;
  if (!flowie_retained_message_find(endpoint, topic, &index)) return SALTS_OK;
  key.data = (const char *)topic.data;
  key.len = topic.size;
  rc = flowie_stl_error(hash_map_remove(&endpoint->retained_index, &key, NULL));
  if (rc != SALTS_OK) return rc;
  count = vec_size(&endpoint->retained_messages);
  memset(&removed, 0, sizeof(removed));
  rc = flowie_stl_error(vec_swap_remove(&endpoint->retained_messages, index, &removed));
  if (rc != SALTS_OK) return rc;
  atomic_store_explicit(&endpoint->retained_current, vec_size(&endpoint->retained_messages),
                        memory_order_release);
  tstr_freep(&removed.topic);
  tstr_freep(&removed.packet);
  if (index + 1u >= count) return SALTS_OK;
  moved = (flowie_retained_message_t *)vec_at(&endpoint->retained_messages, index);
  if (!moved || !moved->topic) return SALTS_EPROTO;
  key = tstr_to_v(moved->topic);
  {
    size_t *moved_index = (size_t *)hash_map_get(&endpoint->retained_index, &key);
    if (!moved_index) return SALTS_EPROTO;
    *moved_index = index;
  }
  return SALTS_OK;
}

static int flowie_publish_expiry_at(const flowie_mqtt_publish_view_t *publish,
                                    uint64_t *expiry_at_epoch_seconds) {
  flowie_mqtt_property_iterator_t iterator = FLOWIE_MQTT_PROPERTY_ITERATOR_INIT;
  flowie_mqtt_property_view_t property = FLOWIE_MQTT_PROPERTY_VIEW_INIT;
  int rc;
  if (!publish || !expiry_at_epoch_seconds) return SALTS_EINVAL;
  *expiry_at_epoch_seconds = 0u;
  if (publish->properties.values.size == 0u) return SALTS_OK;
  rc = flowie_mqtt_property_iterator_init(&publish->properties, &iterator);
  if (rc != FLOWIE_MQTT_PARSE_OK) return SALTS_EPROTO;
  while ((rc = flowie_mqtt_property_iterator_next(&iterator, &property)) == FLOWIE_MQTT_PARSE_OK) {
    if (property.identifier == FLOWIE_MQTT_PROPERTY_MESSAGE_EXPIRY_INTERVAL) {
      uint64_t now = flowie_security_now_epoch_seconds();
      if (now == 0u) return SALTS_EIO;
      *expiry_at_epoch_seconds =
          now > UINT64_MAX - property.integer ? UINT64_MAX : now + property.integer;
    }
  }
  return rc == FLOWIE_MQTT_PARSE_NEED_MORE ? SALTS_OK : SALTS_EPROTO;
}

static int flowie_retained_store_put(flowie_endpoint_t *endpoint,
                                     const flowie_retained_message_t *retained,
                                     uint64_t expected_revision);
static int flowie_retained_store_delete(flowie_endpoint_t *endpoint,
                                        const flowie_retained_message_t *retained);

static int flowie_retained_message_remove(flowie_endpoint_t *endpoint, flowie_mqtt_span_t topic) {
  flowie_retained_message_t *existing;
  int rc;
  if (!endpoint) return SALTS_EINVAL;
  existing = flowie_retained_message_find(endpoint, topic, NULL);
  if (!existing) return SALTS_OK;
  rc = flowie_retained_store_delete(endpoint, existing);
  if (rc != SALTS_OK) return rc;
  return flowie_retained_message_remove_memory(endpoint, topic);
}

static int flowie_retained_message_apply(flowie_endpoint_t *endpoint, uint64_t publisher_session_id,
                                         const flowie_mqtt_packet_view_t *packet,
                                         const flowie_mqtt_publish_view_t *publish) {
  flowie_retained_message_t *existing;
  flowie_retained_message_t added;
  flowie_retained_message_t staged;
  tstr replacement;
  uint64_t expiry_at = 0u;
  size_t index;
  vstr key;
  int rc;
  if (!endpoint || publisher_session_id == 0u || !packet || !publish || !publish->retain)
    return SALTS_EINVAL;
  if (publish->payload.size == 0u) return flowie_retained_message_remove(endpoint, publish->topic);
  rc = flowie_publish_expiry_at(publish, &expiry_at);
  if (rc != SALTS_OK) return rc;
  replacement = tstr_new_len(packet->packet.data, packet->packet.size);
  if (!replacement) return SALTS_ENOMEM;
  existing = flowie_retained_message_find(endpoint, publish->topic, &index);
  if (existing) {
    staged = *existing;
    staged.packet = replacement;
    staged.version = packet->version;
    staged.publisher_session_id = publisher_session_id;
    staged.expiry_at_epoch_seconds = expiry_at;
    if (endpoint->persistence_enabled) {
      if (existing->revision == 0u || existing->revision >= (uint64_t)INT64_MAX) {
        tstr_free(replacement);
        return SALTS_ERANGE;
      }
      staged.revision = existing->revision + 1u;
    }
    rc = flowie_retained_store_put(endpoint, &staged, existing->revision);
    if (rc != SALTS_OK) {
      tstr_free(replacement);
      return rc;
    }
    tstr_freep(&existing->packet);
    existing->packet = staged.packet;
    existing->version = staged.version;
    existing->publisher_session_id = staged.publisher_session_id;
    existing->expiry_at_epoch_seconds = staged.expiry_at_epoch_seconds;
    existing->revision = staged.revision;
    return SALTS_OK;
  }
  if (vec_size(&endpoint->retained_messages) >= endpoint->max_retained_messages) {
    tstr_free(replacement);
    return SALTS_ENOSPC;
  }
  memset(&added, 0, sizeof(added));
  added.topic = tstr_new_len(publish->topic.data, publish->topic.size);
  added.packet = replacement;
  added.version = packet->version;
  added.expiry_at_epoch_seconds = expiry_at;
  added.revision = endpoint->persistence_enabled ? 1u : 0u;
  if (!added.topic) {
    tstr_free(added.packet);
    return SALTS_ENOMEM;
  }
  added.publisher_session_id = publisher_session_id;
  rc = flowie_stl_error(vec_push(&endpoint->retained_messages, &added));
  if (rc != SALTS_OK) goto fail;
  index = vec_size(&endpoint->retained_messages) - 1u;
  key = tstr_to_v(added.topic);
  rc = flowie_stl_error(hash_map_put(&endpoint->retained_index, &key, &index));
  if (rc == SALTS_OK) {
    flowie_retained_message_t *inserted =
        (flowie_retained_message_t *)vec_at(&endpoint->retained_messages, index);
    rc = inserted ? flowie_retained_store_put(endpoint, inserted, 0u) : SALTS_EPROTO;
    if (rc != SALTS_OK) {
      (void)flowie_retained_message_remove_memory(endpoint, publish->topic);
      return rc;
    }
    atomic_store_explicit(&endpoint->retained_current, vec_size(&endpoint->retained_messages),
                          memory_order_release);
    return SALTS_OK;
  }
  (void)flowie_stl_error(vec_resize(&endpoint->retained_messages, index));
fail:
  tstr_freep(&added.topic);
  tstr_freep(&added.packet);
  return rc;
}

static int flowie_security_principal_same_owner(const flowie_security_principal_t *left,
                                                const flowie_security_principal_t *right) {
  return left && right && strcmp(left->principal_id, right->principal_id) == 0 &&
         strcmp(left->principal_type, right->principal_type) == 0 &&
         strcmp(left->domain_id, right->domain_id) == 0;
}

static int flowie_retained_store_put(flowie_endpoint_t *endpoint,
                                     const flowie_retained_message_t *retained,
                                     uint64_t expected_revision) {
  flowie_protocol_retained_row_t row = FLOWIE_PROTOCOL_RETAINED_ROW_INIT;
  flowie_mqtt_parse_options_t options = FLOWIE_MQTT_PARSE_OPTIONS_INIT;
  flowie_mqtt_packet_view_t packet = FLOWIE_MQTT_PACKET_VIEW_INIT;
  flowie_mqtt_publish_view_t publish = FLOWIE_MQTT_PUBLISH_VIEW_INIT;
  size_t consumed = 0u;
  int rc;
  if (!endpoint || !retained || !retained->topic || !retained->packet) return SALTS_EINVAL;
  if (!endpoint->persistence_enabled) return SALTS_OK;
  if (!endpoint->protocol_repository || retained->revision <= expected_revision)
    return SALTS_EPROTO;
  options.version = retained->version;
  options.max_packet_size = tstr_len(retained->packet);
  rc = flowie_mqtt_packet_parse((const uint8_t *)retained->packet, tstr_len(retained->packet),
                                &options, &packet, &consumed, NULL);
  if (rc != FLOWIE_MQTT_PARSE_OK || consumed != tstr_len(retained->packet) ||
      flowie_mqtt_publish_parse(&packet, &publish) != FLOWIE_MQTT_PARSE_OK || !publish.retain)
    return SALTS_EPROTO;
  row.topic = (flowie_mqtt_span_t){(const uint8_t *)retained->topic, tstr_len(retained->topic)};
  row.expected_revision = expected_revision;
  row.revision = retained->revision;
  row.publisher_session_id = retained->publisher_session_id;
  row.expiry_at_epoch_seconds = retained->expiry_at_epoch_seconds;
  row.mqtt_version = retained->version;
  row.qos = publish.qos;
  row.properties = publish.properties.values;
  row.payload = publish.payload;
  return flowie_protocol_repository_retained_save(endpoint->protocol_repository, &row);
}

static int flowie_retained_store_delete(flowie_endpoint_t *endpoint,
                                        const flowie_retained_message_t *retained) {
  flowie_mqtt_span_t topic;
  if (!endpoint || !retained || !retained->topic) return SALTS_EINVAL;
  if (!endpoint->persistence_enabled) return SALTS_OK;
  if (!endpoint->protocol_repository || retained->revision == 0u) return SALTS_EPROTO;
  topic = (flowie_mqtt_span_t){(const uint8_t *)retained->topic, tstr_len(retained->topic)};
  return flowie_protocol_repository_retained_delete(endpoint->protocol_repository, topic,
                                                    retained->revision);
}

static int flowie_session_record_put(flowie_endpoint_t *endpoint,
                                     const flowie_session_owner_t *current,
                                     const flowie_session_owner_t *staged,
                                     const flowie_security_principal_t *principal,
                                     uint64_t expiry_at_epoch_seconds,
                                     uint64_t will_at_epoch_seconds,
                                     const flowie_replaced_will_row_t *replaced_will) {
  flowie_session_snapshot_t before = FLOWIE_SESSION_SNAPSHOT_INIT;
  flowie_protocol_session_row_t row = FLOWIE_PROTOCOL_SESSION_ROW_INIT;
  int rc;
  if (!endpoint || !staged) return SALTS_EINVAL;
  if (!endpoint->persistence_enabled) return SALTS_OK;
  if (!endpoint->protocol_repository) return SALTS_EINVAL;
  if (current) {
    rc = flowie_session_owner_snapshot(current, &before);
    if (rc != SALTS_OK) return rc;
  }
  rc = flowie_session_owner_repository_snapshot(staged, &row);
  if (rc != SALTS_OK) return rc;
  row.expected_revision = before.resource_generation;
  row.expiry_at_epoch_seconds = expiry_at_epoch_seconds;
  row.will_at_epoch_seconds = will_at_epoch_seconds;
  row.has_principal = endpoint->security_enabled;
  if (row.has_principal) row.principal = *principal;
  rc = replaced_will ? flowie_protocol_repository_replace_session(endpoint->protocol_repository,
                                                                  &row, replaced_will)
                     : flowie_protocol_repository_session_save(endpoint->protocol_repository, &row);
  flowie_session_owner_repository_snapshot_cleanup(&row);
  return rc;
}

static int flowie_session_record_delete(flowie_endpoint_t *endpoint,
                                        const flowie_endpoint_session_t *session) {
  flowie_session_snapshot_t snapshot = FLOWIE_SESSION_SNAPSHOT_INIT;
  int rc;
  if (!endpoint || !session) return SALTS_EINVAL;
  if (!endpoint->persistence_enabled) return SALTS_OK;
  rc = flowie_session_owner_snapshot(session->owner, &snapshot);
  if (rc != SALTS_OK || snapshot.resource_generation == 0u) return rc;
  return flowie_protocol_repository_session_delete(
      endpoint->protocol_repository,
      (flowie_mqtt_span_t){(const uint8_t *)session->client_id.data, session->client_id.len},
      snapshot.resource_generation);
}

static int flowie_session_commit_staged_with_will(
    flowie_endpoint_t *endpoint, flowie_endpoint_session_t *session, flowie_session_owner_t *staged,
    const flowie_security_principal_t *principal, uint64_t expiry_at_epoch_seconds,
    uint64_t will_at_epoch_seconds, const flowie_replaced_will_row_t *replaced_will) {
  flowie_session_owner_t *previous;
  int rc;
  if (!endpoint || !session || !staged) return SALTS_EINVAL;
  rc = flowie_session_record_put(endpoint, session->owner, staged,
                                 principal ? principal : &session->principal,
                                 expiry_at_epoch_seconds, will_at_epoch_seconds, replaced_will);
  if (rc != SALTS_OK) return rc;
  previous = session->owner;
  session->owner = staged;
  if (principal) session->principal = *principal;
  session->expiry_at_epoch_seconds = expiry_at_epoch_seconds;
  session->will_at_epoch_seconds = will_at_epoch_seconds;
  flowie_session_owner_destroy(previous);
  return SALTS_OK;
}

static int flowie_session_commit_staged(flowie_endpoint_t *endpoint,
                                        flowie_endpoint_session_t *session,
                                        flowie_session_owner_t *staged,
                                        const flowie_security_principal_t *principal,
                                        uint64_t expiry_at_epoch_seconds,
                                        uint64_t will_at_epoch_seconds) {
  return flowie_session_commit_staged_with_will(
      endpoint, session, staged, principal, expiry_at_epoch_seconds, will_at_epoch_seconds, NULL);
}

static int flowie_security_authorize(flowie_endpoint_t *endpoint,
                                     const flowie_security_principal_t *principal, uint32_t action,
                                     flowie_security_resource_type_t resource_type,
                                     const char *resource, const void *protocol_context) {
  flowie_security_request_t request = FLOWIE_SECURITY_REQUEST_INIT;
  flowie_security_decision_t decision = FLOWIE_SECURITY_DECISION_INIT;
  uint64_t now;
  if (!endpoint || !endpoint->security_enabled) return SALTS_OK;
  if (!principal || !resource || !resource[0] || !endpoint->security_realm) return SALTS_EINVAL;
  now = flowie_security_now_epoch_seconds();
  if (principal->expires_at != 0u && now == 0u) return SALTS_EIO;
  request.principal = principal;
  request.domain_id = principal->domain_id;
  request.action = action;
  request.resource_type = resource_type;
  request.resource = resource;
  request.protocol_context = protocol_context;
  if (resource_type == FLOWIE_SECURITY_RESOURCE_MQTT_TOPIC && protocol_context) {
    const flowie_mqtt_security_context_t *mqtt =
        (const flowie_mqtt_security_context_t *)protocol_context;
    if (mqtt->size < sizeof(*mqtt)) return SALTS_EPROTO;
    request.username = mqtt->username.data;
    request.username_size = mqtt->username.size;
    request.client_id = mqtt->client_id.data;
    request.client_id_size = mqtt->client_id.size;
  }
  return flowie_security_realm_authorize(endpoint->security_realm, &request, now, &decision);
}

typedef struct flowie_transport_auth_context_s {
  char remote_address[FLOWIE_NET_PEER_TEXT_CAPACITY];
  char transport_peer_address[FLOWIE_NET_PEER_TEXT_CAPACITY];
  char peer_certificate_sha256[CNET_TLS_PEER_CERTIFICATE_SHA256_CAPACITY];
} flowie_transport_auth_context_t;

static int flowie_transport_auth_context_init(flowie_endpoint_connection_t *connection,
                                              flowie_transport_auth_context_t *context) {
  flowie_endpoint_t *endpoint;
  if (!connection || !context || !(endpoint = connection->endpoint)) return SALTS_EINVAL;
  memset(context, 0, sizeof(*context));
  if (connection->remote_address[0] != '\0') {
    (void)snprintf(context->remote_address, sizeof(context->remote_address), "%s",
                   connection->remote_address);
    (void)snprintf(context->transport_peer_address, sizeof(context->transport_peer_address), "%s",
                   connection->transport_peer_address);
  } else {
    return SALTS_EPROTO;
  }
  if (endpoint->tls_client_ca_file && endpoint->tls_client_ca_file[0] != '\0') {
    if (connection->peer_certificate_sha256[0] == '\0') {
      memset(context, 0, sizeof(*context));
      return SALTS_EPROTO;
    }
    (void)snprintf(context->peer_certificate_sha256, sizeof(context->peer_certificate_sha256), "%s",
                   connection->peer_certificate_sha256);
  }
  return SALTS_OK;
}

static void flowie_auth_request_set_transport(flowie_security_auth_request_t *request,
                                              const flowie_transport_auth_context_t *context) {
  if (!request || !context) return;
  request->remote_address = context->remote_address;
  request->peer_certificate_sha256 =
      context->peer_certificate_sha256[0] != '\0' ? context->peer_certificate_sha256 : NULL;
  request->transport_peer_address = context->transport_peer_address;
}

static void
flowie_enhanced_auth_request_set_transport(flowie_security_enhanced_auth_request_t *request,
                                           const flowie_transport_auth_context_t *context) {
  if (!request || !context) return;
  request->remote_address = context->remote_address;
  request->peer_certificate_sha256 =
      context->peer_certificate_sha256[0] != '\0' ? context->peer_certificate_sha256 : NULL;
  request->transport_peer_address = context->transport_peer_address;
}

static int flowie_security_authenticate_username(flowie_endpoint_connection_t *connection,
                                                 flowie_mqtt_version_t version,
                                                 flowie_mqtt_span_t username,
                                                 flowie_mqtt_span_t password,
                                                 flowie_security_principal_t *principal_out,
                                                 uint8_t *reason_code_out) {
  flowie_endpoint_t *endpoint;
  flowie_transport_auth_context_t transport_context;
  flowie_security_auth_request_t request = FLOWIE_SECURITY_AUTH_REQUEST_INIT;
  flowie_security_principal_t principal = FLOWIE_SECURITY_PRINCIPAL_INIT;
  tstr identity = NULL;
  int rc;
  if (!connection || !(endpoint = connection->endpoint) || !principal_out || !reason_code_out ||
      !endpoint->security_enabled)
    return SALTS_EINVAL;
  *reason_code_out = version == FLOWIE_MQTT_VERSION_5 ? UINT8_C(0x86) : UINT8_C(0x04);
  if (!username.data || username.size == 0u) return SALTS_EPERM;
  identity = tstr_new_len(username.data, username.size);
  if (!identity) return SALTS_ENOMEM;
  request.identity = identity;
  request.method = endpoint->security_auth_method;
  request.secret = password.data;
  request.secret_size = password.size;
  request.protocol = version == FLOWIE_MQTT_VERSION_5     ? "mqtt5"
                     : version == FLOWIE_MQTT_VERSION_3_1 ? "mqtt3.1"
                                                          : "mqtt3.1.1";
  rc = flowie_transport_auth_context_init(connection, &transport_context);
  if (rc != SALTS_OK) goto done;
  flowie_auth_request_set_transport(&request, &transport_context);
  rc = flowie_security_authenticate(&endpoint->auth_provider, &request, &principal);
  if (rc == SALTS_OK) *principal_out = principal;

done:
  tstr_free(identity);
  return rc;
}

static int flowie_security_authorize_connect_client_id(flowie_endpoint_t *endpoint,
                                                       const flowie_security_principal_t *principal,
                                                       flowie_mqtt_span_t client_id) {
  tstr resource;
  int rc;
  if (!endpoint || !principal) return SALTS_EINVAL;
  if (!client_id.data || client_id.size == 0u) return SALTS_EPERM;
  resource = tstr_new_len(client_id.data, client_id.size);
  if (!resource) return SALTS_ENOMEM;
  rc = flowie_security_authorize(endpoint, principal, FLOWIE_SECURITY_ACTION_CONNECT,
                                 FLOWIE_SECURITY_RESOURCE_GENERIC, resource, NULL);
  tstr_free(resource);
  return rc;
}

static int flowie_security_authorize_span(flowie_endpoint_connection_t *connection, uint32_t action,
                                          flowie_mqtt_span_t resource,
                                          flowie_mqtt_security_resource_kind_t kind) {
  flowie_mqtt_validated_security_context_t context = FLOWIE_MQTT_VALIDATED_SECURITY_CONTEXT_INIT;
  tstr copied;
  int rc;
  if (!connection || !connection->endpoint || !connection->session || !resource.data ||
      resource.size == 0u)
    return SALTS_EINVAL;
  if (!connection->endpoint->security_enabled) return SALTS_OK;
  copied = tstr_cpy_len(connection->session->security_resource, (const char *)resource.data,
                        resource.size);
  if (!copied) return SALTS_ENOMEM;
  connection->session->security_resource = copied;
  rc = flowie_mqtt_validated_security_context_init(&context, kind, copied);
  if (rc != SALTS_OK) return rc;
  context.public_context.username = (flowie_mqtt_span_t){(const uint8_t *)connection->mqtt_username,
                                                         tstr_len(connection->mqtt_username)};
  context.public_context.client_id = (flowie_mqtt_span_t){
      (const uint8_t *)connection->session->client_id.data, connection->session->client_id.len};
  return flowie_security_authorize(connection->endpoint, &connection->session->principal, action,
                                   FLOWIE_SECURITY_RESOURCE_MQTT_TOPIC, copied, &context);
}

static int flowie_security_authorize_principal_span(flowie_endpoint_t *endpoint,
                                                    const flowie_security_principal_t *principal,
                                                    uint32_t action, flowie_mqtt_span_t resource,
                                                    flowie_mqtt_security_resource_kind_t kind,
                                                    flowie_mqtt_span_t username,
                                                    flowie_mqtt_span_t client_id) {
  flowie_mqtt_validated_security_context_t context = FLOWIE_MQTT_VALIDATED_SECURITY_CONTEXT_INIT;
  tstr copied;
  int rc;
  if (!endpoint || !principal || !resource.data || resource.size == 0u) return SALTS_EINVAL;
  if (!endpoint->security_enabled) return SALTS_OK;
  copied = tstr_new_len(resource.data, resource.size);
  if (!copied) return SALTS_ENOMEM;
  rc = flowie_mqtt_validated_security_context_init(&context, kind, copied);
  context.public_context.username = username;
  context.public_context.client_id = client_id;
  if (rc == SALTS_OK)
    rc = flowie_security_authorize(endpoint, principal, action, FLOWIE_SECURITY_RESOURCE_MQTT_TOPIC,
                                   copied, &context);
  tstr_free(copied);
  return rc;
}

static int flowie_connection_mqtt_username_set(flowie_endpoint_connection_t *connection,
                                               flowie_mqtt_span_t username) {
  tstr copied = NULL;
  if (!connection || (username.size != 0u && !username.data)) return SALTS_EINVAL;
  if (username.size != 0u) {
    copied = tstr_new_len(username.data, username.size);
    if (!copied) return SALTS_ENOMEM;
  }
  tstr_freep(&connection->mqtt_username);
  connection->mqtt_username = copied;
  return SALTS_OK;
}

static int flowie_session_create(flowie_endpoint_t *endpoint,
                                 const flowie_mqtt_connect_view_t *connect,
                                 const flowie_security_principal_t *principal,
                                 flowie_session_connect_result_t *decision,
                                 flowie_endpoint_session_t **out) {
  flowie_session_config_t config = FLOWIE_SESSION_CONFIG_INIT;
  flowie_session_snapshot_t snapshot = FLOWIE_SESSION_SNAPSHOT_INIT;
  flowie_endpoint_session_t *session;
  int rc;
  if (!endpoint || !connect || !decision || !out) return SALTS_EINVAL;
  *out = NULL;
  if (vec_size(&endpoint->sessions) >= endpoint->max_sessions) return SALTS_ENOSPC;
  if (endpoint->next_route_id == UINT64_MAX) return SALTS_ERANGE;
  session = (flowie_endpoint_session_t *)calloc(1u, sizeof(*session));
  if (!session) return SALTS_ENOMEM;
  session->runtime_owner = flowie_endpoint_primary_owner(endpoint);
  if (session->runtime_owner == NULL) {
    free(session);
    return SALTS_EPROTO;
  }
  session->principal = (flowie_security_principal_t)FLOWIE_SECURITY_PRINCIPAL_INIT;
  session->security_resource = tstr_new_len("", 0u);
  if (!session->security_resource) {
    free(session);
    return SALTS_ENOMEM;
  }
  rc = flowie_cluster_runtime_owner_for_key(endpoint->cluster_runtime, FLOWIE_CLUSTER_KEY_SESSION,
                                            connect->client_id.data, connect->client_id.size,
                                            &session->cluster_owner);
  if (rc != SALTS_OK) {
    flowie_session_destroy(session);
    return rc;
  }
  config.owner_instance_id = endpoint->instance_id;
  config.session_id = ++endpoint->next_route_id;
  config.max_subscriptions = endpoint->max_subscriptions_per_session;
  config.max_inflight = endpoint->max_inflight_per_session;
  config.settlement = endpoint->settlement;
  session->owner = flowie_session_owner_create(&config);
  if (!session->owner) {
    free(session);
    return SALTS_ENOMEM;
  }
  rc = flowie_session_owner_connect(session->owner, connect, decision);
  if (rc != SALTS_OK || !decision->accepted) {
    flowie_session_destroy(session);
    return rc;
  }
  rc = flowie_session_owner_snapshot(session->owner, &snapshot);
  if (rc != SALTS_OK) {
    flowie_session_destroy(session);
    return rc;
  }
  if (endpoint->security_enabled) {
    if (!principal) {
      flowie_session_destroy(session);
      return SALTS_EINVAL;
    }
    session->principal = *principal;
  }
  rc = flowie_session_record_put(endpoint, NULL, session->owner, &session->principal, 0u, 0u, NULL);
  if (rc != SALTS_OK) {
    flowie_session_destroy(session);
    return rc;
  }
  session->client_id_owned = tstr_new_len(snapshot.client_id.data, snapshot.client_id.size);
  if (!session->client_id_owned) {
    flowie_session_destroy(session);
    return SALTS_ENOMEM;
  }
  session->client_id = vstr_from_buf(session->client_id_owned, tstr_len(session->client_id_owned));
  rc = flowie_stl_error(vec_push(&endpoint->sessions, &session));
  if (rc == SALTS_OK)
    rc = flowie_stl_error(hash_map_put(&endpoint->session_index, &session->client_id, &session));
  if (rc != SALTS_OK) {
    if (vec_size(&endpoint->sessions) != 0u) {
      flowie_endpoint_session_t *const *last = (flowie_endpoint_session_t *const *)vec_at_const(
          &endpoint->sessions, vec_size(&endpoint->sessions) - 1u);
      if (last && *last == session)
        (void)flowie_stl_error(vec_resize(&endpoint->sessions, vec_size(&endpoint->sessions) - 1u));
    }
    flowie_session_destroy(session);
    return rc;
  }
  *out = session;
  atomic_store_explicit(&endpoint->sessions_current, vec_size(&endpoint->sessions),
                        memory_order_release);
  return SALTS_OK;
}

static int flowie_transport_retained_sg(flowie_transport_t transport) {
  return transport == FLOWIE_TRANSPORT_TCP || transport == FLOWIE_TRANSPORT_TLS;
}

static flowie_transport flowie_net_transport(flowie_transport_t transport) {
  switch (transport) {
  case FLOWIE_TRANSPORT_TCP:
    return FLOWIE_NET_TRANSPORT_TCP;
  case FLOWIE_TRANSPORT_TLS:
    return FLOWIE_NET_TRANSPORT_TLS;
  case FLOWIE_TRANSPORT_UDP:
    return FLOWIE_NET_TRANSPORT_UDP;
  case FLOWIE_TRANSPORT_KCP:
    return FLOWIE_NET_TRANSPORT_KCP;
  case FLOWIE_TRANSPORT_WS:
    return FLOWIE_NET_TRANSPORT_WS;
  case FLOWIE_TRANSPORT_WSS:
    return FLOWIE_NET_TRANSPORT_WSS;
  default:
    return (flowie_transport)0;
  }
}

static const char *flowie_transport_scheme(flowie_transport_t transport) {
  switch (transport) {
  case FLOWIE_TRANSPORT_TCP:
    return "tcp";
  case FLOWIE_TRANSPORT_TLS:
    return "tls";
  case FLOWIE_TRANSPORT_UDP:
    return "udp";
  case FLOWIE_TRANSPORT_KCP:
    return "kcp";
  case FLOWIE_TRANSPORT_WS:
    return "ws";
  case FLOWIE_TRANSPORT_WSS:
    return "wss";
  default:
    return NULL;
  }
}

static uint64_t flowie_timeout_ns(const flowie_endpoint_t *endpoint) {
  uint64_t timeout_ms =
      endpoint && endpoint->timeout_ms ? endpoint->timeout_ms : FLOWIE_ENDPOINT_DEFAULT_TIMEOUT_MS;
  return timeout_ms > UINT64_MAX / UINT64_C(1000000) ? UINT64_MAX : timeout_ms * UINT64_C(1000000);
}

static int flowie_endpoint_config_validate(const flowie_endpoint_config_t *config) {
  cnet_stream_socket_options socket_options = CNET_STREAM_SOCKET_OPTIONS_INIT;
  int rc;
  if (!config || config->size != sizeof(*config)) {
    return SALTS_EINVAL;
  }
  rc = flowie_protocol_settlement_policy_validate(&config->settlement);
  if (rc != SALTS_OK) return rc;
  if (config->settlement.qos0 != FLOWIE_PROTOCOL_SETTLE_RECEIVED ||
      (config->settlement.qos1 != FLOWIE_PROTOCOL_SETTLE_RECEIVED &&
       config->settlement.qos1 != FLOWIE_PROTOCOL_SETTLE_ACCEPTED &&
       config->settlement.qos1 != FLOWIE_PROTOCOL_SETTLE_PROCESSED &&
       config->settlement.qos1 != FLOWIE_PROTOCOL_SETTLE_DURABLE) ||
      (config->settlement.qos2 != FLOWIE_PROTOCOL_SETTLE_RECEIVED &&
       config->settlement.qos2 != FLOWIE_PROTOCOL_SETTLE_ACCEPTED &&
       config->settlement.qos2 != FLOWIE_PROTOCOL_SETTLE_PROCESSED &&
       config->settlement.qos2 != FLOWIE_PROTOCOL_SETTLE_DURABLE))
    return SALTS_ENOTSUP;
  if (flowie_net_transport(config->transport) == (flowie_transport)0) return SALTS_ENOTSUP;
  if (config->host == NULL || config->host[0] == '\0' || config->port < 0 ||
      config->port > UINT16_MAX)
    return SALTS_EINVAL;
  if ((config->transport == FLOWIE_TRANSPORT_WS || config->transport == FLOWIE_TRANSPORT_WSS) &&
      (config->path == NULL || config->path[0] != '/'))
    return SALTS_EINVAL;
  if (config->tls_client_ca_file && config->tls_client_ca_file[0] != '\0' &&
      config->transport != FLOWIE_TRANSPORT_TLS && config->transport != FLOWIE_TRANSPORT_WSS)
    return SALTS_EINVAL;
  if (config->max_packet_size != 0u && config->max_packet_size < 2u) return SALTS_ERANGE;
  if (config->max_packet_size > FLOWIE_MQTT_MAX_WIRE_PACKET_SIZE) return SALTS_ERANGE;
  if (config->transport == FLOWIE_TRANSPORT_UDP &&
      config->max_packet_size > CNET_DATAGRAM_MAX_PAYLOAD_BYTES)
    return SALTS_ERANGE;
  if (config->max_connections > FLOWIE_MAX_CONNECTIONS_LIMIT) return SALTS_ERANGE;
  if (config->network_workers > FLOWIE_MAX_NETWORK_WORKERS ||
      config->network_workers >
          (config->max_connections ? config->max_connections : FLOWIE_DEFAULT_MAX_CONNECTIONS))
    return SALTS_ERANGE;
  if (config->network_policy != FLOWIE_NETWORK_ROUND_ROBIN &&
      config->network_policy != FLOWIE_NETWORK_LEAST_CONNECTIONS)
    return SALTS_EINVAL;
  if (config->network_cpu_count > FLOWIE_MAX_NETWORK_WORKERS ||
      (config->network_cpu_count != 0u &&
       config->network_cpu_count != (config->network_workers ? config->network_workers : 1u)))
    return SALTS_EINVAL;
  if (config->network_cpu_count != 0u && !flowie_transport_retained_sg(config->transport))
    return SALTS_ENOTSUP;
  if ((config->network_workers > 1u || config->network_policy != FLOWIE_NETWORK_ROUND_ROBIN) &&
      !flowie_transport_retained_sg(config->transport) &&
      config->transport != FLOWIE_TRANSPORT_WS && config->transport != FLOWIE_TRANSPORT_WSS)
    return SALTS_ENOTSUP;
  /* CHttp owns WS/WSS lanes; Flowie's wrapper command storage is not partitioned. */
  if (config->network_workers > 1u && flowie_transport_retained_sg(config->transport)) {
    const size_t packet_bytes =
        config->max_packet_size ? config->max_packet_size : FLOWIE_DEFAULT_MAX_PACKET_SIZE;
    size_t command_bytes = config->network_command_bytes ? config->network_command_bytes
                                                         : FLOWIE_DEFAULT_NETWORK_COMMAND_BYTES;
    if (command_bytes < packet_bytes) command_bytes = packet_bytes;
    if (command_bytes / config->network_workers < packet_bytes) return SALTS_ERANGE;
  }
  if ((config->coroutine_stack_size != 0u &&
       config->coroutine_stack_size < FLOWIE_MIN_COROUTINE_STACK_SIZE) ||
      config->coroutine_stack_size > FLOWIE_MAX_COROUTINE_STACK_SIZE)
    return SALTS_ERANGE;
  if ((config->stream_recv_buffer_bytes != 0u &&
       config->stream_recv_buffer_bytes < FLOWIE_MIN_RECV_BUFFER_SIZE) ||
      config->stream_recv_buffer_bytes > FLOWIE_MAX_RECV_BUFFER_SIZE)
    return SALTS_ERANGE;
  if (config->network_command_bytes != 0u && config->max_packet_size != 0u &&
      config->network_command_bytes < config->max_packet_size)
    return SALTS_ERANGE;
  if (config->timeout_ms > UINT32_MAX || config->recv_timeout_ms > UINT32_MAX) return SALTS_ERANGE;
  if (config->tcp_keepalive_idle_ms > UINT32_MAX ||
      config->tcp_keepalive_interval_ms > UINT32_MAX || config->linger_ms > UINT32_MAX ||
      config->tcp_keepalive_count > (uint32_t)INT_MAX ||
      config->socket_recv_buffer_bytes > (size_t)INT_MAX ||
      config->socket_send_buffer_bytes > (size_t)INT_MAX)
    return SALTS_ERANGE;
  if ((config->reuse_port != 0 && config->reuse_port != 1) ||
      (config->tcp_keepalive != 0 && config->tcp_keepalive != 1) ||
      (config->linger != 0 && config->linger != 1))
    return SALTS_EINVAL;
  socket_options.receive_buffer_bytes = config->socket_recv_buffer_bytes;
  socket_options.send_buffer_bytes = config->socket_send_buffer_bytes;
  socket_options.keepalive = config->tcp_keepalive;
  socket_options.keepalive_idle_ms = (uint32_t)config->tcp_keepalive_idle_ms;
  socket_options.keepalive_interval_ms = (uint32_t)config->tcp_keepalive_interval_ms;
  socket_options.keepalive_count = config->tcp_keepalive_count;
  socket_options.linger = config->linger;
  socket_options.linger_ms = (uint32_t)config->linger_ms;
  rc = cnet_stream_socket_options_validate(&socket_options);
  if (rc != SALTS_OK) return rc;
  if ((config->transport == FLOWIE_TRANSPORT_UDP || config->transport == FLOWIE_TRANSPORT_KCP) &&
      (config->tcp_keepalive || config->tcp_keepalive_idle_ms != 0u ||
       config->tcp_keepalive_interval_ms != 0u || config->tcp_keepalive_count != 0u ||
       config->linger || config->linger_ms != 0u || config->socket_recv_buffer_bytes != 0u ||
       config->socket_send_buffer_bytes != 0u))
    return SALTS_ENOTSUP;
  {
    size_t coroutine_capacity;
    rc = flowie_private_coroutine_capacity(config->max_connections ? config->max_connections
                                                                   : FLOWIE_DEFAULT_MAX_CONNECTIONS,
                                           &coroutine_capacity);
    if (rc != SALTS_OK) return rc;
  }
  if (config->slow_subscriber_policy != FLOWIE_SLOW_SUBSCRIBER_POLICY_UNSPECIFIED &&
      config->slow_subscriber_policy != FLOWIE_SLOW_SUBSCRIBER_DISCONNECT)
    return SALTS_ENOTSUP;
  if (!config->manage_sessions &&
      (config->max_sessions != 0u || config->max_subscriptions_per_session != 0u ||
       config->max_inflight_per_session != 0u || config->max_retained_messages != 0u ||
       config->topic_alias_maximum != 0u ||
       config->slow_subscriber_policy != FLOWIE_SLOW_SUBSCRIBER_POLICY_UNSPECIFIED ||
       config->settlement.qos1 != FLOWIE_PROTOCOL_SETTLE_RECEIVED ||
       config->settlement.qos2 != FLOWIE_PROTOCOL_SETTLE_RECEIVED))
    return SALTS_EINVAL;
  if (config->manage_sessions &&
      (config->max_subscriptions_per_session > FLOWIE_SESSION_INTERNAL_MAX_SUBSCRIPTIONS ||
       config->max_inflight_per_session > UINT16_MAX))
    return SALTS_ERANGE;
  return SALTS_OK;
}

static int
flowie_endpoint_security_binding_validate(const flowie_endpoint_config_t *config,
                                          const flowie_endpoint_security_binding_t *security) {
  if (!security || security->size < sizeof(*security) || !security->realm_channel ||
      !security->realm_channel[0] || !security->auth_method || !security->auth_method[0] ||
      !security->auth_provider ||
      security->auth_provider->size < sizeof(*security->auth_provider) ||
      !security->auth_provider->authenticate || !security->realm) {
    return SALTS_EINVAL;
  }
  if (security->enhanced_auth_provider &&
      (security->enhanced_auth_provider->size < sizeof(*security->enhanced_auth_provider) ||
       !security->enhanced_auth_provider->begin ||
       !security->enhanced_auth_provider->continue_exchange ||
       !security->enhanced_auth_provider->cancel))
    return SALTS_EINVAL;
  return config && config->manage_sessions ? SALTS_OK : SALTS_ENOTSUP;
}

static int
flowie_endpoint_cluster_binding_validate(const flowie_endpoint_config_t *config,
                                         const flowie_endpoint_cluster_binding_t *cluster) {
  if (!config || !cluster || cluster->size < sizeof(*cluster) ||
      cluster->abi_version != FLOWIE_ENDPOINT_CLUSTER_BINDING_ABI_CURRENT || !cluster->ctx ||
      cluster->request_timeout_ms == 0u || cluster->request_timeout_ms > UINT32_MAX ||
      !cluster->connect || !cluster->command || !cluster->settle || !cluster->connection_lost ||
      !cluster->detach)
    return SALTS_EINVAL;
  return config->manage_sessions ? SALTS_OK : SALTS_ENOTSUP;
}

static int flowie_endpoint_persistence_binding_validate(
    const flowie_endpoint_config_t *config,
    const flowie_endpoint_persistence_binding_t *persistence) {
  if (!config || !persistence || persistence->size < sizeof(*persistence) ||
      !persistence->repository)
    return SALTS_EINVAL;
  if (!config->manage_sessions) return SALTS_ENOTSUP;
  return SALTS_OK;
}

static int flowie_task_admission_open(flowie_endpoint_t *endpoint) {
  return flowie_task_group_open(&endpoint->tasks);
}

static void flowie_task_admission_close(flowie_endpoint_t *endpoint) {
  sync_mutex_lock(&endpoint->tasks.mutex);
  endpoint->tasks.admission_open = 0;
  atomic_store_explicit(&endpoint->started, 0, memory_order_release);
  sync_mutex_unlock(&endpoint->tasks.mutex);
}

static int flowie_task_try_begin(flowie_endpoint_t *endpoint) {
  return flowie_task_group_try_begin(&endpoint->tasks);
}

static void flowie_task_end(flowie_endpoint_t *endpoint) {
  flowie_task_group_end(&endpoint->tasks);
}

static void flowie_wait_tasks(flowie_endpoint_t *endpoint) {
  flowie_task_group_wait(&endpoint->tasks);
}

static int flowie_principal_deadline_compute(const flowie_security_principal_t *principal,
                                             uint64_t *deadline_out) {
  uint64_t duration_ns;
  uint64_t expiry_ms;
  uint64_t now;
  uint64_t wall_clock_ms;
  uint64_t remaining_ms;
  if (!principal || !deadline_out) return SALTS_EINVAL;
  if (principal->expires_at == 0u) {
    *deadline_out = 0u;
    return SALTS_OK;
  }
  wall_clock_ms = realtime_ms();
  if (wall_clock_ms == 0u) return SALTS_EIO;
  expiry_ms = principal->expires_at > UINT64_MAX / UINT64_C(1000)
                  ? UINT64_MAX
                  : principal->expires_at * UINT64_C(1000);
  remaining_ms = expiry_ms > wall_clock_ms ? expiry_ms - wall_clock_ms : 0u;
  duration_ns =
      remaining_ms > UINT64_MAX / UINT64_C(1000000) ? UINT64_MAX : remaining_ms * UINT64_C(1000000);
  now = hrtime();
  *deadline_out = now > UINT64_MAX - duration_ns ? UINT64_MAX : now + duration_ns;
  if (*deadline_out == 0u) *deadline_out = 1u;
  return SALTS_OK;
}

static void flowie_principal_deadline_apply(flowie_endpoint_t *endpoint,
                                            flowie_endpoint_session_t *session,
                                            uint64_t deadline_ns) {
  session->principal_deadline_ns = deadline_ns;
  session->principal_expires_at = session->principal.expires_at;
  if (endpoint->expiry_await_active)
    (void)coro_executor_await_complete(flowie_endpoint_execution(endpoint)->executor,
                                       endpoint->expiry_await, SALTS_EINTR);
}

static int flowie_principal_expiry_disconnect(flowie_endpoint_connection_t *connection) {
  flowie_mqtt_control_packet_t reply = FLOWIE_MQTT_CONTROL_PACKET_INIT;
  flowie_reply_request_t *request = NULL;
  int rc;
  if (!connection) return SALTS_EINVAL;
  if (connection->version != FLOWIE_MQTT_VERSION_5) {
    flowie_connection_close(connection, SALTS_EPERM);
    return SALTS_OK;
  }
  reply.version = FLOWIE_MQTT_VERSION_5;
  reply.type = FLOWIE_MQTT_PACKET_DISCONNECT;
  reply.reason_code = FLOWIE_MQTT_REASON_NOT_AUTHORIZED;
  rc = flowie_reply_control_request_create(connection->endpoint, &connection->route, &reply, 1, 0,
                                           &request);
  if (rc == SALTS_OK) {
    rc = flowie_connection_reply_enqueue(connection, request);
    request = NULL;
  }
  if (rc == SALTS_OK) {
    connection->principal_expiry_pending = 1;
    return SALTS_OK;
  }
  flowie_connection_close(connection, rc);
  return rc;
}

static void flowie_expiry_task(coro_t *co, void *arg) {
  flowie_endpoint_t *endpoint = (flowie_endpoint_t *)arg;
  (void)co;
  while (atomic_load_explicit(&endpoint->started, memory_order_acquire)) {
    uint64_t earliest = UINT64_MAX;
    uint64_t now = hrtime();
    uint64_t wait_ms;
    size_t index = 0u;
    int wait_rc;
    for (size_t i = 0u; i < vec_size(&endpoint->clients); ++i) {
      flowie_endpoint_connection_t **slot = vec_at(&endpoint->clients, i);
      flowie_endpoint_connection_t *connection = *slot;
      if (!connection || connection->closing || connection->close_when_replies_drain ||
          connection->keep_alive_deadline_ns == 0u)
        continue;
      if (connection->keep_alive_deadline_ns <= now) {
        flowie_connection_close(connection, SALTS_ETIMEDOUT);
      } else if (connection->keep_alive_deadline_ns < earliest) {
        earliest = connection->keep_alive_deadline_ns;
      }
    }
    while (index < vec_size(&endpoint->sessions)) {
      flowie_endpoint_session_t **slot =
          (flowie_endpoint_session_t **)vec_at(&endpoint->sessions, index);
      flowie_session_snapshot_t snapshot = FLOWIE_SESSION_SNAPSHOT_INIT;
      flowie_endpoint_session_t *session;
      if (!slot || !(session = *slot)) {
        ++index;
        continue;
      }
      if (session->will_transition_active) {
        ++index;
        continue;
      }
      if (session->replaced_will && session->replaced_will_deadline_ns <= now) {
        int will_rc = SALTS_OK;
        session->will_transition_active = 1;
        if (!session->replaced_will_dispatched) {
          will_rc = flowie_will_message_dispatch(endpoint, session->replaced_will);
          if (will_rc == SALTS_OK) session->replaced_will_dispatched = 1;
        }
        if (will_rc == SALTS_OK && endpoint->persistence_enabled) {
          const flowie_mqtt_span_t client_id = {(const uint8_t *)session->client_id.data,
                                                session->client_id.len};
          will_rc = flowie_protocol_repository_complete_replaced_will(
              endpoint->protocol_repository, client_id,
              session->replaced_will->route.session_generation);
        }
        session->will_transition_active = 0;
        if (will_rc == SALTS_OK) {
          flowie_message_cleanup(session->replaced_will);
          free(session->replaced_will);
          session->replaced_will = NULL;
          session->replaced_will_deadline_ns = 0u;
          session->replaced_will_dispatched = 0;
        } else {
          session->replaced_will_deadline_ns =
              now > UINT64_MAX - UINT64_C(1000000000) ? UINT64_MAX : now + UINT64_C(1000000000);
        }
      }
      if (session->replaced_will && session->replaced_will_deadline_ns < earliest)
        earliest = session->replaced_will_deadline_ns;
      if (flowie_session_owner_snapshot(session->owner, &snapshot) != SALTS_OK) {
        session->principal_deadline_ns = 0u;
        session->principal_expires_at = 0u;
        session->expiry_deadline_ns = 0u;
        session->expiry_session_generation = 0u;
        session->will_deadline_ns = 0u;
        session->will_session_generation = 0u;
        ++index;
        continue;
      }
      if (snapshot.active) {
        flowie_protocol_route_t route = FLOWIE_PROTOCOL_ROUTE_INIT;
        session->expiry_deadline_ns = 0u;
        session->expiry_session_generation = 0u;
        session->will_deadline_ns = 0u;
        session->will_session_generation = 0u;
        if (session->principal_deadline_ns == 0u) {
          ++index;
          continue;
        }
        if (session->principal_expires_at != session->principal.expires_at) {
          session->principal_deadline_ns = 0u;
          session->principal_expires_at = 0u;
          ++index;
          continue;
        }
        if (session->principal_deadline_ns <= now) {
          flowie_endpoint_connection_t *connection = NULL;
          if (flowie_session_owner_route(session->owner, &route) == SALTS_OK)
            connection = flowie_connection_find(endpoint, &route);
          if (!connection) {
            session->principal_deadline_ns = 0u;
            session->principal_expires_at = 0u;
            ++index;
            continue;
          }
          if (!connection->connack_sent) {
            if (session->principal_deadline_ns < earliest)
              earliest = session->principal_deadline_ns;
            ++index;
            continue;
          }
          session->principal_deadline_ns = 0u;
          session->principal_expires_at = 0u;
          (void)flowie_principal_expiry_disconnect(connection);
          ++index;
          continue;
        }
        if (session->principal_deadline_ns < earliest) earliest = session->principal_deadline_ns;
        ++index;
        continue;
      }
      session->principal_deadline_ns = 0u;
      session->principal_expires_at = 0u;
      if ((session->expiry_deadline_ns != 0u &&
           snapshot.session_generation != session->expiry_session_generation) ||
          (session->will_deadline_ns != 0u &&
           snapshot.session_generation != session->will_session_generation)) {
        session->expiry_deadline_ns = 0u;
        session->expiry_session_generation = 0u;
        session->will_deadline_ns = 0u;
        session->will_session_generation = 0u;
        ++index;
        continue;
      }
      if (session->will_deadline_ns != 0u) {
        if (session->will_deadline_ns <= now) {
          int will_rc;
          session->will_transition_active = 1;
          will_rc = flowie_session_will_publish(endpoint, session);
          session->will_transition_active = 0;
          if (will_rc == SALTS_ENOENT) {
            session->will_deadline_ns = 0u;
            session->will_session_generation = 0u;
          } else if (will_rc != SALTS_OK) {
            session->will_deadline_ns =
                now > UINT64_MAX - UINT64_C(1000000000) ? UINT64_MAX : now + UINT64_C(1000000000);
          }
        }
        if (session->will_deadline_ns != 0u && session->will_deadline_ns < earliest)
          earliest = session->will_deadline_ns;
      }
      if (session->expiry_deadline_ns == 0u) {
        ++index;
        continue;
      }
      if (session->expiry_deadline_ns <= now) {
        /* MQTT requires a pending Will to be published before an earlier/equal
         * session end removes its state. A failed application/store attempt therefore
         * keeps the session until the scheduled Will retry succeeds. */
        if (session->will_deadline_ns != 0u || session->replaced_will) {
          ++index;
          continue;
        }
        if (endpoint->persistence_enabled &&
            flowie_session_record_delete(endpoint, session) != SALTS_OK) {
          session->expiry_deadline_ns =
              now > UINT64_MAX - UINT64_C(1000000000) ? UINT64_MAX : now + UINT64_C(1000000000);
          if (session->expiry_deadline_ns < earliest) earliest = session->expiry_deadline_ns;
          ++index;
          continue;
        }
        flowie_session_remove_owned(endpoint, session);
        continue;
      }
      if (session->expiry_deadline_ns < earliest) earliest = session->expiry_deadline_ns;
      ++index;
    }
    if (earliest == UINT64_MAX) {
      wait_ms = FLOWIE_EXPIRY_WAIT_MAX_MS;
    } else {
      uint64_t remaining = earliest > now ? earliest - now : 0u;
      wait_ms = remaining / UINT64_C(1000000) + (remaining % UINT64_C(1000000) != 0u ? 1u : 0u);
      if (wait_ms == 0u) wait_ms = 1u;
      if (wait_ms > FLOWIE_EXPIRY_WAIT_MAX_MS) wait_ms = FLOWIE_EXPIRY_WAIT_MAX_MS;
    }
    wait_rc = coro_executor_await_begin(&endpoint->expiry_await);
    if (wait_rc != SALTS_OK) break;
    endpoint->expiry_await_active = 1;
    {
      int completion_status = SALTS_OK;
      const int await_status =
          coro_executor_await_for(endpoint->expiry_await, (uint32_t)wait_ms, &completion_status);
      wait_rc = await_status == SALTS_OK ? completion_status : await_status;
    }
    endpoint->expiry_await_active = 0;
    if (wait_rc == SALTS_ESHUTDOWN) break;
    if (wait_rc != SALTS_OK && wait_rc != SALTS_EINTR && wait_rc != SALTS_ETIMEDOUT) break;
  }
  endpoint->expiry_task_active = 0;
  flowie_task_end(endpoint);
}

static int flowie_expiry_schedule(flowie_endpoint_t *endpoint) {
  int rc;
  if (!endpoint || !flowie_endpoint_execution(endpoint)->executor) return SALTS_EINVAL;
  if (endpoint->expiry_task_active) {
    if (endpoint->expiry_await_active)
      (void)coro_executor_await_complete(flowie_endpoint_execution(endpoint)->executor,
                                         endpoint->expiry_await, SALTS_EINTR);
    return SALTS_OK;
  }
  rc = flowie_task_try_begin(endpoint);
  if (rc != SALTS_OK) return rc;
  endpoint->expiry_task_active = 1;
  rc = flowie_execution_post(flowie_endpoint_execution(endpoint), flowie_expiry_task, endpoint);
  if (rc == SALTS_OK) return SALTS_OK;
  endpoint->expiry_task_active = 0;
  flowie_task_end(endpoint);
  return rc;
}

static int flowie_connection_keep_alive_refresh(flowie_endpoint_connection_t *connection) {
  uint64_t now;
  if (connection->keep_alive_interval_ns == 0u) return SALTS_OK;
  now = hrtime();
  if (now > UINT64_MAX - connection->keep_alive_interval_ns) return SALTS_ERANGE;
  connection->keep_alive_deadline_ns = now + connection->keep_alive_interval_ns;
  return SALTS_OK;
}

static int flowie_session_expiry_at_compute(const flowie_session_snapshot_t *snapshot,
                                            uint64_t *out) {
  uint64_t now;
  if (!snapshot || !out || snapshot->active || snapshot->session_expiry_interval == 0u)
    return SALTS_EINVAL;
  if (snapshot->session_expiry_interval == UINT32_MAX) {
    *out = 0u;
    return SALTS_OK;
  }
  now = flowie_security_now_epoch_seconds();
  if (now == 0u) return SALTS_EIO;
  *out = now > UINT64_MAX - snapshot->session_expiry_interval
             ? UINT64_MAX
             : now + snapshot->session_expiry_interval;
  return SALTS_OK;
}

static int flowie_session_expiry_arm(flowie_endpoint_t *endpoint,
                                     flowie_endpoint_session_t *session,
                                     const flowie_session_snapshot_t *snapshot) {
  uint64_t duration_ns;
  uint64_t now;
  uint64_t epoch_now;
  if (!endpoint || !session || !snapshot || snapshot->active) return SALTS_EINVAL;
  if (snapshot->session_expiry_interval == 0u || snapshot->session_expiry_interval == UINT32_MAX)
    return SALTS_EINVAL;
  duration_ns = (uint64_t)snapshot->session_expiry_interval * UINT64_C(1000000000);
  now = hrtime();
  epoch_now = flowie_security_now_epoch_seconds();
  if (epoch_now == 0u) return SALTS_EIO;
  session->expiry_deadline_ns = now > UINT64_MAX - duration_ns ? UINT64_MAX : now + duration_ns;
  if (session->expiry_at_epoch_seconds == 0u)
    session->expiry_at_epoch_seconds = epoch_now > UINT64_MAX - snapshot->session_expiry_interval
                                           ? UINT64_MAX
                                           : epoch_now + snapshot->session_expiry_interval;
  session->expiry_session_generation = snapshot->session_generation;
  return flowie_expiry_schedule(endpoint);
}

static int flowie_session_will_at_compute(const flowie_session_snapshot_t *snapshot,
                                          uint64_t *out) {
  uint32_t delay;
  uint64_t now;
  if (!snapshot || !out || snapshot->active || !snapshot->has_will || !snapshot->will_pending)
    return SALTS_EINVAL;
  delay = snapshot->will_delay_interval;
  if (snapshot->session_expiry_interval != UINT32_MAX && snapshot->session_expiry_interval < delay)
    delay = snapshot->session_expiry_interval;
  now = flowie_security_now_epoch_seconds();
  if (now == 0u) return SALTS_EIO;
  *out = now > UINT64_MAX - delay ? UINT64_MAX : now + delay;
  return SALTS_OK;
}

static int flowie_session_will_arm(flowie_endpoint_t *endpoint, flowie_endpoint_session_t *session,
                                   const flowie_session_snapshot_t *snapshot) {
  uint64_t epoch_now;
  uint64_t now;
  uint64_t remaining;
  uint64_t duration_ns;
  int rc;
  if (!endpoint || !session || !snapshot || snapshot->active || !snapshot->has_will ||
      !snapshot->will_pending)
    return SALTS_EINVAL;
  if (session->will_at_epoch_seconds == 0u) {
    rc = flowie_session_will_at_compute(snapshot, &session->will_at_epoch_seconds);
    if (rc != SALTS_OK) return rc;
  }
  epoch_now = flowie_security_now_epoch_seconds();
  if (epoch_now == 0u) return SALTS_EIO;
  remaining =
      session->will_at_epoch_seconds > epoch_now ? session->will_at_epoch_seconds - epoch_now : 0u;
  duration_ns =
      remaining > UINT64_MAX / UINT64_C(1000000000) ? UINT64_MAX : remaining * UINT64_C(1000000000);
  now = hrtime();
  session->will_deadline_ns = now > UINT64_MAX - duration_ns ? UINT64_MAX : now + duration_ns;
  if (session->will_deadline_ns == 0u) session->will_deadline_ns = 1u;
  session->will_session_generation = snapshot->session_generation;
  return flowie_expiry_schedule(endpoint);
}

static int flowie_session_close_schedule(flowie_endpoint_t *endpoint,
                                         flowie_endpoint_session_t *session) {
  flowie_session_snapshot_t snapshot = FLOWIE_SESSION_SNAPSHOT_INIT;
  flowie_session_owner_t *closing_owner;
  flowie_session_owner_t *staged = NULL;
  uint64_t expiry_at = 0u;
  uint64_t will_at = 0u;
  uint64_t now_ns;
  int rc;
  if (!endpoint || !session || !session->owner) return SALTS_EINVAL;
  closing_owner = session->owner;
  if (endpoint->persistence_enabled) {
    staged = flowie_session_owner_clone(session->owner);
    if (!staged) return SALTS_ENOMEM;
    closing_owner = staged;
  }
  rc = flowie_session_owner_close(closing_owner);
  if (rc == SALTS_OK) rc = flowie_session_owner_snapshot(closing_owner, &snapshot);
  if (rc != SALTS_OK) goto done;

  if (snapshot.session_expiry_interval == 0u && !snapshot.will_pending && !session->replaced_will) {
    rc = flowie_session_record_delete(endpoint, session);
    if (rc == SALTS_OK) flowie_session_remove(endpoint, session);
    goto done;
  }
  if (snapshot.session_expiry_interval == 0u) {
    expiry_at = flowie_security_now_epoch_seconds();
    if (expiry_at == 0u) {
      rc = SALTS_EIO;
      goto done;
    }
  } else if (snapshot.session_expiry_interval != UINT32_MAX) {
    rc = flowie_session_expiry_at_compute(&snapshot, &expiry_at);
    if (rc != SALTS_OK) goto done;
  }
  if (snapshot.will_pending) {
    rc = flowie_session_will_at_compute(&snapshot, &will_at);
    if (rc != SALTS_OK) goto done;
    if (expiry_at != 0u && will_at > expiry_at) will_at = expiry_at;
  }
  if (staged) {
    rc = flowie_session_commit_staged(endpoint, session, staged, NULL, expiry_at, will_at);
    if (rc != SALTS_OK) goto done;
    staged = NULL;
  } else {
    session->expiry_at_epoch_seconds = expiry_at;
    session->will_at_epoch_seconds = will_at;
  }

  if (snapshot.session_expiry_interval == 0u) {
    now_ns = hrtime();
    session->expiry_deadline_ns = now_ns == 0u ? 1u : now_ns;
    session->expiry_session_generation = snapshot.session_generation;
  } else if (snapshot.session_expiry_interval != UINT32_MAX) {
    rc = flowie_session_expiry_arm(endpoint, session, &snapshot);
    if (rc != SALTS_OK) goto done;
  }
  if (snapshot.will_pending) {
    rc = flowie_session_will_arm(endpoint, session, &snapshot);
    if (rc != SALTS_OK) goto done;
  } else if (snapshot.session_expiry_interval == 0u) {
    rc = flowie_expiry_schedule(endpoint);
  }

done:
  flowie_session_owner_destroy(staged);
  return rc;
}

static void flowie_connection_usage(flowie_endpoint_t *endpoint) {
  flowie_io_budget_snapshot_t budget = {0};
  (void)flowie_io_budget_snapshot(&endpoint->send_budget, &budget);
  flowie_connection_status_set_usage(&endpoint->connection, vec_size(&endpoint->clients),
                                     budget.messages, budget.bytes);
}

static void flowie_connection_topic_aliases_destroy(flowie_endpoint_connection_t *connection) {
  if (!connection || !connection->topic_aliases_initialized) return;
  for (size_t i = 0u; i < vec_size(&connection->topic_aliases); ++i) {
    flowie_topic_alias_entry_t *entry =
        (flowie_topic_alias_entry_t *)vec_at(&connection->topic_aliases, i);
    if (entry) tstr_freep(&entry->topic);
  }
  hash_map_destroy(&connection->topic_alias_index);
  vec_destroy(&connection->topic_aliases);
  connection->topic_aliases_initialized = 0;
}

static void flowie_connection_enhanced_auth_clear(flowie_endpoint_connection_t *connection) {
  if (!connection) return;
  if (connection->enhanced_auth_exchange && connection->endpoint->enhanced_auth_enabled)
    flowie_security_enhanced_auth_cancel(&connection->endpoint->enhanced_auth_provider,
                                         connection->enhanced_auth_exchange);
  connection->enhanced_auth_exchange = NULL;
  connection->enhanced_auth_complete = 0;
  connection->enhanced_auth_reauth = 0;
  connection->enhanced_principal = (flowie_security_principal_t)FLOWIE_SECURITY_PRINCIPAL_INIT;
  tstr_freep(&connection->enhanced_auth_method);
  tstr_freep(&connection->pending_connect_packet);
  tstr_freep(&connection->enhanced_connack_method);
  tstr_freep(&connection->enhanced_connack_data);
}

static int flowie_connection_topic_aliases_init(flowie_endpoint_connection_t *connection) {
  int rc;
  if (!connection) return SALTS_EINVAL;
  if (connection->endpoint->topic_alias_maximum == 0u) return SALTS_OK;
  rc = flowie_stl_error(vec_init_bytes(&connection->topic_aliases,
                                       sizeof(flowie_topic_alias_entry_t),
                                       _Alignof(flowie_topic_alias_entry_t), SIZE_MAX));
  if (rc != SALTS_OK) return rc;
  rc = flowie_stl_error(hash_map_init_bytes(&connection->topic_alias_index, sizeof(uint16_t),
                                            _Alignof(uint16_t), sizeof(size_t), _Alignof(size_t),
                                            SIZE_MAX, hash_bytes, hash_key_equal, NULL));
  if (rc != SALTS_OK) {
    vec_destroy(&connection->topic_aliases);
    return rc;
  }
  connection->topic_aliases_initialized = 1;
  return SALTS_OK;
}

static int flowie_client_add(flowie_endpoint_t *endpoint,
                             flowie_endpoint_owner_lane_t *runtime_owner, flowie_connection network,
                             const flowie_peer_info *peer, flowie_endpoint_connection_t **out) {
  flowie_endpoint_connection_t *connection;
  flowie_io_budget_config_t budget_config;
  uint64_t generation;
  int rc;
  if (!endpoint || !flowie_owner_lane_valid(runtime_owner) || runtime_owner->endpoint != endpoint ||
      !peer || network.slot == 0u || network.generation == 0u || !out)
    return SALTS_EINVAL;
  *out = NULL;
  if (vec_size(&endpoint->clients) >= endpoint->max_connections) return SALTS_ENOBUFS;
  if (endpoint->next_route_id == UINT64_MAX) return SALTS_ERANGE;
  connection = (flowie_endpoint_connection_t *)calloc(1, sizeof(*connection));
  if (!connection) return SALTS_ENOMEM;
  connection->endpoint = endpoint;
  connection->runtime_owner = runtime_owner;
  connection->network = network;
  rc = flowie_peer_format(peer, connection->remote_address, sizeof(connection->remote_address));
  if (rc != SALTS_OK) {
    free(connection);
    return rc;
  }
  (void)snprintf(connection->transport_peer_address, sizeof(connection->transport_peer_address),
                 "%s", connection->remote_address);
  memcpy(connection->peer_certificate_sha256, peer->peer_certificate_sha256,
         sizeof(connection->peer_certificate_sha256));
  connection->route = (flowie_protocol_route_t)FLOWIE_PROTOCOL_ROUTE_INIT;
  connection->route.protocol = FLOWIE_PROTOCOL_MQTT;
  connection->route.owner_instance_id = endpoint->instance_id;
  connection->route.session_id = ++endpoint->next_route_id;
  generation = atomic_load_explicit(&endpoint->generation, memory_order_acquire);
  connection->route.session_generation = generation ? generation : 1u;
  connection->client_maximum_packet_size = FLOWIE_MQTT_MAX_WIRE_PACKET_SIZE;
  connection->client_receive_maximum = UINT16_MAX;
  connection->cluster_principal = (flowie_security_principal_t)FLOWIE_SECURITY_PRINCIPAL_INIT;
  rc = flowie_connection_topic_aliases_init(connection);
  if (rc != SALTS_OK) {
    tstr_free(connection->proxy_tlvs);
    free(connection);
    return rc;
  }
  if (flowie_stl_error(deque_init_bytes(&connection->send_queue, sizeof(flowie_reply_request_t *),
                                        _Alignof(flowie_reply_request_t *), SIZE_MAX)) !=
      SALTS_OK) {
    flowie_connection_topic_aliases_destroy(connection);
    flowie_connection_enhanced_auth_clear(connection);
    tstr_free(connection->proxy_tlvs);
    free(connection);
    return SALTS_ENOMEM;
  }
  connection->send_queue_initialized = 1;
  memset(&budget_config, 0, sizeof(budget_config));
  budget_config.max_bytes = endpoint->send_hwm_bytes;
  budget_config.admission = FLOWIE_IO_ADMISSION_FAIL;
  rc = flowie_io_budget_init(&connection->send_budget, &budget_config);
  if (rc != SALTS_OK) {
    deque_destroy(&connection->send_queue);
    flowie_connection_topic_aliases_destroy(connection);
    tstr_free(connection->proxy_tlvs);
    free(connection);
    return rc;
  }
  connection->send_budget_initialized = 1;
  rc = flowie_io_budget_open(&connection->send_budget);
  if (rc != SALTS_OK) {
    flowie_io_budget_destroy(&connection->send_budget);
    deque_destroy(&connection->send_queue);
    flowie_connection_topic_aliases_destroy(connection);
    tstr_free(connection->proxy_tlvs);
    free(connection);
    return rc;
  }
  rc = flowie_stl_error(vec_push(&endpoint->clients, &connection));
  if (rc != SALTS_OK) {
    flowie_io_budget_destroy(&connection->send_budget);
    deque_destroy(&connection->send_queue);
    flowie_connection_topic_aliases_destroy(connection);
    tstr_free(connection->proxy_tlvs);
    free(connection);
    return rc;
  }
  rc =
      flowie_stl_error(hash_map_put(&endpoint->routes, &connection->route.session_id, &connection));
  if (rc != SALTS_OK) {
    (void)flowie_stl_error(vec_resize(&endpoint->clients, vec_size(&endpoint->clients) - 1u));
    flowie_io_budget_destroy(&connection->send_budget);
    deque_destroy(&connection->send_queue);
    flowie_connection_topic_aliases_destroy(connection);
    tstr_free(connection->proxy_tlvs);
    free(connection);
    return rc;
  }
  flowie_connection_usage(endpoint);
  *out = connection;
  return rc;
}

static void flowie_client_remove(flowie_endpoint_t *endpoint,
                                 flowie_endpoint_connection_t *connection) {
  size_t count = vec_size(&endpoint->clients);
  for (size_t i = 0u; i < count; ++i) {
    flowie_endpoint_connection_t **slot =
        (flowie_endpoint_connection_t **)vec_at(&endpoint->clients, i);
    if (!slot || *slot != connection) continue;
    {
      flowie_endpoint_connection_t **mapped = (flowie_endpoint_connection_t **)hash_map_get(
          &endpoint->routes, &connection->route.session_id);
      if (mapped && *mapped == connection)
        (void)hash_map_remove(&endpoint->routes, &connection->route.session_id, NULL);
    }
    if (i + 1u < count) {
      flowie_endpoint_connection_t *const *last =
          (flowie_endpoint_connection_t *const *)vec_at_const(&endpoint->clients, count - 1u);
      *slot = last ? *last : NULL;
    }
    (void)flowie_stl_error(vec_resize(&endpoint->clients, count - 1u));
    flowie_connection_usage(endpoint);
    return;
  }
}

static flowie_endpoint_connection_t *flowie_connection_find_network(flowie_endpoint_t *endpoint,
                                                                    flowie_connection network) {
  if (endpoint == NULL || network.slot == 0u || network.generation == 0u) return NULL;
  for (size_t index = 0u; index < vec_size(&endpoint->clients); ++index) {
    flowie_endpoint_connection_t *const *slot =
        (flowie_endpoint_connection_t *const *)vec_at_const(&endpoint->clients, index);
    if (slot != NULL && *slot != NULL && (*slot)->network.slot == network.slot &&
        (*slot)->network.generation == network.generation)
      return *slot;
  }
  return NULL;
}

static flowie_endpoint_connection_t *flowie_connection_find(flowie_endpoint_t *endpoint,
                                                            const flowie_protocol_route_t *route) {
  flowie_endpoint_connection_t **slot;
  flowie_endpoint_connection_t *connection;
  flowie_pattern_route_t requested = FLOWIE_PATTERN_ROUTE_INIT;
  flowie_pattern_route_t candidate = FLOWIE_PATTERN_ROUTE_INIT;
  if (!endpoint || !route || route->protocol != FLOWIE_PROTOCOL_MQTT ||
      route->owner_instance_id != endpoint->instance_id)
    return NULL;
  slot = (flowie_endpoint_connection_t **)hash_map_get(&endpoint->routes, &route->session_id);
  connection = slot ? *slot : NULL;
  if (!connection || connection->closing) return NULL;
  requested.route_id = route->session_id;
  requested.generation = route->session_generation;
  candidate.route_id = connection->route.session_id;
  candidate.generation = connection->route.session_generation;
  return flowie_pattern_routes_match(&requested, &candidate) ? connection : NULL;
}

static const char *flowie_reply_packet_data(const flowie_reply_request_t *request) {
  if (!request) return NULL;
  if (request->packet) return request->packet;
  return request->packet_buffer
             ? (const char *)mem_buffer_const_data(request->packet_buffer) + request->packet_offset
             : NULL;
}

static size_t flowie_reply_packet_size(const flowie_reply_request_t *request) {
  if (!request) return 0u;
  return request->packet ? tstr_len(request->packet) : request->packet_size;
}

static void flowie_reply_external_packet_free(void *data, void *user_data) {
  (void)user_data;
  tstr_free((tstr)data);
}

static int flowie_reply_request_make_retainable(flowie_reply_request_t *request) {
  mem_buffer_t *buffer;
  size_t bytes;
  if (request == NULL) return SALTS_EINVAL;
  if (request->packet_buffer != NULL) return SALTS_OK;
  if (request->packet == NULL || (bytes = tstr_len(request->packet)) == 0u) return SALTS_EINVAL;
  buffer = mem_wrap_external(request->packet, bytes, flowie_reply_external_packet_free, NULL);
  if (buffer == NULL) return SALTS_ENOMEM;
  request->packet_buffer = buffer;
  request->packet_offset = 0u;
  request->packet_size = bytes;
  request->packet = NULL;
  return SALTS_OK;
}

static void flowie_reply_request_release(flowie_endpoint_t *endpoint,
                                         flowie_reply_request_t *request) {
  if (!request) return;
  tstr_freep(&request->packet);
  mem_buffer_release(request->packet_buffer);
  request->packet_buffer = NULL;
  request->packet_offset = 0u;
  request->packet_size = 0u;
  if (request->reserved_bytes != 0u)
    (void)flowie_io_budget_release(&endpoint->send_budget, request->reserved_bytes);
  free(request);
}

static void flowie_connection_reply_request_release(flowie_endpoint_connection_t *connection,
                                                    flowie_reply_request_t *request) {
  if (!connection || !request) return;
  if (request->preserve_on_terminal_error && connection->terminal_reply_count != 0u)
    connection->terminal_reply_count -= 1u;
  if (request->connection_reserved_bytes != 0u) {
    (void)flowie_io_budget_release(&connection->send_budget, request->connection_reserved_bytes);
    request->connection_reserved_bytes = 0u;
  }
  flowie_reply_request_release(connection->endpoint, request);
}

static void flowie_connection_fail_reply_queue(flowie_endpoint_connection_t *connection) {
  flowie_reply_request_t *request = NULL;
  if (!connection || !connection->send_queue_initialized) return;
  while (deque_pop_front(&connection->send_queue, &request) == STL_OK)
    flowie_connection_reply_request_release(connection, request);
  connection->queued_control_replies = 0u;
}

static void flowie_connection_mark_closing(flowie_endpoint_connection_t *connection, int status) {
  connection->closing = 1;
  if (connection->send_budget_initialized) flowie_io_budget_close(&connection->send_budget);
  if (connection->cluster_await_active)
    (void)coro_executor_await_complete(flowie_connection_execution(connection)->executor,
                                       connection->cluster_await, status);
  flowie_connection_fail_reply_queue(connection);
}

static void flowie_connection_close(flowie_endpoint_connection_t *connection, int status) {
  if (!connection) return;
  flowie_connection_mark_closing(connection, status);
  if (connection->network.slot != 0u)
    (void)flowie_server_close(flowie_connection_server(connection), connection->network, status);
}

static void flowie_connection_close_after_terminal_replies(flowie_endpoint_connection_t *connection,
                                                           int status) {
  if (!connection) return;
  if (connection->terminal_reply_count == 0u) {
    flowie_connection_close(connection, status);
    return;
  }
  connection->close_when_replies_drain = 1;
  connection->close_when_replies_drain_status = status;
}

static int flowie_endpoint_counter_inc(atomic_uint_fast64_t *counter, uint_fast64_t *out_total) {
  uint_fast64_t current = atomic_load_explicit(counter, memory_order_relaxed);
  while (current != UINT_FAST64_MAX) {
    if (atomic_compare_exchange_weak_explicit(counter, &current, current + 1u,
                                              memory_order_release, memory_order_relaxed)) {
      if (out_total) *out_total = current + 1u;
      return 1;
    }
  }
  if (out_total) *out_total = UINT_FAST64_MAX;
  return 0;
}

static void flowie_slow_subscriber_disconnect(flowie_endpoint_connection_t *connection,
                                              int status) {
  uint_fast64_t total = 0u;
  int incremented;
  if (!connection || connection->closing) return;
  incremented = flowie_endpoint_counter_inc(&connection->endpoint->slow_subscriber_disconnects,
                                            &total);
  if (incremented && (total & (total - 1u)) == 0u)
    SALTS_LOG_WARNF(tlog_peek_default(), "Flowie.Endpoint",
                    "slow-subscriber-isolation status={} reason={} total_disconnects={} "
                    "outbound_qos_inflight={} client_receive_maximum={} queued_replies={} "
                    "max_inflight_per_session={} send_hwm_bytes={} action=connection-closed",
                    status, error_code_string(status), (unsigned long long)total,
                    (unsigned int)connection->outbound_qos_inflight,
                    (unsigned int)connection->client_receive_maximum,
                    (unsigned long long)(connection->send_queue_initialized
                                             ? deque_size(&connection->send_queue)
                                             : 0u),
                    (unsigned long long)connection->endpoint->max_inflight_per_session,
                    (unsigned long long)connection->endpoint->send_hwm_bytes);
  flowie_connection_close(connection, status);
}

static int flowie_reply_packet_validate(flowie_endpoint_connection_t *connection,
                                        const uint8_t *packet, size_t packet_size) {
  flowie_mqtt_parse_options_t options = FLOWIE_MQTT_PARSE_OPTIONS_INIT;
  flowie_mqtt_packet_view_t envelope = FLOWIE_MQTT_PACKET_VIEW_INIT;
  flowie_mqtt_control_packet_view_t control = FLOWIE_MQTT_CONTROL_PACKET_VIEW_INIT;
  flowie_mqtt_publish_view_t publish = FLOWIE_MQTT_PUBLISH_VIEW_INIT;
  size_t consumed = 0u;
  int rc;
  if (!connection || connection->version == FLOWIE_MQTT_VERSION_UNSPECIFIED || !packet ||
      packet_size == 0u)
    return SALTS_EBUSY;
  if (packet_size > connection->client_maximum_packet_size) return SALTS_EMSGSIZE;
  options.version = connection->version;
  options.max_packet_size = connection->endpoint->max_packet_size;
  rc = flowie_mqtt_packet_parse(packet, packet_size, &options, &envelope, &consumed, NULL);
  if (rc != FLOWIE_MQTT_PARSE_OK || consumed != packet_size) return SALTS_EPROTO;
  if (envelope.type == FLOWIE_MQTT_PACKET_PUBLISH) {
    if (!connection->connack_admitted) return SALTS_EBUSY;
    return flowie_mqtt_publish_parse(&envelope, &publish) == FLOWIE_MQTT_PARSE_OK ? SALTS_OK
                                                                                  : SALTS_EPROTO;
  }
  rc = flowie_mqtt_control_packet_parse(&envelope, &control);
  if (rc != FLOWIE_MQTT_PARSE_OK) return SALTS_EPROTO;
  if (control.type == FLOWIE_MQTT_PACKET_CONNACK) {
    if (connection->connack_admitted) return SALTS_EPROTO;
  } else if (control.type != FLOWIE_MQTT_PACKET_AUTH && !connection->connack_admitted) {
    return SALTS_EBUSY;
  }
  return SALTS_OK;
}

static int flowie_fanout_target_identifier_add(flowie_fanout_target_t *target,
                                               uint32_t identifier) {
  if (!target || !target->subscription_identifiers) return SALTS_EINVAL;
  if (identifier == 0u) return SALTS_OK;
  for (size_t i = 0u; i < vec_size(target->subscription_identifiers); ++i) {
    const uint32_t *existing = (const uint32_t *)vec_at_const(target->subscription_identifiers, i);
    if (existing && *existing == identifier) return SALTS_OK;
  }
  return flowie_stl_error(vec_push(target->subscription_identifiers, &identifier));
}

static int flowie_fanout_target_identifiers_init(flowie_fanout_target_t *target) {
  int rc;
  if (!target || target->subscription_identifiers) return SALTS_EINVAL;
  target->subscription_identifiers = (vec_t *)calloc(1u, sizeof(vec_t));
  if (!target->subscription_identifiers) return SALTS_ENOMEM;
  rc = flowie_stl_error(vec_init_bytes(target->subscription_identifiers, sizeof(uint32_t),
                                       _Alignof(uint32_t), SIZE_MAX));
  if (rc != SALTS_OK) {
    free(target->subscription_identifiers);
    target->subscription_identifiers = NULL;
  }
  return rc;
}

static void flowie_fanout_target_identifiers_destroy(flowie_fanout_target_t *target) {
  if (!target || !target->subscription_identifiers) return;
  vec_destroy(target->subscription_identifiers);
  free(target->subscription_identifiers);
  target->subscription_identifiers = NULL;
}

static void flowie_fanout_targets_destroy(vec_t *targets) {
  if (!targets) return;
  for (size_t i = 0u; i < vec_size(targets); ++i) {
    flowie_fanout_target_t *target = (flowie_fanout_target_t *)vec_at(targets, i);
    flowie_fanout_target_identifiers_destroy(target);
  }
  vec_destroy(targets);
}

static int flowie_fanout_target_add(vec_t *targets, flowie_bitmap_index_t *selected,
                                    hash_map_t *target_index,
                                    const flowie_subscription_member_t *member, int merge) {
  flowie_fanout_target_t *existing;
  flowie_fanout_target_t target;
  size_t index;
  int rc;
  int selected_contains = 0;
  if (!targets || !member || !member->session) return SALTS_EINVAL;
  existing = NULL;
  if (merge && selected) {
    rc = flowie_bitmap_index_contains(selected, member->session_id, &selected_contains);
    if (rc != SALTS_OK) return rc;
  }
  if (selected_contains) {
    const size_t *found = (const size_t *)hash_map_get_const(target_index, &member->session_id);
    if (!found) return SALTS_EPROTO;
    existing = (flowie_fanout_target_t *)vec_at(targets, *found);
    if (!existing || existing->session != member->session) return SALTS_EPROTO;
  }
  if (existing) {
    if (member->qos > existing->qos) existing->qos = member->qos;
    if (member->retain_as_published) existing->retain_as_published = 1u;
    return flowie_fanout_target_identifier_add(existing, member->subscription_identifier);
  }
  memset(&target, 0, sizeof(target));
  rc = flowie_fanout_target_identifiers_init(&target);
  if (rc != SALTS_OK) return rc;
  target.session = member->session;
  target.qos = member->qos;
  target.retain_as_published = member->retain_as_published;
  rc = flowie_fanout_target_identifier_add(&target, member->subscription_identifier);
  if (rc != SALTS_OK) {
    flowie_fanout_target_identifiers_destroy(&target);
    return rc;
  }
  rc = flowie_stl_error(vec_push(targets, &target));
  if (rc != SALTS_OK) {
    flowie_fanout_target_identifiers_destroy(&target);
    return rc;
  }
  if (!merge) return SALTS_OK;
  index = vec_size(targets) - 1u;
  rc = flowie_stl_error(hash_map_put(target_index, &member->session_id, &index));
  if (rc != SALTS_OK) {
    flowie_fanout_target_t *stored = (flowie_fanout_target_t *)vec_at(targets, index);
    flowie_fanout_target_identifiers_destroy(stored);
    (void)flowie_stl_error(vec_resize(targets, index));
    return rc;
  }
  rc = flowie_bitmap_index_add(selected, member->session_id);
  if (rc == SALTS_OK) return SALTS_OK;
  (void)flowie_stl_error(hash_map_remove(target_index, &member->session_id, NULL));
  {
    flowie_fanout_target_t *stored = (flowie_fanout_target_t *)vec_at(targets, index);
    flowie_fanout_target_identifiers_destroy(stored);
  }
  (void)flowie_stl_error(vec_resize(targets, index));
  return rc;
}

static int flowie_fanout_select(flowie_endpoint_t *endpoint, uint64_t publisher_session_id,
                                flowie_mqtt_span_t topic, uint8_t publish_qos, vec_t *targets) {
  int rc;
  flowie_bitmap_index_t *normal_selected = NULL;
  hash_map_t target_index = {0};
  vec_t matched_entries = {0};
  if (!endpoint || !topic.data || topic.size == 0u || !targets) return SALTS_EINVAL;
  if (!endpoint->subscription_index_valid) {
    uint_fast64_t total = 0u;
    int incremented;
    rc = flowie_subscription_index_rebuild(endpoint);
    incremented = flowie_endpoint_counter_inc(&endpoint->subscription_index_rebuilds, &total);
    if (rc != SALTS_OK || (incremented && (total & (total - 1u)) == 0u))
      SALTS_LOG_WARNF(tlog_peek_default(), "Flowie.Endpoint",
                      "subscription-index-rebuild total_rebuilds={} sessions={} entries={} "
                      "status={} reason={}",
                      (unsigned long long)total,
                      (unsigned long long)vec_size(&endpoint->sessions),
                      (unsigned long long)vec_size(&endpoint->subscription_index), rc,
                      error_code_string(rc));
    if (rc != SALTS_OK) return rc;
  }
  rc = flowie_bitmap_index_create(endpoint->max_sessions, &normal_selected);
  if (rc != SALTS_OK) return rc;
  rc = flowie_stl_error(hash_map_init_bytes(&target_index, sizeof(uint64_t), _Alignof(uint64_t),
                                            sizeof(size_t), _Alignof(size_t), SIZE_MAX, hash_bytes,
                                            hash_key_equal, NULL));
  if (rc != SALTS_OK) {
    flowie_bitmap_index_destroy(normal_selected);
    return rc;
  }
  rc = flowie_stl_error(
      vec_init_bytes(&matched_entries, sizeof(size_t), _Alignof(size_t), SIZE_MAX));
  if (rc != SALTS_OK) {
    hash_map_destroy(&target_index);
    flowie_bitmap_index_destroy(normal_selected);
    return rc;
  }
  rc = flowie_topic_index_match(&endpoint->subscription_topics, topic, &matched_entries);
  if (rc != SALTS_OK) goto done;
  for (size_t match_index = 0u; match_index < vec_size(&matched_entries); ++match_index) {
    const size_t *entry_index = (const size_t *)vec_at_const(&matched_entries, match_index);
    flowie_subscription_entry_t *entry =
        entry_index
            ? (flowie_subscription_entry_t *)vec_at(&endpoint->subscription_index, *entry_index)
            : NULL;
    flowie_mqtt_span_t filter;
    int matched = 0;
    if (!entry || !entry->filter || !entry->session_ids) {
      rc = SALTS_EPROTO;
      goto done;
    }
    filter.data = (const uint8_t *)entry->filter;
    filter.size = tstr_len(entry->filter);
    rc = flowie_mqtt_topic_matches(filter, topic, &matched);
    if (rc != FLOWIE_MQTT_PARSE_OK) {
      rc = SALTS_EPROTO;
      goto done;
    }
    if (!matched) continue;
    if (!entry->shared) {
      flowie_pattern_selection_iterator_t selection = FLOWIE_PATTERN_SELECTION_ITERATOR_INIT;
      size_t member_index;
      rc = flowie_pattern_selection_begin(&entry->selector, FLOWIE_PATTERN_SELECT_FAN_OUT,
                                          vec_size(&entry->members), &selection);
      if (rc == SALTS_ENOENT) continue;
      if (rc != SALTS_OK) goto done;
      while ((rc = flowie_pattern_selection_next(&selection, &member_index)) == SALTS_OK) {
        const flowie_subscription_member_t *member =
            (const flowie_subscription_member_t *)vec_at_const(&entry->members, member_index);
        int present = 0;
        if (!member || !member->session ||
            flowie_bitmap_index_contains(entry->session_ids, member->session_id, &present) !=
                SALTS_OK ||
            !present) {
          rc = SALTS_EPROTO;
          goto done;
        }
        if (member->no_local && member->session_id == publisher_session_id) continue;
        rc = flowie_fanout_target_add(targets, normal_selected, &target_index, member, 1);
        if (rc != SALTS_OK) goto done;
      }
      if (rc != SALTS_ENOENT) goto done;
      rc = SALTS_OK;
    } else {
      const flowie_subscription_member_t *selected = NULL;
      const flowie_subscription_member_t *offline = NULL;
      size_t member_count = 0u;
      flowie_pattern_selection_iterator_t selection = FLOWIE_PATTERN_SELECTION_ITERATOR_INIT;
      size_t candidate_index;
      rc = flowie_bitmap_index_count(entry->session_ids, &member_count);
      if (rc != SALTS_OK) goto done;
      if (member_count == 0u) continue;
      rc = flowie_pattern_selection_begin(&entry->selector, FLOWIE_PATTERN_SELECT_ROUND_ROBIN,
                                          member_count, &selection);
      if (rc != SALTS_OK) goto done;
      while ((rc = flowie_pattern_selection_next(&selection, &candidate_index)) == SALTS_OK) {
        uint64_t session_id;
        const size_t *member_index;
        const flowie_subscription_member_t *member = NULL;
        flowie_protocol_route_t route = FLOWIE_PROTOCOL_ROUTE_INIT;
        int route_status;
        if (flowie_bitmap_index_select(entry->session_ids, candidate_index, &session_id) !=
            SALTS_OK) {
          rc = SALTS_EPROTO;
          goto done;
        }
        member_index = (const size_t *)hash_map_get_const(&entry->member_index, &session_id);
        if (member_index)
          member =
              (const flowie_subscription_member_t *)vec_at_const(&entry->members, *member_index);
        if (!member || !member->session || member->session_id != session_id) {
          rc = SALTS_EPROTO;
          goto done;
        }
        if (member->no_local && member->session_id == publisher_session_id) continue;
        route_status = flowie_session_owner_route(member->session->owner, &route);
        if (route_status == SALTS_OK) {
          if (flowie_connection_find(endpoint, &route)) {
            selected = member;
            break;
          }
        } else if (route_status != SALTS_EBUSY) {
          rc = route_status;
          goto done;
        }
        if (!offline && publish_qos != 0u && member->qos != 0u) {
          flowie_session_snapshot_t snapshot = FLOWIE_SESSION_SNAPSHOT_INIT;
          rc = flowie_session_owner_snapshot(member->session->owner, &snapshot);
          if (rc != SALTS_OK) goto done;
          if (snapshot.session_expiry_interval != 0u &&
              snapshot.inflight_count < snapshot.inflight_capacity &&
              (member->session->expiry_deadline_ns == 0u ||
               member->session->expiry_deadline_ns > hrtime()))
            offline = member;
        }
      }
      if (rc == SALTS_ENOENT) rc = SALTS_OK;
      if (rc != SALTS_OK) goto done;
      if (!selected) selected = offline;
      if (selected) {
        rc = flowie_fanout_target_add(targets, NULL, NULL, selected, 0);
        if (rc != SALTS_OK) goto done;
      }
    }
  }
  {
    size_t selected_count = 0u;
    rc = flowie_bitmap_index_count(normal_selected, &selected_count);
    if (rc == SALTS_OK && selected_count != hash_map_size(&target_index)) rc = SALTS_EPROTO;
  }

done:
  vec_destroy(&matched_entries);
  hash_map_destroy(&target_index);
  flowie_bitmap_index_destroy(normal_selected);
  return rc;
}

static int flowie_publish_forward_properties(const flowie_mqtt_publish_view_t *publish,
                                             int override_expiry, uint32_t expiry_interval,
                                             tstr *out) {
  flowie_mqtt_property_iterator_t iterator = FLOWIE_MQTT_PROPERTY_ITERATOR_INIT;
  flowie_mqtt_property_view_t property = FLOWIE_MQTT_PROPERTY_VIEW_INIT;
  tstr filtered;
  size_t written = 0u;
  int rc;
  if (!publish || !out) return SALTS_EINVAL;
  *out = NULL;
  filtered = tstr_new_len(NULL, publish->properties.values.size);
  if (!filtered) return SALTS_ENOMEM;
  rc = flowie_mqtt_property_iterator_init(&publish->properties, &iterator);
  if (rc != FLOWIE_MQTT_PARSE_OK) {
    tstr_free(filtered);
    return SALTS_EPROTO;
  }
  for (;;) {
    const uint8_t *begin = iterator.cursor;
    rc = flowie_mqtt_property_iterator_next(&iterator, &property);
    if (rc == FLOWIE_MQTT_PARSE_NEED_MORE) break;
    if (rc != FLOWIE_MQTT_PARSE_OK || !begin || iterator.cursor < begin) {
      tstr_free(filtered);
      return SALTS_EPROTO;
    }
    if (property.identifier == FLOWIE_MQTT_PROPERTY_TOPIC_ALIAS ||
        property.identifier == FLOWIE_MQTT_PROPERTY_SUBSCRIPTION_IDENTIFIER)
      continue;
    if (override_expiry && property.identifier == FLOWIE_MQTT_PROPERTY_MESSAGE_EXPIRY_INTERVAL) {
      size_t property_size = (size_t)(iterator.cursor - begin);
      if (property_size < sizeof(uint32_t)) {
        tstr_free(filtered);
        return SALTS_EPROTO;
      }
      memcpy(filtered + written, begin, property_size - sizeof(uint32_t));
      filtered[written + property_size - 4u] = (char)(expiry_interval >> 24u);
      filtered[written + property_size - 3u] = (char)(expiry_interval >> 16u);
      filtered[written + property_size - 2u] = (char)(expiry_interval >> 8u);
      filtered[written + property_size - 1u] = (char)expiry_interval;
      written += property_size;
    } else {
      memcpy(filtered + written, begin, (size_t)(iterator.cursor - begin));
      written += (size_t)(iterator.cursor - begin);
    }
  }
  if (!tstr_set_len_checked(filtered, written)) {
    tstr_free(filtered);
    return SALTS_ERANGE;
  }
  *out = filtered;
  return SALTS_OK;
}

static void flowie_fanout_deliveries_release(flowie_endpoint_t *endpoint, vec_t *deliveries,
                                             int cancel) {
  if (!deliveries) return;
  for (size_t i = 0u; i < vec_size(deliveries); ++i) {
    flowie_fanout_delivery_t *delivery = (flowie_fanout_delivery_t *)vec_at(deliveries, i);
    if (!delivery) continue;
    if (cancel && delivery->request && !endpoint->persistence_enabled &&
        delivery->packet_id != 0u && delivery->session)
      (void)flowie_session_owner_delivery_cancel(delivery->session->owner, delivery->packet_id);
    if (delivery->request) flowie_reply_request_release(endpoint, delivery->request);
  }
  vec_destroy(deliveries);
}

static size_t flowie_mqtt_vbi_write(uint8_t *output, uint32_t value) {
  size_t written = 0u;
  do {
    uint8_t byte = (uint8_t)(value % 128u);
    value /= 128u;
    if (value != 0u) byte |= UINT8_C(0x80);
    output[written++] = byte;
  } while (value != 0u);
  return written;
}

static int flowie_fanout_properties(const flowie_fanout_target_t *target, tstr forwarded_properties,
                                    tstr *out) {
  size_t identifier_count;
  size_t capacity;
  size_t written;
  tstr properties;
  if (!target || !target->subscription_identifiers || !forwarded_properties || !out)
    return SALTS_EINVAL;
  *out = NULL;
  identifier_count = vec_size(target->subscription_identifiers);
  if (identifier_count > (SIZE_MAX - tstr_len(forwarded_properties)) / 5u) return SALTS_ERANGE;
  capacity = tstr_len(forwarded_properties) + identifier_count * 5u;
  properties = tstr_new_len(NULL, capacity);
  if (!properties) return SALTS_ENOMEM;
  written = tstr_len(forwarded_properties);
  if (written != 0u) memcpy(properties, forwarded_properties, written);
  for (size_t i = 0u; i < identifier_count; ++i) {
    const uint32_t *identifier =
        (const uint32_t *)vec_at_const(target->subscription_identifiers, i);
    if (!identifier || *identifier == 0u || *identifier > FLOWIE_MQTT_MAX_REMAINING_LENGTH) {
      tstr_free(properties);
      return SALTS_EPROTO;
    }
    properties[written++] = (char)FLOWIE_MQTT_PROPERTY_SUBSCRIPTION_IDENTIFIER;
    written += flowie_mqtt_vbi_write((uint8_t *)properties + written, *identifier);
  }
  if (!tstr_set_len_checked(properties, written)) {
    tstr_free(properties);
    return SALTS_ERANGE;
  }
  *out = properties;
  return SALTS_OK;
}

static int flowie_fanout_delivery_build(flowie_endpoint_t *endpoint,
                                        const flowie_fanout_target_t *target,
                                        const flowie_mqtt_packet_view_t *packet,
                                        const flowie_mqtt_publish_view_t *publish,
                                        tstr forwarded_properties, int retained_replay,
                                        uint64_t expiry_at_epoch_seconds,
                                        flowie_fanout_delivery_t *delivery) {
  flowie_session_snapshot_t snapshot = FLOWIE_SESSION_SNAPSHOT_INIT;
  flowie_protocol_route_t route = FLOWIE_PROTOCOL_ROUTE_INIT;
  flowie_mqtt_publish_packet_t outbound = FLOWIE_MQTT_PUBLISH_PACKET_INIT;
  flowie_endpoint_connection_t *connection = NULL;
  flowie_session_owner_t *owner;
  flowie_session_owner_t *staged = NULL;
  tstr outbound_properties = NULL;
  flowie_reply_request_t *request = NULL;
  size_t capacity;
  size_t written = 0u;
  uint16_t packet_id = 0u;
  uint8_t qos;
  int online;
  int client_size_limited;
  int rc;
  if (!endpoint || !target || !packet || !publish || !delivery) return SALTS_EINVAL;
  owner = target->session->owner;
  rc = flowie_session_owner_snapshot(owner, &snapshot);
  if (rc != SALTS_OK) goto fail;
  qos = publish->qos < target->qos ? publish->qos : target->qos;
  online = 0;
  if (snapshot.active) {
    rc = flowie_session_owner_route(owner, &route);
    if (rc != SALTS_OK) goto fail;
    connection = flowie_connection_find(endpoint, &route);
    online = connection != NULL;
  }
  if (!online && (qos == 0u || snapshot.session_expiry_interval == 0u)) {
    rc = SALTS_ENOTCONN;
    goto fail;
  }
  if (!target->subscription_identifiers) {
    rc = SALTS_EINVAL;
    goto fail;
  }
  if (packet->packet.size > SIZE_MAX - 8u ||
      vec_size(target->subscription_identifiers) > (SIZE_MAX - packet->packet.size - 8u) / 5u) {
    rc = SALTS_ERANGE;
    goto fail;
  }
  capacity = packet->packet.size + vec_size(target->subscription_identifiers) * 5u + 8u;
  client_size_limited = connection && capacity > connection->client_maximum_packet_size;
  if (client_size_limited) capacity = connection->client_maximum_packet_size;
  request = (flowie_reply_request_t *)calloc(1u, sizeof(*request));
  if (!request) {
    rc = SALTS_ENOMEM;
    goto fail;
  }
  request->packet = tstr_new_len(NULL, capacity);
  if (!request->packet) {
    rc = SALTS_ENOMEM;
    goto fail;
  }
  outbound.version = snapshot.version;
  outbound.qos = qos;
  outbound.retain = (uint8_t)(retained_replay || (publish->retain && target->retain_as_published));
  outbound.packet_id = qos != 0u ? 1u : 0u;
  outbound.topic = publish->topic;
  outbound.payload = publish->payload;
  if (snapshot.version == FLOWIE_MQTT_VERSION_5 && packet->version == FLOWIE_MQTT_VERSION_5) {
    rc = flowie_fanout_properties(target, forwarded_properties, &outbound_properties);
    if (rc != SALTS_OK) goto fail;
    outbound.properties.data = (const uint8_t *)outbound_properties;
    outbound.properties.size = tstr_len(outbound_properties);
  }
  rc = flowie_mqtt_publish_packet_encode(&outbound, (uint8_t *)request->packet, capacity, &written);
  tstr_freep(&outbound_properties);
  if (rc != FLOWIE_MQTT_PARSE_OK || !tstr_set_len_checked(request->packet, written)) {
    rc = client_size_limited && rc == FLOWIE_MQTT_PARSE_TOO_LARGE ? SALTS_EMSGSIZE : SALTS_EPROTO;
    goto fail;
  }
  if (qos != 0u) {
    size_t remaining_length_end = 1u;
    size_t packet_id_offset;
    /* Size admission precedes reserving a real ID or changing persistent state. */
    if (endpoint->persistence_enabled) {
      staged = flowie_session_owner_clone(owner);
      if (!staged) {
        rc = SALTS_ENOMEM;
        goto fail;
      }
      owner = staged;
    }
    rc = flowie_session_owner_delivery_reserve(owner, qos, &packet_id);
    if (rc != SALTS_OK) goto fail;
    /* The encoder already validated the Remaining Length and topic. */
    while (((uint8_t)request->packet[remaining_length_end] & UINT8_C(0x80)) != 0u)
      ++remaining_length_end;
    packet_id_offset = (remaining_length_end + 1u) + (2u + outbound.topic.size);
    request->packet[packet_id_offset] = (char)(packet_id >> 8u);
    request->packet[packet_id_offset + 1u] = (char)packet_id;
    rc = flowie_session_owner_delivery_commit_queued(
        owner, packet_id, (flowie_mqtt_span_t){(const uint8_t *)request->packet, written},
        expiry_at_epoch_seconds);
    if (rc != SALTS_OK) goto fail;
    if (staged) {
      rc = flowie_session_commit_staged(endpoint, target->session, staged, NULL,
                                        target->session->expiry_at_epoch_seconds,
                                        target->session->will_at_epoch_seconds);
      if (rc != SALTS_OK) goto fail;
      staged = NULL;
    }
  }
  request->kind = FLOWIE_REPLY_PACKET;
  request->subscriber_delivery = 1;
  request->qos_delivery = packet_id != 0u;
  request->first_delivery_attempt = request->qos_delivery;
  request->delivery_session = target->session;
  request->delivery_packet_id = packet_id;
  request->expiry_at_epoch_seconds = expiry_at_epoch_seconds;
  request->protocol_version = snapshot.version;
  request->route = route;
  request->route.size = sizeof(request->route);
  delivery->session = target->session;
  delivery->request = request;
  delivery->packet_id = packet_id;
  delivery->online = (uint8_t)online;
  flowie_session_owner_destroy(staged);
  return SALTS_OK;

fail:
  tstr_freep(&outbound_properties);
  flowie_reply_request_release(endpoint, request);
  if (packet_id != 0u && owner) (void)flowie_session_owner_delivery_cancel(owner, packet_id);
  flowie_session_owner_destroy(staged);
  return rc;
}

static int flowie_session_subscription_exists(const flowie_session_owner_t *owner,
                                              flowie_mqtt_span_t filter, int *exists) {
  flowie_session_snapshot_t snapshot = FLOWIE_SESSION_SNAPSHOT_INIT;
  int rc;
  if (!owner || !exists) return SALTS_EINVAL;
  *exists = 0;
  rc = flowie_session_owner_snapshot(owner, &snapshot);
  if (rc != SALTS_OK) return rc;
  for (size_t i = 0u; i < snapshot.subscription_count; ++i) {
    flowie_session_subscription_t subscription = FLOWIE_SESSION_SUBSCRIPTION_INIT;
    rc = flowie_session_owner_subscription_at(owner, i, &subscription);
    if (rc != SALTS_OK) return rc;
    if (subscription.filter.size == filter.size &&
        memcmp(subscription.filter.data, filter.data, filter.size) == 0) {
      *exists = 1;
      break;
    }
  }
  return SALTS_OK;
}

static int flowie_retained_delivery_enqueue(flowie_endpoint_t *endpoint,
                                            flowie_fanout_delivery_t *delivery) {
  size_t bytes;
  int rc;
  if (!endpoint || !delivery || !delivery->request || !flowie_reply_packet_data(delivery->request))
    return SALTS_EINVAL;
  bytes = flowie_reply_packet_size(delivery->request);
  rc = flowie_io_budget_acquire(&endpoint->send_budget, bytes);
  if (rc != SALTS_OK) goto fail;
  delivery->request->reserved_bytes = bytes;
  rc = flowie_reply_enqueue(endpoint, delivery->request);
  if (rc == SALTS_OK) {
    delivery->request = NULL;
    return SALTS_OK;
  }
  delivery->request = NULL;
fail:
  if (!endpoint->persistence_enabled && delivery->packet_id != 0u && delivery->session)
    (void)flowie_session_owner_delivery_cancel(delivery->session->owner, delivery->packet_id);
  if (delivery->request) flowie_reply_request_release(endpoint, delivery->request);
  delivery->request = NULL;
  return rc;
}

static const uint8_t flowie_system_version_topic[] = "$SYS/broker/version";

static int flowie_system_topic_is_version(flowie_mqtt_span_t topic) {
  return topic.size == sizeof(flowie_system_version_topic) - 1u &&
         memcmp(topic.data, flowie_system_version_topic, topic.size) == 0;
}

static int flowie_system_version_replay(flowie_endpoint_connection_t *connection,
                                        flowie_mqtt_span_t filter, uint32_t subscription_id) {
  static const uint8_t version[] = "Flowie " FLOWIE_BROKER_VERSION;
  flowie_mqtt_publish_packet_t publish = FLOWIE_MQTT_PUBLISH_PACKET_INIT;
  flowie_reply_request_t *request;
  uint8_t properties[5];
  uint8_t wire[sizeof(flowie_system_version_topic) + sizeof(version) + 16u];
  size_t written;
  int matched;
  int rc;
  publish.topic =
      (flowie_mqtt_span_t){flowie_system_version_topic, sizeof(flowie_system_version_topic) - 1u};
  rc = flowie_mqtt_topic_matches(filter, publish.topic, &matched);
  if (rc != FLOWIE_MQTT_PARSE_OK) return SALTS_EPROTO;
  if (!matched) return SALTS_OK;
  publish.version = connection->version;
  publish.retain = 1u;
  publish.payload = (flowie_mqtt_span_t){version, sizeof(version) - 1u};
  if (publish.version == FLOWIE_MQTT_VERSION_5 && subscription_id != 0u) {
    properties[0] = FLOWIE_MQTT_PROPERTY_SUBSCRIPTION_IDENTIFIER;
    publish.properties = (flowie_mqtt_span_t){
        properties, 1u + flowie_mqtt_vbi_write(properties + 1u, subscription_id)};
  }
  rc = flowie_mqtt_publish_packet_encode(&publish, wire, sizeof(wire), &written);
  if (rc != FLOWIE_MQTT_PARSE_OK) return SALTS_EPROTO;
  if (written > connection->client_maximum_packet_size ||
      written > connection->endpoint->max_packet_size)
    return SALTS_OK;
  rc = flowie_reply_wire_request_create(connection->endpoint, &connection->route,
                                        (flowie_mqtt_span_t){wire, written}, 0, NULL, 0u, 0u,
                                        publish.version, 0, &request);
  if (rc != SALTS_OK) return rc;
  request->subscriber_delivery = 1;
  return flowie_reply_enqueue(connection->endpoint, request);
}

static int flowie_retained_replay_subscription(flowie_endpoint_connection_t *connection,
                                               const flowie_mqtt_subscription_view_t *subscription,
                                               uint32_t subscription_identifier, int existed) {
  flowie_endpoint_t *endpoint;
  uint64_t now;
  size_t index = 0u;
  int rc = SALTS_OK;
  if (!connection || !connection->session || !subscription) return SALTS_EINVAL;
  endpoint = connection->endpoint;
  if (subscription->filter.size >= sizeof("$share/") - 1u &&
      memcmp(subscription->filter.data, "$share/", sizeof("$share/") - 1u) == 0)
    return SALTS_OK;
  if (subscription->retain_handling == 2u || (subscription->retain_handling == 1u && existed))
    return SALTS_OK;
  rc = flowie_system_version_replay(connection, subscription->filter, subscription_identifier);
  if (rc != SALTS_OK) return rc;
  now = flowie_security_now_epoch_seconds();
  if (now == 0u) return SALTS_EIO;
  while (index < vec_size(&endpoint->retained_messages)) {
    flowie_retained_message_t *retained =
        (flowie_retained_message_t *)vec_at(&endpoint->retained_messages, index);
    flowie_mqtt_parse_options_t options = FLOWIE_MQTT_PARSE_OPTIONS_INIT;
    flowie_mqtt_packet_view_t packet = FLOWIE_MQTT_PACKET_VIEW_INIT;
    flowie_mqtt_publish_view_t publish = FLOWIE_MQTT_PUBLISH_VIEW_INIT;
    flowie_fanout_target_t target;
    flowie_fanout_delivery_t delivery;
    flowie_mqtt_span_t retained_topic;
    tstr properties = NULL;
    size_t consumed = 0u;
    int matched = 0;
    if (!retained || !retained->topic || !retained->packet) return SALTS_EPROTO;
    retained_topic =
        (flowie_mqtt_span_t){(const uint8_t *)retained->topic, tstr_len(retained->topic)};
    if (retained->expiry_at_epoch_seconds != 0u && retained->expiry_at_epoch_seconds <= now) {
      rc = flowie_retained_message_remove(endpoint, retained_topic);
      if (rc != SALTS_OK) return rc;
      continue;
    }
    if (flowie_system_topic_is_version(retained_topic)) {
      ++index;
      continue;
    }
    rc = flowie_mqtt_topic_matches(subscription->filter, retained_topic, &matched);
    if (rc != FLOWIE_MQTT_PARSE_OK) return SALTS_EPROTO;
    if (!matched || (subscription->no_local &&
                     retained->publisher_session_id == connection->route.session_id)) {
      ++index;
      continue;
    }
    options.version = retained->version;
    options.max_packet_size = endpoint->max_packet_size;
    rc = flowie_mqtt_packet_parse((const uint8_t *)retained->packet, tstr_len(retained->packet),
                                  &options, &packet, &consumed, NULL);
    if (rc != FLOWIE_MQTT_PARSE_OK || consumed != tstr_len(retained->packet) ||
        flowie_mqtt_publish_parse(&packet, &publish) != FLOWIE_MQTT_PARSE_OK)
      return SALTS_EPROTO;
    {
      uint64_t remaining =
          retained->expiry_at_epoch_seconds == 0u ? 0u : retained->expiry_at_epoch_seconds - now;
      rc = flowie_publish_forward_properties(
          &publish, retained->expiry_at_epoch_seconds != 0u,
          remaining > UINT32_MAX ? UINT32_MAX : (uint32_t)remaining, &properties);
    }
    if (rc != SALTS_OK) return rc;
    memset(&target, 0, sizeof(target));
    rc = flowie_fanout_target_identifiers_init(&target);
    if (rc != SALTS_OK) {
      tstr_freep(&properties);
      return rc;
    }
    target.session = connection->session;
    target.qos = subscription->qos;
    rc = flowie_fanout_target_identifier_add(&target, subscription_identifier);
    if (rc != SALTS_OK) {
      flowie_fanout_target_identifiers_destroy(&target);
      tstr_freep(&properties);
      return rc;
    }
    memset(&delivery, 0, sizeof(delivery));
    rc = flowie_fanout_delivery_build(endpoint, &target, &packet, &publish, properties, 1,
                                      retained->expiry_at_epoch_seconds, &delivery);
    flowie_fanout_target_identifiers_destroy(&target);
    tstr_freep(&properties);
    if (rc == SALTS_EMSGSIZE) {
      ++index;
      continue;
    }
    if (rc == SALTS_ENOSPC) {
      flowie_slow_subscriber_disconnect(connection, rc);
      return SALTS_OK;
    }
    if (rc != SALTS_OK) return rc;
    rc = flowie_retained_delivery_enqueue(endpoint, &delivery);
    if (rc != SALTS_OK) return rc;
    ++index;
  }
  return SALTS_OK;
}

static int flowie_fanout_batch_admit(flowie_endpoint_t *endpoint, flowie_reply_request_t *fanout,
                                     vec_t *deliveries) {
  size_t count = vec_size(deliveries);
  int first_error = SALTS_OK;
  if (!endpoint || !fanout || !deliveries) return SALTS_EINVAL;
  (void)flowie_io_budget_release(&endpoint->send_budget, fanout->reserved_bytes);
  fanout->reserved_bytes = 0u;

  /* The endpoint reservation is atomic for the batch. Peer HWM decisions are
   * deliberately local and happen only after every delivery owns its aggregate slot. */
  for (size_t i = 0u; i < count; ++i) {
    flowie_fanout_delivery_t *delivery = (flowie_fanout_delivery_t *)vec_at(deliveries, i);
    size_t bytes;
    if (!delivery || !delivery->request || !flowie_reply_packet_data(delivery->request))
      return SALTS_EPROTO;
    if (!delivery->online) continue;
    bytes = flowie_reply_packet_size(delivery->request);
    first_error = flowie_io_budget_acquire(&endpoint->send_budget, bytes);
    if (first_error != SALTS_OK) return first_error;
    delivery->request->reserved_bytes = bytes;
  }

  for (size_t i = 0u; i < count; ++i) {
    flowie_fanout_delivery_t *delivery = (flowie_fanout_delivery_t *)vec_at(deliveries, i);
    if (!delivery->online) {
      flowie_reply_request_release(endpoint, delivery->request);
      delivery->request = NULL;
      continue;
    }
    flowie_endpoint_connection_t *connection =
        flowie_connection_find(endpoint, &delivery->request->route);
    int handed_off = 0;
    int rc = connection
                 ? flowie_reply_packet_validate(
                       connection, (const uint8_t *)flowie_reply_packet_data(delivery->request),
                       flowie_reply_packet_size(delivery->request))
                 : SALTS_ENOTCONN;
    if (rc == SALTS_OK) {
      handed_off = 1;
      rc = flowie_connection_reply_enqueue(connection, delivery->request);
    }
    if (!handed_off) flowie_reply_request_release(endpoint, delivery->request);
    delivery->request = NULL;
    if (rc == SALTS_OK) continue;
    if (!endpoint->persistence_enabled && delivery->packet_id != 0u && delivery->session)
      (void)flowie_session_owner_delivery_cancel(delivery->session->owner, delivery->packet_id);
    if (rc != SALTS_ENOSPC && rc != SALTS_ENOTCONN && rc != SALTS_ESHUTDOWN &&
        first_error == SALTS_OK)
      first_error = rc;
  }
  return first_error;
}

static int flowie_fanout_apply(flowie_endpoint_t *endpoint, flowie_reply_request_t *request,
                               uint64_t publisher_session_id, flowie_mqtt_version_t version) {
  flowie_mqtt_parse_options_t options = FLOWIE_MQTT_PARSE_OPTIONS_INIT;
  flowie_mqtt_packet_view_t packet = FLOWIE_MQTT_PACKET_VIEW_INIT;
  flowie_mqtt_publish_view_t publish = FLOWIE_MQTT_PUBLISH_VIEW_INIT;
  vec_t targets = {0};
  vec_t deliveries = {0};
  tstr properties = NULL;
  uint64_t expiry_at_epoch_seconds = 0u;
  size_t consumed = 0u;
  int rc;
  if (!endpoint || !request || publisher_session_id == 0u ||
      !flowie_mqtt_version_is_supported(version))
    return SALTS_EINVAL;
  options.version = version;
  options.max_packet_size = endpoint->max_packet_size;
  rc = flowie_mqtt_packet_parse((const uint8_t *)flowie_reply_packet_data(request),
                                flowie_reply_packet_size(request), &options, &packet, &consumed,
                                NULL);
  if (rc != FLOWIE_MQTT_PARSE_OK || consumed != flowie_reply_packet_size(request) ||
      packet.type != FLOWIE_MQTT_PACKET_PUBLISH)
    return SALTS_EPROTO;
  rc = flowie_mqtt_publish_parse(&packet, &publish);
  if (rc != FLOWIE_MQTT_PARSE_OK || publish.topic.size == 0u) return SALTS_ENOTSUP;
  if (flowie_system_topic_is_version(publish.topic)) return SALTS_EPERM;
  if (publish.retain) {
    rc = flowie_retained_message_apply(endpoint, publisher_session_id, &packet, &publish);
    if (rc != SALTS_OK) return rc;
  }
  rc = flowie_publish_expiry_at(&publish, &expiry_at_epoch_seconds);
  if (rc != SALTS_OK) return rc;
  if (expiry_at_epoch_seconds != 0u &&
      expiry_at_epoch_seconds <= flowie_security_now_epoch_seconds()) {
    uint_fast64_t total = 0u;
    if (flowie_endpoint_counter_inc(&endpoint->fanout_skipped_expired, &total) &&
        (total & (total - 1u)) == 0u)
      SALTS_LOG_DEBUGF(tlog_peek_default(), "Flowie.Endpoint",
                       "fanout-skip reason=expired stage=fanout total={} expiry_at={}",
                       (unsigned long long)total, (unsigned long long)expiry_at_epoch_seconds);
    return SALTS_OK;
  }
  rc = flowie_stl_error(vec_init_bytes(&targets, sizeof(flowie_fanout_target_t),
                                       _Alignof(flowie_fanout_target_t), SIZE_MAX));
  if (rc != SALTS_OK) return rc;
  rc = flowie_stl_error(vec_init_bytes(&deliveries, sizeof(flowie_fanout_delivery_t),
                                       _Alignof(flowie_fanout_delivery_t), SIZE_MAX));
  if (rc != SALTS_OK) {
    flowie_fanout_targets_destroy(&targets);
    return rc;
  }
  rc = flowie_fanout_select(endpoint, publisher_session_id, publish.topic, publish.qos, &targets);
  if (rc != SALTS_OK || vec_size(&targets) == 0u) goto done;
  rc = flowie_publish_forward_properties(&publish, 0, 0u, &properties);
  if (rc != SALTS_OK) goto done;
  for (size_t i = 0u; i < vec_size(&targets); ++i) {
    const flowie_fanout_target_t *target =
        (const flowie_fanout_target_t *)vec_at_const(&targets, i);
    flowie_fanout_delivery_t delivery;
    memset(&delivery, 0, sizeof(delivery));
    rc = flowie_fanout_delivery_build(endpoint, target, &packet, &publish, properties, 0,
                                      expiry_at_epoch_seconds, &delivery);
    if (rc == SALTS_EMSGSIZE) {
      uint_fast64_t total = 0u;
      if (flowie_endpoint_counter_inc(&endpoint->fanout_skipped_size_limited, &total) &&
          (total & (total - 1u)) == 0u)
        SALTS_LOG_DEBUGF(tlog_peek_default(), "Flowie.Endpoint",
                         "fanout-skip reason=size-limited total={} target_qos={} publish_qos={}",
                         (unsigned long long)total, (unsigned int)target->qos,
                         (unsigned int)publish.qos);
      rc = SALTS_OK;
      continue;
    }
    if (rc == SALTS_ENOSPC || rc == SALTS_ENOTCONN) {
      flowie_protocol_route_t route = FLOWIE_PROTOCOL_ROUTE_INIT;
      flowie_endpoint_connection_t *slow = NULL;
      if (flowie_session_owner_route(target->session->owner, &route) == SALTS_OK)
        slow = flowie_connection_find(endpoint, &route);
      if (slow && rc == SALTS_ENOSPC) {
        flowie_slow_subscriber_disconnect(slow, SALTS_ENOSPC);
      } else if (rc == SALTS_ENOSPC) {
        uint_fast64_t total = 0u;
        if (flowie_endpoint_counter_inc(&endpoint->fanout_skipped_offline_full, &total) &&
            (total & (total - 1u)) == 0u)
          SALTS_LOG_DEBUGF(tlog_peek_default(), "Flowie.Endpoint",
                           "fanout-skip reason=offline-full total={} target_qos={} publish_qos={}",
                           (unsigned long long)total, (unsigned int)target->qos,
                           (unsigned int)publish.qos);
      } else {
        uint_fast64_t total = 0u;
        if (flowie_endpoint_counter_inc(&endpoint->fanout_skipped_offline, &total) &&
            (total & (total - 1u)) == 0u)
          SALTS_LOG_DEBUGF(tlog_peek_default(), "Flowie.Endpoint",
                           "fanout-skip reason=offline total={} target_qos={} publish_qos={}",
                           (unsigned long long)total, (unsigned int)target->qos,
                           (unsigned int)publish.qos);
      }
      rc = SALTS_OK;
      continue;
    }
    if (rc != SALTS_OK) goto done;
    rc = flowie_stl_error(vec_push(&deliveries, &delivery));
    if (rc != SALTS_OK) {
      if (!endpoint->persistence_enabled && delivery.packet_id != 0u)
        (void)flowie_session_owner_delivery_cancel(delivery.session->owner, delivery.packet_id);
      flowie_reply_request_release(endpoint, delivery.request);
      goto done;
    }
  }
  rc = flowie_fanout_batch_admit(endpoint, request, &deliveries);

done:
  tstr_freep(&properties);
  flowie_fanout_targets_destroy(&targets);
  flowie_fanout_deliveries_release(endpoint, &deliveries, rc != SALTS_OK);
  return rc;
}

static int flowie_will_publish_properties(const flowie_session_snapshot_t *snapshot, tstr *out) {
  flowie_mqtt_property_block_view_t block = FLOWIE_MQTT_PROPERTY_BLOCK_VIEW_INIT;
  flowie_mqtt_property_iterator_t iterator = FLOWIE_MQTT_PROPERTY_ITERATOR_INIT;
  flowie_mqtt_property_view_t property = FLOWIE_MQTT_PROPERTY_VIEW_INIT;
  tstr filtered;
  size_t written = 0u;
  int rc;
  if (out) *out = NULL;
  if (!snapshot || !out) return SALTS_EINVAL;
  filtered = tstr_new_len(NULL, snapshot->will_properties.size);
  if (!filtered) return SALTS_ENOMEM;
  block.values = snapshot->will_properties;
  rc = flowie_mqtt_property_iterator_init(&block, &iterator);
  if (rc != FLOWIE_MQTT_PARSE_OK) {
    tstr_free(filtered);
    return SALTS_EPROTO;
  }
  for (;;) {
    const uint8_t *begin = iterator.cursor;
    rc = flowie_mqtt_property_iterator_next(&iterator, &property);
    if (rc == FLOWIE_MQTT_PARSE_NEED_MORE) break;
    if (rc != FLOWIE_MQTT_PARSE_OK || !begin || iterator.cursor < begin) {
      tstr_free(filtered);
      return SALTS_EPROTO;
    }
    if (property.identifier == FLOWIE_MQTT_PROPERTY_WILL_DELAY_INTERVAL) continue;
    memcpy(filtered + written, begin, (size_t)(iterator.cursor - begin));
    written += (size_t)(iterator.cursor - begin);
  }
  if (!tstr_set_len_checked(filtered, written)) {
    tstr_free(filtered);
    return SALTS_ERANGE;
  }
  *out = filtered;
  return SALTS_OK;
}

static int flowie_endpoint_core_dispatch(void *ctx, flowie_message_t *message,
                                         flowie_publish_result_t *result) {
  flowie_endpoint_t *endpoint = (flowie_endpoint_t *)ctx;
  int rc;
  if (!endpoint || !endpoint->application_dispatch || !message || !result) return SALTS_EINVAL;
  rc = endpoint->application_dispatch((flowie_endpoint_core_t *)endpoint, message, result,
                                      endpoint->application_dispatch_ctx);
  if (rc != SALTS_OK && result->status == SALTS_OK) result->status = rc;
  if (result->size != sizeof(*result)) return SALTS_EINVAL;
  return rc != SALTS_OK ? rc : result->status;
}

static int flowie_will_message_create(const flowie_endpoint_t *endpoint,
                                      const flowie_session_snapshot_t *snapshot,
                                      flowie_message_t *message) {
  flowie_mqtt_publish_packet_t publish = FLOWIE_MQTT_PUBLISH_PACKET_INIT;
  flowie_protocol_route_t route = FLOWIE_PROTOCOL_ROUTE_INIT;
  tstr properties = NULL;
  tstr packet = NULL;
  size_t capacity;
  size_t written = 0u;
  int rc;
  flowie_message_init(message);
  rc = flowie_will_publish_properties(snapshot, &properties);
  if (rc != SALTS_OK) goto done;
  capacity = 16u;
  if (snapshot->will_topic.size > SIZE_MAX - capacity) {
    rc = SALTS_ERANGE;
    goto done;
  }
  capacity += snapshot->will_topic.size;
  if (snapshot->will_payload.size > SIZE_MAX - capacity) {
    rc = SALTS_ERANGE;
    goto done;
  }
  capacity += snapshot->will_payload.size;
  if (tstr_len(properties) > SIZE_MAX - capacity) {
    rc = SALTS_ERANGE;
    goto done;
  }
  capacity += tstr_len(properties);
  if (capacity > endpoint->max_packet_size) {
    rc = SALTS_EMSGSIZE;
    goto done;
  }
  packet = tstr_new_len(NULL, capacity);
  if (!packet) {
    rc = SALTS_ENOMEM;
    goto done;
  }
  publish.version = snapshot->version;
  publish.qos = snapshot->will_qos;
  publish.retain = snapshot->will_retain;
  publish.packet_id = snapshot->will_qos == 0u ? 0u : 1u;
  publish.topic = snapshot->will_topic;
  publish.payload = snapshot->will_payload;
  publish.properties = (flowie_mqtt_span_t){(const uint8_t *)properties, tstr_len(properties)};
  rc = flowie_mqtt_publish_packet_encode(&publish, (uint8_t *)packet, capacity, &written);
  if (rc != FLOWIE_MQTT_PARSE_OK || !tstr_set_len_checked(packet, written)) {
    rc = SALTS_EPROTO;
    goto done;
  }
  route.protocol = FLOWIE_PROTOCOL_MQTT;
  route.owner_instance_id = snapshot->owner_instance_id;
  route.session_id = snapshot->session_id;
  route.session_generation = snapshot->session_generation;
  message->type = FLOWIE_MQTT_PACKET_PUBLISH;
  rc = flowie_mqtt_message_flags_encode(snapshot->version, (uint8_t)(packet[0] & 0x0fu),
                                        &message->flags);
  if (rc == SALTS_OK) rc = flowie_message_set_protocol_route(message, &route);
  if (rc == SALTS_OK) {
    message->owned_payload = packet;
    message->payload = tstr_to_v(packet);
    message->flags |= FLOWIE_MQTT_MESSAGE_BROKER_WILL;
    packet = NULL;
  }

done:
  tstr_freep(&packet);
  tstr_freep(&properties);
  return rc;
}

static int flowie_will_message_dispatch(flowie_endpoint_t *endpoint, flowie_message_t *message) {
  flowie_publish_result_t result = FLOWIE_PUBLISH_RESULT_INIT;
  int rc = endpoint->ingress_dispatch(endpoint->ingress_dispatch_ctx, message, &result);
  return rc == SALTS_OK ? result.status : rc;
}

static int flowie_session_will_publish(flowie_endpoint_t *endpoint,
                                       flowie_endpoint_session_t *session) {
  flowie_session_snapshot_t snapshot = FLOWIE_SESSION_SNAPSHOT_INIT;
  flowie_message_t message = {0};
  flowie_session_owner_t *owner;
  flowie_session_owner_t *staged = NULL;
  int rc = flowie_session_owner_snapshot(session->owner, &snapshot);
  if (rc != SALTS_OK) return rc;
  if (snapshot.active || !snapshot.has_will || !snapshot.will_pending) return SALTS_ENOENT;
  rc = flowie_will_message_create(endpoint, &snapshot, &message);
  if (rc == SALTS_OK) rc = flowie_will_message_dispatch(endpoint, &message);
  if (rc == SALTS_OK) {
    owner = session->owner;
    if (endpoint->persistence_enabled) {
      staged = flowie_session_owner_clone(owner);
      if (!staged) rc = SALTS_ENOMEM;
      else owner = staged;
    }
    if (rc == SALTS_OK) rc = flowie_session_owner_will_complete(owner);
    if (rc == SALTS_OK && staged) {
      rc = flowie_session_commit_staged(endpoint, session, staged, NULL,
                                        session->expiry_at_epoch_seconds, 0u);
      if (rc == SALTS_OK) staged = NULL;
    }
    if (rc == SALTS_OK) {
      session->will_at_epoch_seconds = 0u;
      session->will_deadline_ns = 0u;
      session->will_session_generation = 0u;
    }
  }
  flowie_session_owner_destroy(staged);
  flowie_message_cleanup(&message);
  return rc;
}

static void flowie_reply_request_list_release(flowie_endpoint_t *endpoint,
                                              flowie_reply_request_t *head) {
  while (head) {
    flowie_reply_request_t *next = head->next;
    flowie_reply_request_release(endpoint, head);
    head = next;
  }
}

static void flowie_fail_reply_queue(flowie_endpoint_t *endpoint) {
  flowie_reply_request_t *head = NULL;
  flowie_reply_request_t *tail = NULL;
  flowie_reply_request_t *request = NULL;
  sync_mutex_lock(&endpoint->send_queue_mutex);
  while (deque_pop_front(&endpoint->send_queue, &request) == STL_OK) {
    request->next = NULL;
    if (tail) tail->next = request;
    else head = request;
    tail = request;
  }
  sync_mutex_unlock(&endpoint->send_queue_mutex);
  flowie_reply_request_list_release(endpoint, head);
}

static int flowie_reply_settlement_apply(flowie_endpoint_connection_t *connection,
                                         const flowie_reply_request_t *request) {
  flowie_session_ack_intent_t ack = FLOWIE_SESSION_ACK_INTENT_INIT;
  flowie_mqtt_control_packet_t control = FLOWIE_MQTT_CONTROL_PACKET_INIT;
  flowie_session_owner_t *owner;
  flowie_session_owner_t *staged = NULL;
  uint8_t encoded[32];
  size_t written = 0u;
  int rc;
  if (!connection || !connection->session || !request ||
      request->kind != FLOWIE_REPLY_PROTOCOL_SETTLEMENT)
    return SALTS_EINVAL;
  owner = connection->session->owner;
  if (connection->endpoint->persistence_enabled) {
    staged = flowie_session_owner_clone(owner);
    if (!staged) return SALTS_ENOMEM;
    owner = staged;
  }
  rc = flowie_session_owner_publish_settle(owner, &request->route, &request->settlement, &ack);
  if (rc != SALTS_OK) {
    flowie_session_owner_destroy(staged);
    return rc;
  }
  rc = flowie_session_ack_control_packet(
      &ack, (flowie_mqtt_version_t)request->settlement.message.protocol_version, &control);
  if (rc != SALTS_OK) {
    flowie_session_owner_destroy(staged);
    return rc;
  }
  rc = flowie_mqtt_control_packet_encode(&control, encoded, sizeof(encoded), &written);
  if (rc != FLOWIE_MQTT_PARSE_OK || written != flowie_reply_packet_size(request) ||
      memcmp(encoded, flowie_reply_packet_data(request), written) != 0) {
    flowie_session_owner_destroy(staged);
    return SALTS_EPROTO;
  }
  if (staged) {
    rc = flowie_session_commit_staged(connection->endpoint, connection->session, staged, NULL,
                                      connection->session->expiry_at_epoch_seconds,
                                      connection->session->will_at_epoch_seconds);
    if (rc != SALTS_OK) {
      flowie_session_owner_destroy(staged);
      return rc;
    }
  }
  return SALTS_OK;
}

static int flowie_endpoint_session_deliveries_expire(flowie_endpoint_t *endpoint,
                                                     flowie_endpoint_session_t *session,
                                                     uint64_t now_epoch_seconds) {
  flowie_session_owner_t *owner;
  flowie_session_owner_t *staged = NULL;
  size_t removed_count = 0u;
  int rc;
  if (!endpoint || !session || !session->owner || now_epoch_seconds == 0u) return SALTS_EINVAL;
  owner = session->owner;
  if (endpoint->persistence_enabled) {
    staged = flowie_session_owner_clone(owner);
    if (!staged) return SALTS_ENOMEM;
    owner = staged;
  }
  rc = flowie_session_owner_delivery_expire(owner, now_epoch_seconds, &removed_count);
  if (rc == SALTS_OK && staged && removed_count != 0u) {
    rc = flowie_session_commit_staged(endpoint, session, staged, NULL,
                                      session->expiry_at_epoch_seconds,
                                      session->will_at_epoch_seconds);
    if (rc == SALTS_OK) staged = NULL;
  }
  flowie_session_owner_destroy(staged);
  return rc;
}

static int flowie_reply_request_expiry_prepare(flowie_endpoint_connection_t *connection,
                                               flowie_reply_request_t *request,
                                               uint64_t now_epoch_seconds, int *expired) {
  flowie_session_owner_t *owner;
  flowie_session_owner_t *staged = NULL;
  int removed = 0;
  int rc;
  if (!connection || !request || !expired || now_epoch_seconds == 0u) return SALTS_EINVAL;
  *expired = 0;
  if (request->expiry_at_epoch_seconds == 0u) return SALTS_OK;
  if (request->expiry_at_epoch_seconds > now_epoch_seconds) {
    if (request->protocol_version == FLOWIE_MQTT_VERSION_5)
      return flowie_session_delivery_packet_expiry_refresh(
          request->protocol_version, (uint8_t *)flowie_reply_packet_data(request),
          flowie_reply_packet_size(request), request->expiry_at_epoch_seconds, now_epoch_seconds);
    return flowie_mqtt_version_is_3x(request->protocol_version) ? SALTS_OK : SALTS_EPROTO;
  }
  if (request->delivery_packet_id != 0u) {
    if (!request->delivery_session || !request->delivery_session->owner) return SALTS_EPROTO;
    owner = request->delivery_session->owner;
    if (connection->endpoint->persistence_enabled) {
      staged = flowie_session_owner_clone(owner);
      if (!staged) return SALTS_ENOMEM;
      owner = staged;
    }
    rc = flowie_session_owner_delivery_expire_packet(owner, request->delivery_packet_id,
                                                     now_epoch_seconds, &removed);
    if (rc != SALTS_OK || !removed) {
      flowie_session_owner_destroy(staged);
      return rc != SALTS_OK ? rc : SALTS_EPROTO;
    }
    if (staged) {
      rc = flowie_session_commit_staged(connection->endpoint, request->delivery_session, staged,
                                        NULL, request->delivery_session->expiry_at_epoch_seconds,
                                        request->delivery_session->will_at_epoch_seconds);
      if (rc != SALTS_OK) {
        flowie_session_owner_destroy(staged);
        return rc;
      }
    }
  }
  *expired = 1;
  return SALTS_OK;
}

static int flowie_reply_first_delivery_start(flowie_endpoint_connection_t *connection,
                                             const flowie_reply_request_t *request) {
  flowie_endpoint_session_t *session = connection->session;
  flowie_session_owner_t *owner;
  int rc;
  if (!session || session != request->delivery_session) return SALTS_EPROTO;
  if (!connection->endpoint->persistence_enabled)
    return flowie_session_owner_delivery_start(session->owner, request->delivery_packet_id);
  owner = flowie_session_owner_clone(session->owner);
  if (!owner) return SALTS_ENOMEM;
  rc = flowie_session_owner_delivery_start(owner, request->delivery_packet_id);
  if (rc == SALTS_OK)
    rc = flowie_session_commit_staged(connection->endpoint, session, owner, NULL,
                                      session->expiry_at_epoch_seconds,
                                      session->will_at_epoch_seconds);
  if (rc != SALTS_OK) flowie_session_owner_destroy(owner);
  return rc;
}

static int flowie_connection_reply_send_batch(flowie_endpoint_connection_t *connection,
                                              flowie_reply_request_t **requests,
                                              size_t request_count) {
  size_t request_index;
  int rc;
  if (connection == NULL || connection->endpoint == NULL || requests == NULL || request_count == 0u)
    return SALTS_EINVAL;

  if (!flowie_transport_retained_sg(connection->endpoint->transport)) {
    for (request_index = 0u; request_index < request_count; ++request_index) {
      rc = flowie_server_send(flowie_connection_server(connection), connection->network,
                              flowie_reply_packet_data(requests[request_index]),
                              flowie_reply_packet_size(requests[request_index]));
      if (rc != SALTS_OK) return rc;
    }
    return SALTS_OK;
  }

  /*
   * Convert tstr ownership into a Salts ref-counted external buffer without
   * copying the packet. If the wrapper pool/allocation is exhausted, preserve
   * the existing copied mailbox path instead of turning an optimization into a
   * new delivery failure.
   */
  for (request_index = 0u; request_index < request_count; ++request_index) {
    if (flowie_reply_request_make_retainable(requests[request_index]) != SALTS_OK) {
      for (request_index = 0u; request_index < request_count; ++request_index) {
        rc = flowie_server_send(flowie_connection_server(connection), connection->network,
                                flowie_reply_packet_data(requests[request_index]),
                                flowie_reply_packet_size(requests[request_index]));
        if (rc != SALTS_OK) return rc;
      }
      return SALTS_OK;
    }
  }

  request_index = 0u;
  while (request_index < request_count) {
    mem_slice_t slices[CNET_RETAINED_VECTOR_MAX] = {0};
    size_t slice_count = 0u;
    size_t total_size = 0u;
    size_t consumed = 0u;

    while (request_index + consumed < request_count && slice_count < CNET_RETAINED_VECTOR_MAX) {
      flowie_reply_request_t *request = requests[request_index + consumed];
      const size_t bytes = flowie_reply_packet_size(request);
      mem_slice_t slice;
      if (slice_count != 0u && bytes > connection->endpoint->max_packet_size - total_size) break;
      slice = mem_slice(request->packet_buffer, request->packet_offset, bytes);
      if (slice.buffer == NULL) {
        for (size_t i = 0u; i < slice_count; ++i)
          mem_slice_release(&slices[i]);
        return SALTS_EPROTO;
      }
      slices[slice_count++] = slice;
      total_size += bytes;
      ++consumed;
    }

    if (slice_count == 0u) return SALTS_EPROTO;
    rc = flowie_server_send_slicev(flowie_connection_server(connection), connection->network,
                                   slices, slice_count);
    for (size_t i = 0u; i < slice_count; ++i)
      mem_slice_release(&slices[i]);
    if (rc != SALTS_OK) return rc;
    request_index += consumed;
  }
  return SALTS_OK;
}

static int flowie_reply_bypasses_receive_maximum(const flowie_reply_request_t *request) {
  return ((uint8_t)flowie_reply_packet_data(request)[0] >> 4u) != FLOWIE_MQTT_PACKET_PUBLISH;
}

static int flowie_connection_reply_pop(flowie_endpoint_connection_t *connection,
                                       flowie_reply_request_t **request) {
  int rc = deque_pop_front(&connection->send_queue, request);
  if (rc == STL_OK && flowie_reply_bypasses_receive_maximum(*request))
    --connection->queued_control_replies;
  return rc;
}

/* Move the first eligible control packet ahead of stalled deliveries, keeping
 * the order within both groups and the existing queue reservations. */
static void flowie_connection_reply_promote_control(flowie_endpoint_connection_t *connection) {
  deque_t *queue = &connection->send_queue;
  for (size_t index = 1u; index < deque_size(queue); ++index) {
    flowie_reply_request_t *request = *(flowie_reply_request_t **)deque_at(queue, index);
    if (!flowie_reply_bypasses_receive_maximum(request)) continue;
    while (index > 0u) {
      flowie_reply_request_t **slot = deque_at(queue, index);
      *slot = *(flowie_reply_request_t **)deque_at(queue, index - 1u);
      --index;
    }
    *(flowie_reply_request_t **)deque_front(queue) = request;
    return;
  }
}

static int flowie_connection_reply_drain(flowie_endpoint_connection_t *connection) {
  flowie_reply_request_t *requests[FLOWIE_REPLY_SEND_BATCH_MAX_ITEMS];
  int result = SALTS_OK;
  if (!connection || !connection->endpoint) return SALTS_EINVAL;
  for (;;) {
    size_t request_count = 0u;
    size_t qos_delivery_count = 0u;
    int terminal_batch = 0;
    int rc;
    flowie_reply_request_t **next = deque_front(&connection->send_queue);
    if (connection->closing || !next || !*next) {
      if (connection->closing) flowie_connection_fail_reply_queue(connection);
      connection->send_drain_active = 0;
      flowie_connection_usage(connection->endpoint);
      return result;
    }
    while (next && *next && (*next)->expiry_at_epoch_seconds != 0u) {
      uint64_t now_epoch_seconds = flowie_security_now_epoch_seconds();
      int expired = 0;
      if (now_epoch_seconds == 0u) return SALTS_EIO;
      rc = flowie_reply_request_expiry_prepare(connection, *next, now_epoch_seconds, &expired);
      if (rc != SALTS_OK) return rc;
      if (!expired) break;
      {
        uint_fast64_t total = 0u;
        if (flowie_endpoint_counter_inc(&connection->endpoint->fanout_skipped_expired, &total) &&
            (total & (total - 1u)) == 0u)
          SALTS_LOG_DEBUGF(tlog_peek_default(), "Flowie.Endpoint",
                           "fanout-skip reason=expired stage=drain total={} expiry_at={}",
                           (unsigned long long)total,
                           (unsigned long long)(*next)->expiry_at_epoch_seconds);
      }
      if (flowie_connection_reply_pop(connection, &requests[0]) != STL_OK) return SALTS_EPROTO;
      flowie_connection_reply_request_release(connection, requests[0]);
      next = deque_front(&connection->send_queue);
    }
    if (!next || !*next) continue;
    if ((*next)->qos_delivery &&
        connection->outbound_qos_inflight >= connection->client_receive_maximum) {
      if (connection->queued_control_replies == 0u) {
        connection->send_drain_active = 0;
        flowie_connection_usage(connection->endpoint);
        return result;
      }
      flowie_connection_reply_promote_control(connection);
    }
    if (flowie_connection_reply_pop(connection, &requests[request_count]) != STL_OK)
      return SALTS_EPROTO;

    /* O(k) time and O(k) bounded stack storage. The connection queue remains the
     * sole ordering fact source, and a terminal packet is always the final vector item. */
    for (;;) {
      flowie_reply_request_t *request = requests[request_count];
      if (request->qos_delivery) qos_delivery_count += 1u;
      request_count += 1u;
      terminal_batch =
          request->close_after_send ||
          (((uint8_t)flowie_reply_packet_data(request)[0] >> 4u) == FLOWIE_MQTT_PACKET_DISCONNECT);
      next = deque_front(&connection->send_queue);
      if (request->expiry_at_epoch_seconds != 0u || request->first_delivery_attempt ||
          !flowie_transport_retained_sg(connection->endpoint->transport) || terminal_batch ||
          request_count == FLOWIE_REPLY_SEND_BATCH_MAX_ITEMS || !next || !*next ||
          (*next)->expiry_at_epoch_seconds != 0u || (*next)->first_delivery_attempt ||
          ((*next)->qos_delivery &&
           (size_t)connection->outbound_qos_inflight + qos_delivery_count >=
               connection->client_receive_maximum) ||
          flowie_connection_reply_pop(connection, &requests[request_count]) != STL_OK)
        break;
    }

    const int final_stream_write =
        terminal_batch && flowie_transport_retained_sg(connection->endpoint->transport);
    if (requests[0]->first_delivery_attempt) {
      /* Commit after queue and Receive Maximum admission, before transport can put bytes on
       * the wire. A restart during transport submission must conservatively retransmit. */
      rc = flowie_reply_first_delivery_start(connection, requests[0]);
      if (rc == SALTS_OK) rc = flowie_connection_reply_send_batch(connection, requests, 1u);
    } else if (final_stream_write) {
      flowie_reply_request_t *last = requests[request_count - 1u];
      rc = request_count == 1u
               ? SALTS_OK
               : flowie_connection_reply_send_batch(connection, requests, request_count - 1u);
      if (rc == SALTS_OK)
        rc = flowie_server_send_and_close(flowie_connection_server(connection), connection->network,
                                          flowie_reply_packet_data(last),
                                          flowie_reply_packet_size(last), SALTS_ENOTCONN);
    } else {
      rc = flowie_connection_reply_send_batch(connection, requests, request_count);
    }
    if (rc == SALTS_OK) {
      connection->outbound_qos_inflight =
          (uint16_t)(connection->outbound_qos_inflight + qos_delivery_count);
      for (size_t i = 0u; i < request_count; ++i) {
        if (requests[i]->qos_delivery) {
          rc = flowie_session_owner_delivery_mark_sent(connection->session->owner,
                                                       requests[i]->delivery_packet_id);
          if (rc != SALTS_OK) break;
        }
        if (((uint8_t)flowie_reply_packet_data(requests[i])[0] >> 4u) ==
            FLOWIE_MQTT_PACKET_CONNACK) {
          connection->connack_sent = 1;
          if (!requests[i]->close_after_send && connection->keep_alive_interval_ns != 0u) {
            rc = flowie_connection_keep_alive_refresh(connection);
            if (rc == SALTS_OK) rc = flowie_expiry_schedule(connection->endpoint);
            if (rc != SALTS_OK) break;
          }
        }
      }
    }
    for (size_t i = 0u; i < request_count; ++i)
      flowie_connection_reply_request_release(connection, requests[i]);
    if (rc != SALTS_OK) {
      result = rc;
      flowie_connection_close(connection, rc);
      continue;
    }
    if (terminal_batch) {
      if (final_stream_write) {
        connection->final_stream_write_pending = 1;
        flowie_connection_mark_closing(connection, SALTS_ENOTCONN);
      } else {
        flowie_connection_close(connection, SALTS_ENOTCONN);
      }
      continue;
    }
    if (connection->close_when_replies_drain && connection->terminal_reply_count == 0u) {
      flowie_connection_close(connection, connection->close_when_replies_drain_status);
      continue;
    }
    flowie_connection_usage(connection->endpoint);
  }
}

static int flowie_connection_schedule_reply_drain(flowie_endpoint_connection_t *connection) {
  int rc;
  if (!connection || !connection->endpoint || !connection->send_queue_initialized)
    return SALTS_EINVAL;
  if (connection->send_drain_active) return SALTS_OK;
  connection->send_drain_active = 1;
  /* Replies admitted by the connection's own ingress callback are drained
   * immediately after flowie_ingress_feed returns. The endpoint-level reply
   * drain also defers consecutive replies for one connection so they reach
   * this queue as one bounded batch instead of one network command each. */
  if (connection->processing_input || connection->defer_reply_drain) return SALTS_OK;
  rc = flowie_connection_reply_drain(connection);
  if (rc == SALTS_OK) return rc;
  connection->send_drain_active = 0;
  return rc;
}

/* Owner-lane handoff. This function always consumes request, including failures. */
static int flowie_connection_reply_enqueue(flowie_endpoint_connection_t *connection,
                                           flowie_reply_request_t *request) {
  size_t queue_size;
  size_t bytes;
  int rc;
  if (!connection || !request || !flowie_reply_packet_data(request) ||
      flowie_reply_packet_size(request) == 0u)
    return SALTS_EINVAL;
  if (connection->closing || connection->close_when_replies_drain ||
      !atomic_load_explicit(&connection->endpoint->started, memory_order_acquire)) {
    flowie_reply_request_release(connection->endpoint, request);
    return connection->closing || connection->close_when_replies_drain ? SALTS_ENOTCONN
                                                                       : SALTS_ESHUTDOWN;
  }
  bytes = flowie_reply_packet_size(request);
  rc = flowie_io_budget_acquire(&connection->send_budget, bytes);
  if (rc != SALTS_OK) {
    if (rc == SALTS_ENOSPC && request->subscriber_delivery)
      flowie_slow_subscriber_disconnect(connection, rc);
    else if (rc == SALTS_ENOSPC) flowie_connection_close(connection, rc);
    flowie_reply_request_release(connection->endpoint, request);
    return rc;
  }
  request->connection_reserved_bytes = bytes;
  queue_size = deque_size(&connection->send_queue);
  rc = queue_size == SIZE_MAX
           ? SALTS_ERANGE
           : flowie_stl_error(deque_reserve(&connection->send_queue, queue_size + 1u));
  if (rc == SALTS_OK) rc = flowie_stl_error(deque_push_back(&connection->send_queue, &request));
  if (rc != SALTS_OK) {
    flowie_connection_reply_request_release(connection, request);
    flowie_connection_close(connection, rc);
    return rc;
  }
  if (flowie_reply_bypasses_receive_maximum(request)) ++connection->queued_control_replies;
  if (request->preserve_on_terminal_error) connection->terminal_reply_count += 1u;
  if (((uint8_t)flowie_reply_packet_data(request)[0] >> 4u) == FLOWIE_MQTT_PACKET_CONNACK)
    connection->connack_admitted = 1;
  rc = flowie_connection_schedule_reply_drain(connection);
  if (rc == SALTS_OK) return SALTS_OK;
  flowie_connection_close(connection, rc);
  return rc;
}

static int flowie_connection_reply_batch_flush(flowie_endpoint_connection_t **deferred_connection) {
  flowie_endpoint_connection_t *connection;
  if (!deferred_connection || !(connection = *deferred_connection)) return SALTS_OK;
  *deferred_connection = NULL;
  connection->defer_reply_drain = 0;
  if (!connection->send_drain_active || connection->processing_input) return SALTS_OK;
  return flowie_connection_reply_drain(connection);
}

static void flowie_reply_drain_task(coro_t *co, void *arg) {
  flowie_endpoint_t *endpoint = (flowie_endpoint_t *)arg;
  flowie_endpoint_connection_t *deferred_connection = NULL;
  (void)co;
  for (;;) {
    flowie_reply_request_t *request = NULL;
    flowie_endpoint_connection_t *connection;
    int rc;
    sync_mutex_lock(&endpoint->send_queue_mutex);
    if (deque_pop_front(&endpoint->send_queue, &request) != STL_OK) {
      endpoint->send_drain_active = 0;
      sync_mutex_unlock(&endpoint->send_queue_mutex);
      (void)flowie_connection_reply_batch_flush(&deferred_connection);
      flowie_connection_usage(endpoint);
      flowie_task_end(endpoint);
      return;
    }
    sync_mutex_unlock(&endpoint->send_queue_mutex);
    connection = flowie_connection_find(endpoint, &request->route);
    if (request->kind == FLOWIE_REPLY_PUBLISH_FANOUT) {
      (void)flowie_connection_reply_batch_flush(&deferred_connection);
      flowie_mqtt_version_t version = request->protocol_version;
      if (flowie_mqtt_version_is_supported(version)) {
        rc = flowie_fanout_apply(endpoint, request, request->publisher_session_id, version);
      } else {
        rc = SALTS_EPROTO;
      }
      if (rc != SALTS_OK && connection && !request->broker_will)
        flowie_connection_close(connection, rc);
      flowie_reply_request_release(endpoint, request);
      flowie_connection_usage(endpoint);
      continue;
    }
    if (connection != deferred_connection) {
      (void)flowie_connection_reply_batch_flush(&deferred_connection);
      if (connection) {
        connection->defer_reply_drain = 1;
        deferred_connection = connection;
      }
    }
    rc = connection ? SALTS_OK : SALTS_ENOTCONN;
    if (rc == SALTS_OK && request->kind == FLOWIE_REPLY_PROTOCOL_SETTLEMENT)
      rc = flowie_reply_settlement_apply(connection, request);
    if (rc == SALTS_OK)
      rc = flowie_reply_packet_validate(connection,
                                        (const uint8_t *)flowie_reply_packet_data(request),
                                        flowie_reply_packet_size(request));
    if (rc == SALTS_OK) {
      rc = flowie_connection_reply_enqueue(connection, request);
      request = NULL;
    }
    if (rc != SALTS_OK && connection && request) flowie_connection_close(connection, rc);
    if (request) flowie_reply_request_release(endpoint, request);
    flowie_connection_usage(endpoint);
  }
}

static int flowie_reply_enqueue(flowie_endpoint_t *endpoint, flowie_reply_request_t *request) {
  int schedule = 0;
  int task_admitted = 0;
  int rc;
  sync_mutex_lock(&endpoint->send_queue_mutex);
  if (!atomic_load_explicit(&endpoint->started, memory_order_acquire)) {
    sync_mutex_unlock(&endpoint->send_queue_mutex);
    flowie_reply_request_release(endpoint, request);
    return SALTS_ESHUTDOWN;
  }
  if (!endpoint->send_drain_active) {
    rc = flowie_task_try_begin(endpoint);
    if (rc != SALTS_OK) {
      sync_mutex_unlock(&endpoint->send_queue_mutex);
      flowie_reply_request_release(endpoint, request);
      return rc;
    }
    task_admitted = 1;
  }
  rc = flowie_stl_error(deque_push_back(&endpoint->send_queue, &request));
  if (rc == SALTS_OK && !endpoint->send_drain_active) {
    endpoint->send_drain_active = 1;
    schedule = 1;
  }
  if (rc != SALTS_OK && task_admitted) flowie_task_end(endpoint);
  sync_mutex_unlock(&endpoint->send_queue_mutex);
  if (rc != SALTS_OK) {
    flowie_reply_request_release(endpoint, request);
    return rc;
  }
  if (!schedule) return SALTS_OK;
  rc = flowie_execution_post(flowie_endpoint_execution(endpoint), flowie_reply_drain_task, endpoint);
  if (rc == SALTS_OK) return SALTS_OK;
  flowie_fail_reply_queue(endpoint);
  sync_mutex_lock(&endpoint->send_queue_mutex);
  endpoint->send_drain_active = 0;
  sync_mutex_unlock(&endpoint->send_queue_mutex);
  flowie_task_end(endpoint);
  return rc;
}

static int flowie_reply_control_request_create(flowie_endpoint_t *endpoint,
                                               const flowie_protocol_route_t *route,
                                               const flowie_mqtt_control_packet_t *control,
                                               int close_after_send, int preserve_on_terminal_error,
                                               flowie_reply_request_t **out) {
  uint8_t local[256];
  uint8_t *encoded = local;
  size_t capacity;
  flowie_reply_request_t *request;
  size_t written = 0u;
  int rc;
  if (!endpoint || !route || !control || !out) return SALTS_EINVAL;
  *out = NULL;
  if (control->properties.size > SIZE_MAX - control->reason_codes.size - 32u) return SALTS_EMSGSIZE;
  capacity = control->properties.size + control->reason_codes.size + 32u;
  if (capacity > sizeof(local)) {
    encoded = (uint8_t *)malloc(capacity);
    if (!encoded) return SALTS_ENOMEM;
  }
  rc = flowie_mqtt_control_packet_encode(control, encoded, capacity, &written);
  if (rc != FLOWIE_MQTT_PARSE_OK) {
    if (encoded != local) free(encoded);
    return rc == FLOWIE_MQTT_PARSE_TOO_LARGE ? SALTS_EMSGSIZE : SALTS_EPROTO;
  }
  rc = flowie_io_budget_acquire(&endpoint->send_budget, written);
  if (rc != SALTS_OK) {
    if (encoded != local) free(encoded);
    return rc;
  }
  request = (flowie_reply_request_t *)calloc(1u, sizeof(*request));
  if (!request) {
    if (encoded != local) free(encoded);
    (void)flowie_io_budget_release(&endpoint->send_budget, written);
    return SALTS_ENOMEM;
  }
  request->route = *route;
  request->route.size = sizeof(request->route);
  request->kind = FLOWIE_REPLY_PACKET;
  request->packet = tstr_new_len(encoded, written);
  if (encoded != local) free(encoded);
  request->reserved_bytes = written;
  request->close_after_send = close_after_send;
  request->preserve_on_terminal_error = preserve_on_terminal_error;
  if (!request->packet) {
    free(request);
    (void)flowie_io_budget_release(&endpoint->send_budget, written);
    return SALTS_ENOMEM;
  }
  *out = request;
  return SALTS_OK;
}

static int flowie_reply_control_enqueue(flowie_endpoint_t *endpoint,
                                        const flowie_protocol_route_t *route,
                                        const flowie_mqtt_control_packet_t *control,
                                        int close_after_send) {
  flowie_reply_request_t *request = NULL;
  int rc =
      flowie_reply_control_request_create(endpoint, route, control, close_after_send, 0, &request);
  if (rc != SALTS_OK) return rc;
  return flowie_reply_enqueue(endpoint, request);
}

static int flowie_connection_protocol_disconnect(flowie_endpoint_connection_t *connection,
                                                 uint8_t reason_code) {
  flowie_mqtt_control_packet_t control = FLOWIE_MQTT_CONTROL_PACKET_INIT;
  flowie_reply_request_t *request = NULL;
  int rc;
  if (!connection || connection->version != FLOWIE_MQTT_VERSION_5 || reason_code == 0u)
    return SALTS_EINVAL;
  control.version = FLOWIE_MQTT_VERSION_5;
  control.type = FLOWIE_MQTT_PACKET_DISCONNECT;
  control.reason_code = reason_code;
  rc = flowie_reply_control_request_create(connection->endpoint, &connection->route, &control, 1, 0,
                                           &request);
  if (rc != SALTS_OK) return rc;
  rc = flowie_connection_reply_enqueue(connection, request);
  if (rc != SALTS_OK) return rc;
  return flowie_connection_reply_drain(connection);
}

static int flowie_connection_fence_session_takeover(flowie_endpoint_session_t *session,
                                                    flowie_endpoint_connection_t *replacement) {
  flowie_endpoint_connection_t *old_connection;
  flowie_mqtt_control_packet_t control = FLOWIE_MQTT_CONTROL_PACKET_INIT;
  flowie_reply_request_t *request = NULL;
  flowie_io_budget_snapshot_t send_budget = {0};
  int connack_only_pending = 0;
  int has_pending_send;
  int rc;
  if (!session || !replacement) return SALTS_EINVAL;
  old_connection = session->connection;
  if (!old_connection || old_connection == replacement) return SALTS_OK;
  old_connection->session_takeover = 1;
  has_pending_send = old_connection->send_drain_active;
  if (old_connection->send_budget_initialized &&
      flowie_io_budget_snapshot(&old_connection->send_budget, &send_budget) == SALTS_OK) {
    has_pending_send = send_budget.messages != 0u || send_budget.bytes != 0u;
    connack_only_pending = old_connection->connack_admitted && !old_connection->connack_sent &&
                           send_budget.messages == 1u;
  }
  if (old_connection->version == FLOWIE_MQTT_VERSION_5 && !old_connection->closing &&
      (!has_pending_send || connack_only_pending)) {
    control.version = FLOWIE_MQTT_VERSION_5;
    control.type = FLOWIE_MQTT_PACKET_DISCONNECT;
    control.reason_code = FLOWIE_MQTT_REASON_SESSION_TAKEN_OVER;
    rc = flowie_reply_control_request_create(old_connection->endpoint, &old_connection->route,
                                             &control, 1, 0, &request);
    if (rc == SALTS_OK) rc = flowie_connection_reply_enqueue(old_connection, request);
    if (rc != SALTS_OK) {
      old_connection->session_takeover = 0;
      return rc;
    }
  } else {
    /* The terminal control may trail only the bounded initial CONNACK. Any
     * post-CONNACK backlog is interrupted so the old route is fenced before the
     * replacement generation begins delivering. */
    flowie_connection_close(old_connection, SALTS_ENOTCONN);
  }
  return SALTS_OK;
}

static int flowie_session_reconnect(flowie_endpoint_t *endpoint, flowie_endpoint_session_t *session,
                                    const flowie_mqtt_connect_view_t *connect, int takeover,
                                    const flowie_security_principal_t *principal,
                                    flowie_session_connect_result_t *decision) {
  flowie_session_snapshot_t previous = FLOWIE_SESSION_SNAPSHOT_INIT;
  flowie_mqtt_connect_view_t replacement = *connect;
  flowie_session_owner_t *owner = session->owner;
  flowie_session_owner_t *staged = NULL;
  flowie_message_t *replaced_will = NULL;
  uint64_t now;
  uint64_t now_epoch_seconds;
  size_t expired_count = 0u;
  int expired;
  int due;
  int rc;
  if (session->will_transition_active) return SALTS_EBUSY;
  rc = flowie_session_owner_snapshot(owner, &previous);
  if (rc != SALTS_OK) return rc;
  now_epoch_seconds = flowie_security_now_epoch_seconds();
  if (now_epoch_seconds == 0u) return SALTS_EIO;
  now = hrtime();
  expired =
      (previous.active && takeover && previous.session_expiry_interval == 0u) ||
      (!previous.active && session->expiry_deadline_ns != 0u && session->expiry_deadline_ns <= now);
  if (previous.active) {
    due = previous.has_will && takeover &&
          (flowie_mqtt_version_is_3x(previous.version) || connect->clean_start ||
           previous.will_delay_interval == 0u || expired);
  } else {
    due = previous.has_will && previous.will_pending &&
          (connect->clean_start || expired ||
           (session->will_deadline_ns != 0u && session->will_deadline_ns <= now));
  }
  if (due && session->replaced_will) return SALTS_EBUSY;
  if (expired) replacement.clean_start = 1u;
  if (endpoint->persistence_enabled || due) {
    staged = flowie_session_owner_clone(owner);
    if (!staged) return SALTS_ENOMEM;
    owner = staged;
  }
  if (due && previous.active && !replacement.clean_start) {
    rc = flowie_session_owner_close(owner);
    if (rc != SALTS_OK) goto done;
  }
  rc = takeover ? flowie_session_owner_connect_takeover(owner, &replacement, decision)
                : flowie_session_owner_connect(owner, &replacement, decision);
  if (rc != SALTS_OK || !decision->accepted) goto done;
  rc = flowie_session_owner_delivery_expire(owner, now_epoch_seconds, &expired_count);
  if (rc == SALTS_OK && due) {
    replaced_will = malloc(sizeof(*replaced_will));
    rc = replaced_will ? flowie_will_message_create(endpoint, &previous, replaced_will)
                       : SALTS_ENOMEM;
    if (rc == SALTS_OK) rc = flowie_expiry_schedule(endpoint);
  }
  if (rc == SALTS_OK && staged) {
    const flowie_replaced_will_row_t row = {
        previous.session_generation, previous.version,
        replaced_will ? (flowie_mqtt_span_t){(const uint8_t *)replaced_will->payload.data,
                                             replaced_will->payload.len}
                      : (flowie_mqtt_span_t){0}};
    rc = flowie_session_commit_staged_with_will(endpoint, session, staged, principal, 0u, 0u,
                                                replaced_will ? &row : NULL);
    if (rc == SALTS_OK) {
      staged = NULL;
      if (replaced_will) {
        session->replaced_will = replaced_will;
        session->replaced_will_deadline_ns = now;
        replaced_will = NULL;
      }
    }
  } else if (rc == SALTS_OK && principal) {
    session->principal = *principal;
  }
  if (rc == SALTS_OK && replacement.clean_start) endpoint->subscription_index_valid = 0;

done:
  if (replaced_will) {
    flowie_message_cleanup(replaced_will);
    free(replaced_will);
  }
  flowie_session_owner_destroy(staged);
  return rc;
}

static int flowie_reply_wire_request_create(
    flowie_endpoint_t *endpoint, const flowie_protocol_route_t *route, flowie_mqtt_span_t packet,
    int subscriber_delivery, flowie_endpoint_session_t *delivery_session,
    uint16_t delivery_packet_id, uint64_t expiry_at_epoch_seconds, flowie_mqtt_version_t version,
    int close_after_send, flowie_reply_request_t **out) {
  flowie_reply_request_t *request;
  int rc;
  if (out) *out = NULL;
  if (!endpoint || !route || !packet.data || packet.size == 0u || !out) return SALTS_EINVAL;
  rc = flowie_io_budget_acquire(&endpoint->send_budget, packet.size);
  if (rc != SALTS_OK) return rc;
  request = (flowie_reply_request_t *)calloc(1u, sizeof(*request));
  if (!request) {
    (void)flowie_io_budget_release(&endpoint->send_budget, packet.size);
    return SALTS_ENOMEM;
  }
  request->route = *route;
  request->route.size = sizeof(request->route);
  request->kind = FLOWIE_REPLY_PACKET;
  request->packet = tstr_new_len(packet.data, packet.size);
  request->subscriber_delivery = subscriber_delivery != 0;
  request->qos_delivery =
      subscriber_delivery && (packet.data[0] >> 4u) == FLOWIE_MQTT_PACKET_PUBLISH;
  request->delivery_session = delivery_session;
  request->delivery_packet_id = delivery_packet_id;
  request->expiry_at_epoch_seconds = expiry_at_epoch_seconds;
  request->protocol_version = version;
  request->reserved_bytes = packet.size;
  request->close_after_send = close_after_send != 0;
  if (!request->packet) {
    free(request);
    (void)flowie_io_budget_release(&endpoint->send_budget, packet.size);
    return SALTS_ENOMEM;
  }
  *out = request;
  return SALTS_OK;
}

static int flowie_reply_settlement_enqueue(flowie_endpoint_t *endpoint,
                                           const flowie_protocol_route_t *route,
                                           const flowie_protocol_settlement_request_t *settlement) {
  flowie_session_ack_intent_t ack = FLOWIE_SESSION_ACK_INTENT_INIT;
  flowie_mqtt_control_packet_t control = FLOWIE_MQTT_CONTROL_PACKET_INIT;
  flowie_reply_request_t *request;
  uint8_t encoded[32];
  size_t written = 0u;
  int rc;
  if (!endpoint || !route || !settlement || settlement->size < sizeof(*settlement) ||
      (settlement->point != FLOWIE_PROTOCOL_SETTLE_PROCESSED &&
       settlement->point != FLOWIE_PROTOCOL_SETTLE_ACCEPTED &&
       settlement->point != FLOWIE_PROTOCOL_SETTLE_DURABLE) ||
      settlement->status != SALTS_OK || settlement->message.protocol != FLOWIE_PROTOCOL_MQTT ||
      (settlement->message.qos != 1u && settlement->message.qos != 2u) ||
      settlement->message.packet_id == 0u || settlement->message.packet_id > UINT16_MAX)
    return SALTS_EINVAL;
  ack.kind = settlement->message.qos == 1u ? FLOWIE_SESSION_ACK_PUBACK : FLOWIE_SESSION_ACK_PUBREC;
  ack.packet_id = (uint16_t)settlement->message.packet_id;
  rc = flowie_session_ack_control_packet(
      &ack, (flowie_mqtt_version_t)settlement->message.protocol_version, &control);
  if (rc != SALTS_OK) return rc;
  rc = flowie_mqtt_control_packet_encode(&control, encoded, sizeof(encoded), &written);
  if (rc != FLOWIE_MQTT_PARSE_OK) return SALTS_EPROTO;
  rc = flowie_io_budget_acquire(&endpoint->send_budget, written);
  if (rc != SALTS_OK) return rc;
  request = (flowie_reply_request_t *)calloc(1u, sizeof(*request));
  if (!request) {
    (void)flowie_io_budget_release(&endpoint->send_budget, written);
    return SALTS_ENOMEM;
  }
  request->kind = FLOWIE_REPLY_PROTOCOL_SETTLEMENT;
  request->route = *route;
  request->route.size = sizeof(request->route);
  request->settlement = *settlement;
  request->settlement.size = sizeof(request->settlement);
  request->packet = tstr_new_len(encoded, written);
  request->reserved_bytes = written;
  if (!request->packet) {
    free(request);
    (void)flowie_io_budget_release(&endpoint->send_budget, written);
    return SALTS_ENOMEM;
  }
  return flowie_reply_enqueue(endpoint, request);
}

static int
flowie_endpoint_protocol_route_settle(void *ctx, const flowie_protocol_route_t *route,
                                      const flowie_protocol_settlement_request_t *request) {
  flowie_endpoint_t *endpoint = (flowie_endpoint_t *)ctx;
  flowie_endpoint_connection_t *connection;
  if (!endpoint || !route || route->protocol != FLOWIE_PROTOCOL_MQTT ||
      route->owner_instance_id != endpoint->instance_id)
    return SALTS_EINVAL;
  if (endpoint->cluster_enabled) {
    connection = flowie_connection_find(endpoint, route);
    if (!connection || !connection->cluster_connected || connection->cluster_detached)
      return SALTS_ENOTCONN;
    return flowie_connection_cluster_submit_settlement(connection, request);
  }
  if (!request || request->size < sizeof(*request) ||
      (request->point != FLOWIE_PROTOCOL_SETTLE_ACCEPTED &&
       request->point != FLOWIE_PROTOCOL_SETTLE_DURABLE))
    return SALTS_EINVAL;
  return flowie_reply_settlement_enqueue(endpoint, route, request);
}

static int flowie_connection_bind_session(flowie_endpoint_connection_t *connection,
                                          flowie_ingress_t *ingress,
                                          flowie_endpoint_session_t *session,
                                          const flowie_protocol_route_t *route) {
  flowie_endpoint_t *endpoint;
  flowie_protocol_route_t previous;
  uint64_t principal_deadline_ns = 0u;
  int rc;
  if (!connection || !ingress || !session || !route) return SALTS_EINVAL;
  endpoint = connection->endpoint;
  if (!flowie_owner_lane_valid(connection->runtime_owner) ||
      connection->runtime_owner->endpoint != endpoint ||
      session->runtime_owner != connection->runtime_owner)
    return SALTS_EBUSY;
  if (endpoint->security_enabled) {
    rc = flowie_principal_deadline_compute(&session->principal, &principal_deadline_ns);
    if (rc != SALTS_OK) return rc;
  }
  previous = connection->route;
  (void)hash_map_remove(&endpoint->routes, &previous.session_id, NULL);
  rc = flowie_stl_error(hash_map_put(&endpoint->routes, &route->session_id, &connection));
  if (rc != SALTS_OK) {
    (void)flowie_stl_error(hash_map_put(&endpoint->routes, &previous.session_id, &connection));
    return rc;
  }
  rc = flowie_ingress_set_route(ingress, route);
  if (rc != SALTS_OK) {
    (void)hash_map_remove(&endpoint->routes, &route->session_id, NULL);
    (void)flowie_stl_error(hash_map_put(&endpoint->routes, &previous.session_id, &connection));
    return rc;
  }
  connection->route = *route;
  connection->route.size = sizeof(connection->route);
  connection->session = session;
  session->connection = connection;
  connection->principal_expiry_pending = 0;
  flowie_principal_deadline_apply(endpoint, session, principal_deadline_ns);
  session->expiry_deadline_ns = 0u;
  session->expiry_at_epoch_seconds = 0u;
  session->expiry_session_generation = 0u;
  session->will_deadline_ns = 0u;
  session->will_at_epoch_seconds = 0u;
  session->will_session_generation = 0u;
  if (endpoint->expiry_await_active)
    (void)coro_executor_await_complete(flowie_endpoint_execution(endpoint)->executor,
                                       endpoint->expiry_await, SALTS_EINTR);
  return SALTS_OK;
}

static int flowie_endpoint_ack_enqueue(flowie_endpoint_connection_t *connection,
                                       flowie_mqtt_version_t version,
                                       const flowie_session_ack_intent_t *ack) {
  flowie_mqtt_control_packet_t control = FLOWIE_MQTT_CONTROL_PACKET_INIT;
  flowie_reply_request_t *request = NULL;
  int rc;
  if (!connection || !ack) return SALTS_EINVAL;
  rc = flowie_session_ack_control_packet(ack, version, &control);
  if (rc != SALTS_OK) return rc;
  rc = flowie_reply_control_request_create(connection->endpoint, &connection->route, &control, 0, 1,
                                           &request);
  if (rc != SALTS_OK) return rc;
  return flowie_connection_reply_enqueue(connection, request);
}

static int flowie_endpoint_delivery_replay_enqueue(flowie_endpoint_connection_t *connection) {
  flowie_session_snapshot_t snapshot = FLOWIE_SESSION_SNAPSHOT_INIT;
  size_t index = 0u;
  uint64_t now_epoch_seconds;
  int rc;
  if (!connection || !connection->session) return SALTS_EINVAL;
  rc = flowie_session_owner_snapshot(connection->session->owner, &snapshot);
  if (rc != SALTS_OK || !flowie_mqtt_version_is_supported(snapshot.version))
    return rc != SALTS_OK ? rc : SALTS_EPROTO;
  now_epoch_seconds = flowie_security_now_epoch_seconds();
  if (now_epoch_seconds == 0u) return SALTS_EIO;
  rc = flowie_endpoint_session_deliveries_expire(connection->endpoint, connection->session,
                                                 now_epoch_seconds);
  if (rc != SALTS_OK) return rc;
  for (;;) {
    flowie_mqtt_span_t packet = {0};
    flowie_reply_request_t *request = NULL;
    uint16_t packet_id = 0u;
    uint64_t expiry_at_epoch_seconds = 0u;
    int queued = 0;
    rc = flowie_session_owner_delivery_replay_at(connection->session->owner, index,
                                                 now_epoch_seconds, &packet, &packet_id,
                                                 &expiry_at_epoch_seconds, &queued);
    if (rc == SALTS_ENOENT) return SALTS_OK;
    if (rc != SALTS_OK) return rc;
    if (packet.size > connection->client_maximum_packet_size &&
        (packet.data[0] >> 4u) == FLOWIE_MQTT_PACKET_PUBLISH) {
      flowie_endpoint_session_t *session = connection->session;
      flowie_session_owner_t *staged = NULL;
      flowie_session_owner_t *owner = session->owner;
      if (connection->endpoint->persistence_enabled) {
        staged = flowie_session_owner_clone(owner);
        if (!staged) return SALTS_ENOMEM;
        owner = staged;
      }
      rc = flowie_session_owner_delivery_cancel(owner, packet_id);
      if (rc == SALTS_OK && staged) {
        rc = flowie_session_commit_staged(connection->endpoint, session, staged, NULL,
                                          session->expiry_at_epoch_seconds,
                                          session->will_at_epoch_seconds);
        if (rc == SALTS_OK) staged = NULL;
      }
      flowie_session_owner_destroy(staged);
      if (rc != SALTS_OK) return rc;
      continue;
    }
    rc = flowie_reply_wire_request_create(connection->endpoint, &connection->route, packet, 1,
                                          connection->session, packet_id, expiry_at_epoch_seconds,
                                          snapshot.version, 0, &request);
    if (rc != SALTS_OK) return rc;
    request->first_delivery_attempt = queued;
    rc = flowie_reply_enqueue(connection->endpoint, request);
    if (rc != SALTS_OK) return rc;
    ++index;
  }
}

static int flowie_endpoint_prepare_delivery_ack(flowie_endpoint_connection_t *connection,
                                                const flowie_mqtt_packet_view_t *packet) {
  flowie_session_ack_intent_t reply = FLOWIE_SESSION_ACK_INTENT_INIT;
  flowie_session_owner_t *owner;
  flowie_session_owner_t *staged = NULL;
  int quota_released;
  int rc;
  if (!connection || !connection->session || !packet) return SALTS_EINVAL;
  owner = connection->session->owner;
  if (connection->endpoint->persistence_enabled) {
    staged = flowie_session_owner_clone(owner);
    if (!staged) return SALTS_ENOMEM;
    owner = staged;
  }
  rc = flowie_session_owner_delivery_ack_ex(owner, packet, &reply, &quota_released);
  if (rc == SALTS_ENOENT) {
    flowie_session_owner_destroy(staged);
    return SALTS_EPROTO;
  }
  if (rc != SALTS_OK) {
    flowie_session_owner_destroy(staged);
    return rc;
  }
  if (staged) {
    rc = flowie_session_commit_staged(connection->endpoint, connection->session, staged, NULL,
                                      connection->session->expiry_at_epoch_seconds,
                                      connection->session->will_at_epoch_seconds);
    if (rc != SALTS_OK) {
      flowie_session_owner_destroy(staged);
      return rc;
    }
  }
  if (packet->type == FLOWIE_MQTT_PACKET_PUBREC &&
      connection->outbound_qos_inflight >= connection->client_receive_maximum &&
      !connection->qos2_window_full_logged) {
    connection->qos2_window_full_logged = 1;
    SALTS_LOG_DEBUGF(tlog_peek_default(), "Flowie.Endpoint",
                     "qos2-window ack=PUBREC outbound_qos_inflight={} "
                     "client_receive_maximum={} queued_replies={} window_released=0 "
                     "action=pubrel-prioritized",
                     (unsigned int)connection->outbound_qos_inflight,
                     (unsigned int)connection->client_receive_maximum,
                     (unsigned long long)deque_size(&connection->send_queue));
  }
  if (quota_released) {
    if (connection->outbound_qos_inflight == 0u) return SALTS_EPROTO;
    connection->outbound_qos_inflight -= 1u;
    if (packet->type == FLOWIE_MQTT_PACKET_PUBCOMP &&
        connection->outbound_qos_inflight + 1u >= connection->client_receive_maximum &&
        !connection->qos2_window_release_logged) {
      connection->qos2_window_release_logged = 1;
      SALTS_LOG_DEBUGF(tlog_peek_default(), "Flowie.Endpoint",
                       "qos2-window ack=PUBCOMP outbound_qos_inflight={} "
                       "client_receive_maximum={} queued_replies={} window_released=1 "
                       "action=delivery-drain-resumed",
                       (unsigned int)connection->outbound_qos_inflight,
                       (unsigned int)connection->client_receive_maximum,
                       (unsigned long long)deque_size(&connection->send_queue));
    }
  }
  if (reply.kind == FLOWIE_SESSION_ACK_NONE)
    return deque_size(&connection->send_queue) != 0u
               ? flowie_connection_schedule_reply_drain(connection)
               : SALTS_OK;
  return flowie_endpoint_ack_enqueue(connection, packet->version, &reply);
}

static int
flowie_subscription_index_apply_subscribe(flowie_endpoint_connection_t *connection,
                                          const flowie_mqtt_packet_view_t *packet,
                                          const flowie_mqtt_subscribe_view_t *subscribe) {
  flowie_mqtt_subscription_iterator_t iterator = FLOWIE_MQTT_SUBSCRIPTION_ITERATOR_INIT;
  flowie_mqtt_subscription_view_t view;
  size_t count = 0u;
  uint32_t subscription_identifier = 0u;
  int rc;
  if (!connection || !connection->session || !packet || !subscribe) return SALTS_EINVAL;
  if (packet->version == FLOWIE_MQTT_VERSION_5 && subscribe->properties.values.size != 0u) {
    flowie_mqtt_property_iterator_t property_iterator = FLOWIE_MQTT_PROPERTY_ITERATOR_INIT;
    flowie_mqtt_property_view_t property = FLOWIE_MQTT_PROPERTY_VIEW_INIT;
    rc = flowie_mqtt_property_iterator_init(&subscribe->properties, &property_iterator);
    if (rc != FLOWIE_MQTT_PARSE_OK) return SALTS_EPROTO;
    while ((rc = flowie_mqtt_property_iterator_next(&property_iterator, &property)) ==
           FLOWIE_MQTT_PARSE_OK) {
      if (property.identifier == FLOWIE_MQTT_PROPERTY_SUBSCRIPTION_IDENTIFIER)
        subscription_identifier = property.integer;
    }
    if (rc != FLOWIE_MQTT_PARSE_NEED_MORE) return SALTS_EPROTO;
  }
  rc = flowie_mqtt_subscription_iterator_init(packet, subscribe, &iterator);
  if (rc != FLOWIE_MQTT_PARSE_OK) return SALTS_EPROTO;
  while ((rc = flowie_mqtt_subscription_iterator_next(&iterator, &view)) == FLOWIE_MQTT_PARSE_OK) {
    flowie_session_subscription_t subscription = FLOWIE_SESSION_SUBSCRIPTION_INIT;
    subscription.filter = view.filter;
    subscription.qos = view.qos;
    subscription.no_local = view.no_local;
    subscription.retain_as_published = view.retain_as_published;
    subscription.retain_handling = view.retain_handling;
    subscription.subscription_identifier = subscription_identifier;
    rc =
        flowie_subscription_member_upsert(connection->endpoint, connection->session, &subscription);
    if (rc != SALTS_OK) return rc;
    ++count;
  }
  return rc == FLOWIE_MQTT_PARSE_NEED_MORE && count == subscribe->entry_count ? SALTS_OK
                                                                              : SALTS_EPROTO;
}

static int
flowie_subscription_index_apply_unsubscribe(flowie_endpoint_connection_t *connection,
                                            const flowie_mqtt_unsubscribe_view_t *unsubscribe) {
  flowie_mqtt_topic_filter_iterator_t iterator = FLOWIE_MQTT_TOPIC_FILTER_ITERATOR_INIT;
  flowie_mqtt_span_t filter;
  size_t count = 0u;
  int rc;
  if (!connection || !connection->session || !unsubscribe) return SALTS_EINVAL;
  rc = flowie_mqtt_topic_filter_iterator_init(unsubscribe, &iterator);
  if (rc != FLOWIE_MQTT_PARSE_OK) return SALTS_EPROTO;
  while ((rc = flowie_mqtt_topic_filter_iterator_next(&iterator, &filter)) ==
         FLOWIE_MQTT_PARSE_OK) {
    rc = flowie_subscription_member_remove(connection->endpoint, connection->session, filter);
    if (rc != SALTS_OK) return rc;
    ++count;
  }
  return rc == FLOWIE_MQTT_PARSE_NEED_MORE && count == unsubscribe->filter_count ? SALTS_OK
                                                                                 : SALTS_EPROTO;
}

static int flowie_endpoint_prepare_subscribe(flowie_endpoint_connection_t *connection,
                                             const flowie_mqtt_packet_view_t *packet) {
  flowie_mqtt_subscribe_view_t subscribe = FLOWIE_MQTT_SUBSCRIBE_VIEW_INIT;
  flowie_mqtt_subscription_iterator_t iterator = FLOWIE_MQTT_SUBSCRIPTION_ITERATOR_INIT;
  flowie_mqtt_subscription_view_t entry;
  flowie_session_subscribe_result_t result = FLOWIE_SESSION_SUBSCRIBE_RESULT_INIT;
  flowie_mqtt_control_packet_t reply = FLOWIE_MQTT_CONTROL_PACKET_INIT;
  flowie_mqtt_packet_view_t filtered_packet = FLOWIE_MQTT_PACKET_VIEW_INIT;
  flowie_mqtt_subscribe_view_t filtered_subscribe = FLOWIE_MQTT_SUBSCRIBE_VIEW_INIT;
  flowie_mqtt_subscribe_packet_t filtered_encode = FLOWIE_MQTT_SUBSCRIBE_PACKET_INIT;
  const flowie_mqtt_packet_view_t *effective_packet = packet;
  const flowie_mqtt_subscribe_view_t *effective_subscribe = &subscribe;
  flowie_mqtt_subscription_t *authorized_entries = NULL;
  uint8_t *authorized = NULL;
  uint8_t *filtered_wire = NULL;
  tstr reasons = NULL;
  tstr existed = NULL;
  flowie_session_owner_t *staged = NULL;
  size_t index = 0u;
  size_t authorized_count = 0u;
  size_t filtered_wire_size = 0u;
  uint32_t subscription_identifier = 0u;
  int subscribed = 0;
  int rc;
  rc = flowie_mqtt_subscribe_parse(packet, &subscribe);
  if (rc != FLOWIE_MQTT_PARSE_OK) return SALTS_EPROTO;
  if (packet->version == FLOWIE_MQTT_VERSION_5 && subscribe.properties.values.size != 0u) {
    flowie_mqtt_property_iterator_t property_iterator = FLOWIE_MQTT_PROPERTY_ITERATOR_INIT;
    flowie_mqtt_property_view_t property = FLOWIE_MQTT_PROPERTY_VIEW_INIT;
    rc = flowie_mqtt_property_iterator_init(&subscribe.properties, &property_iterator);
    if (rc != FLOWIE_MQTT_PARSE_OK) return SALTS_EPROTO;
    while ((rc = flowie_mqtt_property_iterator_next(&property_iterator, &property)) ==
           FLOWIE_MQTT_PARSE_OK) {
      if (property.identifier == FLOWIE_MQTT_PROPERTY_SUBSCRIPTION_IDENTIFIER)
        subscription_identifier = property.integer;
    }
    if (rc != FLOWIE_MQTT_PARSE_NEED_MORE) return SALTS_EPROTO;
  }
  reasons = tstr_new_len(NULL, subscribe.entry_count);
  existed = tstr_new_len(NULL, subscribe.entry_count);
  if (!reasons || !existed) {
    rc = SALTS_ENOMEM;
    goto done;
  }
  authorized = (uint8_t *)calloc(subscribe.entry_count, sizeof(*authorized));
  authorized_entries =
      (flowie_mqtt_subscription_t *)calloc(subscribe.entry_count, sizeof(*authorized_entries));
  if (!authorized || !authorized_entries) {
    rc = SALTS_ENOMEM;
    goto done;
  }
  memset(existed, 0, subscribe.entry_count);
  rc = flowie_mqtt_subscription_iterator_init(packet, &subscribe, &iterator);
  if (rc != FLOWIE_MQTT_PARSE_OK) {
    rc = SALTS_EPROTO;
    goto done;
  }
  while ((rc = flowie_mqtt_subscription_iterator_next(&iterator, &entry)) == FLOWIE_MQTT_PARSE_OK) {
    int was_present = 0;
    int authorization = SALTS_OK;
    if (index >= subscribe.entry_count) {
      rc = SALTS_EPROTO;
      goto done;
    }
    if (connection->endpoint->security_enabled)
      authorization =
          flowie_security_authorize_span(connection, FLOWIE_SECURITY_ACTION_SUBSCRIBE, entry.filter,
                                         FLOWIE_MQTT_SECURITY_TOPIC_FILTER);
    if (authorization == SALTS_EPERM) {
      if (packet->version == FLOWIE_MQTT_VERSION_3_1) {
        rc = authorization;
        goto done;
      }
      reasons[index++] = (char)(packet->version == FLOWIE_MQTT_VERSION_5 ? 0x87 : 0x80);
      continue;
    }
    if (authorization != SALTS_OK) {
      rc = authorization;
      goto done;
    }
    rc = flowie_session_subscription_exists(connection->session->owner, entry.filter, &was_present);
    if (rc != SALTS_OK) goto done;
    authorized[index] = 1u;
    existed[index] = (char)(was_present != 0);
    reasons[index] = (char)entry.qos;
    authorized_entries[authorized_count++] = entry;
    ++index;
  }
  if (rc != FLOWIE_MQTT_PARSE_NEED_MORE || index != subscribe.entry_count) {
    rc = SALTS_EPROTO;
    goto done;
  }
  if (authorized_count == 0u) {
    rc = SALTS_OK;
    goto encode_reply;
  }
  if (authorized_count != subscribe.entry_count) {
    flowie_mqtt_parse_options_t options = FLOWIE_MQTT_PARSE_OPTIONS_INIT;
    filtered_wire = (uint8_t *)malloc(packet->packet.size);
    if (!filtered_wire) {
      rc = SALTS_ENOMEM;
      goto done;
    }
    filtered_encode.version = packet->version;
    filtered_encode.packet_id = subscribe.packet_id;
    filtered_encode.properties = subscribe.properties.values;
    filtered_encode.subscriptions = authorized_entries;
    filtered_encode.subscription_count = authorized_count;
    rc = flowie_mqtt_subscribe_packet_encode(&filtered_encode, filtered_wire, packet->packet.size,
                                             &filtered_wire_size);
    if (rc != FLOWIE_MQTT_PARSE_OK) {
      rc = rc == FLOWIE_MQTT_PARSE_NO_MEMORY ? SALTS_ENOMEM : SALTS_EPROTO;
      goto done;
    }
    options.version = packet->version;
    rc = flowie_mqtt_packet_parse(filtered_wire, filtered_wire_size, &options, &filtered_packet,
                                  NULL, NULL);
    if (rc != FLOWIE_MQTT_PARSE_OK ||
        flowie_mqtt_subscribe_parse(&filtered_packet, &filtered_subscribe) !=
            FLOWIE_MQTT_PARSE_OK) {
      rc = SALTS_EPROTO;
      goto done;
    }
    effective_packet = &filtered_packet;
    effective_subscribe = &filtered_subscribe;
  }
  staged = flowie_session_owner_clone(connection->session->owner);
  if (!staged) {
    rc = SALTS_ENOMEM;
    goto done;
  }
  rc = flowie_session_owner_subscribe(staged, effective_packet, effective_subscribe, &result);
  if (rc == SALTS_OK) {
    if (result.changed) {
      rc = flowie_session_commit_staged(connection->endpoint, connection->session, staged, NULL,
                                        connection->session->expiry_at_epoch_seconds,
                                        connection->session->will_at_epoch_seconds);
      if (rc != SALTS_OK) goto done;
      staged = NULL;
    }
    flowie_session_owner_destroy(staged);
    staged = NULL;
    if (result.changed && flowie_subscription_index_apply_subscribe(
                              connection, effective_packet, effective_subscribe) != SALTS_OK)
      connection->endpoint->subscription_index_valid = 0;
    subscribed = 1;
  } else if (rc == SALTS_ENOSPC) {
    flowie_session_owner_destroy(staged);
    staged = NULL;
    if (packet->version == FLOWIE_MQTT_VERSION_3_1) goto done;
    for (index = 0u; index < subscribe.entry_count; ++index)
      if (authorized[index])
        reasons[index] = (char)(packet->version == FLOWIE_MQTT_VERSION_5 ? 0x97 : 0x80);
  } else {
    goto done;
  }
encode_reply:
  reply.version = packet->version;
  reply.type = FLOWIE_MQTT_PACKET_SUBACK;
  reply.packet_id = subscribe.packet_id;
  reply.reason_codes = (flowie_mqtt_span_t){(const uint8_t *)reasons, subscribe.entry_count};
  rc = flowie_reply_control_enqueue(connection->endpoint, &connection->route, &reply, 0);
  if (rc != SALTS_OK || !subscribed) goto done;
  rc = flowie_mqtt_subscription_iterator_init(packet, &subscribe, &iterator);
  if (rc != FLOWIE_MQTT_PARSE_OK) {
    rc = SALTS_EPROTO;
    goto done;
  }
  index = 0u;
  while ((rc = flowie_mqtt_subscription_iterator_next(&iterator, &entry)) == FLOWIE_MQTT_PARSE_OK) {
    if (index >= subscribe.entry_count) {
      rc = SALTS_EPROTO;
      goto done;
    }
    if (!authorized[index]) {
      ++index;
      continue;
    }
    rc = flowie_retained_replay_subscription(connection, &entry, subscription_identifier,
                                             existed[index] != 0);
    if (rc != SALTS_OK) goto done;
    ++index;
  }
  if (rc == FLOWIE_MQTT_PARSE_NEED_MORE && index == subscribe.entry_count) rc = SALTS_OK;
  else rc = SALTS_EPROTO;

done:
  flowie_session_owner_destroy(staged);
  free(filtered_wire);
  free(authorized_entries);
  free(authorized);
  tstr_freep(&existed);
  tstr_freep(&reasons);
  return rc;
}

static int flowie_endpoint_prepare_unsubscribe(flowie_endpoint_connection_t *connection,
                                               const flowie_mqtt_packet_view_t *packet) {
  flowie_mqtt_unsubscribe_view_t unsubscribe = FLOWIE_MQTT_UNSUBSCRIBE_VIEW_INIT;
  flowie_session_unsubscribe_result_t result = FLOWIE_SESSION_UNSUBSCRIBE_RESULT_INIT;
  flowie_mqtt_control_packet_t reply = FLOWIE_MQTT_CONTROL_PACKET_INIT;
  tstr reasons = NULL;
  flowie_session_owner_t *staged = NULL;
  int rc;
  rc = flowie_mqtt_unsubscribe_parse(packet, &unsubscribe);
  if (rc != FLOWIE_MQTT_PARSE_OK) return SALTS_EPROTO;
  if (packet->version == FLOWIE_MQTT_VERSION_5) {
    reasons = tstr_new_len(NULL, unsubscribe.filter_count);
    if (!reasons) return SALTS_ENOMEM;
  }
  staged = flowie_session_owner_clone(connection->session->owner);
  if (!staged) {
    tstr_free(reasons);
    return SALTS_ENOMEM;
  }
  rc = flowie_session_owner_unsubscribe(staged, packet, &unsubscribe, (uint8_t *)reasons,
                                        reasons ? unsubscribe.filter_count : 0u, &result);
  if (rc != SALTS_OK) {
    flowie_session_owner_destroy(staged);
    tstr_free(reasons);
    return rc;
  }
  if (result.changed) {
    rc = flowie_session_commit_staged(connection->endpoint, connection->session, staged, NULL,
                                      connection->session->expiry_at_epoch_seconds,
                                      connection->session->will_at_epoch_seconds);
    if (rc != SALTS_OK) {
      flowie_session_owner_destroy(staged);
      tstr_free(reasons);
      return rc;
    }
    staged = NULL;
  }
  flowie_session_owner_destroy(staged);
  if (result.changed &&
      flowie_subscription_index_apply_unsubscribe(connection, &unsubscribe) != SALTS_OK)
    connection->endpoint->subscription_index_valid = 0;
  reply.version = packet->version;
  reply.type = FLOWIE_MQTT_PACKET_UNSUBACK;
  reply.packet_id = unsubscribe.packet_id;
  reply.reason_codes = result.reason_codes;
  rc = flowie_reply_control_enqueue(connection->endpoint, &connection->route, &reply, 0);
  tstr_free(reasons);
  return rc;
}

static int flowie_publish_ingress_properties(flowie_endpoint_connection_t *connection,
                                             const flowie_mqtt_packet_view_t *packet,
                                             flowie_mqtt_publish_view_t *publish,
                                             tstr *normalized_packet) {
  flowie_mqtt_property_iterator_t iterator = FLOWIE_MQTT_PROPERTY_ITERATOR_INIT;
  flowie_mqtt_property_view_t property = FLOWIE_MQTT_PROPERTY_VIEW_INIT;
  flowie_mqtt_span_t resolved_topic = {0};
  uint16_t alias = 0u;
  int rc;
  if (!connection || !packet || !publish || !normalized_packet) return SALTS_EINVAL;
  *normalized_packet = NULL;
  if (packet->version != FLOWIE_MQTT_VERSION_5) return SALTS_OK;
  if (publish->properties.values.size == 0u) return SALTS_OK;
  rc = flowie_mqtt_property_iterator_init(&publish->properties, &iterator);
  if (rc != FLOWIE_MQTT_PARSE_OK) return SALTS_EPROTO;
  while ((rc = flowie_mqtt_property_iterator_next(&iterator, &property)) == FLOWIE_MQTT_PARSE_OK) {
    if (property.identifier == FLOWIE_MQTT_PROPERTY_SUBSCRIPTION_IDENTIFIER) return SALTS_EPROTO;
    if (property.identifier == FLOWIE_MQTT_PROPERTY_TOPIC_ALIAS) alias = (uint16_t)property.integer;
  }
  if (rc != FLOWIE_MQTT_PARSE_NEED_MORE) return SALTS_EPROTO;
  if (alias == 0u) return SALTS_OK;
  if (!connection->topic_aliases_initialized || alias > connection->endpoint->topic_alias_maximum)
    return SALTS_ERANGE;

  if (publish->topic.size != 0u) {
    size_t *entry_index = (size_t *)hash_map_get(&connection->topic_alias_index, &alias);
    tstr topic = tstr_new_len(publish->topic.data, publish->topic.size);
    if (!topic) return SALTS_ENOMEM;
    if (entry_index) {
      flowie_topic_alias_entry_t *entry =
          (flowie_topic_alias_entry_t *)vec_at(&connection->topic_aliases, *entry_index);
      if (!entry) {
        tstr_free(topic);
        return SALTS_EPROTO;
      }
      tstr_freep(&entry->topic);
      entry->topic = topic;
      return SALTS_OK;
    }
    {
      flowie_topic_alias_entry_t entry = {alias, topic};
      size_t index = vec_size(&connection->topic_aliases);
      rc = flowie_stl_error(vec_push(&connection->topic_aliases, &entry));
      if (rc == SALTS_OK)
        rc = flowie_stl_error(hash_map_put(&connection->topic_alias_index, &alias, &index));
      if (rc != SALTS_OK) {
        if (vec_size(&connection->topic_aliases) != index)
          (void)flowie_stl_error(vec_resize(&connection->topic_aliases, index));
        tstr_free(topic);
        return rc;
      }
    }
    return SALTS_OK;
  }

  {
    const size_t *entry_index =
        (const size_t *)hash_map_get_const(&connection->topic_alias_index, &alias);
    const flowie_topic_alias_entry_t *entry =
        entry_index ? (const flowie_topic_alias_entry_t *)vec_at_const(&connection->topic_aliases,
                                                                       *entry_index)
                    : NULL;
    flowie_mqtt_publish_packet_t normalized = FLOWIE_MQTT_PUBLISH_PACKET_INIT;
    tstr encoded;
    size_t capacity;
    size_t written = 0u;
    if (!entry || !entry->topic) return SALTS_ENOENT;
    resolved_topic.data = (const uint8_t *)entry->topic;
    resolved_topic.size = tstr_len(entry->topic);
    if (resolved_topic.size > SIZE_MAX - publish->properties.values.size ||
        resolved_topic.size + publish->properties.values.size > SIZE_MAX - publish->payload.size ||
        resolved_topic.size + publish->properties.values.size + publish->payload.size >
            SIZE_MAX - 16u)
      return SALTS_ERANGE;
    capacity = resolved_topic.size + publish->properties.values.size + publish->payload.size + 16u;
    if (capacity > connection->endpoint->max_packet_size) return SALTS_EMSGSIZE;
    encoded = tstr_new_len(NULL, capacity);
    if (!encoded) return SALTS_ENOMEM;
    normalized.version = packet->version;
    normalized.qos = publish->qos;
    normalized.retain = publish->retain;
    normalized.duplicate = publish->duplicate;
    normalized.packet_id = publish->packet_id;
    normalized.topic = resolved_topic;
    normalized.properties = publish->properties.values;
    normalized.payload = publish->payload;
    rc = flowie_mqtt_publish_packet_encode(&normalized, (uint8_t *)encoded, capacity, &written);
    if (rc != FLOWIE_MQTT_PARSE_OK || !tstr_set_len_checked(encoded, written)) {
      tstr_free(encoded);
      return rc == FLOWIE_MQTT_PARSE_TOO_LARGE ? SALTS_EMSGSIZE : SALTS_EPROTO;
    }
    publish->topic = resolved_topic;
    *normalized_packet = encoded;
  }
  return SALTS_OK;
}

static int flowie_prepare_publish_properties(flowie_endpoint_connection_t *connection,
                                             const flowie_mqtt_packet_view_t *packet,
                                             flowie_mqtt_publish_view_t *publish,
                                             tstr *normalized_packet, int *publish_packet,
                                             int *stop_pump) {
  flowie_mqtt_control_packet_t reply = FLOWIE_MQTT_CONTROL_PACKET_INIT;
  int rc = flowie_mqtt_publish_parse(packet, publish);
  if (rc != FLOWIE_MQTT_PARSE_OK) {
    flowie_mqtt_property_block_view_t properties = FLOWIE_MQTT_PROPERTY_BLOCK_VIEW_INIT;
    flowie_mqtt_property_iterator_t iterator = FLOWIE_MQTT_PROPERTY_ITERATOR_INIT;
    flowie_mqtt_property_view_t property = FLOWIE_MQTT_PROPERTY_VIEW_INIT;
    const uint8_t *body = packet->body.data;
    const uint8_t *property_start;
    size_t offset;
    size_t consumed = 0u;
    if (rc != FLOWIE_MQTT_PARSE_PROTOCOL_ERROR || packet->version != FLOWIE_MQTT_VERSION_5 ||
        packet->body.size < 2u)
      return SALTS_EPROTO;
    /* The general parser still rejects the invalid property. Recover its
     * specific MQTT reason from the property where iteration stopped. */
    offset = 2u + ((size_t)body[0] << 8u) + body[1];
    if ((packet->flags & 0x06u) != 0u) offset += 2u;
    if (offset >= packet->body.size ||
        flowie_mqtt_property_block_parse(
            (flowie_mqtt_span_t){body + offset, packet->body.size - offset}, &properties,
            &consumed) != FLOWIE_MQTT_PARSE_OK ||
        flowie_mqtt_property_iterator_init(&properties, &iterator) != FLOWIE_MQTT_PARSE_OK)
      return SALTS_EPROTO;
    do {
      property_start = iterator.cursor;
      rc = flowie_mqtt_property_iterator_next(&iterator, &property);
    } while (rc == FLOWIE_MQTT_PARSE_OK);
    if (rc != FLOWIE_MQTT_PARSE_PROTOCOL_ERROR || iterator.cursor - property_start != 3 ||
        property_start[0] != FLOWIE_MQTT_PROPERTY_TOPIC_ALIAS || property_start[1] != 0u ||
        property_start[2] != 0u)
      return SALTS_EPROTO;
    rc = SALTS_ERANGE;
  } else {
    rc = flowie_publish_ingress_properties(connection, packet, publish, normalized_packet);
  }
  if (rc == SALTS_EPROTO) reply.reason_code = UINT8_C(0x82);
  else if (rc == SALTS_ERANGE || rc == SALTS_ENOENT)
    reply.reason_code = FLOWIE_MQTT_REASON_TOPIC_ALIAS_INVALID;
  else return rc;
  *publish_packet = 0;
  *stop_pump = 1;
  reply.version = packet->version;
  reply.type = FLOWIE_MQTT_PACKET_DISCONNECT;
  return flowie_reply_control_enqueue(connection->endpoint, &connection->route, &reply, 1);
}

static int flowie_endpoint_prepare_publish(flowie_endpoint_connection_t *connection,
                                           flowie_ingress_t *ingress,
                                           const flowie_mqtt_packet_view_t *packet,
                                           int *publish_packet, int *stop_pump) {
  flowie_mqtt_publish_view_t publish = FLOWIE_MQTT_PUBLISH_VIEW_INIT;
  flowie_session_publish_begin_result_t begin = FLOWIE_SESSION_PUBLISH_BEGIN_RESULT_INIT;
  flowie_session_ack_intent_t ack = FLOWIE_SESSION_ACK_INTENT_INIT;
  flowie_protocol_settlement_request_t settlement = FLOWIE_PROTOCOL_SETTLEMENT_REQUEST_INIT;
  flowie_session_owner_t *owner;
  flowie_session_owner_t *staged = NULL;
  tstr normalized_packet = NULL;
  int rc;
  if (!connection || !ingress || !packet || !publish_packet || !stop_pump) return SALTS_EINVAL;
  rc = flowie_prepare_publish_properties(connection, packet, &publish, &normalized_packet,
                                         publish_packet, stop_pump);
  if (rc != SALTS_OK || *stop_pump) return rc;
  if (normalized_packet) {
    rc = flowie_ingress_set_publish_packet(ingress, normalized_packet, tstr_len(normalized_packet));
    tstr_freep(&normalized_packet);
    if (rc != SALTS_OK) return rc;
  }
  if (connection->endpoint->security_enabled || flowie_system_topic_is_version(publish.topic)) {
    rc = flowie_system_topic_is_version(publish.topic)
             ? SALTS_EPERM
             : flowie_security_authorize_span(connection, FLOWIE_SECURITY_ACTION_PUBLISH,
                                              publish.topic, FLOWIE_MQTT_SECURITY_TOPIC);
    if (rc == SALTS_EPERM && packet->version == FLOWIE_MQTT_VERSION_5 && publish.qos != 0u) {
      *publish_packet = 0;
      ack.kind = publish.qos == 1u ? FLOWIE_SESSION_ACK_PUBACK : FLOWIE_SESSION_ACK_PUBREC;
      ack.packet_id = publish.packet_id;
      ack.reason_code = UINT8_C(0x87);
      return flowie_endpoint_ack_enqueue(connection, packet->version, &ack);
    }
    if (rc != SALTS_OK) return rc;
  }
  if (publish.retain && publish.payload.size != 0u &&
      !flowie_retained_message_find(connection->endpoint, publish.topic, NULL) &&
      vec_size(&connection->endpoint->retained_messages) >=
          connection->endpoint->max_retained_messages) {
    *publish_packet = 0;
    if (packet->version == FLOWIE_MQTT_VERSION_5 && publish.qos != 0u) {
      ack.kind = publish.qos == 1u ? FLOWIE_SESSION_ACK_PUBACK : FLOWIE_SESSION_ACK_PUBREC;
      ack.packet_id = publish.packet_id;
      ack.reason_code = FLOWIE_MQTT_REASON_QUOTA_EXCEEDED;
      return flowie_endpoint_ack_enqueue(connection, packet->version, &ack);
    }
    return packet->version == FLOWIE_MQTT_VERSION_5 ? SALTS_OK : SALTS_ENOSPC;
  }
  owner = connection->session->owner;
  if (connection->endpoint->persistence_enabled) {
    staged = flowie_session_owner_clone(owner);
    if (!staged) return SALTS_ENOMEM;
    owner = staged;
  }
  rc = flowie_session_owner_publish_begin(owner, &publish, &begin);
  if (rc == SALTS_OK && staged && begin.admit_application && publish.qos != 0u) {
    rc = flowie_session_commit_staged(connection->endpoint, connection->session, staged, NULL,
                                      connection->session->expiry_at_epoch_seconds,
                                      connection->session->will_at_epoch_seconds);
    if (rc == SALTS_OK) staged = NULL;
  }
  flowie_session_owner_destroy(staged);
  if (rc == SALTS_ENOSPC && packet->version == FLOWIE_MQTT_VERSION_5) {
    flowie_mqtt_control_packet_t reply = FLOWIE_MQTT_CONTROL_PACKET_INIT;
    *publish_packet = 0;
    *stop_pump = 1;
    reply.version = packet->version;
    reply.type = FLOWIE_MQTT_PACKET_DISCONNECT;
    reply.reason_code = FLOWIE_MQTT_REASON_RECEIVE_MAXIMUM_EXCEEDED;
    return flowie_reply_control_enqueue(connection->endpoint, &connection->route, &reply, 1);
  }
  if (rc != SALTS_OK) return rc;
  *publish_packet = begin.admit_application != 0u;
  if (begin.has_ack) return flowie_endpoint_ack_enqueue(connection, packet->version, &begin.ack);
  if (*publish_packet && connection->endpoint->application_dispatch &&
      connection->endpoint->security_enabled)
    flowie_ingress_set_publish_context(ingress, &connection->session->principal, begin.exchange);
  if (!begin.admit_application || publish.qos == 0u) return SALTS_OK;
  settlement.message = begin.message.metadata;
  settlement.point = publish.qos == 1u ? connection->endpoint->settlement.qos1
                                       : connection->endpoint->settlement.qos2;
  settlement.status = SALTS_OK;
  if (settlement.point == FLOWIE_PROTOCOL_SETTLE_ACCEPTED ||
      settlement.point == FLOWIE_PROTOCOL_SETTLE_DURABLE) {
    flowie_protocol_settlement_envelope_t envelope = FLOWIE_PROTOCOL_SETTLEMENT_ENVELOPE_INIT;
    if (connection->settlement_pending) return SALTS_EBUSY;
    envelope.message = settlement.message;
    envelope.requested_point = settlement.point;
    rc = flowie_ingress_set_protocol_settlement(ingress, &envelope);
    if (rc != SALTS_OK) return rc;
    connection->pending_settlement = settlement;
    connection->settlement_pending = 1;
    return SALTS_OK;
  }
  if (settlement.point == FLOWIE_PROTOCOL_SETTLE_PROCESSED ||
      (settlement.message.retain && connection->endpoint->persistence_enabled)) {
    if (connection->settlement_pending) return SALTS_EBUSY;
    connection->pending_settlement = settlement;
    connection->settlement_pending = 1;
    return SALTS_OK;
  }
  owner = connection->session->owner;
  if (connection->endpoint->persistence_enabled) {
    staged = flowie_session_owner_clone(owner);
    if (!staged) return SALTS_ENOMEM;
    owner = staged;
  }
  rc = flowie_session_owner_publish_settle(owner, &connection->route, &settlement, &ack);
  if (rc == SALTS_OK && staged) {
    rc = flowie_session_commit_staged(connection->endpoint, connection->session, staged, NULL,
                                      connection->session->expiry_at_epoch_seconds,
                                      connection->session->will_at_epoch_seconds);
    if (rc == SALTS_OK) staged = NULL;
  }
  flowie_session_owner_destroy(staged);
  if (rc != SALTS_OK) return rc;
  return flowie_endpoint_ack_enqueue(connection, packet->version, &ack);
}

static int flowie_endpoint_publish_complete(void *ctx, flowie_ingress_t *ingress,
                                            const flowie_message_t *message,
                                            const flowie_publish_result_t *result) {
  flowie_endpoint_connection_t *connection = (flowie_endpoint_connection_t *)ctx;
  flowie_protocol_settlement_request_t settlement;
  flowie_session_ack_intent_t ack = FLOWIE_SESSION_ACK_INTENT_INIT;
  flowie_session_owner_t *owner;
  flowie_session_owner_t *staged = NULL;
  flowie_mqtt_version_t version;
  int rc;
  (void)ingress;
  if (!connection || !result || result->size < sizeof(*result)) return SALTS_EINVAL;
  if (!connection->settlement_pending) return result->status;
  settlement = connection->pending_settlement;
  connection->pending_settlement =
      (flowie_protocol_settlement_request_t)FLOWIE_PROTOCOL_SETTLEMENT_REQUEST_INIT;
  connection->settlement_pending = 0;
  if (settlement.point == FLOWIE_PROTOCOL_SETTLE_ACCEPTED ||
      settlement.point == FLOWIE_PROTOCOL_SETTLE_DURABLE) {
    if (result->status != SALTS_OK) return result->status;
    if (connection->endpoint->cluster_enabled &&
        (!connection->cluster_pending ||
         connection->cluster_pending_command != FLOWIE_ENDPOINT_CLUSTER_COMMAND_PUBLISH_SETTLE))
      return SALTS_EPROTO;
    return result->protocol_settlement == settlement.point ? SALTS_OK : SALTS_EPROTO;
  }
  version = (flowie_mqtt_version_t)settlement.message.protocol_version;
  settlement.point = FLOWIE_PROTOCOL_SETTLE_PROCESSED;
  settlement.status = result->status;
  settlement.message_id = message ? message->id : 0u;
  settlement.attempt = message && message->execution_attempt ? message->execution_attempt : 1u;
  if (connection->endpoint->cluster_enabled)
    return flowie_connection_cluster_submit_settlement(connection, &settlement);
  if (settlement.message.retain && connection->endpoint->persistence_enabled) {
    /* Application dispatch admits retained fanout before this completion. Both
     * requests run in order on the owner lane, including on repository failure. */
    if (settlement.status != SALTS_OK) return settlement.status;
    return flowie_reply_settlement_enqueue(connection->endpoint, &connection->route, &settlement);
  }
  owner = connection->session->owner;
  if (connection->endpoint->persistence_enabled) {
    staged = flowie_session_owner_clone(owner);
    if (!staged) return SALTS_ENOMEM;
    owner = staged;
  }
  rc = flowie_session_owner_publish_settle(owner, &connection->route, &settlement, &ack);
  if (rc == SALTS_OK && staged) {
    rc = flowie_session_commit_staged(connection->endpoint, connection->session, staged, NULL,
                                      connection->session->expiry_at_epoch_seconds,
                                      connection->session->will_at_epoch_seconds);
    if (rc == SALTS_OK) staged = NULL;
  }
  flowie_session_owner_destroy(staged);
  if (rc != SALTS_OK) return rc;
  if (ack.kind == FLOWIE_SESSION_ACK_PUBREC && message && message->transport_context) {
    const flowie_direct_publish_context_t *publish = message->transport_context;
    if (publish->on_qos2_committed)
      publish->on_qos2_committed(publish->commit_context, publish->qos2_exchange);
  }
  return flowie_endpoint_ack_enqueue(connection, version, &ack);
}

static int flowie_endpoint_prepare_pubrel(flowie_endpoint_connection_t *connection,
                                          const flowie_mqtt_packet_view_t *packet) {
  flowie_mqtt_control_packet_view_t release = FLOWIE_MQTT_CONTROL_PACKET_VIEW_INIT;
  flowie_session_ack_intent_t ack = FLOWIE_SESSION_ACK_INTENT_INIT;
  flowie_session_owner_t *owner;
  flowie_session_owner_t *staged = NULL;
  int rc = flowie_mqtt_control_packet_parse(packet, &release);
  if (rc != FLOWIE_MQTT_PARSE_OK) return SALTS_EPROTO;
  owner = connection->session->owner;
  if (connection->endpoint->persistence_enabled) {
    staged = flowie_session_owner_clone(owner);
    if (!staged) return SALTS_ENOMEM;
    owner = staged;
  }
  rc = flowie_session_owner_qos2_release(owner, &connection->route, release.packet_id, &ack);
  if (rc == SALTS_ENOENT) {
    flowie_session_owner_destroy(staged);
    staged = NULL;
    ack.kind = FLOWIE_SESSION_ACK_PUBCOMP;
    ack.packet_id = release.packet_id;
    ack.reason_code = packet->version == FLOWIE_MQTT_VERSION_5 ? 0x92u : 0u;
    rc = SALTS_OK;
  }
  if (rc == SALTS_OK && staged) {
    rc = flowie_session_commit_staged(connection->endpoint, connection->session, staged, NULL,
                                      connection->session->expiry_at_epoch_seconds,
                                      connection->session->will_at_epoch_seconds);
    if (rc == SALTS_OK) staged = NULL;
  }
  flowie_session_owner_destroy(staged);
  if (rc != SALTS_OK) return rc;
  return flowie_endpoint_ack_enqueue(connection, packet->version, &ack);
}

static int flowie_endpoint_prepare_disconnect(flowie_endpoint_connection_t *connection,
                                              const flowie_mqtt_packet_view_t *packet,
                                              int *stop_pump) {
  flowie_mqtt_control_packet_view_t disconnect = FLOWIE_MQTT_CONTROL_PACKET_VIEW_INIT;
  flowie_session_snapshot_t before = FLOWIE_SESSION_SNAPSHOT_INIT;
  flowie_session_snapshot_t after = FLOWIE_SESSION_SNAPSHOT_INIT;
  flowie_session_owner_t *owner;
  flowie_session_owner_t *staged = NULL;
  int rc;
  if (!stop_pump) return SALTS_EINVAL;
  rc = flowie_mqtt_control_packet_parse(packet, &disconnect);
  if (rc != FLOWIE_MQTT_PARSE_OK) return SALTS_EPROTO;
  owner = connection->session->owner;
  if (connection->endpoint->persistence_enabled) {
    rc = flowie_session_owner_snapshot(owner, &before);
    if (rc != SALTS_OK) return rc;
    staged = flowie_session_owner_clone(owner);
    if (!staged) return SALTS_ENOMEM;
    owner = staged;
  }
  rc = flowie_session_owner_disconnect(owner, &disconnect);
  if (rc == SALTS_OK && staged) {
    rc = flowie_session_owner_snapshot(staged, &after);
    if (rc == SALTS_OK && after.resource_generation != before.resource_generation) {
      rc = flowie_session_commit_staged(connection->endpoint, connection->session, staged, NULL,
                                        connection->session->expiry_at_epoch_seconds,
                                        connection->session->will_at_epoch_seconds);
      if (rc == SALTS_OK) staged = NULL;
    }
  }
  flowie_session_owner_destroy(staged);
  if (rc != SALTS_OK) return rc;
  connection->closing = 1;
  *stop_pump = 1;
  return flowie_server_close(flowie_connection_server(connection), connection->network,
                             SALTS_ENOTCONN);
}

static int flowie_connection_negotiate_connect(flowie_endpoint_connection_t *connection,
                                               const flowie_mqtt_connect_view_t *connect) {
  flowie_mqtt_property_iterator_t iterator = FLOWIE_MQTT_PROPERTY_ITERATOR_INIT;
  flowie_mqtt_property_view_t property = FLOWIE_MQTT_PROPERTY_VIEW_INIT;
  uint64_t keep_alive_timeout_ms;
  int rc;
  if (!connection || !connect) return SALTS_EINVAL;
  connection->client_receive_maximum = UINT16_MAX;
  connection->client_maximum_packet_size = FLOWIE_MQTT_MAX_WIRE_PACKET_SIZE;
  connection->keep_alive_interval_ns = 0u;
  if (connect->version == FLOWIE_MQTT_VERSION_5 && connect->properties.values.size != 0u) {
    rc = flowie_mqtt_property_iterator_init(&connect->properties, &iterator);
    if (rc != FLOWIE_MQTT_PARSE_OK) return SALTS_EPROTO;
    while ((rc = flowie_mqtt_property_iterator_next(&iterator, &property)) ==
           FLOWIE_MQTT_PARSE_OK) {
      if (property.identifier == FLOWIE_MQTT_PROPERTY_RECEIVE_MAXIMUM)
        connection->client_receive_maximum = (uint16_t)property.integer;
      else if (property.identifier == FLOWIE_MQTT_PROPERTY_MAXIMUM_PACKET_SIZE)
        connection->client_maximum_packet_size = property.integer;
    }
    if (rc != FLOWIE_MQTT_PARSE_NEED_MORE) return SALTS_EPROTO;
  }
  if (connect->keep_alive == 0u) return SALTS_OK;
  keep_alive_timeout_ms = (uint64_t)connect->keep_alive * UINT64_C(1500);
  if (connection->endpoint->recv_timeout_ms != 0u &&
      connection->endpoint->recv_timeout_ms < keep_alive_timeout_ms)
    keep_alive_timeout_ms = connection->endpoint->recv_timeout_ms;
  connection->keep_alive_interval_ns = keep_alive_timeout_ms * UINT64_C(1000000);
  return SALTS_OK;
}

static int flowie_connack_properties_encode(const flowie_endpoint_connection_t *connection,
                                            flowie_mqtt_span_t assigned_client_id, uint8_t *output,
                                            size_t capacity, size_t *written) {
  size_t offset = 0u;
  size_t required = 8u;
  size_t auth_method_size;
  size_t auth_data_size;
  uint16_t receive_maximum;
  uint32_t maximum_packet_size;
  if (!connection || !output || !written ||
      (!assigned_client_id.data && assigned_client_id.size != 0u) ||
      assigned_client_id.size > UINT16_MAX)
    return SALTS_EINVAL;
  receive_maximum = (uint16_t)connection->endpoint->max_inflight_per_session;
  maximum_packet_size = (uint32_t)connection->endpoint->max_packet_size;
  auth_method_size = tstr_len(connection->enhanced_connack_method);
  auth_data_size = tstr_len(connection->enhanced_connack_data);
  if (auth_method_size > UINT16_MAX || auth_data_size > UINT16_MAX ||
      (auth_data_size != 0u && auth_method_size == 0u))
    return SALTS_EPROTO;
  if (connection->endpoint->topic_alias_maximum != 0u) required += 3u;
  if (assigned_client_id.size != 0u) {
    if (required > SIZE_MAX - assigned_client_id.size - 3u) return SALTS_ERANGE;
    required += assigned_client_id.size + 3u;
  }
  if (auth_method_size != 0u) {
    if (required > SIZE_MAX - auth_method_size - 3u) return SALTS_ERANGE;
    required += auth_method_size + 3u;
  }
  if (auth_data_size != 0u) {
    if (required > SIZE_MAX - auth_data_size - 3u) return SALTS_ERANGE;
    required += auth_data_size + 3u;
  }
  if (capacity < required) return SALTS_ENOSPC;
  output[offset++] = FLOWIE_MQTT_PROPERTY_RECEIVE_MAXIMUM;
  output[offset++] = (uint8_t)(receive_maximum >> 8u);
  output[offset++] = (uint8_t)receive_maximum;
  output[offset++] = FLOWIE_MQTT_PROPERTY_MAXIMUM_PACKET_SIZE;
  output[offset++] = (uint8_t)(maximum_packet_size >> 24u);
  output[offset++] = (uint8_t)(maximum_packet_size >> 16u);
  output[offset++] = (uint8_t)(maximum_packet_size >> 8u);
  output[offset++] = (uint8_t)maximum_packet_size;
  if (connection->endpoint->topic_alias_maximum != 0u) {
    output[offset++] = FLOWIE_MQTT_PROPERTY_TOPIC_ALIAS_MAXIMUM;
    output[offset++] = (uint8_t)(connection->endpoint->topic_alias_maximum >> 8u);
    output[offset++] = (uint8_t)connection->endpoint->topic_alias_maximum;
  }
  if (assigned_client_id.size != 0u) {
    output[offset++] = FLOWIE_MQTT_PROPERTY_ASSIGNED_CLIENT_IDENTIFIER;
    output[offset++] = (uint8_t)(assigned_client_id.size >> 8u);
    output[offset++] = (uint8_t)assigned_client_id.size;
    memcpy(output + offset, assigned_client_id.data, assigned_client_id.size);
    offset += assigned_client_id.size;
  }
  if (auth_method_size != 0u) {
    output[offset++] = FLOWIE_MQTT_PROPERTY_AUTHENTICATION_METHOD;
    output[offset++] = (uint8_t)(auth_method_size >> 8u);
    output[offset++] = (uint8_t)auth_method_size;
    memcpy(output + offset, connection->enhanced_connack_method, auth_method_size);
    offset += auth_method_size;
  }
  if (auth_data_size != 0u) {
    output[offset++] = FLOWIE_MQTT_PROPERTY_AUTHENTICATION_DATA;
    output[offset++] = (uint8_t)(auth_data_size >> 8u);
    output[offset++] = (uint8_t)auth_data_size;
    memcpy(output + offset, connection->enhanced_connack_data, auth_data_size);
    offset += auth_data_size;
  }
  *written = offset;
  return SALTS_OK;
}

static int flowie_connack_properties_capacity(const flowie_endpoint_connection_t *connection,
                                              flowie_mqtt_span_t assigned_client_id,
                                              size_t *capacity_out) {
  size_t capacity = 8u;
  size_t auth_method_size;
  size_t auth_data_size;
  if (!connection || !capacity_out || (!assigned_client_id.data && assigned_client_id.size != 0u) ||
      assigned_client_id.size > UINT16_MAX)
    return SALTS_EINVAL;
  auth_method_size = tstr_len(connection->enhanced_connack_method);
  auth_data_size = tstr_len(connection->enhanced_connack_data);
  if (auth_method_size > UINT16_MAX || auth_data_size > UINT16_MAX ||
      (auth_data_size != 0u && auth_method_size == 0u))
    return SALTS_EPROTO;
  if (connection->endpoint->topic_alias_maximum != 0u) capacity += 3u;
  if (assigned_client_id.size != 0u) {
    if (capacity > SIZE_MAX - assigned_client_id.size - 3u) return SALTS_ERANGE;
    capacity += assigned_client_id.size + 3u;
  }
  if (auth_method_size != 0u) {
    if (capacity > SIZE_MAX - auth_method_size - 3u) return SALTS_ERANGE;
    capacity += auth_method_size + 3u;
  }
  if (auth_data_size != 0u) {
    if (capacity > SIZE_MAX - auth_data_size - 3u) return SALTS_ERANGE;
    capacity += auth_data_size + 3u;
  }
  *capacity_out = capacity;
  return SALTS_OK;
}

static int flowie_auth_properties(const flowie_mqtt_property_block_view_t *properties,
                                  flowie_mqtt_span_t *method, flowie_mqtt_span_t *data) {
  flowie_mqtt_property_iterator_t iterator = FLOWIE_MQTT_PROPERTY_ITERATOR_INIT;
  flowie_mqtt_property_view_t property = FLOWIE_MQTT_PROPERTY_VIEW_INIT;
  int rc;
  if (!properties || !method || !data) return SALTS_EINVAL;
  *method = (flowie_mqtt_span_t){0};
  *data = (flowie_mqtt_span_t){0};
  if (properties->values.size == 0u) return SALTS_OK;
  rc = flowie_mqtt_property_iterator_init(properties, &iterator);
  if (rc != FLOWIE_MQTT_PARSE_OK) return SALTS_EPROTO;
  while ((rc = flowie_mqtt_property_iterator_next(&iterator, &property)) == FLOWIE_MQTT_PARSE_OK) {
    if (property.identifier == FLOWIE_MQTT_PROPERTY_AUTHENTICATION_METHOD) *method = property.value;
    else if (property.identifier == FLOWIE_MQTT_PROPERTY_AUTHENTICATION_DATA)
      *data = property.value;
  }
  return rc == FLOWIE_MQTT_PARSE_NEED_MORE ? SALTS_OK : SALTS_EPROTO;
}

static int flowie_auth_reply_enqueue(flowie_endpoint_connection_t *connection, uint8_t reason_code,
                                     flowie_mqtt_span_t method, const uint8_t *data,
                                     size_t data_size, int close_after_send) {
  flowie_mqtt_control_packet_t reply = FLOWIE_MQTT_CONTROL_PACKET_INIT;
  tstr properties;
  size_t capacity;
  size_t offset = 0u;
  int rc;
  if (!connection) return SALTS_EINVAL;
  if (close_after_send) {
    reply.version = FLOWIE_MQTT_VERSION_5;
    reply.type = FLOWIE_MQTT_PACKET_DISCONNECT;
    reply.reason_code = reason_code;
    return flowie_reply_control_enqueue(connection->endpoint, &connection->route, &reply, 1);
  }
  if (!method.data || method.size == 0u || method.size > UINT16_MAX || data_size > UINT16_MAX ||
      (data_size != 0u && !data))
    return SALTS_EINVAL;
  if (method.size > SIZE_MAX - data_size - 6u) return SALTS_ERANGE;
  capacity = method.size + data_size + 6u;
  properties = tstr_new_len(NULL, capacity);
  if (!properties) return SALTS_ENOMEM;
  properties[offset++] = (char)FLOWIE_MQTT_PROPERTY_AUTHENTICATION_METHOD;
  properties[offset++] = (char)(method.size >> 8u);
  properties[offset++] = (char)method.size;
  memcpy(properties + offset, method.data, method.size);
  offset += method.size;
  if (data_size != 0u) {
    properties[offset++] = (char)FLOWIE_MQTT_PROPERTY_AUTHENTICATION_DATA;
    properties[offset++] = (char)(data_size >> 8u);
    properties[offset++] = (char)data_size;
    memcpy(properties + offset, data, data_size);
    offset += data_size;
  }
  if (!tstr_set_len_checked(properties, offset)) {
    tstr_free(properties);
    return SALTS_ERANGE;
  }
  reply.version = FLOWIE_MQTT_VERSION_5;
  reply.type = close_after_send ? FLOWIE_MQTT_PACKET_DISCONNECT : FLOWIE_MQTT_PACKET_AUTH;
  reply.reason_code = reason_code;
  reply.properties = (flowie_mqtt_span_t){(const uint8_t *)properties, tstr_len(properties)};
  rc = flowie_reply_control_enqueue(connection->endpoint, &connection->route, &reply,
                                    close_after_send);
  tstr_free(properties);
  return rc;
}

static int flowie_enhanced_connack_set(flowie_endpoint_connection_t *connection,
                                       flowie_mqtt_span_t method, const uint8_t *data,
                                       size_t data_size) {
  tstr owned_method;
  tstr owned_data = NULL;
  if (!connection || !method.data || method.size == 0u || method.size > UINT16_MAX ||
      data_size > UINT16_MAX || (data_size != 0u && !data))
    return SALTS_EINVAL;
  owned_method = tstr_new_len(method.data, method.size);
  if (!owned_method) return SALTS_ENOMEM;
  if (data_size != 0u) {
    owned_data = tstr_new_len(data, data_size);
    if (!owned_data) {
      tstr_free(owned_method);
      return SALTS_ENOMEM;
    }
  }
  tstr_freep(&connection->enhanced_connack_method);
  tstr_freep(&connection->enhanced_connack_data);
  connection->enhanced_connack_method = owned_method;
  connection->enhanced_connack_data = owned_data;
  return SALTS_OK;
}

static int flowie_enhanced_auth_begin(flowie_endpoint_connection_t *connection,
                                      const flowie_mqtt_packet_view_t *packet,
                                      const flowie_mqtt_connect_view_t *connect,
                                      flowie_security_enhanced_auth_result_t *result) {
  flowie_security_enhanced_auth_request_t request = FLOWIE_SECURITY_ENHANCED_AUTH_REQUEST_INIT;
  flowie_transport_auth_context_t transport_context;
  flowie_mqtt_span_t method = {0};
  flowie_mqtt_span_t data = {0};
  tstr identity = NULL;
  tstr method_text = NULL;
  void *exchange = NULL;
  int rc;
  if (!connection || !packet || !connect || !result) return SALTS_EINVAL;
  rc = flowie_auth_properties(&connect->properties, &method, &data);
  if (rc != SALTS_OK || method.size == 0u) return rc == SALTS_OK ? SALTS_ENOENT : rc;
  if (!connection->endpoint->enhanced_auth_enabled ||
      method.size != tstr_len(connection->endpoint->security_auth_method) ||
      memcmp(method.data, connection->endpoint->security_auth_method, method.size) != 0)
    return SALTS_ENOTSUP;
  identity = tstr_new_len(connect->username.data, connect->username.size);
  method_text = tstr_new_len(method.data, method.size);
  if (!identity || !method_text) {
    rc = SALTS_ENOMEM;
    goto done;
  }
  request.identity = identity;
  request.method = method_text;
  request.data = data.data;
  request.data_size = data.size;
  request.protocol = "mqtt5";
  rc = flowie_transport_auth_context_init(connection, &transport_context);
  if (rc != SALTS_OK) goto done;
  flowie_enhanced_auth_request_set_transport(&request, &transport_context);
  rc = flowie_security_enhanced_auth_begin(&connection->endpoint->enhanced_auth_provider, &request,
                                           &exchange, result);
  if (rc != SALTS_OK) goto done;
  if (result->status == FLOWIE_SECURITY_ENHANCED_AUTH_CONTINUE) {
    connection->pending_connect_packet = tstr_new_len(packet->packet.data, packet->packet.size);
    connection->enhanced_auth_method = tstr_dup(method_text);
    if (!connection->pending_connect_packet || !connection->enhanced_auth_method) {
      rc = SALTS_ENOMEM;
      goto done;
    }
    connection->enhanced_auth_exchange = exchange;
    exchange = NULL;
  }

done:
  if (exchange)
    flowie_security_enhanced_auth_cancel(&connection->endpoint->enhanced_auth_provider, exchange);
  tstr_free(identity);
  tstr_free(method_text);
  if (rc != SALTS_OK) flowie_connection_enhanced_auth_clear(connection);
  return rc;
}

static int flowie_reauth_commit_principal(flowie_endpoint_connection_t *connection,
                                          const flowie_security_principal_t *principal) {
  flowie_endpoint_session_t *session;
  flowie_session_owner_t *staged = NULL;
  uint64_t principal_deadline_ns;
  int rc;
  if (!connection || !connection->session || !principal) return SALTS_EINVAL;
  session = connection->session;
  if (!flowie_security_principal_same_owner(&session->principal, principal)) return SALTS_EPERM;
  rc = flowie_security_authorize(connection->endpoint, principal, FLOWIE_SECURITY_ACTION_CONNECT,
                                 FLOWIE_SECURITY_RESOURCE_GENERIC, session->client_id_owned, NULL);
  if (rc != SALTS_OK) return rc;
  rc = flowie_principal_deadline_compute(principal, &principal_deadline_ns);
  if (rc != SALTS_OK) return rc;
  if (!connection->endpoint->persistence_enabled) {
    session->principal = *principal;
    flowie_principal_deadline_apply(connection->endpoint, session, principal_deadline_ns);
    return SALTS_OK;
  }
  staged = flowie_session_owner_clone(session->owner);
  if (!staged) return SALTS_ENOMEM;
  rc = flowie_session_owner_touch(staged);
  if (rc == SALTS_OK)
    rc = flowie_session_commit_staged(connection->endpoint, session, staged, principal,
                                      session->expiry_at_epoch_seconds,
                                      session->will_at_epoch_seconds);
  if (rc == SALTS_OK) staged = NULL;
  flowie_session_owner_destroy(staged);
  if (rc == SALTS_OK)
    flowie_principal_deadline_apply(connection->endpoint, session, principal_deadline_ns);
  return rc;
}

static int flowie_enhanced_reauth_begin(flowie_endpoint_connection_t *connection,
                                        flowie_mqtt_span_t method, flowie_mqtt_span_t data,
                                        flowie_security_enhanced_auth_result_t *result) {
  flowie_security_enhanced_auth_request_t request = FLOWIE_SECURITY_ENHANCED_AUTH_REQUEST_INIT;
  flowie_transport_auth_context_t transport_context;
  tstr method_text = NULL;
  void *exchange = NULL;
  int rc;
  if (!connection || !connection->session || !result || !method.data || method.size == 0u)
    return SALTS_EINVAL;
  if (!connection->endpoint->enhanced_auth_enabled ||
      method.size != tstr_len(connection->endpoint->security_auth_method) ||
      memcmp(method.data, connection->endpoint->security_auth_method, method.size) != 0)
    return SALTS_ENOTSUP;
  method_text = tstr_new_len(method.data, method.size);
  if (!method_text) return SALTS_ENOMEM;
  request.identity = connection->session->principal.principal_id;
  request.method = method_text;
  request.data = data.data;
  request.data_size = data.size;
  request.protocol = "mqtt5";
  rc = flowie_transport_auth_context_init(connection, &transport_context);
  if (rc != SALTS_OK) {
    tstr_free(method_text);
    return rc;
  }
  flowie_enhanced_auth_request_set_transport(&request, &transport_context);
  rc = flowie_security_enhanced_auth_begin(&connection->endpoint->enhanced_auth_provider, &request,
                                           &exchange, result);
  if (rc == SALTS_OK && result->status == FLOWIE_SECURITY_ENHANCED_AUTH_CONTINUE) {
    connection->enhanced_auth_method = tstr_dup(method_text);
    if (!connection->enhanced_auth_method) {
      rc = SALTS_ENOMEM;
    } else {
      connection->enhanced_auth_exchange = exchange;
      connection->enhanced_auth_reauth = 1;
      exchange = NULL;
    }
  } else if (rc == SALTS_OK) {
    rc = flowie_reauth_commit_principal(connection, &result->principal);
  }
  if (exchange)
    flowie_security_enhanced_auth_cancel(&connection->endpoint->enhanced_auth_provider, exchange);
  tstr_free(method_text);
  if (rc != SALTS_OK) flowie_connection_enhanced_auth_clear(connection);
  return rc;
}

static int flowie_endpoint_principal_expiry_gate(flowie_endpoint_connection_t *connection,
                                                 const flowie_mqtt_packet_view_t *packet,
                                                 int *publish_packet, int *stop_pump) {
  flowie_mqtt_control_packet_t reply = FLOWIE_MQTT_CONTROL_PACKET_INIT;
  const flowie_security_principal_t *principal;
  uint64_t now;
  int status;
  if (!connection || !packet || !publish_packet || !stop_pump) return SALTS_EINVAL;
  if (!connection->endpoint->security_enabled ||
      (!connection->session && !connection->cluster_connected))
    return SALTS_OK;
  if (connection->principal_expiry_pending) {
    *publish_packet = 0;
    *stop_pump = 1;
    return SALTS_OK;
  }
  if (packet->type == FLOWIE_MQTT_PACKET_AUTH || packet->type == FLOWIE_MQTT_PACKET_DISCONNECT)
    return SALTS_OK;
  principal = connection->endpoint->cluster_enabled ? &connection->cluster_principal
                                                    : &connection->session->principal;
  if (principal->expires_at == 0u) return SALTS_OK;
  now = flowie_security_now_epoch_seconds();
  status = now == 0u ? SALTS_EIO : now >= principal->expires_at ? SALTS_EPERM : SALTS_OK;
  if (status == SALTS_OK) return SALTS_OK;
  *publish_packet = 0;
  *stop_pump = 1;
  if (packet->version != FLOWIE_MQTT_VERSION_5) return status;
  reply.version = packet->version;
  reply.type = FLOWIE_MQTT_PACKET_DISCONNECT;
  reply.reason_code = FLOWIE_MQTT_REASON_NOT_AUTHORIZED;
  return flowie_reply_control_enqueue(connection->endpoint, &connection->route, &reply, 1);
}

static int flowie_endpoint_cluster_action_validate(const flowie_endpoint_connection_t *connection,
                                                   const flowie_endpoint_cluster_action_t *action) {
  if (!connection || !action || action->size < sizeof(*action) ||
      action->abi_version != FLOWIE_ENDPOINT_CLUSTER_BINDING_ABI_CURRENT ||
      action->mqtt_version != connection->version || action->close_after_send > 1u ||
      (!action->packet.data && action->packet.size != 0u) ||
      action->packet.size > connection->endpoint->max_packet_size ||
      (action->settlement_point != (flowie_protocol_settlement_point_t)0 &&
       (action->settlement_point < FLOWIE_PROTOCOL_SETTLE_RECEIVED ||
        action->settlement_point > FLOWIE_PROTOCOL_SETTLE_DURABLE)))
    return SALTS_EPROTO;
  return SALTS_OK;
}

static int flowie_connection_cluster_action_apply(void *ctx,
                                                  const flowie_endpoint_cluster_action_t *action) {
  flowie_endpoint_connection_t *connection = (flowie_endpoint_connection_t *)ctx;
  flowie_reply_request_t *request = NULL;
  int rc;
  if (!connection || !connection->endpoint->cluster_enabled || connection->cluster_detached)
    return SALTS_ENOTCONN;
  rc = flowie_endpoint_cluster_action_validate(connection, action);
  if (rc != SALTS_OK) return rc;
  if (action->packet.size == 0u) {
    if (action->close_after_send) flowie_connection_close(connection, SALTS_ENOTCONN);
    return SALTS_OK;
  }
  rc = flowie_reply_wire_request_create(connection->endpoint, &connection->route, action->packet, 0,
                                        NULL, 0u, 0u, action->mqtt_version,
                                        action->close_after_send, &request);
  if (rc != SALTS_OK) return rc;
  return flowie_connection_reply_enqueue(connection, request);
}

static int
flowie_connection_cluster_connect_action_apply(flowie_endpoint_connection_t *connection,
                                               const flowie_endpoint_cluster_action_t *action) {
  flowie_mqtt_parse_options_t options = FLOWIE_MQTT_PARSE_OPTIONS_INIT;
  flowie_mqtt_packet_view_t packet = FLOWIE_MQTT_PACKET_VIEW_INIT;
  flowie_mqtt_control_packet_view_t view = FLOWIE_MQTT_CONTROL_PACKET_VIEW_INIT;
  flowie_mqtt_control_packet_t control = FLOWIE_MQTT_CONTROL_PACKET_INIT;
  flowie_endpoint_cluster_action_t augmented = FLOWIE_ENDPOINT_CLUSTER_ACTION_INIT;
  flowie_mqtt_span_t assigned_client_id = {0};
  tstr properties = NULL;
  tstr wire = NULL;
  size_t endpoint_properties_capacity = 0u;
  size_t endpoint_properties_size = 0u;
  size_t properties_capacity;
  size_t wire_capacity;
  size_t wire_size = 0u;
  size_t consumed = 0u;
  int rc;
  if (!connection || !action) return SALTS_EINVAL;
  rc = flowie_endpoint_cluster_action_validate(connection, action);
  if (rc != SALTS_OK || action->packet.size == 0u) return rc == SALTS_OK ? SALTS_EPROTO : rc;
  options.version = connection->version;
  options.max_packet_size = connection->endpoint->max_packet_size;
  rc = flowie_mqtt_packet_parse(action->packet.data, action->packet.size, &options, &packet,
                                &consumed, NULL);
  if (rc != FLOWIE_MQTT_PARSE_OK || consumed != action->packet.size ||
      packet.type != FLOWIE_MQTT_PACKET_CONNACK ||
      flowie_mqtt_control_packet_parse(&packet, &view) != FLOWIE_MQTT_PARSE_OK)
    return SALTS_EPROTO;
  if (connection->version != FLOWIE_MQTT_VERSION_5 || view.reason_code != 0u)
    return flowie_connection_cluster_action_apply(connection, action);
  if (connection->cluster_client_id_assigned) {
    assigned_client_id = (flowie_mqtt_span_t){(const uint8_t *)connection->cluster_client_id,
                                              tstr_len(connection->cluster_client_id)};
  }
  rc = flowie_connack_properties_capacity(connection, assigned_client_id,
                                          &endpoint_properties_capacity);
  if (rc != SALTS_OK) return rc;
  if (view.properties.values.size > SIZE_MAX - endpoint_properties_capacity) return SALTS_ERANGE;
  properties_capacity = view.properties.values.size + endpoint_properties_capacity;
  if (properties_capacity > connection->endpoint->max_packet_size) return SALTS_EMSGSIZE;
  properties = tstr_new_len(NULL, properties_capacity);
  if (!properties) return SALTS_ENOMEM;
  if (view.properties.values.size != 0u)
    memcpy(properties, view.properties.values.data, view.properties.values.size);
  rc = flowie_connack_properties_encode(connection, assigned_client_id,
                                        (uint8_t *)properties + view.properties.values.size,
                                        endpoint_properties_capacity, &endpoint_properties_size);
  if (rc != SALTS_OK) goto done;
  if (!tstr_set_len_checked(properties, view.properties.values.size + endpoint_properties_size)) {
    rc = SALTS_ERANGE;
    goto done;
  }
  if (action->packet.size > SIZE_MAX - endpoint_properties_size - 4u) {
    rc = SALTS_ERANGE;
    goto done;
  }
  wire_capacity = action->packet.size + endpoint_properties_size + 4u;
  if (wire_capacity > connection->endpoint->max_packet_size)
    wire_capacity = connection->endpoint->max_packet_size;
  wire = tstr_new_len(NULL, wire_capacity);
  if (!wire) {
    rc = SALTS_ENOMEM;
    goto done;
  }
  control.version = view.version;
  control.type = view.type;
  control.session_present = view.session_present;
  control.reason_code = view.reason_code;
  control.properties = (flowie_mqtt_span_t){(const uint8_t *)properties, tstr_len(properties)};
  rc = flowie_mqtt_control_packet_encode(&control, (uint8_t *)wire, wire_capacity, &wire_size);
  if (rc != FLOWIE_MQTT_PARSE_OK || !tstr_set_len_checked(wire, wire_size)) {
    rc = rc == FLOWIE_MQTT_PARSE_TOO_LARGE ? SALTS_EMSGSIZE : SALTS_EPROTO;
    goto done;
  }
  augmented = *action;
  augmented.packet = (flowie_mqtt_span_t){(const uint8_t *)wire, wire_size};
  rc = flowie_connection_cluster_action_apply(connection, &augmented);

done:
  tstr_free(wire);
  tstr_free(properties);
  return rc;
}

static int flowie_connection_cluster_suback_apply(flowie_endpoint_connection_t *connection,
                                                  const flowie_endpoint_cluster_action_t *action) {
  flowie_mqtt_parse_options_t options = FLOWIE_MQTT_PARSE_OPTIONS_INIT;
  flowie_mqtt_packet_view_t packet = FLOWIE_MQTT_PACKET_VIEW_INIT;
  flowie_mqtt_control_packet_view_t view = FLOWIE_MQTT_CONTROL_PACKET_VIEW_INIT;
  flowie_mqtt_control_packet_t control = FLOWIE_MQTT_CONTROL_PACKET_INIT;
  flowie_endpoint_cluster_action_t merged_action = FLOWIE_ENDPOINT_CLUSTER_ACTION_INIT;
  tstr reasons = NULL;
  tstr wire = NULL;
  size_t owner_index = 0u;
  size_t wire_capacity;
  size_t wire_size = 0u;
  size_t consumed = 0u;
  int rc;
  if (!connection || !action || !connection->cluster_subscribe_reasons ||
      connection->cluster_subscribe_authorized_count == 0u ||
      connection->cluster_subscribe_packet_id == 0u)
    return SALTS_EINVAL;
  rc = flowie_endpoint_cluster_action_validate(connection, action);
  if (rc != SALTS_OK || action->packet.size == 0u) return rc == SALTS_OK ? SALTS_EPROTO : rc;
  options.version = connection->version;
  options.max_packet_size = connection->endpoint->max_packet_size;
  rc = flowie_mqtt_packet_parse(action->packet.data, action->packet.size, &options, &packet,
                                &consumed, NULL);
  if (rc != FLOWIE_MQTT_PARSE_OK || consumed != action->packet.size ||
      packet.type != FLOWIE_MQTT_PACKET_SUBACK ||
      flowie_mqtt_control_packet_parse(&packet, &view) != FLOWIE_MQTT_PARSE_OK ||
      view.packet_id != connection->cluster_subscribe_packet_id ||
      view.reason_codes.size != connection->cluster_subscribe_authorized_count)
    return SALTS_EPROTO;
  reasons = tstr_new_len(connection->cluster_subscribe_reasons,
                         tstr_len(connection->cluster_subscribe_reasons));
  if (!reasons) return SALTS_ENOMEM;
  for (size_t index = 0u; index < tstr_len(reasons); ++index) {
    if (reasons[index] != FLOWIE_CLUSTER_SUBACK_OWNER_REASON) continue;
    if (owner_index >= view.reason_codes.size) {
      rc = SALTS_EPROTO;
      goto done;
    }
    reasons[index] = (char)view.reason_codes.data[owner_index++];
  }
  if (owner_index != view.reason_codes.size ||
      action->packet.size > SIZE_MAX - (tstr_len(reasons) - view.reason_codes.size) - 4u) {
    rc = owner_index == view.reason_codes.size ? SALTS_ERANGE : SALTS_EPROTO;
    goto done;
  }
  wire_capacity = action->packet.size + (tstr_len(reasons) - view.reason_codes.size) + 4u;
  if (wire_capacity > connection->endpoint->max_packet_size)
    wire_capacity = connection->endpoint->max_packet_size;
  wire = tstr_new_len(NULL, wire_capacity);
  if (!wire) {
    rc = SALTS_ENOMEM;
    goto done;
  }
  control.version = view.version;
  control.type = view.type;
  control.packet_id = view.packet_id;
  control.properties = view.properties.values;
  control.reason_codes = (flowie_mqtt_span_t){(const uint8_t *)reasons, tstr_len(reasons)};
  rc = flowie_mqtt_control_packet_encode(&control, (uint8_t *)wire, wire_capacity, &wire_size);
  if (rc != FLOWIE_MQTT_PARSE_OK || !tstr_set_len_checked(wire, wire_size)) {
    rc = rc == FLOWIE_MQTT_PARSE_TOO_LARGE ? SALTS_EMSGSIZE : SALTS_EPROTO;
    goto done;
  }
  merged_action = *action;
  merged_action.packet = (flowie_mqtt_span_t){(const uint8_t *)wire, wire_size};
  rc = flowie_connection_cluster_action_apply(connection, &merged_action);

done:
  tstr_free(wire);
  tstr_free(reasons);
  return rc;
}

static int flowie_connection_cluster_takeover_close(void *ctx) {
  flowie_endpoint_connection_t *connection = (flowie_endpoint_connection_t *)ctx;
  flowie_mqtt_control_packet_t control = FLOWIE_MQTT_CONTROL_PACKET_INIT;
  flowie_reply_request_t *request = NULL;
  int rc;
  if (!connection || !connection->endpoint->cluster_enabled || connection->cluster_detached)
    return SALTS_ENOTCONN;
  if (connection->closing || connection->close_when_replies_drain) return SALTS_EALREADY;
  connection->session_takeover = 1;
  if (connection->version != FLOWIE_MQTT_VERSION_5) {
    flowie_connection_close(connection, SALTS_ENOTCONN);
    return SALTS_OK;
  }
  control.version = FLOWIE_MQTT_VERSION_5;
  control.type = FLOWIE_MQTT_PACKET_DISCONNECT;
  control.reason_code = FLOWIE_MQTT_REASON_SESSION_TAKEN_OVER;
  rc = flowie_reply_control_request_create(connection->endpoint, &connection->route, &control, 1, 0,
                                           &request);
  if (rc != SALTS_OK) return rc;
  return flowie_connection_reply_enqueue(connection, request);
}

static void flowie_connection_cluster_detach(flowie_endpoint_connection_t *connection) {
  if (!connection || !connection->endpoint->cluster_enabled || connection->cluster_detached) return;
  connection->endpoint->cluster_binding.detach(connection->endpoint->cluster_binding.ctx,
                                               connection->route.session_id,
                                               connection->route.session_generation);
  flowie_connection_cluster_subscribe_reset(connection);
  connection->cluster_detached = 1;
}

static void flowie_connection_cluster_complete(void *ctx, int status,
                                               const flowie_endpoint_cluster_action_t *action) {
  flowie_endpoint_connection_t *connection = (flowie_endpoint_connection_t *)ctx;
  flowie_endpoint_cluster_command_t command;
  if (!connection || !connection->cluster_pending || connection->cluster_detached) return;
  command = connection->cluster_pending_command;
  if (status == SALTS_OK) {
    if (command == FLOWIE_ENDPOINT_CLUSTER_COMMAND_NONE)
      status = flowie_connection_cluster_connect_action_apply(connection, action);
    else if (command == FLOWIE_ENDPOINT_CLUSTER_COMMAND_SUBSCRIBE &&
             connection->cluster_subscribe_reasons)
      status = flowie_connection_cluster_suback_apply(connection, action);
    else status = flowie_connection_cluster_action_apply(connection, action);
  }
  if (status == SALTS_OK) {
    if (command == FLOWIE_ENDPOINT_CLUSTER_COMMAND_NONE)
      connection->cluster_connected = action && !action->close_after_send;
    else if (command == FLOWIE_ENDPOINT_CLUSTER_COMMAND_PUBLISH)
      connection->cluster_publish_admit_application =
          action && action->settlement_point == FLOWIE_PROTOCOL_SETTLE_DURABLE;
    else if (command == FLOWIE_ENDPOINT_CLUSTER_COMMAND_DISCONNECT)
      connection->cluster_graceful_disconnect = 1;
  }
  if (command == FLOWIE_ENDPOINT_CLUSTER_COMMAND_NONE) {
    tstr_freep(&connection->enhanced_connack_method);
    tstr_freep(&connection->enhanced_connack_data);
  }
  if (command == FLOWIE_ENDPOINT_CLUSTER_COMMAND_SUBSCRIBE)
    flowie_connection_cluster_subscribe_reset(connection);
  connection->cluster_status = status;
  connection->cluster_pending = 0;
  if (connection->cluster_await_active)
    (void)coro_executor_await_complete(flowie_connection_execution(connection)->executor,
                                       connection->cluster_await, SALTS_EINTR);
}

static int flowie_connection_cluster_await_prepare(flowie_endpoint_connection_t *connection) {
  int status;
  if (connection == NULL || connection->cluster_await_active) return SALTS_EBUSY;
  status = coro_executor_await_begin(&connection->cluster_await);
  if (status == SALTS_OK) connection->cluster_await_active = 1;
  return status;
}

static void flowie_connection_cluster_await_abort(flowie_endpoint_connection_t *connection) {
  if (connection == NULL || !connection->cluster_await_active) return;
  (void)coro_executor_await_abort(connection->cluster_await);
  connection->cluster_await_active = 0;
  connection->cluster_await = (coro_executor_await_t){0};
}

static int flowie_connection_cluster_submit_connect(flowie_endpoint_connection_t *connection,
                                                    const flowie_mqtt_connect_view_t *connect,
                                                    const flowie_security_principal_t *principal,
                                                    flowie_mqtt_span_t assigned_client_id) {
  flowie_endpoint_cluster_socket_port_t socket_port = FLOWIE_ENDPOINT_CLUSTER_SOCKET_PORT_INIT;
  flowie_endpoint_cluster_ingress_t ingress = FLOWIE_ENDPOINT_CLUSTER_INGRESS_INIT;
  flowie_transport_auth_context_t transport_context;
  tstr client_id;
  int rc;
  if (!connection || !connect || !connection->endpoint->cluster_enabled ||
      connection->cluster_pending || connection->cluster_connected)
    return SALTS_EINVAL;
  rc = flowie_transport_auth_context_init(connection, &transport_context);
  if (rc != SALTS_OK) return rc;
  client_id = tstr_new_len(connect->client_id.data, connect->client_id.size);
  if (!client_id) return SALTS_ENOMEM;
  tstr_freep(&connection->cluster_client_id);
  connection->cluster_client_id = client_id;
  connection->cluster_client_id_assigned = assigned_client_id.size != 0u;
  connection->cluster_principal =
      principal ? *principal : (flowie_security_principal_t)FLOWIE_SECURITY_PRINCIPAL_INIT;
  rc = flowie_connection_cluster_await_prepare(connection);
  if (rc != SALTS_OK) return rc;
  socket_port.ctx = connection;
  socket_port.takeover_close = flowie_connection_cluster_takeover_close;
  socket_port.apply_action = flowie_connection_cluster_action_apply;
  ingress.remote_address = transport_context.remote_address;
  ingress.transport_peer_address = transport_context.transport_peer_address;
  ingress.proxy_tlvs = (flowie_mqtt_span_t){(const uint8_t *)connection->proxy_tlvs,
                                            tstr_len(connection->proxy_tlvs)};
  connection->cluster_pending = 1;
  connection->cluster_pending_command = FLOWIE_ENDPOINT_CLUSTER_COMMAND_NONE;
  connection->cluster_status = SALTS_EBUSY;
  rc = connection->endpoint->cluster_binding.connect(
      connection->endpoint->cluster_binding.ctx, connection->route.session_id,
      connection->route.session_generation, connect, principal, &ingress, &socket_port,
      flowie_connection_cluster_complete, connection);
  if (rc != SALTS_OK) {
    flowie_connection_cluster_await_abort(connection);
    connection->cluster_pending = 0;
    connection->cluster_status = rc;
  }
  return rc;
}

static int flowie_connection_cluster_submit_command(flowie_endpoint_connection_t *connection,
                                                    flowie_endpoint_cluster_command_t command,
                                                    const flowie_mqtt_packet_view_t *packet) {
  flowie_mqtt_span_t client_id;
  int rc;
  if (!connection || !packet || !connection->cluster_connected || connection->cluster_detached ||
      connection->cluster_pending || command == FLOWIE_ENDPOINT_CLUSTER_COMMAND_NONE ||
      !connection->cluster_client_id)
    return SALTS_EINVAL;
  client_id = (flowie_mqtt_span_t){(const uint8_t *)connection->cluster_client_id,
                                   tstr_len(connection->cluster_client_id)};
  if (command == FLOWIE_ENDPOINT_CLUSTER_COMMAND_PUBLISH)
    connection->cluster_publish_admit_application = 0;
  rc = flowie_connection_cluster_await_prepare(connection);
  if (rc != SALTS_OK) return rc;
  connection->cluster_pending = 1;
  connection->cluster_pending_command = command;
  connection->cluster_status = SALTS_EBUSY;
  rc = connection->endpoint->cluster_binding.command(
      connection->endpoint->cluster_binding.ctx, connection->route.session_id,
      connection->route.session_generation, command, packet->version, client_id, packet->packet,
      flowie_connection_cluster_complete, connection);
  if (rc != SALTS_OK) {
    flowie_connection_cluster_await_abort(connection);
    connection->cluster_pending = 0;
    connection->cluster_status = rc;
  }
  return rc;
}

static int flowie_connection_cluster_submit_settlement(
    flowie_endpoint_connection_t *connection,
    const flowie_protocol_settlement_request_t *settlement) {
  flowie_mqtt_span_t client_id;
  int rc;
  if (!connection || !settlement || settlement->size < sizeof(*settlement) ||
      !connection->cluster_connected || connection->cluster_detached ||
      connection->cluster_pending || !connection->cluster_client_id ||
      settlement->message.protocol != FLOWIE_PROTOCOL_MQTT ||
      settlement->message.protocol_version != (uint32_t)connection->version ||
      settlement->message.session_generation != connection->route.session_generation)
    return SALTS_EINVAL;
  client_id = (flowie_mqtt_span_t){(const uint8_t *)connection->cluster_client_id,
                                   tstr_len(connection->cluster_client_id)};
  rc = flowie_connection_cluster_await_prepare(connection);
  if (rc != SALTS_OK) return rc;
  connection->cluster_pending = 1;
  connection->cluster_pending_command = FLOWIE_ENDPOINT_CLUSTER_COMMAND_PUBLISH_SETTLE;
  connection->cluster_status = SALTS_EBUSY;
  rc = connection->endpoint->cluster_binding.settle(
      connection->endpoint->cluster_binding.ctx, connection->route.session_id,
      connection->route.session_generation, connection->version, client_id, settlement,
      flowie_connection_cluster_complete, connection);
  if (rc != SALTS_OK) {
    flowie_connection_cluster_await_abort(connection);
    connection->cluster_pending = 0;
    connection->cluster_status = rc;
  }
  return rc;
}

static int flowie_endpoint_prepare_cluster_publish(flowie_endpoint_connection_t *connection,
                                                   flowie_ingress_t *ingress,
                                                   const flowie_mqtt_packet_view_t *packet,
                                                   int *publish_packet, int *stop_pump) {
  flowie_mqtt_packet_view_t effective_packet;
  flowie_mqtt_publish_view_t publish = FLOWIE_MQTT_PUBLISH_VIEW_INIT;
  flowie_session_ack_intent_t ack = FLOWIE_SESSION_ACK_INTENT_INIT;
  flowie_protocol_settlement_request_t settlement = FLOWIE_PROTOCOL_SETTLEMENT_REQUEST_INIT;
  tstr normalized_packet = NULL;
  int rc;
  if (!connection || !ingress || !packet || !publish_packet || !stop_pump) return SALTS_EINVAL;
  rc = flowie_prepare_publish_properties(connection, packet, &publish, &normalized_packet,
                                         publish_packet, stop_pump);
  if (rc != SALTS_OK || *stop_pump) return rc;
  if (connection->endpoint->security_enabled) {
    rc = flowie_security_authorize_principal_span(
        connection->endpoint, &connection->cluster_principal, FLOWIE_SECURITY_ACTION_PUBLISH,
        publish.topic, FLOWIE_MQTT_SECURITY_TOPIC,
        (flowie_mqtt_span_t){(const uint8_t *)connection->mqtt_username,
                             tstr_len(connection->mqtt_username)},
        (flowie_mqtt_span_t){(const uint8_t *)connection->cluster_client_id,
                             tstr_len(connection->cluster_client_id)});
    if (rc == SALTS_EPERM && packet->version == FLOWIE_MQTT_VERSION_5 && publish.qos != 0u) {
      tstr_free(normalized_packet);
      *publish_packet = 0;
      ack.kind = publish.qos == 1u ? FLOWIE_SESSION_ACK_PUBACK : FLOWIE_SESSION_ACK_PUBREC;
      ack.packet_id = publish.packet_id;
      ack.reason_code = FLOWIE_MQTT_REASON_NOT_AUTHORIZED;
      return flowie_endpoint_ack_enqueue(connection, packet->version, &ack);
    }
    if (rc != SALTS_OK) {
      tstr_free(normalized_packet);
      return rc;
    }
  }
  effective_packet = *packet;
  if (normalized_packet) {
    effective_packet.packet =
        (flowie_mqtt_span_t){(const uint8_t *)normalized_packet, tstr_len(normalized_packet)};
  }
  *publish_packet = 0;
  *stop_pump = 1;
  rc = flowie_connection_cluster_submit_command(connection, FLOWIE_ENDPOINT_CLUSTER_COMMAND_PUBLISH,
                                                &effective_packet);
  if (rc == SALTS_OK) rc = flowie_connection_cluster_wait(connection);
  if (rc != SALTS_OK || !connection->cluster_publish_admit_application) {
    tstr_free(normalized_packet);
    return rc;
  }
  if (normalized_packet) {
    rc = flowie_ingress_set_publish_packet(ingress, normalized_packet, tstr_len(normalized_packet));
    tstr_freep(&normalized_packet);
    if (rc != SALTS_OK) return rc;
  }
  *publish_packet = 1;
  if (publish.qos == 0u) return SALTS_OK;
  settlement.message.protocol = FLOWIE_PROTOCOL_MQTT;
  settlement.message.protocol_version = (uint32_t)packet->version;
  settlement.message.kind = FLOWIE_PROTOCOL_MESSAGE_DATA;
  settlement.message.qos = publish.qos;
  settlement.message.packet_id = publish.packet_id;
  settlement.message.session_generation = connection->route.session_generation;
  settlement.message.duplicate = publish.duplicate;
  settlement.message.retain = publish.retain;
  settlement.point = publish.qos == 1u ? connection->endpoint->settlement.qos1
                                       : connection->endpoint->settlement.qos2;
  settlement.status = SALTS_OK;
  if (settlement.point == FLOWIE_PROTOCOL_SETTLE_RECEIVED) return SALTS_OK;
  if (connection->settlement_pending) return SALTS_EBUSY;
  if (settlement.point == FLOWIE_PROTOCOL_SETTLE_ACCEPTED ||
      settlement.point == FLOWIE_PROTOCOL_SETTLE_DURABLE) {
    flowie_protocol_settlement_envelope_t envelope = FLOWIE_PROTOCOL_SETTLEMENT_ENVELOPE_INIT;
    envelope.message = settlement.message;
    envelope.requested_point = settlement.point;
    rc = flowie_ingress_set_protocol_settlement(ingress, &envelope);
    if (rc != SALTS_OK) return rc;
  } else if (settlement.point != FLOWIE_PROTOCOL_SETTLE_PROCESSED) {
    return SALTS_EPROTO;
  }
  connection->pending_settlement = settlement;
  connection->settlement_pending = 1;
  return SALTS_OK;
}

static int flowie_endpoint_prepare_cluster_subscribe(flowie_endpoint_connection_t *connection,
                                                     const flowie_mqtt_packet_view_t *packet,
                                                     int *publish_packet, int *stop_pump) {
  flowie_mqtt_subscribe_view_t subscribe = FLOWIE_MQTT_SUBSCRIBE_VIEW_INIT;
  flowie_mqtt_subscription_iterator_t iterator = FLOWIE_MQTT_SUBSCRIPTION_ITERATOR_INIT;
  flowie_mqtt_subscription_view_t entry;
  flowie_mqtt_subscribe_packet_t filtered_encode = FLOWIE_MQTT_SUBSCRIBE_PACKET_INIT;
  flowie_mqtt_packet_view_t effective_packet;
  flowie_mqtt_subscription_t *authorized_entries = NULL;
  flowie_mqtt_control_packet_t reply = FLOWIE_MQTT_CONTROL_PACKET_INIT;
  tstr reasons = NULL;
  tstr filtered_wire = NULL;
  size_t index = 0u;
  size_t authorized_count = 0u;
  size_t filtered_wire_size = 0u;
  int rc;
  if (!connection || !packet || !publish_packet || !stop_pump) return SALTS_EINVAL;
  if (!connection->endpoint->security_enabled) {
    *publish_packet = 0;
    *stop_pump = 1;
    return flowie_connection_cluster_submit_command(
        connection, FLOWIE_ENDPOINT_CLUSTER_COMMAND_SUBSCRIBE, packet);
  }
  if (connection->cluster_subscribe_reasons) return SALTS_EBUSY;
  rc = flowie_mqtt_subscribe_parse(packet, &subscribe);
  if (rc != FLOWIE_MQTT_PARSE_OK) return SALTS_EPROTO;
  reasons = tstr_new_len(NULL, subscribe.entry_count);
  authorized_entries =
      (flowie_mqtt_subscription_t *)calloc(subscribe.entry_count, sizeof(*authorized_entries));
  if (!reasons || !authorized_entries) {
    rc = SALTS_ENOMEM;
    goto done;
  }
  rc = flowie_mqtt_subscription_iterator_init(packet, &subscribe, &iterator);
  if (rc != FLOWIE_MQTT_PARSE_OK) {
    rc = SALTS_EPROTO;
    goto done;
  }
  while ((rc = flowie_mqtt_subscription_iterator_next(&iterator, &entry)) == FLOWIE_MQTT_PARSE_OK) {
    int authorization;
    if (index >= subscribe.entry_count) {
      rc = SALTS_EPROTO;
      goto done;
    }
    authorization = flowie_security_authorize_principal_span(
        connection->endpoint, &connection->cluster_principal, FLOWIE_SECURITY_ACTION_SUBSCRIBE,
        entry.filter, FLOWIE_MQTT_SECURITY_TOPIC_FILTER,
        (flowie_mqtt_span_t){(const uint8_t *)connection->mqtt_username,
                             tstr_len(connection->mqtt_username)},
        (flowie_mqtt_span_t){(const uint8_t *)connection->cluster_client_id,
                             tstr_len(connection->cluster_client_id)});
    if (authorization == SALTS_EPERM) {
      if (packet->version == FLOWIE_MQTT_VERSION_3_1) {
        rc = authorization;
        goto done;
      }
      reasons[index++] =
          (char)(packet->version == FLOWIE_MQTT_VERSION_5 ? FLOWIE_MQTT_REASON_NOT_AUTHORIZED
                                                          : UINT8_C(0x80));
      continue;
    }
    if (authorization != SALTS_OK) {
      rc = authorization;
      goto done;
    }
    reasons[index++] = FLOWIE_CLUSTER_SUBACK_OWNER_REASON;
    authorized_entries[authorized_count++] = entry;
  }
  if (rc != FLOWIE_MQTT_PARSE_NEED_MORE || index != subscribe.entry_count) {
    rc = SALTS_EPROTO;
    goto done;
  }
  *publish_packet = 0;
  if (authorized_count == 0u) {
    reply.version = packet->version;
    reply.type = FLOWIE_MQTT_PACKET_SUBACK;
    reply.packet_id = subscribe.packet_id;
    reply.reason_codes = (flowie_mqtt_span_t){(const uint8_t *)reasons, subscribe.entry_count};
    rc = flowie_reply_control_enqueue(connection->endpoint, &connection->route, &reply, 0);
    goto done;
  }
  effective_packet = *packet;
  if (authorized_count != subscribe.entry_count) {
    filtered_wire = tstr_new_len(NULL, packet->packet.size);
    if (!filtered_wire) {
      rc = SALTS_ENOMEM;
      goto done;
    }
    filtered_encode.version = packet->version;
    filtered_encode.packet_id = subscribe.packet_id;
    filtered_encode.properties = subscribe.properties.values;
    filtered_encode.subscriptions = authorized_entries;
    filtered_encode.subscription_count = authorized_count;
    rc = flowie_mqtt_subscribe_packet_encode(&filtered_encode, (uint8_t *)filtered_wire,
                                             packet->packet.size, &filtered_wire_size);
    if (rc != FLOWIE_MQTT_PARSE_OK || !tstr_set_len_checked(filtered_wire, filtered_wire_size)) {
      rc = rc == FLOWIE_MQTT_PARSE_TOO_LARGE ? SALTS_EMSGSIZE : SALTS_EPROTO;
      goto done;
    }
    effective_packet.packet =
        (flowie_mqtt_span_t){(const uint8_t *)filtered_wire, filtered_wire_size};
    connection->cluster_subscribe_reasons = reasons;
    connection->cluster_subscribe_authorized_count = authorized_count;
    connection->cluster_subscribe_packet_id = subscribe.packet_id;
    reasons = NULL;
  }
  *stop_pump = 1;
  rc = flowie_connection_cluster_submit_command(
      connection, FLOWIE_ENDPOINT_CLUSTER_COMMAND_SUBSCRIBE, &effective_packet);
  if (rc != SALTS_OK) flowie_connection_cluster_subscribe_reset(connection);

done:
  tstr_free(filtered_wire);
  tstr_free(reasons);
  free(authorized_entries);
  return rc;
}

static int flowie_connection_cluster_wait(flowie_endpoint_connection_t *connection) {
  int rc;
  int completion_status = SALTS_OK;
  if (!connection || !connection->cluster_await_active ||
      connection->endpoint->cluster_binding.request_timeout_ms > UINT32_MAX)
    return SALTS_EINVAL;
  rc = coro_executor_await_for(connection->cluster_await,
                               (uint32_t)connection->endpoint->cluster_binding.request_timeout_ms,
                               &completion_status);
  connection->cluster_await_active = 0;
  connection->cluster_await = (coro_executor_await_t){0};
  if (rc == SALTS_OK) rc = completion_status;
  if (connection->cluster_pending && rc != SALTS_EINTR) {
    flowie_connection_cluster_detach(connection);
    connection->cluster_pending = 0;
    connection->cluster_status = rc;
  }
  return connection->cluster_status;
}

static int flowie_endpoint_session_prepare(void *ctx, flowie_ingress_t *ingress,
                                           const flowie_mqtt_packet_view_t *packet,
                                           int *publish_packet, int *stop_pump) {
  flowie_endpoint_connection_t *connection = (flowie_endpoint_connection_t *)ctx;
  flowie_endpoint_t *endpoint;
  flowie_mqtt_connect_view_t connect = FLOWIE_MQTT_CONNECT_VIEW_INIT;
  flowie_session_connect_result_t decision = FLOWIE_SESSION_CONNECT_RESULT_INIT;
  flowie_security_principal_t principal = FLOWIE_SECURITY_PRINCIPAL_INIT;
  flowie_endpoint_session_t *session;
  tstr connack_properties = NULL;
  char assigned_client_id[sizeof("flowie-") - 1u + SALTS_UUID_STRING_SIZE];
  flowie_mqtt_span_t assigned_client_id_span = {0};
  size_t connack_properties_size = 0u;
  uint8_t security_reason = 0u;
  int session_takeover = 0;
  int rc;
  if (!connection || !ingress || !packet || !publish_packet || !stop_pump) return SALTS_EINVAL;
  *publish_packet = 1;
  *stop_pump = 0;
  endpoint = connection->endpoint;
  if (connection->connack_sent) {
    rc = flowie_connection_keep_alive_refresh(connection);
    if (rc != SALTS_OK) return rc;
  }
  if (packet->type == FLOWIE_MQTT_PACKET_CONNECT) {
    flowie_mqtt_span_t enhanced_method = {0};
    flowie_mqtt_span_t enhanced_data = {0};
    rc = flowie_mqtt_connect_parse(packet, &connect);
    if (rc != FLOWIE_MQTT_PARSE_OK) return SALTS_EPROTO;
    rc = flowie_connection_negotiate_connect(connection, &connect);
    if (rc != SALTS_OK) return rc;
    rc = flowie_auth_properties(&connect.properties, &enhanced_method, &enhanced_data);
    if (rc != SALTS_OK) return rc;
    if (!endpoint->security_enabled && enhanced_method.data) {
      decision.reply.type = FLOWIE_MQTT_PACKET_CONNACK;
      decision.reply.version = connect.version;
      decision.reply.reason_code = UINT8_C(0x8c);
      *publish_packet = 0;
      *stop_pump = 1;
      return flowie_reply_control_enqueue(endpoint, &connection->route, &decision.reply, 1);
    }
    rc = flowie_connection_mqtt_username_set(connection, connect.username);
    if (rc != SALTS_OK) return rc;
    if (connect.client_id.size == 0u && connect.version == FLOWIE_MQTT_VERSION_5) {
      uuid_t uuid;
      if (!connect.clean_start) {
        decision.reply.type = FLOWIE_MQTT_PACKET_CONNACK;
        decision.reply.version = connect.version;
        decision.reply.reason_code = UINT8_C(0x85);
        *publish_packet = 0;
        *stop_pump = 1;
        return flowie_reply_control_enqueue(endpoint, &connection->route, &decision.reply, 1);
      }
      memcpy(assigned_client_id, "flowie-", sizeof("flowie-") - 1u);
      rc = uuid_v7_generate(uuid);
      if (rc == SALTS_OK)
        rc = uuid_format(uuid, assigned_client_id + sizeof("flowie-") - 1u, SALTS_UUID_STRING_SIZE);
      if (rc != SALTS_OK) return rc;
      assigned_client_id_span.data = (const uint8_t *)assigned_client_id;
      assigned_client_id_span.size = sizeof("flowie-") - 1u + SALTS_UUID_STRING_LENGTH;
      connect.client_id = assigned_client_id_span;
    }
    if (endpoint->security_enabled) {
      if (connection->enhanced_auth_complete || enhanced_method.size != 0u) {
        if (connection->enhanced_auth_complete) {
          principal = connection->enhanced_principal;
          connection->enhanced_auth_complete = 0;
        } else {
          flowie_security_enhanced_auth_result_t *enhanced_result =
              (flowie_security_enhanced_auth_result_t *)malloc(sizeof(*enhanced_result));
          if (!enhanced_result) return SALTS_ENOMEM;
          *enhanced_result =
              (flowie_security_enhanced_auth_result_t)FLOWIE_SECURITY_ENHANCED_AUTH_RESULT_INIT;
          rc = flowie_enhanced_auth_begin(connection, packet, &connect, enhanced_result);
          if (rc == SALTS_OK && enhanced_result->status == FLOWIE_SECURITY_ENHANCED_AUTH_CONTINUE) {
            *publish_packet = 0;
            rc = flowie_auth_reply_enqueue(connection, UINT8_C(0x18), enhanced_method,
                                           enhanced_result->data, enhanced_result->data_size, 0);
            free(enhanced_result);
            return rc;
          }
          if (rc == SALTS_OK) {
            rc = flowie_enhanced_connack_set(connection, enhanced_method, enhanced_result->data,
                                             enhanced_result->data_size);
            if (rc == SALTS_OK) principal = enhanced_result->principal;
          }
          free(enhanced_result);
        }
        security_reason = rc == SALTS_ENOTSUP ? UINT8_C(0x8c) : UINT8_C(0x87);
      } else {
        rc = flowie_security_authenticate_username(connection, connect.version, connect.username,
                                                   connect.password, &principal, &security_reason);
      }
      if (rc == SALTS_OK) {
        security_reason = connect.version == FLOWIE_MQTT_VERSION_5 ? UINT8_C(0x87) : UINT8_C(0x05);
        rc = flowie_security_authorize_connect_client_id(endpoint, &principal, connect.client_id);
      }
      if (rc == SALTS_OK && connect.will_topic.size != 0u)
        rc = flowie_security_authorize_principal_span(
            endpoint, &principal, FLOWIE_SECURITY_ACTION_PUBLISH, connect.will_topic,
            FLOWIE_MQTT_SECURITY_TOPIC, connect.username, connect.client_id);
      if (rc != SALTS_OK) {
        if (rc == SALTS_ETIMEDOUT || rc == SALTS_EIO) {
          security_reason = connect.version == FLOWIE_MQTT_VERSION_5
                                ? FLOWIE_MQTT_REASON_SERVER_UNAVAILABLE
                                : FLOWIE_MQTT_CONNECT_RETURN_SERVER_UNAVAILABLE;
        } else if (rc == SALTS_EBUSY) {
          security_reason = connect.version == FLOWIE_MQTT_VERSION_5
                                ? FLOWIE_MQTT_REASON_SERVER_BUSY
                                : FLOWIE_MQTT_CONNECT_RETURN_SERVER_UNAVAILABLE;
        } else if (rc != SALTS_EPERM && rc != SALTS_ENOTSUP) {
          return rc;
        }
        decision.reply.type = FLOWIE_MQTT_PACKET_CONNACK;
        decision.reply.version = connect.version;
        decision.reply.reason_code = security_reason;
        decision.close_after_reply = 1u;
        *publish_packet = 0;
        *stop_pump = 1;
        return flowie_reply_control_enqueue(endpoint, &connection->route, &decision.reply, 1);
      }
    }
    if (!endpoint->cluster_enabled && flowie_system_topic_is_version(connect.will_topic)) {
      decision.reply.type = FLOWIE_MQTT_PACKET_CONNACK;
      decision.reply.version = connect.version;
      decision.reply.reason_code = connect.version == FLOWIE_MQTT_VERSION_5 ? 0x87u : 0x05u;
      *publish_packet = 0;
      *stop_pump = 1;
      return flowie_reply_control_enqueue(endpoint, &connection->route, &decision.reply, 1);
    }
    if (endpoint->cluster_enabled) {
      *publish_packet = 0;
      *stop_pump = 1;
      return flowie_connection_cluster_submit_connect(
          connection, &connect, endpoint->security_enabled ? &principal : NULL,
          assigned_client_id_span);
    }
    session = flowie_session_find(endpoint, connect.client_id);
    session_takeover = session && session->connection && session->connection != connection;
    if (endpoint->security_enabled && session &&
        !flowie_security_principal_same_owner(&session->principal, &principal)) {
      decision.reply.type = FLOWIE_MQTT_PACKET_CONNACK;
      decision.reply.version = connect.version;
      decision.reply.reason_code =
          connect.version == FLOWIE_MQTT_VERSION_5 ? UINT8_C(0x87) : UINT8_C(0x05);
      decision.close_after_reply = 1u;
      *publish_packet = 0;
      *stop_pump = 1;
      return flowie_reply_control_enqueue(endpoint, &connection->route, &decision.reply, 1);
    }
    if (session) {
      rc = flowie_session_reconnect(endpoint, session, &connect, session_takeover,
                                    endpoint->security_enabled ? &principal : NULL, &decision);
    } else {
      rc = flowie_session_create(endpoint, &connect, endpoint->security_enabled ? &principal : NULL,
                                 &decision, &session);
      if (rc == SALTS_ENOSPC) {
        decision.reply.type = FLOWIE_MQTT_PACKET_CONNACK;
        decision.reply.version = connect.version;
        decision.reply.reason_code =
            connect.version == FLOWIE_MQTT_VERSION_5 ? UINT8_C(0x97) : UINT8_C(0x03);
        decision.close_after_reply = 1u;
        rc = SALTS_OK;
      }
    }
    if (rc != SALTS_OK) return rc;
    if (decision.accepted) {
      if (session_takeover) {
        rc = flowie_connection_fence_session_takeover(session, connection);
        if (rc != SALTS_OK) flowie_connection_close(session->connection, rc);
      }
      rc = flowie_connection_bind_session(connection, ingress, session, &decision.route);
      if (rc != SALTS_OK) {
        (void)flowie_session_owner_close(session->owner);
        return rc;
      }
      *publish_packet = 0;
      if (connect.version == FLOWIE_MQTT_VERSION_5) {
        size_t connack_capacity = 8u;
        size_t auth_method_size = tstr_len(connection->enhanced_connack_method);
        size_t auth_data_size = tstr_len(connection->enhanced_connack_data);
        if (endpoint->topic_alias_maximum != 0u) connack_capacity += 3u;
        if (assigned_client_id_span.size != 0u)
          connack_capacity += assigned_client_id_span.size + 3u;
        if (auth_method_size != 0u) connack_capacity += auth_method_size + 3u;
        if (auth_data_size != 0u) connack_capacity += auth_data_size + 3u;
        if (connack_capacity > endpoint->max_packet_size) return SALTS_EMSGSIZE;
        connack_properties = tstr_new_len(NULL, connack_capacity);
        if (!connack_properties) return SALTS_ENOMEM;
        rc = flowie_connack_properties_encode(connection, assigned_client_id_span,
                                              (uint8_t *)connack_properties, connack_capacity,
                                              &connack_properties_size);
        if (rc != SALTS_OK || !tstr_set_len_checked(connack_properties, connack_properties_size)) {
          tstr_free(connack_properties);
          return rc == SALTS_OK ? SALTS_ERANGE : rc;
        }
        decision.reply.properties.data = (const uint8_t *)connack_properties;
        decision.reply.properties.size = connack_properties_size;
      }
      rc = flowie_reply_control_enqueue(endpoint, &connection->route, &decision.reply, 0);
      tstr_free(connack_properties);
      tstr_freep(&connection->enhanced_connack_method);
      tstr_freep(&connection->enhanced_connack_data);
      if (rc != SALTS_OK) return rc;
      return flowie_endpoint_delivery_replay_enqueue(connection);
    } else {
      *publish_packet = 0;
      *stop_pump = 1;
    }
    return flowie_reply_control_enqueue(endpoint, &connection->route, &decision.reply,
                                        decision.close_after_reply);
  }
  if (packet->type == FLOWIE_MQTT_PACKET_AUTH && connection->enhanced_auth_exchange) {
    flowie_mqtt_control_packet_view_t auth = FLOWIE_MQTT_CONTROL_PACKET_VIEW_INIT;
    flowie_security_enhanced_auth_request_t request = FLOWIE_SECURITY_ENHANCED_AUTH_REQUEST_INIT;
    flowie_security_enhanced_auth_result_t *result = NULL;
    flowie_transport_auth_context_t transport_context;
    flowie_mqtt_span_t method = {0};
    flowie_mqtt_span_t data = {0};
    tstr method_text = NULL;
    if (flowie_mqtt_control_packet_parse(packet, &auth) != FLOWIE_MQTT_PARSE_OK ||
        auth.reason_code != UINT8_C(0x18))
      return SALTS_EPROTO;
    rc = flowie_auth_properties(&auth.properties, &method, &data);
    if (rc != SALTS_OK) return rc;
    *publish_packet = 0;
    if (method.size == 0u || method.size != tstr_len(connection->enhanced_auth_method) ||
        memcmp(method.data, connection->enhanced_auth_method, method.size) != 0) {
      *stop_pump = 1;
      rc = flowie_connection_protocol_disconnect(connection, UINT8_C(0x8c));
      flowie_connection_enhanced_auth_clear(connection);
      return rc;
    }
    method_text = tstr_new_len(method.data, method.size);
    if (!method_text) return SALTS_ENOMEM;
    request.method = method_text;
    request.data = data.data;
    request.data_size = data.size;
    request.protocol = "mqtt5";
    rc = flowie_transport_auth_context_init(connection, &transport_context);
    if (rc != SALTS_OK) {
      tstr_free(method_text);
      return rc;
    }
    flowie_enhanced_auth_request_set_transport(&request, &transport_context);
    result = (flowie_security_enhanced_auth_result_t *)malloc(sizeof(*result));
    if (!result) {
      tstr_free(method_text);
      return SALTS_ENOMEM;
    }
    *result = (flowie_security_enhanced_auth_result_t)FLOWIE_SECURITY_ENHANCED_AUTH_RESULT_INIT;
    rc = flowie_security_enhanced_auth_continue(
        &endpoint->enhanced_auth_provider, connection->enhanced_auth_exchange, &request, result);
    tstr_free(method_text);
    if (rc != SALTS_OK) {
      flowie_mqtt_span_t configured_method = {(const uint8_t *)connection->enhanced_auth_method,
                                              tstr_len(connection->enhanced_auth_method)};
      *stop_pump = 1;
      rc =
          flowie_auth_reply_enqueue(connection, rc == SALTS_ENOTSUP ? UINT8_C(0x8c) : UINT8_C(0x87),
                                    configured_method, NULL, 0u, 1);
      free(result);
      flowie_connection_enhanced_auth_clear(connection);
      return rc;
    }
    if (result->status == FLOWIE_SECURITY_ENHANCED_AUTH_CONTINUE) {
      rc = flowie_auth_reply_enqueue(connection, UINT8_C(0x18), method, result->data,
                                     result->data_size, 0);
      free(result);
      return rc;
    }
    if (connection->enhanced_auth_reauth) {
      flowie_mqtt_span_t configured_method = {(const uint8_t *)connection->enhanced_auth_method,
                                              tstr_len(connection->enhanced_auth_method)};
      rc = flowie_reauth_commit_principal(connection, &result->principal);
      if (rc != SALTS_OK) {
        *stop_pump = 1;
        rc = flowie_auth_reply_enqueue(connection, UINT8_C(0x87), configured_method, NULL, 0u, 1);
        free(result);
        flowie_connection_enhanced_auth_clear(connection);
        return rc;
      }
      rc = flowie_auth_reply_enqueue(connection, UINT8_C(0x00), configured_method, result->data,
                                     result->data_size, 0);
      free(result);
      flowie_connection_enhanced_auth_clear(connection);
      return rc;
    }
    {
      flowie_mqtt_parse_options_t options = FLOWIE_MQTT_PARSE_OPTIONS_INIT;
      flowie_mqtt_packet_view_t saved = FLOWIE_MQTT_PACKET_VIEW_INIT;
      tstr pending = connection->pending_connect_packet;
      size_t consumed = 0u;
      rc = flowie_enhanced_connack_set(connection, method, result->data, result->data_size);
      if (rc != SALTS_OK) {
        free(result);
        return rc;
      }
      connection->pending_connect_packet = NULL;
      flowie_security_enhanced_auth_cancel(&endpoint->enhanced_auth_provider,
                                           connection->enhanced_auth_exchange);
      connection->enhanced_auth_exchange = NULL;
      tstr_freep(&connection->enhanced_auth_method);
      connection->enhanced_principal = result->principal;
      free(result);
      connection->enhanced_auth_complete = 1;
      options.version = FLOWIE_MQTT_VERSION_5;
      options.max_packet_size = endpoint->max_packet_size;
      rc = flowie_mqtt_packet_parse((const uint8_t *)pending, tstr_len(pending), &options, &saved,
                                    &consumed, NULL);
      if (rc == FLOWIE_MQTT_PARSE_OK && consumed == tstr_len(pending))
        rc = flowie_endpoint_session_prepare(ctx, ingress, &saved, publish_packet, stop_pump);
      else rc = SALTS_EPROTO;
      tstr_free(pending);
      connection->enhanced_auth_complete = 0;
      connection->enhanced_principal = (flowie_security_principal_t)FLOWIE_SECURITY_PRINCIPAL_INIT;
      return rc;
    }
  }
  if (endpoint->cluster_enabled) {
    flowie_endpoint_cluster_command_t command = FLOWIE_ENDPOINT_CLUSTER_COMMAND_NONE;
    if (!connection->cluster_connected) return SALTS_EPROTO;
    rc = flowie_endpoint_principal_expiry_gate(connection, packet, publish_packet, stop_pump);
    if (rc != SALTS_OK || *stop_pump) return rc;
    if (packet->type == FLOWIE_MQTT_PACKET_PINGREQ) {
      flowie_mqtt_control_packet_t reply = FLOWIE_MQTT_CONTROL_PACKET_INIT;
      if (packet->body.size != 0u) return SALTS_EPROTO;
      *publish_packet = 0;
      reply.version = packet->version;
      reply.type = FLOWIE_MQTT_PACKET_PINGRESP;
      return flowie_reply_control_enqueue(endpoint, &connection->route, &reply, 0);
    }
    switch (packet->type) {
    case FLOWIE_MQTT_PACKET_PUBLISH:
      return flowie_endpoint_prepare_cluster_publish(connection, ingress, packet, publish_packet,
                                                     stop_pump);
    case FLOWIE_MQTT_PACKET_SUBSCRIBE:
      return flowie_endpoint_prepare_cluster_subscribe(connection, packet, publish_packet,
                                                       stop_pump);
    case FLOWIE_MQTT_PACKET_UNSUBSCRIBE:
      command = FLOWIE_ENDPOINT_CLUSTER_COMMAND_UNSUBSCRIBE;
      break;
    case FLOWIE_MQTT_PACKET_PUBACK:
    case FLOWIE_MQTT_PACKET_PUBREC:
    case FLOWIE_MQTT_PACKET_PUBREL:
    case FLOWIE_MQTT_PACKET_PUBCOMP:
      command = FLOWIE_ENDPOINT_CLUSTER_COMMAND_ACK;
      break;
    case FLOWIE_MQTT_PACKET_DISCONNECT:
      command = FLOWIE_ENDPOINT_CLUSTER_COMMAND_DISCONNECT;
      break;
    case FLOWIE_MQTT_PACKET_AUTH:
      *publish_packet = 0;
      *stop_pump = 1;
      return packet->version == FLOWIE_MQTT_VERSION_5
                 ? flowie_auth_reply_enqueue(connection, UINT8_C(0x8c),
                                             (flowie_mqtt_span_t){NULL, 0u}, NULL, 0u, 1)
                 : SALTS_EPROTO;
    default:
      return SALTS_EPROTO;
    }
    *publish_packet = 0;
    *stop_pump = 1;
    return flowie_connection_cluster_submit_command(connection, command, packet);
  }
  if (!connection->session) return SALTS_EPROTO;
  rc = flowie_endpoint_principal_expiry_gate(connection, packet, publish_packet, stop_pump);
  if (rc != SALTS_OK || *stop_pump) return rc;
  switch (packet->type) {
  case FLOWIE_MQTT_PACKET_PUBLISH:
    return flowie_endpoint_prepare_publish(connection, ingress, packet, publish_packet, stop_pump);
  case FLOWIE_MQTT_PACKET_SUBSCRIBE:
    *publish_packet = 0;
    return flowie_endpoint_prepare_subscribe(connection, packet);
  case FLOWIE_MQTT_PACKET_UNSUBSCRIBE:
    *publish_packet = 0;
    return flowie_endpoint_prepare_unsubscribe(connection, packet);
  case FLOWIE_MQTT_PACKET_PUBACK:
  case FLOWIE_MQTT_PACKET_PUBREC:
  case FLOWIE_MQTT_PACKET_PUBCOMP:
    *publish_packet = 0;
    return flowie_endpoint_prepare_delivery_ack(connection, packet);
  case FLOWIE_MQTT_PACKET_PUBREL:
    *publish_packet = 0;
    return flowie_endpoint_prepare_pubrel(connection, packet);
  case FLOWIE_MQTT_PACKET_PINGREQ: {
    flowie_mqtt_control_packet_t reply = FLOWIE_MQTT_CONTROL_PACKET_INIT;
    if (packet->body.size != 0u) return SALTS_EPROTO;
    *publish_packet = 0;
    reply.version = packet->version;
    reply.type = FLOWIE_MQTT_PACKET_PINGRESP;
    return flowie_reply_control_enqueue(endpoint, &connection->route, &reply, 0);
  }
  case FLOWIE_MQTT_PACKET_DISCONNECT:
    *publish_packet = 0;
    return flowie_endpoint_prepare_disconnect(connection, packet, stop_pump);
  case FLOWIE_MQTT_PACKET_AUTH: {
    flowie_mqtt_control_packet_view_t auth = FLOWIE_MQTT_CONTROL_PACKET_VIEW_INIT;
    flowie_security_enhanced_auth_result_t *result;
    flowie_mqtt_span_t method = {0};
    flowie_mqtt_span_t data = {0};
    if (packet->version != FLOWIE_MQTT_VERSION_5 ||
        flowie_mqtt_control_packet_parse(packet, &auth) != FLOWIE_MQTT_PARSE_OK)
      return SALTS_EPROTO;
    *publish_packet = 0;
    if (auth.reason_code != UINT8_C(0x19) ||
        flowie_auth_properties(&auth.properties, &method, &data) != SALTS_OK || method.size == 0u) {
      *stop_pump = 1;
      return flowie_auth_reply_enqueue(connection, UINT8_C(0x8c), method, NULL, 0u, 1);
    }
    result = (flowie_security_enhanced_auth_result_t *)malloc(sizeof(*result));
    if (!result) return SALTS_ENOMEM;
    *result = (flowie_security_enhanced_auth_result_t)FLOWIE_SECURITY_ENHANCED_AUTH_RESULT_INIT;
    rc = flowie_enhanced_reauth_begin(connection, method, data, result);
    if (rc != SALTS_OK) {
      if (rc != SALTS_EPERM && rc != SALTS_ENOTSUP) {
        free(result);
        return rc;
      }
      *stop_pump = 1;
      rc = flowie_auth_reply_enqueue(
          connection, rc == SALTS_ENOTSUP ? UINT8_C(0x8c) : UINT8_C(0x87), method, NULL, 0u, 1);
      free(result);
      return rc;
    }
    rc = flowie_auth_reply_enqueue(
        connection,
        result->status == FLOWIE_SECURITY_ENHANCED_AUTH_CONTINUE ? UINT8_C(0x18) : UINT8_C(0x00),
        method, result->data, result->data_size, 0);
    free(result);
    return rc;
  }
  default:
    return SALTS_EPROTO;
  }
}

typedef struct flowie_net_open_call_s {
  flowie_endpoint_t *endpoint;
  flowie_endpoint_owner_lane_t *runtime_owner;
  flowie_connection network;
  flowie_peer_info peer;
} flowie_net_open_call_t;

typedef struct flowie_net_receive_call_s {
  flowie_endpoint_t *endpoint;
  flowie_endpoint_owner_lane_t *runtime_owner;
  flowie_connection network;
  const void *data;
  size_t size;
} flowie_net_receive_call_t;

typedef struct flowie_net_close_call_s {
  flowie_endpoint_t *endpoint;
  flowie_endpoint_owner_lane_t *runtime_owner;
  flowie_connection network;
  int status;
} flowie_net_close_call_t;

static void flowie_net_connection_release(flowie_endpoint_connection_t *connection, int status) {
  flowie_endpoint_t *endpoint;
  flowie_endpoint_session_t *session;
  if (connection == NULL || (endpoint = connection->endpoint) == NULL) return;
  session = connection->session;
  flowie_ingress_destroy(connection->ingress);
  connection->ingress = NULL;
  if (endpoint->cluster_enabled && !connection->cluster_detached) {
    if (connection->cluster_connected && !connection->cluster_graceful_disconnect &&
        !connection->session_takeover && connection->cluster_client_id) {
      flowie_mqtt_span_t client_id = {(const uint8_t *)connection->cluster_client_id,
                                      tstr_len(connection->cluster_client_id)};
      (void)endpoint->cluster_binding.connection_lost(
          endpoint->cluster_binding.ctx, connection->route.session_id,
          connection->route.session_generation, connection->version, client_id);
    }
    flowie_connection_cluster_detach(connection);
    connection->cluster_connected = 0;
  }
  flowie_connection_close_after_terminal_replies(connection,
                                                 status == SALTS_OK ? SALTS_ENOTCONN : status);
  flowie_client_remove(endpoint, connection);
  if (session != NULL) {
    const int owns_session = session->connection == connection;
    if (owns_session) session->connection = NULL;
    if (!connection->session_takeover && owns_session)
      (void)flowie_session_close_schedule(endpoint, session);
    connection->session = NULL;
  }
  flowie_connection_fail_reply_queue(connection);
  if (connection->send_budget_initialized) flowie_io_budget_destroy(&connection->send_budget);
  if (connection->send_queue_initialized) deque_destroy(&connection->send_queue);
  flowie_connection_topic_aliases_destroy(connection);
  flowie_connection_enhanced_auth_clear(connection);
  tstr_freep(&connection->cluster_client_id);
  tstr_freep(&connection->mqtt_username);
  tstr_freep(&connection->proxy_tlvs);
  free(connection);
  flowie_task_end(endpoint);
}

static int flowie_net_open_apply(void *arg) {
  flowie_net_open_call_t *call = (flowie_net_open_call_t *)arg;
  flowie_endpoint_connection_t *connection = NULL;
  flowie_ingress_config_t config = FLOWIE_INGRESS_CONFIG_INIT;
  int status;
  if (call == NULL || call->endpoint == NULL || !flowie_owner_lane_valid(call->runtime_owner) ||
      call->runtime_owner->endpoint != call->endpoint)
    return SALTS_EINVAL;
  if (!atomic_load_explicit(&call->endpoint->started, memory_order_acquire) ||
      atomic_load_explicit(&call->endpoint->quiesced, memory_order_acquire))
    return SALTS_ESHUTDOWN;
  status = flowie_task_try_begin(call->endpoint);
  if (status != SALTS_OK) return status;
  status = flowie_client_add(call->endpoint, call->runtime_owner, call->network, &call->peer,
                             &connection);
  if (status != SALTS_OK) {
    flowie_task_end(call->endpoint);
    return status;
  }
  config.dispatch = call->endpoint->ingress_dispatch;
  config.dispatch_ctx = call->endpoint->ingress_dispatch_ctx;
  config.max_packet_size = call->endpoint->max_packet_size;
  config.route = connection->route;
  if (call->endpoint->manage_sessions) {
    config.prepare = flowie_endpoint_session_prepare;
    config.publish_complete = flowie_endpoint_publish_complete;
    config.prepare_ctx = connection;
  }
  connection->ingress = flowie_ingress_create(&config);
  if (connection->ingress == NULL) {
    flowie_net_connection_release(connection, SALTS_ENOMEM);
    return SALTS_ENOMEM;
  }
  return SALTS_OK;
}

static int flowie_net_receive_apply(void *arg) {
  flowie_net_receive_call_t *call = (flowie_net_receive_call_t *)arg;
  flowie_endpoint_connection_t *connection;
  flowie_endpoint_t *endpoint;
  size_t published = 0u;
  int status;
  if (call == NULL || (endpoint = call->endpoint) == NULL || call->data == NULL || call->size == 0u)
    return SALTS_EINVAL;
  if (!flowie_owner_lane_valid(call->runtime_owner) || call->runtime_owner->endpoint != endpoint)
    return SALTS_EINVAL;
  connection = flowie_connection_find_network(endpoint, call->network);
  if (connection == NULL || connection->ingress == NULL ||
      connection->runtime_owner != call->runtime_owner)
    return SALTS_ENOTCONN;
  if (connection->send_drain_active) {
    status = flowie_connection_reply_drain(connection);
    if (status != SALTS_OK) return status;
  }
  if (connection->closing)
    return connection->final_stream_write_pending ? SALTS_OK : SALTS_ENOTCONN;
  connection->processing_input = 1;
  status = flowie_ingress_feed(connection->ingress, call->data, call->size, &published);
  connection->version = flowie_ingress_version(connection->ingress);
  if (status != SALTS_OK && connection->version == FLOWIE_MQTT_VERSION_5) {
    const uint8_t reason_code = flowie_ingress_disconnect_reason(connection->ingress);
    if (reason_code != 0u) (void)flowie_connection_protocol_disconnect(connection, reason_code);
  }
  connection->processing_input = 0;
  if (status == SALTS_OK && endpoint->cluster_enabled) {
    for (;;) {
      size_t buffered_before;
      size_t buffered_after;
      if (connection->cluster_await_active) status = flowie_connection_cluster_wait(connection);
      if (status != SALTS_OK) break;
      if (connection->send_drain_active) {
        status = flowie_connection_reply_drain(connection);
        if (status != SALTS_OK) break;
      }
      if (connection->closing) break;
      buffered_before = flowie_ingress_buffered_bytes(connection->ingress);
      if (buffered_before == 0u) break;
      connection->processing_input = 1;
      status = flowie_ingress_resume(connection->ingress, &published);
      connection->version = flowie_ingress_version(connection->ingress);
      connection->processing_input = 0;
      if (status != SALTS_OK) {
        if (connection->version == FLOWIE_MQTT_VERSION_5) {
          const uint8_t reason_code = flowie_ingress_disconnect_reason(connection->ingress);
          if (reason_code != 0u)
            (void)flowie_connection_protocol_disconnect(connection, reason_code);
        }
        break;
      }
      buffered_after = flowie_ingress_buffered_bytes(connection->ingress);
      if (!connection->cluster_pending && buffered_after >= buffered_before) break;
    }
  }
  if (connection->send_drain_active) {
    const int send_status = flowie_connection_reply_drain(connection);
    if (status == SALTS_OK && send_status != SALTS_OK) status = send_status;
  }
  if (connection->final_stream_write_pending) return SALTS_OK;
  return status;
}

static int flowie_net_close_apply(void *arg) {
  flowie_net_close_call_t *call = (flowie_net_close_call_t *)arg;
  flowie_endpoint_connection_t *connection;
  if (call == NULL || call->endpoint == NULL || !flowie_owner_lane_valid(call->runtime_owner) ||
      call->runtime_owner->endpoint != call->endpoint)
    return SALTS_EINVAL;
  connection = flowie_connection_find_network(call->endpoint, call->network);
  if (connection != NULL) {
    if (connection->runtime_owner != call->runtime_owner) return SALTS_EBUSY;
    flowie_net_connection_release(connection, call->status);
  }
  return SALTS_OK;
}

static int flowie_net_open(void *user, flowie_connection network, const flowie_peer_info *peer) {
  flowie_endpoint_owner_lane_t *runtime_owner = (flowie_endpoint_owner_lane_t *)user;
  flowie_endpoint_t *endpoint =
      flowie_owner_lane_valid(runtime_owner) ? runtime_owner->endpoint : NULL;
  flowie_net_open_call_t call;
  if (endpoint == NULL || peer == NULL) return SALTS_EINVAL;
  call = (flowie_net_open_call_t){endpoint, runtime_owner, network, *peer};
  return flowie_execution_call(runtime_owner->execution, flowie_net_open_apply, &call,
                               flowie_timeout_ns(endpoint));
}

static int flowie_net_receive(void *user, flowie_connection network, const void *data,
                              size_t size) {
  flowie_endpoint_owner_lane_t *runtime_owner = (flowie_endpoint_owner_lane_t *)user;
  flowie_endpoint_t *endpoint =
      flowie_owner_lane_valid(runtime_owner) ? runtime_owner->endpoint : NULL;
  flowie_net_receive_call_t call = {endpoint, runtime_owner, network, data, size};
  if (endpoint == NULL) return SALTS_EINVAL;
  return flowie_execution_call_coro(runtime_owner->execution, flowie_net_receive_apply, &call,
                                    flowie_timeout_ns(endpoint));
}

static void flowie_net_close(void *user, flowie_connection network, int status) {
  flowie_endpoint_owner_lane_t *runtime_owner = (flowie_endpoint_owner_lane_t *)user;
  flowie_endpoint_t *endpoint =
      flowie_owner_lane_valid(runtime_owner) ? runtime_owner->endpoint : NULL;
  flowie_net_close_call_t call = {endpoint, runtime_owner, network, status};
  if (endpoint != NULL)
    (void)flowie_execution_call(runtime_owner->execution, flowie_net_close_apply, &call,
                                flowie_timeout_ns(endpoint));
}

static int flowie_endpoint_consume(flowie_endpoint_t *endpoint, flowie_message_t *msg) {
  const flowie_protocol_route_t *route;
  const flowie_protocol_origin_t *origin;
  flowie_mqtt_parse_options_t options = FLOWIE_MQTT_PARSE_OPTIONS_INIT;
  flowie_mqtt_packet_view_t packet = FLOWIE_MQTT_PACKET_VIEW_INIT;
  flowie_mqtt_version_t protocol_version = FLOWIE_MQTT_VERSION_UNSPECIFIED;
  flowie_reply_request_t *request;
  size_t consumed = 0u;
  size_t bytes;
  int broker_will;
  int rc;
  if (!endpoint || !msg || !atomic_load_explicit(&endpoint->started, memory_order_acquire))
    return SALTS_ESHUTDOWN;
  route = flowie_message_protocol_route(msg);
  origin = flowie_message_protocol_origin(msg);
  if (msg->payload.len == 0u || !msg->payload.data || msg->payload.len > endpoint->max_packet_size)
    return SALTS_EINVAL;
  if (route) {
    if (route->protocol != FLOWIE_PROTOCOL_MQTT ||
        route->owner_instance_id != endpoint->instance_id || route->session_id == 0u ||
        route->session_generation == 0u)
      return SALTS_EINVAL;
    if (origin && (origin->protocol != route->protocol || origin->session_id != route->session_id))
      return SALTS_EPROTO;
  } else if (!origin || origin->protocol != FLOWIE_PROTOCOL_MQTT ||
             !flowie_mqtt_version_is_supported((flowie_mqtt_version_t)origin->protocol_version)) {
    return SALTS_EINVAL;
  }
  options.version = FLOWIE_MQTT_VERSION_UNSPECIFIED;
  options.max_packet_size = endpoint->max_packet_size;
  rc = flowie_mqtt_packet_parse((const uint8_t *)msg->payload.data, msg->payload.len, &options,
                                &packet, &consumed, NULL);
  if (rc != FLOWIE_MQTT_PARSE_OK || consumed != msg->payload.len ||
      (packet.type != FLOWIE_MQTT_PACKET_PUBLISH && packet.type != FLOWIE_MQTT_PACKET_CONNACK &&
       packet.type != FLOWIE_MQTT_PACKET_PUBACK && packet.type != FLOWIE_MQTT_PACKET_PUBREC &&
       packet.type != FLOWIE_MQTT_PACKET_PUBREL && packet.type != FLOWIE_MQTT_PACKET_PUBCOMP &&
       packet.type != FLOWIE_MQTT_PACKET_SUBACK && packet.type != FLOWIE_MQTT_PACKET_UNSUBACK &&
       packet.type != FLOWIE_MQTT_PACKET_PINGRESP && packet.type != FLOWIE_MQTT_PACKET_DISCONNECT &&
       packet.type != FLOWIE_MQTT_PACKET_AUTH))
    return SALTS_EPROTO;
  if (!route && packet.type != FLOWIE_MQTT_PACKET_PUBLISH) return SALTS_EPROTO;
  if (packet.type == FLOWIE_MQTT_PACKET_PUBLISH &&
      (!endpoint->manage_sessions || endpoint->cluster_enabled))
    return SALTS_ENOTSUP;
  broker_will = packet.type == FLOWIE_MQTT_PACKET_PUBLISH &&
                (msg->flags & FLOWIE_MQTT_MESSAGE_BROKER_WILL) != 0u;
  if (packet.type == FLOWIE_MQTT_PACKET_PUBLISH) {
    /* Application dispatch may outlive the publisher connection. Keep the version carried
     * by the owned message instead of consulting that live connection later. */
    if (origin) {
      protocol_version = (flowie_mqtt_version_t)origin->protocol_version;
      if (!flowie_mqtt_version_is_supported(protocol_version)) return SALTS_EPROTO;
    } else {
      rc = flowie_mqtt_message_flags_version(msg->flags, &protocol_version);
      if (rc != SALTS_OK) return rc;
    }
  }
  bytes = msg->payload.len;
  rc = flowie_io_budget_acquire(&endpoint->send_budget, bytes);
  if (rc != SALTS_OK) return rc;
  request = (flowie_reply_request_t *)calloc(1, sizeof(*request));
  if (!request) {
    (void)flowie_io_budget_release(&endpoint->send_budget, bytes);
    return SALTS_ENOMEM;
  }
  if (route) {
    request->route = *route;
    request->route.size = sizeof(request->route);
    request->publisher_session_id = route->session_id;
  } else {
    request->route = (flowie_protocol_route_t)FLOWIE_PROTOCOL_ROUTE_INIT;
    request->publisher_session_id = origin->session_id;
    request->durable_replay = 1;
    request->protocol_version = (flowie_mqtt_version_t)origin->protocol_version;
  }
  request->kind =
      packet.type == FLOWIE_MQTT_PACKET_PUBLISH ? FLOWIE_REPLY_PUBLISH_FANOUT : FLOWIE_REPLY_PACKET;
  request->broker_will = broker_will;
  if (!request->durable_replay && packet.type == FLOWIE_MQTT_PACKET_PUBLISH)
    request->protocol_version = protocol_version;
  if (msg->buffer) {
    const uintptr_t buffer_address = (uintptr_t)mem_buffer_const_data(msg->buffer);
    const uintptr_t payload_address = (uintptr_t)msg->payload.data;
    const size_t buffer_size = mem_buffer_used(msg->buffer);
    if (payload_address >= buffer_address) {
      const uintptr_t raw_offset = payload_address - buffer_address;
      if (raw_offset <= SIZE_MAX) {
        const size_t offset = (size_t)raw_offset;
        if (offset <= buffer_size && bytes <= buffer_size - offset) {
          request->packet_buffer = mem_buffer_retain(msg->buffer);
          request->packet_offset = offset;
          request->packet_size = bytes;
        }
      }
    }
  }
  if (!request->packet_buffer) {
    request->packet = tstr_new_len(msg->payload.data, bytes);
  }
  request->reserved_bytes = bytes;
  if (!flowie_reply_packet_data(request)) {
    mem_buffer_release(request->packet_buffer);
    request->packet_buffer = NULL;
    request->packet_offset = 0u;
    free(request);
    (void)flowie_io_budget_release(&endpoint->send_budget, bytes);
    return SALTS_ENOMEM;
  }
  rc = flowie_reply_enqueue(endpoint, request);
  if (rc == SALTS_OK) {
    const flowie_protocol_settlement_envelope_t *envelope = flowie_message_protocol_settlement(msg);
    if (envelope && envelope->settled_point == 0u) {
      flowie_protocol_settlement_request_t settlement = FLOWIE_PROTOCOL_SETTLEMENT_REQUEST_INIT;
      settlement.message = envelope->message;
      settlement.point = envelope->requested_point;
      settlement.status = SALTS_OK;
      settlement.attempt = msg->execution_attempt != 0u ? msg->execution_attempt : 1u;
      if (envelope->requested_point > FLOWIE_PROTOCOL_SETTLE_ACCEPTED) rc = SALTS_ENOTSUP;
      if (rc == SALTS_OK)
        rc = flowie_message_complete_protocol_settlement(msg, envelope->requested_point);
    }
  }
  return rc;
}

static int flowie_listener_start_call(void *arg) {
  flowie_endpoint_t *endpoint = (flowie_endpoint_t *)arg;
  flowie_server_config config = FLOWIE_NET_SERVER_CONFIG_INIT;
  cnet_tls_server_config tls_config = {0};
  const native_io_backend_kind backend = flowie_native_io_backend();
  uint32_t network_timeout_ms;
  size_t io_capacity;
  size_t command_target;
  size_t completion_capacity;
  const char *tls_cert_file = NULL;
  const char *tls_key_file = NULL;
  int network_started = 0;
  int rc;
  if (!endpoint) return SALTS_EINVAL;
  if (flowie_endpoint_server(endpoint)->impl) return SALTS_EALREADY;
  if (endpoint->max_connections > (SIZE_MAX - FLOWIE_PRIVATE_COROUTINE_AUXILIARY_HEADROOM) / 2u)
    return SALTS_ERANGE;
  io_capacity = endpoint->max_connections * 2u + FLOWIE_PRIVATE_COROUTINE_AUXILIARY_HEADROOM;
  command_target = flowie_next_power_of_two(io_capacity);
  if (command_target == 0u) return SALTS_ERANGE;
  completion_capacity = io_capacity < FLOWIE_NET_COMPLETION_BATCH_CAPACITY
                            ? io_capacity
                            : FLOWIE_NET_COMPLETION_BATCH_CAPACITY;
  network_timeout_ms =
      (uint32_t)(endpoint->timeout_ms ? endpoint->timeout_ms : FLOWIE_ENDPOINT_DEFAULT_TIMEOUT_MS);

  config.transport = flowie_net_transport(endpoint->transport);
  config.host = endpoint->host;
  config.port = (uint16_t)endpoint->port;
  config.backlog = endpoint->max_connections;
  config.path = endpoint->path;
  config.websocket_subprotocol = "mqtt";
  config.stream = (cnet_client_config){.backend = backend,
                                       .connection_capacity = endpoint->max_connections,
                                       .command_capacity = command_target,
                                       .request_capacity = io_capacity,
                                       .completion_batch_capacity = completion_capacity,
                                       .event_capacity = command_target,
                                       .max_send_bytes = endpoint->max_packet_size,
                                       .receive_buffer_bytes = endpoint->stream_recv_buffer_bytes,
                                       .connect_timeout_ms = network_timeout_ms,
                                       .read_timeout_ms = (uint32_t)endpoint->recv_timeout_ms,
                                       .write_timeout_ms = network_timeout_ms};
  config.stream_socket_options = (cnet_stream_socket_options){
      .size = sizeof(config.stream_socket_options),
      .receive_buffer_bytes = endpoint->socket_recv_buffer_bytes,
      .send_buffer_bytes = endpoint->socket_send_buffer_bytes,
      .keepalive_idle_ms = (uint32_t)endpoint->tcp_keepalive_idle_ms,
      .keepalive_interval_ms = (uint32_t)endpoint->tcp_keepalive_interval_ms,
      .keepalive_count = endpoint->tcp_keepalive_count,
      .linger_ms = (uint32_t)endpoint->linger_ms,
      .keepalive = endpoint->tcp_keepalive,
      .linger = endpoint->linger};
  config.listener_options = (cnet_listener_options){.size = sizeof(config.listener_options),
                                                    .reuse_port = endpoint->reuse_port};
  if (endpoint->transport == FLOWIE_TRANSPORT_WS || endpoint->transport == FLOWIE_TRANSPORT_WSS) {
    if (endpoint->max_packet_size > SIZE_MAX - CNET_WEBSOCKET_MAX_HEADER_BYTES) return SALTS_ERANGE;
    config.stream.max_send_bytes = endpoint->max_packet_size + CNET_WEBSOCKET_MAX_HEADER_BYTES;
  }
  config.packet.protocol =
      endpoint->transport == FLOWIE_TRANSPORT_UDP ? CNET_PACKET_UDP : CNET_PACKET_KCP;
  config.packet.session_capacity = endpoint->max_connections;
  config.packet.datagram.backend = backend;
  config.packet.datagram.host = endpoint->host;
  config.packet.datagram.port = (uint16_t)endpoint->port;
  config.packet.datagram.send_capacity = endpoint->max_connections;
  config.packet.datagram.request_capacity = (size_t)endpoint->max_connections + 1u;
  config.packet.datagram.completion_batch_capacity =
      config.packet.datagram.request_capacity < FLOWIE_NET_COMPLETION_BATCH_CAPACITY
          ? config.packet.datagram.request_capacity
          : FLOWIE_NET_COMPLETION_BATCH_CAPACITY;
  config.packet.datagram.max_datagram_bytes = endpoint->transport == FLOWIE_TRANSPORT_UDP
                                                  ? endpoint->max_packet_size
                                                  : CNET_KCP_DEFAULT_MTU;
  config.packet.datagram.receive_buffer_bytes = config.packet.datagram.max_datagram_bytes;
  config.packet.datagram.reuse_port = endpoint->reuse_port;
  config.packet.kcp.max_message_bytes = endpoint->max_packet_size;
  config.command_capacity = command_target;
  config.command_bytes_capacity = endpoint->network_command_bytes;
  config.network_workers = endpoint->network_workers;
  config.network_policy = endpoint->network_policy == FLOWIE_NETWORK_LEAST_CONNECTIONS
                              ? FLOWIE_NET_OWNER_LEAST_CONNECTIONS
                              : FLOWIE_NET_OWNER_ROUND_ROBIN;
  config.network_cpu_count = endpoint->network_cpu_count;
  memcpy(config.network_cpus, endpoint->network_cpus,
         endpoint->network_cpu_count * sizeof(config.network_cpus[0]));
  config.max_message_bytes = endpoint->max_packet_size;
  config.poll_slice_ms = FLOWIE_NET_POLL_SLICE_MS;
  {
    flowie_endpoint_owner_lane_t *runtime_owner = flowie_endpoint_primary_owner(endpoint);
    if (runtime_owner == NULL) return SALTS_EPROTO;
    config.observer = (flowie_observer){flowie_net_open, flowie_net_receive, flowie_net_close, NULL,
                                        runtime_owner};
  }

  if (endpoint->transport == FLOWIE_TRANSPORT_TLS || endpoint->transport == FLOWIE_TRANSPORT_WSS) {
    tls_cert_file = getenv("SALTS_TLS_CERT_FILE");
    tls_key_file = getenv("SALTS_TLS_KEY_FILE");
    if (!tls_cert_file || tls_cert_file[0] == '\0' || !tls_key_file || tls_key_file[0] == '\0') {
      rc = SALTS_EINVAL;
    } else {
      tls_config.size = sizeof(tls_config);
      tls_config.cert_file = tls_cert_file;
      tls_config.key_file = tls_key_file;
      if (endpoint->transport == FLOWIE_TRANSPORT_WSS) {
        /* CHttp accepts MQTT WebSockets via HTTP/1.1 Upgrade. */
        static const char *const protocols[] = {"http/1.1"};
        tls_config.alpn_protocols = protocols;
        tls_config.alpn_protocol_count = 1u;
      }
      if (endpoint->tls_client_ca_file && endpoint->tls_client_ca_file[0] != '\0') {
        tls_config.ca_file = endpoint->tls_client_ca_file;
        tls_config.client_auth = CNET_TLS_CLIENT_AUTH_REQUIRED;
      } else {
        tls_config.client_auth = CNET_TLS_CLIENT_AUTH_NONE;
      }
      config.tls = &tls_config;
      config.stream.tls_io_buffer_bytes =
          endpoint->stream_recv_buffer_bytes < CNET_TLS_MIN_IO_BUFFER_BYTES
              ? CNET_TLS_MIN_IO_BUFFER_BYTES
              : endpoint->stream_recv_buffer_bytes;
      config.stream.tls_handshake_timeout_ms = network_timeout_ms;
      rc = SALTS_OK;
    }
  } else {
    rc = SALTS_OK;
  }
  if (rc == SALTS_OK) rc = flowie_server_init(flowie_endpoint_server(endpoint), &config);
  if (rc == SALTS_OK) {
    rc = flowie_server_start(flowie_endpoint_server(endpoint));
    network_started = rc == SALTS_OK;
  }
  if (rc == SALTS_OK && endpoint->manage_sessions) rc = flowie_expiry_schedule(endpoint);
  if (rc != SALTS_OK && flowie_endpoint_server(endpoint)->impl && !network_started)
    (void)flowie_server_destroy(flowie_endpoint_server(endpoint));
  return rc;
}

static int flowie_listener_interrupt_call(void *arg) {
  flowie_endpoint_t *endpoint = (flowie_endpoint_t *)arg;
  if (!endpoint) return SALTS_EINVAL;
  if (endpoint->expiry_await_active)
    (void)coro_executor_await_complete(flowie_endpoint_execution(endpoint)->executor,
                                       endpoint->expiry_await, SALTS_ESHUTDOWN);
  for (size_t i = 0u; i < vec_size(&endpoint->clients); ++i) {
    flowie_endpoint_connection_t *const *connection =
        (flowie_endpoint_connection_t *const *)vec_at_const(&endpoint->clients, i);
    if (connection && *connection && (*connection)->cluster_await_active)
      (void)coro_executor_await_complete(flowie_endpoint_execution(endpoint)->executor,
                                         (*connection)->cluster_await, SALTS_ESHUTDOWN);
  }
  return SALTS_OK;
}

static int flowie_network_stop(flowie_endpoint_t *endpoint) {
  int rc;
  int destroy_rc;
  if (!endpoint || !flowie_endpoint_server(endpoint)->impl)
    return endpoint ? SALTS_OK : SALTS_EINVAL;
  rc = flowie_server_stop(
      flowie_endpoint_server(endpoint),
      (uint32_t)(endpoint->timeout_ms ? endpoint->timeout_ms : FLOWIE_ENDPOINT_DEFAULT_TIMEOUT_MS));
  if (rc == SALTS_ETIMEDOUT) return rc;
  destroy_rc = flowie_server_destroy(flowie_endpoint_server(endpoint));
  return rc == SALTS_OK ? destroy_rc : rc;
}

typedef struct flowie_management_call_s {
  flowie_endpoint_t *endpoint;
  enum { FLOWIE_MANAGEMENT_QUIESCE = 1, FLOWIE_MANAGEMENT_RESUME } kind;
} flowie_management_call_t;

static int flowie_management_call(void *arg) {
  flowie_management_call_t *call = (flowie_management_call_t *)arg;
  flowie_endpoint_t *endpoint;
  int quiesced;
  int rc;
  if (!call || !(endpoint = call->endpoint)) return SALTS_EINVAL;
  if (!atomic_load_explicit(&endpoint->started, memory_order_acquire)) return SALTS_ESHUTDOWN;
  quiesced = atomic_load_explicit(&endpoint->quiesced, memory_order_acquire) != 0;
  if ((call->kind == FLOWIE_MANAGEMENT_QUIESCE && quiesced) ||
      (call->kind == FLOWIE_MANAGEMENT_RESUME && !quiesced))
    return SALTS_OK;
  if (atomic_load_explicit(&endpoint->generation, memory_order_acquire) == UINT64_MAX)
    return SALTS_ERANGE;
  if (call->kind == FLOWIE_MANAGEMENT_QUIESCE) {
    atomic_store_explicit(&endpoint->quiesced, 1, memory_order_release);
    rc = SALTS_OK;
  } else if (call->kind == FLOWIE_MANAGEMENT_RESUME) {
    atomic_store_explicit(&endpoint->quiesced, 0, memory_order_release);
    rc = SALTS_OK;
  } else {
    return SALTS_ENOTSUP;
  }
  if (rc == SALTS_OK)
    (void)atomic_fetch_add_explicit(&endpoint->generation, 1u, memory_order_acq_rel);
  return rc;
}

static int flowie_management_apply(flowie_endpoint_t *endpoint, int kind, uint64_t timeout_ns) {
  flowie_management_call_t call;
  int expected = 0;
  int rc;
  if (!endpoint || timeout_ns == 0u) return SALTS_EINVAL;
  if (kind != FLOWIE_MANAGEMENT_QUIESCE && kind != FLOWIE_MANAGEMENT_RESUME) return SALTS_ENOTSUP;
  if (!atomic_compare_exchange_strong_explicit(&endpoint->management_command_active, &expected, 1,
                                               memory_order_acq_rel, memory_order_acquire))
    return SALTS_EBUSY;
  call.endpoint = endpoint;
  call.kind = kind;
  rc = flowie_execution_call(flowie_endpoint_execution(endpoint), flowie_management_call, &call,
                             timeout_ns);
  atomic_store_explicit(&endpoint->last_management_status, rc, memory_order_release);
  atomic_store_explicit(&endpoint->management_command_active, 0, memory_order_release);
  return rc;
}

static int flowie_start_resources(flowie_endpoint_t *endpoint) {
  int rc;
  if (!endpoint || !endpoint->ingress_dispatch) return SALTS_EINVAL;
  if (atomic_load_explicit(&endpoint->started, memory_order_acquire)) return SALTS_OK;
  if (atomic_load_explicit(&endpoint->generation, memory_order_acquire) == UINT64_MAX)
    return SALTS_ERANGE;
  (void)atomic_fetch_add_explicit(&endpoint->generation, 1u, memory_order_acq_rel);
  if (endpoint->send_budget_initialized) {
    rc = flowie_io_budget_open(&endpoint->send_budget);
    if (rc != SALTS_OK) return rc;
  }
  rc = flowie_task_admission_open(endpoint);
  if (rc != SALTS_OK) {
    if (endpoint->send_budget_initialized) flowie_io_budget_close(&endpoint->send_budget);
    return rc;
  }
  atomic_store_explicit(&endpoint->quiesced, 0, memory_order_release);
  atomic_store_explicit(&endpoint->last_management_status, SALTS_OK, memory_order_release);
  atomic_store_explicit(&endpoint->started, 1, memory_order_release);
  flowie_connection_status_transition(&endpoint->connection, FLOWIE_CONNECTION_CONNECTING,
                                      SALTS_ENOTCONN);
  rc = flowie_execution_start(flowie_endpoint_execution(endpoint));
  if (rc == SALTS_OK) {
    rc = flowie_execution_call(flowie_endpoint_execution(endpoint), flowie_listener_start_call,
                               endpoint, flowie_timeout_ns(endpoint));
  }
  if (rc == SALTS_OK) {
    flowie_connection_status_transition(&endpoint->connection, FLOWIE_CONNECTION_READY, SALTS_OK);
    return SALTS_OK;
  }
  flowie_task_admission_close(endpoint);
  atomic_store_explicit(&endpoint->quiesced, 0, memory_order_release);
  if (endpoint->send_budget_initialized) flowie_io_budget_close(&endpoint->send_budget);
  flowie_fail_reply_queue(endpoint);
  flowie_connection_status_transition(&endpoint->connection, FLOWIE_CONNECTION_FAILED, rc);
  (void)flowie_execution_call(flowie_endpoint_execution(endpoint), flowie_listener_interrupt_call,
                              endpoint, flowie_timeout_ns(endpoint));
  (void)flowie_network_stop(endpoint);
  flowie_wait_tasks(endpoint);
  flowie_execution_stop(flowie_endpoint_execution(endpoint));
  atomic_store_explicit(&endpoint->quiesced, 0, memory_order_release);
  return rc;
}

static void flowie_stop_resources(flowie_endpoint_t *endpoint) {
  if (!endpoint || !atomic_load_explicit(&endpoint->started, memory_order_acquire)) return;
  flowie_connection_status_transition(&endpoint->connection, FLOWIE_CONNECTION_CLOSING,
                                      SALTS_ESHUTDOWN);
  flowie_task_admission_close(endpoint);
  if (endpoint->send_budget_initialized) flowie_io_budget_close(&endpoint->send_budget);
  (void)flowie_execution_call(flowie_endpoint_execution(endpoint), flowie_listener_interrupt_call,
                              endpoint, flowie_timeout_ns(endpoint));
  (void)flowie_network_stop(endpoint);
  flowie_fail_reply_queue(endpoint);
  flowie_wait_tasks(endpoint);
  flowie_execution_stop(flowie_endpoint_execution(endpoint));
  atomic_store_explicit(&endpoint->quiesced, 0, memory_order_release);
  flowie_connection_usage(endpoint);
  flowie_connection_status_transition(&endpoint->connection, FLOWIE_CONNECTION_STOPPED,
                                      SALTS_ESHUTDOWN);
  atomic_store_explicit(&endpoint->started, 0, memory_order_release);
}

static void flowie_endpoint_shutdown(void *ctx) {
  flowie_endpoint_t *endpoint = (flowie_endpoint_t *)ctx;
  if (!endpoint) return;
  flowie_stop_resources(endpoint);
  (void)flowie_network_stop(endpoint);
  flowie_execution_destroy(flowie_endpoint_execution(endpoint));
  if (endpoint->task_sync_initialized) {
    flowie_task_group_destroy(&endpoint->tasks);
  }
  if (endpoint->send_queue_initialized) {
    flowie_fail_reply_queue(endpoint);
    deque_destroy(&endpoint->send_queue);
    sync_mutex_destroy(&endpoint->send_queue_mutex);
    endpoint->send_queue_initialized = 0;
  }
  if (endpoint->send_budget_initialized) {
    flowie_io_budget_destroy(&endpoint->send_budget);
    endpoint->send_budget_initialized = 0;
  }
  for (size_t i = 0u; i < vec_size(&endpoint->clients); ++i) {
    flowie_endpoint_connection_t **slot =
        (flowie_endpoint_connection_t **)vec_at(&endpoint->clients, i);
    if (slot && *slot) {
      if (endpoint->cluster_enabled && !(*slot)->cluster_detached)
        flowie_connection_cluster_detach(*slot);
      flowie_connection_fail_reply_queue(*slot);
      if ((*slot)->send_budget_initialized) flowie_io_budget_destroy(&(*slot)->send_budget);
      if ((*slot)->send_queue_initialized) deque_destroy(&(*slot)->send_queue);
      flowie_connection_topic_aliases_destroy(*slot);
      flowie_connection_enhanced_auth_clear(*slot);
      tstr_freep(&(*slot)->cluster_client_id);
      tstr_freep(&(*slot)->mqtt_username);
      tstr_freep(&(*slot)->proxy_tlvs);
      free(*slot);
    }
  }
  vec_destroy(&endpoint->clients);
  if (endpoint->subscription_index_initialized) {
    flowie_topic_index_destroy(&endpoint->subscription_topics);
    hash_map_destroy(&endpoint->subscription_filter_index);
    vec_destroy(&endpoint->subscription_free_slots);
    flowie_subscription_entries_destroy(&endpoint->subscription_index);
    endpoint->subscription_index_initialized = 0;
  }
  flowie_retained_messages_destroy(endpoint);
  if (endpoint->sessions_initialized) {
    for (size_t i = 0u; i < vec_size(&endpoint->sessions); ++i) {
      flowie_endpoint_session_t **slot =
          (flowie_endpoint_session_t **)vec_at(&endpoint->sessions, i);
      if (slot && *slot) flowie_session_destroy(*slot);
    }
    hash_map_destroy(&endpoint->session_index);
    vec_destroy(&endpoint->sessions);
    endpoint->sessions_initialized = 0;
  }
  if (endpoint->routes_initialized) {
    hash_map_destroy(&endpoint->routes);
    endpoint->routes_initialized = 0;
  }
  flowie_cluster_runtime_destroy(endpoint->cluster_runtime);
  endpoint->cluster_runtime = NULL;
  flowie_proxy_protocol_policy_destroy(endpoint->proxy_policy);
  endpoint->proxy_policy = NULL;
  tstr_freep(&endpoint->host);
  tstr_freep(&endpoint->path);
  tstr_freep(&endpoint->tls_client_ca_file);
  tstr_freep(&endpoint->security_realm_channel);
  tstr_freep(&endpoint->security_auth_method);
  free(endpoint->owner_lanes);
  endpoint->owner_lanes = NULL;
  endpoint->owner_lane_count = 0u;
  free(endpoint);
}

static int flowie_endpoint_identity_validate(const char *name) {
  return name && name[0] != '\0' && strlen(name) <= 255u ? SALTS_OK : SALTS_ENAMETOOLONG;
}

static int flowie_endpoint_connection_init(flowie_endpoint_t *endpoint) {
  char address[512u];
  const char *scheme = flowie_transport_scheme(endpoint->transport);
  int written;
  if (!scheme) return SALTS_EINVAL;
  written =
      snprintf(address, sizeof(address), "%s://%s:%d", scheme, endpoint->host, endpoint->port);
  if (written < 0 || (size_t)written >= sizeof(address)) return SALTS_ENAMETOOLONG;
  return flowie_connection_status_init(&endpoint->connection, address, endpoint->max_connections);
}

typedef struct flowie_expired_record_s {
  tstr key;
  uint64_t revision;
  int retained;
} flowie_expired_record_t;

typedef struct flowie_restore_context_s {
  flowie_endpoint_t *endpoint;
  vec_t expired;
  uint64_t now_epoch_seconds;
} flowie_restore_context_t;

static void flowie_expired_records_destroy(vec_t *records) {
  if (!records) return;
  for (size_t i = 0u; i < vec_size(records); ++i) {
    flowie_expired_record_t *record = (flowie_expired_record_t *)vec_at(records, i);
    if (record) tstr_freep(&record->key);
  }
  vec_destroy(records);
}

static int flowie_restore_replaced_will(flowie_endpoint_t *endpoint,
                                        flowie_endpoint_session_t *session,
                                        const flowie_protocol_session_row_t *row,
                                        const flowie_replaced_will_row_t *will) {
  flowie_mqtt_parse_options_t options = FLOWIE_MQTT_PARSE_OPTIONS_INIT;
  flowie_mqtt_packet_view_t packet = FLOWIE_MQTT_PACKET_VIEW_INIT;
  flowie_mqtt_publish_view_t publish = FLOWIE_MQTT_PUBLISH_VIEW_INIT;
  flowie_protocol_route_t route = FLOWIE_PROTOCOL_ROUTE_INIT;
  flowie_message_t *message;
  size_t consumed = 0u;
  int rc;
  options.version = will->version;
  options.max_packet_size = endpoint->max_packet_size;
  if (will->generation >= row->session_generation ||
      flowie_mqtt_packet_parse(will->packet.data, will->packet.size, &options, &packet, &consumed,
                               NULL) != FLOWIE_MQTT_PARSE_OK ||
      consumed != will->packet.size || packet.type != FLOWIE_MQTT_PACKET_PUBLISH ||
      flowie_mqtt_publish_parse(&packet, &publish) != FLOWIE_MQTT_PARSE_OK)
    return SALTS_EPROTO;
  message = malloc(sizeof(*message));
  if (!message) return SALTS_ENOMEM;
  flowie_message_init(message);
  session->replaced_will = message;
  message->owned_payload = tstr_new_len(will->packet.data, will->packet.size);
  if (!message->owned_payload) return SALTS_ENOMEM;
  message->payload = tstr_to_v(message->owned_payload);
  message->type = FLOWIE_MQTT_PACKET_PUBLISH;
  route.protocol = FLOWIE_PROTOCOL_MQTT;
  route.owner_instance_id = endpoint->instance_id;
  route.session_id = row->session_id;
  route.session_generation = will->generation;
  rc = flowie_mqtt_message_flags_encode(will->version, packet.flags, &message->flags);
  if (rc != SALTS_OK) return rc;
  message->flags |= FLOWIE_MQTT_MESSAGE_BROKER_WILL;
  return flowie_message_set_protocol_route(message, &route);
}

static int flowie_endpoint_restore_session_row(void *ctx, const flowie_protocol_session_row_t *row,
                                               const flowie_replaced_will_row_t *replaced_will) {
  flowie_restore_context_t *context = (flowie_restore_context_t *)ctx;
  flowie_endpoint_t *endpoint;
  flowie_session_config_t config = FLOWIE_SESSION_CONFIG_INIT;
  flowie_session_owner_t *owner = NULL;
  flowie_endpoint_session_t *session = NULL;
  flowie_session_snapshot_t snapshot = FLOWIE_SESSION_SNAPSHOT_INIT;
  uint64_t remaining;
  uint64_t duration_ns;
  uint64_t now_ns;
  int session_ended;
  int rc;
  if (!context || !(endpoint = context->endpoint) || !row) return SALTS_EINVAL;
  config.owner_instance_id = endpoint->instance_id;
  config.session_id = row->session_id;
  config.max_subscriptions = endpoint->max_subscriptions_per_session;
  config.max_inflight = endpoint->max_inflight_per_session;
  config.settlement = endpoint->settlement;
  rc = flowie_session_owner_repository_restore(&config, row, &owner);
  if (rc != SALTS_OK) return rc;
  rc = flowie_session_owner_snapshot(owner, &snapshot);
  if (rc != SALTS_OK) goto fail;
  session_ended = snapshot.session_expiry_interval == 0u ||
                  (row->expiry_at_epoch_seconds != 0u &&
                   row->expiry_at_epoch_seconds <= context->now_epoch_seconds);
  if (session_ended && !snapshot.will_pending && !replaced_will) {
    flowie_expired_record_t expired;
    memset(&expired, 0, sizeof(expired));
    expired.key = tstr_new_len(row->client_id.data, row->client_id.size);
    expired.revision = row->revision;
    if (!expired.key) {
      rc = SALTS_ENOMEM;
      goto fail;
    }
    rc = flowie_stl_error(vec_push(&context->expired, &expired));
    if (rc != SALTS_OK) tstr_freep(&expired.key);
    goto fail;
  }
  if (vec_size(&endpoint->sessions) >= endpoint->max_sessions) {
    rc = SALTS_ENOSPC;
    goto fail;
  }
  session = (flowie_endpoint_session_t *)calloc(1u, sizeof(*session));
  if (!session) {
    rc = SALTS_ENOMEM;
    goto fail;
  }
  session->runtime_owner = flowie_endpoint_primary_owner(endpoint);
  if (session->runtime_owner == NULL) {
    rc = SALTS_EPROTO;
    goto fail;
  }
  session->security_resource = tstr_new_len("", 0u);
  session->client_id_owned = tstr_new_len(row->client_id.data, row->client_id.size);
  if (!session->security_resource || !session->client_id_owned) {
    rc = SALTS_ENOMEM;
    goto fail;
  }
  session->client_id = vstr_from_buf(session->client_id_owned, tstr_len(session->client_id_owned));
  rc = flowie_cluster_runtime_owner_for_key(endpoint->cluster_runtime, FLOWIE_CLUSTER_KEY_SESSION,
                                            row->client_id.data, row->client_id.size,
                                            &session->cluster_owner);
  if (rc != SALTS_OK) goto fail;
  session->owner = owner;
  owner = NULL;
  if (replaced_will) {
    rc = flowie_restore_replaced_will(endpoint, session, row, replaced_will);
    if (rc != SALTS_OK) goto fail;
  }
  if (row->has_principal) session->principal = row->principal;
  now_ns = hrtime();
  if (session_ended) {
    if (context->now_epoch_seconds == 0u) {
      rc = SALTS_EIO;
      goto fail;
    }
    session->expiry_at_epoch_seconds =
        row->expiry_at_epoch_seconds ? row->expiry_at_epoch_seconds : context->now_epoch_seconds;
    session->expiry_deadline_ns = now_ns == 0u ? 1u : now_ns;
    session->expiry_session_generation = snapshot.session_generation;
  } else if (snapshot.session_expiry_interval != UINT32_MAX) {
    if (context->now_epoch_seconds == 0u) {
      rc = SALTS_EIO;
      goto fail;
    }
    remaining = row->expiry_at_epoch_seconds == 0u
                    ? snapshot.session_expiry_interval
                    : row->expiry_at_epoch_seconds - context->now_epoch_seconds;
    session->expiry_at_epoch_seconds = row->expiry_at_epoch_seconds == 0u
                                           ? (context->now_epoch_seconds > UINT64_MAX - remaining
                                                  ? UINT64_MAX
                                                  : context->now_epoch_seconds + remaining)
                                           : row->expiry_at_epoch_seconds;
    duration_ns = remaining > UINT64_MAX / UINT64_C(1000000000) ? UINT64_MAX
                                                                : remaining * UINT64_C(1000000000);
    session->expiry_deadline_ns =
        now_ns > UINT64_MAX - duration_ns ? UINT64_MAX : now_ns + duration_ns;
    if (session->expiry_deadline_ns == 0u) session->expiry_deadline_ns = 1u;
    session->expiry_session_generation = snapshot.session_generation;
  }
  if (snapshot.will_pending) {
    uint64_t will_at = row->will_at_epoch_seconds;
    if (context->now_epoch_seconds == 0u) {
      rc = SALTS_EIO;
      goto fail;
    }
    if (will_at == 0u || session_ended) will_at = context->now_epoch_seconds;
    if (session->expiry_at_epoch_seconds != 0u && will_at > session->expiry_at_epoch_seconds)
      will_at = session->expiry_at_epoch_seconds;
    session->will_at_epoch_seconds = will_at;
    remaining = will_at > context->now_epoch_seconds ? will_at - context->now_epoch_seconds : 0u;
    duration_ns = remaining > UINT64_MAX / UINT64_C(1000000000) ? UINT64_MAX
                                                                : remaining * UINT64_C(1000000000);
    session->will_deadline_ns =
        now_ns > UINT64_MAX - duration_ns ? UINT64_MAX : now_ns + duration_ns;
    if (session->will_deadline_ns == 0u) session->will_deadline_ns = 1u;
    session->will_session_generation = snapshot.session_generation;
  }
  rc = flowie_stl_error(vec_push(&endpoint->sessions, &session));
  if (rc == SALTS_OK)
    rc = flowie_stl_error(hash_map_put(&endpoint->session_index, &session->client_id, &session));
  if (rc != SALTS_OK) {
    if (vec_size(&endpoint->sessions) != 0u) {
      flowie_endpoint_session_t *const *last = (flowie_endpoint_session_t *const *)vec_at_const(
          &endpoint->sessions, vec_size(&endpoint->sessions) - 1u);
      if (last && *last == session)
        (void)flowie_stl_error(vec_resize(&endpoint->sessions, vec_size(&endpoint->sessions) - 1u));
    }
    goto fail;
  }
  if (snapshot.session_id > endpoint->next_route_id) endpoint->next_route_id = snapshot.session_id;
  return SALTS_OK;
fail:
  flowie_session_owner_destroy(owner);
  flowie_session_destroy(session);
  return rc;
}

static int flowie_endpoint_restore_retained_row(void *ctx,
                                                const flowie_protocol_retained_row_t *row) {
  flowie_restore_context_t *context = (flowie_restore_context_t *)ctx;
  flowie_endpoint_t *endpoint;
  flowie_retained_message_t retained;
  flowie_mqtt_publish_packet_t publish = FLOWIE_MQTT_PUBLISH_PACKET_INIT;
  size_t capacity;
  size_t written = 0u;
  size_t index;
  vstr key;
  int rc;
  if (!context || !(endpoint = context->endpoint) || !row) return SALTS_EINVAL;
  if (row->expiry_at_epoch_seconds != 0u && context->now_epoch_seconds == 0u) return SALTS_EIO;
  if (row->expiry_at_epoch_seconds != 0u &&
      row->expiry_at_epoch_seconds <= context->now_epoch_seconds) {
    flowie_expired_record_t expired;
    memset(&expired, 0, sizeof(expired));
    expired.key = tstr_new_len(row->topic.data, row->topic.size);
    expired.revision = row->revision;
    expired.retained = 1;
    if (!expired.key) return SALTS_ENOMEM;
    rc = flowie_stl_error(vec_push(&context->expired, &expired));
    if (rc != SALTS_OK) tstr_freep(&expired.key);
    return rc;
  }
  if (vec_size(&endpoint->retained_messages) >= endpoint->max_retained_messages)
    return SALTS_ENOSPC;
  if (row->topic.size > SIZE_MAX - row->properties.size ||
      row->topic.size + row->properties.size > SIZE_MAX - row->payload.size ||
      row->topic.size + row->properties.size + row->payload.size > SIZE_MAX - 16u)
    return SALTS_ERANGE;
  capacity = 16u + row->topic.size + row->properties.size + row->payload.size;
  memset(&retained, 0, sizeof(retained));
  retained.topic = tstr_new_len(row->topic.data, row->topic.size);
  retained.packet = tstr_new_len(NULL, capacity);
  if (!retained.topic || !retained.packet) {
    rc = SALTS_ENOMEM;
    goto fail;
  }
  publish.version = row->mqtt_version;
  publish.qos = row->qos;
  publish.retain = 1u;
  publish.packet_id = row->qos == 0u ? 0u : 1u;
  publish.topic = row->topic;
  publish.properties = row->properties;
  publish.payload = row->payload;
  rc = flowie_mqtt_publish_packet_encode(&publish, (uint8_t *)retained.packet, capacity, &written);
  if (rc != FLOWIE_MQTT_PARSE_OK || !tstr_set_len_checked(retained.packet, written)) {
    rc = SALTS_EPROTO;
    goto fail;
  }
  retained.version = row->mqtt_version;
  retained.publisher_session_id = row->publisher_session_id;
  retained.expiry_at_epoch_seconds = row->expiry_at_epoch_seconds;
  retained.revision = row->revision;
  rc = flowie_stl_error(vec_push(&endpoint->retained_messages, &retained));
  if (rc != SALTS_OK) goto fail;
  index = vec_size(&endpoint->retained_messages) - 1u;
  key = tstr_to_v(retained.topic);
  rc = flowie_stl_error(hash_map_put(&endpoint->retained_index, &key, &index));
  if (rc != SALTS_OK) {
    (void)flowie_stl_error(vec_resize(&endpoint->retained_messages, index));
    goto fail;
  }
  return SALTS_OK;
fail:
  tstr_freep(&retained.topic);
  tstr_freep(&retained.packet);
  return rc;
}

static int flowie_endpoint_restore_sessions(flowie_endpoint_t *endpoint) {
  flowie_restore_context_t context;
  int rc;
  if (!endpoint || !endpoint->persistence_enabled || !endpoint->protocol_repository)
    return SALTS_EINVAL;
  memset(&context, 0, sizeof(context));
  context.endpoint = endpoint;
  context.now_epoch_seconds = flowie_security_now_epoch_seconds();
  rc = flowie_stl_error(vec_init_bytes(&context.expired, sizeof(flowie_expired_record_t),
                                       _Alignof(flowie_expired_record_t), SIZE_MAX));
  if (rc != SALTS_OK) return rc;
  rc = flowie_protocol_repository_restore_sessions(endpoint->protocol_repository,
                                                   flowie_endpoint_restore_session_row, &context);
  if (rc == SALTS_OK)
    rc = flowie_protocol_repository_retained_visit(endpoint->protocol_repository,
                                                   flowie_endpoint_restore_retained_row, &context);
  for (size_t i = 0u; rc == SALTS_OK && i < vec_size(&context.expired); ++i) {
    flowie_expired_record_t *expired = (flowie_expired_record_t *)vec_at(&context.expired, i);
    flowie_mqtt_span_t key = {(const uint8_t *)expired->key, tstr_len(expired->key)};
    rc = expired->retained
             ? flowie_protocol_repository_retained_delete(endpoint->protocol_repository, key,
                                                          expired->revision)
             : flowie_protocol_repository_session_delete(endpoint->protocol_repository, key,
                                                         expired->revision);
  }
  if (rc == SALTS_OK) rc = flowie_subscription_index_rebuild(endpoint);
  if (rc == SALTS_OK) {
    atomic_store_explicit(&endpoint->sessions_current, vec_size(&endpoint->sessions),
                          memory_order_release);
    atomic_store_explicit(&endpoint->retained_current, vec_size(&endpoint->retained_messages),
                          memory_order_release);
  }
  flowie_expired_records_destroy(&context.expired);
  return rc;
}

static int flowie_register_endpoint_internal(
    const char *name, const flowie_endpoint_config_t *config,
    const flowie_execution_binding_t *execution, const flowie_endpoint_security_binding_t *security,
    const flowie_endpoint_persistence_binding_t *persistence,
    const flowie_endpoint_proxy_binding_t *proxy, const flowie_endpoint_cluster_binding_t *cluster,
    flowie_endpoint_t **out) {
  flowie_endpoint_t *endpoint;
  int rc;
  if (out) *out = NULL;
  if (!name || name[0] == '\0' || !execution || !out) return SALTS_EINVAL;
  rc = flowie_endpoint_config_validate(config);
  if (rc != SALTS_OK) return rc;
  if (security) {
    rc = flowie_endpoint_security_binding_validate(config, security);
    if (rc != SALTS_OK) return rc;
  }
  if (config->tls_client_ca_file && config->tls_client_ca_file[0] != '\0' && !security)
    return SALTS_EINVAL;
  if (persistence) {
    rc = flowie_endpoint_persistence_binding_validate(config, persistence);
    if (rc != SALTS_OK) return rc;
  }
  if (cluster) {
    rc = flowie_endpoint_cluster_binding_validate(config, cluster);
    if (rc != SALTS_OK) return rc;
    if (persistence) return SALTS_EINVAL;
  }
  if (proxy && config->transport != FLOWIE_TRANSPORT_TCP &&
      config->transport != FLOWIE_TRANSPORT_TLS && config->transport != FLOWIE_TRANSPORT_WSS)
    return SALTS_ENOTSUP;
  if (proxy) return SALTS_ENOTSUP;
  rc = flowie_execution_binding_validate(execution);
  if (rc != SALTS_OK) return rc;
  if (execution->kind != FLOWIE_EXECUTION_PRIVATE && config->coroutine_stack_size != 0u)
    return SALTS_ENOTSUP;
  endpoint = (flowie_endpoint_t *)calloc(1, sizeof(*endpoint));
  if (!endpoint) return SALTS_ENOMEM;
  endpoint->owner_lanes =
      (flowie_endpoint_owner_lane_t *)calloc(1u, sizeof(*endpoint->owner_lanes));
  if (endpoint->owner_lanes == NULL) {
    free(endpoint);
    return SALTS_ENOMEM;
  }
  endpoint->owner_lane_count = 1u;
  endpoint->owner_lanes[0] =
      (flowie_endpoint_owner_lane_t){.endpoint = endpoint,
                                     .execution = &endpoint->owner_lanes[0].execution_storage,
                                     .server = &endpoint->owner_lanes[0].server_storage,
                                     .index = 0u};
  if (proxy) {
    rc = flowie_proxy_protocol_policy_create(proxy, &endpoint->proxy_policy);
    if (rc != SALTS_OK) {
      flowie_endpoint_shutdown(endpoint);
      return rc;
    }
  }
  endpoint->transport = config->transport;
  endpoint->settlement = config->settlement;
  endpoint->port = config->port;
  endpoint->max_packet_size = config->max_packet_size ? config->max_packet_size
                                                      : (config->transport == FLOWIE_TRANSPORT_UDP
                                                             ? CNET_DATAGRAM_MAX_PAYLOAD_BYTES
                                                             : FLOWIE_DEFAULT_MAX_PACKET_SIZE);
  endpoint->max_connections =
      config->max_connections ? config->max_connections : FLOWIE_DEFAULT_MAX_CONNECTIONS;
  endpoint->manage_sessions = config->manage_sessions;
  if (security) {
    endpoint->security_enabled = 1;
    endpoint->auth_provider = *security->auth_provider;
    if (security->enhanced_auth_provider) {
      endpoint->enhanced_auth_enabled = 1;
      endpoint->enhanced_auth_provider = *security->enhanced_auth_provider;
    }
    endpoint->security_realm = security->realm;
    endpoint->security_realm_channel = tstr_dup(security->realm_channel);
    endpoint->security_auth_method = tstr_dup(security->auth_method);
  }
  if (persistence) {
    endpoint->persistence_enabled = 1;
    endpoint->protocol_repository = persistence->repository;
  }
  if (cluster) {
    endpoint->cluster_enabled = 1;
    endpoint->cluster_binding = *cluster;
    endpoint->cluster_binding.size = sizeof(endpoint->cluster_binding);
  }
  endpoint->max_sessions = config->max_sessions ? config->max_sessions : endpoint->max_connections;
  endpoint->max_retained_messages =
      config->max_retained_messages ? config->max_retained_messages : endpoint->max_sessions;
  endpoint->max_subscriptions_per_session = config->max_subscriptions_per_session
                                                ? config->max_subscriptions_per_session
                                                : FLOWIE_DEFAULT_MAX_SUBSCRIPTIONS_PER_SESSION;
  endpoint->max_inflight_per_session = config->max_inflight_per_session
                                           ? config->max_inflight_per_session
                                           : FLOWIE_DEFAULT_MAX_INFLIGHT_PER_SESSION;
  endpoint->topic_alias_maximum = config->topic_alias_maximum;
  endpoint->send_hwm_bytes =
      config->send_hwm_bytes ? config->send_hwm_bytes : FLOWIE_DEFAULT_SEND_HWM_BYTES;
  endpoint->slow_subscriber_policy =
      config->slow_subscriber_policy == FLOWIE_SLOW_SUBSCRIBER_POLICY_UNSPECIFIED
          ? FLOWIE_SLOW_SUBSCRIBER_DISCONNECT
          : config->slow_subscriber_policy;
  endpoint->reuse_port = config->reuse_port;
  endpoint->network_workers = config->network_workers ? config->network_workers : 1u;
  endpoint->network_policy = config->network_policy;
  endpoint->network_cpu_count = config->network_cpu_count;
  memcpy(endpoint->network_cpus, config->network_cpus,
         config->network_cpu_count * sizeof(endpoint->network_cpus[0]));
  endpoint->host = config->host ? tstr_dup(config->host) : tstr_new();
  endpoint->path = config->path ? tstr_dup(config->path) : tstr_new();
  endpoint->tls_client_ca_file =
      config->tls_client_ca_file ? tstr_dup(config->tls_client_ca_file) : tstr_new();
  endpoint->timeout_ms = config->timeout_ms;
  endpoint->recv_timeout_ms = config->recv_timeout_ms;
  endpoint->stream_recv_buffer_bytes = config->stream_recv_buffer_bytes
                                           ? config->stream_recv_buffer_bytes
                                           : FLOWIE_DEFAULT_RECV_BUFFER_SIZE;
  endpoint->network_command_bytes = config->network_command_bytes
                                        ? config->network_command_bytes
                                        : FLOWIE_DEFAULT_NETWORK_COMMAND_BYTES;
  if (endpoint->network_command_bytes < endpoint->max_packet_size)
    endpoint->network_command_bytes = endpoint->max_packet_size;
  endpoint->socket_recv_buffer_bytes = config->socket_recv_buffer_bytes;
  endpoint->socket_send_buffer_bytes = config->socket_send_buffer_bytes;
  endpoint->tcp_keepalive = config->tcp_keepalive;
  endpoint->tcp_keepalive_idle_ms = config->tcp_keepalive_idle_ms;
  endpoint->tcp_keepalive_interval_ms = config->tcp_keepalive_interval_ms;
  endpoint->tcp_keepalive_count = config->tcp_keepalive_count;
  endpoint->linger = config->linger;
  endpoint->linger_ms = config->linger_ms;
  atomic_init(&endpoint->started, 0);
  atomic_init(&endpoint->quiesced, 0);
  atomic_init(&endpoint->management_command_active, 0);
  atomic_init(&endpoint->last_management_status, SALTS_OK);
  atomic_init(&endpoint->generation, 1u);
  atomic_init(&endpoint->sessions_current, 0u);
  atomic_init(&endpoint->retained_current, 0u);
  atomic_init(&endpoint->slow_subscriber_disconnects, 0u);
  atomic_init(&endpoint->fanout_skipped_size_limited, 0u);
  atomic_init(&endpoint->fanout_skipped_offline, 0u);
  atomic_init(&endpoint->fanout_skipped_offline_full, 0u);
  atomic_init(&endpoint->fanout_skipped_expired, 0u);
  atomic_init(&endpoint->subscription_index_rebuilds, 0u);
  rc = flowie_allocate_endpoint_instance_id(&endpoint->instance_id);
  if (rc != SALTS_OK) {
    flowie_endpoint_shutdown(endpoint);
    return rc;
  }
  rc = flowie_cluster_runtime_create_local(endpoint->instance_id, &endpoint->cluster_runtime);
  if (rc != SALTS_OK) {
    flowie_endpoint_shutdown(endpoint);
    return rc;
  }
  if (!endpoint->host || !endpoint->path || !endpoint->tls_client_ca_file ||
      (endpoint->security_enabled &&
       (!endpoint->security_realm_channel || !endpoint->security_auth_method)) ||
      flowie_stl_error(vec_init_bytes(&endpoint->clients, sizeof(flowie_endpoint_connection_t *),
                                      _Alignof(flowie_endpoint_connection_t *), SIZE_MAX)) !=
          SALTS_OK) {
    flowie_endpoint_shutdown(endpoint);
    return SALTS_ENOMEM;
  }
  if (flowie_stl_error(hash_map_init_bytes(
          &endpoint->routes, sizeof(uint64_t), _Alignof(uint64_t),
          sizeof(flowie_endpoint_connection_t *), _Alignof(flowie_endpoint_connection_t *),
          endpoint->max_connections, hash_bytes, hash_key_equal, NULL)) != SALTS_OK) {
    flowie_endpoint_shutdown(endpoint);
    return SALTS_ENOMEM;
  }
  endpoint->routes_initialized = 1;
  if (endpoint->manage_sessions) {
    if (flowie_stl_error(vec_init_bytes(&endpoint->sessions, sizeof(flowie_endpoint_session_t *),
                                        _Alignof(flowie_endpoint_session_t *), SIZE_MAX)) !=
        SALTS_OK) {
      flowie_endpoint_shutdown(endpoint);
      return SALTS_ENOMEM;
    }
    endpoint->sessions_initialized = 1;
    if (flowie_stl_error(
            vec_init_bytes(&endpoint->subscription_index, sizeof(flowie_subscription_entry_t),
                           _Alignof(flowie_subscription_entry_t), SIZE_MAX)) != SALTS_OK) {
      flowie_endpoint_shutdown(endpoint);
      return SALTS_ENOMEM;
    }
    endpoint->subscription_index_initialized = 1;
    if (flowie_stl_error(vec_init_bytes(&endpoint->subscription_free_slots, sizeof(size_t),
                                        _Alignof(size_t), SIZE_MAX)) != SALTS_OK) {
      flowie_endpoint_shutdown(endpoint);
      return SALTS_ENOMEM;
    }
    if (flowie_stl_error(hash_map_init_bytes(&endpoint->subscription_filter_index, sizeof(vstr),
                                             _Alignof(vstr), sizeof(size_t), _Alignof(size_t),
                                             SIZE_MAX, flowie_session_key_hash,
                                             flowie_session_key_equal, NULL)) != SALTS_OK) {
      flowie_endpoint_shutdown(endpoint);
      return SALTS_ENOMEM;
    }
    endpoint->subscription_index_valid = 1;
    if (flowie_topic_index_init(&endpoint->subscription_topics) != SALTS_OK) {
      flowie_endpoint_shutdown(endpoint);
      return SALTS_ENOMEM;
    }
    if (flowie_stl_error(
            vec_init_bytes(&endpoint->retained_messages, sizeof(flowie_retained_message_t),
                           _Alignof(flowie_retained_message_t), SIZE_MAX)) != SALTS_OK) {
      flowie_endpoint_shutdown(endpoint);
      return SALTS_ENOMEM;
    }
    if (flowie_stl_error(hash_map_init_bytes(&endpoint->retained_index, sizeof(vstr),
                                             _Alignof(vstr), sizeof(size_t), _Alignof(size_t),
                                             SIZE_MAX, flowie_session_key_hash,
                                             flowie_session_key_equal, NULL)) != SALTS_OK) {
      vec_destroy(&endpoint->retained_messages);
      flowie_endpoint_shutdown(endpoint);
      return SALTS_ENOMEM;
    }
    endpoint->retained_initialized = 1;
    if (flowie_stl_error(hash_map_init_bytes(
            &endpoint->session_index, sizeof(vstr), _Alignof(vstr),
            sizeof(flowie_endpoint_session_t *), _Alignof(flowie_endpoint_session_t *), SIZE_MAX,
            flowie_session_key_hash, flowie_session_key_equal, NULL)) != SALTS_OK) {
      flowie_endpoint_shutdown(endpoint);
      return SALTS_ENOMEM;
    }
    if (flowie_stl_error(vec_reserve(&endpoint->sessions, endpoint->max_sessions)) != SALTS_OK ||
        flowie_stl_error(hash_map_reserve(&endpoint->session_index, endpoint->max_sessions)) !=
            SALTS_OK ||
        flowie_stl_error(vec_reserve(&endpoint->retained_messages,
                                     endpoint->max_retained_messages)) != SALTS_OK ||
        flowie_stl_error(hash_map_reserve(&endpoint->retained_index,
                                          endpoint->max_retained_messages)) != SALTS_OK) {
      flowie_endpoint_shutdown(endpoint);
      return SALTS_ENOMEM;
    }
    if (endpoint->persistence_enabled) {
      rc = flowie_endpoint_restore_sessions(endpoint);
      if (rc != SALTS_OK) {
        flowie_endpoint_shutdown(endpoint);
        return rc;
      }
    }
  }
  flowie_task_group_init(&endpoint->tasks);
  endpoint->task_sync_initialized = 1;
  if (flowie_stl_error(deque_init_bytes(&endpoint->send_queue, sizeof(flowie_reply_request_t *),
                                        _Alignof(flowie_reply_request_t *), SIZE_MAX)) !=
      SALTS_OK) {
    flowie_endpoint_shutdown(endpoint);
    return SALTS_ENOMEM;
  }
  sync_mutex_init(&endpoint->send_queue_mutex);
  endpoint->send_queue_initialized = 1;
  {
    const size_t aggregate_hwm =
        endpoint->send_hwm_bytes != 0u &&
                endpoint->max_connections > SIZE_MAX / endpoint->send_hwm_bytes
            ? SIZE_MAX
            : endpoint->send_hwm_bytes * endpoint->max_connections;
    const flowie_io_budget_config_t budget_config = {0u, aggregate_hwm, FLOWIE_IO_ADMISSION_FAIL, 0u};
    rc = flowie_io_budget_init(&endpoint->send_budget, &budget_config);
    if (rc != SALTS_OK) {
      flowie_endpoint_shutdown(endpoint);
      return rc;
    }
    endpoint->send_budget_initialized = 1;
  }
  rc = flowie_endpoint_identity_validate(name);
  if (rc == SALTS_OK) rc = flowie_endpoint_connection_init(endpoint);
  if (rc == SALTS_OK) {
    size_t coroutine_capacity = 0u;
    rc = flowie_private_coroutine_capacity(endpoint->max_connections, &coroutine_capacity);
    if (rc == SALTS_OK)
      rc = flowie_execution_init(flowie_endpoint_execution(endpoint), execution, coroutine_capacity,
                                 config->coroutine_stack_size);
  }
  if (rc != SALTS_OK) {
    flowie_endpoint_shutdown(endpoint);
    return rc;
  }
  *out = endpoint;
  return SALTS_OK;
}

int flowie_endpoint_core_create_ex(const char *name, const flowie_endpoint_config_t *config,
                                   const flowie_endpoint_core_options_t *options,
                                   const flowie_execution_binding_t *execution,
                                   const flowie_endpoint_bindings_t *bindings,
                                   flowie_endpoint_core_t **out) {
  flowie_endpoint_t *endpoint = NULL;
  const flowie_endpoint_security_binding_t *security = NULL;
  const flowie_endpoint_persistence_binding_t *persistence = NULL;
  const flowie_endpoint_proxy_binding_t *proxy = NULL;
  const flowie_endpoint_cluster_binding_t *cluster = NULL;
  int rc;
  if (out) *out = NULL;
  if (!name || !name[0] || !config || !options || options->size != sizeof(*options) ||
      !options->on_message || !execution || !out) {
    return SALTS_EINVAL;
  }
  rc = flowie_execution_binding_validate(execution);
  if (rc != SALTS_OK) return rc;
  if (bindings) {
    if (bindings->size < FLOWIE_ENDPOINT_BINDINGS_V1_SIZE) return SALTS_EINVAL;
    security = bindings->security;
    persistence = bindings->persistence;
    proxy = bindings->size >= FLOWIE_ENDPOINT_BINDINGS_V2_SIZE ? bindings->proxy : NULL;
    cluster = bindings->size >= FLOWIE_ENDPOINT_BINDINGS_V3_SIZE ? bindings->cluster : NULL;
    if (!security && !persistence && !proxy && !cluster) return SALTS_EINVAL;
  }
  rc = flowie_register_endpoint_internal(name, config, execution, security, persistence, proxy,
                                         cluster, &endpoint);
  if (rc != SALTS_OK) return rc;
  endpoint->application_dispatch = options->on_message;
  endpoint->application_dispatch_ctx = options->message_ctx;
  endpoint->ingress_dispatch = flowie_endpoint_core_dispatch;
  endpoint->ingress_dispatch_ctx = endpoint;
  *out = (flowie_endpoint_core_t *)endpoint;
  return SALTS_OK;
}

int flowie_endpoint_core_create(const char *name, const flowie_endpoint_config_t *config,
                                const flowie_endpoint_core_options_t *options,
                                flowie_endpoint_core_t **out) {
  const flowie_execution_binding_t execution = {sizeof(flowie_execution_binding_t),
                                                FLOWIE_EXECUTION_PRIVATE};
  return flowie_endpoint_core_create_ex(name, config, options, &execution, NULL, out);
}

int flowie_endpoint_core_start(flowie_endpoint_core_t *core) {
  flowie_endpoint_t *endpoint = (flowie_endpoint_t *)core;
  int rc;
  if (!endpoint || !endpoint->application_dispatch) return SALTS_EINVAL;
  if (atomic_load_explicit(&endpoint->started, memory_order_acquire)) return SALTS_EALREADY;
  endpoint->ingress_dispatch = flowie_endpoint_core_dispatch;
  endpoint->ingress_dispatch_ctx = endpoint;
  endpoint->start_refs = 1;
  rc = flowie_start_resources(endpoint);
  if (rc != SALTS_OK) endpoint->start_refs = 0;
  return rc;
}

int flowie_endpoint_core_stop(flowie_endpoint_core_t *core) {
  flowie_endpoint_t *endpoint = (flowie_endpoint_t *)core;
  if (!endpoint) return SALTS_EINVAL;
  if (!atomic_load_explicit(&endpoint->started, memory_order_acquire)) return SALTS_OK;
  flowie_stop_resources(endpoint);
  endpoint->start_refs = 0;
  return SALTS_OK;
}

int flowie_endpoint_core_send_message(flowie_endpoint_core_t *core, flowie_message_t *message) {
  if (!core || !message) return SALTS_EINVAL;
  return flowie_endpoint_consume((flowie_endpoint_t *)core, message);
}

FLOWIE_C_API int flowie_endpoint_core_snapshot(flowie_endpoint_core_t *core,
                                               flowie_endpoint_core_snapshot_t *out) {
  flowie_endpoint_t *endpoint = (flowie_endpoint_t *)core;
  int rc;
  if (!endpoint || !out || out->size != sizeof(*out)) return SALTS_EINVAL;
  rc = flowie_connection_status_snapshot(&endpoint->connection, &out->connection);
  if (rc != SALTS_OK) return rc;
  sync_mutex_lock(&endpoint->send_queue_mutex);
  out->queued_replies = deque_size(&endpoint->send_queue);
  sync_mutex_unlock(&endpoint->send_queue_mutex);
  out->sessions = atomic_load_explicit(&endpoint->sessions_current, memory_order_acquire);
  out->fanout_skipped_size_limited = (uint64_t)atomic_load_explicit(
      &endpoint->fanout_skipped_size_limited, memory_order_acquire);
  out->fanout_skipped_offline =
      (uint64_t)atomic_load_explicit(&endpoint->fanout_skipped_offline, memory_order_acquire);
  out->fanout_skipped_offline_full = (uint64_t)atomic_load_explicit(
      &endpoint->fanout_skipped_offline_full, memory_order_acquire);
  out->fanout_skipped_expired =
      (uint64_t)atomic_load_explicit(&endpoint->fanout_skipped_expired, memory_order_acquire);
  return SALTS_OK;
}

void flowie_endpoint_core_destroy(flowie_endpoint_core_t *core) { flowie_endpoint_shutdown(core); }
