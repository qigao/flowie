#include "test_mqtt_broker.h"
#include "test_protocol_sqlite.h"

#include "tinytest.h"
#include <core/error.h>
#include <threads/threads.h>

#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define FLOWIE_ENDURANCE_SCENARIO_ID UINT32_C(0x454e4431)
#define FLOWIE_ENDURANCE_DEFAULT_SEED UINT64_C(0x464c4f574945)
#define FLOWIE_ENDURANCE_DEFAULT_MESSAGES 32u
#define FLOWIE_ENDURANCE_MAX_MESSAGES 10000u
#define FLOWIE_ENDURANCE_DEFAULT_TAKEOVERS 16u
#define FLOWIE_ENDURANCE_MAX_TAKEOVERS 1000u
#define FLOWIE_ENDURANCE_OFFLINE_MESSAGES 4u
#define FLOWIE_ENDURANCE_HEALTHY_AFTER_ISOLATION 32u
#define FLOWIE_ENDURANCE_ROUTING_ROUNDS 16u
#define FLOWIE_ENDURANCE_HISTORY_CAPACITY 256u
#define FLOWIE_ENDURANCE_PAYLOAD_HEADER_SIZE 28u
#define FLOWIE_ENDURANCE_PAYLOAD_BODY_SIZE 37u
#define FLOWIE_ENDURANCE_PAYLOAD_SIZE                                                              \
  (FLOWIE_ENDURANCE_PAYLOAD_HEADER_SIZE + FLOWIE_ENDURANCE_PAYLOAD_BODY_SIZE)
#define FLOWIE_ENDURANCE_WILL_DELAY_SECONDS 1u
#define FLOWIE_ENDURANCE_WILL_EXPIRY_DELAY_SECONDS 5u
#define FLOWIE_ENDURANCE_WILL_OBSERVATION_MS 1200u
#define FLOWIE_ENDURANCE_WAIT_STEPS 3000u
typedef enum flowie_endurance_segment_e {
  FLOWIE_ENDURANCE_SEGMENT_BOOTSTRAP = 1,
  FLOWIE_ENDURANCE_SEGMENT_STEADY,
  FLOWIE_ENDURANCE_SEGMENT_SESSION_CHURN,
  FLOWIE_ENDURANCE_SEGMENT_RECOVERY,
  FLOWIE_ENDURANCE_SEGMENT_DRAIN
} flowie_endurance_segment_t;

typedef struct flowie_endurance_operation_s {
  uint64_t operation_id;
  uint64_t producer_seed;
  uint32_t actor_id;
  uint32_t producer_sequence;
  flowie_endurance_segment_t segment;
  flowie_endurance_state_t state_before;
  flowie_endurance_state_t state_after;
  size_t payload_size;
} flowie_endurance_operation_t;

typedef struct flowie_endurance_history_s {
  flowie_endurance_operation_t records[FLOWIE_ENDURANCE_HISTORY_CAPACITY];
  size_t count;
  size_t next;
} flowie_endurance_history_t;

typedef struct flowie_endurance_message_key_s {
  uint64_t operation_id;
  uint64_t producer_seed;
  uint32_t actor_id;
  uint32_t producer_sequence;
} flowie_endurance_message_key_t;

static const flowie_endurance_client_profile_t FLOWIE_ENDURANCE_PROFILES[] = {
    {1u, "MQTT 3.1.1 stable publisher", "end-pub-v311", FLOWIE_MQTT_VERSION_3_1_1,
     FLOWIE_ENDURANCE_ROLE_PUBLISHER, 1u, 0u, 0u, FLOWIE_ENDURANCE_READ_NORMAL},
    {2u, "MQTT 5 stable publisher", "end-pub-v5", FLOWIE_MQTT_VERSION_5,
     FLOWIE_ENDURANCE_ROLE_PUBLISHER, 1u, 0u, 16u, FLOWIE_ENDURANCE_READ_NORMAL},
    {3u, "MQTT 3.1.1 wildcard subscriber", "end-sub-v311", FLOWIE_MQTT_VERSION_3_1_1,
     FLOWIE_ENDURANCE_ROLE_SUBSCRIBER, 1u, 0u, 0u, FLOWIE_ENDURANCE_READ_NORMAL},
    {4u, "MQTT 5 persistent subscriber", "end-sub-v5", FLOWIE_MQTT_VERSION_5,
     FLOWIE_ENDURANCE_ROLE_SUBSCRIBER, 0u, FLOWIE_ENDURANCE_SESSION_EXPIRY_SECONDS, 8u,
     FLOWIE_ENDURANCE_READ_NORMAL},
};

#define FLOWIE_ENDURANCE_PROFILE_COUNT                                                             \
  (sizeof(FLOWIE_ENDURANCE_PROFILES) / sizeof(FLOWIE_ENDURANCE_PROFILES[0]))

static const char FLOWIE_ENDURANCE_TOPIC[] = "endurance/data/value";
static const char FLOWIE_ENDURANCE_FILTER[] = "endurance/data/#";

static void flowie_endurance_store_u64(uint8_t *output, uint64_t value) {
  flowie_endurance_store_u32(output, (uint32_t)(value >> 32u));
  flowie_endurance_store_u32(output + 4u, (uint32_t)value);
}

static uint32_t flowie_endurance_load_u32(const uint8_t *input) {
  return ((uint32_t)input[0] << 24u) | ((uint32_t)input[1] << 16u) | ((uint32_t)input[2] << 8u) |
         (uint32_t)input[3];
}

static uint64_t flowie_endurance_load_u64(const uint8_t *input) {
  return ((uint64_t)flowie_endurance_load_u32(input) << 32u) |
         (uint64_t)flowie_endurance_load_u32(input + 4u);
}

static uint64_t flowie_endurance_client_seed(uint64_t root_seed, uint32_t client_id) {
  return root_seed ^ (UINT64_C(0x9e3779b97f4a7c15) * (uint64_t)(client_id + 1u));
}

static int flowie_endurance_message_count(size_t *result) {
  return flowie_endurance_env_size("FLOWIE_MQTT_ENDURANCE_MESSAGES",
                                   FLOWIE_ENDURANCE_DEFAULT_MESSAGES, FLOWIE_ENDURANCE_MAX_MESSAGES,
                                   result);
}

static int flowie_endurance_takeover_count(size_t *result) {
  return flowie_endurance_env_size("FLOWIE_MQTT_ENDURANCE_TAKEOVERS",
                                   FLOWIE_ENDURANCE_DEFAULT_TAKEOVERS,
                                   FLOWIE_ENDURANCE_MAX_TAKEOVERS, result);
}

static int flowie_endurance_seed(uint64_t *result) {
  const char *value = getenv("FLOWIE_MQTT_ENDURANCE_SEED");
  char *end = NULL;
  unsigned long long parsed;
  if (!result) return SALTS_EINVAL;
  if (!value) {
    *result = FLOWIE_ENDURANCE_DEFAULT_SEED;
    return SALTS_OK;
  }
  if (value[0] < '0' || value[0] > '9') return SALTS_EINVAL;
  errno = 0;
  parsed = strtoull(value, &end, 0);
  if (errno == ERANGE || !end || *end != '\0' || parsed == 0u) return SALTS_EINVAL;
  *result = (uint64_t)parsed;
  return SALTS_OK;
}

static void flowie_endurance_history_append(flowie_endurance_history_t *history,
                                            const flowie_endurance_operation_t *operation) {
  history->records[history->next] = *operation;
  history->next = (history->next + 1u) % FLOWIE_ENDURANCE_HISTORY_CAPACITY;
  if (history->count < FLOWIE_ENDURANCE_HISTORY_CAPACITY) ++history->count;
}

static const flowie_endurance_operation_t *
flowie_endurance_history_oldest(const flowie_endurance_history_t *history) {
  size_t index;
  if (!history || history->count == 0u) return NULL;
  index = history->count == FLOWIE_ENDURANCE_HISTORY_CAPACITY ? history->next : 0u;
  return &history->records[index];
}

static void flowie_endurance_payload_build(const flowie_endurance_message_key_t *key,
                                           uint8_t payload[FLOWIE_ENDURANCE_PAYLOAD_SIZE]) {
  flowie_endurance_store_u32(payload, FLOWIE_ENDURANCE_SCENARIO_ID);
  flowie_endurance_store_u32(payload + 4u, key->actor_id);
  flowie_endurance_store_u32(payload + 8u, key->producer_sequence);
  flowie_endurance_store_u64(payload + 12u, key->operation_id);
  flowie_endurance_store_u32(payload + 20u, FLOWIE_ENDURANCE_PAYLOAD_BODY_SIZE);
  flowie_endurance_store_u32(payload + 24u, (uint32_t)key->producer_seed);
  for (size_t i = 0u; i < FLOWIE_ENDURANCE_PAYLOAD_BODY_SIZE; ++i) {
    const unsigned int shift = (unsigned int)((i % 8u) * 8u);
    payload[FLOWIE_ENDURANCE_PAYLOAD_HEADER_SIZE + i] =
        (uint8_t)((key->producer_seed >> shift) ^ key->operation_id ^ i);
  }
}

static int flowie_endurance_payload_validate(const uint8_t *payload, size_t payload_size,
                                             const flowie_endurance_message_key_t *expected) {
  uint8_t rebuilt[FLOWIE_ENDURANCE_PAYLOAD_SIZE];
  if (!payload || !expected || payload_size != sizeof(rebuilt) ||
      flowie_endurance_load_u32(payload) != FLOWIE_ENDURANCE_SCENARIO_ID ||
      flowie_endurance_load_u32(payload + 4u) != expected->actor_id ||
      flowie_endurance_load_u32(payload + 8u) != expected->producer_sequence ||
      flowie_endurance_load_u64(payload + 12u) != expected->operation_id ||
      flowie_endurance_load_u32(payload + 20u) != FLOWIE_ENDURANCE_PAYLOAD_BODY_SIZE ||
      flowie_endurance_load_u32(payload + 24u) != (uint32_t)expected->producer_seed)
    return SALTS_EPROTO;
  flowie_endurance_payload_build(expected, rebuilt);
  return memcmp(payload, rebuilt, sizeof(rebuilt)) == 0 ? SALTS_OK : SALTS_EPROTO;
}

static int
flowie_endurance_recv_publish_flags(flowie_endurance_client_t *client,
                                    const flowie_endurance_message_key_t *expected,
                                    const char *expected_topic, uint8_t expected_qos,
                                    uint8_t expected_duplicate, uint8_t expected_retain,
                                    uint16_t *packet_id) {
  flowie_mqtt_parse_options_t options = FLOWIE_MQTT_PARSE_OPTIONS_INIT;
  flowie_mqtt_packet_view_t packet = FLOWIE_MQTT_PACKET_VIEW_INIT;
  flowie_mqtt_publish_view_t publish = FLOWIE_MQTT_PUBLISH_VIEW_INIT;
  uint8_t wire[FLOWIE_ENDURANCE_PACKET_CAPACITY];
  size_t wire_size = 0u;
  size_t consumed = 0u;
  int rc;
  size_t expected_topic_size;
  if (!client || client->client == FLOWIE_TEST_INVALID_CNET_CLIENT || !expected || !expected_topic)
    return SALTS_EINVAL;
  expected_topic_size = strlen(expected_topic);
  rc = flowie_endurance_recv_packet(client->client, wire, sizeof(wire), &wire_size);
  if (rc != SALTS_OK) return rc;
  options.version = client->profile->version;
  options.max_packet_size = sizeof(wire);
  if (flowie_mqtt_packet_parse(wire, wire_size, &options, &packet, &consumed, NULL) !=
          FLOWIE_MQTT_PARSE_OK ||
      consumed != wire_size ||
      flowie_mqtt_publish_parse(&packet, &publish) != FLOWIE_MQTT_PARSE_OK ||
      publish.qos != expected_qos || publish.duplicate != expected_duplicate ||
      publish.retain != expected_retain ||
      publish.topic.size != expected_topic_size ||
      memcmp(publish.topic.data, expected_topic, expected_topic_size) != 0)
    return SALTS_EPROTO;
  rc = flowie_endurance_payload_validate(publish.payload.data, publish.payload.size, expected);
  if (rc != SALTS_OK) return rc;
  if (packet_id) *packet_id = publish.packet_id;
  return SALTS_OK;
}

static int
flowie_endurance_recv_publish_stage_on_topic(flowie_endurance_client_t *client,
                                             const flowie_endurance_message_key_t *expected,
                                             const char *expected_topic, uint8_t expected_qos,
                                             uint8_t expected_duplicate, uint16_t *packet_id) {
  return flowie_endurance_recv_publish_flags(client, expected, expected_topic, expected_qos,
                                             expected_duplicate, 0u, packet_id);
}

static int flowie_endurance_recv_publish_stage(flowie_endurance_client_t *client,
                                               const flowie_endurance_message_key_t *expected,
                                               uint8_t expected_qos, uint8_t expected_duplicate,
                                               uint16_t *packet_id) {
  return flowie_endurance_recv_publish_stage_on_topic(client, expected, FLOWIE_ENDURANCE_TOPIC,
                                                      expected_qos, expected_duplicate, packet_id);
}

static int flowie_endurance_recv_publish_on_topic(flowie_endurance_client_t *client,
                                                  const flowie_endurance_message_key_t *expected,
                                                  const char *expected_topic) {
  uint16_t packet_id = 0u;
  int rc = flowie_endurance_recv_publish_stage_on_topic(client, expected, expected_topic, 1u, 0u,
                                                        &packet_id);
  return rc == SALTS_OK ? flowie_endurance_send_control(client->client, client->profile->version,
                                                        FLOWIE_MQTT_PACKET_PUBACK, packet_id)
                        : rc;
}

static int flowie_endurance_recv_publish(flowie_endurance_client_t *client,
                                         const flowie_endurance_message_key_t *expected) {
  return flowie_endurance_recv_publish_on_topic(client, expected, FLOWIE_ENDURANCE_TOPIC);
}

static int flowie_endurance_recv_publish_unsettled(flowie_endurance_client_t *client,
                                                   const flowie_endurance_message_key_t *expected) {
  return flowie_endurance_recv_publish_stage(client, expected, 1u, 0u, NULL);
}

static int flowie_endurance_recv_shared_publish(flowie_endurance_client_t *first,
                                                flowie_endurance_client_t *second,
                                                const flowie_endurance_message_key_t *expected,
                                                const char *expected_topic, size_t *winner_index) {
  flowie_endurance_client_t *winner;
  flowie_endurance_client_t *other;
  uint16_t packet_id = 0u;
  int first_ready;
  int second_ready;
  int rc;
  if (!first || !second || !expected || !expected_topic || !winner_index ||
      first->client == FLOWIE_TEST_INVALID_CNET_CLIENT || second->client == FLOWIE_TEST_INVALID_CNET_CLIENT)
    return SALTS_EINVAL;
  for (size_t step = 0u; step < FLOWIE_ENDURANCE_WAIT_STEPS; ++step) {
    first_ready = flowie_test_cnet_readable(first->client, 1u);
    second_ready = flowie_test_cnet_readable(second->client, 1u);
    if (first_ready && second_ready) return SALTS_EPROTO;
    if (first_ready || second_ready) {
      *winner_index = first_ready ? 0u : 1u;
      winner = first_ready ? first : second;
      other = first_ready ? second : first;
      rc = flowie_endurance_recv_publish_stage_on_topic(winner, expected, expected_topic, 1u, 0u,
                                                        &packet_id);
      if (rc != SALTS_OK) return rc;
      rc = flowie_endurance_send_control(winner->client, winner->profile->version,
                                         FLOWIE_MQTT_PACKET_PUBACK, packet_id);
      if (rc != SALTS_OK) return rc;
      return flowie_test_cnet_readable(other->client, 50u) ? SALTS_EPROTO : SALTS_OK;
    }
    sleep_ms(1u);
  }
  return SALTS_ETIMEDOUT;
}

static int flowie_endurance_connect_with_will(flowie_endurance_client_t *client,
                                              unsigned short port, uint8_t expected_session_present,
                                              const flowie_endurance_will_t *will) {
  return flowie_endurance_connect_with_options(client, port, expected_session_present, will, 0u);
}

static int flowie_endurance_recv_raw_v5(flowie_endurance_client_t *client,
                                        const char *expected_topic, const uint8_t *expected_payload,
                                        size_t expected_payload_size, uint8_t expected_qos) {
  return flowie_endurance_recv_raw_v5_at(client, expected_topic, expected_payload,
                                         expected_payload_size, expected_qos, NULL);
}

static int flowie_endurance_wait_fanout_skips(flowie_endpoint_core_t *endpoint,
                                              uint64_t size_limited, uint64_t offline,
                                              uint64_t offline_full, uint64_t expired) {
  flowie_endpoint_core_snapshot_t snapshot = FLOWIE_ENDPOINT_CORE_SNAPSHOT_INIT;
  for (size_t i = 0u; i < FLOWIE_ENDURANCE_WAIT_STEPS; ++i) {
    int rc = flowie_endpoint_core_snapshot(endpoint, &snapshot);
    if (rc != SALTS_OK) return rc;
    if (snapshot.fanout_skipped_size_limited == size_limited &&
        snapshot.fanout_skipped_offline == offline &&
        snapshot.fanout_skipped_offline_full == offline_full &&
        snapshot.fanout_skipped_expired == expired)
      return SALTS_OK;
    sleep_ms(1u);
  }
  return SALTS_ETIMEDOUT;
}

static int flowie_endurance_subscribe_qos(flowie_endurance_client_t *client, uint8_t qos) {
  return flowie_endurance_subscribe_filter_qos(client, FLOWIE_ENDURANCE_FILTER, qos);
}

static int flowie_endurance_subscribe(flowie_endurance_client_t *client) {
  return flowie_endurance_subscribe_qos(client, 1u);
}

static int flowie_endurance_unsubscribe_filter(flowie_endurance_client_t *client,
                                               const char *filter) {
  flowie_mqtt_unsubscribe_packet_t unsubscribe = FLOWIE_MQTT_UNSUBSCRIBE_PACKET_INIT;
  flowie_mqtt_span_t filter_span;
  flowie_endurance_control_t unsuback = {0};
  uint8_t wire[FLOWIE_ENDURANCE_PACKET_CAPACITY];
  size_t wire_size = 0u;
  int rc;
  if (!client || !filter || !filter[0] || client->state != FLOWIE_ENDURANCE_STATE_SUBSCRIBED)
    return SALTS_EINVAL;
  filter_span = (flowie_mqtt_span_t){(const uint8_t *)filter, strlen(filter)};
  unsubscribe.version = client->profile->version;
  unsubscribe.packet_id = 2u;
  unsubscribe.filters = &filter_span;
  unsubscribe.filter_count = 1u;
  if (flowie_mqtt_unsubscribe_packet_encode(&unsubscribe, wire, sizeof(wire), &wire_size) !=
      FLOWIE_MQTT_PARSE_OK)
    return SALTS_EPROTO;
  rc = flowie_test_cnet_send(client->client, wire, wire_size);
  if (rc == SALTS_OK)
    rc = flowie_endurance_recv_control(client->client, client->profile->version, &unsuback);
  if (rc != SALTS_OK || unsuback.type != FLOWIE_MQTT_PACKET_UNSUBACK ||
      unsuback.packet_id != unsubscribe.packet_id ||
      (client->profile->version == FLOWIE_MQTT_VERSION_5 &&
       (unsuback.reason_code_count != 1u || unsuback.first_reason_code >= UINT8_C(0x80))))
    return SALTS_EPROTO;
  return flowie_endurance_transition(client, FLOWIE_ENDURANCE_STATE_ONLINE);
}

static int flowie_endurance_publish_qos_on_topic(flowie_endurance_client_t *publisher,
                                                 const flowie_endurance_message_key_t *key,
                                                 const char *topic, uint8_t qos) {
  flowie_mqtt_publish_packet_t publish = FLOWIE_MQTT_PUBLISH_PACKET_INIT;
  uint8_t payload[FLOWIE_ENDURANCE_PAYLOAD_SIZE];
  uint8_t wire[FLOWIE_ENDURANCE_PACKET_CAPACITY];
  size_t wire_size = 0u;
  uint16_t packet_id;
  int rc;
  if (!publisher || !key || !topic || !topic[0] || (qos != 1u && qos != 2u) ||
      publisher->profile->role != FLOWIE_ENDURANCE_ROLE_PUBLISHER ||
      publisher->state != FLOWIE_ENDURANCE_STATE_ONLINE)
    return SALTS_EINVAL;
  packet_id = (uint16_t)((key->operation_id % UINT16_MAX) + 1u);
  flowie_endurance_payload_build(key, payload);
  publish.version = publisher->profile->version;
  publish.qos = qos;
  publish.packet_id = packet_id;
  publish.topic = (flowie_mqtt_span_t){(const uint8_t *)topic, strlen(topic)};
  publish.payload = (flowie_mqtt_span_t){payload, sizeof(payload)};
  if (flowie_mqtt_publish_packet_encode(&publish, wire, sizeof(wire), &wire_size) !=
      FLOWIE_MQTT_PARSE_OK)
    return SALTS_EPROTO;
  rc = flowie_test_cnet_send(publisher->client, wire, wire_size);
  if (rc != SALTS_OK) return rc;
  return flowie_endurance_publish_ack(publisher, qos, packet_id);
}

static int flowie_endurance_publish_qos(flowie_endurance_client_t *publisher,
                                        const flowie_endurance_message_key_t *key, uint8_t qos) {
  return flowie_endurance_publish_qos_on_topic(publisher, key, FLOWIE_ENDURANCE_TOPIC, qos);
}

static int flowie_endurance_publish(flowie_endurance_client_t *publisher,
                                    const flowie_endurance_message_key_t *key) {
  return flowie_endurance_publish_qos(publisher, key, 1u);
}

static int flowie_endurance_disconnect(flowie_endurance_client_t *client) {
  static const uint8_t disconnect[] = {0xe0u, 0x00u};
  int rc;
  if (!client || client->client == FLOWIE_TEST_INVALID_CNET_CLIENT) return SALTS_EINVAL;
  rc = flowie_test_cnet_send(client->client, disconnect, sizeof(disconnect));
  flowie_test_cnet_close(client->client);
  client->client = FLOWIE_TEST_INVALID_CNET_CLIENT;
  if (rc != SALTS_OK) return rc;
  return flowie_endurance_transition(client, FLOWIE_ENDURANCE_STATE_REMOVED);
}

static int flowie_endurance_expect_takeover(flowie_endurance_client_t *client) {
  flowie_endurance_control_t disconnect = {0};
  int rc;
  if (!client || !client->profile || client->profile->version != FLOWIE_MQTT_VERSION_5 ||
      client->client == FLOWIE_TEST_INVALID_CNET_CLIENT)
    return SALTS_EINVAL;
  rc = flowie_endurance_recv_control(client->client, client->profile->version, &disconnect);
  if (rc != SALTS_OK || disconnect.type != FLOWIE_MQTT_PACKET_DISCONNECT ||
      disconnect.reason_code != UINT8_C(0x8e))
    return SALTS_EPROTO;
  rc = flowie_endurance_transition(client, FLOWIE_ENDURANCE_STATE_TAKEN_OVER);
  flowie_test_cnet_close(client->client);
  client->client = FLOWIE_TEST_INVALID_CNET_CLIENT;
  if (rc != SALTS_OK) return rc;
  return flowie_endurance_transition(client, FLOWIE_ENDURANCE_STATE_REMOVED);
}

static int flowie_endurance_wait_connections(flowie_endpoint_core_t *endpoint, size_t expected) {
  flowie_endpoint_core_snapshot_t snapshot = FLOWIE_ENDPOINT_CORE_SNAPSHOT_INIT;
  for (size_t i = 0u; i < FLOWIE_ENDURANCE_WAIT_STEPS; ++i) {
    int rc = flowie_endpoint_core_snapshot(endpoint, &snapshot);
    if (rc != SALTS_OK) return rc;
    if (snapshot.connection.connections_current == expected) return SALTS_OK;
    sleep_ms(1u);
  }
  return SALTS_ETIMEDOUT;
}

static int flowie_endurance_wait_publisher_close(flowie_endpoint_core_t *endpoint,
                                                 flowie_endurance_client_t *subscriber) {
  /* The connection count drops before the publisher's session is persisted.
   * On this single-owner endpoint, PINGRESP orders the repository visit after close. */
  int rc = flowie_endurance_wait_connections(endpoint, 2u);
  return rc == SALTS_OK ? flowie_endurance_ping(subscriber) : rc;
}

static flowie_endpoint_core_t *
flowie_endurance_flow_with_limits(unsigned short port, size_t send_hwm_bytes,
                                   size_t max_inflight_per_session) {
  return flowie_endurance_flow_create(port, send_hwm_bytes, max_inflight_per_session, NULL);
}

static flowie_endpoint_core_t *flowie_endurance_flow(unsigned short port) {
  return flowie_endurance_flow_with_limits(port, FLOWIE_ENDURANCE_SEND_HWM_BYTES,
                                           FLOWIE_ENDURANCE_MAX_INFLIGHT_PER_SESSION);
}

static flowie_endurance_message_key_t
flowie_endurance_next_key(flowie_endurance_client_t *publisher, uint64_t root_seed,
                          uint64_t operation_id) {
  flowie_endurance_message_key_t key;
  key.operation_id = operation_id;
  key.producer_seed = flowie_endurance_client_seed(root_seed, publisher->profile->id);
  key.actor_id = publisher->profile->id;
  key.producer_sequence = publisher->next_sequence++;
  return key;
}

static int flowie_endurance_verify_no_delivery(void *ctx, const flowie_protocol_session_row_t *row) {
  if (row->subscription_count == 0u) return SALTS_OK;
  if (row->delivery_count || row->next_delivery_packet_id) return SALTS_EPROTO;
  ++*(size_t *)ctx;
  return SALTS_OK;
}

typedef struct flowie_endurance_revisions_s {
  uint64_t session[FLOWIE_ENDURANCE_MAX_SESSIONS];
  uint64_t revision[FLOWIE_ENDURANCE_MAX_SESSIONS];
  size_t count;
} flowie_endurance_revisions_t;

static int flowie_endurance_save_revision(void *ctx, const flowie_protocol_session_row_t *row) {
  flowie_endurance_revisions_t *before = ctx;
  if (!row->subscription_count) return SALTS_OK;
  if (before->count >= FLOWIE_ENDURANCE_MAX_SESSIONS) return SALTS_ENOSPC;
  before->session[before->count] = row->session_id;
  before->revision[before->count++] = row->revision;
  return SALTS_OK;
}

static int flowie_endurance_check_rollback(void *ctx, const flowie_protocol_session_row_t *row) {
  flowie_endurance_revisions_t *before = ctx;
  if (!row->subscription_count) return SALTS_OK;
  for (size_t i = 0; i < before->count; ++i) {
    if (row->session_id != before->session[i]) continue;
    if (row->revision != before->revision[i] || row->delivery_count || row->next_delivery_packet_id)
      return SALTS_EPROTO;
    --before->count;
    before->session[i] = before->session[before->count];
    before->revision[i] = before->revision[before->count];
    return SALTS_OK;
  }
  return SALTS_ENOENT;
}

typedef struct flowie_endurance_stop_probe_s {
  flowie_endpoint_core_t *endpoint;
  sync_thread_t worker;
  int started;
  int status;
} flowie_endurance_stop_probe_t;

static void flowie_endurance_stop_worker(void *ctx) {
  flowie_endurance_stop_probe_t *probe = ctx;
  flowie_endurance_final_snapshot_t final = {0};
  probe->status = flowie_endurance_stop_drained(probe->endpoint, 1u, &final);
}

/* Hold the single repository worker until the endpoint has taken the offline
 * PUBLISH and stop has entered CLOSING. Never join stop on the storage worker. */
static int flowie_endurance_stop_during_fanout(void *ctx, const flowie_protocol_session_row_t *row) {
  static const uint8_t wire[] = {0x32u, 11u, 0u, 5u, 'e', 'n', 'd', '/', 'm', 0u, 1u, 0u, 'x'};
  flowie_endurance_stop_probe_t *probe = ctx;
  flowie_endpoint_core_snapshot_t snapshot = FLOWIE_ENDPOINT_CORE_SNAPSHOT_INIT;
  flowie_protocol_origin_t origin = FLOWIE_PROTOCOL_ORIGIN_INIT;
  flowie_message_t message;
  int rc;
  if (probe->started || row->subscription_count != 1u || row->delivery_count) return SALTS_EPROTO;
  flowie_message_init(&message);
  message.type = FLOWIE_MQTT_PACKET_PUBLISH;
  message.payload.data = (char *)wire;
  message.payload.len = sizeof(wire);
  origin.protocol = FLOWIE_PROTOCOL_MQTT;
  origin.protocol_version = FLOWIE_MQTT_VERSION_5;
  origin.session_id = 123u;
  rc = flowie_message_set_protocol_origin(&message, &origin);
  if (rc == SALTS_OK) rc = flowie_endpoint_core_send_message(probe->endpoint, &message);
  flowie_message_cleanup(&message);
  if (rc != SALTS_OK) return rc;
  for (size_t i = 0u; i < FLOWIE_ENDURANCE_WAIT_STEPS; ++i) {
    rc = flowie_endpoint_core_snapshot(probe->endpoint, &snapshot);
    if (rc != SALTS_OK) return rc;
    if (!probe->started && !snapshot.queued_replies) {
      rc = sync_thread_create(&probe->worker, flowie_endurance_stop_worker, probe);
      if (rc != SALTS_OK) return rc;
      probe->started = 1;
    }
    if (probe->started && snapshot.connection.state == FLOWIE_CONNECTION_CLOSING) return SALTS_OK;
    sleep_ms(1u);
  }
  return SALTS_ETIMEDOUT;
}

spec("Flowie MQTT persistent-instance endurance") {
  it("keeps client profiles protocol-valid and identity-unique") {
    check_equal(FLOWIE_ENDURANCE_PROFILE_COUNT, 4u);
    for (size_t i = 0u; i < FLOWIE_ENDURANCE_PROFILE_COUNT; ++i) {
      check_not_null(FLOWIE_ENDURANCE_PROFILES[i].name);
      check_not_null(FLOWIE_ENDURANCE_PROFILES[i].client_id);
      check_true(FLOWIE_ENDURANCE_PROFILES[i].version == FLOWIE_MQTT_VERSION_3_1_1 ||
                 FLOWIE_ENDURANCE_PROFILES[i].version == FLOWIE_MQTT_VERSION_5);
      check_true(FLOWIE_ENDURANCE_PROFILES[i].read_policy == FLOWIE_ENDURANCE_READ_NORMAL ||
                 FLOWIE_ENDURANCE_PROFILES[i].read_policy == FLOWIE_ENDURANCE_READ_PAUSED);
      if (FLOWIE_ENDURANCE_PROFILES[i].version != FLOWIE_MQTT_VERSION_5)
        check_equal(FLOWIE_ENDURANCE_PROFILES[i].session_expiry_seconds, 0u);
      for (size_t j = i + 1u; j < FLOWIE_ENDURANCE_PROFILE_COUNT; ++j) {
        check_not_equal(FLOWIE_ENDURANCE_PROFILES[i].id, FLOWIE_ENDURANCE_PROFILES[j].id);
        check_not_equal(FLOWIE_ENDURANCE_PROFILES[i].client_id,
                     FLOWIE_ENDURANCE_PROFILES[j].client_id);
      }
    }
  }

  it("rejects illegal client-state transitions") {
    flowie_endurance_client_t client = {&FLOWIE_ENDURANCE_PROFILES[3], FLOWIE_TEST_INVALID_CNET_CLIENT,
                                        FLOWIE_ENDURANCE_STATE_ABSENT, 0u};
    check_equal(flowie_endurance_transition(&client, FLOWIE_ENDURANCE_STATE_SUBSCRIBED),
                 SALTS_EPROTO);
    check_equal(client.state, FLOWIE_ENDURANCE_STATE_ABSENT);
    check_equal(flowie_endurance_transition(&client, FLOWIE_ENDURANCE_STATE_CONNECTING), SALTS_OK);
    check_equal(flowie_endurance_transition(&client, FLOWIE_ENDURANCE_STATE_ONLINE), SALTS_OK);
    check_equal(flowie_endurance_transition(&client, FLOWIE_ENDURANCE_STATE_SUBSCRIBED), SALTS_OK);
    check_equal(flowie_endurance_transition(&client, FLOWIE_ENDURANCE_STATE_OFFLINE_PERSISTENT),
                 SALTS_OK);
    check_equal(flowie_endurance_transition(&client, FLOWIE_ENDURANCE_STATE_CONNECTING), SALTS_OK);
    check_equal(flowie_endurance_transition(&client, FLOWIE_ENDURANCE_STATE_RESUMED), SALTS_OK);
  }

  it("bounds replay history while preserving the newest operation metadata") {
    flowie_endurance_history_t history = {0};
    flowie_endurance_operation_t operation = {0};
    const size_t appended = FLOWIE_ENDURANCE_HISTORY_CAPACITY + 3u;
    for (size_t i = 0u; i < appended; ++i) {
      operation.operation_id = (uint64_t)i;
      operation.actor_id = 2u;
      operation.payload_size = FLOWIE_ENDURANCE_PAYLOAD_SIZE;
      flowie_endurance_history_append(&history, &operation);
    }
    check_equal(history.count, FLOWIE_ENDURANCE_HISTORY_CAPACITY);
    check_not_null(flowie_endurance_history_oldest(&history));
    check_equal((unsigned int)flowie_endurance_history_oldest(&history)->operation_id, 3u);
    check_equal((unsigned int)history
                      .records[(history.next + FLOWIE_ENDURANCE_HISTORY_CAPACITY - 1u) %
                               FLOWIE_ENDURANCE_HISTORY_CAPACITY]
                      .operation_id,
                  (unsigned int)(appended - 1u));
  }

  it("ENDURANCE-001 preserves fan-out and persistent replay on one broker instance") {
    flowie_endurance_client_t clients[] = {
        {&FLOWIE_ENDURANCE_PROFILES[0], FLOWIE_TEST_INVALID_CNET_CLIENT, FLOWIE_ENDURANCE_STATE_ABSENT,
         0u},
        {&FLOWIE_ENDURANCE_PROFILES[1], FLOWIE_TEST_INVALID_CNET_CLIENT, FLOWIE_ENDURANCE_STATE_ABSENT,
         0u},
        {&FLOWIE_ENDURANCE_PROFILES[2], FLOWIE_TEST_INVALID_CNET_CLIENT, FLOWIE_ENDURANCE_STATE_ABSENT,
         0u},
        {&FLOWIE_ENDURANCE_PROFILES[3], FLOWIE_TEST_INVALID_CNET_CLIENT, FLOWIE_ENDURANCE_STATE_ABSENT,
         0u},
    };
    flowie_endurance_client_t resumed = {&FLOWIE_ENDURANCE_PROFILES[3], FLOWIE_TEST_INVALID_CNET_CLIENT,
                                         FLOWIE_ENDURANCE_STATE_OFFLINE_PERSISTENT, 0u};
    flowie_endurance_history_t history = {0};
    flowie_endurance_message_key_t offline[FLOWIE_ENDURANCE_OFFLINE_MESSAGES];
    flowie_endurance_final_snapshot_t final = {0};
    uint64_t root_seed = 0u;
    size_t message_count = 0u;
    uint64_t operation_id = 1u;
    unsigned short port = flowie_test_cnet_port();
    flowie_endpoint_core_t *flow = flowie_endurance_flow(port);
    uint64_t started_at = hrtime();

    check_equal(flowie_endurance_seed(&root_seed), SALTS_OK);
    check_equal(flowie_endurance_message_count(&message_count), SALTS_OK);
    info("seed=%llu configured_messages=%zu", (unsigned long long)root_seed, message_count);
    check_greater(port, 0);
    check_not_null(flow);
    check_equal(flowie_endpoint_core_start(flow), SALTS_OK);

    for (size_t i = 0u; i < FLOWIE_ENDURANCE_PROFILE_COUNT; ++i)
      check_equal(flowie_endurance_connect_at(&clients[i], port, 0u), SALTS_OK);
    check_equal(flowie_endurance_subscribe(&clients[2]), SALTS_OK);
    check_equal(flowie_endurance_subscribe(&clients[3]), SALTS_OK);
    check_equal(flowie_endurance_wait_connections(flow, 4u), SALTS_OK);

    for (size_t i = 0u; i < message_count; ++i) {
      flowie_endurance_client_t *publisher = &clients[i % 2u];
      flowie_endurance_message_key_t key =
          flowie_endurance_next_key(publisher, root_seed, operation_id++);
      flowie_endurance_operation_t operation = {
          key.operation_id,
          key.producer_seed,
          key.actor_id,
          key.producer_sequence,
          FLOWIE_ENDURANCE_SEGMENT_STEADY,
          publisher->state,
          publisher->state,
          FLOWIE_ENDURANCE_PAYLOAD_SIZE,
      };
      info("segment=steady operation=%llu actor=%u sequence=%u",
           (unsigned long long)key.operation_id, key.actor_id, key.producer_sequence);
      check_equal(flowie_endurance_publish(publisher, &key), SALTS_OK);
      check_equal(flowie_endurance_recv_publish(&clients[2], &key), SALTS_OK);
      check_equal(flowie_endurance_recv_publish(&clients[3], &key), SALTS_OK);
      flowie_endurance_history_append(&history, &operation);
    }

    flowie_test_cnet_close(clients[3].client);
    clients[3].client = FLOWIE_TEST_INVALID_CNET_CLIENT;
    check_equal(
        flowie_endurance_transition(&clients[3], FLOWIE_ENDURANCE_STATE_OFFLINE_PERSISTENT),
        SALTS_OK);
    check_equal(flowie_endurance_wait_connections(flow, 3u), SALTS_OK);

    for (size_t i = 0u; i < FLOWIE_ENDURANCE_OFFLINE_MESSAGES; ++i) {
      flowie_endurance_client_t *publisher = &clients[i % 2u];
      flowie_endurance_operation_t operation;
      offline[i] = flowie_endurance_next_key(publisher, root_seed, operation_id++);
      operation = (flowie_endurance_operation_t){
          offline[i].operation_id,
          offline[i].producer_seed,
          offline[i].actor_id,
          offline[i].producer_sequence,
          FLOWIE_ENDURANCE_SEGMENT_SESSION_CHURN,
          publisher->state,
          publisher->state,
          FLOWIE_ENDURANCE_PAYLOAD_SIZE,
      };
      info("segment=session-churn operation=%llu actor=%u sequence=%u",
           (unsigned long long)offline[i].operation_id, offline[i].actor_id,
           offline[i].producer_sequence);
      check_equal(flowie_endurance_publish(publisher, &offline[i]), SALTS_OK);
      check_equal(flowie_endurance_recv_publish(&clients[2], &offline[i]), SALTS_OK);
      flowie_endurance_history_append(&history, &operation);
    }

    check_equal(flowie_endurance_connect_at(&resumed, port, 1u), SALTS_OK);
    for (size_t i = 0u; i < FLOWIE_ENDURANCE_OFFLINE_MESSAGES; ++i) {
      info("segment=recovery operation=%llu actor=%u sequence=%u",
           (unsigned long long)offline[i].operation_id, offline[i].actor_id,
           offline[i].producer_sequence);
      check_equal(flowie_endurance_recv_publish(&resumed, &offline[i]), SALTS_OK);
    }
    check_equal(flowie_endurance_wait_connections(flow, 4u), SALTS_OK);

    check_equal(flowie_endurance_disconnect(&clients[0]), SALTS_OK);
    check_equal(flowie_endurance_disconnect(&clients[1]), SALTS_OK);
    check_equal(flowie_endurance_disconnect(&clients[2]), SALTS_OK);
    check_equal(flowie_endurance_disconnect(&resumed), SALTS_OK);
    check_equal(flowie_endurance_wait_connections(flow, 0u), SALTS_OK);

    check_equal(flowie_endurance_stop_drained(flow, 1u, &final), SALTS_OK);
    check_equal(history.count, message_count + FLOWIE_ENDURANCE_OFFLINE_MESSAGES >
                                         FLOWIE_ENDURANCE_HISTORY_CAPACITY
                                     ? FLOWIE_ENDURANCE_HISTORY_CAPACITY
                                     : message_count + FLOWIE_ENDURANCE_OFFLINE_MESSAGES);
    printf("ENDURANCE_RESULT id=MQTT-ENDURANCE-001 seed=%" PRIu64
           " clients=%zu publications=%zu deliveries=%zu duration_ns=%" PRIu64
           " history_capacity=%u history_count=%zu connections_final=%" PRIu64
           " inflight_final=%" PRIu64 " queue_final=%" PRIu64 " sessions_final=%" PRIu64
           " stop_ms=%" PRIu64 "\n",
           root_seed, (size_t)FLOWIE_ENDURANCE_PROFILE_COUNT,
           message_count + FLOWIE_ENDURANCE_OFFLINE_MESSAGES,
           message_count * 2u + FLOWIE_ENDURANCE_OFFLINE_MESSAGES * 2u, hrtime() - started_at,
           FLOWIE_ENDURANCE_HISTORY_CAPACITY, history.count,
           final.endpoint.connection.connections_current,
           final.endpoint.connection.in_flight_messages, final.endpoint.queued_replies,
           final.endpoint.sessions,
           final.stop_elapsed_ms);
    flowie_endpoint_core_destroy(flow);
  }

  it("ENDURANCE-002 preserves one persistent session through repeated client-ID takeover") {
    flowie_endurance_client_t publisher = {&FLOWIE_ENDURANCE_PROFILES[1],
                                           FLOWIE_TEST_INVALID_CNET_CLIENT,
                                           FLOWIE_ENDURANCE_STATE_ABSENT, 0u};
    flowie_endurance_client_t subscribers[] = {
        {&FLOWIE_ENDURANCE_PROFILES[3], FLOWIE_TEST_INVALID_CNET_CLIENT, FLOWIE_ENDURANCE_STATE_ABSENT,
         0u},
        {&FLOWIE_ENDURANCE_PROFILES[3], FLOWIE_TEST_INVALID_CNET_CLIENT, FLOWIE_ENDURANCE_STATE_ABSENT,
         0u},
    };
    flowie_endurance_history_t history = {0};
    flowie_endurance_final_snapshot_t final = {0};
    flowie_endurance_client_t *current = &subscribers[0];
    uint64_t root_seed = 0u;
    uint64_t operation_id = 1u;
    size_t takeover_count = 0u;
    unsigned short port = flowie_test_cnet_port();
    flowie_endpoint_core_t *flow = flowie_endurance_flow(port);
    uint64_t started_at = hrtime();

    check_equal(flowie_endurance_seed(&root_seed), SALTS_OK);
    check_equal(flowie_endurance_takeover_count(&takeover_count), SALTS_OK);
    info("seed=%llu configured_takeovers=%zu", (unsigned long long)root_seed, takeover_count);
    check_greater(port, 0);
    check_not_null(flow);
    check_equal(flowie_endpoint_core_start(flow), SALTS_OK);
    check_equal(flowie_endurance_connect_at(&publisher, port, 0u), SALTS_OK);
    check_equal(flowie_endurance_connect_at(current, port, 0u), SALTS_OK);
    check_equal(flowie_endurance_subscribe(current), SALTS_OK);
    check_equal(flowie_endurance_wait_connections(flow, 2u), SALTS_OK);

    for (size_t i = 0u; i < takeover_count; ++i) {
      flowie_endurance_client_t *replacement = &subscribers[(i + 1u) % 2u];
      flowie_endurance_message_key_t before =
          flowie_endurance_next_key(&publisher, root_seed, operation_id++);
      flowie_endurance_message_key_t after;
      flowie_endurance_operation_t operation = {
          before.operation_id,
          before.producer_seed,
          before.actor_id,
          before.producer_sequence,
          FLOWIE_ENDURANCE_SEGMENT_SESSION_CHURN,
          current->state,
          current->state,
          FLOWIE_ENDURANCE_PAYLOAD_SIZE,
      };

      check_equal(flowie_endurance_publish(&publisher, &before), SALTS_OK);
      check_equal(flowie_endurance_recv_publish(current, &before), SALTS_OK);
      /* Let the owner process PUBACK before the replacement CONNECT can race it.
       * ENDURANCE-020 separately checks takeover with an outstanding delivery. */
      check_equal(flowie_endurance_ping(current), SALTS_OK);
      flowie_endurance_history_append(&history, &operation);

      check_equal(flowie_endurance_connect_at(replacement, port, 1u), SALTS_OK);
      check_equal(flowie_endurance_expect_takeover(current), SALTS_OK);
      current = replacement;

      after = flowie_endurance_next_key(&publisher, root_seed, operation_id++);
      operation = (flowie_endurance_operation_t){
          after.operation_id,
          after.producer_seed,
          after.actor_id,
          after.producer_sequence,
          FLOWIE_ENDURANCE_SEGMENT_RECOVERY,
          current->state,
          current->state,
          FLOWIE_ENDURANCE_PAYLOAD_SIZE,
      };
      check_equal(flowie_endurance_publish(&publisher, &after), SALTS_OK);
      check_equal(flowie_endurance_recv_publish(current, &after), SALTS_OK);
      flowie_endurance_history_append(&history, &operation);
    }

    check_equal(flowie_endurance_wait_connections(flow, 2u), SALTS_OK);
    check_equal(flowie_endurance_disconnect(&publisher), SALTS_OK);
    check_equal(flowie_endurance_disconnect(current), SALTS_OK);
    check_equal(flowie_endurance_wait_connections(flow, 0u), SALTS_OK);
    check_equal(flowie_endurance_stop_drained(flow, 1u, &final), SALTS_OK);
    check_equal(history.count, takeover_count * 2u > FLOWIE_ENDURANCE_HISTORY_CAPACITY
                                     ? FLOWIE_ENDURANCE_HISTORY_CAPACITY
                                     : takeover_count * 2u);
    printf("ENDURANCE_RESULT id=MQTT-ENDURANCE-002 seed=%" PRIu64
           " clients=3 takeovers=%zu publications=%zu deliveries=%zu duration_ns=%" PRIu64
           " history_capacity=%u history_count=%zu connections_final=%" PRIu64
           " inflight_final=%" PRIu64 " queue_final=%" PRIu64 " sessions_final=%" PRIu64
           " stop_ms=%" PRIu64 "\n",
           root_seed, takeover_count, takeover_count * 2u, takeover_count * 2u,
           hrtime() - started_at, FLOWIE_ENDURANCE_HISTORY_CAPACITY, history.count,
           final.endpoint.connection.connections_current,
           final.endpoint.connection.in_flight_messages, final.endpoint.queued_replies,
           final.endpoint.sessions, final.stop_elapsed_ms);
    flowie_endpoint_core_destroy(flow);
  }

  it("ENDURANCE-003 isolates an inflight-stalled subscriber while a healthy peer advances") {
    static const flowie_endurance_client_profile_t slow_profile = {
        5u,
        "MQTT 5 inflight-stalled persistent subscriber",
        "end-sub-v5-slow",
        FLOWIE_MQTT_VERSION_5,
        FLOWIE_ENDURANCE_ROLE_SUBSCRIBER,
        0u,
        FLOWIE_ENDURANCE_SESSION_EXPIRY_SECONDS,
        1u,
        FLOWIE_ENDURANCE_READ_PAUSED,
    };
    flowie_endurance_client_t publisher = {&FLOWIE_ENDURANCE_PROFILES[1],
                                           FLOWIE_TEST_INVALID_CNET_CLIENT,
                                           FLOWIE_ENDURANCE_STATE_ABSENT, 0u};
    flowie_endurance_client_t slow = {&slow_profile, FLOWIE_TEST_INVALID_CNET_CLIENT,
                                      FLOWIE_ENDURANCE_STATE_ABSENT, 0u};
    flowie_endurance_client_t healthy = {&FLOWIE_ENDURANCE_PROFILES[2], FLOWIE_TEST_INVALID_CNET_CLIENT,
                                         FLOWIE_ENDURANCE_STATE_ABSENT, 0u};
    flowie_endurance_final_snapshot_t final = {0};
    uint64_t root_seed = 0u;
    uint64_t operation_id = 1u;
    unsigned short port = flowie_test_cnet_port();
    flowie_endpoint_core_t *flow =
        flowie_endurance_flow_with_limits(port, FLOWIE_ENDURANCE_SEND_HWM_BYTES, 1u);
    uint64_t started_at = hrtime();
    flowie_endurance_message_key_t unsettled;
    flowie_endurance_message_key_t isolation_trigger;

    check_equal(flowie_endurance_seed(&root_seed), SALTS_OK);
    check_greater(port, 0);
    check_not_null(flow);
    check_equal(flowie_endpoint_core_start(flow), SALTS_OK);
    check_equal(flowie_endurance_connect_at(&publisher, port, 0u), SALTS_OK);
    check_equal(flowie_endurance_connect_at(&slow, port, 0u), SALTS_OK);
    check_equal(flowie_endurance_connect_at(&healthy, port, 0u), SALTS_OK);
    check_equal(flowie_endurance_subscribe(&slow), SALTS_OK);
    check_equal(flowie_endurance_subscribe(&healthy), SALTS_OK);
    check_equal(flowie_endurance_wait_connections(flow, 3u), SALTS_OK);

    unsettled = flowie_endurance_next_key(&publisher, root_seed, operation_id++);
    check_equal(flowie_endurance_publish(&publisher, &unsettled), SALTS_OK);
    check_equal(flowie_endurance_recv_publish_unsettled(&slow, &unsettled), SALTS_OK);
    check_equal(flowie_endurance_recv_publish(&healthy, &unsettled), SALTS_OK);

    isolation_trigger = flowie_endurance_next_key(&publisher, root_seed, operation_id++);
    check_equal(flowie_endurance_publish(&publisher, &isolation_trigger), SALTS_OK);
    check_equal(flowie_endurance_recv_publish(&healthy, &isolation_trigger), SALTS_OK);
    check_equal(flowie_endurance_wait_connections(flow, 2u), SALTS_OK);
    flowie_test_cnet_close(slow.client);
    slow.client = FLOWIE_TEST_INVALID_CNET_CLIENT;
    check_equal(flowie_endurance_transition(&slow, FLOWIE_ENDURANCE_STATE_OFFLINE_PERSISTENT),
                 SALTS_OK);

    for (size_t i = 0u; i < FLOWIE_ENDURANCE_HEALTHY_AFTER_ISOLATION; ++i) {
      flowie_endurance_message_key_t key =
          flowie_endurance_next_key(&publisher, root_seed, operation_id++);
      check_equal(flowie_endurance_publish(&publisher, &key), SALTS_OK);
      check_equal(flowie_endurance_recv_publish(&healthy, &key), SALTS_OK);
    }

    check_equal(flowie_endurance_disconnect(&publisher), SALTS_OK);
    check_equal(flowie_endurance_disconnect(&healthy), SALTS_OK);
    check_equal(flowie_endurance_wait_connections(flow, 0u), SALTS_OK);
    check_equal(flowie_endurance_stop_drained(flow, 1u, &final), SALTS_OK);
    printf("ENDURANCE_RESULT id=MQTT-ENDURANCE-003 seed=%" PRIu64
           " clients=3 isolated=1 publications=%u healthy_deliveries=%u duration_ns=%" PRIu64
           " connections_final=%" PRIu64 " inflight_final=%" PRIu64 " queue_final=%" PRIu64
           " sessions_final=%" PRIu64 " stop_ms=%" PRIu64 "\n",
           root_seed, FLOWIE_ENDURANCE_HEALTHY_AFTER_ISOLATION + 2u,
           FLOWIE_ENDURANCE_HEALTHY_AFTER_ISOLATION + 2u, hrtime() - started_at,
           final.endpoint.connection.connections_current,
           final.endpoint.connection.in_flight_messages, final.endpoint.queued_replies,
           final.endpoint.sessions, final.stop_elapsed_ms);
    flowie_endpoint_core_destroy(flow);
  }

  it("ENDURANCE-004 resumes both broker-owned QoS 2 acknowledgement stages") {
    static const flowie_endurance_client_profile_t subscriber_profile = {
        6u,
        "MQTT 5 persistent QoS 2 subscriber",
        "end-sub-v5-qos2",
        FLOWIE_MQTT_VERSION_5,
        FLOWIE_ENDURANCE_ROLE_SUBSCRIBER,
        0u,
        FLOWIE_ENDURANCE_SESSION_EXPIRY_SECONDS,
        8u,
        FLOWIE_ENDURANCE_READ_NORMAL,
    };
    flowie_endurance_client_t publisher = {&FLOWIE_ENDURANCE_PROFILES[1],
                                           FLOWIE_TEST_INVALID_CNET_CLIENT,
                                           FLOWIE_ENDURANCE_STATE_ABSENT, 0u};
    flowie_endurance_client_t subscriber = {&subscriber_profile, FLOWIE_TEST_INVALID_CNET_CLIENT,
                                            FLOWIE_ENDURANCE_STATE_ABSENT, 0u};
    flowie_endurance_final_snapshot_t final = {0};
    flowie_endurance_control_t control = {0};
    flowie_endurance_message_key_t key;
    uint16_t delivery_packet_id = 0u;
    uint16_t replay_packet_id = 0u;
    uint64_t root_seed = 0u;
    unsigned short port = flowie_test_cnet_port();
    flowie_endpoint_core_t *flow = flowie_endurance_flow(port);
    uint64_t started_at = hrtime();

    check_equal(flowie_endurance_seed(&root_seed), SALTS_OK);
    check_greater(port, 0);
    check_not_null(flow);
    check_equal(flowie_endpoint_core_start(flow), SALTS_OK);
    check_equal(flowie_endurance_connect_at(&publisher, port, 0u), SALTS_OK);
    check_equal(flowie_endurance_connect_at(&subscriber, port, 0u), SALTS_OK);
    check_equal(flowie_endurance_subscribe_qos(&subscriber, 2u), SALTS_OK);
    check_equal(flowie_endurance_wait_connections(flow, 2u), SALTS_OK);

    key = flowie_endurance_next_key(&publisher, root_seed, 1u);
    check_equal(flowie_endurance_publish_qos(&publisher, &key, 2u), SALTS_OK);
    check_equal(
        flowie_endurance_recv_publish_stage(&subscriber, &key, 2u, 0u, &delivery_packet_id),
        SALTS_OK);
    check_not_equal(delivery_packet_id, 0u);

    flowie_test_cnet_close(subscriber.client);
    subscriber.client = FLOWIE_TEST_INVALID_CNET_CLIENT;
    check_equal(
        flowie_endurance_transition(&subscriber, FLOWIE_ENDURANCE_STATE_OFFLINE_PERSISTENT),
        SALTS_OK);
    check_equal(flowie_endurance_wait_connections(flow, 1u), SALTS_OK);
    check_equal(flowie_endurance_connect_at(&subscriber, port, 1u), SALTS_OK);
    check_equal(flowie_endurance_recv_publish_stage(&subscriber, &key, 2u, 1u, &replay_packet_id),
                 SALTS_OK);
    check_equal(replay_packet_id, delivery_packet_id);
    check_equal(flowie_endurance_send_control(subscriber.client, subscriber.profile->version,
                                               FLOWIE_MQTT_PACKET_PUBREC, replay_packet_id),
                 SALTS_OK);
    check_equal(
        flowie_endurance_recv_control(subscriber.client, subscriber.profile->version, &control),
        SALTS_OK);
    check_equal(control.type, FLOWIE_MQTT_PACKET_PUBREL);
    check_equal(control.packet_id, delivery_packet_id);

    flowie_test_cnet_close(subscriber.client);
    subscriber.client = FLOWIE_TEST_INVALID_CNET_CLIENT;
    check_equal(
        flowie_endurance_transition(&subscriber, FLOWIE_ENDURANCE_STATE_OFFLINE_PERSISTENT),
        SALTS_OK);
    check_equal(flowie_endurance_wait_connections(flow, 1u), SALTS_OK);
    check_equal(flowie_endurance_connect_at(&subscriber, port, 1u), SALTS_OK);
    check_equal(
        flowie_endurance_recv_control(subscriber.client, subscriber.profile->version, &control),
        SALTS_OK);
    check_equal(control.type, FLOWIE_MQTT_PACKET_PUBREL);
    check_equal(control.packet_id, delivery_packet_id);
    check_equal(flowie_endurance_send_control(subscriber.client, subscriber.profile->version,
                                               FLOWIE_MQTT_PACKET_PUBREC, delivery_packet_id),
                 SALTS_OK);
    check_equal(
        flowie_endurance_recv_control(subscriber.client, subscriber.profile->version, &control),
        SALTS_OK);
    check_equal(control.type, FLOWIE_MQTT_PACKET_PUBREL);
    check_equal(control.packet_id, delivery_packet_id);
    check_equal(flowie_endurance_send_control(subscriber.client, subscriber.profile->version,
                                               FLOWIE_MQTT_PACKET_PUBCOMP, delivery_packet_id),
                 SALTS_OK);
    check_false(flowie_test_cnet_readable(subscriber.client, 50u));

    check_equal(flowie_endurance_disconnect(&publisher), SALTS_OK);
    check_equal(flowie_endurance_disconnect(&subscriber), SALTS_OK);
    check_equal(flowie_endurance_wait_connections(flow, 0u), SALTS_OK);
    check_equal(flowie_endurance_stop_drained(flow, 1u, &final), SALTS_OK);
    printf("ENDURANCE_RESULT id=MQTT-ENDURANCE-004 seed=%" PRIu64
           " clients=2 qos=2 reconnects=2 publications=1 deliveries=2 duration_ns=%" PRIu64
           " connections_final=%" PRIu64 " inflight_final=%" PRIu64 " queue_final=%" PRIu64
           " sessions_final=%" PRIu64 " stop_ms=%" PRIu64 "\n",
           root_seed, hrtime() - started_at, final.endpoint.connection.connections_current,
           final.endpoint.connection.in_flight_messages, final.endpoint.queued_replies,
           final.endpoint.sessions,
           final.stop_elapsed_ms);
    flowie_endpoint_core_destroy(flow);
  }

  it("ENDURANCE-005 resolves delayed Will reconnect and session-expiry ordering") {
    static const flowie_endurance_client_profile_t delayed_profile = {
        7u,
        "MQTT 5 delayed Will publisher",
        "end-pub-v5-will-delay",
        FLOWIE_MQTT_VERSION_5,
        FLOWIE_ENDURANCE_ROLE_PUBLISHER,
        0u,
        FLOWIE_ENDURANCE_SESSION_EXPIRY_SECONDS,
        0u,
        FLOWIE_ENDURANCE_READ_NORMAL,
    };
    static const flowie_endurance_client_profile_t expiry_profile = {
        8u,
        "MQTT 5 expiry-forced Will publisher",
        "end-pub-v5-will-expiry",
        FLOWIE_MQTT_VERSION_5,
        FLOWIE_ENDURANCE_ROLE_PUBLISHER,
        1u,
        0u,
        0u,
        FLOWIE_ENDURANCE_READ_NORMAL,
    };
    flowie_endurance_client_t subscriber = {&FLOWIE_ENDURANCE_PROFILES[2],
                                            FLOWIE_TEST_INVALID_CNET_CLIENT,
                                            FLOWIE_ENDURANCE_STATE_ABSENT, 0u};
    flowie_endurance_client_t delayed = {&delayed_profile, FLOWIE_TEST_INVALID_CNET_CLIENT,
                                         FLOWIE_ENDURANCE_STATE_ABSENT, 0u};
    flowie_endurance_client_t expiry = {&expiry_profile, FLOWIE_TEST_INVALID_CNET_CLIENT,
                                        FLOWIE_ENDURANCE_STATE_ABSENT, 0u};
    flowie_endurance_final_snapshot_t final = {0};
    flowie_endurance_message_key_t canceled_key;
    flowie_endurance_message_key_t expiry_key;
    uint8_t canceled_payload[FLOWIE_ENDURANCE_PAYLOAD_SIZE];
    uint8_t expiry_payload[FLOWIE_ENDURANCE_PAYLOAD_SIZE];
    flowie_endurance_will_t canceled_will;
    flowie_endurance_will_t expiry_will;
    uint64_t root_seed = 0u;
    unsigned short port = flowie_test_cnet_port();
    flowie_endpoint_core_t *flow = flowie_endurance_flow(port);
    uint64_t started_at = hrtime();

    check_equal(flowie_endurance_seed(&root_seed), SALTS_OK);
    canceled_key = flowie_endurance_next_key(&delayed, root_seed, 1u);
    expiry_key = flowie_endurance_next_key(&expiry, root_seed, 2u);
    flowie_endurance_payload_build(&canceled_key, canceled_payload);
    flowie_endurance_payload_build(&expiry_key, expiry_payload);
    canceled_will = (flowie_endurance_will_t){
        (const uint8_t *)FLOWIE_ENDURANCE_TOPIC,
        sizeof(FLOWIE_ENDURANCE_TOPIC) - 1u,
        canceled_payload,
        sizeof(canceled_payload),
        FLOWIE_ENDURANCE_WILL_DELAY_SECONDS,
        1u,
    };
    expiry_will = (flowie_endurance_will_t){
        (const uint8_t *)FLOWIE_ENDURANCE_TOPIC,
        sizeof(FLOWIE_ENDURANCE_TOPIC) - 1u,
        expiry_payload,
        sizeof(expiry_payload),
        FLOWIE_ENDURANCE_WILL_EXPIRY_DELAY_SECONDS,
        1u,
    };

    check_greater(port, 0);
    check_not_null(flow);
    check_equal(flowie_endpoint_core_start(flow), SALTS_OK);
    check_equal(flowie_endurance_connect_at(&subscriber, port, 0u), SALTS_OK);
    check_equal(flowie_endurance_subscribe(&subscriber), SALTS_OK);

    check_equal(flowie_endurance_connect_with_will(&delayed, port, 0u, &canceled_will), SALTS_OK);
    flowie_test_cnet_close(delayed.client);
    delayed.client = FLOWIE_TEST_INVALID_CNET_CLIENT;
    check_equal(flowie_endurance_transition(&delayed, FLOWIE_ENDURANCE_STATE_OFFLINE_PERSISTENT),
                 SALTS_OK);
    check_equal(flowie_endurance_wait_connections(flow, 1u), SALTS_OK);
    check_equal(flowie_endurance_connect_at(&delayed, port, 1u), SALTS_OK);
    sleep_ms(FLOWIE_ENDURANCE_WILL_OBSERVATION_MS);
    check_false(flowie_test_cnet_readable(subscriber.client, 50u));
    check_equal(flowie_endurance_disconnect(&delayed), SALTS_OK);

    check_equal(flowie_endurance_connect_with_will(&expiry, port, 0u, &expiry_will), SALTS_OK);
    flowie_test_cnet_close(expiry.client);
    expiry.client = FLOWIE_TEST_INVALID_CNET_CLIENT;
    check_equal(flowie_endurance_transition(&expiry, FLOWIE_ENDURANCE_STATE_REMOVED), SALTS_OK);
    check_equal(flowie_endurance_wait_connections(flow, 1u), SALTS_OK);
    check_equal(flowie_endurance_recv_publish(&subscriber, &expiry_key), SALTS_OK);
    check_false(flowie_test_cnet_readable(subscriber.client, 50u));

    check_equal(flowie_endurance_disconnect(&subscriber), SALTS_OK);
    check_equal(flowie_endurance_wait_connections(flow, 0u), SALTS_OK);
    check_equal(flowie_endurance_stop_drained(flow, 1u, &final), SALTS_OK);
    printf("ENDURANCE_RESULT id=MQTT-ENDURANCE-005 seed=%" PRIu64
           " clients=3 canceled_wills=1 expiry_forced_wills=1 duration_ns=%" PRIu64
           " connections_final=%" PRIu64 " inflight_final=%" PRIu64 " queue_final=%" PRIu64
           " sessions_final=%" PRIu64 " stop_ms=%" PRIu64 "\n",
           root_seed, hrtime() - started_at, final.endpoint.connection.connections_current,
           final.endpoint.connection.in_flight_messages, final.endpoint.queued_replies,
           final.endpoint.sessions,
           final.stop_elapsed_ms);
    flowie_endpoint_core_destroy(flow);
  }

  it("ENDURANCE-006 preserves routing truth through subscription churn") {
    static const char topic_a[] = "endurance/routes/a/temp";
    static const char topic_b[] = "endurance/routes/b/temp";
    static const char exact_filter[] = "endurance/routes/a/temp";
    static const char plus_filter[] = "endurance/routes/+/temp";
    static const char hash_filter[] = "endurance/routes/#";
    static const char shared_filter[] = "$share/endurance/endurance/routes/+/temp";
    static const flowie_endurance_client_profile_t exact_profile = {
        9u,
        "MQTT 5 exact subscriber",
        "end-route-exact",
        FLOWIE_MQTT_VERSION_5,
        FLOWIE_ENDURANCE_ROLE_SUBSCRIBER,
        1u,
        0u,
        8u,
        FLOWIE_ENDURANCE_READ_NORMAL};
    static const flowie_endurance_client_profile_t plus_profile = {10u,
                                                                   "MQTT 5 plus subscriber",
                                                                   "end-route-plus",
                                                                   FLOWIE_MQTT_VERSION_5,
                                                                   FLOWIE_ENDURANCE_ROLE_SUBSCRIBER,
                                                                   1u,
                                                                   0u,
                                                                   8u,
                                                                   FLOWIE_ENDURANCE_READ_NORMAL};
    static const flowie_endurance_client_profile_t hash_profile = {11u,
                                                                   "MQTT 5 hash subscriber",
                                                                   "end-route-hash",
                                                                   FLOWIE_MQTT_VERSION_5,
                                                                   FLOWIE_ENDURANCE_ROLE_SUBSCRIBER,
                                                                   1u,
                                                                   0u,
                                                                   8u,
                                                                   FLOWIE_ENDURANCE_READ_NORMAL};
    static const flowie_endurance_client_profile_t shared_a_profile = {
        12u,
        "MQTT 5 shared subscriber A",
        "end-route-share-a",
        FLOWIE_MQTT_VERSION_5,
        FLOWIE_ENDURANCE_ROLE_SUBSCRIBER,
        1u,
        0u,
        8u,
        FLOWIE_ENDURANCE_READ_NORMAL};
    static const flowie_endurance_client_profile_t shared_b_profile = {
        13u,
        "MQTT 5 shared subscriber B",
        "end-route-share-b",
        FLOWIE_MQTT_VERSION_5,
        FLOWIE_ENDURANCE_ROLE_SUBSCRIBER,
        1u,
        0u,
        8u,
        FLOWIE_ENDURANCE_READ_NORMAL};
    flowie_endurance_client_t publisher = {&FLOWIE_ENDURANCE_PROFILES[1],
                                           FLOWIE_TEST_INVALID_CNET_CLIENT,
                                           FLOWIE_ENDURANCE_STATE_ABSENT, 0u};
    flowie_endurance_client_t exact = {&exact_profile, FLOWIE_TEST_INVALID_CNET_CLIENT,
                                       FLOWIE_ENDURANCE_STATE_ABSENT, 0u};
    flowie_endurance_client_t plus = {&plus_profile, FLOWIE_TEST_INVALID_CNET_CLIENT,
                                      FLOWIE_ENDURANCE_STATE_ABSENT, 0u};
    flowie_endurance_client_t hash = {&hash_profile, FLOWIE_TEST_INVALID_CNET_CLIENT,
                                      FLOWIE_ENDURANCE_STATE_ABSENT, 0u};
    flowie_endurance_client_t shared_a = {&shared_a_profile, FLOWIE_TEST_INVALID_CNET_CLIENT,
                                          FLOWIE_ENDURANCE_STATE_ABSENT, 0u};
    flowie_endurance_client_t shared_b = {&shared_b_profile, FLOWIE_TEST_INVALID_CNET_CLIENT,
                                          FLOWIE_ENDURANCE_STATE_ABSENT, 0u};
    flowie_endurance_final_snapshot_t final = {0};
    uint64_t root_seed = 0u;
    size_t exact_deliveries = 0u;
    size_t plus_deliveries = 0u;
    size_t hash_deliveries = 0u;
    size_t shared_deliveries[2] = {0u, 0u};
    int exact_active = 1;
    unsigned short port = flowie_test_cnet_port();
    flowie_endpoint_core_t *flow = flowie_endurance_flow(port);
    uint64_t started_at = hrtime();

    check_equal(flowie_endurance_seed(&root_seed), SALTS_OK);
    check_greater(port, 0);
    check_not_null(flow);
    check_equal(flowie_endpoint_core_start(flow), SALTS_OK);
    check_equal(flowie_endurance_connect_at(&publisher, port, 0u), SALTS_OK);
    check_equal(flowie_endurance_connect_at(&exact, port, 0u), SALTS_OK);
    check_equal(flowie_endurance_connect_at(&plus, port, 0u), SALTS_OK);
    check_equal(flowie_endurance_connect_at(&hash, port, 0u), SALTS_OK);
    check_equal(flowie_endurance_connect_at(&shared_a, port, 0u), SALTS_OK);
    check_equal(flowie_endurance_connect_at(&shared_b, port, 0u), SALTS_OK);
    check_equal(flowie_endurance_subscribe_filter_qos(&exact, exact_filter, 1u), SALTS_OK);
    check_equal(flowie_endurance_subscribe_filter_qos(&plus, plus_filter, 1u), SALTS_OK);
    check_equal(flowie_endurance_subscribe_filter_qos(&hash, hash_filter, 1u), SALTS_OK);
    check_equal(flowie_endurance_subscribe_filter_qos(&shared_a, shared_filter, 1u), SALTS_OK);
    check_equal(flowie_endurance_subscribe_filter_qos(&shared_b, shared_filter, 1u), SALTS_OK);
    check_equal(flowie_endurance_wait_connections(flow, 6u), SALTS_OK);

    for (size_t round = 0u; round < FLOWIE_ENDURANCE_ROUTING_ROUNDS; ++round) {
      const char *topic = (round & 1u) == 0u ? topic_a : topic_b;
      flowie_endurance_message_key_t key;
      size_t shared_winner = 0u;
      int exact_expected;
      if (round == 4u || round == 12u) {
        check_equal(flowie_endurance_unsubscribe_filter(&exact, exact_filter), SALTS_OK);
        exact_active = 0;
      } else if (round == 8u) {
        check_equal(flowie_endurance_subscribe_filter_qos(&exact, exact_filter, 1u), SALTS_OK);
        exact_active = 1;
      }
      key = flowie_endurance_next_key(&publisher, root_seed, round + 1u);
      exact_expected = exact_active && (round & 1u) == 0u;
      check_equal(flowie_endurance_publish_qos_on_topic(&publisher, &key, topic, 1u), SALTS_OK);
      if (exact_expected) {
        check_equal(flowie_endurance_recv_publish_on_topic(&exact, &key, topic), SALTS_OK);
        ++exact_deliveries;
      }
      check_equal(flowie_endurance_recv_publish_on_topic(&plus, &key, topic), SALTS_OK);
      ++plus_deliveries;
      check_equal(flowie_endurance_recv_publish_on_topic(&hash, &key, topic), SALTS_OK);
      ++hash_deliveries;
      check_equal(
          flowie_endurance_recv_shared_publish(&shared_a, &shared_b, &key, topic, &shared_winner),
          SALTS_OK);
      ++shared_deliveries[shared_winner];
      if (!exact_expected) check_false(flowie_test_cnet_readable(exact.client, 20u));
    }

    check_equal(exact_deliveries, 4u);
    check_equal(plus_deliveries, FLOWIE_ENDURANCE_ROUTING_ROUNDS);
    check_equal(hash_deliveries, FLOWIE_ENDURANCE_ROUTING_ROUNDS);
    check_equal(shared_deliveries[0] + shared_deliveries[1], FLOWIE_ENDURANCE_ROUTING_ROUNDS);
    check_equal(flowie_endurance_disconnect(&shared_b), SALTS_OK);
    check_equal(flowie_endurance_disconnect(&shared_a), SALTS_OK);
    check_equal(flowie_endurance_disconnect(&hash), SALTS_OK);
    check_equal(flowie_endurance_disconnect(&plus), SALTS_OK);
    check_equal(flowie_endurance_disconnect(&exact), SALTS_OK);
    check_equal(flowie_endurance_disconnect(&publisher), SALTS_OK);
    check_equal(flowie_endurance_wait_connections(flow, 0u), SALTS_OK);
    check_equal(flowie_endurance_stop_drained(flow, 0u, &final), SALTS_OK);
    printf("ENDURANCE_RESULT id=MQTT-ENDURANCE-006 seed=%" PRIu64
           " rounds=%u exact=%zu plus=%zu hash=%zu shared_a=%zu shared_b=%zu"
           " duration_ns=%" PRIu64 " connections_final=%" PRIu64 " inflight_final=%" PRIu64
           " queue_final=%" PRIu64 " sessions_final=%" PRIu64 " stop_ms=%" PRIu64 "\n",
           root_seed, FLOWIE_ENDURANCE_ROUTING_ROUNDS, exact_deliveries, plus_deliveries,
           hash_deliveries, shared_deliveries[0], shared_deliveries[1], hrtime() - started_at,
           final.endpoint.connection.connections_current,
           final.endpoint.connection.in_flight_messages, final.endpoint.queued_replies,
           final.endpoint.sessions, final.stop_elapsed_ms);
    flowie_endpoint_core_destroy(flow);
  }

  it("ENDURANCE-007 converges compound admitted state during shutdown") {
    static const char qos2_topic[] = "endurance/shutdown/qos2";
    static const char offline_topic[] = "endurance/shutdown/offline";
    static const char slow_topic[] = "endurance/shutdown/slow";
    static const char will_topic[] = "endurance/shutdown/will";
    static const flowie_endurance_client_profile_t qos2_profile = {
        20u,
        "MQTT 5 shutdown QoS 2 subscriber",
        "end-stop-qos2",
        FLOWIE_MQTT_VERSION_5,
        FLOWIE_ENDURANCE_ROLE_SUBSCRIBER,
        0u,
        FLOWIE_ENDURANCE_SESSION_EXPIRY_SECONDS,
        8u,
        FLOWIE_ENDURANCE_READ_NORMAL};
    static const flowie_endurance_client_profile_t offline_profile = {
        21u,
        "MQTT 5 shutdown offline subscriber",
        "end-stop-offline",
        FLOWIE_MQTT_VERSION_5,
        FLOWIE_ENDURANCE_ROLE_SUBSCRIBER,
        0u,
        FLOWIE_ENDURANCE_SESSION_EXPIRY_SECONDS,
        8u,
        FLOWIE_ENDURANCE_READ_NORMAL};
    static const flowie_endurance_client_profile_t slow_profile = {
        22u,
        "MQTT 5 shutdown inflight subscriber",
        "end-stop-slow",
        FLOWIE_MQTT_VERSION_5,
        FLOWIE_ENDURANCE_ROLE_SUBSCRIBER,
        0u,
        FLOWIE_ENDURANCE_SESSION_EXPIRY_SECONDS,
        1u,
        FLOWIE_ENDURANCE_READ_PAUSED};
    static const flowie_endurance_client_profile_t will_profile = {
        23u,
        "MQTT 5 shutdown delayed Will publisher",
        "end-stop-will",
        FLOWIE_MQTT_VERSION_5,
        FLOWIE_ENDURANCE_ROLE_PUBLISHER,
        0u,
        FLOWIE_ENDURANCE_SESSION_EXPIRY_SECONDS,
        8u,
        FLOWIE_ENDURANCE_READ_NORMAL};
    flowie_endurance_client_t publisher = {&FLOWIE_ENDURANCE_PROFILES[1],
                                           FLOWIE_TEST_INVALID_CNET_CLIENT,
                                           FLOWIE_ENDURANCE_STATE_ABSENT, 0u};
    flowie_endurance_client_t qos2 = {&qos2_profile, FLOWIE_TEST_INVALID_CNET_CLIENT,
                                      FLOWIE_ENDURANCE_STATE_ABSENT, 0u};
    flowie_endurance_client_t offline = {&offline_profile, FLOWIE_TEST_INVALID_CNET_CLIENT,
                                         FLOWIE_ENDURANCE_STATE_ABSENT, 0u};
    flowie_endurance_client_t slow = {&slow_profile, FLOWIE_TEST_INVALID_CNET_CLIENT,
                                      FLOWIE_ENDURANCE_STATE_ABSENT, 0u};
    flowie_endurance_client_t will = {&will_profile, FLOWIE_TEST_INVALID_CNET_CLIENT,
                                      FLOWIE_ENDURANCE_STATE_ABSENT, 0u};
    flowie_endurance_message_key_t qos2_key;
    flowie_endurance_message_key_t offline_key;
    flowie_endurance_message_key_t slow_key;
    flowie_endurance_message_key_t will_key;
    uint8_t will_payload[FLOWIE_ENDURANCE_PAYLOAD_SIZE];
    flowie_endurance_will_t pending_will;
    flowie_endurance_final_snapshot_t final = {0};
    uint16_t qos2_packet_id = 0u;
    uint16_t slow_packet_id = 0u;
    uint64_t root_seed = 0u;
    unsigned short port = flowie_test_cnet_port();
    flowie_endpoint_core_t *flow = flowie_endurance_flow(port);
    uint64_t started_at = hrtime();

    check_equal(flowie_endurance_seed(&root_seed), SALTS_OK);
    qos2_key = flowie_endurance_next_key(&publisher, root_seed, 1u);
    offline_key = flowie_endurance_next_key(&publisher, root_seed, 2u);
    slow_key = flowie_endurance_next_key(&publisher, root_seed, 3u);
    will_key = flowie_endurance_next_key(&will, root_seed, 4u);
    flowie_endurance_payload_build(&will_key, will_payload);
    pending_will = (flowie_endurance_will_t){(const uint8_t *)will_topic,
                                             sizeof(will_topic) - 1u,
                                             will_payload,
                                             sizeof(will_payload),
                                             FLOWIE_ENDURANCE_WILL_DELAY_SECONDS,
                                             1u};

    check_greater(port, 0);
    check_not_null(flow);
    check_equal(flowie_endpoint_core_start(flow), SALTS_OK);
    check_equal(flowie_endurance_connect_at(&publisher, port, 0u), SALTS_OK);
    check_equal(flowie_endurance_connect_at(&qos2, port, 0u), SALTS_OK);
    check_equal(flowie_endurance_subscribe_filter_qos(&qos2, qos2_topic, 2u), SALTS_OK);
    check_equal(flowie_endurance_connect_at(&offline, port, 0u), SALTS_OK);
    check_equal(flowie_endurance_subscribe_filter_qos(&offline, offline_topic, 1u), SALTS_OK);
    check_equal(flowie_endurance_connect_at(&slow, port, 0u), SALTS_OK);
    check_equal(flowie_endurance_subscribe_filter_qos(&slow, slow_topic, 1u), SALTS_OK);

    flowie_test_cnet_close(offline.client);
    offline.client = FLOWIE_TEST_INVALID_CNET_CLIENT;
    check_equal(flowie_endurance_transition(&offline, FLOWIE_ENDURANCE_STATE_OFFLINE_PERSISTENT),
                 SALTS_OK);
    check_equal(flowie_endurance_wait_connections(flow, 3u), SALTS_OK);

    check_equal(flowie_endurance_publish_qos_on_topic(&publisher, &qos2_key, qos2_topic, 2u),
                 SALTS_OK);
    check_equal(flowie_endurance_recv_publish_stage_on_topic(&qos2, &qos2_key, qos2_topic, 2u, 0u,
                                                              &qos2_packet_id),
                 SALTS_OK);
    check_not_equal(qos2_packet_id, 0u);
    check_equal(flowie_endurance_publish_qos_on_topic(&publisher, &offline_key, offline_topic, 1u),
                 SALTS_OK);
    check_equal(flowie_endurance_publish_qos_on_topic(&publisher, &slow_key, slow_topic, 1u),
                 SALTS_OK);
    check_equal(flowie_endurance_recv_publish_stage_on_topic(&slow, &slow_key, slow_topic, 1u, 0u,
                                                              &slow_packet_id),
                 SALTS_OK);
    check_not_equal(slow_packet_id, 0u);

    check_equal(flowie_endurance_connect_with_will(&will, port, 0u, &pending_will), SALTS_OK);
    flowie_test_cnet_close(will.client);
    will.client = FLOWIE_TEST_INVALID_CNET_CLIENT;
    check_equal(flowie_endurance_transition(&will, FLOWIE_ENDURANCE_STATE_OFFLINE_PERSISTENT),
                 SALTS_OK);
    check_equal(flowie_endurance_wait_connections(flow, 3u), SALTS_OK);

    check_equal(flowie_endurance_stop_drained(flow, 4u, &final), SALTS_OK);
    flowie_test_cnet_close(slow.client);
    slow.client = FLOWIE_TEST_INVALID_CNET_CLIENT;
    flowie_test_cnet_close(qos2.client);
    qos2.client = FLOWIE_TEST_INVALID_CNET_CLIENT;
    flowie_test_cnet_close(publisher.client);
    publisher.client = FLOWIE_TEST_INVALID_CNET_CLIENT;
    printf("ENDURANCE_RESULT id=MQTT-ENDURANCE-007 seed=%" PRIu64
           " pending_qos2=1 pending_offline=1 pending_inflight=1 pending_will=1"
           " duration_ns=%" PRIu64 " connections_final=%" PRIu64 " inflight_final=%" PRIu64
           " queue_final=%" PRIu64 " sessions_final=%" PRIu64 " stop_ms=%" PRIu64 "\n",
           root_seed, hrtime() - started_at, final.endpoint.connection.connections_current,
           final.endpoint.connection.in_flight_messages, final.endpoint.queued_replies,
           final.endpoint.sessions,
           final.stop_elapsed_ms);
    flowie_endpoint_core_destroy(flow);
  }

  it("ENDURANCE-008 tracks fan-out skip matrix across size limit, offline, offline-full, and expiry") {
    static const char matrix_topic[] = "end/m";
    static const uint8_t tiny_payload[] = "tiny";
    static const uint8_t expiry_zero_property[] = {FLOWIE_MQTT_PROPERTY_MESSAGE_EXPIRY_INTERVAL,
                                                   0x00u, 0x00u, 0x00u, 0x00u};
    static const flowie_endurance_client_profile_t healthy_profile = {
        16u,
        "MQTT 5 full-size online subscriber",
        "end-matrix-healthy",
        FLOWIE_MQTT_VERSION_5,
        FLOWIE_ENDURANCE_ROLE_SUBSCRIBER,
        1u,
        0u,
        0u,
        FLOWIE_ENDURANCE_READ_NORMAL,
    };
    static const flowie_endurance_client_profile_t small_profile = {
        17u,
        "MQTT 5 small-packet online subscriber",
        "end-matrix-small",
        FLOWIE_MQTT_VERSION_5,
        FLOWIE_ENDURANCE_ROLE_SUBSCRIBER,
        1u,
        0u,
        0u,
        FLOWIE_ENDURANCE_READ_NORMAL,
    };
    static const flowie_endurance_client_profile_t offline_qos0_profile = {
        18u,
        "MQTT 5 offline QoS 0 subscriber",
        "end-matrix-offline-qos0",
        FLOWIE_MQTT_VERSION_5,
        FLOWIE_ENDURANCE_ROLE_SUBSCRIBER,
        0u,
        FLOWIE_ENDURANCE_SESSION_EXPIRY_SECONDS,
        0u,
        FLOWIE_ENDURANCE_READ_NORMAL,
    };
    static const flowie_endurance_client_profile_t offline_qos1_profile = {
        19u,
        "MQTT 5 offline QoS 1 persistent subscriber",
        "end-matrix-offline-qos1",
        FLOWIE_MQTT_VERSION_5,
        FLOWIE_ENDURANCE_ROLE_SUBSCRIBER,
        0u,
        FLOWIE_ENDURANCE_SESSION_EXPIRY_SECONDS,
        0u,
        FLOWIE_ENDURANCE_READ_NORMAL,
    };
    flowie_endurance_client_t publisher = {&FLOWIE_ENDURANCE_PROFILES[1],
                                           FLOWIE_TEST_INVALID_CNET_CLIENT,
                                           FLOWIE_ENDURANCE_STATE_ABSENT, 0u};
    flowie_endurance_client_t sub_healthy = {&healthy_profile, FLOWIE_TEST_INVALID_CNET_CLIENT,
                                             FLOWIE_ENDURANCE_STATE_ABSENT, 0u};
    flowie_endurance_client_t sub_small = {&small_profile, FLOWIE_TEST_INVALID_CNET_CLIENT,
                                           FLOWIE_ENDURANCE_STATE_ABSENT, 0u};
    flowie_endurance_client_t sub_offline_qos0 = {&offline_qos0_profile,
                                                  FLOWIE_TEST_INVALID_CNET_CLIENT,
                                                  FLOWIE_ENDURANCE_STATE_ABSENT, 0u};
    flowie_endurance_client_t sub_offline_qos1 = {&offline_qos1_profile,
                                                  FLOWIE_TEST_INVALID_CNET_CLIENT,
                                                  FLOWIE_ENDURANCE_STATE_ABSENT, 0u};
    flowie_endurance_final_snapshot_t final = {0};
    uint64_t root_seed = 0u;
    uint64_t operation_id = 1u;
    unsigned short port = flowie_test_cnet_port();
    flowie_endpoint_core_t *flow =
        flowie_endurance_flow_with_limits(port, FLOWIE_ENDURANCE_SEND_HWM_BYTES, 1u);
    flowie_endurance_message_key_t first_key;
    flowie_endurance_message_key_t second_key;

    check_equal(flowie_endurance_seed(&root_seed), SALTS_OK);
    check_greater(port, 0);
    check_not_null(flow);
    check_equal(flowie_endpoint_core_start(flow), SALTS_OK);

    check_equal(flowie_endurance_connect_at(&publisher, port, 0u), SALTS_OK);
    check_equal(flowie_endurance_connect_at(&sub_healthy, port, 0u), SALTS_OK);
    check_equal(flowie_endurance_subscribe_filter_qos(&sub_healthy, matrix_topic, 1u), SALTS_OK);
    check_equal(flowie_endurance_connect_with_options(&sub_small, port, 0u, NULL, 48u), SALTS_OK);
    check_equal(flowie_endurance_subscribe_filter_qos(&sub_small, matrix_topic, 1u), SALTS_OK);
    check_equal(flowie_endurance_connect_at(&sub_offline_qos0, port, 0u), SALTS_OK);
    check_equal(flowie_endurance_subscribe_filter_qos(&sub_offline_qos0, matrix_topic, 0u),
                SALTS_OK);
    check_equal(flowie_endurance_connect_at(&sub_offline_qos1, port, 0u), SALTS_OK);
    check_equal(flowie_endurance_subscribe_filter_qos(&sub_offline_qos1, matrix_topic, 1u),
                SALTS_OK);
    check_equal(flowie_endurance_wait_connections(flow, 5u), SALTS_OK);

    flowie_test_cnet_close(sub_offline_qos0.client);
    sub_offline_qos0.client = FLOWIE_TEST_INVALID_CNET_CLIENT;
    check_equal(flowie_endurance_transition(&sub_offline_qos0,
                                            FLOWIE_ENDURANCE_STATE_OFFLINE_PERSISTENT),
                SALTS_OK);
    flowie_test_cnet_close(sub_offline_qos1.client);
    sub_offline_qos1.client = FLOWIE_TEST_INVALID_CNET_CLIENT;
    check_equal(flowie_endurance_transition(&sub_offline_qos1,
                                            FLOWIE_ENDURANCE_STATE_OFFLINE_PERSISTENT),
                SALTS_OK);
    check_equal(flowie_endurance_wait_connections(flow, 3u), SALTS_OK);

    first_key = flowie_endurance_next_key(&publisher, root_seed, operation_id++);
    check_equal(flowie_endurance_publish_qos_on_topic(&publisher, &first_key, matrix_topic, 1u),
                SALTS_OK);
    check_equal(flowie_endurance_recv_publish_on_topic(&sub_healthy, &first_key, matrix_topic),
                SALTS_OK);
    check_false(flowie_test_cnet_readable(sub_small.client, 50u));
    check_equal(flowie_endurance_wait_fanout_skips(flow, 1u, 1u, 0u, 0u), SALTS_OK);

    second_key = flowie_endurance_next_key(&publisher, root_seed, operation_id++);
    check_equal(flowie_endurance_publish_qos_on_topic(&publisher, &second_key, matrix_topic, 1u),
                SALTS_OK);
    check_equal(flowie_endurance_recv_publish_on_topic(&sub_healthy, &second_key, matrix_topic),
                SALTS_OK);
    check_false(flowie_test_cnet_readable(sub_small.client, 50u));
    check_equal(flowie_endurance_wait_fanout_skips(flow, 2u, 2u, 1u, 0u), SALTS_OK);

    check_equal(flowie_endurance_publish_raw_v5(&publisher, matrix_topic, tiny_payload,
                                                sizeof(tiny_payload) - 1u, 1u, expiry_zero_property,
                                                sizeof(expiry_zero_property)),
                SALTS_OK);
    check_equal(flowie_endurance_wait_fanout_skips(flow, 2u, 2u, 1u, 1u), SALTS_OK);
    check_false(flowie_test_cnet_readable(sub_healthy.client, 50u));
    check_false(flowie_test_cnet_readable(sub_small.client, 50u));

    check_equal(flowie_endurance_publish_raw_v5(&publisher, matrix_topic, tiny_payload,
                                                sizeof(tiny_payload) - 1u, 1u, NULL, 0u),
                SALTS_OK);
    check_equal(flowie_endurance_recv_raw_v5(&sub_healthy, matrix_topic, tiny_payload,
                                             sizeof(tiny_payload) - 1u, 1u),
                SALTS_OK);
    check_equal(flowie_endurance_recv_raw_v5(&sub_small, matrix_topic, tiny_payload,
                                             sizeof(tiny_payload) - 1u, 1u),
                SALTS_OK);
    check_equal(flowie_endurance_wait_fanout_skips(flow, 2u, 3u, 2u, 1u), SALTS_OK);

    check_equal(flowie_endurance_disconnect(&publisher), SALTS_OK);
    check_equal(flowie_endurance_disconnect(&sub_healthy), SALTS_OK);
    check_equal(flowie_endurance_disconnect(&sub_small), SALTS_OK);
    check_equal(flowie_endurance_wait_connections(flow, 0u), SALTS_OK);
    check_equal(flowie_endurance_stop_drained(flow, 2u, &final), SALTS_OK);
    check_equal(final.endpoint.fanout_skipped_size_limited, 2u);
    check_equal(final.endpoint.fanout_skipped_offline, 3u);
    check_equal(final.endpoint.fanout_skipped_offline_full, 2u);
    check_equal(final.endpoint.fanout_skipped_expired, 1u);
    check_equal(final.endpoint.deliveries_expired, 0u);
    flowie_endpoint_core_destroy(flow);
  }

  group("MQTT 5 fanout admission with SQLite sessions") {
    static const char topic[] = "end/m";
    static const flowie_endurance_client_profile_t plain_profile = {
        20u, "plain subscriber", "end-plain", FLOWIE_MQTT_VERSION_5, FLOWIE_ENDURANCE_ROLE_SUBSCRIBER,
        0u, FLOWIE_ENDURANCE_SESSION_EXPIRY_SECONDS, 0u, FLOWIE_ENDURANCE_READ_NORMAL};
    static const flowie_endurance_client_profile_t offline_profile = {
        21u, "offline subscriber", "end-offline", FLOWIE_MQTT_VERSION_5, FLOWIE_ENDURANCE_ROLE_SUBSCRIBER,
        0u, FLOWIE_ENDURANCE_SESSION_EXPIRY_SECONDS, 0u, FLOWIE_ENDURANCE_READ_NORMAL};
    static flowie_endurance_client_t pub, plain, tagged, offline;
    static flowie_endpoint_core_t *flow;
    static flowie_protocol_repository_t *repository;
    static char *path;
    static unsigned short port;

    before_each() {
      flow = NULL;
      repository = NULL;
      path = NULL;
      pub = (flowie_endurance_client_t){.profile = &FLOWIE_ENDURANCE_PROFILES[1]};
      plain = (flowie_endurance_client_t){.profile = &plain_profile};
      tagged = (flowie_endurance_client_t){.profile = &FLOWIE_ENDURANCE_PROFILES[3]};
      offline = (flowie_endurance_client_t){.profile = &offline_profile};
      port = flowie_test_cnet_port();
      check_greater(port, 0);
    }

    after_each() {
      flowie_test_cnet_close(pub.client);
      flowie_test_cnet_close(plain.client);
      flowie_test_cnet_close(tagged.client);
      flowie_test_cnet_close(offline.client);
      flowie_endpoint_core_destroy(flow);
      flowie_protocol_repository_close(repository);
      if (path) {
        const int status = tt_remove_file(path);
        free(path);
        path = NULL;
        check_equal(status, 0);
      }
    }

    it("ENDURANCE-022 applies No Local per filter before merging an overlapping match") {
      static const uint8_t self[] = {'s'}, other[] = {'p'};
      check_equal(flowie_endurance_open_repository(":memory:", &repository), SALTS_OK);
      flow = flowie_endurance_flow_create(port, FLOWIE_ENDURANCE_SEND_HWM_BYTES, 4u, repository);
      check_not_null(flow);
      check_equal(flowie_endpoint_core_start(flow), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&plain, port, 0u), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&pub, port, 0u), SALTS_OK);
      check_equal(flowie_endurance_subscribe_options(
                      &plain, topic, 1u, 1u, 0u, (flowie_mqtt_span_t){0}), SALTS_OK);
      check_equal(flowie_endurance_publish_raw_v5(&plain, topic, self, sizeof(self), 0u, NULL, 0u),
                  SALTS_OK);
      check_equal(flowie_endurance_ping(&plain), SALTS_OK);
      check_equal(flowie_endurance_publish_raw_v5(&pub, topic, other, sizeof(other), 1u, NULL, 0u),
                  SALTS_OK);
      check_equal(flowie_endurance_recv_raw_v5(&plain, topic, other, sizeof(other), 1u), SALTS_OK);

      check_equal(flowie_endurance_subscribe_filter_qos(&plain, "end/+", 0u), SALTS_OK);
      check_equal(flowie_endurance_publish_raw_v5(&plain, topic, self, sizeof(self), 0u, NULL, 0u),
                  SALTS_OK);
      check_equal(flowie_endurance_recv_raw_v5(&plain, topic, self, sizeof(self), 0u), SALTS_OK);
      check_equal(flowie_endurance_publish_raw_v5(&pub, topic, other, sizeof(other), 1u, NULL, 0u),
                  SALTS_OK);
      check_equal(flowie_endurance_recv_raw_v5(&plain, topic, other, sizeof(other), 1u), SALTS_OK);
      check_equal(flowie_endurance_ping(&plain), SALTS_OK);
      check_false(flowie_test_cnet_readable(plain.client, 50u));
    }

    it("ENDURANCE-021 drains admitted fanout during storage contention and restores one delivery") {
      static const uint8_t payload[] = {'x'};
      check_equal(flowie_endurance_open_repository(":memory:", &repository), SALTS_OK);
      flow = flowie_endurance_flow_create(port, FLOWIE_ENDURANCE_SEND_HWM_BYTES, 1u, repository);
      check_not_null(flow);
      check_equal(flowie_endpoint_core_start(flow), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&plain, port, 0u), SALTS_OK);
      check_equal(flowie_endurance_subscribe_filter_qos(&plain, topic, 1u), SALTS_OK);
      check_equal(flowie_endurance_disconnect(&plain), SALTS_OK);
      check_equal(flowie_endurance_wait_connections(flow, 0u), SALTS_OK);

      /* Connection count reaches zero before the close revision necessarily
       * reaches storage. Drain the fixture before occupying that same worker. */
      flowie_endurance_final_snapshot_t fixture_stop = {0};
      check_equal(flowie_endurance_stop_drained(flow, 1u, &fixture_stop), SALTS_OK);
      flowie_endpoint_core_destroy(flow);
      flow = flowie_endurance_flow_create(port, FLOWIE_ENDURANCE_SEND_HWM_BYTES, 1u, repository);
      check_not_null(flow);
      check_equal(flowie_endpoint_core_start(flow), SALTS_OK);

      flowie_endurance_stop_probe_t probe = {.endpoint = flow, .status = SALTS_EIO};
      const int rc = flowie_protocol_repository_session_visit(
          repository, flowie_endurance_stop_during_fanout, &probe);
      if (probe.started) {
        const int joined = sync_thread_join(&probe.worker);
        sync_thread_destroy(&probe.worker);
        check_equal(joined, SALTS_OK);
      }
      check_equal(rc, SALTS_OK);
      check_true(probe.started);
      check_equal(probe.status, SALTS_OK);
      flowie_endpoint_core_destroy(flow);
      flow = flowie_endurance_flow_create(port, FLOWIE_ENDURANCE_SEND_HWM_BYTES, 1u, repository);
      check_not_null(flow);
      check_equal(flowie_endpoint_core_start(flow), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&plain, port, 1u), SALTS_OK);
      check_equal(flowie_endurance_recv_raw_v5(&plain, topic, payload, sizeof(payload), 1u), SALTS_OK);
      check_equal(flowie_endurance_ping(&plain), SALTS_OK);
      check_false(flowie_test_cnet_readable(plain.client, 50u));
    }

    it("ENDURANCE-020 transfers a pending QoS 1 delivery across live Client ID takeover") {
      flowie_endurance_final_snapshot_t final = {0};
      flowie_endurance_client_t *replacement = &tagged;
      replacement->profile = plain.profile;
      uint16_t pending = 0u, replay = 0u;
      check_equal(flowie_endurance_open_repository(":memory:", &repository), SALTS_OK);
      flow = flowie_endurance_flow_create(port, FLOWIE_ENDURANCE_SEND_HWM_BYTES, 1u, repository);
      check_not_null(flow);
      check_equal(flowie_endpoint_core_start(flow), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&pub, port, 0u), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&plain, port, 0u), SALTS_OK);
      check_equal(flowie_endurance_subscribe(&plain), SALTS_OK);
      const flowie_endurance_message_key_t first = flowie_endurance_next_key(&pub, 120u, 1u);
      check_equal(flowie_endurance_publish(&pub, &first), SALTS_OK);
      check_equal(flowie_endurance_recv_publish_stage(&plain, &first, 1u, 0u, &pending), SALTS_OK);

      check_equal(flowie_endurance_connect_at(replacement, port, 1u), SALTS_OK);
      check_equal(flowie_endurance_recv_publish_stage(replacement, &first, 1u, 1u, &replay),
                  SALTS_OK);
      check_equal(replay, pending);
      check_equal(flowie_endurance_expect_takeover(&plain), SALTS_OK);
      check_equal(flowie_endurance_wait_connections(flow, 2u), SALTS_OK);
      check_equal(flowie_endurance_send_control(replacement->client, replacement->profile->version,
                                               FLOWIE_MQTT_PACKET_PUBACK, replay), SALTS_OK);
      /* The single session slot must be available before another publication. */
      check_equal(flowie_endurance_ping(replacement), SALTS_OK);
      const flowie_endurance_message_key_t next = flowie_endurance_next_key(&pub, 120u, 2u);
      check_equal(flowie_endurance_publish(&pub, &next), SALTS_OK);
      check_equal(flowie_endurance_recv_publish(replacement, &next), SALTS_OK);
      check_equal(flowie_endurance_stop_drained(flow, 1u, &final), SALTS_OK);
    }

    for (int persistent = 0; persistent <= 1; ++persistent) {
      it("ENDURANCE-018 delivers QoS 0 then a mixed QoS batch, repository=%d", persistent) {
        const struct {
          flowie_endurance_client_t *client;
          uint8_t qos;
        } targets[] = {{&plain, 1u}, {&tagged, 0u}, {&offline, 2u}};
        const size_t count = sizeof(targets) / sizeof(targets[0]);
        const uint8_t value[] = {'a'};
        if (persistent)
          check_equal(flowie_endurance_open_repository(":memory:", &repository), SALTS_OK);
        flow = flowie_endurance_flow_create(port, FLOWIE_ENDURANCE_SEND_HWM_BYTES, 4u, repository);
        check_not_null(flow);
        check_equal(flowie_endpoint_core_start(flow), SALTS_OK);
        check_equal(flowie_endurance_connect_at(&pub, port, 0u), SALTS_OK);
        for (size_t i = 0u; i < count; ++i) {
          check_equal(flowie_endurance_connect_at(targets[i].client, port, 0u), SALTS_OK);
          check_equal(flowie_endurance_subscribe_filter_qos(targets[i].client, topic,
                                                          targets[i].qos), SALTS_OK);
        }
        check_equal(flowie_endurance_publish_raw_v5(&pub, topic, value, sizeof(value), 0u, NULL, 0u),
                    SALTS_OK);
        for (size_t i = 0u; i < count; ++i)
          check_equal(flowie_endurance_recv_raw_v5(targets[i].client, topic, value,
                                                    sizeof(value), 0u),
                      SALTS_OK);
        const flowie_endurance_message_key_t key = flowie_endurance_next_key(&pub, 18u, 1u);
        check_equal(flowie_endurance_publish_qos_on_topic(&pub, &key, topic, 2u), SALTS_OK);
        for (size_t i = 0u; i < count; ++i) {
          uint16_t id = 0u;
          check_equal(flowie_endurance_recv_publish_stage_on_topic(targets[i].client, &key, topic,
                                                                   targets[i].qos, 0u, &id), SALTS_OK);
          check_equal(id, targets[i].qos ? 1u : 0u);
        }
        /* Losing just the QoS 1 peer after the handoff must not undo the QoS 2 copy. */
        flowie_test_cnet_close(plain.client);
        plain.client = FLOWIE_TEST_INVALID_CNET_CLIENT;
        check_equal(flowie_endurance_transition(&plain, FLOWIE_ENDURANCE_STATE_OFFLINE_PERSISTENT),
                    SALTS_OK);
        check_equal(flowie_endurance_wait_connections(flow, 3u), SALTS_OK);
        flowie_endurance_control_t release = {0};
        check_equal(flowie_endurance_send_control(offline.client, offline.profile->version,
                                                 FLOWIE_MQTT_PACKET_PUBREC, 1u), SALTS_OK);
        check_equal(flowie_endurance_recv_control(offline.client, offline.profile->version, &release),
                    SALTS_OK);
        check_equal(release.type, FLOWIE_MQTT_PACKET_PUBREL);
        check_equal(release.packet_id, 1u);
        check_equal(flowie_endurance_send_control(offline.client, offline.profile->version,
                                                 FLOWIE_MQTT_PACKET_PUBCOMP, 1u), SALTS_OK);
        check_equal(flowie_endurance_connect_at(&plain, port, 1u), SALTS_OK);
        uint16_t replay_id = 0u;
        check_equal(flowie_endurance_recv_publish_stage_on_topic(&plain, &key, topic, 1u, 1u,
                                                                 &replay_id), SALTS_OK);
        check_equal(replay_id, 1u);
        check_equal(flowie_endurance_send_control(plain.client, plain.profile->version,
                                                 FLOWIE_MQTT_PACKET_PUBACK, replay_id), SALTS_OK);
      }
    }

    it("ENDURANCE-023 respects Retain Handling and forwards only the remaining lifetime") {
      static const uint8_t expiry[] = {FLOWIE_MQTT_PROPERTY_MESSAGE_EXPIRY_INTERVAL, 0, 0, 1, 44};
      static const uint8_t value[] = {'r'};
      flowie_protocol_retained_row_t row = FLOWIE_PROTOCOL_RETAINED_ROW_INIT;
      const time_t now = time(NULL);
      check_true(now > 0);
      row.topic = (flowie_mqtt_span_t){(const uint8_t *)topic, sizeof(topic) - 1u};
      row.revision = 1u;
      row.publisher_session_id = 123u;
      row.expiry_at_epoch_seconds = (uint64_t)now + 120u;
      row.mqtt_version = FLOWIE_MQTT_VERSION_5;
      row.qos = 1u;
      row.properties = (flowie_mqtt_span_t){expiry, sizeof(expiry)};
      row.payload = (flowie_mqtt_span_t){value, sizeof(value)};
      check_equal(flowie_endurance_open_repository(":memory:", &repository), SALTS_OK);
      check_equal(flowie_protocol_repository_retained_save(repository, &row), SALTS_OK);
      flow = flowie_endurance_flow_create(port, FLOWIE_ENDURANCE_SEND_HWM_BYTES, 4u, repository);
      check_not_null(flow);
      check_equal(flowie_endpoint_core_start(flow), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&plain, port, 0u), SALTS_OK);
      const flowie_mqtt_span_t empty = {0};
      check_equal(flowie_endurance_subscribe_options(&plain, "end/+", 1u, 0u, 2u, empty), SALTS_OK);
      check_equal(flowie_endurance_ping(&plain), SALTS_OK);
      check_equal(flowie_endurance_subscribe_options(&plain, topic, 1u, 0u, 1u, empty), SALTS_OK);

      uint8_t wire[FLOWIE_ENDURANCE_PACKET_CAPACITY];
      size_t n = 0u, used = 0u;
      flowie_mqtt_parse_options_t opt = FLOWIE_MQTT_PARSE_OPTIONS_INIT;
      flowie_mqtt_packet_view_t packet = FLOWIE_MQTT_PACKET_VIEW_INIT;
      flowie_mqtt_publish_view_t publish = FLOWIE_MQTT_PUBLISH_VIEW_INIT;
      opt.version = FLOWIE_MQTT_VERSION_5;
      check_equal(flowie_endurance_recv_packet(plain.client, wire, sizeof(wire), &n), SALTS_OK);
      check_equal(flowie_mqtt_packet_parse(wire, n, &opt, &packet, &used, NULL), FLOWIE_MQTT_PARSE_OK);
      check_equal(flowie_mqtt_publish_parse(&packet, &publish), FLOWIE_MQTT_PARSE_OK);
      check_equal(publish.retain, 1u);
      check_equal(publish.properties.values.size, sizeof(expiry));
      check_equal(publish.properties.values.data[0], FLOWIE_MQTT_PROPERTY_MESSAGE_EXPIRY_INTERVAL);
      const uint32_t remaining = flowie_endurance_load_u32(publish.properties.values.data + 1u);
      check_true(remaining > 0u && remaining <= 120u);
      check_equal(flowie_endurance_send_control(plain.client, opt.version,
                                               FLOWIE_MQTT_PACKET_PUBACK, publish.packet_id), SALTS_OK);
      check_equal(flowie_endurance_subscribe_options(&plain, topic, 1u, 0u, 1u, empty), SALTS_OK);
      check_equal(flowie_endurance_ping(&plain), SALTS_OK);
      check_equal(flowie_endurance_subscribe_filter_qos(&plain, topic, 1u), SALTS_OK);
      check_equal(flowie_endurance_recv_raw_v5(&plain, topic, value, sizeof(value), 1u), SALTS_OK);
    }

    it("ENDURANCE-025 preserves the swapped topic and its last committed value on a failed update") {
      static const uint8_t a[] = {'a'}, b[] = {'b'};
      uint16_t id;
      path = tt_make_temp_file("flowie-retained-update", ".sqlite3");
      check_not_null(path);
      check_equal(flowie_endurance_open_repository(path, &repository), SALTS_OK);
      flow = flowie_endurance_flow_create(port, FLOWIE_ENDURANCE_SEND_HWM_BYTES, 4u, repository);
      check_not_null(flow);
      check_equal(flowie_endpoint_core_start(flow), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&pub, port, 0u), SALTS_OK);
      /* Removing the first topic moves the second into its index slot. */
      const char *topics[] = {"end/a", topic, "end/a", topic};
      const uint8_t *values[] = {a, a, NULL, b};
      for (size_t i = 0; i < sizeof(topics) / sizeof(topics[0]); ++i) {
        check_equal(flowie_endurance_send_raw_v5(&pub, topics[i], values[i], values[i] ? 1u : 0u,
                                                 1u, NULL, 0u, 1u, &id), SALTS_OK);
        check_equal(flowie_endurance_publish_ack(&pub, 1u, id), SALTS_OK);
      }
      check_equal(repository_execute_sqlite(path,
          "CREATE TRIGGER reject_change BEFORE INSERT ON endurance_retained "
          "BEGIN SELECT RAISE(ABORT, 'retained replacement rejected'); END"), SALTS_OK);
      check_equal(flowie_endurance_send_raw_v5(&pub, topic, a, sizeof(a), 1u, NULL, 0u, 1u, &id),
                  SALTS_OK);
      check_equal(flowie_endurance_wait_connections(flow, 0u), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&plain, port, 0u), SALTS_OK);
      check_equal(flowie_endurance_subscribe_filter_qos(&plain, "end/+", 1u), SALTS_OK);
      check_equal(flowie_endurance_recv_raw_v5(&plain, topic, b, sizeof(b), 1u), SALTS_OK);
      check_equal(flowie_endurance_ping(&plain), SALTS_OK);
      check_false(flowie_test_cnet_readable(plain.client, 50u));
    }

    it("ENDURANCE-024 keeps a committed retained value when live delivery storage fails") {
      static const uint8_t value[] = {'k'};
      uint16_t id;
      path = tt_make_temp_file("flowie-retained", ".sqlite3");
      check_not_null(path);
      check_equal(flowie_endurance_open_repository(path, &repository), SALTS_OK);
      check_equal(repository_execute_sqlite(path,
          "CREATE TRIGGER reject_live BEFORE INSERT ON endurance_deliveries "
          "BEGIN SELECT RAISE(ABORT, 'delivery rejected'); END"), SALTS_OK);
      flow = flowie_endurance_flow_create(port, FLOWIE_ENDURANCE_SEND_HWM_BYTES, 4u, repository);
      check_not_null(flow);
      check_equal(flowie_endpoint_core_start(flow), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&pub, port, 0u), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&plain, port, 0u), SALTS_OK);
      check_equal(flowie_endurance_subscribe_filter_qos(&plain, topic, 1u), SALTS_OK);
      check_equal(flowie_endurance_send_raw_v5(&pub, topic, value, sizeof(value), 1u,
                                               NULL, 0u, 1u, &id), SALTS_OK);
      check_equal(flowie_endurance_wait_connections(flow, 1u), SALTS_OK);
      flowie_endpoint_core_snapshot_t state = FLOWIE_ENDPOINT_CORE_SNAPSHOT_INIT;
      check_equal(flowie_endpoint_core_snapshot(flow, &state), SALTS_OK);
      check_equal(state.delivery_store_failures, 1u);
      check_false(flowie_test_cnet_readable(plain.client, 50u));
      check_equal(repository_execute_sqlite(path, "DROP TRIGGER reject_live"), SALTS_OK);
      check_equal(flowie_endurance_disconnect(&plain), SALTS_OK);
      check_equal(flowie_endurance_wait_connections(flow, 0u), SALTS_OK);
      flowie_endpoint_core_destroy(flow);
      flow = flowie_endurance_flow_create(port, FLOWIE_ENDURANCE_SEND_HWM_BYTES, 4u, repository);
      check_not_null(flow);
      check_equal(flowie_endpoint_core_start(flow), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&plain, port, 1u), SALTS_OK);
      check_equal(flowie_endurance_ping(&plain), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&tagged, port, 0u), SALTS_OK);
      check_equal(flowie_endurance_subscribe_filter_qos(&tagged, topic, 1u), SALTS_OK);
      check_equal(flowie_endurance_recv_raw_v5(&tagged, topic, value, sizeof(value), 1u), SALTS_OK);
      check_false(flowie_test_cnet_readable(plain.client, 50u));
    }

    it("ENDURANCE-019 commits a single retained replay before delivering the next publish") {
      uint16_t id = 0u;
      uint8_t payload[FLOWIE_ENDURANCE_PAYLOAD_SIZE];
      check_equal(flowie_endurance_open_repository(":memory:", &repository), SALTS_OK);
      flow = flowie_endurance_flow_create(port, FLOWIE_ENDURANCE_SEND_HWM_BYTES, 4u, repository);
      check_not_null(flow);
      check_equal(flowie_endpoint_core_start(flow), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&pub, port, 0u), SALTS_OK);
      const flowie_endurance_message_key_t retained = flowie_endurance_next_key(&pub, 19u, 1u);
      flowie_endurance_payload_build(&retained, payload);
      check_equal(flowie_endurance_send_raw_v5(&pub, topic, payload, sizeof(payload), 1u,
                                               NULL, 0u, 1u, &id), SALTS_OK);
      check_equal(flowie_endurance_publish_ack(&pub, 1u, id), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&plain, port, 0u), SALTS_OK);
      check_equal(flowie_endurance_subscribe_filter_qos(&plain, topic, 1u), SALTS_OK);
      check_equal(flowie_endurance_recv_publish_flags(&plain, &retained, topic, 1u, 0u, 1u, &id),
                  SALTS_OK);
      check_equal(id, 1u);
      check_equal(flowie_endurance_send_control(plain.client, plain.profile->version,
                                               FLOWIE_MQTT_PACKET_PUBACK, id), SALTS_OK);
      const flowie_endurance_message_key_t live = flowie_endurance_next_key(&pub, 19u, 2u);
      check_equal(flowie_endurance_publish_qos_on_topic(&pub, &live, topic, 1u), SALTS_OK);
      check_equal(flowie_endurance_recv_publish_stage_on_topic(&plain, &live, topic, 1u, 0u,
                                                               &id), SALTS_OK);
      check_equal(id, 2u);
      check_equal(flowie_endurance_send_control(plain.client, plain.profile->version,
                                               FLOWIE_MQTT_PACKET_PUBACK, id), SALTS_OK);
    }

    it("ENDURANCE-026 restores a pending delivery and retained value across repository reopen") {
      const flowie_endurance_message_key_t retained = flowie_endurance_next_key(&pub, 26u, 1u);
      const flowie_endurance_message_key_t live = flowie_endurance_next_key(&pub, 26u, 2u);
      path = tt_make_temp_file("flowie-reopen", ".sqlite3");
      check_not_null(path);

      /* Close every handle between phases. A new subscriber must get the
       * retained value, while the original session resumes only its live copy. */
      for (int phase = 0; phase < 3; ++phase) {
        uint16_t id = 0u;
        flowie_endurance_final_snapshot_t stopped = {0};
        check_equal(flowie_endurance_open_repository(path, &repository), SALTS_OK);
        flow = flowie_endurance_flow_create(port, FLOWIE_ENDURANCE_SEND_HWM_BYTES, 4u, repository);
        check_not_null(flow);
        check_equal(flowie_endpoint_core_start(flow), SALTS_OK);
        check_equal(flowie_endurance_connect_at(&plain, port, phase != 0), SALTS_OK);
        if (phase == 0) {
          uint8_t payload[FLOWIE_ENDURANCE_PAYLOAD_SIZE];
          flowie_endurance_payload_build(&retained, payload);
          check_equal(flowie_endurance_connect_at(&pub, port, 0u), SALTS_OK);
          check_equal(flowie_endurance_subscribe_filter_qos(&plain, topic, 1u), SALTS_OK);
          check_equal(flowie_endurance_send_raw_v5(&pub, topic, payload, sizeof(payload), 1u,
                                                   NULL, 0u, 1u, &id), SALTS_OK);
          check_equal(flowie_endurance_publish_ack(&pub, 1u, id), SALTS_OK);
          check_equal(flowie_endurance_recv_publish_flags(&plain, &retained, topic, 1u, 0u, 0u, &id),
                      SALTS_OK);
          check_equal(id, 1u);
          check_equal(flowie_endurance_send_control(plain.client, plain.profile->version,
                                                   FLOWIE_MQTT_PACKET_PUBACK, id), SALTS_OK);
          check_equal(flowie_endurance_ping(&plain), SALTS_OK);
          check_equal(flowie_endurance_publish_qos_on_topic(&pub, &live, topic, 1u), SALTS_OK);
          check_equal(flowie_endurance_recv_publish_stage_on_topic(&plain, &live, topic, 1u, 0u,
                                                                   &id), SALTS_OK);
          check_equal(id, 2u);
          check_equal(flowie_endurance_disconnect(&pub), SALTS_OK);
          check_equal(flowie_endurance_wait_connections(flow, 1u), SALTS_OK);
        } else {
          if (phase == 1) {
            check_equal(flowie_endurance_recv_publish_stage_on_topic(&plain, &live, topic, 1u, 1u,
                                                                     &id), SALTS_OK);
            check_equal(id, 2u);
            check_equal(flowie_endurance_send_control(plain.client, plain.profile->version,
                                                     FLOWIE_MQTT_PACKET_PUBACK, id), SALTS_OK);
          }
          check_equal(flowie_endurance_connect_at(&tagged, port, phase == 2), SALTS_OK);
          if (phase == 1) {
            check_equal(flowie_endurance_subscribe_filter_qos(&tagged, topic, 1u), SALTS_OK);
            check_equal(flowie_endurance_recv_publish_flags(&tagged, &retained, topic, 1u, 0u, 1u,
                                                            &id), SALTS_OK);
            check_equal(id, 1u);
            check_equal(flowie_endurance_send_control(tagged.client, tagged.profile->version,
                                                     FLOWIE_MQTT_PACKET_PUBACK, id), SALTS_OK);
          }
          check_equal(flowie_endurance_ping(&plain), SALTS_OK);
          check_equal(flowie_endurance_ping(&tagged), SALTS_OK);
          check_false(flowie_test_cnet_readable(plain.client, 50u));
          check_false(flowie_test_cnet_readable(tagged.client, 50u));
        }
        check_equal(flowie_endurance_stop_drained(flow, phase == 0 ? 1u : 2u, &stopped), SALTS_OK);
        check_equal(stopped.endpoint.delivery_store_failures, 0u);
        flowie_test_cnet_close(plain.client);
        flowie_test_cnet_close(tagged.client);
        plain = (flowie_endurance_client_t){.profile = &plain_profile};
        tagged = (flowie_endurance_client_t){.profile = &FLOWIE_ENDURANCE_PROFILES[3]};
        flowie_endpoint_core_destroy(flow);
        flow = NULL;
        flowie_protocol_repository_close(repository);
        repository = NULL;
      }
    }

    it("ENDURANCE-015 replays unacknowledged QoS 1 messages in send order after a prefix ACK") {
      flowie_endurance_message_key_t keys[3];
      uint16_t ids[3];
      check_equal(flowie_endurance_open_repository(":memory:", &repository), SALTS_OK);
      flow = flowie_endurance_flow_create(port, FLOWIE_ENDURANCE_SEND_HWM_BYTES,
                                           FLOWIE_ENDURANCE_MAX_INFLIGHT_PER_SESSION, repository);
      check_not_null(flow);
      check_equal(flowie_endpoint_core_start(flow), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&pub, port, 0u), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&plain, port, 0u), SALTS_OK);
      check_equal(flowie_endurance_subscribe(&plain), SALTS_OK);
      for (size_t i = 0u; i < 3u; ++i) {
        keys[i] = flowie_endurance_next_key(&pub, 123u, i + 1u);
        check_equal(flowie_endurance_publish(&pub, &keys[i]), SALTS_OK);
        check_equal(flowie_endurance_recv_publish_stage(&plain, &keys[i], 1u, 0u, &ids[i]), SALTS_OK);
      }
      check_equal(flowie_endurance_send_control(plain.client, plain.profile->version,
                                               FLOWIE_MQTT_PACKET_PUBACK, ids[0]), SALTS_OK);
      /* Wait for a subsequent PINGRESP so closing cannot race the first PUBACK. */
      check_equal(flowie_endurance_ping(&plain), SALTS_OK);
      flowie_test_cnet_close(plain.client);
      plain.client = FLOWIE_TEST_INVALID_CNET_CLIENT;
      check_equal(flowie_endurance_transition(&plain, FLOWIE_ENDURANCE_STATE_OFFLINE_PERSISTENT),
                  SALTS_OK);
      check_equal(flowie_endurance_wait_connections(flow, 1u), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&plain, port, 1u), SALTS_OK);
      for (size_t i = 1u; i < 3u; ++i) {
        uint16_t replay_id = 0u;
        check_equal(flowie_endurance_recv_publish_stage(&plain, &keys[i], 1u, 1u, &replay_id),
                    SALTS_OK);
        check_equal(replay_id, ids[i]);
        check_equal(flowie_endurance_send_control(plain.client, plain.profile->version,
                                                 FLOWIE_MQTT_PACKET_PUBACK, replay_id), SALTS_OK);
      }
    }

    for (int source = 0; source < 3; ++source) {
      it("ENDURANCE-016 emits one identifier per matching MQTT 5 filter for publisher profile %d", source) {
        static const uint8_t ids[] = {FLOWIE_MQTT_PROPERTY_SUBSCRIPTION_IDENTIFIER, 42u,
                                      FLOWIE_MQTT_PROPERTY_SUBSCRIPTION_IDENTIFIER, 42u};
        const flowie_mqtt_span_t properties = {ids, 2u};
        static const flowie_endurance_client_profile_t legacy = {
            22u, "MQTT 3.1 publisher", "endpub31", FLOWIE_MQTT_VERSION_3_1,
            FLOWIE_ENDURANCE_ROLE_PUBLISHER, 1u, 0u, 0u, FLOWIE_ENDURANCE_READ_NORMAL};
        pub.profile = source == 2 ? &legacy : &FLOWIE_ENDURANCE_PROFILES[source];
        check_equal(flowie_endurance_open_repository(":memory:", &repository), SALTS_OK);
        flow = flowie_endurance_flow_create(port, FLOWIE_ENDURANCE_SEND_HWM_BYTES,
                                             FLOWIE_ENDURANCE_MAX_INFLIGHT_PER_SESSION, repository);
        check_not_null(flow);
        check_equal(flowie_endpoint_core_start(flow), SALTS_OK);
        check_equal(flowie_endurance_connect_at(&pub, port, 0u), SALTS_OK);
        check_equal(flowie_endurance_connect_at(&plain, port, 0u), SALTS_OK);
        for (size_t count = 1u; count <= 2u; ++count) {
          const char *filter = count == 1u ? FLOWIE_ENDURANCE_FILTER : FLOWIE_ENDURANCE_TOPIC;
          check_equal(flowie_endurance_subscribe_options(&plain, filter, 1u, 0u, 0u, properties),
                      SALTS_OK);
          const flowie_endurance_message_key_t key = flowie_endurance_next_key(&pub, 123u, count);
          check_equal(flowie_endurance_publish(&pub, &key), SALTS_OK);
          uint8_t wire[FLOWIE_ENDURANCE_PACKET_CAPACITY];
          size_t n = 0u, used = 0u;
          flowie_mqtt_parse_options_t opt = FLOWIE_MQTT_PARSE_OPTIONS_INIT;
          flowie_mqtt_packet_view_t view = FLOWIE_MQTT_PACKET_VIEW_INIT;
          flowie_mqtt_publish_view_t p = FLOWIE_MQTT_PUBLISH_VIEW_INIT;
          opt.version = FLOWIE_MQTT_VERSION_5;
          check_equal(flowie_endurance_recv_packet(plain.client, wire, sizeof(wire), &n), SALTS_OK);
          check_equal(flowie_mqtt_packet_parse(wire, n, &opt, &view, &used, NULL), FLOWIE_MQTT_PARSE_OK);
          check_equal(flowie_mqtt_publish_parse(&view, &p), FLOWIE_MQTT_PARSE_OK);
          check_equal(p.properties.values.size, count * properties.size);
          check_equal(p.properties.values.data, ids, count * properties.size);
          check_equal(flowie_endurance_send_control(plain.client, opt.version,
                                                   FLOWIE_MQTT_PACKET_PUBACK, p.packet_id), SALTS_OK);
        }
      }
    }

    it("ENDURANCE-017 rejects inbound QoS at the shared session limit until an outbound ACK") {
      static const uint8_t value[] = {'x'};
      uint16_t delivery_id = 0u;
      check_equal(flowie_endurance_open_repository(":memory:", &repository), SALTS_OK);
      flow = flowie_endurance_flow_create(port, FLOWIE_ENDURANCE_SEND_HWM_BYTES, 1u, repository);
      check_not_null(flow);
      check_equal(flowie_endpoint_core_start(flow), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&pub, port, 0u), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&plain, port, 0u), SALTS_OK);
      check_equal(flowie_endurance_subscribe(&plain), SALTS_OK);
      const flowie_endurance_message_key_t key = flowie_endurance_next_key(&pub, 123u, 1u);
      check_equal(flowie_endurance_publish(&pub, &key), SALTS_OK);
      check_equal(flowie_endurance_recv_publish_stage(&plain, &key, 1u, 0u, &delivery_id),
                  SALTS_OK);
      for (uint8_t qos = 1u; qos <= 2u; ++qos) {
        uint16_t inbound_id = 0u;
        flowie_endurance_control_t reply = {0};
        check_equal(flowie_endurance_send_raw_v5(&plain, "reply/a", value, sizeof(value), qos,
                                                NULL, 0u, 0u, &inbound_id), SALTS_OK);
        check_equal(flowie_endurance_recv_control(plain.client, plain.profile->version, &reply),
                    SALTS_OK);
        check_equal(reply.type, qos == 1u ? FLOWIE_MQTT_PACKET_PUBACK : FLOWIE_MQTT_PACKET_PUBREC);
        check_equal(reply.packet_id, inbound_id);
        check_equal(reply.reason_code, 0x97u);
      }
      check_equal(flowie_endurance_send_control(plain.client, plain.profile->version,
                                               FLOWIE_MQTT_PACKET_PUBACK, delivery_id), SALTS_OK);
      check_equal(flowie_endurance_publish_raw_v5(&plain, "reply/a", value, sizeof(value), 1u,
                                                 NULL, 0u), SALTS_OK);
    }

    it("ENDURANCE-009 isolates an expanded PUBLISH at the endpoint limit across QoS 0/1/2") {
      static const uint8_t identifier[] = {FLOWIE_MQTT_PROPERTY_SUBSCRIPTION_IDENTIFIER, 1u};
      /* Fixed header (3), topic length and name (7), empty property length (1).
       * A packet ID and the selected Subscription Identifier each cost two bytes. */
      static const uint8_t payload[FLOWIE_ENDURANCE_PACKET_CAPACITY - 11u] = {1u};
      check_equal(flowie_endurance_open_repository(":memory:", &repository), SALTS_OK);
      flow = flowie_endurance_flow_create(port, FLOWIE_ENDURANCE_SEND_HWM_BYTES,
                                           FLOWIE_ENDURANCE_MAX_INFLIGHT_PER_SESSION, repository);
      check_not_null(flow);
      check_equal(flowie_endpoint_core_start(flow), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&pub, port, 0u), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&plain, port, 0u), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&tagged, port, 0u), SALTS_OK);
      check_equal(flowie_endurance_subscribe_filter_qos(&plain, topic, 2u), SALTS_OK);
      const flowie_mqtt_span_t properties = {identifier, sizeof(identifier)};
      check_equal(flowie_endurance_subscribe_options(&tagged, topic, 2u, 0u, 0u, properties),
                  SALTS_OK);
      for (uint8_t qos = 0u; qos <= 2u; ++qos) {
        const size_t full = sizeof(payload) - (qos == 0u ? 0u : 2u);
        info("qos=%u full_payload_bytes=%zu", (unsigned int)qos, full);
        check_equal(flowie_endurance_publish_raw_v5(&pub, topic, payload, full, qos, NULL, 0u),
                    SALTS_OK);
        check_equal(flowie_endurance_recv_raw_v5(&plain, topic, payload, full, qos), SALTS_OK);
        check_equal(flowie_endurance_wait_fanout_skips(flow, qos + 1u, 0u, 0u, 0u), SALTS_OK);
        /* A second publish proves both connections survived and no oversized copy was sent. */
        check_equal(flowie_endurance_publish_raw_v5(&pub, topic, payload, full - 2u, qos, NULL, 0u),
                    SALTS_OK);
        check_equal(flowie_endurance_recv_raw_v5(&plain, topic, payload, full - 2u, qos), SALTS_OK);
        check_equal(flowie_endurance_recv_raw_v5(&tagged, topic, payload, full - 2u, qos), SALTS_OK);
      }
      check_equal(flowie_endurance_wait_connections(flow, 3u), SALTS_OK);
    }

    it("ENDURANCE-010 rejects the entire send budget before persisting any delivery") {
      /* The two online copies exceed the 8 x 128 byte endpoint budget together.
       * The offline copy must also remain uncommitted. */
      static const uint8_t payload[768] = {1u};
      uint16_t id;
      size_t subscribers = 0u;
      check_equal(flowie_endurance_open_repository(":memory:", &repository), SALTS_OK);
      flow = flowie_endurance_flow_create(port, 128u, 4u, repository);
      check_not_null(flow);
      check_equal(flowie_endpoint_core_start(flow), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&offline, port, 0u), SALTS_OK);
      check_equal(flowie_endurance_subscribe_filter_qos(&offline, topic, 1u), SALTS_OK);
      check_equal(flowie_endurance_disconnect(&offline), SALTS_OK);
      check_equal(flowie_endurance_wait_connections(flow, 0u), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&pub, port, 0u), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&plain, port, 0u), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&tagged, port, 0u), SALTS_OK);
      check_equal(flowie_endurance_subscribe_filter_qos(&plain, topic, 1u), SALTS_OK);
      check_equal(flowie_endurance_subscribe_filter_qos(&tagged, topic, 1u), SALTS_OK);
      check_equal(flowie_endurance_send_raw_v5(&pub, topic, payload, sizeof(payload), 1u,
                                               NULL, 0u, 0u, &id), SALTS_OK);
      check_equal(flowie_endurance_wait_publisher_close(flow, &plain), SALTS_OK);
      check_equal(flowie_protocol_repository_session_visit(repository,
                      flowie_endurance_verify_no_delivery, &subscribers), SALTS_OK);
      check_equal(subscribers, 3u);
      flowie_endpoint_core_snapshot_t snapshot = FLOWIE_ENDPOINT_CORE_SNAPSHOT_INIT;
      check_equal(flowie_endpoint_core_snapshot(flow, &snapshot), SALTS_OK);
      check_equal(snapshot.delivery_store_failures, 0u);
      check_equal(flowie_endurance_disconnect(&plain), SALTS_OK);
      check_equal(flowie_endurance_disconnect(&tagged), SALTS_OK);
      check_equal(flowie_endurance_wait_connections(flow, 0u), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&plain, port, 1u), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&tagged, port, 1u), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&offline, port, 1u), SALTS_OK);
      check_false(flowie_test_cnet_readable(plain.client, 50u));
      check_false(flowie_test_cnet_readable(tagged.client, 50u));
      check_false(flowie_test_cnet_readable(offline.client, 50u));
    }

    it("ENDURANCE-011 counts size skips on retained and offline replay separately from expiry") {
      static const uint8_t payload[64] = {1u};
      static const uint8_t expiry[] = {FLOWIE_MQTT_PROPERTY_MESSAGE_EXPIRY_INTERVAL, 0, 0, 0, 1};
      flowie_endpoint_core_snapshot_t snapshot = FLOWIE_ENDPOINT_CORE_SNAPSHOT_INIT;
      uint16_t id;
      check_equal(flowie_endurance_open_repository(":memory:", &repository), SALTS_OK);
      flow = flowie_endurance_flow_create(port, FLOWIE_ENDURANCE_SEND_HWM_BYTES, 4u, repository);
      check_not_null(flow);
      check_equal(flowie_endpoint_core_start(flow), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&pub, port, 0u), SALTS_OK);
      check_equal(flowie_endurance_send_raw_v5(&pub, topic, payload, sizeof(payload), 1u,
                                               NULL, 0u, 1u, &id), SALTS_OK);
      check_equal(flowie_endurance_publish_ack(&pub, 1u, id), SALTS_OK);
      check_equal(flowie_endurance_connect_with_options(&tagged, port, 0u, NULL, 48u), SALTS_OK);
      check_equal(flowie_endurance_subscribe_filter_qos(&tagged, topic, 1u), SALTS_OK);
      check_equal(flowie_endurance_wait_fanout_skips(flow, 1u, 0u, 0u, 0u), SALTS_OK);
      check_equal(flowie_endurance_disconnect(&tagged), SALTS_OK);
      check_equal(flowie_endurance_wait_connections(flow, 1u), SALTS_OK);
      check_equal(flowie_endurance_publish_raw_v5(&pub, topic, payload, 1u, 1u, expiry,
                                                  sizeof(expiry)), SALTS_OK);
      check_equal(flowie_endurance_publish_raw_v5(&pub, topic, payload, sizeof(payload),
                                                  1u, NULL, 0u), SALTS_OK);
      sleep_ms(1200u);
      check_equal(flowie_endurance_connect_with_options(&tagged, port, 1u, NULL, 48u), SALTS_OK);
      check_equal(flowie_endurance_wait_fanout_skips(flow, 2u, 0u, 0u, 0u), SALTS_OK);
      check_equal(flowie_endpoint_core_snapshot(flow, &snapshot), SALTS_OK);
      check_equal(snapshot.deliveries_expired, 1u);
      check_equal(flowie_endurance_publish_raw_v5(&pub, topic, payload, 2u, 1u, NULL, 0u), SALTS_OK);
      check_equal(flowie_endurance_recv_raw_v5(&tagged, topic, payload, 2u, 1u), SALTS_OK);
    }

    it("ENDURANCE-012 shares one offline slot across ordinary and shared matches per batch") {
      check_equal(flowie_endurance_open_repository(":memory:", &repository), SALTS_OK);
      flow = flowie_endurance_flow_create(port, FLOWIE_ENDURANCE_SEND_HWM_BYTES, 1u, repository);
      check_not_null(flow);
      check_equal(flowie_endpoint_core_start(flow), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&pub, port, 0u), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&plain, port, 0u), SALTS_OK);
      check_equal(flowie_endurance_subscribe_filter_qos(&plain, topic, 1u), SALTS_OK);
      check_equal(flowie_endurance_subscribe_filter_qos(&plain, "$share/work/end/m", 1u), SALTS_OK);
      for (uint8_t round = 1u; round <= 2u; ++round) {
        check_equal(flowie_endurance_disconnect(&plain), SALTS_OK);
        check_equal(flowie_endurance_wait_connections(flow, 1u), SALTS_OK);
        check_equal(flowie_endurance_publish_raw_v5(&pub, topic, &round, 1u, 1u, NULL, 0u),
                    SALTS_OK);
        check_equal(flowie_endurance_wait_fanout_skips(flow, 0u, 0u, round, 0u), SALTS_OK);
        check_equal(flowie_endurance_connect_at(&plain, port, 1u), SALTS_OK);
        check_equal(flowie_endurance_recv_raw_v5(&plain, topic, &round, 1u, 1u), SALTS_OK);
        check_false(flowie_test_cnet_readable(plain.client, 50u));
      }
    }

    it("ENDURANCE-013 rolls back the entire fanout when the second delivery insert fails") {
      static const char reject_second[] =
          "CREATE TRIGGER reject_second BEFORE INSERT ON endurance_deliveries "
          "WHEN EXISTS (SELECT 1 FROM endurance_deliveries) "
          "BEGIN SELECT RAISE(ABORT, 'second copy rejected'); END";
      static const uint8_t payload[] = {1u, 2u};
      flowie_endurance_revisions_t before = {0};
      uint16_t id;
      path = tt_make_temp_file("flowie-fanout", ".sqlite3");
      check_not_null(path);
      check_equal(flowie_endurance_open_repository(path, &repository), SALTS_OK);
      check_equal(repository_execute_sqlite(path, reject_second), SALTS_OK);
      flow = flowie_endurance_flow_create(port, FLOWIE_ENDURANCE_SEND_HWM_BYTES, 4u, repository);
      check_not_null(flow);
      check_equal(flowie_endpoint_core_start(flow), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&pub, port, 0u), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&plain, port, 0u), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&tagged, port, 0u), SALTS_OK);
      check_equal(flowie_endurance_subscribe_filter_qos(&plain, topic, 1u), SALTS_OK);
      check_equal(flowie_endurance_subscribe_filter_qos(&tagged, topic, 1u), SALTS_OK);
      check_equal(flowie_protocol_repository_session_visit(repository,
                      flowie_endurance_save_revision, &before), SALTS_OK);
      check_equal(before.count, 2u);
      check_equal(flowie_endurance_send_raw_v5(&pub, topic, payload, 1u, 1u,
                                               NULL, 0u, 0u, &id), SALTS_OK);
      check_equal(flowie_endurance_wait_publisher_close(flow, &plain), SALTS_OK);
      check_equal(flowie_protocol_repository_session_visit(repository,
                      flowie_endurance_check_rollback, &before), SALTS_OK);
      check_equal(before.count, 0u);
      flowie_endpoint_core_snapshot_t snapshot = FLOWIE_ENDPOINT_CORE_SNAPSHOT_INIT;
      check_equal(flowie_endpoint_core_snapshot(flow, &snapshot), SALTS_OK);
      check_equal(snapshot.delivery_store_failures, 1u);
      check_equal(repository_execute_sqlite(path, "DROP TRIGGER reject_second"), SALTS_OK);
      check_equal(flowie_endurance_disconnect(&plain), SALTS_OK);
      check_equal(flowie_endurance_disconnect(&tagged), SALTS_OK);
      check_equal(flowie_endurance_wait_connections(flow, 0u), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&plain, port, 1u), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&tagged, port, 1u), SALTS_OK);
      check_false(flowie_test_cnet_readable(plain.client, 50u));
      check_false(flowie_test_cnet_readable(tagged.client, 50u));
      flowie_test_cnet_close(pub.client);
      pub = (flowie_endurance_client_t){.profile = &FLOWIE_ENDURANCE_PROFILES[1]};
      check_equal(flowie_endurance_connect_at(&pub, port, 0u), SALTS_OK);
      check_equal(flowie_endurance_publish_raw_v5(&pub, topic, payload, 2u, 1u, NULL, 0u), SALTS_OK);
      check_equal(flowie_endurance_recv_raw_v5(&plain, topic, payload, 2u, 1u), SALTS_OK);
      check_equal(flowie_endurance_recv_raw_v5(&tagged, topic, payload, 2u, 1u), SALTS_OK);
    }

    it("ENDURANCE-014 undoes repeated offline matches on a revision conflict and keeps prior QoS") {
      /* The first append of the double match changes the revision behind the
       * second CAS. Only the pre-existing delivery should survive the rollback. */
      static const char conflict[] =
          "CREATE TRIGGER conflict AFTER INSERT ON endurance_deliveries "
          "WHEN NEW.packet_id = 2 BEGIN UPDATE endurance_sessions SET revision = revision + 1 "
          "WHERE client_id = NEW.client_id; END";
      static const uint8_t payload[] = {1u, 2u, 3u};
      uint16_t id;
      path = tt_make_temp_file("flowie-fanout-cas", ".sqlite3");
      check_not_null(path);
      check_equal(flowie_endurance_open_repository(path, &repository), SALTS_OK);
      check_equal(repository_execute_sqlite(path, conflict), SALTS_OK);
      flow = flowie_endurance_flow_create(port, FLOWIE_ENDURANCE_SEND_HWM_BYTES, 4u, repository);
      check_not_null(flow);
      check_equal(flowie_endpoint_core_start(flow), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&pub, port, 0u), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&plain, port, 0u), SALTS_OK);
      check_equal(flowie_endurance_subscribe_filter_qos(&plain, "end/prior", 1u), SALTS_OK);
      check_equal(flowie_endurance_subscribe_filter_qos(&plain, topic, 1u), SALTS_OK);
      check_equal(flowie_endurance_subscribe_filter_qos(&plain, "$share/work/end/m", 1u), SALTS_OK);
      check_equal(flowie_endurance_disconnect(&plain), SALTS_OK);
      check_equal(flowie_endurance_wait_connections(flow, 1u), SALTS_OK);
      check_equal(flowie_endurance_publish_raw_v5(&pub, "end/prior", payload, 1u, 1u, NULL, 0u),
                  SALTS_OK);
      check_equal(flowie_endurance_send_raw_v5(&pub, topic, payload, 2u, 1u, NULL, 0u, 0u, &id),
                  SALTS_OK);
      check_equal(flowie_endurance_wait_connections(flow, 0u), SALTS_OK);
      flowie_endpoint_core_snapshot_t snapshot = FLOWIE_ENDPOINT_CORE_SNAPSHOT_INIT;
      check_equal(flowie_endpoint_core_snapshot(flow, &snapshot), SALTS_OK);
      check_equal(snapshot.delivery_store_failures, 1u);
      check_equal(repository_execute_sqlite(path, "DROP TRIGGER conflict"), SALTS_OK);
      flowie_test_cnet_close(pub.client);
      pub = (flowie_endurance_client_t){.profile = &FLOWIE_ENDURANCE_PROFILES[1]};
      check_equal(flowie_endurance_connect_at(&pub, port, 0u), SALTS_OK);
      check_equal(flowie_endurance_publish_raw_v5(&pub, topic, payload, 3u, 1u, NULL, 0u), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&plain, port, 1u), SALTS_OK);
      check_equal(flowie_endurance_recv_raw_v5(&plain, "end/prior", payload, 1u, 1u), SALTS_OK);
      check_equal(flowie_endurance_recv_raw_v5(&plain, topic, payload, 3u, 1u), SALTS_OK);
      check_equal(flowie_endurance_recv_raw_v5(&plain, topic, payload, 3u, 1u), SALTS_OK);
      check_false(flowie_test_cnet_readable(plain.client, 50u));
    }
  }
}
