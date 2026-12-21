#ifndef FLOWIE_TEST_MQTT_BROKER_H
#define FLOWIE_TEST_MQTT_BROKER_H

#include "flowie.h"
#include "endpoint.h"
#include "orm_flow.h"
#include "test_cnet.h"

#include <core/error.h>
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Shared loopback fixture for the MQTT endurance suite and fanout benchmark. */
#define FLOWIE_ENDURANCE_PACKET_CAPACITY 1024u

#define FLOWIE_ENDURANCE_SESSION_EXPIRY_SECONDS 60u

#define FLOWIE_ENDURANCE_STOP_MAX_MS 3000u
#define FLOWIE_ENDURANCE_KEEP_ALIVE_SECONDS 60u
#define FLOWIE_ENDURANCE_RECV_TIMEOUT_MS 5000u
#define FLOWIE_ENDURANCE_SEND_HWM_BYTES (64u * 1024u)
#define FLOWIE_ENDURANCE_MAX_CONNECTIONS 8u
#define FLOWIE_ENDURANCE_MAX_SESSIONS 8u
#define FLOWIE_ENDURANCE_MAX_SUBSCRIPTIONS_PER_SESSION 8u
#define FLOWIE_ENDURANCE_MAX_INFLIGHT_PER_SESSION 8u

typedef enum flowie_endurance_role_e {
  FLOWIE_ENDURANCE_ROLE_PUBLISHER = 1,
  FLOWIE_ENDURANCE_ROLE_SUBSCRIBER
} flowie_endurance_role_t;

typedef enum flowie_endurance_state_e {
  FLOWIE_ENDURANCE_STATE_ABSENT = 0,
  FLOWIE_ENDURANCE_STATE_CONNECTING,
  FLOWIE_ENDURANCE_STATE_ONLINE,
  FLOWIE_ENDURANCE_STATE_SUBSCRIBED,
  FLOWIE_ENDURANCE_STATE_OFFLINE_PERSISTENT,
  FLOWIE_ENDURANCE_STATE_RESUMED,
  FLOWIE_ENDURANCE_STATE_TAKEN_OVER,
  FLOWIE_ENDURANCE_STATE_REMOVED
} flowie_endurance_state_t;

typedef enum flowie_endurance_read_policy_e {
  FLOWIE_ENDURANCE_READ_NORMAL = 0,
  FLOWIE_ENDURANCE_READ_PAUSED
} flowie_endurance_read_policy_t;

typedef struct flowie_endurance_client_profile_s {
  uint32_t id;
  const char *name;
  const char *client_id;
  flowie_mqtt_version_t version;
  flowie_endurance_role_t role;
  uint8_t clean_start;
  uint32_t session_expiry_seconds;
  uint16_t receive_maximum;
  flowie_endurance_read_policy_t read_policy;
} flowie_endurance_client_profile_t;

typedef struct flowie_endurance_client_s {
  const flowie_endurance_client_profile_t *profile;
  flowie_test_cnet_client_t *client;
  flowie_endurance_state_t state;
  uint32_t next_sequence;
} flowie_endurance_client_t;

typedef struct flowie_endurance_control_s {
  flowie_mqtt_packet_type_t type;
  uint8_t session_present;
  uint8_t reason_code;
  uint16_t packet_id;
  uint8_t first_reason_code;
  size_t reason_code_count;
} flowie_endurance_control_t;

typedef struct flowie_endurance_final_snapshot_s {
  flowie_endpoint_core_snapshot_t endpoint;
  uint64_t stop_elapsed_ms;
} flowie_endurance_final_snapshot_t;

typedef struct flowie_endurance_will_s {
  const uint8_t *topic;
  size_t topic_size;
  const uint8_t *payload;
  size_t payload_size;
  uint32_t delay_seconds;
  uint8_t qos;
} flowie_endurance_will_t;

static void flowie_endurance_store_u32(uint8_t *output, uint32_t value) {
  output[0] = (uint8_t)(value >> 24u);
  output[1] = (uint8_t)(value >> 16u);
  output[2] = (uint8_t)(value >> 8u);
  output[3] = (uint8_t)value;
}

static int flowie_endurance_env_size(const char *name, size_t default_value, size_t max_value,
                                     size_t *result) {
  const char *value;
  char *end = NULL;
  unsigned long long parsed;
  if (!name || default_value == 0u || max_value < default_value || !result) return SALTS_EINVAL;
  value = getenv(name);
  if (!value) {
    *result = default_value;
    return SALTS_OK;
  }
  if (value[0] < '1' || value[0] > '9') return SALTS_EINVAL;
  errno = 0;
  parsed = strtoull(value, &end, 10);
  if (errno == ERANGE || !end || *end != '\0' || parsed == 0u || parsed > max_value)
    return SALTS_EINVAL;
  *result = (size_t)parsed;
  return SALTS_OK;
}

static int flowie_endurance_state_transition_allowed(flowie_endurance_state_t before,
                                                     flowie_endurance_state_t after) {
  switch (before) {
  case FLOWIE_ENDURANCE_STATE_ABSENT:
    return after == FLOWIE_ENDURANCE_STATE_CONNECTING;
  case FLOWIE_ENDURANCE_STATE_CONNECTING:
    return after == FLOWIE_ENDURANCE_STATE_ONLINE || after == FLOWIE_ENDURANCE_STATE_RESUMED;
  case FLOWIE_ENDURANCE_STATE_ONLINE:
    return after == FLOWIE_ENDURANCE_STATE_SUBSCRIBED ||
           after == FLOWIE_ENDURANCE_STATE_OFFLINE_PERSISTENT ||
           after == FLOWIE_ENDURANCE_STATE_REMOVED;
  case FLOWIE_ENDURANCE_STATE_SUBSCRIBED:
    return after == FLOWIE_ENDURANCE_STATE_ONLINE ||
           after == FLOWIE_ENDURANCE_STATE_OFFLINE_PERSISTENT ||
           after == FLOWIE_ENDURANCE_STATE_TAKEN_OVER || after == FLOWIE_ENDURANCE_STATE_REMOVED;
  case FLOWIE_ENDURANCE_STATE_OFFLINE_PERSISTENT:
    return after == FLOWIE_ENDURANCE_STATE_CONNECTING;
  case FLOWIE_ENDURANCE_STATE_RESUMED:
    return after == FLOWIE_ENDURANCE_STATE_OFFLINE_PERSISTENT ||
           after == FLOWIE_ENDURANCE_STATE_TAKEN_OVER || after == FLOWIE_ENDURANCE_STATE_REMOVED;
  case FLOWIE_ENDURANCE_STATE_TAKEN_OVER:
    return after == FLOWIE_ENDURANCE_STATE_REMOVED;
  case FLOWIE_ENDURANCE_STATE_REMOVED:
    return after == FLOWIE_ENDURANCE_STATE_CONNECTING;
  default:
    return 0;
  }
}

static int flowie_endurance_transition(flowie_endurance_client_t *client,
                                       flowie_endurance_state_t after) {
  if (!client || !flowie_endurance_state_transition_allowed(client->state, after))
    return SALTS_EPROTO;
  client->state = after;
  return SALTS_OK;
}

static int flowie_endurance_recv_packet(flowie_test_cnet_client_t *client, uint8_t *wire, size_t capacity,
                                        size_t *wire_size) {
  uint32_t remaining = 0u;
  uint32_t multiplier = 1u;
  size_t fixed_size = 1u;
  int rc;
  if (!wire || capacity < 2u || !wire_size) return SALTS_EINVAL;
  *wire_size = 0u;
  rc = flowie_test_cnet_recv_exact(client, wire, 1u);
  if (rc != SALTS_OK) return rc;
  for (;;) {
    uint8_t byte;
    if (fixed_size >= 5u) return SALTS_EPROTO;
    rc = flowie_test_cnet_recv_exact(client, &byte, 1u);
    if (rc != SALTS_OK) return rc;
    wire[fixed_size++] = byte;
    remaining += (uint32_t)(byte & UINT8_C(0x7f)) * multiplier;
    if ((byte & UINT8_C(0x80)) == 0u) break;
    if (multiplier > UINT32_MAX / 128u) return SALTS_EPROTO;
    multiplier *= 128u;
  }
  if ((size_t)remaining > capacity - fixed_size) return SALTS_EMSGSIZE;
  rc = flowie_test_cnet_recv_exact(client, wire + fixed_size, remaining);
  if (rc != SALTS_OK) return rc;
  *wire_size = fixed_size + (size_t)remaining;
  return SALTS_OK;
}

static int flowie_endurance_recv_control(flowie_test_cnet_client_t *client, flowie_mqtt_version_t version,
                                         flowie_endurance_control_t *result) {
  flowie_mqtt_parse_options_t options = FLOWIE_MQTT_PARSE_OPTIONS_INIT;
  flowie_mqtt_packet_view_t packet = FLOWIE_MQTT_PACKET_VIEW_INIT;
  flowie_mqtt_control_packet_view_t control = FLOWIE_MQTT_CONTROL_PACKET_VIEW_INIT;
  uint8_t wire[FLOWIE_ENDURANCE_PACKET_CAPACITY];
  size_t wire_size = 0u;
  size_t consumed = 0u;
  int rc;
  if (!result) return SALTS_EINVAL;
  memset(result, 0, sizeof(*result));
  rc = flowie_endurance_recv_packet(client, wire, sizeof(wire), &wire_size);
  if (rc != SALTS_OK) return rc;
  options.version = version;
  options.max_packet_size = sizeof(wire);
  if (flowie_mqtt_packet_parse(wire, wire_size, &options, &packet, &consumed, NULL) !=
          FLOWIE_MQTT_PARSE_OK ||
      consumed != wire_size ||
      flowie_mqtt_control_packet_parse(&packet, &control) != FLOWIE_MQTT_PARSE_OK)
    return SALTS_EPROTO;
  result->type = control.type;
  result->session_present = control.session_present;
  result->reason_code = control.reason_code;
  result->packet_id = control.packet_id;
  result->reason_code_count = control.reason_codes.size;
  if (control.reason_codes.size != 0u) result->first_reason_code = control.reason_codes.data[0];
  return SALTS_OK;
}

static int flowie_endurance_send_control(flowie_test_cnet_client_t *client, flowie_mqtt_version_t version,
                                         flowie_mqtt_packet_type_t type, uint16_t packet_id) {
  flowie_mqtt_control_packet_t control = FLOWIE_MQTT_CONTROL_PACKET_INIT;
  uint8_t wire[16];
  size_t wire_size = 0u;
  control.version = version;
  control.type = type;
  control.packet_id = packet_id;
  if (flowie_mqtt_control_packet_encode(&control, wire, sizeof(wire), &wire_size) !=
      FLOWIE_MQTT_PARSE_OK)
    return SALTS_EPROTO;
  return flowie_test_cnet_send(client, wire, wire_size);
}

static int flowie_endurance_connect_with_options(flowie_endurance_client_t *client,
                                                 unsigned short port,
                                                 uint8_t expected_session_present,
                                                 const flowie_endurance_will_t *will,
                                                 uint32_t maximum_packet_size) {
  flowie_mqtt_connect_packet_t connect = FLOWIE_MQTT_CONNECT_PACKET_INIT;
  flowie_endurance_control_t connack = {0};
  uint8_t properties[13];
  uint8_t will_properties[5];
  uint8_t wire[FLOWIE_ENDURANCE_PACKET_CAPACITY];
  size_t properties_size = 0u;
  size_t wire_size = 0u;
  int rc;
  if (!client || !client->profile || port == 0u ||
      (will && (client->profile->version != FLOWIE_MQTT_VERSION_5 || !will->topic ||
                will->topic_size == 0u || will->qos > 2u)))
    return SALTS_EINVAL;
  rc = flowie_endurance_transition(client, FLOWIE_ENDURANCE_STATE_CONNECTING);
  if (rc != SALTS_OK) return rc;
  connect.version = client->profile->version;
  connect.clean_start = client->profile->clean_start;
  connect.keep_alive = FLOWIE_ENDURANCE_KEEP_ALIVE_SECONDS;
  connect.client_id = (flowie_mqtt_span_t){(const uint8_t *)client->profile->client_id,
                                           strlen(client->profile->client_id)};
  if (client->profile->version == FLOWIE_MQTT_VERSION_5) {
    if (client->profile->session_expiry_seconds != 0u) {
      properties[properties_size++] = FLOWIE_MQTT_PROPERTY_SESSION_EXPIRY_INTERVAL;
      flowie_endurance_store_u32(properties + properties_size,
                                 client->profile->session_expiry_seconds);
      properties_size += 4u;
    }
    if (client->profile->receive_maximum != 0u) {
      properties[properties_size++] = FLOWIE_MQTT_PROPERTY_RECEIVE_MAXIMUM;
      properties[properties_size++] = (uint8_t)(client->profile->receive_maximum >> 8u);
      properties[properties_size++] = (uint8_t)client->profile->receive_maximum;
    }
    if (maximum_packet_size != 0u) {
      properties[properties_size++] = FLOWIE_MQTT_PROPERTY_MAXIMUM_PACKET_SIZE;
      flowie_endurance_store_u32(properties + properties_size, maximum_packet_size);
      properties_size += 4u;
    }
    connect.properties = (flowie_mqtt_span_t){properties, properties_size};
  }
  if (will) {
    connect.has_will = 1u;
    connect.will_qos = will->qos;
    connect.will_topic = (flowie_mqtt_span_t){will->topic, will->topic_size};
    connect.will_payload = (flowie_mqtt_span_t){will->payload, will->payload_size};
    if (will->delay_seconds != 0u) {
      will_properties[0] = FLOWIE_MQTT_PROPERTY_WILL_DELAY_INTERVAL;
      flowie_endurance_store_u32(will_properties + 1u, will->delay_seconds);
      connect.will_properties = (flowie_mqtt_span_t){will_properties, sizeof(will_properties)};
    }
  }
  if (flowie_mqtt_connect_packet_encode(&connect, wire, sizeof(wire), &wire_size) !=
      FLOWIE_MQTT_PARSE_OK)
    return SALTS_EPROTO;
  client->client = flowie_test_cnet_connect(port);
  if (client->client == FLOWIE_TEST_INVALID_CNET_CLIENT) return SALTS_EIO;
  rc = flowie_test_cnet_send(client->client, wire, wire_size);
  if (rc == SALTS_OK)
    rc = flowie_endurance_recv_control(client->client, client->profile->version, &connack);
  if (rc != SALTS_OK) return rc;
  if (connack.type != FLOWIE_MQTT_PACKET_CONNACK || connack.reason_code != 0u ||
      connack.session_present != expected_session_present)
    return SALTS_EPROTO;
  return flowie_endurance_transition(client, expected_session_present
                                                 ? FLOWIE_ENDURANCE_STATE_RESUMED
                                                 : FLOWIE_ENDURANCE_STATE_ONLINE);
}

static int flowie_endurance_connect_at(flowie_endurance_client_t *client, unsigned short port,
                                       uint8_t expected_session_present) {
  return flowie_endurance_connect_with_options(client, port, expected_session_present, NULL, 0u);
}

static int flowie_endurance_send_raw_v5(flowie_endurance_client_t *client, const char *topic,
                                        const uint8_t *payload, size_t payload_size, uint8_t qos,
                                        const uint8_t *properties, size_t properties_size,
                                        uint8_t retain, uint16_t *packet_id) {
  flowie_mqtt_publish_packet_t publish = FLOWIE_MQTT_PUBLISH_PACKET_INIT;
  uint8_t wire[FLOWIE_ENDURANCE_PACKET_CAPACITY];
  size_t wire_size = 0u;
  if (!client || client->client == FLOWIE_TEST_INVALID_CNET_CLIENT || !topic || !packet_id ||
      (!payload && payload_size != 0u))
    return SALTS_EINVAL;
  *packet_id = qos != 0u ? (uint16_t)((client->next_sequence++ % 60000u) + 1u) : 0u;
  publish.version = FLOWIE_MQTT_VERSION_5;
  publish.qos = qos;
  publish.retain = retain;
  publish.packet_id = *packet_id;
  publish.topic = (flowie_mqtt_span_t){(const uint8_t *)topic, strlen(topic)};
  publish.properties = (flowie_mqtt_span_t){properties, properties_size};
  publish.payload = (flowie_mqtt_span_t){payload, payload_size};
  if (flowie_mqtt_publish_packet_encode(&publish, wire, sizeof(wire), &wire_size) !=
      FLOWIE_MQTT_PARSE_OK)
    return SALTS_EPROTO;
  return flowie_test_cnet_send(client->client, wire, wire_size);
}

static int flowie_endurance_publish_ack(flowie_endurance_client_t *client, uint8_t qos,
                                         uint16_t packet_id) {
  flowie_endurance_control_t ack = {0};
  const flowie_mqtt_version_t version = client->profile->version;
  int rc = flowie_endurance_recv_control(client->client, version, &ack);
  if (rc != SALTS_OK) return rc;
  if (ack.type != (qos == 1u ? FLOWIE_MQTT_PACKET_PUBACK : FLOWIE_MQTT_PACKET_PUBREC) ||
      ack.packet_id != packet_id || ack.reason_code >= UINT8_C(0x80))
    return SALTS_EPROTO;
  if (qos == 1u) return ack.reason_code == 0u ? SALTS_OK : SALTS_EPROTO;
  rc = flowie_endurance_send_control(client->client, version, FLOWIE_MQTT_PACKET_PUBREL, packet_id);
  if (rc != SALTS_OK) return rc;
  rc = flowie_endurance_recv_control(client->client, version, &ack);
  if (rc != SALTS_OK) return rc;
  return ack.type == FLOWIE_MQTT_PACKET_PUBCOMP && ack.packet_id == packet_id &&
                 ack.reason_code < UINT8_C(0x80)
             ? SALTS_OK
             : SALTS_EPROTO;
}

static int flowie_endurance_publish_raw_v5(flowie_endurance_client_t *client, const char *topic,
                                           const uint8_t *payload, size_t payload_size, uint8_t qos,
                                           const uint8_t *properties, size_t properties_size) {
  uint16_t packet_id;
  int rc = flowie_endurance_send_raw_v5(client, topic, payload, payload_size, qos, properties,
                                        properties_size, 0u, &packet_id);
  if (rc != SALTS_OK || qos == 0u) return rc;
  return flowie_endurance_publish_ack(client, qos, packet_id);
}

static int flowie_endurance_recv_raw_v5_at(flowie_endurance_client_t *client,
                                            const char *expected_topic, const uint8_t *expected_payload,
                                            size_t expected_payload_size, uint8_t expected_qos,
                                            uint64_t *received_at_ns) {
  flowie_mqtt_parse_options_t options = FLOWIE_MQTT_PARSE_OPTIONS_INIT;
  flowie_mqtt_packet_view_t packet = FLOWIE_MQTT_PACKET_VIEW_INIT;
  flowie_mqtt_publish_view_t publish = FLOWIE_MQTT_PUBLISH_VIEW_INIT;
  uint8_t wire[FLOWIE_ENDURANCE_PACKET_CAPACITY];
  size_t wire_size = 0u;
  size_t consumed = 0u;
  int rc;
  if (!client || client->client == FLOWIE_TEST_INVALID_CNET_CLIENT || !expected_topic)
    return SALTS_EINVAL;
  rc = flowie_endurance_recv_packet(client->client, wire, sizeof(wire), &wire_size);
  if (rc != SALTS_OK) return rc;
  if (received_at_ns) *received_at_ns = hrtime();
  options.version = FLOWIE_MQTT_VERSION_5;
  options.max_packet_size = sizeof(wire);
  if (flowie_mqtt_packet_parse(wire, wire_size, &options, &packet, &consumed, NULL) !=
          FLOWIE_MQTT_PARSE_OK ||
      consumed != wire_size ||
      flowie_mqtt_publish_parse(&packet, &publish) != FLOWIE_MQTT_PARSE_OK ||
      publish.qos != expected_qos || publish.topic.size != strlen(expected_topic) ||
      memcmp(publish.topic.data, expected_topic, publish.topic.size) != 0 ||
      publish.payload.size != expected_payload_size ||
      (expected_payload_size != 0u &&
       memcmp(publish.payload.data, expected_payload, expected_payload_size) != 0))
    return SALTS_EPROTO;
  if (expected_qos == 2u) {
    flowie_endurance_control_t release = {0};
    rc = flowie_endurance_send_control(client->client, options.version,
                                       FLOWIE_MQTT_PACKET_PUBREC, publish.packet_id);
    if (rc != SALTS_OK) return rc;
    rc = flowie_endurance_recv_control(client->client, options.version, &release);
    if (rc != SALTS_OK) return rc;
    if (release.type != FLOWIE_MQTT_PACKET_PUBREL || release.packet_id != publish.packet_id ||
        release.reason_code != 0u)
      return SALTS_EPROTO;
    return flowie_endurance_send_control(client->client, options.version,
                                         FLOWIE_MQTT_PACKET_PUBCOMP, publish.packet_id);
  }
  return expected_qos == 1u
             ? flowie_endurance_send_control(client->client, FLOWIE_MQTT_VERSION_5,
                                             FLOWIE_MQTT_PACKET_PUBACK, publish.packet_id)
             : SALTS_OK;
}

static int flowie_endurance_subscribe_options(flowie_endurance_client_t *client, const char *filter,
                                               uint8_t qos, uint8_t no_local, uint8_t retain_handling,
                                               flowie_mqtt_span_t properties) {
  flowie_mqtt_subscription_t subscription = {0};
  flowie_mqtt_subscribe_packet_t subscribe = FLOWIE_MQTT_SUBSCRIBE_PACKET_INIT;
  flowie_endurance_control_t suback = {0};
  uint8_t wire[FLOWIE_ENDURANCE_PACKET_CAPACITY];
  size_t wire_size = 0u;
  int rc;
  if (!client || !filter || !filter[0] ||
      client->profile->role != FLOWIE_ENDURANCE_ROLE_SUBSCRIBER ||
      (client->state != FLOWIE_ENDURANCE_STATE_ONLINE &&
       client->state != FLOWIE_ENDURANCE_STATE_SUBSCRIBED) || qos > 2u)
    return SALTS_EINVAL;
  subscription.filter = (flowie_mqtt_span_t){(const uint8_t *)filter, strlen(filter)};
  subscription.qos = qos;
  subscription.no_local = no_local;
  subscription.retain_handling = retain_handling;
  subscribe.version = client->profile->version;
  subscribe.properties = properties;
  subscribe.packet_id = 1u;
  subscribe.subscriptions = &subscription;
  subscribe.subscription_count = 1u;
  if (flowie_mqtt_subscribe_packet_encode(&subscribe, wire, sizeof(wire), &wire_size) !=
      FLOWIE_MQTT_PARSE_OK)
    return SALTS_EPROTO;
  rc = flowie_test_cnet_send(client->client, wire, wire_size);
  if (rc == SALTS_OK)
    rc = flowie_endurance_recv_control(client->client, client->profile->version, &suback);
  if (rc != SALTS_OK || suback.type != FLOWIE_MQTT_PACKET_SUBACK ||
      suback.packet_id != subscribe.packet_id || suback.reason_code_count != 1u ||
      suback.first_reason_code != qos)
    return SALTS_EPROTO;
  if (client->state == FLOWIE_ENDURANCE_STATE_SUBSCRIBED) return SALTS_OK;
  return flowie_endurance_transition(client, FLOWIE_ENDURANCE_STATE_SUBSCRIBED);
}

static int flowie_endurance_subscribe_filter_qos(flowie_endurance_client_t *client,
                                                 const char *filter, uint8_t qos) {
  return flowie_endurance_subscribe_options(client, filter, qos, 0u, 0u, (flowie_mqtt_span_t){0});
}

static int flowie_endurance_ping(flowie_endurance_client_t *client) {
  flowie_endurance_control_t pong = {0};
  uint8_t ping[2];
  size_t written = 0u;
  if (flowie_mqtt_pingreq_encode(client->profile->version, ping, sizeof(ping), &written) !=
      FLOWIE_MQTT_PARSE_OK)
    return SALTS_EPROTO;
  int rc = flowie_test_cnet_send(client->client, ping, written);
  if (rc != SALTS_OK) return rc;
  rc = flowie_endurance_recv_control(client->client, client->profile->version, &pong);
  if (rc != SALTS_OK) return rc;
  return pong.type == FLOWIE_MQTT_PACKET_PINGRESP ? SALTS_OK : SALTS_EPROTO;
}

static int flowie_endurance_fanout(flowie_endpoint_core_t *endpoint, flowie_message_t *message,
                                   flowie_publish_result_t *result, void *ctx) {
  (void)ctx;
  result->status = flowie_endpoint_core_send_message(endpoint, message);
  return result->status;
}

static flowie_endpoint_core_t *
flowie_test_broker_create(unsigned short port, size_t send_hwm_bytes, size_t max_inflight_per_session,
                          size_t max_connections, size_t max_sessions,
                          flowie_protocol_repository_t *repository) {
  flowie_endpoint_config_t config = FLOWIE_ENDPOINT_CONFIG_INIT;
  flowie_endpoint_core_options_t options = FLOWIE_ENDPOINT_CORE_OPTIONS_INIT;
  flowie_endpoint_core_t *endpoint = NULL;
  if (port == 0u || send_hwm_bytes == 0u || max_inflight_per_session == 0u) return NULL;
  config.host = "127.0.0.1";
  config.port = (int)port;
  config.max_packet_size = FLOWIE_ENDURANCE_PACKET_CAPACITY;
  config.max_connections = max_connections;
  config.coroutine_stack_size = FLOWIE_MIN_COROUTINE_STACK_SIZE;
  config.recv_timeout_ms = FLOWIE_ENDURANCE_RECV_TIMEOUT_MS;
  config.send_hwm_bytes = send_hwm_bytes;
  config.manage_sessions = 1;
  config.max_sessions = max_sessions;
  config.max_subscriptions_per_session = FLOWIE_ENDURANCE_MAX_SUBSCRIPTIONS_PER_SESSION;
  config.max_inflight_per_session = max_inflight_per_session;
  options.on_message = flowie_endurance_fanout;
  if (repository) {
    flowie_execution_binding_t execution = FLOWIE_EXECUTION_BINDING_INIT;
    flowie_endpoint_persistence_binding_t persistence = FLOWIE_ENDPOINT_PERSISTENCE_BINDING_INIT;
    flowie_endpoint_bindings_t bindings = FLOWIE_ENDPOINT_BINDINGS_INIT;
    persistence.repository = repository;
    bindings.persistence = &persistence;
    return flowie_endpoint_core_create_ex("mqtt-endurance", &config, &options, &execution,
                                          &bindings, &endpoint) == SALTS_OK ? endpoint : NULL;
  }
  return flowie_endpoint_core_create("mqtt-endurance", &config, &options, &endpoint) == SALTS_OK
             ? endpoint
             : NULL;
}

static flowie_endpoint_core_t *
flowie_endurance_flow_create(unsigned short port, size_t send_hwm_bytes,
                             size_t max_inflight_per_session,
                             flowie_protocol_repository_t *repository) {
  return flowie_test_broker_create(port, send_hwm_bytes, max_inflight_per_session,
                                   FLOWIE_ENDURANCE_MAX_CONNECTIONS, FLOWIE_ENDURANCE_MAX_SESSIONS,
                                   repository);
}

static int flowie_endurance_stop_drained(flowie_endpoint_core_t *endpoint, size_t expected_sessions,
                                         flowie_endurance_final_snapshot_t *result) {
  int rc;
  uint64_t stopped_at;
  if (!endpoint || !result) return SALTS_EINVAL;
  memset(result, 0, sizeof(*result));
  result->endpoint = (flowie_endpoint_core_snapshot_t)FLOWIE_ENDPOINT_CORE_SNAPSHOT_INIT;
  stopped_at = monotonic_ms();
  rc = flowie_endpoint_core_stop(endpoint);
  result->stop_elapsed_ms = monotonic_ms() - stopped_at;
  if (rc != SALTS_OK) return rc;
  if (result->stop_elapsed_ms > FLOWIE_ENDURANCE_STOP_MAX_MS) return SALTS_ETIMEDOUT;
  rc = flowie_endpoint_core_snapshot(endpoint, &result->endpoint);
  if (rc != SALTS_OK) return rc;
  if (result->endpoint.connection.state != FLOWIE_CONNECTION_STOPPED ||
      result->endpoint.connection.connections_current != 0u ||
      result->endpoint.connection.in_flight_messages != 0u ||
      result->endpoint.connection.in_flight_bytes != 0u || result->endpoint.queued_replies != 0u ||
      result->endpoint.sessions != expected_sessions)
    return SALTS_EPROTO;
  return SALTS_OK;
}

static int flowie_endurance_open_repository(const char *path, flowie_protocol_repository_t **out) {
  orm_config_t database;
  orm_option_t option = {0};
  flowie_protocol_repository_config_t config = FLOWIE_PROTOCOL_REPOSITORY_CONFIG_INIT;
  orm_config(&database);
  option.keyword = orm_view("filename");
  option.value = orm_view(path);
  database.driver = orm_view("sqlite");
  database.options = &option;
  database.option_count = 1u;
  config.database = &database;
  config.namespace_name = "endurance";
  config.create_schema = 1;
  config.limits.max_sessions = FLOWIE_ENDURANCE_MAX_SESSIONS;
  config.limits.max_subscriptions_per_session = FLOWIE_ENDURANCE_MAX_SUBSCRIPTIONS_PER_SESSION;
  config.limits.max_inflight_per_session = FLOWIE_ENDURANCE_MAX_INFLIGHT_PER_SESSION;
  config.limits.max_retained_messages = FLOWIE_ENDURANCE_MAX_SESSIONS;
  config.limits.max_client_id_size = 128u;
  config.limits.max_topic_size = 256u;
  config.limits.max_packet_size = FLOWIE_ENDURANCE_PACKET_CAPACITY;
  return flowie_protocol_repository_open(&config, out);
}

#endif
