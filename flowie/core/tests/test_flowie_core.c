#include "flowie.h"
#include "endpoint_owner_lane.h"

#include "tinytest.h"
#include <core/error.h>

#include <stdint.h>
#include <string.h>

static int flowie_test_cluster_connect(void *ctx, uint64_t connection_id,
                                       uint64_t connection_generation,
                                       const flowie_mqtt_connect_view_t *connect,
                                       const flowie_security_principal_t *principal,
                                       const flowie_endpoint_cluster_ingress_t *ingress,
                                       const flowie_endpoint_cluster_socket_port_t *socket_port,
                                       flowie_endpoint_cluster_complete_fn complete,
                                       void *complete_ctx) {
  (void)ctx;
  (void)connection_id;
  (void)connection_generation;
  (void)connect;
  (void)principal;
  (void)ingress;
  (void)socket_port;
  (void)complete;
  (void)complete_ctx;
  return SALTS_ENOTSUP;
}

static int flowie_test_cluster_command(void *ctx, uint64_t connection_id,
                                       uint64_t connection_generation,
                                       flowie_endpoint_cluster_command_t command,
                                       flowie_mqtt_version_t mqtt_version,
                                       flowie_mqtt_span_t client_id, flowie_mqtt_span_t packet,
                                       flowie_endpoint_cluster_complete_fn complete,
                                       void *complete_ctx) {
  (void)ctx;
  (void)connection_id;
  (void)connection_generation;
  (void)command;
  (void)mqtt_version;
  (void)client_id;
  (void)packet;
  (void)complete;
  (void)complete_ctx;
  return SALTS_ENOTSUP;
}

static int flowie_test_cluster_settle(void *ctx, uint64_t connection_id,
                                      uint64_t connection_generation,
                                      flowie_mqtt_version_t mqtt_version,
                                      flowie_mqtt_span_t client_id,
                                      const flowie_protocol_settlement_request_t *settlement,
                                      flowie_endpoint_cluster_complete_fn complete,
                                      void *complete_ctx) {
  (void)ctx;
  (void)connection_id;
  (void)connection_generation;
  (void)mqtt_version;
  (void)client_id;
  (void)settlement;
  (void)complete;
  (void)complete_ctx;
  return SALTS_ENOTSUP;
}

static int flowie_test_cluster_connection_lost(void *ctx, uint64_t connection_id,
                                               uint64_t connection_generation,
                                               flowie_mqtt_version_t mqtt_version,
                                               flowie_mqtt_span_t client_id) {
  (void)ctx;
  (void)connection_id;
  (void)connection_generation;
  (void)mqtt_version;
  (void)client_id;
  return SALTS_OK;
}

static void flowie_test_cluster_detach(void *ctx, uint64_t connection_id,
                                       uint64_t connection_generation) {
  (void)ctx;
  (void)connection_id;
  (void)connection_generation;
}

static int flowie_test_dispatch(flowie_endpoint_core_t *endpoint, flowie_message_t *message,
                                flowie_publish_result_t *result, void *ctx) {
  (void)endpoint;
  (void)message;
  (void)ctx;
  result->status = SALTS_OK;
  result->protocol_settlement = FLOWIE_PROTOCOL_SETTLE_ACCEPTED;
  return SALTS_OK;
}

suite("Flowie public network placement") {
  static flowie_endpoint_core_t *endpoint;

  before_each() { endpoint = NULL; }
  after_each() { flowie_endpoint_core_destroy(endpoint); }

  it("rejects invalid policy, mismatched CPU lists and UDP placement") {
    flowie_endpoint_config_t config = FLOWIE_ENDPOINT_CONFIG_INIT;
    flowie_endpoint_core_options_t options = FLOWIE_ENDPOINT_CORE_OPTIONS_INIT;
    config.host = "127.0.0.1";
    options.on_message = flowie_test_dispatch;
    config.network_policy = (flowie_network_policy_t)2;
    check_equal(flowie_endpoint_core_create("policy", &config, &options, &endpoint), SALTS_EINVAL);
    check_null(endpoint);
    config.network_policy = FLOWIE_NETWORK_ROUND_ROBIN;
    config.network_workers = 2u;
    config.network_cpu_count = 1u;
    check_equal(flowie_endpoint_core_create("cpus", &config, &options, &endpoint), SALTS_EINVAL);
    check_null(endpoint);
    config.network_cpu_count = FLOWIE_MAX_NETWORK_WORKERS + 1u;
    check_equal(flowie_endpoint_core_create("cpus", &config, &options, &endpoint), SALTS_EINVAL);
    config.network_cpu_count = 0u;
    config.network_workers = 1u;
    config.transport = FLOWIE_TRANSPORT_UDP;
    config.network_policy = FLOWIE_NETWORK_LEAST_CONNECTIONS;
    check_equal(flowie_endpoint_core_create("udp", &config, &options, &endpoint), SALTS_ENOTSUP);
    check_null(endpoint);
  }

  it("admits CHttp WS and WSS placement without partitioning the wrapper mailbox") {
    const flowie_transport_t transports[] = {FLOWIE_TRANSPORT_WS, FLOWIE_TRANSPORT_WSS};
    for (size_t index = 0u; index < sizeof(transports) / sizeof(transports[0]); ++index) {
      flowie_endpoint_config_t config = FLOWIE_ENDPOINT_CONFIG_INIT;
      flowie_endpoint_core_options_t options = FLOWIE_ENDPOINT_CORE_OPTIONS_INIT;
      config.host = "127.0.0.1";
      config.path = "/mqtt";
      config.transport = transports[index];
      config.network_workers = 2u;
      config.max_connections = 2u;
      config.network_policy = FLOWIE_NETWORK_LEAST_CONNECTIONS;
      config.max_packet_size = 4096u;
      config.network_command_bytes = 4096u;
      options.on_message = flowie_test_dispatch;
      check_equal(flowie_endpoint_core_create("websocket", &config, &options, &endpoint), SALTS_OK);
      flowie_endpoint_core_destroy(endpoint);
      endpoint = NULL;
      config.network_cpu_count = 2u;
      config.network_cpus[0] = 0u;
      config.network_cpus[1] = 1u;
      check_equal(flowie_endpoint_core_create("websocket-cpu", &config, &options, &endpoint),
                  SALTS_ENOTSUP);
      check_null(endpoint);
      config.network_cpu_count = 0u;
      config.max_connections = 1u;
      check_equal(flowie_endpoint_core_create("websocket-capacity", &config, &options, &endpoint),
                  SALTS_ERANGE);
      check_null(endpoint);
    }
  }

  it("retains its CPU settings and propagates binding failure from start") {
    flowie_endpoint_config_t config = FLOWIE_ENDPOINT_CONFIG_INIT;
    flowie_endpoint_core_options_t options = FLOWIE_ENDPOINT_CORE_OPTIONS_INIT;
    config.host = "127.0.0.1";
    config.network_cpu_count = 1u;
    config.network_cpus[0] = UINT32_MAX;
    options.on_message = flowie_test_dispatch;
    check_equal(flowie_endpoint_core_create("cpu-failure", &config, &options, &endpoint), SALTS_OK);
    /* The source configuration is no longer authoritative after create. */
    config.network_cpu_count = 0u;
#if defined(_WIN32) || defined(__linux__)
    check_equal(flowie_endpoint_core_start(endpoint), SALTS_ERANGE);
#else
    check_equal(flowie_endpoint_core_start(endpoint), SALTS_ENOTSUP);
#endif
    check_equal(flowie_endpoint_core_stop(endpoint), SALTS_OK);
  }
}

suite("Flowie standalone core") {
  group("runtime owner lane identity") {
    it("accepts array members at their stable indices") {
      flowie_endpoint_owner_lane_t lanes[2] = {{.index = 0u}, {.index = 1u}};

      check_true(flowie_owner_lane_is_member(&lanes[0], lanes, 1u));
      check_true(flowie_owner_lane_is_member(&lanes[0], lanes, 2u));
      check_true(flowie_owner_lane_is_member(&lanes[1], lanes, 2u));
    }

    it("rejects a live copy of an owner outside its array") {
      flowie_endpoint_owner_lane_t lanes[1] = {{.index = 0u}};
      flowie_endpoint_owner_lane_t copy = lanes[0];

      check_false(flowie_owner_lane_is_member(&copy, lanes, 1u));
    }

    it("rejects an array member claiming another lane index") {
      flowie_endpoint_owner_lane_t lanes[2] = {{.index = 1u}, {.index = 1u}};

      check_false(flowie_owner_lane_is_member(&lanes[0], lanes, 2u));
    }

    it("rejects out of range indices before indexing the array") {
      flowie_endpoint_owner_lane_t lanes[1] = {{.index = 1u}};

      check_false(flowie_owner_lane_is_member(&lanes[0], lanes, 1u));
      lanes[0].index = SIZE_MAX;
      check_false(flowie_owner_lane_is_member(&lanes[0], lanes, 1u));
    }

    it("rejects missing owners and empty lane storage") {
      flowie_endpoint_owner_lane_t lanes[1] = {{.index = 0u}};

      check_false(flowie_owner_lane_is_member(NULL, lanes, 1u));
      check_false(flowie_owner_lane_is_member(&lanes[0], NULL, 1u));
      check_false(flowie_owner_lane_is_member(&lanes[0], lanes, 0u));
    }
  }

  it("creates without an external product composition root") {
    flowie_endpoint_config_t config = FLOWIE_ENDPOINT_CONFIG_INIT;
    flowie_endpoint_core_options_t options = FLOWIE_ENDPOINT_CORE_OPTIONS_INIT;
    flowie_endpoint_core_t *endpoint = NULL;

    config.host = "127.0.0.1";
    config.port = 1883;
    config.manage_sessions = 1;
    options.on_message = flowie_test_dispatch;
    check_equal(flowie_endpoint_core_create("standalone", &config, &options, &endpoint),
                 SALTS_OK);
    check_not_null(endpoint);
    flowie_endpoint_core_destroy(endpoint);
  }

  it("accepts public stream socket tuning for the CNet transport") {
    flowie_endpoint_config_t config = FLOWIE_ENDPOINT_CONFIG_INIT;
    flowie_endpoint_core_options_t options = FLOWIE_ENDPOINT_CORE_OPTIONS_INIT;
    flowie_endpoint_core_t *endpoint = NULL;

    config.host = "127.0.0.1";
    config.port = 1883;
    config.manage_sessions = 1;
    config.reuse_port = 1;
    config.socket_recv_buffer_bytes = 32768u;
    config.socket_send_buffer_bytes = 65536u;
    config.tcp_keepalive = 1;
    config.tcp_keepalive_idle_ms = 60000u;
    config.tcp_keepalive_interval_ms = 10000u;
    config.tcp_keepalive_count = 3u;
    config.linger = 1;
    config.linger_ms = 250u;
    options.on_message = flowie_test_dispatch;

    check_equal(flowie_endpoint_core_create("tuned", &config, &options, &endpoint), SALTS_OK);
    check_not_null(endpoint);
    flowie_endpoint_core_destroy(endpoint);
  }

  it("owns protocol route and settlement metadata") {
    flowie_message_t message;
    flowie_protocol_route_t route = FLOWIE_PROTOCOL_ROUTE_INIT;
    flowie_protocol_settlement_envelope_t settlement =
        FLOWIE_PROTOCOL_SETTLEMENT_ENVELOPE_INIT;

    flowie_message_init(&message);
    route.protocol = FLOWIE_PROTOCOL_MQTT;
    route.owner_instance_id = 7u;
    route.session_id = 11u;
    route.session_generation = 13u;
    check_equal(flowie_message_set_protocol_route(&message, &route), SALTS_OK);
    settlement.message.protocol = FLOWIE_PROTOCOL_MQTT;
    settlement.message.protocol_version = FLOWIE_MQTT_VERSION_5;
    settlement.message.kind = FLOWIE_PROTOCOL_MESSAGE_DATA;
    settlement.message.qos = FLOWIE_PROTOCOL_QOS_1;
    settlement.message.packet_id = 3u;
    settlement.message.session_generation = route.session_generation;
    settlement.requested_point = FLOWIE_PROTOCOL_SETTLE_ACCEPTED;
    check_equal(flowie_message_set_protocol_settlement(&message, &settlement), SALTS_OK);
    check_equal(flowie_message_complete_protocol_settlement(
                     &message, FLOWIE_PROTOCOL_SETTLE_ACCEPTED),
                 SALTS_OK);
    check_equal(flowie_message_complete_protocol_settlement(
                     &message, FLOWIE_PROTOCOL_SETTLE_ACCEPTED),
                 SALTS_EALREADY);
    flowie_message_cleanup(&message);
  }

  it("rejects PUBLISH fanout in cluster mode with SALTS_ENOTSUP") {
    static const uint8_t publish_wire[] = {
        0x30u, 19u, 0x00u, 14u, 'c', 'l', 'u', 's', 't', 'e', 'r', '/', 'f', 'a', 'n', 'o', 'u',
        't', 0x00u, 'o', 'k'};
    flowie_endpoint_config_t config = FLOWIE_ENDPOINT_CONFIG_INIT;
    flowie_endpoint_core_options_t options = FLOWIE_ENDPOINT_CORE_OPTIONS_INIT;
    flowie_execution_binding_t execution = FLOWIE_EXECUTION_BINDING_INIT;
    flowie_endpoint_cluster_binding_t cluster = FLOWIE_ENDPOINT_CLUSTER_BINDING_INIT;
    flowie_endpoint_bindings_t bindings = FLOWIE_ENDPOINT_BINDINGS_INIT;
    flowie_endpoint_core_t *local_endpoint = NULL;
    flowie_endpoint_core_t *cluster_endpoint = NULL;
    flowie_protocol_origin_t origin = FLOWIE_PROTOCOL_ORIGIN_INIT;
    flowie_message_t message;
    int dummy_ctx = 0;

    config.host = "127.0.0.1";
    config.port = 0;
    config.manage_sessions = 1;
    options.on_message = flowie_test_dispatch;
    execution.kind = FLOWIE_EXECUTION_PRIVATE;

    flowie_message_init(&message);
    message.type = FLOWIE_MQTT_PACKET_PUBLISH;
    message.payload.data = (char *)publish_wire;
    message.payload.len = sizeof(publish_wire);
    origin.protocol = FLOWIE_PROTOCOL_MQTT;
    origin.protocol_version = FLOWIE_MQTT_VERSION_5;
    origin.session_id = 1u;
    check_equal(flowie_message_set_protocol_origin(&message, &origin), SALTS_OK);

    check_equal(flowie_endpoint_core_create("local-fanout", &config, &options, &local_endpoint),
                SALTS_OK);
    check_equal(flowie_endpoint_core_start(local_endpoint), SALTS_OK);
    check_equal(flowie_endpoint_core_send_message(local_endpoint, &message), SALTS_OK);
    check_equal(flowie_endpoint_core_stop(local_endpoint), SALTS_OK);
    flowie_endpoint_core_destroy(local_endpoint);

    cluster.ctx = &dummy_ctx;
    cluster.connect = flowie_test_cluster_connect;
    cluster.command = flowie_test_cluster_command;
    cluster.settle = flowie_test_cluster_settle;
    cluster.connection_lost = flowie_test_cluster_connection_lost;
    cluster.detach = flowie_test_cluster_detach;
    bindings.cluster = &cluster;

    check_equal(flowie_endpoint_core_create_ex("cluster-fanout", &config, &options, &execution,
                                               &bindings, &cluster_endpoint),
                SALTS_OK);
    check_equal(flowie_endpoint_core_start(cluster_endpoint), SALTS_OK);
    check_equal(flowie_endpoint_core_send_message(cluster_endpoint, &message), SALTS_ENOTSUP);
    check_equal(flowie_endpoint_core_stop(cluster_endpoint), SALTS_OK);
    flowie_endpoint_core_destroy(cluster_endpoint);
    flowie_message_cleanup(&message);
  }
}
