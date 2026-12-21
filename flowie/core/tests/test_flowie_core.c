#include "flowie.h"
#include "endpoint.h"
#include "endpoint_directory.h"
#include "endpoint_owner_lane.h"
#include "reply_request.h"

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

/* The private directory only borrows these identities. All indexing, binding
 * and ingress validation below use the same implementation as the endpoint. */
struct flowie_endpoint_connection_s {
  flowie_endpoint_link_t link;
};

struct flowie_endpoint_session_s {
  flowie_endpoint_link_t *active;
};

static void flowie_test_link_init(flowie_endpoint_connection_t *client, uint32_t slot,
                                  uint32_t generation, uint64_t temporary_id) {
  memset(client, 0, sizeof(*client));
  client->link.client = client;
  client->link.network = (flowie_connection){slot, generation};
  client->link.route = (flowie_protocol_route_t)FLOWIE_PROTOCOL_ROUTE_INIT;
  client->link.route.protocol = FLOWIE_PROTOCOL_MQTT;
  client->link.route.owner_instance_id = 41u;
  client->link.route.session_id = temporary_id;
  client->link.route.session_generation = 1u;
}

static int flowie_directory_dispatch(void *ctx, flowie_message_t *message,
                                     flowie_publish_result_t *result) {
  return flowie_test_dispatch(NULL, message, result, ctx);
}

suite("Flowie endpoint directory") {
  static flowie_endpoint_directory_t dir;
  static flowie_ingress_t *ingress;

  before_each() {
    flowie_ingress_config_t config = FLOWIE_INGRESS_CONFIG_INIT;
    config.dispatch = flowie_directory_dispatch;
    ingress = flowie_ingress_create(&config);
    check_not_null(ingress);
    check_equal(flowie_directory_init(&dir, 2u, 2u), SALTS_OK);
  }

  after_each() {
    flowie_directory_destroy(&dir);
    flowie_ingress_destroy(ingress);
  }

  it("MQTT-OWNER-003 fences late replies and a late network close after takeover") {
    flowie_endpoint_session_t session = {0};
    flowie_endpoint_connection_t old, replacement, reused;
    flowie_test_link_init(&old, 1u, 10u, 11u);
    flowie_test_link_init(&replacement, 2u, 10u, 12u);
    flowie_test_link_init(&reused, 1u, 11u, 13u);
    const flowie_connection retired = old.link.network;
    flowie_protocol_route_t first = old.link.route;
    first.session_id = 77u;
    flowie_protocol_route_t next = first;
    ++next.session_generation;
    check_equal(flowie_directory_add_client(&dir, &old.link), SALTS_OK);
    check_equal(flowie_directory_add_client(&dir, &replacement.link), SALTS_OK);
    check_equal(flowie_directory_add_client(&dir, &reused.link), SALTS_ENOBUFS);
    check_equal(flowie_directory_bind(&dir, &old.link, ingress, &first, &session, &session.active),
                SALTS_OK);
    check_true(flowie_directory_find_route(&dir, &first) == &old);
    check_equal(flowie_directory_bind(&dir, &replacement.link, ingress, &next, &session,
                                      &session.active), SALTS_OK);
    check_null(old.link.session);
    check_true(session.active == &replacement.link);
    check_null(flowie_directory_find_route(&dir, &first));
    check_true(flowie_directory_find_route(&dir, &next) == &replacement);
    check_true(flowie_directory_find_network(&dir, retired) == &old);
    check_equal(flowie_directory_remove_client(&dir, &old.link), SALTS_OK);
    check_true(flowie_directory_find_route(&dir, &next) == &replacement);
    check_equal(flowie_directory_add_client(&dir, &reused.link), SALTS_OK);
    check_null(flowie_directory_find_network(&dir, retired));
    check_true(flowie_directory_find_network(&dir, reused.link.network) == &reused);
    check_true(replacement.link.session == &session);
    check_equal(flowie_directory_client_count(&dir), 2u);
    flowie_protocol_route_t foreign = next;
    ++foreign.owner_instance_id;
    check_null(flowie_directory_find_route(&dir, &foreign));
    replacement.link.closing = 1;
    check_null(flowie_directory_find_route(&dir, &next));
    check_true(flowie_directory_find_network(&dir, replacement.link.network) == &replacement);
  }

  it("retains both routes if ingress rejects a new binding at capacity") {
    flowie_endpoint_session_t session = {0};
    flowie_endpoint_connection_t old, replacement;
    flowie_test_link_init(&old, 1u, 2u, 11u);
    flowie_test_link_init(&replacement, 2u, 2u, 12u);
    flowie_protocol_route_t first = old.link.route;
    first.session_id = 77u;
    const flowie_protocol_route_t temporary = replacement.link.route;
    check_equal(flowie_directory_add_client(&dir, &old.link), SALTS_OK);
    check_equal(flowie_directory_add_client(&dir, &replacement.link), SALTS_OK);
    flowie_protocol_route_t invalid = first;
    invalid.size = 0u;
    check_equal(flowie_directory_bind(&dir, &old.link, ingress, &invalid, &session, &session.active),
                SALTS_EINVAL);
    check_null(flowie_directory_find_route(&dir, &first));
    check_true(flowie_directory_find_route(&dir, &old.link.route) == &old);
    check_equal(flowie_directory_bind(&dir, &old.link, ingress, &first, &session, &session.active),
                SALTS_OK);
    ++invalid.session_generation;
    check_equal(flowie_directory_bind(&dir, &replacement.link, ingress, &invalid, &session,
                                      &session.active), SALTS_EINVAL);
    check_true(flowie_directory_find_route(&dir, &first) == &old);
    check_true(flowie_directory_find_route(&dir, &temporary) == &replacement);
    check_true(session.active == &old.link);
    check_true(old.link.session == &session);
    check_null(replacement.link.session);
    check_equal(flowie_directory_bind(&dir, &replacement.link, ingress, &first, &session,
                                      &session.active), SALTS_EBUSY);
  }

  it("keeps Client ID lookup consistent on duplicate insert, capacity and removal") {
    flowie_endpoint_session_t a = {0}, b = {0}, c = {0};
    vstr first = vstr_from_buf("device", 6u);
    vstr second = vstr_from_buf("device-b", 8u);
    vstr third = vstr_from_buf("device-c", 8u);
    char same_bytes[] = "device";
    check_equal(flowie_directory_add_session(&dir, first, &a), SALTS_OK);
    check_equal(flowie_directory_add_session(&dir, vstr_from_buf(same_bytes, 6u), &b),
                SALTS_EALREADY);
    check_true(flowie_directory_find_session(&dir, first) == &a);
    check_equal(flowie_directory_add_session(&dir, second, &b), SALTS_OK);
    check_equal(flowie_directory_add_session(&dir, third, &c), SALTS_ENOSPC);
    check_equal(flowie_directory_remove_session(&dir, first, &b), SALTS_ENOENT);
    check_equal(flowie_directory_remove_session(&dir, first, &a), SALTS_OK);
    check_equal(flowie_directory_session_count(&dir), 1u);
    check_true(flowie_directory_session_at(&dir, 0u) == &b);
    check_true(flowie_directory_find_session(&dir, second) == &b);
    check_null(flowie_directory_find_session(&dir, first));
    check_equal(flowie_directory_add_session(&dir, third, &c), SALTS_OK);
  }
}

static void flowie_test_count_packet_release(void *data, void *ctx) {
  (void)data;
  ++*(size_t *)ctx;
}

suite("Flowie reply ownership") {
  static flowie_io_budget_t endpoint, connection;
  static deque_t queue;
  static size_t terminal;
  static flowie_reply_request_t *pending;

  before_each() {
    const flowie_io_budget_config_t limits = {.max_bytes = 4u};
    terminal = 0u;
    pending = NULL;
    check_equal(flowie_io_budget_init(&endpoint, &limits), SALTS_OK);
    check_equal(flowie_io_budget_init(&connection, &limits), SALTS_OK);
    check_equal(flowie_io_budget_open(&endpoint), SALTS_OK);
    check_equal(flowie_io_budget_open(&connection), SALTS_OK);
    check_equal(deque_init_bytes(&queue, sizeof(pending), _Alignof(flowie_reply_request_t *), 1u),
                STL_OK);
  }

  after_each() {
    flowie_io_budget_close(&connection);
    flowie_io_budget_close(&endpoint);
    check_equal(flowie_reply_request_dispose(pending), SALTS_OK);
    while (deque_pop_front(&queue, &pending) == STL_OK)
      check_equal(flowie_reply_request_dispose(pending), SALTS_OK);
    deque_destroy(&queue);
    check_equal(terminal, 0u);
    check_equal(flowie_io_budget_drain(&connection, 0u), SALTS_OK);
    check_equal(flowie_io_budget_drain(&endpoint, 0u), SALTS_OK);
    flowie_io_budget_destroy(&connection);
    flowie_io_budget_destroy(&endpoint);
  }

  it("preserves the first terminal reply when a second push fails after reservation") {
    const uint8_t packet[] = {0xE0u, 0u};
    flowie_io_budget_snapshot_t usage;
    check_equal(flowie_reply_request_create(&endpoint, sizeof(packet), &pending), SALTS_OK);
    check_equal(flowie_reply_request_set_payload(pending, NULL, packet, sizeof(packet)), SALTS_OK);
    pending->preserve_on_terminal_error = 1;
    check_equal(flowie_reply_queue_push(pending, &queue, &connection, &terminal), SALTS_OK);
    pending = NULL;
    check_equal(terminal, 1u);
    check_equal(flowie_reply_request_create(&endpoint, sizeof(packet), &pending), SALTS_OK);
    check_equal(flowie_reply_request_set_payload(pending, NULL, packet, sizeof(packet)), SALTS_OK);
    pending->preserve_on_terminal_error = 1;
    check_equal(flowie_reply_queue_push(pending, &queue, &connection, &terminal), SALTS_ENOSPC);
    check_true(pending->connection_charge.budget == &connection);
    check_equal(flowie_reply_request_dispose(pending), SALTS_OK);
    pending = NULL;
    check_equal(terminal, 1u);
    check_equal(deque_size(&queue), 1u);
    check_equal(flowie_io_budget_snapshot(&endpoint, &usage), SALTS_OK);
    check_equal(usage.messages, 1u);
    check_equal(usage.bytes, sizeof(packet));
    check_equal(flowie_io_budget_snapshot(&connection, &usage), SALTS_OK);
    check_equal(usage.messages, 1u);
    check_equal(usage.bytes, sizeof(packet));

    flowie_io_budget_close(&endpoint);
    flowie_io_budget_close(&connection);
    check_equal(deque_pop_front(&queue, &pending), STL_OK);
    check_equal(flowie_reply_request_make_retainable(pending), SALTS_OK);
    mem_buffer_t *transport = mem_buffer_retain(pending->packet_buffer);
    check_not_null(transport);
    check_equal(flowie_reply_request_dispose(pending), SALTS_OK);
    pending = NULL;
    check_equal(terminal, 0u);
    check_equal(mem_buffer_ref_count(transport), 1u);
    check_equal(memcmp(mem_buffer_const_data(transport), packet, sizeof(packet)), 0);
    mem_buffer_release(transport);
  }

  it("copies a detached payload and leaves the connection uncharged on refusal") {
    static uint8_t backing[] = {0x00u};
    static size_t released;
    uint8_t wire[] = {0xE0u, 0u};
    released = 0u;
    mem_buffer_t *source = mem_wrap_external(backing, sizeof(backing),
                                             flowie_test_count_packet_release, &released);
    check_not_null(source);
    check_equal(flowie_reply_request_create(&endpoint, sizeof(wire), &pending), SALTS_OK);
    check_equal(flowie_reply_request_set_payload(pending, source, wire, 1u), SALTS_EINVAL);
    check_equal(flowie_reply_request_set_payload(pending, source, wire, sizeof(wire)), SALTS_OK);
    mem_buffer_release(source);
    wire[0] = 0u;
    check_equal(released, 1u);
    check_equal((uint8_t)flowie_reply_packet_data(pending)[0], 0xE0u);
    check_equal(flowie_io_budget_acquire(&connection, 4u), SALTS_OK);
    pending->preserve_on_terminal_error = 1;
    check_equal(flowie_reply_queue_push(pending, &queue, &connection, &terminal), SALTS_ENOSPC);
    check_null(pending->connection_charge.budget);
    check_equal(flowie_reply_request_dispose(pending), SALTS_OK);
    pending = NULL;
    check_equal(flowie_io_budget_release(&connection, 4u), SALTS_OK);
    check_equal(deque_size(&queue), 0u);
  }

  it("retains the original span across fanout budget transfer and releases it once") {
    static uint8_t bytes[] = {42u, 0xD0u, 0u};
    static size_t released;
    released = 0u;
    mem_buffer_t *source = mem_wrap_external(bytes, sizeof(bytes), flowie_test_count_packet_release,
                                             &released);
    check_not_null(source);
    check_equal(flowie_reply_request_create(&endpoint, 2u, &pending), SALTS_OK);
    check_equal(flowie_reply_request_set_payload(pending, source, bytes + 1u, 2u), SALTS_OK);
    mem_buffer_release(source);
    check_equal(released, 0u);
    check_true(flowie_reply_packet_data(pending) == (const char *)bytes + 1u);
    check_equal(flowie_reply_packet_size(pending), 2u);
    check_equal(flowie_reply_return_endpoint(pending), SALTS_OK);
    check_equal(flowie_reply_return_endpoint(pending), SALTS_EINVAL);
    check_equal(flowie_io_budget_drain(&endpoint, 0u), SALTS_OK);
    check_equal(flowie_reply_request_dispose(pending), SALTS_OK);
    pending = NULL;
    check_equal(released, 1u);
  }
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

  it("rejects aggregate send byte overflow before allocating the endpoint") {
    flowie_endpoint_config_t config = FLOWIE_ENDPOINT_CONFIG_INIT;
    flowie_endpoint_core_options_t options = FLOWIE_ENDPOINT_CORE_OPTIONS_INIT;
    config.host = "127.0.0.1";
    config.manage_sessions = 1;
    options.on_message = flowie_test_dispatch;
    config.max_connections = 2u;
    config.send_hwm_bytes = SIZE_MAX / 2u + 1u;
    check_equal(flowie_endpoint_core_create("overflow", &config, &options, &endpoint), SALTS_ERANGE);
    check_null(endpoint);
    config.max_connections = 0u;
    config.send_hwm_bytes = SIZE_MAX / FLOWIE_DEFAULT_MAX_CONNECTIONS + 1u;
    check_equal(flowie_endpoint_core_create("defaults", &config, &options, &endpoint), SALTS_ERANGE);
    check_null(endpoint);
    config.max_connections = 2u;
    config.send_hwm_bytes = SIZE_MAX / 2u;
    check_equal(flowie_endpoint_core_create("boundary", &config, &options, &endpoint), SALTS_OK);
    check_not_null(endpoint);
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

  it("rejects retained PUBLISH before local admission in cluster and unmanaged modes") {
    static const uint8_t publish_wire[] = {
        0x31u, 19u, 0x00u, 14u, 'c', 'l', 'u', 's', 't', 'e', 'r', '/', 'f', 'a', 'n', 'o', 'u',
        't', 0x00u, 'o', 'k'};
    flowie_endpoint_config_t config = FLOWIE_ENDPOINT_CONFIG_INIT;
    flowie_endpoint_core_options_t options = FLOWIE_ENDPOINT_CORE_OPTIONS_INIT;
    flowie_execution_binding_t execution = FLOWIE_EXECUTION_BINDING_INIT;
    flowie_endpoint_cluster_binding_t cluster = FLOWIE_ENDPOINT_CLUSTER_BINDING_INIT;
    flowie_endpoint_bindings_t bindings = FLOWIE_ENDPOINT_BINDINGS_INIT;
    flowie_endpoint_core_t *local_endpoint = NULL;
    flowie_endpoint_core_t *cluster_endpoint = NULL;
    flowie_endpoint_core_snapshot_t snapshot = FLOWIE_ENDPOINT_CORE_SNAPSHOT_INIT;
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

    /* One byte cannot admit this packet. The managed control must hit the
     * budget, whereas both unsupported modes must reject before reserving. */
    config.max_connections = 1u;
    config.send_hwm_bytes = 1u;
    check_equal(flowie_endpoint_core_create("full-fanout", &config, &options, &local_endpoint),
                SALTS_OK);
    check_equal(flowie_endpoint_core_start(local_endpoint), SALTS_OK);
    check_equal(flowie_endpoint_core_send_message(local_endpoint, &message), SALTS_ENOSPC);
    check_equal(flowie_endpoint_core_stop(local_endpoint), SALTS_OK);
    flowie_endpoint_core_destroy(local_endpoint);

    config.manage_sessions = 0;
    check_equal(flowie_endpoint_core_create("unmanaged", &config, &options, &local_endpoint),
                SALTS_OK);
    check_equal(flowie_endpoint_core_start(local_endpoint), SALTS_OK);
    check_equal(flowie_endpoint_core_send_message(local_endpoint, &message), SALTS_ENOTSUP);
    check_equal(flowie_endpoint_core_stop(local_endpoint), SALTS_OK);
    check_equal(flowie_endpoint_core_snapshot(local_endpoint, &snapshot), SALTS_OK);
    check_equal(snapshot.sessions, 0u);
    check_equal(snapshot.queued_replies, 0u);
    check_equal(snapshot.connection.in_flight_messages, 0u);
    check_equal(snapshot.connection.in_flight_bytes, 0u);
    flowie_endpoint_core_destroy(local_endpoint);

    config.manage_sessions = 1;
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
    check_equal(flowie_endpoint_core_snapshot(cluster_endpoint, &snapshot), SALTS_OK);
    check_equal(snapshot.sessions, 0u);
    check_equal(snapshot.queued_replies, 0u);
    check_equal(snapshot.connection.in_flight_messages, 0u);
    check_equal(snapshot.connection.in_flight_bytes, 0u);
    flowie_endpoint_core_destroy(cluster_endpoint);
    flowie_message_cleanup(&message);
  }
}
