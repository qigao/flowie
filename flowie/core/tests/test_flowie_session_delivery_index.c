#include "session.h"
#include "fanout_batch.h"

#include "tinytest.h"
#include <core/clock.h>
#include <core/error.h>

#include <string.h>

enum {
  FLOWIE_TEST_DELIVERY_SCALE_COUNT = UINT16_MAX,
  FLOWIE_TEST_DELIVERY_SCALE_MAX_MS = 3000,
  FLOWIE_TEST_DELIVERY_WAIT_ACK = 2,
};

static flowie_mqtt_connect_view_t flowie_test_persistent_connect(const char *client_id) {
  static uint8_t expiry_property[] = {
      FLOWIE_MQTT_PROPERTY_SESSION_EXPIRY_INTERVAL, 0u, 0u, 0u, 60u};
  flowie_mqtt_connect_view_t connect = FLOWIE_MQTT_CONNECT_VIEW_INIT;
  connect.version = FLOWIE_MQTT_VERSION_5;
  connect.keep_alive = 30u;
  connect.client_id.data = (const uint8_t *)client_id;
  connect.client_id.size = strlen(client_id);
  connect.properties = (flowie_mqtt_property_block_view_t)FLOWIE_MQTT_PROPERTY_BLOCK_VIEW_INIT;
  connect.properties.values.data = expiry_property;
  connect.properties.values.size = sizeof(expiry_property);
  return connect;
}

static flowie_session_config_t flowie_test_session_config(uint64_t owner_instance_id,
                                                          uint64_t session_id,
                                                          size_t max_inflight) {
  flowie_session_config_t config = FLOWIE_SESSION_CONFIG_INIT;
  config.owner_instance_id = owner_instance_id;
  config.session_id = session_id;
  config.max_subscriptions = 1u;
  config.max_inflight = max_inflight;
  return config;
}

/* Admission normally rejects capacity errors before staging. This fixture
 * fails the third QoS copy so the private batch can be exercised mid-loop. */
typedef struct flowie_test_fanout_s {
  size_t attempts;
  size_t undos;
  uint16_t undone[2];
  int fail_undo;
} flowie_test_fanout_t;

static flowie_test_fanout_t flowie_test_fanout;

static int flowie_test_fanout_stage(flowie_fanout_delivery_t *delivery,
                                     flowie_protocol_delivery_append_t *entry) {
  const size_t attempt = ++flowie_test_fanout.attempts;
  if (attempt == 3u) return SALTS_ENOSPC;
  entry->delivery.packet_id = delivery->packet_id = (uint16_t)attempt;
  return SALTS_OK;
}

static int flowie_test_fanout_undo(flowie_fanout_delivery_t *delivery,
                                    const flowie_protocol_delivery_append_t *entry) {
  const size_t index = flowie_test_fanout.undos++;
  if (index >= 2u || !delivery->qos || delivery->packet_id != entry->delivery.packet_id)
    return SALTS_EPROTO;
  flowie_test_fanout.undone[index] = delivery->packet_id;
  if (flowie_test_fanout.fail_undo) return index == 0u ? SALTS_EIO : SALTS_EBUSY;
  return SALTS_OK;
}

spec("flowie fanout batch staging") {
  static const flowie_fanout_batch_ops_t ops = {flowie_test_fanout_stage, flowie_test_fanout_undo,
                                                NULL};
  before_each() {
    flowie_test_fanout = (flowie_test_fanout_t){0};
  }
  for (int undo_failure = 0; undo_failure <= 1; ++undo_failure) {
    it("undoes only the successful QoS prefix in reverse order, undo failure=%d", undo_failure) {
      flowie_fanout_delivery_t deliveries[] = {
          {.qos = 0u}, {.qos = 1u}, {.qos = 0u}, {.qos = 2u}, {.qos = 1u}, {.qos = 2u}};
      flowie_fanout_batch_result_t result;
      flowie_test_fanout.fail_undo = undo_failure;
      const int rc = flowie_fanout_batch_commit(
          deliveries, sizeof(deliveries) / sizeof(deliveries[0]), 0, NULL, &ops, &result);
      check_equal(rc, undo_failure ? SALTS_EIO : SALTS_ENOSPC);
      check_equal(result.status, SALTS_ENOSPC);
      check_equal(result.undo_status, undo_failure ? SALTS_EIO : SALTS_OK);
      check_equal(result.store_failed, 0);
      check_equal(result.qos_count, 4u);
      check_equal(flowie_test_fanout.attempts, 3u);
      check_equal(flowie_test_fanout.undos, 2u);
      check_equal(flowie_test_fanout.undone[0], 2u);
      check_equal(flowie_test_fanout.undone[1], 1u);
      check_equal(deliveries[1].packet_id, 1u);
      check_equal(deliveries[3].packet_id, 2u);
    }
  }
  it("rejects a missing required repository before touching a delivery") {
    flowie_fanout_delivery_t delivery = {.qos = 1u};
    flowie_fanout_batch_result_t result;
    check_equal(flowie_fanout_batch_commit(&delivery, 1u, 1, NULL, &ops, &result), SALTS_EINVAL);
    check_equal(result.status, SALTS_EINVAL);
    check_equal(flowie_test_fanout.attempts, 0u);
  }
}

spec("flowie session persistence and delivery packet-id index") {
  it("resumes a repository session with Session Present and its subscriptions") {
    static const char client_id[] = "persistent-resume";
    static const char filter[] = "restore/test";
    flowie_protocol_session_row_t row = FLOWIE_PROTOCOL_SESSION_ROW_INIT;
    flowie_protocol_subscription_row_t subscription = {
        {(const uint8_t *)filter, sizeof(filter) - 1u}, 1u, 0u, 0u, 0u, 0u};
    flowie_session_config_t config = flowie_test_session_config(7u, 11u, 8u);
    flowie_mqtt_connect_view_t connect = flowie_test_persistent_connect(client_id);
    flowie_session_connect_result_t result = FLOWIE_SESSION_CONNECT_RESULT_INIT;
    flowie_session_snapshot_t snapshot = FLOWIE_SESSION_SNAPSHOT_INIT;
    flowie_session_owner_t *owner = NULL;
    row.client_id = (flowie_mqtt_span_t){(const uint8_t *)client_id, sizeof(client_id) - 1u};
    row.revision = 1u;
    row.session_id = config.session_id;
    row.session_generation = 1u;
    row.mqtt_version = FLOWIE_MQTT_VERSION_5;
    row.session_expiry_interval = 60u;
    row.next_delivery_packet_id = 1u;
    row.subscriptions = &subscription;
    row.subscription_count = 1u;
    check_equal(flowie_session_owner_repository_restore(&config, &row, &owner), SALTS_OK);
    check_not_null(owner);
    check_equal(flowie_session_owner_connect(owner, &connect, &result), SALTS_OK);
    check_true(result.accepted);
    check_true(result.session_present);
    check_true(result.reply.session_present);
    check_equal(flowie_session_owner_snapshot(owner, &snapshot), SALTS_OK);
    check_equal(snapshot.subscription_count, 1u);
    check_equal(snapshot.session_generation, 2u);
    flowie_session_owner_destroy(owner);
  }

  it("keeps a queued PUBLISH as a first send until the attempt is committed") {
    static const uint8_t publish[] = {0x32u, 7u, 0u, 1u, 'a', 0u, 1u, 0u, 'x'};
    flowie_session_config_t config = flowie_test_session_config(7u, 11u, 8u);
    flowie_mqtt_connect_view_t connect = flowie_test_persistent_connect("queued-resume");
    flowie_protocol_session_row_t row = FLOWIE_PROTOCOL_SESSION_ROW_INIT;
    flowie_session_owner_t *owner = flowie_session_owner_create(&config);
    flowie_session_owner_t *restored = NULL;
    flowie_mqtt_span_t packet = {0};
    uint64_t expiry = 0u;
    uint64_t queued_revision;
    uint16_t id = 0u;
    uint16_t replay_id = 0u;
    int queued = 0;

    check_not_null(owner);
    check_equal(flowie_session_owner_open(owner, &connect), SALTS_OK);
    check_equal(flowie_session_owner_close(owner), SALTS_OK);
    check_equal(flowie_session_owner_delivery_reserve(owner, 1u, &id), SALTS_OK);
    check_equal(flowie_session_owner_delivery_commit_queued(
                    owner, id, (flowie_mqtt_span_t){publish, sizeof(publish)}, 0u), SALTS_OK);
    check_equal(flowie_session_owner_repository_snapshot(owner, &row), SALTS_OK);
    queued_revision = row.revision;
    check_equal(flowie_session_owner_repository_restore(&config, &row, &restored), SALTS_OK);
    flowie_session_owner_repository_snapshot_cleanup(&row);
    flowie_session_owner_destroy(owner);

    for (size_t i = 0u; i < 2u; ++i) {
      check_equal(flowie_session_owner_delivery_replay_at(restored, 0u, 0u, &packet,
                                                         &replay_id, &expiry, &queued), SALTS_OK);
      check_true(queued);
      check_equal(replay_id, id);
      check_equal(packet.data[0], 0x32u);
    }
    check_equal(flowie_session_owner_delivery_start(restored, id), SALTS_OK);
    check_equal(flowie_session_owner_repository_snapshot(restored, &row), SALTS_OK);
    check_equal(row.revision, queued_revision + 1u);
    check_equal(row.deliveries[0].state, FLOWIE_TEST_DELIVERY_WAIT_ACK);
    owner = NULL;
    check_equal(flowie_session_owner_repository_restore(&config, &row, &owner), SALTS_OK);
    flowie_session_owner_repository_snapshot_cleanup(&row);
    flowie_session_owner_destroy(restored);

    check_equal(flowie_session_owner_delivery_replay_at(owner, 0u, 0u, &packet,
                                                       &replay_id, &expiry, &queued), SALTS_OK);
    check_false(queued);
    check_equal(replay_id, id);
    check_equal(packet.data[0], 0x3au);
    flowie_session_owner_destroy(owner);
  }

  it("keeps high-cardinality packet-id reservation within the session lookup budget") {
    flowie_session_config_t config = flowie_test_session_config(
        101u, 103u, FLOWIE_TEST_DELIVERY_SCALE_COUNT);
    flowie_mqtt_connect_view_t connect =
        flowie_test_persistent_connect("delivery-scale");
    flowie_session_snapshot_t snapshot = FLOWIE_SESSION_SNAPSHOT_INIT;
    flowie_session_owner_t *owner = flowie_session_owner_create(&config);
    uint64_t started_at;
    uint64_t elapsed_ms;
    size_t reserved = 0u;
    uint16_t packet_id = 0u;
    int rc = SALTS_OK;

    check_not_null(owner);
    check_equal(flowie_session_owner_open(owner, &connect), SALTS_OK);
    started_at = monotonic_ms();
    for (; reserved < FLOWIE_TEST_DELIVERY_SCALE_COUNT; ++reserved) {
      rc = flowie_session_owner_delivery_reserve(owner, 1u, &packet_id);
      if (rc != SALTS_OK) break;
    }
    elapsed_ms = monotonic_ms() - started_at;
    info("reserved=%zu elapsed_ms=%llu budget_ms=%u", reserved,
         (unsigned long long)elapsed_ms, FLOWIE_TEST_DELIVERY_SCALE_MAX_MS);
    check_equal(rc, SALTS_OK);
    check_equal(reserved, (size_t)FLOWIE_TEST_DELIVERY_SCALE_COUNT);
    check_equal(flowie_session_owner_snapshot(owner, &snapshot), SALTS_OK);
    check_equal(snapshot.inflight_count, (size_t)FLOWIE_TEST_DELIVERY_SCALE_COUNT);
    check_less_equal((size_t)elapsed_ms, (size_t)FLOWIE_TEST_DELIVERY_SCALE_MAX_MS);
    flowie_session_owner_destroy(owner);
  }

  it("keeps a full outbound queue restorable when inbound QoS 1/2 needs storage") {
    static const uint8_t wire[] = {0x32u, 7u, 0u, 1u, 'a', 0u, 1u, 0u, 'x'};
    flowie_session_config_t config = flowie_test_session_config(7u, 11u, 1u);
    flowie_mqtt_connect_view_t connect = flowie_test_persistent_connect("both");
    flowie_session_owner_t *owner = flowie_session_owner_create(&config);
    flowie_session_owner_t *restored = NULL;
    flowie_protocol_session_row_t row = FLOWIE_PROTOCOL_SESSION_ROW_INIT;
    flowie_mqtt_publish_view_t publish = FLOWIE_MQTT_PUBLISH_VIEW_INIT;
    uint16_t id = 0u;
    check_not_null(owner);
    check_equal(flowie_session_owner_open(owner, &connect), SALTS_OK);
    check_equal(flowie_session_owner_delivery_reserve(owner, 1u, &id), SALTS_OK);
    check_equal(id, 1u);
    check_equal(flowie_session_owner_delivery_commit(
                    owner, id, (flowie_mqtt_span_t){wire, sizeof(wire)}, 0u), SALTS_OK);
    publish.packet_id = 42u;
    publish.topic = (flowie_mqtt_span_t){(const uint8_t *)"b", 1u};
    publish.properties = (flowie_mqtt_property_block_view_t)FLOWIE_MQTT_PROPERTY_BLOCK_VIEW_INIT;
    for (uint8_t qos = 1u; qos <= 2u; ++qos) {
      flowie_session_publish_begin_result_t begin = FLOWIE_SESSION_PUBLISH_BEGIN_RESULT_INIT;
      publish.qos = qos;
      check_equal(flowie_session_owner_publish_begin(owner, &publish, &begin), SALTS_OK);
      check_false(begin.admit_application);
      check_true(begin.has_ack);
      check_equal(begin.ack.kind, qos == 1u ? FLOWIE_SESSION_ACK_PUBACK : FLOWIE_SESSION_ACK_PUBREC);
      check_equal(begin.ack.reason_code, 0x97u);
      check_equal(begin.ack.packet_id, publish.packet_id);
    }
    check_equal(flowie_session_owner_repository_snapshot(owner, &row), SALTS_OK);
    check_equal(row.inflight_count, 0u);
    check_equal(row.delivery_count, 1u);
    check_equal(flowie_session_owner_repository_restore(&config, &row, &restored), SALTS_OK);
    flowie_session_owner_repository_snapshot_cleanup(&row);
    flowie_session_owner_destroy(owner);
    flowie_session_owner_destroy(restored);
  }

  it("preserves replay order and packet-id lookup across batch and single expiry") {
    uint8_t wire[] = {0x32u, 12u, 0u, 1u, 'a', 0u, 1u, 5u,
                      FLOWIE_MQTT_PROPERTY_MESSAGE_EXPIRY_INTERVAL, 0u, 0u, 0u, 3u, 'x'};
    flowie_session_config_t config = flowie_test_session_config(7u, 11u, 6u);
    flowie_mqtt_connect_view_t connect = flowie_test_persistent_connect("expiry-order");
    flowie_session_owner_t *owner = flowie_session_owner_create(&config);
    const uint64_t deadlines[] = {1u, 3u, 1u, 2u, 3u, 3u};
    const uint16_t expected[] = {2u, 5u, 6u};
    size_t count = 0u;
    int removed = 0;
    check_not_null(owner);
    check_equal(flowie_session_owner_open(owner, &connect), SALTS_OK);
    for (size_t i = 0u; i < 6u; ++i) {
      uint16_t id = 0u;
      check_equal(flowie_session_owner_delivery_reserve(owner, 1u, &id), SALTS_OK);
      wire[6] = (uint8_t)id;
      check_equal(flowie_session_owner_delivery_commit_queued(
                      owner, id, (flowie_mqtt_span_t){wire, sizeof(wire)}, deadlines[i]), SALTS_OK);
    }
    check_equal(flowie_session_owner_delivery_expire(owner, 1u, &count), SALTS_OK);
    check_equal(count, 2u);
    check_equal(flowie_session_owner_delivery_expire_packet(owner, 4u, 2u, &removed), SALTS_OK);
    check_true(removed);
    for (size_t i = 0u; i < 3u; ++i) {
      flowie_mqtt_span_t packet = {0};
      uint16_t id = 0u;
      uint64_t expiry = 0u;
      int queued = 0;
      check_equal(flowie_session_owner_delivery_replay_at(owner, 0u, 2u, &packet, &id, &expiry,
                                                         &queued), SALTS_OK);
      check_equal(id, expected[i]);
      check_equal(flowie_session_owner_delivery_cancel(owner, id), SALTS_OK);
    }
    flowie_session_owner_destroy(owner);
  }

  it("refuses expiry before moving packets if the resource generation cannot advance") {
    static const uint8_t wire[] = {0x32u, 12u, 0u, 1u, 'a', 0u, 1u, 5u,
                                   FLOWIE_MQTT_PROPERTY_MESSAGE_EXPIRY_INTERVAL, 0u, 0u, 0u, 3u, 'x'};
    flowie_session_config_t config = flowie_test_session_config(7u, 11u, 1u);
    flowie_protocol_delivery_row_t entry = {1u, 1u, FLOWIE_TEST_DELIVERY_WAIT_ACK, 3u,
                                             {wire, sizeof(wire)}};
    flowie_protocol_session_row_t row = FLOWIE_PROTOCOL_SESSION_ROW_INIT;
    flowie_session_owner_t *owner = NULL;
    size_t removed = 0u;
    row.client_id = flowie_test_persistent_connect("expiry-limit").client_id;
    row.revision = UINT64_MAX - 1u;
    row.session_id = config.session_id;
    row.session_generation = 1u;
    row.mqtt_version = FLOWIE_MQTT_VERSION_5;
    row.session_expiry_interval = 60u;
    row.next_delivery_packet_id = 1u;
    row.deliveries = &entry;
    row.delivery_count = 1u;
    check_equal(flowie_session_owner_repository_restore(&config, &row, &owner), SALTS_OK);
    check_equal(flowie_session_owner_delivery_expire(owner, 2u, &removed), SALTS_OK);
    check_equal(removed, 0u);
    check_equal(flowie_session_owner_delivery_expire(owner, 3u, &removed), SALTS_OK);
    check_equal(removed, 1u);
    check_equal(flowie_session_owner_delivery_expire(owner, 4u, &removed), SALTS_OK);
    check_equal(removed, 0u);
    flowie_session_owner_destroy(owner);

    row.revision = UINT64_MAX;
    check_equal(flowie_session_owner_repository_restore(&config, &row, &owner), SALTS_OK);
    check_equal(flowie_session_owner_delivery_expire(owner, 3u, &removed), SALTS_ERANGE);
    check_equal(removed, 0u);
    flowie_protocol_session_row_t kept = FLOWIE_PROTOCOL_SESSION_ROW_INIT;
    check_equal(flowie_session_owner_repository_snapshot(owner, &kept), SALTS_OK);
    check_equal(kept.revision, UINT64_MAX);
    check_equal(kept.delivery_count, 1u);
    check_equal(kept.deliveries[0].packet.size, sizeof(wire));
    check_equal(kept.deliveries[0].packet.data, wire, sizeof(wire));
    flowie_session_owner_repository_snapshot_cleanup(&kept);
    flowie_session_owner_destroy(owner);
  }

  it("keeps packet-id lookup valid after removal and cloning") {
    enum { DELIVERY_COUNT = 8 };
    flowie_session_config_t config =
        flowie_test_session_config(107u, 109u, DELIVERY_COUNT);
    flowie_mqtt_connect_view_t connect =
        flowie_test_persistent_connect("delivery-swap");
    flowie_session_snapshot_t snapshot = FLOWIE_SESSION_SNAPSHOT_INIT;
    flowie_session_owner_t *owner = flowie_session_owner_create(&config);
    flowie_session_owner_t *clone;
    uint16_t packet_ids[DELIVERY_COUNT] = {0};
    static const size_t remaining[] = {0u, 1u, 3u, 4u, 5u, 6u};

    check_not_null(owner);
    check_equal(flowie_session_owner_open(owner, &connect), SALTS_OK);
    for (size_t i = 0u; i < DELIVERY_COUNT; ++i)
      check_equal(flowie_session_owner_delivery_reserve(owner, 1u, &packet_ids[i]),
                  SALTS_OK);
    check_equal(flowie_session_owner_delivery_cancel(owner, packet_ids[2]), SALTS_OK);
    check_equal(flowie_session_owner_delivery_cancel(owner, packet_ids[7]), SALTS_OK);

    clone = flowie_session_owner_clone(owner);
    check_not_null(clone);
    for (size_t i = 0u; i < sizeof(remaining) / sizeof(remaining[0]); ++i)
      check_equal(flowie_session_owner_delivery_cancel(clone, packet_ids[remaining[i]]),
                  SALTS_OK);
    check_equal(flowie_session_owner_snapshot(clone, &snapshot), SALTS_OK);
    check_equal(snapshot.inflight_count, 0u);
    flowie_session_owner_destroy(clone);

    for (size_t i = 0u; i < sizeof(remaining) / sizeof(remaining[0]); ++i)
      check_equal(flowie_session_owner_delivery_cancel(owner, packet_ids[remaining[i]]),
                  SALTS_OK);
    check_equal(flowie_session_owner_snapshot(owner, &snapshot), SALTS_OK);
    check_equal(snapshot.inflight_count, 0u);
    flowie_session_owner_destroy(owner);
  }

  it("wraps packet IDs past an occupied slot and replays in order after a middle PUBACK") {
    flowie_session_config_t config = flowie_test_session_config(113u, 127u, 5u);
    flowie_mqtt_connect_view_t connect = flowie_test_persistent_connect("wrap");
    flowie_protocol_session_row_t row = FLOWIE_PROTOCOL_SESSION_ROW_INIT;
    flowie_session_owner_t *owner = NULL;
    const uint16_t ids[] = {1u, UINT16_MAX, 2u};
    uint8_t wire[] = {0x32u, 7u, 0u, 1u, 'a', 0u, 1u, 0u, 'x'};
    flowie_protocol_delivery_row_t first = {1u, 1u, FLOWIE_TEST_DELIVERY_WAIT_ACK, 0u,
                                             {wire, sizeof(wire)}};
    row.client_id = connect.client_id;
    row.revision = row.session_generation = 1u;
    row.session_id = config.session_id;
    row.mqtt_version = connect.version;
    row.session_expiry_interval = 60u;
    row.next_delivery_packet_id = UINT16_MAX - 1u;
    row.deliveries = &first;
    row.delivery_count = 1u;
    check_equal(flowie_session_owner_repository_restore(&config, &row, &owner), SALTS_OK);
    check_equal(flowie_session_owner_open(owner, &connect), SALTS_OK);
    for (size_t i = 1u; i < 3u; ++i) {
      uint16_t id = 0u;
      check_equal(flowie_session_owner_delivery_reserve(owner, 1u, &id), SALTS_OK);
      check_equal(id, ids[i]);
      wire[5] = (uint8_t)(id >> 8u);
      wire[6] = (uint8_t)id;
      check_equal(flowie_session_owner_delivery_commit(
                      owner, id, (flowie_mqtt_span_t){wire, sizeof(wire)}, 0u), SALTS_OK);
    }

    static const uint8_t ack[] = {0x40u, 2u, 0xffu, 0xffu};
    flowie_mqtt_parse_options_t options = FLOWIE_MQTT_PARSE_OPTIONS_INIT;
    flowie_mqtt_packet_view_t view = FLOWIE_MQTT_PACKET_VIEW_INIT;
    flowie_session_ack_intent_t reply = FLOWIE_SESSION_ACK_INTENT_INIT;
    size_t consumed = 0u;
    options.version = connect.version;
    check_equal(flowie_mqtt_packet_parse(ack, sizeof(ack), &options, &view, &consumed, NULL),
                FLOWIE_MQTT_PARSE_OK);
    check_equal(flowie_session_owner_delivery_ack(owner, &view, &reply), SALTS_OK);
    flowie_session_owner_t *copy = flowie_session_owner_clone(owner);
    check_not_null(copy);
    flowie_session_owner_destroy(owner);
    for (size_t i = 0; i < 2; ++i) {
      flowie_mqtt_span_t packet = {0};
      uint16_t id = 0u;
      uint64_t expiry = 0u;
      int queued = 0;
      check_equal(flowie_session_owner_delivery_replay_at(copy, i, 0u, &packet, &id, &expiry,
                                                         &queued), SALTS_OK);
      check_equal(id, i + 1u);
      check_equal(packet.data[0], 0x3au);
    }
    check_equal(flowie_session_owner_delivery_cancel(copy, 2u), SALTS_OK);
    uint16_t next = 0u;
    check_equal(flowie_session_owner_delivery_reserve(copy, 1u, &next), SALTS_OK);
    check_equal(next, 3u);
    flowie_session_owner_destroy(copy);
  }

  it("rebuilds packet-id lookup from repository deliveries") {
    static const char client_id[] = "delivery-restore";
    static const uint16_t packet_ids[] = {11u, 22u, 33u, 44u};
    static const uint16_t replay_ids[] = {11u, 33u, 44u};
    uint8_t packets[4][9] = {0};
    flowie_protocol_delivery_row_t deliveries[4] = {0};
    flowie_protocol_session_row_t row = FLOWIE_PROTOCOL_SESSION_ROW_INIT;
    flowie_session_config_t config = flowie_test_session_config(113u, 127u, 8u);
    flowie_session_snapshot_t snapshot = FLOWIE_SESSION_SNAPSHOT_INIT;
    flowie_session_owner_t *owner = NULL;

    for (size_t i = 0u; i < sizeof(deliveries) / sizeof(deliveries[0]); ++i) {
      packets[i][0] = 0x32u;
      packets[i][1] = 0x07u;
      packets[i][2] = 0u;
      packets[i][3] = 1u;
      packets[i][4] = 'a';
      packets[i][5] = (uint8_t)(packet_ids[i] >> 8u);
      packets[i][6] = (uint8_t)packet_ids[i];
      packets[i][7] = 0u;
      packets[i][8] = 'x';
      deliveries[i].packet_id = packet_ids[i];
      deliveries[i].qos = 1u;
      deliveries[i].state = FLOWIE_TEST_DELIVERY_WAIT_ACK;
      deliveries[i].packet =
          (flowie_mqtt_span_t){packets[i], sizeof(packets[i])};
    }
    row.client_id =
        (flowie_mqtt_span_t){(const uint8_t *)client_id, sizeof(client_id) - 1u};
    row.revision = 1u;
    row.session_id = 131u;
    row.session_generation = 1u;
    row.mqtt_version = FLOWIE_MQTT_VERSION_5;
    row.keep_alive = 30u;
    row.session_expiry_interval = 60u;
    row.next_delivery_packet_id = packet_ids[3];
    row.deliveries = deliveries;
    row.delivery_count = sizeof(deliveries) / sizeof(deliveries[0]);

    check_equal(flowie_session_owner_repository_restore(&config, &row, &owner), SALTS_OK);
    check_not_null(owner);
    check_equal(flowie_session_owner_delivery_cancel(owner, packet_ids[1]), SALTS_OK);
    check_equal(flowie_session_owner_snapshot(owner, &snapshot), SALTS_OK);
    check_equal(snapshot.resource_generation, row.revision + 1u);
    for (size_t i = 0; i < sizeof(replay_ids) / sizeof(replay_ids[0]); ++i) {
      flowie_mqtt_span_t packet = {0};
      uint16_t packet_id = 0u;
      uint64_t expiry = 0u;
      check_equal(flowie_session_owner_delivery_pending_at_ex(owner, i, 0u, &packet,
                                                              &packet_id, &expiry),
                  SALTS_OK);
      check_equal(packet_id, replay_ids[i]);
    }
    for (size_t i = 0; i < sizeof(replay_ids) / sizeof(replay_ids[0]); ++i)
      check_equal(flowie_session_owner_delivery_cancel(owner, replay_ids[i]), SALTS_OK);
    check_equal(flowie_session_owner_snapshot(owner, &snapshot), SALTS_OK);
    check_equal(snapshot.inflight_count, 0u);
    flowie_session_owner_destroy(owner);

    deliveries[1].packet_id = packet_ids[0];
    packets[1][5] = (uint8_t)(packet_ids[0] >> 8u);
    packets[1][6] = (uint8_t)packet_ids[0];
    owner = NULL;
    check_equal(flowie_session_owner_repository_restore(&config, &row, &owner),
                SALTS_EPROTO);
    check_null(owner);
  }
}
