#include "session_state.h"
#include "stl_error.h"

#include <cstring>
#include <type_traits>

static_assert(std::is_trivial<flowie_session_owner_t>::value &&
                  std::is_standard_layout<flowie_session_owner_t>::value,
              "Session state shares C storage with the lifecycle and snapshot code");

static int flowie_session_route_check(const flowie_session_owner_t *owner,
                                      const flowie_protocol_route_t *route) {
  if (!route || route->size < sizeof(*route) ||
      route->contract_version != FLOWIE_PROTOCOL_CONTRACT_VERSION)
    return SALTS_EINVAL;
  if (route->protocol != FLOWIE_PROTOCOL_MQTT) return SALTS_EPROTO;
  if (route->owner_instance_id != owner->config.owner_instance_id ||
      route->session_id != owner->config.session_id ||
      route->session_generation != owner->session_generation)
    return SALTS_EBUSY;
  return SALTS_OK;
}

static flowie_session_ack_intent_t flowie_session_ack(flowie_session_ack_kind_t kind,
                                                      uint16_t packet_id) {
  flowie_session_ack_intent_t ack = FLOWIE_SESSION_ACK_INTENT_INIT;
  ack.kind = kind;
  ack.packet_id = packet_id;
  return ack;
}

int flowie_session_ack_control_packet(const flowie_session_ack_intent_t *ack,
                                      flowie_mqtt_version_t version,
                                      flowie_mqtt_control_packet_t *out) {
  flowie_mqtt_control_packet_t packet = FLOWIE_MQTT_CONTROL_PACKET_INIT;
  if (!ack || ack->size < sizeof(*ack) || ack->abi_version != FLOWIE_SESSION_INTERNAL_ABI_V1 ||
      !out || out->size < sizeof(*out) || out->abi_version != FLOWIE_MQTT_PROTOCOL_ABI_V1 ||
      ack->packet_id == 0u || !flowie_mqtt_version_is_supported(version))
    return SALTS_EINVAL;
  switch (ack->kind) {
  case FLOWIE_SESSION_ACK_PUBACK:
    packet.type = FLOWIE_MQTT_PACKET_PUBACK;
    break;
  case FLOWIE_SESSION_ACK_PUBREC:
    packet.type = FLOWIE_MQTT_PACKET_PUBREC;
    break;
  case FLOWIE_SESSION_ACK_PUBREL:
    packet.type = FLOWIE_MQTT_PACKET_PUBREL;
    break;
  case FLOWIE_SESSION_ACK_PUBCOMP:
    packet.type = FLOWIE_MQTT_PACKET_PUBCOMP;
    break;
  default:
    return SALTS_EPROTO;
  }
  if (flowie_mqtt_version_is_3x(version) && ack->reason_code != 0u) return SALTS_EPROTO;
  packet.version = version;
  packet.packet_id = ack->packet_id;
  packet.reason_code = ack->reason_code;
  *out = packet;
  return SALTS_OK;
}

int flowie_session_owner_publish_begin(flowie_session_owner_t *owner,
                                       const flowie_mqtt_publish_view_t *publish,
                                       flowie_session_publish_begin_result_t *out) {
  flowie_session_publish_begin_result_t result{};
  result.size = sizeof(result);
  result.abi_version = FLOWIE_SESSION_INTERNAL_ABI_V1;
  result.ack = FLOWIE_SESSION_ACK_INTENT_INIT;
  // The C mapper populates the complete message on success.
  result.message.size = sizeof(result.message);
  int rc;
  if (!owner || !publish || publish->size < sizeof(*publish) || !out || out->size < sizeof(*out) ||
      out->abi_version != FLOWIE_SESSION_INTERNAL_ABI_V1)
    return SALTS_EINVAL;
  if (!owner->active) return SALTS_EBUSY;
  rc = flowie_publish_message_map(publish, owner->version, owner->config.owner_instance_id,
                                  owner->config.session_id, owner->session_generation,
                                  &result.message);
  if (rc != SALTS_OK) return rc;
  if (publish->qos == 0u) {
    result.admit_application = 1u;
    *out = result;
    return SALTS_OK;
  }
  if (auto *existing = flowie_session_inflight_find(owner, publish->packet_id, nullptr)) {
    if (!publish->duplicate || existing->qos != publish->qos) return SALTS_EPROTO;
    if (existing->state == FLOWIE_SESSION_INFLIGHT_QOS2_RELEASE) {
      result.has_ack = 1u;
      result.ack = flowie_session_ack(FLOWIE_SESSION_ACK_PUBREC, publish->packet_id);
    } else if (existing->can_replay) {
      if (owner->resource_generation == UINT64_MAX) return SALTS_ERANGE;
      existing->can_replay = 0;
      ++owner->resource_generation;
      result.admit_application = 1u;
      std::memcpy(result.exchange, existing->exchange, sizeof(result.exchange));
    }
    *out = result;
    return SALTS_OK;
  }
  if (vec_size(&owner->inflight) >= owner->config.max_inflight) return SALTS_ENOSPC;
  /* Outbound deliveries consume storage, not the peer's Receive Maximum. */
  if (flowie_session_inflight_full(owner)) {
    if (owner->version != FLOWIE_MQTT_VERSION_5) return SALTS_ENOSPC;
    result.has_ack = 1u;
    const auto kind = publish->qos == 1u ? FLOWIE_SESSION_ACK_PUBACK : FLOWIE_SESSION_ACK_PUBREC;
    result.ack = flowie_session_ack(kind, publish->packet_id);
    result.ack.reason_code = FLOWIE_MQTT_REASON_QUOTA_EXCEEDED;
    *out = result;
    return SALTS_OK;
  }
  if (owner->resource_generation == UINT64_MAX) return SALTS_ERANGE;
  {
    flowie_session_inflight_t added{};
    added.packet_id = publish->packet_id;
    added.qos = publish->qos;
    added.state = FLOWIE_SESSION_INFLIGHT_SETTLEMENT;
    if (publish->qos == 2u && !publish->retain &&
        owner->config.settlement.qos2 == FLOWIE_PROTOCOL_SETTLE_PROCESSED) {
      rc = uuid_v4_generate(added.exchange);
      if (rc != SALTS_OK) return rc;
      std::memcpy(result.exchange, added.exchange, sizeof(result.exchange));
    }
    rc = flowie_stl_error(vec_push(&owner->inflight, &added));
    if (rc != SALTS_OK) return rc;
  }
  owner->resource_generation += 1u;
  result.admit_application = 1u;
  *out = result;
  return SALTS_OK;
}

static flowie_protocol_settlement_point_t
flowie_session_required_settlement(const flowie_session_owner_t *owner, uint8_t qos) {
  return qos == 1u ? owner->config.settlement.qos1 : owner->config.settlement.qos2;
}

int flowie_session_owner_publish_settle(flowie_session_owner_t *owner,
                                        const flowie_protocol_route_t *route,
                                        const flowie_protocol_settlement_request_t *request,
                                        flowie_session_ack_intent_t *out) {
  flowie_session_inflight_t *entry;
  flowie_session_ack_intent_t ack;
  size_t index;
  int rc;
  if (!owner || !request || request->size < sizeof(*request) || !out || out->size < sizeof(*out) ||
      out->abi_version != FLOWIE_SESSION_INTERNAL_ABI_V1)
    return SALTS_EINVAL;
  if (!owner->active) return SALTS_EBUSY;
  rc = flowie_session_route_check(owner, route);
  if (rc != SALTS_OK) return rc;
  rc = flowie_protocol_message_validate(&request->message);
  if (rc != SALTS_OK || request->message.protocol != FLOWIE_PROTOCOL_MQTT ||
      request->message.protocol_version != (uint32_t)owner->version ||
      request->message.kind != FLOWIE_PROTOCOL_MESSAGE_DATA || request->message.qos == 0u ||
      request->message.qos > 2u || request->message.packet_id > UINT16_MAX ||
      request->message.session_generation != owner->session_generation ||
      request->message.packet_id == 0u || request->point < FLOWIE_PROTOCOL_SETTLE_RECEIVED ||
      request->point > FLOWIE_PROTOCOL_SETTLE_DURABLE)
    return SALTS_EPROTO;
  entry = flowie_session_inflight_find(owner, static_cast<uint16_t>(request->message.packet_id), &index);
  if (!entry) return SALTS_ENOENT;
  if (entry->qos != request->message.qos) return SALTS_EPROTO;
  if (entry->state != FLOWIE_SESSION_INFLIGHT_SETTLEMENT) return SALTS_EALREADY;
  if (request->status != SALTS_OK) return request->status;
  if (request->point < flowie_session_required_settlement(owner, entry->qos)) return SALTS_EBUSY;
  if (owner->resource_generation == UINT64_MAX) return SALTS_ERANGE;
  if (entry->qos == 1u) {
    ack = flowie_session_ack(FLOWIE_SESSION_ACK_PUBACK, entry->packet_id);
    rc = flowie_stl_error(vec_swap_remove(&owner->inflight, index, nullptr));
    if (rc != SALTS_OK) return rc;
  } else {
    ack = flowie_session_ack(FLOWIE_SESSION_ACK_PUBREC, entry->packet_id);
    entry->state = FLOWIE_SESSION_INFLIGHT_QOS2_RELEASE;
    std::memset(entry->exchange, 0, sizeof(entry->exchange));
  }
  owner->resource_generation += 1u;
  *out = ack;
  return SALTS_OK;
}

int flowie_session_owner_qos2_release(flowie_session_owner_t *owner,
                                      const flowie_protocol_route_t *route, uint16_t packet_id,
                                      flowie_session_ack_intent_t *out) {
  flowie_session_inflight_t *entry;
  flowie_session_ack_intent_t ack;
  size_t index;
  int rc;
  if (!owner || packet_id == 0u || !out || out->size < sizeof(*out) ||
      out->abi_version != FLOWIE_SESSION_INTERNAL_ABI_V1)
    return SALTS_EINVAL;
  if (!owner->active) return SALTS_EBUSY;
  rc = flowie_session_route_check(owner, route);
  if (rc != SALTS_OK) return rc;
  entry = flowie_session_inflight_find(owner, packet_id, &index);
  if (!entry) return SALTS_ENOENT;
  if (entry->qos != 2u || entry->state != FLOWIE_SESSION_INFLIGHT_QOS2_RELEASE) return SALTS_EPROTO;
  if (owner->resource_generation == UINT64_MAX) return SALTS_ERANGE;
  ack = flowie_session_ack(FLOWIE_SESSION_ACK_PUBCOMP, packet_id);
  rc = flowie_stl_error(vec_swap_remove(&owner->inflight, index, nullptr));
  if (rc != SALTS_OK) return rc;
  owner->resource_generation += 1u;
  *out = ack;
  return SALTS_OK;
}
