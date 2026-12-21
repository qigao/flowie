#include "session_state.h"
#include "stl_error.h"

#include <cstring>

namespace {

int read_interval(const flowie_mqtt_property_block_view_t &block,
                  flowie_mqtt_property_id_t id, uint32_t &value) {
  flowie_mqtt_property_iterator_t iterator = FLOWIE_MQTT_PROPERTY_ITERATOR_INIT;
  flowie_mqtt_property_view_t property = FLOWIE_MQTT_PROPERTY_VIEW_INIT;
  int rc = flowie_mqtt_property_iterator_init(&block, &iterator);
  if (rc != FLOWIE_MQTT_PARSE_OK) return SALTS_EPROTO;
  bool found = false;
  while ((rc = flowie_mqtt_property_iterator_next(&iterator, &property)) == FLOWIE_MQTT_PARSE_OK) {
    if (property.identifier != id) continue;
    if (found) return SALTS_EPROTO;
    value = property.integer;
    found = true;
  }
  return rc == FLOWIE_MQTT_PARSE_NEED_MORE ? SALTS_OK : SALTS_EPROTO;
}

void clear_session_data(flowie_session_owner_t &owner) {
  flowie_session_subscriptions_clear(&owner.subscriptions);
  vec_clear(&owner.inflight);
  flowie_delivery_queue_clear(&owner.outbound);
}

int retain_exchanges(flowie_session_owner_t &owner) {
  size_t index = 0;
  while (index < vec_size(&owner.inflight)) {
    auto *entry = static_cast<flowie_session_inflight_t *>(vec_at(&owner.inflight, index));
    if (entry->state == FLOWIE_SESSION_INFLIGHT_QOS2_RELEASE ||
        flowie_session_has_exchange(entry->exchange)) {
      entry->can_replay = entry->state == FLOWIE_SESSION_INFLIGHT_SETTLEMENT;
      ++index;
    } else {
      const int rc = flowie_stl_error(vec_swap_remove(&owner.inflight, index, nullptr));
      if (rc != SALTS_OK) return rc;
    }
  }
  return SALTS_OK;
}

// Copy every borrowed CONNECT field before replacing the live Will. No
// allocation or validation may fail after the transfer starts.
int install_connect_fields(flowie_session_owner_t &owner,
                           const flowie_mqtt_connect_view_t &connect, uint32_t will_delay) {
  struct Field {
    tstr &destination;
    flowie_mqtt_span_t source;
    bool needed;
    tstr copy = nullptr;
  };
  const bool has_will = connect.will_topic.size != 0;
  Field fields[] = {
      {owner.client_id, connect.client_id, !owner.initialized},
      {owner.will_topic, connect.will_topic, has_will},
      {owner.will_properties, connect.will_properties.values, has_will},
      {owner.will_payload, connect.will_payload, has_will},
  };
  for (auto &field : fields) {
    if (!field.needed) continue;
    field.copy = tstr_new_len(field.source.data, field.source.size);
    if (!field.copy) {
      for (auto &pending : fields) tstr_freep(&pending.copy);
      return SALTS_ENOMEM;
    }
  }

  flowie_session_will_clear(&owner);
  for (const auto &field : fields)
    if (field.needed) field.destination = field.copy;
  if (has_will) {
    owner.will_delay_interval = will_delay;
    owner.has_will = 1u;
    owner.will_qos = connect.will_qos;
    owner.will_retain = connect.will_retain;
  }
  return SALTS_OK;
}

flowie_mqtt_span_t borrowed_span(tstr value) {
  return {reinterpret_cast<const uint8_t *>(value), value ? tstr_len(value) : 0u};
}

flowie_protocol_route_t empty_route() {
  flowie_protocol_route_t route{};
  route.size = sizeof(route);
  route.contract_version = FLOWIE_PROTOCOL_CONTRACT_VERSION;
  return route;
}

int open_session(flowie_session_owner_t *owner,
                 const flowie_mqtt_connect_view_t *connect,
                 bool allow_active) {
  if (!owner || !connect || connect->size < sizeof(*connect) ||
      connect->abi_version != FLOWIE_MQTT_PROTOCOL_ABI_V1 ||
      connect->properties.size < sizeof(connect->properties) ||
      connect->properties.abi_version != FLOWIE_MQTT_PROTOCOL_ABI_V1 ||
      !flowie_mqtt_version_is_supported(connect->version) ||
      (!connect->client_id.data && connect->client_id.size != 0u))
    return SALTS_EINVAL;
  if (owner->active && !allow_active) return SALTS_EALREADY;
  if (connect->client_id.size == 0u) return SALTS_ENOTSUP;
  if (connect->client_id.size > UINT16_MAX) return SALTS_EMSGSIZE;
  if (!flowie_mqtt_utf8_validate(connect->client_id)) return SALTS_EPROTO;
  if (owner->initialized &&
      (tstr_len(owner->client_id) != connect->client_id.size ||
       std::memcmp(owner->client_id, connect->client_id.data, connect->client_id.size) != 0))
    return SALTS_EPROTO;
  if (owner->initialized && owner->version != connect->version && !connect->clean_start)
    return SALTS_EPROTO;
  if (owner->session_generation == UINT64_MAX || owner->resource_generation == UINT64_MAX)
    return SALTS_ERANGE;
  uint32_t expiry = 0;
  uint32_t will_delay = 0;
  if (flowie_mqtt_version_is_3x(connect->version)) {
    expiry = connect->clean_start ? 0u : UINT32_MAX;
  } else {
    if (connect->properties.values.size) {
      const int rc = read_interval(connect->properties, FLOWIE_MQTT_PROPERTY_SESSION_EXPIRY_INTERVAL,
                                   expiry);
      if (rc != SALTS_OK) return rc;
    }
    if (connect->will_topic.size && connect->will_properties.values.size) {
      const int rc = read_interval(connect->will_properties, FLOWIE_MQTT_PROPERTY_WILL_DELAY_INTERVAL,
                                   will_delay);
      if (rc != SALTS_OK) return rc;
    }
  }
  const int rc = install_connect_fields(*owner, *connect, will_delay);
  if (rc != SALTS_OK) return rc;
  if (connect->clean_start) clear_session_data(*owner);
  owner->version = connect->version;
  owner->keep_alive = connect->keep_alive;
  owner->session_expiry_interval = expiry;
  owner->clean_start = connect->clean_start;
  owner->session_generation += 1u;
  owner->resource_generation += 1u;
  owner->initialized = 1u;
  owner->active = 1u;
  return SALTS_OK;
}

int connect_session(flowie_session_owner_t *owner, const flowie_mqtt_connect_view_t *connect,
                    flowie_session_connect_result_t *out, bool allow_active) {
  if (!owner || !connect || connect->size < sizeof(*connect) ||
      connect->abi_version != FLOWIE_MQTT_PROTOCOL_ABI_V1 || !out || out->size < sizeof(*out) ||
      out->abi_version != FLOWIE_SESSION_INTERNAL_ABI_V1)
    return SALTS_EINVAL;

  flowie_session_connect_result_t result{};
  result.size = sizeof(result);
  result.abi_version = FLOWIE_SESSION_INTERNAL_ABI_V1;
  result.route = empty_route();
  result.reply = FLOWIE_MQTT_CONTROL_PACKET_INIT;
  const bool initialized = owner->initialized != 0u;
  result.reply.type = FLOWIE_MQTT_PACKET_CONNACK;
  result.reply.version = connect->version;
  int rc = open_session(owner, connect, allow_active);
  if (rc == SALTS_OK) {
    result.accepted = 1u;
    result.session_present = initialized && !connect->clean_start;
    result.reply.session_present =
        connect->version == FLOWIE_MQTT_VERSION_3_1 ? 0u : result.session_present;
    rc = flowie_session_owner_route(owner, &result.route);
    if (rc != SALTS_OK) return rc;
    *out = result;
    return SALTS_OK;
  }

  result.close_after_reply = 1u;
  if (rc == SALTS_ENOTSUP) {
    result.reply.reason_code =
        connect->version == FLOWIE_MQTT_VERSION_5 ? UINT8_C(0x85) : UINT8_C(0x02);
  } else if (rc == SALTS_EALREADY) {
    result.reply.reason_code =
        connect->version == FLOWIE_MQTT_VERSION_5 ? UINT8_C(0x89) : UINT8_C(0x03);
  } else {
    return rc;
  }
  *out = result;
  return SALTS_OK;
}

} // namespace

int flowie_session_owner_open(flowie_session_owner_t *owner,
                              const flowie_mqtt_connect_view_t *connect) {
  return open_session(owner, connect, false);
}

int flowie_session_owner_connect(flowie_session_owner_t *owner,
                                 const flowie_mqtt_connect_view_t *connect,
                                 flowie_session_connect_result_t *out) {
  return connect_session(owner, connect, out, false);
}

int flowie_session_owner_connect_takeover(flowie_session_owner_t *owner,
                                          const flowie_mqtt_connect_view_t *connect,
                                          flowie_session_connect_result_t *out) {
  return connect_session(owner, connect, out, true);
}

int flowie_session_owner_close(flowie_session_owner_t *owner) {
  if (!owner) return SALTS_EINVAL;
  if (!owner->active) return SALTS_EALREADY;
  if (owner->resource_generation == UINT64_MAX) return SALTS_ERANGE;
  if (owner->session_expiry_interval == 0u) {
    clear_session_data(*owner);
  } else {
    const int rc = retain_exchanges(*owner);
    if (rc != SALTS_OK) return rc;
  }
  ++owner->resource_generation;
  owner->active = 0u;
  if (owner->has_will) owner->will_pending = 1u;
  return SALTS_OK;
}

int flowie_session_owner_snapshot(const flowie_session_owner_t *owner,
                                  flowie_session_snapshot_t *out) {
  flowie_session_snapshot_t snapshot = FLOWIE_SESSION_SNAPSHOT_INIT;
  if (!owner || !out || out->size < sizeof(*out) ||
      out->abi_version != FLOWIE_SESSION_INTERNAL_ABI_V1)
    return SALTS_EINVAL;
  snapshot.active = owner->active;
  snapshot.clean_start = owner->clean_start;
  snapshot.version = owner->version;
  snapshot.keep_alive = owner->keep_alive;
  snapshot.session_expiry_interval = owner->session_expiry_interval;
  snapshot.owner_instance_id = owner->config.owner_instance_id;
  snapshot.session_id = owner->config.session_id;
  snapshot.session_generation = owner->session_generation;
  snapshot.resource_generation = owner->resource_generation;
  snapshot.subscription_count = vec_size(&owner->subscriptions);
  snapshot.subscription_capacity = owner->config.max_subscriptions;
  snapshot.inflight_count = flowie_session_inflight_count(owner);
  snapshot.inflight_capacity = owner->config.max_inflight;
  snapshot.client_id = borrowed_span(owner->client_id);
  snapshot.has_will = owner->has_will;
  snapshot.will_pending = owner->will_pending;
  snapshot.will_qos = owner->will_qos;
  snapshot.will_retain = owner->will_retain;
  snapshot.will_delay_interval = owner->will_delay_interval;
  snapshot.will_topic = borrowed_span(owner->will_topic);
  snapshot.will_properties = borrowed_span(owner->will_properties);
  snapshot.will_payload = borrowed_span(owner->will_payload);
  *out = snapshot;
  return SALTS_OK;
}

int flowie_session_owner_route(const flowie_session_owner_t *owner, flowie_protocol_route_t *out) {
  auto route = empty_route();
  if (!owner || !out || out->size < sizeof(*out) ||
      out->contract_version != FLOWIE_PROTOCOL_CONTRACT_VERSION)
    return SALTS_EINVAL;
  if (!owner->active || owner->session_generation == 0u) return SALTS_EBUSY;
  route.protocol = FLOWIE_PROTOCOL_MQTT;
  route.owner_instance_id = owner->config.owner_instance_id;
  route.session_id = owner->config.session_id;
  route.session_generation = owner->session_generation;
  *out = route;
  return SALTS_OK;
}

int flowie_session_owner_disconnect(flowie_session_owner_t *owner,
                                    const flowie_mqtt_control_packet_view_t *disconnect) {
  if (!owner || !disconnect || disconnect->size < sizeof(*disconnect) ||
      disconnect->abi_version != FLOWIE_MQTT_PROTOCOL_ABI_V1 ||
      disconnect->type != FLOWIE_MQTT_PACKET_DISCONNECT || disconnect->version != owner->version)
    return SALTS_EINVAL;
  if (!owner->active) return SALTS_EBUSY;
  uint32_t expiry = owner->session_expiry_interval;
  if (disconnect->version == FLOWIE_MQTT_VERSION_5) {
    const int rc = read_interval(disconnect->properties, FLOWIE_MQTT_PROPERTY_SESSION_EXPIRY_INTERVAL,
                                 expiry);
    if (rc != SALTS_OK) return rc;
    if (!owner->session_expiry_interval && expiry) return SALTS_EPROTO;
  }
  const bool clear_will = disconnect->reason_code != 0x04u && owner->has_will;
  if (!clear_will && expiry == owner->session_expiry_interval) return SALTS_OK;
  if (owner->resource_generation == UINT64_MAX) return SALTS_ERANGE;
  owner->session_expiry_interval = expiry;
  if (clear_will) flowie_session_will_clear(owner);
  owner->resource_generation += 1u;
  return SALTS_OK;
}

int flowie_session_owner_will_complete(flowie_session_owner_t *owner) {
  if (!owner) return SALTS_EINVAL;
  if (!owner->has_will || !owner->will_pending) return SALTS_ENOENT;
  if (owner->resource_generation == UINT64_MAX) return SALTS_ERANGE;
  flowie_session_will_clear(owner);
  owner->resource_generation += 1u;
  return SALTS_OK;
}
