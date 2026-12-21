#ifndef FLOWIE_SESSION_STATE_H
#define FLOWIE_SESSION_STATE_H

#include "delivery_queue.h"
#include "session.h"

#include <core/error.h>

/* Private to session implementation files. Storage is allocated and released
 * by the owner, and accessed serially on its endpoint lane. */
typedef struct flowie_session_subscription_owned_s {
  tstr filter;
  uint8_t qos;
  uint8_t no_local;
  uint8_t retain_as_published;
  uint8_t retain_handling;
  uint32_t subscription_identifier;
} flowie_session_subscription_owned_t;

typedef enum flowie_session_inflight_state_e {
  FLOWIE_SESSION_INFLIGHT_SETTLEMENT = 1,
  FLOWIE_SESSION_INFLIGHT_QOS2_RELEASE
} flowie_session_inflight_state_t;

typedef struct flowie_session_inflight_s {
  uint16_t packet_id;
  uint8_t qos;
  flowie_session_inflight_state_t state;
  uuid_t exchange;
  uint8_t can_replay;
} flowie_session_inflight_t;

struct flowie_session_owner_s {
  flowie_session_config_t config;
  tstr client_id;
  vec_t subscriptions;
  vec_t inflight;
  flowie_delivery_queue_t outbound;
  tstr will_topic;
  tstr will_properties;
  tstr will_payload;
  flowie_mqtt_version_t version;
  uint16_t keep_alive;
  uint32_t session_expiry_interval;
  uint64_t session_generation;
  uint64_t resource_generation;
  uint32_t will_delay_interval;
  uint8_t initialized;
  uint8_t active;
  uint8_t clean_start;
  uint8_t has_will;
  uint8_t will_pending;
  uint8_t will_qos;
  uint8_t will_retain;
};

static inline void flowie_session_subscriptions_clear(vec_t *subscriptions) {
  if (!subscriptions) return;
  for (size_t i = 0u; i < vec_size(subscriptions); ++i) {
    flowie_session_subscription_owned_t *entry =
        (flowie_session_subscription_owned_t *)vec_at(subscriptions, i);
    if (entry) tstr_freep(&entry->filter);
  }
  vec_clear(subscriptions);
}

static inline void flowie_session_will_clear(flowie_session_owner_t *owner) {
  if (!owner) return;
  tstr_freep(&owner->will_topic);
  tstr_freep(&owner->will_properties);
  tstr_freep(&owner->will_payload);
  owner->will_delay_interval = 0u;
  owner->has_will = 0u;
  owner->will_pending = 0u;
  owner->will_qos = 0u;
  owner->will_retain = 0u;
}

static inline int flowie_session_generation_advance(flowie_session_owner_t *owner) {
  if (owner->resource_generation == UINT64_MAX) return SALTS_ERANGE;
  owner->resource_generation += 1u;
  return SALTS_OK;
}

static inline int flowie_session_has_exchange(const uuid_t exchange) {
  /* Version nibble is nonzero for every generated UUID v4. */
  return exchange[6] != 0u;
}

static inline size_t flowie_session_inflight_count(const flowie_session_owner_t *owner) {
  return vec_size(&owner->inflight) + flowie_delivery_queue_size(&owner->outbound);
}

static inline int flowie_session_inflight_full(const flowie_session_owner_t *owner) {
  return flowie_session_inflight_count(owner) >= owner->config.max_inflight;
}

/* The two directions share storage capacity, but have independent MQTT
 * packet identifier spaces. Only inbound exchanges participate here. */
static inline flowie_session_inflight_t *
flowie_session_inflight_find(flowie_session_owner_t *owner, uint16_t packet_id, size_t *index_out) {
  for (size_t i = 0u; i < vec_size(&owner->inflight); ++i) {
    flowie_session_inflight_t *entry = (flowie_session_inflight_t *)vec_at(&owner->inflight, i);
    if (entry && entry->packet_id == packet_id) {
      if (index_out) *index_out = i;
      return entry;
    }
  }
  return NULL;
}

#endif
