#ifndef FLOWIE_SUBSCRIPTION_MATCH_H
#define FLOWIE_SUBSCRIPTION_MATCH_H

#include "bitmap_index.h"
#include "flowie/protocol_contract.h"
#include "topic_index.h"

typedef struct flowie_endpoint_session_s flowie_endpoint_session_t;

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

typedef enum flowie_shared_candidate_e {
  FLOWIE_SHARED_UNAVAILABLE = 0,
  FLOWIE_SHARED_ONLINE,
  FLOWIE_SHARED_OFFLINE
} flowie_shared_candidate_t;

/* Inspect a borrowed session on the owner lane without dispatching or yielding.
 * Only the first eligible offline choice needs a snapshot during a shared scan. */
typedef int (*flowie_shared_inspect_fn)(void *ctx, const flowie_endpoint_session_t *session,
                                        int consider_offline, flowie_shared_candidate_t *out);

#if defined(__GNUC__) && !defined(_WIN32)
#pragma GCC visibility push(hidden)
#endif
#ifdef __cplusplus
extern "C" {
#endif

/* Both live and retained delivery targets own their identifier vectors. */
int flowie_fanout_target_init(flowie_fanout_target_t *target, flowie_endpoint_session_t *session,
                              uint8_t qos, uint8_t retain_as_published, uint32_t identifier);
void flowie_fanout_target_identifiers_destroy(flowie_fanout_target_t *target);
void flowie_fanout_targets_destroy(vec_t *targets);

/* The endpoint supplies an empty vector of targets. On every return it owns
 * the entire resulting prefix, and must discard it on error. Selection only
 * advances the existing per-filter round-robin cursor. */
int flowie_subscription_match(flowie_topic_index_t *topics, vec_t *entries, size_t max_sessions,
                               uint64_t publisher_session_id, flowie_mqtt_span_t topic,
                               uint8_t publish_qos, flowie_shared_inspect_fn inspect, void *ctx,
                               vec_t *targets);

#ifdef __cplusplus
}
#endif
#if defined(__GNUC__) && !defined(_WIN32)
#pragma GCC visibility pop
#endif
#endif
