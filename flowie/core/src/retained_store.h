#ifndef FLOWIE_RETAINED_STORE_H
#define FLOWIE_RETAINED_STORE_H

#include "flowie/protocol_repository.h"
#include "mqtt_protocol.h"

#include <core/tstr.h>
#include <cstl.h>
#include <string.h>

static const uint8_t flowie_system_version_topic[] = "$SYS/broker/version";

static inline int flowie_system_topic_is_version(flowie_mqtt_span_t topic) {
  return topic.size == sizeof(flowie_system_version_topic) - 1u &&
         memcmp(topic.data, flowie_system_version_topic, topic.size) == 0;
}

typedef struct flowie_retained_message_s {
  tstr topic;
  tstr packet;
  flowie_mqtt_version_t version;
  uint64_t publisher_session_id;
  uint64_t expiry_at_epoch_seconds;
  uint64_t revision;
} flowie_retained_message_t;

/* Owned by the endpoint lane. During startup the repository visitor has
 * exclusive access and must not call back into the repository. */
typedef struct flowie_retained_store_s {
  vec_t messages;
  hash_map_t by_topic;
  size_t limit;
  flowie_protocol_repository_t *repository;
} flowie_retained_store_t;

#if defined(__GNUC__) && !defined(_WIN32)
#pragma GCC visibility push(hidden)
#endif
#ifdef __cplusplus
extern "C" {
#endif

int flowie_retained_store_init(flowie_retained_store_t *store, size_t limit,
                                flowie_protocol_repository_t *repository);
void flowie_retained_store_destroy(flowie_retained_store_t *store);
int flowie_retained_store_full_for(const flowie_retained_store_t *store, flowie_mqtt_span_t topic);
/* The packet and its already parsed PUBLISH view are borrowed through return.
 * A successful retained write commits independently of subsequent fanout. */
int flowie_retained_store_apply(flowie_retained_store_t *store, uint64_t publisher,
                                const flowie_mqtt_packet_view_t *packet,
                                const flowie_mqtt_publish_view_t *publish, uint64_t expiry);
int flowie_retained_store_restore(flowie_retained_store_t *store,
                                  const flowie_protocol_retained_row_t *row);
/* Start cursor at zero. Expired entries are deleted during the scan. A null
 * result marks the end. Borrow the result only until the next store mutation. */
int flowie_retained_store_next(flowie_retained_store_t *store, size_t *cursor,
                               const flowie_mqtt_subscription_view_t *subscription,
                               uint64_t subscriber, uint64_t now,
                               const flowie_retained_message_t **out);

#ifdef __cplusplus
}
#endif
#if defined(__GNUC__) && !defined(_WIN32)
#pragma GCC visibility pop
#endif
#endif
