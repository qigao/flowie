#ifndef FLOWIE_DELIVERY_QUEUE_H
#define FLOWIE_DELIVERY_QUEUE_H

#include <core/tstr.h>
#include <cstl.h>
#include <stdint.h>

typedef enum flowie_session_delivery_state_e {
  FLOWIE_SESSION_DELIVERY_RESERVED = 1,
  FLOWIE_SESSION_DELIVERY_WAIT_ACK,
  FLOWIE_SESSION_DELIVERY_WAIT_PUBREC,
  FLOWIE_SESSION_DELIVERY_WAIT_PUBCOMP,
  FLOWIE_SESSION_DELIVERY_QUEUED
} flowie_session_delivery_state_t;

typedef struct flowie_session_delivery_s {
  uint16_t packet_id;
  uint8_t qos;
  flowie_session_delivery_state_t state;
  uint64_t publish_generation;
  uint64_t expiry_at_epoch_seconds;
  tstr packet;
} flowie_session_delivery_t;

/* Embedded in the session. Only the queue mutates the ordered vector and
 * its packet-id index. Session restore and reverse undo also set the cursor. */
typedef struct flowie_delivery_queue_s {
  vec_t ordered;
  hash_map_t by_id;
  uint16_t cursor;
} flowie_delivery_queue_t;

static inline size_t flowie_delivery_queue_size(const flowie_delivery_queue_t *queue) {
  return vec_size(&queue->ordered);
}

/* Borrowed until the next structural change. Packet IDs are immutable. */
static inline flowie_session_delivery_t *flowie_delivery_queue_at(flowie_delivery_queue_t *queue,
                                                                  size_t index) {
  return (flowie_session_delivery_t *)vec_at(&queue->ordered, index);
}

static inline const flowie_session_delivery_t *
flowie_delivery_queue_at_const(const flowie_delivery_queue_t *queue, size_t index) {
  return (const flowie_session_delivery_t *)vec_at_const(&queue->ordered, index);
}

#if defined(__GNUC__) && !defined(_WIN32)
#pragma GCC visibility push(hidden)
#endif
#ifdef __cplusplus
extern "C" {
#endif

int flowie_delivery_queue_init(flowie_delivery_queue_t *queue, size_t capacity);
void flowie_delivery_queue_clear(flowie_delivery_queue_t *queue);
void flowie_delivery_queue_destroy(flowie_delivery_queue_t *queue);
int flowie_delivery_queue_lookup(flowie_delivery_queue_t *queue, uint16_t id,
                                  flowie_session_delivery_t **delivery, size_t *index);
int flowie_delivery_queue_reserve(flowie_delivery_queue_t *queue, uint8_t qos, uint16_t *id);
/* On success append takes ownership of packet and remove transfers it back. */
int flowie_delivery_queue_append(flowie_delivery_queue_t *queue,
                                  const flowie_session_delivery_t *delivery);
int flowie_delivery_queue_remove(flowie_delivery_queue_t *queue, size_t index,
                                  flowie_session_delivery_t *removed);
/* Check for generation overflow before the first mutation. The session
 * advances the generation once when the sweep removes any deliveries. */
int flowie_delivery_queue_expire(flowie_delivery_queue_t *queue, uint64_t now_epoch_seconds,
                                  uint64_t generation, size_t *removed_count);

#ifdef __cplusplus
}
#endif
#if defined(__GNUC__) && !defined(_WIN32)
#pragma GCC visibility pop
#endif
#endif
