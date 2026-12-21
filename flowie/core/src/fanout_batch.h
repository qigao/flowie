#ifndef FLOWIE_FANOUT_BATCH_H
#define FLOWIE_FANOUT_BATCH_H

#include "protocol_repository.h"

#ifdef __cplusplus
extern "C" {
#define FLOWIE_FANOUT_NOEXCEPT noexcept
#else
#define FLOWIE_FANOUT_NOEXCEPT
#endif

/* Borrowed rows in delivery order. The endpoint retains both pointees and
 * guarantees that their storage is stable until the synchronous call returns. */
typedef struct flowie_fanout_delivery_s {
  struct flowie_endpoint_session_s *session;
  struct flowie_reply_request_s *request;
  size_t packet_id_offset;
  uint16_t packet_id;
  uint8_t qos;
  uint8_t online;
} flowie_fanout_delivery_t;

/* Only the endpoint knows the request and session layouts. Stage writes the
 * wire and both packet IDs. Undo applies to successful stages in reverse order.
 * The C adapters report errors exclusively through their SALTS status. */
typedef struct flowie_fanout_batch_ops_s {
  int (*stage)(flowie_fanout_delivery_t *delivery,
               flowie_protocol_delivery_append_t *entry) FLOWIE_FANOUT_NOEXCEPT;
  int (*undo)(flowie_fanout_delivery_t *delivery,
              const flowie_protocol_delivery_append_t *entry) FLOWIE_FANOUT_NOEXCEPT;
  int (*append)(flowie_protocol_repository_t *repository,
                const flowie_protocol_delivery_append_t *entries, size_t count) FLOWIE_FANOUT_NOEXCEPT;
} flowie_fanout_batch_ops_t;

typedef struct flowie_fanout_batch_result_s {
  size_t qos_count;
  int store_failed;
  int status;
  int undo_status;
} flowie_fanout_batch_result_t;

/* Owner lane only, no yielding. On failure discard requests, never enqueue
 * partially staged packet IDs. The first undo failure takes precedence. */
#if defined(__GNUC__) && !defined(_WIN32)
__attribute__((visibility("hidden")))
#endif
int flowie_fanout_batch_commit(flowie_fanout_delivery_t *deliveries, size_t count,
                               int persistence_enabled, flowie_protocol_repository_t *repository,
                               const flowie_fanout_batch_ops_t *ops,
                               flowie_fanout_batch_result_t *result) FLOWIE_FANOUT_NOEXCEPT;

#undef FLOWIE_FANOUT_NOEXCEPT
#ifdef __cplusplus
}
#endif
#endif
