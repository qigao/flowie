#ifndef FLOWIE_REPLY_REQUEST_H
#define FLOWIE_REPLY_REQUEST_H

#include "flowie/protocol_contract.h"
#include "io_budget.h"
#include "mqtt_protocol.h"

#include <core/tstr.h>
#include <cstl.h>
#include <memory/buffer.h>

typedef enum flowie_reply_request_kind_e {
  FLOWIE_REPLY_PACKET = 1,
  FLOWIE_REPLY_PROTOCOL_SETTLEMENT,
  FLOWIE_REPLY_PUBLISH_FANOUT
} flowie_reply_request_kind_t;

typedef struct flowie_reply_charge_s {
  flowie_io_budget_t *budget;
  size_t bytes;
} flowie_reply_charge_t;

typedef struct flowie_reply_request_s {
  flowie_reply_request_kind_t kind;
  flowie_protocol_route_t route;
  flowie_protocol_settlement_request_t settlement;
  tstr packet;
  mem_buffer_t *packet_buffer;
  size_t packet_offset;
  size_t packet_size;
  struct flowie_reply_request_s *next;
  flowie_reply_charge_t endpoint_charge;
  flowie_reply_charge_t connection_charge;
  size_t *terminal_counter;
  int close_after_send;
  int preserve_on_terminal_error;
  int subscriber_delivery;
  int qos_delivery;
  int first_delivery_attempt;
  int broker_will;
  int durable_replay;
  uint64_t publisher_session_id;
  struct flowie_endpoint_session_s *delivery_session;
  uint16_t delivery_packet_id;
  uint64_t expiry_at_epoch_seconds;
  flowie_mqtt_version_t protocol_version;
} flowie_reply_request_t;

static inline const char *flowie_reply_packet_data(const flowie_reply_request_t *request) {
  if (!request) return NULL;
  if (request->packet) return request->packet;
  return request->packet_buffer
             ? mem_buffer_const_data(request->packet_buffer) + request->packet_offset
             : NULL;
}

static inline size_t flowie_reply_packet_size(const flowie_reply_request_t *request) {
  if (!request) return 0u;
  return request->packet ? tstr_len(request->packet) : request->packet_size;
}

#if defined(__GNUC__) && !defined(_WIN32)
#pragma GCC visibility push(hidden)
#endif
#ifdef __cplusplus
extern "C" {
#endif

/* An uncharged request (NULL, 0) stages a fanout copy until batch admission.
 * All budget and terminal counter pointers must outlive the request. */
int flowie_reply_request_create(flowie_io_budget_t *budget, size_t bytes,
                                flowie_reply_request_t **out);
int flowie_reply_request_set_payload(flowie_reply_request_t *request, mem_buffer_t *buffer,
                                     const void *data, size_t bytes);
int flowie_reply_request_make_retainable(flowie_reply_request_t *request);
int flowie_reply_reserve_endpoint(flowie_reply_request_t *request, flowie_io_budget_t *budget);
int flowie_reply_return_endpoint(flowie_reply_request_t *request);
/* On success the FIFO takes ownership. On failure the caller still owns
 * the request, including any reservation made before the push failed. */
int flowie_reply_queue_push(flowie_reply_request_t *request, deque_t *queue,
                            flowie_io_budget_t *budget, size_t *terminal_counter);
/* Consumes even on error. All releases run and the first error is returned. */
int flowie_reply_request_dispose(flowie_reply_request_t *request);

#ifdef __cplusplus
}
#endif
#if defined(__GNUC__) && !defined(_WIN32)
#pragma GCC visibility pop
#endif
#endif
