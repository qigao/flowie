#include "connection_status.h"

#include <core/error.h>

#include <stdint.h>
#include <string.h>

static int flowie_connection_state_valid(flowie_connection_state_t state) {
  return state >= FLOWIE_CONNECTION_STOPPED && state <= FLOWIE_CONNECTION_FAILED;
}

int flowie_connection_status_set_endpoint(flowie_connection_status_t *connection,
                                          const char *endpoint) {
  size_t length;
  if (!connection || !endpoint) return SALTS_EINVAL;
  length = strlen(endpoint);
  if (length > FLOWIE_ENDPOINT_MAX) return SALTS_ENOSPC;
  memcpy(connection->endpoint, endpoint, length + 1u);
  return SALTS_OK;
}

int flowie_connection_status_init(flowie_connection_status_t *connection, const char *endpoint,
                                  uint64_t connection_limit) {
  int rc;
  if (!connection) return SALTS_EINVAL;
  memset(connection, 0, sizeof(*connection));
  rc = flowie_connection_status_set_endpoint(connection, endpoint ? endpoint : "");
  if (rc != SALTS_OK) return rc;
  atomic_init(&connection->state, FLOWIE_CONNECTION_STOPPED);
  atomic_init(&connection->last_status, SALTS_ENOTCONN);
  atomic_init(&connection->connections_current, 0u);
  atomic_init(&connection->connection_limit, connection_limit);
  atomic_init(&connection->in_flight_messages, 0u);
  atomic_init(&connection->in_flight_bytes, 0u);
  return SALTS_OK;
}

void flowie_connection_status_transition(flowie_connection_status_t *connection,
                                         flowie_connection_state_t state, int status) {
  if (!connection || !flowie_connection_state_valid(state)) return;
  atomic_store_explicit(&connection->last_status, status, memory_order_relaxed);
  atomic_store_explicit(&connection->state, state, memory_order_release);
}

void flowie_connection_status_set_usage(flowie_connection_status_t *connection,
                                       uint64_t connections_current, uint64_t in_flight_messages,
                                       uint64_t in_flight_bytes) {
  if (!connection) return;
  atomic_store_explicit(&connection->connections_current, connections_current,
                        memory_order_relaxed);
  atomic_store_explicit(&connection->in_flight_messages, in_flight_messages,
                        memory_order_relaxed);
  atomic_store_explicit(&connection->in_flight_bytes, in_flight_bytes, memory_order_relaxed);
}

static int flowie_connection_status_counter_add(atomic_uint_fast64_t *counter, uint64_t value) {
  uint_fast64_t current;
  if (!counter) return SALTS_EINVAL;
  current = atomic_load_explicit(counter, memory_order_relaxed);
  for (;;) {
    if (value > UINT64_MAX - current) return SALTS_ERANGE;
    if (atomic_compare_exchange_weak_explicit(counter, &current, current + value,
                                              memory_order_relaxed, memory_order_relaxed)) {
      return SALTS_OK;
    }
  }
}

static int flowie_connection_status_counter_sub(atomic_uint_fast64_t *counter, uint64_t value) {
  uint_fast64_t current;
  if (!counter) return SALTS_EINVAL;
  current = atomic_load_explicit(counter, memory_order_relaxed);
  for (;;) {
    if (current < value) return SALTS_ERANGE;
    if (atomic_compare_exchange_weak_explicit(counter, &current, current - value,
                                              memory_order_relaxed, memory_order_relaxed)) {
      return SALTS_OK;
    }
  }
}

int flowie_connection_status_request_begin(flowie_connection_status_t *connection, uint64_t bytes) {
  int rc;
  if (!connection) return SALTS_EINVAL;
  rc = flowie_connection_status_counter_add(&connection->in_flight_messages, 1u);
  if (rc != SALTS_OK) return rc;
  rc = flowie_connection_status_counter_add(&connection->in_flight_bytes, bytes);
  if (rc != SALTS_OK) {
    (void)flowie_connection_status_counter_sub(&connection->in_flight_messages, 1u);
  }
  return rc;
}

int flowie_connection_status_request_end(flowie_connection_status_t *connection, uint64_t bytes) {
  int rc;
  if (!connection) return SALTS_EINVAL;
  rc = flowie_connection_status_counter_sub(&connection->in_flight_bytes, bytes);
  if (rc != SALTS_OK) return rc;
  rc = flowie_connection_status_counter_sub(&connection->in_flight_messages, 1u);
  if (rc != SALTS_OK) {
    (void)flowie_connection_status_counter_add(&connection->in_flight_bytes, bytes);
  }
  return rc;
}

int flowie_connection_status_snapshot(const flowie_connection_status_t *connection,
                                      flowie_connection_snapshot_t *out) {
  if (!connection || !out) return SALTS_EINVAL;
  memcpy(out->endpoint, connection->endpoint, sizeof(out->endpoint));
  out->state = (flowie_connection_state_t)atomic_load_explicit(
      &connection->state, memory_order_acquire);
  out->last_status = atomic_load_explicit(&connection->last_status, memory_order_relaxed);
  out->connections_current =
      atomic_load_explicit(&connection->connections_current, memory_order_relaxed);
  out->connection_limit =
      atomic_load_explicit(&connection->connection_limit, memory_order_relaxed);
  out->in_flight_messages =
      atomic_load_explicit(&connection->in_flight_messages, memory_order_relaxed);
  out->in_flight_bytes =
      atomic_load_explicit(&connection->in_flight_bytes, memory_order_relaxed);
  return SALTS_OK;
}
