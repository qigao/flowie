#ifndef FLOWIE_ENDPOINT_DIRECTORY_H
#define FLOWIE_ENDPOINT_DIRECTORY_H

#include "connection.h"
#include "ingress.h"

#include <core/tstr.h>
#include <cstl.h>
#include <string.h>

static inline size_t flowie_directory_key_hash(const void *key, size_t key_size, void *ctx) {
  const vstr *client_id = (const vstr *)key;
  (void)key_size;
  (void)ctx;
  return hash_bytes(client_id->data, client_id->len, NULL);
}

static inline bool flowie_directory_key_equal(const void *left, const void *right, size_t key_size,
                                               void *ctx) {
  const vstr *a = (const vstr *)left;
  const vstr *b = (const vstr *)right;
  (void)key_size;
  (void)ctx;
  return a->len == b->len && (a->len == 0u || memcmp(a->data, b->data, a->len) == 0);
}

typedef struct flowie_endpoint_connection_s flowie_endpoint_connection_t;
typedef struct flowie_endpoint_session_s flowie_endpoint_session_t;

/* Each connection embeds one stable link. The network handle remains valid
 * for close callbacks after the session has moved to another connection. */
typedef struct flowie_endpoint_link_s {
  flowie_endpoint_connection_t *client;
  flowie_connection network;
  flowie_protocol_route_t route;
  flowie_endpoint_session_t *session;
  int closing;
} flowie_endpoint_link_t;

/* Owner lane only. Pointers and Client ID bytes are borrowed until removal.
 * No vector slot or hash bucket may be retained across a mutation. */
typedef struct flowie_endpoint_directory_s {
  vec_t clients;
  hash_map_t routes;
  vec_t sessions;
  hash_map_t by_client_id;
  size_t max_clients;
  size_t max_sessions;
} flowie_endpoint_directory_t;

static inline size_t flowie_directory_client_count(const flowie_endpoint_directory_t *dir) {
  return vec_size(&dir->clients);
}

static inline size_t flowie_directory_session_count(const flowie_endpoint_directory_t *dir) {
  return vec_size(&dir->sessions);
}

#if defined(__GNUC__) && !defined(_WIN32)
#pragma GCC visibility push(hidden)
#endif
#ifdef __cplusplus
extern "C" {
#endif

/* A zero session limit selects the existing unmanaged endpoint mode. */
int flowie_directory_init(flowie_endpoint_directory_t *dir, size_t clients, size_t sessions);
void flowie_directory_destroy(flowie_endpoint_directory_t *dir);
flowie_endpoint_session_t *flowie_directory_session_at(const flowie_endpoint_directory_t *dir,
                                                        size_t index);
flowie_endpoint_session_t *flowie_directory_find_session(const flowie_endpoint_directory_t *dir,
                                                          vstr key);
int flowie_directory_add_session(flowie_endpoint_directory_t *dir, vstr key,
                                 flowie_endpoint_session_t *session);
int flowie_directory_remove_session(flowie_endpoint_directory_t *dir, vstr key,
                                    flowie_endpoint_session_t *session);
flowie_endpoint_connection_t *flowie_directory_client_at(const flowie_endpoint_directory_t *dir,
                                                          size_t index);
flowie_endpoint_connection_t *flowie_directory_find_network(const flowie_endpoint_directory_t *dir,
                                                             flowie_connection network);
flowie_endpoint_connection_t *flowie_directory_find_route(const flowie_endpoint_directory_t *dir,
                                                           const flowie_protocol_route_t *route);
int flowie_directory_add_client(flowie_endpoint_directory_t *dir, flowie_endpoint_link_t *link);
int flowie_directory_remove_client(flowie_endpoint_directory_t *dir, flowie_endpoint_link_t *link);
/* Synchronous handover. The session's active slot and both links change only
 * after ingress accepts the new route. No callback or I/O may interleave. */
int flowie_directory_bind(flowie_endpoint_directory_t *dir, flowie_endpoint_link_t *link,
                          flowie_ingress_t *ingress, const flowie_protocol_route_t *route,
                          flowie_endpoint_session_t *session, flowie_endpoint_link_t **active);

#ifdef __cplusplus
}
#endif
#if defined(__GNUC__) && !defined(_WIN32)
#pragma GCC visibility pop
#endif
#endif
