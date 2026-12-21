#include "endpoint_directory.h"
#include "stl_error.h"

#include <type_traits>

static_assert(std::is_trivial<flowie_endpoint_link_t>::value,
              "The endpoint embeds the link in a C allocation");

namespace {

template <typename T>
T *element(const vec_t &items, size_t index) {
  auto slot = static_cast<T *const *>(vec_at_const(&items, index));
  return slot ? *slot : nullptr;
}

template <typename T, typename Key>
T *lookup(const hash_map_t &map, const Key &key) {
  auto slot = static_cast<T *const *>(hash_map_get_const(&map, &key));
  return slot ? *slot : nullptr;
}

// Both vectors store stable borrowed pointers. Reallocation only moves slots.
template <typename T, typename Key>
int insert(vec_t &items, hash_map_t &map, const Key &key, T *value) {
  if (hash_map_contains(&map, &key)) return SALTS_EALREADY;
  int rc = flowie_stl_error(vec_push(&items, &value));
  if (rc != SALTS_OK) return rc;
  rc = flowie_stl_error(hash_map_put(&map, &key, &value));
  if (rc != SALTS_OK && vec_pop(&items, nullptr) != STL_OK) return SALTS_EPROTO;
  return rc;
}

template <typename T, typename Key>
int remove_entry(vec_t &items, hash_map_t &map, const Key &key, T *value) {
  const size_t count = vec_size(&items);
  for (size_t i = 0; i < count; ++i) {
    if (element<T>(items, i) != value) continue;
    // The old socket can finish closing after its route has been reassigned.
    if (lookup<T>(map, key) == value) {
      const int rc = flowie_stl_error(hash_map_remove(&map, &key, nullptr));
      if (rc != SALTS_OK) return rc;
    }
    return flowie_stl_error(vec_swap_remove(&items, i, nullptr));
  }
  return SALTS_ENOENT;
}

int init_sessions(flowie_endpoint_directory_t *dir, size_t limit) {
  using Session = flowie_endpoint_session_t *;
  int rc = flowie_stl_error(vec_init_bytes(&dir->sessions, sizeof(Session), alignof(Session), limit));
  if (rc != SALTS_OK) return rc;
  rc = flowie_stl_error(hash_map_init_bytes(&dir->by_client_id, sizeof(vstr), alignof(vstr),
                                            sizeof(Session), alignof(Session), limit,
                                            flowie_directory_key_hash, flowie_directory_key_equal,
                                            nullptr));
  if (rc == SALTS_OK) {
    rc = flowie_stl_error(vec_reserve(&dir->sessions, limit));
    if (rc == SALTS_OK) rc = flowie_stl_error(hash_map_reserve(&dir->by_client_id, limit));
    if (rc == SALTS_OK) {
      dir->max_sessions = limit;
      return SALTS_OK;
    }
    hash_map_destroy(&dir->by_client_id);
  }
  vec_destroy(&dir->sessions);
  return rc;
}

} // namespace

int flowie_directory_init(flowie_endpoint_directory_t *dir, size_t clients, size_t sessions) {
  using Link = flowie_endpoint_link_t *;
  if (!dir || !clients) return SALTS_EINVAL;
  if (clients == SIZE_MAX) return SALTS_ERANGE;
  *dir = {};
  int rc = flowie_stl_error(vec_init_bytes(&dir->clients, sizeof(Link), alignof(Link), clients));
  if (rc != SALTS_OK) return rc;
  // A provisional and a session route can coexist for one synchronous bind.
  rc = flowie_stl_error(hash_map_init_bytes(&dir->routes, sizeof(uint64_t), alignof(uint64_t),
                                            sizeof(Link), alignof(Link), clients + 1,
                                            hash_bytes, hash_key_equal, nullptr));
  if (rc != SALTS_OK) {
    vec_destroy(&dir->clients);
    return rc;
  }
  dir->max_clients = clients;
  if (sessions) {
    rc = init_sessions(dir, sessions);
    if (rc != SALTS_OK) flowie_directory_destroy(dir);
  }
  return rc;
}

void flowie_directory_destroy(flowie_endpoint_directory_t *dir) {
  if (dir->max_sessions) {
    hash_map_destroy(&dir->by_client_id);
    vec_destroy(&dir->sessions);
  }
  if (dir->max_clients) {
    hash_map_destroy(&dir->routes);
    vec_destroy(&dir->clients);
  }
  *dir = {};
}

flowie_endpoint_session_t *flowie_directory_session_at(const flowie_endpoint_directory_t *dir,
                                                        size_t index) {
  return element<flowie_endpoint_session_t>(dir->sessions, index);
}

flowie_endpoint_session_t *flowie_directory_find_session(const flowie_endpoint_directory_t *dir,
                                                          vstr key) {
  return dir->max_sessions ? lookup<flowie_endpoint_session_t>(dir->by_client_id, key) : nullptr;
}

int flowie_directory_add_session(flowie_endpoint_directory_t *dir, vstr key,
                                 flowie_endpoint_session_t *session) {
  if (!session || !key.data || !key.len) return SALTS_EINVAL;
  if (flowie_directory_session_count(dir) >= dir->max_sessions) return SALTS_ENOSPC;
  return insert(dir->sessions, dir->by_client_id, key, session);
}

int flowie_directory_remove_session(flowie_endpoint_directory_t *dir, vstr key,
                                    flowie_endpoint_session_t *session) {
  if (flowie_directory_find_session(dir, key) != session) return SALTS_ENOENT;
  return remove_entry(dir->sessions, dir->by_client_id, key, session);
}

flowie_endpoint_connection_t *flowie_directory_client_at(const flowie_endpoint_directory_t *dir,
                                                          size_t index) {
  auto link = element<flowie_endpoint_link_t>(dir->clients, index);
  return link ? link->client : nullptr;
}

flowie_endpoint_connection_t *flowie_directory_find_network(const flowie_endpoint_directory_t *dir,
                                                             flowie_connection network) {
  if (!network.slot || !network.generation) return nullptr;
  for (size_t i = 0; i < flowie_directory_client_count(dir); ++i) {
    const auto *link = element<flowie_endpoint_link_t>(dir->clients, i);
    if (link->network.slot == network.slot && link->network.generation == network.generation)
      return link->client;
  }
  return nullptr;
}

flowie_endpoint_connection_t *flowie_directory_find_route(const flowie_endpoint_directory_t *dir,
                                                           const flowie_protocol_route_t *route) {
  if (!route || route->protocol != FLOWIE_PROTOCOL_MQTT) return nullptr;
  auto link = lookup<flowie_endpoint_link_t>(dir->routes, route->session_id);
  if (!link || link->closing || link->route.owner_instance_id != route->owner_instance_id)
    return nullptr;
  flowie_pattern_route_t requested = FLOWIE_PATTERN_ROUTE_INIT;
  flowie_pattern_route_t candidate = FLOWIE_PATTERN_ROUTE_INIT;
  requested.route_id = route->session_id;
  requested.generation = route->session_generation;
  candidate.route_id = link->route.session_id;
  candidate.generation = link->route.session_generation;
  return flowie_pattern_routes_match(&requested, &candidate) ? link->client : nullptr;
}

int flowie_directory_add_client(flowie_endpoint_directory_t *dir, flowie_endpoint_link_t *link) {
  if (!link || !link->client || !link->network.slot || !link->network.generation ||
      !link->route.session_id || !link->route.session_generation)
    return SALTS_EINVAL;
  if (flowie_directory_client_count(dir) >= dir->max_clients) return SALTS_ENOBUFS;
  return insert(dir->clients, dir->routes, link->route.session_id, link);
}

int flowie_directory_remove_client(flowie_endpoint_directory_t *dir, flowie_endpoint_link_t *link) {
  return remove_entry(dir->clients, dir->routes, link->route.session_id, link);
}

int flowie_directory_bind(flowie_endpoint_directory_t *dir, flowie_endpoint_link_t *link,
                          flowie_ingress_t *ingress, const flowie_protocol_route_t *route,
                          flowie_endpoint_session_t *session, flowie_endpoint_link_t **active) {
  if (!link || !ingress || !route || !session || !active || route->protocol != FLOWIE_PROTOCOL_MQTT ||
      route->owner_instance_id != link->route.owner_instance_id)
    return SALTS_EINVAL;
  const auto provisional = link->route.session_id;
  if (link->session || link->closing || provisional == route->session_id ||
      lookup<flowie_endpoint_link_t>(dir->routes, provisional) != link)
    return SALTS_EBUSY;
  auto previous = lookup<flowie_endpoint_link_t>(dir->routes, route->session_id);
  if (previous != *active || (previous && (previous->session != session ||
                                           previous->route.session_generation >= route->session_generation)))
    return SALTS_EBUSY;

  // Stage the destination before removing the provisional route. The ingress
  // setter validates before writing and does not invoke user code or yield.
  int rc = flowie_stl_error(hash_map_put(&dir->routes, &route->session_id, &link));
  if (rc != SALTS_OK) return rc;
  rc = flowie_ingress_set_route(ingress, route);
  if (rc != SALTS_OK) {
    const auto undone = previous ? hash_map_put(&dir->routes, &route->session_id, &previous)
                                 : hash_map_remove(&dir->routes, &route->session_id, nullptr);
    return undone == STL_OK ? rc : SALTS_EPROTO;
  }
  rc = flowie_stl_error(hash_map_remove(&dir->routes, &provisional, nullptr));
  if (rc != SALTS_OK) return rc;
  if (previous) previous->session = nullptr;
  link->route = *route;
  link->route.size = sizeof(link->route);
  link->session = session;
  *active = link;
  return SALTS_OK;
}
