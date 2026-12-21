#include "delivery_queue.h"
#include "stl_error.h"

#include <type_traits>

static_assert(std::is_trivially_copyable<flowie_session_delivery_t>::value,
              "The delivery vector relocates entries as bytes");

int flowie_delivery_queue_init(flowie_delivery_queue_t *queue, size_t capacity) {
  int rc = flowie_stl_error(vec_init_bytes(&queue->ordered, sizeof(flowie_session_delivery_t),
                                           alignof(flowie_session_delivery_t), SIZE_MAX));
  if (rc != SALTS_OK) return rc;
  rc = flowie_stl_error(hash_map_init_bytes(&queue->by_id, sizeof(uint16_t), alignof(uint16_t),
                                            sizeof(size_t), alignof(size_t), capacity,
                                            hash_bytes, hash_key_equal, nullptr));
  if (rc != SALTS_OK) vec_destroy(&queue->ordered);
  queue->cursor = 0;
  return rc;
}

void flowie_delivery_queue_clear(flowie_delivery_queue_t *queue) {
  // A session reset discards packets but preserves the allocator cursor.
  for (size_t i = 0; i < flowie_delivery_queue_size(queue); ++i)
    tstr_freep(&flowie_delivery_queue_at(queue, i)->packet);
  vec_clear(&queue->ordered);
  hash_map_clear(&queue->by_id);
}

void flowie_delivery_queue_destroy(flowie_delivery_queue_t *queue) {
  flowie_delivery_queue_clear(queue);
  hash_map_destroy(&queue->by_id);
  vec_destroy(&queue->ordered);
}

int flowie_delivery_queue_lookup(flowie_delivery_queue_t *queue, uint16_t id,
                                  flowie_session_delivery_t **delivery, size_t *index) {
  if (!id) return SALTS_EINVAL;
  const auto *slot = static_cast<const size_t *>(hash_map_get_const(&queue->by_id, &id));
  if (!slot) return SALTS_ENOENT;
  auto *entry = flowie_delivery_queue_at(queue, *slot);
  if (!entry || entry->packet_id != id) return SALTS_EPROTO;
  if (delivery) *delivery = entry;
  if (index) *index = *slot;
  return SALTS_OK;
}

int flowie_delivery_queue_append(flowie_delivery_queue_t *queue,
                                  const flowie_session_delivery_t *delivery) {
  int rc = flowie_delivery_queue_lookup(queue, delivery->packet_id, nullptr, nullptr);
  if (rc == SALTS_OK) return SALTS_EALREADY;
  if (rc != SALTS_ENOENT) return rc;
  const size_t index = flowie_delivery_queue_size(queue);
  rc = flowie_stl_error(vec_push(&queue->ordered, delivery));
  if (rc != SALTS_OK) return rc;
  rc = flowie_stl_error(hash_map_put(&queue->by_id, &delivery->packet_id, &index));
  if (rc != SALTS_OK && vec_pop(&queue->ordered, nullptr) != STL_OK) return SALTS_EPROTO;
  return rc;
}

int flowie_delivery_queue_reserve(flowie_delivery_queue_t *queue, uint8_t qos, uint16_t *id) {
  uint16_t candidate = queue->cursor;
  for (size_t attempt = 0; attempt < UINT16_MAX; ++attempt) {
    candidate = candidate == UINT16_MAX ? 1u : static_cast<uint16_t>(candidate + 1u);
    flowie_session_delivery_t entry{};
    entry.packet_id = candidate;
    entry.qos = qos;
    entry.state = FLOWIE_SESSION_DELIVERY_RESERVED;
    const int rc = flowie_delivery_queue_append(queue, &entry);
    if (rc == SALTS_EALREADY) continue;
    if (rc != SALTS_OK) return rc;
    *id = queue->cursor = candidate;
    return SALTS_OK;
  }
  return SALTS_ENOSPC;
}

// The vector is the replay order. Middle removal costs O(D) for D deliveries.
// Undo of the last append needs no index repair and stays O(1) on average.
int flowie_delivery_queue_remove(flowie_delivery_queue_t *queue, size_t index,
                                  flowie_session_delivery_t *removed) {
  const auto *entry = flowie_delivery_queue_at_const(queue, index);
  if (!entry) return SALTS_ENOENT;
  const auto *slot = static_cast<const size_t *>(hash_map_get_const(&queue->by_id, &entry->packet_id));
  if (!slot || *slot != index) return SALTS_EPROTO;
  if (hash_map_remove(&queue->by_id, &entry->packet_id, nullptr) != STL_OK) return SALTS_EPROTO;
  const int rc = flowie_stl_error(vec_erase(&queue->ordered, index, removed));
  if (rc != SALTS_OK) return rc;
  for (size_t i = index; i < flowie_delivery_queue_size(queue); ++i) {
    const auto *moved = flowie_delivery_queue_at_const(queue, i);
    auto *mapped = static_cast<size_t *>(hash_map_get(&queue->by_id, &moved->packet_id));
    if (!mapped) return SALTS_EPROTO;
    *mapped = i;
  }
  return SALTS_OK;
}

int flowie_delivery_queue_expire(flowie_delivery_queue_t *queue, uint64_t now_epoch_seconds,
                                  uint64_t generation, size_t *removed_count) {
  *removed_count = 0;
  const size_t total = flowie_delivery_queue_size(queue);
  size_t kept = 0;
  // Compact in one pass. Before the first expiration no entry has moved,
  // so the generation check can still fail without changing the queue.
  for (size_t i = 0; i < total; ++i) {
    auto *entry = flowie_delivery_queue_at(queue, i);
    if (entry->expiry_at_epoch_seconds && entry->expiry_at_epoch_seconds <= now_epoch_seconds) {
      if (generation == UINT64_MAX) return SALTS_ERANGE;
      if (hash_map_remove(&queue->by_id, &entry->packet_id, nullptr) != STL_OK) return SALTS_EPROTO;
      tstr_freep(&entry->packet);
      continue;
    }
    if (kept != i) {
      auto *mapped = static_cast<size_t *>(hash_map_get(&queue->by_id, &entry->packet_id));
      if (!mapped) return SALTS_EPROTO;
      *flowie_delivery_queue_at(queue, kept) = *entry;
      entry->packet = nullptr;
      *mapped = kept;
    }
    ++kept;
  }
  if (kept == total) return SALTS_OK;
  while (flowie_delivery_queue_size(queue) > kept)
    if (vec_pop(&queue->ordered, nullptr) != STL_OK) return SALTS_EPROTO;
  *removed_count = total - kept;
  return SALTS_OK;
}
