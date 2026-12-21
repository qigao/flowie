#include "retained_store.h"
#include "endpoint_directory.h"
#include "stl_error.h"

#include <type_traits>

namespace {

using Store = flowie_retained_store_t;
using Message = flowie_retained_message_t;
using Row = flowie_protocol_retained_row_t;
static_assert(std::is_trivial<Message>::value, "Retained records use C vector storage");

flowie_mqtt_span_t topic_of(const Message &message) {
  return {reinterpret_cast<const uint8_t *>(message.topic), tstr_len(message.topic)};
}

const size_t *lookup(const Store &store, flowie_mqtt_span_t topic) {
  const vstr key = vstr_from_buf(reinterpret_cast<const char *>(topic.data), topic.size);
  return static_cast<const size_t *>(hash_map_get_const(&store.by_topic, &key));
}

void clear(Message &message) {
  tstr_freep(&message.topic);
  tstr_freep(&message.packet);
}

// Keys borrow the topic allocation, never a vector slot. A swap invalidates
// the old slot and a hash erase can relocate buckets, so look up the moved key again.
int erase(Store &store, size_t index, bool persist) {
  auto *current = static_cast<Message *>(vec_at(&store.messages, index));
  if (!current || !current->topic) return SALTS_EPROTO;
  if (persist && store.repository) {
    if (!current->revision) return SALTS_EPROTO;
    const int rc = flowie_protocol_repository_retained_delete(
        store.repository, topic_of(*current), current->revision);
    if (rc != SALTS_OK) return rc;
  }
  const auto key = tstr_to_v(current->topic);
  int rc = flowie_stl_error(hash_map_remove(&store.by_topic, &key, nullptr));
  if (rc != SALTS_OK) return rc;
  Message removed{};
  rc = flowie_stl_error(vec_swap_remove(&store.messages, index, &removed));
  if (rc != SALTS_OK) return rc;
  clear(removed);
  if (index == vec_size(&store.messages)) return SALTS_OK;
  auto *moved = static_cast<Message *>(vec_at(&store.messages, index));
  if (!moved || !moved->topic) return SALTS_EPROTO;
  const auto moved_key = tstr_to_v(moved->topic);
  auto *slot = static_cast<size_t *>(hash_map_get(&store.by_topic, &moved_key));
  if (!slot) return SALTS_EPROTO;
  *slot = index;
  return SALTS_OK;
}

// Stage both in-memory allocations before a durable insert. Once pushed,
// the vector owns the bytes even if the index or repository rejects the row.
int insert(Store &store, const Row &row, tstr packet, bool persist) {
  const size_t index = vec_size(&store.messages);
  Message added{tstr_new_len(row.topic.data, row.topic.size), packet, row.mqtt_version,
                row.publisher_session_id, row.expiry_at_epoch_seconds, row.revision};
  if (!added.topic) {
    clear(added);
    return SALTS_ENOMEM;
  }
  int rc = flowie_stl_error(vec_push(&store.messages, &added));
  if (rc != SALTS_OK) {
    clear(added);
    return rc;
  }
  const auto key = tstr_to_v(added.topic);
  rc = flowie_stl_error(hash_map_put(&store.by_topic, &key, &index));
  if (rc != SALTS_OK) {
    if (vec_pop(&store.messages, nullptr) != STL_OK) return SALTS_EPROTO;
    clear(added);
    return rc;
  }
  if (!persist || !store.repository) return SALTS_OK;
  rc = flowie_protocol_repository_retained_save(store.repository, &row);
  if (rc == SALTS_OK) return rc;
  const int undo = erase(store, index, false);
  return undo == SALTS_OK ? rc : undo;
}

} // namespace

int flowie_retained_store_init(Store *store, size_t limit, flowie_protocol_repository_t *repository) {
  if (!store || !limit) return SALTS_EINVAL;
  *store = {};
  int rc = flowie_stl_error(vec_init_bytes(&store->messages, sizeof(Message), alignof(Message), limit));
  if (rc != SALTS_OK) return rc;
  rc = flowie_stl_error(hash_map_init_bytes(&store->by_topic, sizeof(vstr), alignof(vstr),
                                            sizeof(size_t), alignof(size_t), limit,
                                            flowie_directory_key_hash, flowie_directory_key_equal,
                                            nullptr));
  if (rc != SALTS_OK) {
    vec_destroy(&store->messages);
    return rc;
  }
  store->limit = limit;
  store->repository = repository;
  rc = flowie_stl_error(vec_reserve(&store->messages, limit));
  if (rc == SALTS_OK) rc = flowie_stl_error(hash_map_reserve(&store->by_topic, limit));
  if (rc != SALTS_OK) flowie_retained_store_destroy(store);
  return rc;
}

void flowie_retained_store_destroy(Store *store) {
  if (!store || !store->limit) return;
  hash_map_destroy(&store->by_topic);
  for (size_t i = 0; i < vec_size(&store->messages); ++i)
    clear(*static_cast<Message *>(vec_at(&store->messages, i)));
  vec_destroy(&store->messages);
  *store = {};
}

int flowie_retained_store_full_for(const Store *store, flowie_mqtt_span_t topic) {
  return vec_size(&store->messages) >= store->limit && !lookup(*store, topic);
}

int flowie_retained_store_apply(Store *store, uint64_t publisher,
                                const flowie_mqtt_packet_view_t *packet,
                                const flowie_mqtt_publish_view_t *publish, uint64_t expiry) {
  if (!store || !store->limit || !publisher || !packet || !publish || !publish->retain ||
      !publish->topic.size || !publish->topic.data) return SALTS_EINVAL;
  const size_t *slot = lookup(*store, publish->topic);
  if (!publish->payload.size) return slot ? erase(*store, *slot, true) : SALTS_OK;
  if (!slot && vec_size(&store->messages) >= store->limit) return SALTS_ENOSPC;
  auto *current = slot ? static_cast<Message *>(vec_at(&store->messages, *slot)) : nullptr;
  if (slot && !current) return SALTS_EPROTO;
  Row row = FLOWIE_PROTOCOL_RETAINED_ROW_INIT;
  row.topic = publish->topic;
  row.publisher_session_id = publisher;
  row.expiry_at_epoch_seconds = expiry;
  row.mqtt_version = packet->version;
  row.qos = publish->qos;
  row.properties = publish->properties.values;
  row.payload = publish->payload;
  if (store->repository) {
    if (current && (!current->revision || current->revision >= INT64_MAX)) return SALTS_ERANGE;
    row.expected_revision = current ? current->revision : 0;
    row.revision = row.expected_revision + 1;
  }
  tstr replacement = tstr_new_len(packet->packet.data, packet->packet.size);
  if (!replacement) return SALTS_ENOMEM;
  if (!current) return insert(*store, row, replacement, true);

  // A failed compare-and-swap leaves the old bytes and revision intact.
  if (store->repository) {
    const int rc = flowie_protocol_repository_retained_save(store->repository, &row);
    if (rc != SALTS_OK) {
      tstr_free(replacement);
      return rc;
    }
  }
  tstr_free(current->packet);
  current->packet = replacement;
  current->version = row.mqtt_version;
  current->publisher_session_id = publisher;
  current->expiry_at_epoch_seconds = expiry;
  current->revision = row.revision;
  return SALTS_OK;
}

int flowie_retained_store_restore(Store *store, const Row *row) {
  if (!store || !store->limit || !row || !row->topic.data || !row->topic.size) return SALTS_EINVAL;
  if (lookup(*store, row->topic)) return SALTS_EALREADY;
  if (vec_size(&store->messages) >= store->limit) return SALTS_ENOSPC;
  constexpr size_t header_capacity = 16;
  if (row->topic.size > SIZE_MAX - row->properties.size ||
      row->topic.size + row->properties.size > SIZE_MAX - row->payload.size ||
      row->topic.size + row->properties.size + row->payload.size > SIZE_MAX - header_capacity)
    return SALTS_ERANGE;
  const size_t capacity = header_capacity + row->topic.size + row->properties.size + row->payload.size;
  tstr packet = tstr_new_len(nullptr, capacity);
  if (!packet) return SALTS_ENOMEM;
  flowie_mqtt_publish_packet_t publish = FLOWIE_MQTT_PUBLISH_PACKET_INIT;
  publish.version = row->mqtt_version;
  publish.qos = row->qos;
  publish.retain = 1;
  publish.packet_id = row->qos ? 1 : 0;
  publish.topic = row->topic;
  publish.properties = row->properties;
  publish.payload = row->payload;
  size_t written = 0;
  const int rc = flowie_mqtt_publish_packet_encode(&publish, reinterpret_cast<uint8_t *>(packet),
                                                   capacity, &written);
  if (rc != FLOWIE_MQTT_PARSE_OK || !tstr_set_len_checked(packet, written)) {
    tstr_free(packet);
    return SALTS_EPROTO;
  }
  return insert(*store, *row, packet, false);
}

int flowie_retained_store_next(Store *store, size_t *cursor,
                               const flowie_mqtt_subscription_view_t *subscription,
                               uint64_t subscriber, uint64_t now, const Message **out) {
  if (!store || !cursor || !subscription || !now || !out) return SALTS_EINVAL;
  *out = nullptr;
  // One pass over the table. A deletion moves the final entry to this slot.
  while (*cursor < vec_size(&store->messages)) {
    const auto *message = static_cast<const Message *>(vec_at_const(&store->messages, *cursor));
    if (!message || !message->topic || !message->packet) return SALTS_EPROTO;
    if (message->expiry_at_epoch_seconds && message->expiry_at_epoch_seconds <= now) {
      const int rc = erase(*store, *cursor, true);
      if (rc != SALTS_OK) return rc;
      continue;
    }
    ++*cursor;
    const auto topic = topic_of(*message);
    if (flowie_system_topic_is_version(topic)) continue;
    int matched = 0;
    if (flowie_mqtt_topic_matches(subscription->filter, topic, &matched) != FLOWIE_MQTT_PARSE_OK)
      return SALTS_EPROTO;
    if (!matched || (subscription->no_local && message->publisher_session_id == subscriber))
      continue;
    *out = message;
    break;
  }
  return SALTS_OK;
}
