#include "subscription_match.h"
#include "stl_error.h"

#include <cstdlib>
#include <type_traits>

namespace {

using Entry = flowie_subscription_entry_t;
using Member = flowie_subscription_member_t;
using Target = flowie_fanout_target_t;
static_assert(std::is_trivially_copyable<Target>::value, "The endpoint stores targets in a C vector");

int append_identifier(Target &target, uint32_t id) {
  // Distinct matching filters may carry the same identifier.
  return id ? flowie_stl_error(vec_push(target.subscription_identifiers, &id)) : SALTS_OK;
}

class SubscriptionMatcher final {
public:
  SubscriptionMatcher(uint64_t publisher, uint8_t qos, flowie_shared_inspect_fn inspect,
                      void *ctx, vec_t &targets) noexcept
      : publisher_(publisher), qos_(qos), inspect_(inspect), ctx_(ctx), targets_(targets) {}

  SubscriptionMatcher(const SubscriptionMatcher &) = delete;
  SubscriptionMatcher &operator=(const SubscriptionMatcher &) = delete;

  // The C operations report status and transfer no exceptions. Keep cleanup
  // at the single return boundary without adding a C++ unwind dependency.
  void release_scratch() {
    if (matches_ready_) vec_destroy(&matches_);
    if (index_ready_) hash_map_destroy(&index_);
    flowie_bitmap_index_destroy(selected_);
  }

  int match(flowie_topic_index_t &topics, vec_t &entries, size_t max_sessions,
            flowie_mqtt_span_t topic) {
    int rc = flowie_bitmap_index_create(max_sessions, &selected_);
    if (rc != SALTS_OK) return rc;
    rc = flowie_stl_error(hash_map_init_bytes(&index_, sizeof(uint64_t), alignof(uint64_t),
                                              sizeof(size_t), alignof(size_t), max_sessions,
                                              hash_bytes, hash_key_equal, nullptr));
    if (rc != SALTS_OK) return rc;
    index_ready_ = true;
    rc = flowie_stl_error(vec_init_bytes(&matches_, sizeof(size_t), alignof(size_t), SIZE_MAX));
    if (rc != SALTS_OK) return rc;
    matches_ready_ = true;
    rc = flowie_topic_index_match(&topics, topic, &matches_);
    if (rc != SALTS_OK) return rc;
    // Preserve topic-index order. Each candidate filter scans its members at
    // most once. Never keep a target address across a vector append.
    for (size_t i = 0; i < vec_size(&matches_); ++i) {
      const auto *slot = static_cast<const size_t *>(vec_at_const(&matches_, i));
      auto *entry = slot ? static_cast<Entry *>(vec_at(&entries, *slot)) : nullptr;
      if (!entry || !entry->active || !entry->filter || !entry->session_ids) return SALTS_EPROTO;
      const flowie_mqtt_span_t filter{reinterpret_cast<const uint8_t *>(entry->filter),
                                      tstr_len(entry->filter)};
      int matched = 0;
      if (flowie_mqtt_topic_matches(filter, topic, &matched) != FLOWIE_MQTT_PARSE_OK)
        return SALTS_EPROTO;
      if (!matched) continue;
      rc = entry->shared ? shared(*entry) : ordinary(*entry);
      if (rc != SALTS_OK) return rc;
    }
    size_t count = 0;
    rc = flowie_bitmap_index_count(selected_, &count);
    if (rc != SALTS_OK) return rc;
    return count == hash_map_size(&index_) ? SALTS_OK : SALTS_EPROTO;
  }

private:
  int append(const Member &member) {
    Target target{};
    int rc = flowie_fanout_target_init(&target, member.session, member.qos,
                                       member.retain_as_published, member.subscription_identifier);
    if (rc != SALTS_OK) return rc;
    rc = flowie_stl_error(vec_push(&targets_, &target));
    if (rc != SALTS_OK) flowie_fanout_target_identifiers_destroy(&target);
    return rc;
  }

  int merge(const Member &member) {
    int present = 0;
    int rc = flowie_bitmap_index_contains(selected_, member.session_id, &present);
    if (rc != SALTS_OK) return rc;
    if (present) {
      const auto *slot = static_cast<const size_t *>(hash_map_get_const(&index_, &member.session_id));
      auto *target = slot ? static_cast<Target *>(vec_at(&targets_, *slot)) : nullptr;
      if (!target || target->session != member.session) return SALTS_EPROTO;
      if (member.qos > target->qos) target->qos = member.qos;
      if (member.retain_as_published) target->retain_as_published = 1;
      return append_identifier(*target, member.subscription_identifier);
    }
    const size_t slot = vec_size(&targets_);
    rc = append(member);
    if (rc != SALTS_OK) return rc;
    // Both indices are local to this match. On failure the caller already
    // owns the appended target and will release the entire prefix.
    rc = flowie_stl_error(hash_map_put(&index_, &member.session_id, &slot));
    if (rc != SALTS_OK) return rc;
    return flowie_bitmap_index_add(selected_, member.session_id);
  }

  int ordinary(Entry &entry) {
    flowie_pattern_selection_iterator_t it = FLOWIE_PATTERN_SELECTION_ITERATOR_INIT;
    int rc = flowie_pattern_selection_begin(&entry.selector, FLOWIE_PATTERN_SELECT_FAN_OUT,
                                            vec_size(&entry.members), &it);
    if (rc == SALTS_ENOENT) return SALTS_OK;
    if (rc != SALTS_OK) return rc;
    size_t slot;
    while ((rc = flowie_pattern_selection_next(&it, &slot)) == SALTS_OK) {
      const auto *member = static_cast<const Member *>(vec_at_const(&entry.members, slot));
      int present = 0;
      if (!member || !member->session ||
          flowie_bitmap_index_contains(entry.session_ids, member->session_id, &present) != SALTS_OK ||
          !present) return SALTS_EPROTO;
      if (member->no_local && member->session_id == publisher_) continue;
      rc = merge(*member);
      if (rc != SALTS_OK) return rc;
    }
    return rc == SALTS_ENOENT ? SALTS_OK : rc;
  }

  int shared(Entry &entry) {
    size_t count = 0;
    int rc = flowie_bitmap_index_count(entry.session_ids, &count);
    if (rc != SALTS_OK || !count) return rc;
    flowie_pattern_selection_iterator_t it = FLOWIE_PATTERN_SELECTION_ITERATOR_INIT;
    rc = flowie_pattern_selection_begin(&entry.selector, FLOWIE_PATTERN_SELECT_ROUND_ROBIN,
                                        count, &it);
    if (rc != SALTS_OK) return rc;
    const Member *offline = nullptr;
    size_t rank;
    while ((rc = flowie_pattern_selection_next(&it, &rank)) == SALTS_OK) {
      uint64_t id;
      if (flowie_bitmap_index_select(entry.session_ids, rank, &id) != SALTS_OK) return SALTS_EPROTO;
      const auto *slot = static_cast<const size_t *>(hash_map_get_const(&entry.member_index, &id));
      const auto *member = slot ? static_cast<const Member *>(vec_at_const(&entry.members, *slot))
                                : nullptr;
      if (!member || !member->session || member->session_id != id) return SALTS_EPROTO;
      if (member->no_local && id == publisher_) continue;
      flowie_shared_candidate_t state = FLOWIE_SHARED_UNAVAILABLE;
      const bool consider_offline = !offline && qos_ && member->qos;
      rc = inspect_(ctx_, member->session, consider_offline, &state);
      if (rc != SALTS_OK) return rc;
      if (state == FLOWIE_SHARED_ONLINE) return append(*member);
      if (state == FLOWIE_SHARED_OFFLINE) offline = member;
    }
    if (rc != SALTS_ENOENT) return rc;
    return offline ? append(*offline) : SALTS_OK;
  }

  uint64_t publisher_;
  uint8_t qos_;
  flowie_shared_inspect_fn inspect_;
  void *ctx_;
  vec_t &targets_;
  flowie_bitmap_index_t *selected_ = nullptr;
  hash_map_t index_{};
  vec_t matches_{};
  bool index_ready_ = false;
  bool matches_ready_ = false;
};

} // namespace

int flowie_subscription_match(flowie_topic_index_t *topics, vec_t *entries, size_t max_sessions,
                               uint64_t publisher_session_id, flowie_mqtt_span_t topic,
                               uint8_t publish_qos, flowie_shared_inspect_fn inspect, void *ctx,
                               vec_t *targets) {
  if (!topics || !entries || !max_sessions || !topic.data || !topic.size || !inspect ||
      !targets || vec_size(targets)) return SALTS_EINVAL;
  SubscriptionMatcher matcher(publisher_session_id, publish_qos, inspect, ctx, *targets);
  const int rc = matcher.match(*topics, *entries, max_sessions, topic);
  matcher.release_scratch();
  return rc;
}

int flowie_fanout_target_init(Target *target, flowie_endpoint_session_t *session,
                              uint8_t qos, uint8_t retain_as_published, uint32_t identifier) {
  if (!target || !session || target->subscription_identifiers) return SALTS_EINVAL;
  auto *ids = static_cast<vec_t *>(std::calloc(1, sizeof(vec_t)));
  if (!ids) return SALTS_ENOMEM;
  int rc = flowie_stl_error(vec_init_bytes(ids, sizeof(uint32_t), alignof(uint32_t), SIZE_MAX));
  if (rc != SALTS_OK) {
    std::free(ids);
    return rc;
  }
  *target = {session, qos, retain_as_published, ids};
  rc = append_identifier(*target, identifier);
  if (rc != SALTS_OK) flowie_fanout_target_identifiers_destroy(target);
  return rc;
}

void flowie_fanout_target_identifiers_destroy(Target *target) {
  if (!target || !target->subscription_identifiers) return;
  vec_destroy(target->subscription_identifiers);
  std::free(target->subscription_identifiers);
  target->subscription_identifiers = nullptr;
}

void flowie_fanout_targets_destroy(vec_t *targets) {
  if (!targets) return;
  for (size_t i = 0; i < vec_size(targets); ++i)
    flowie_fanout_target_identifiers_destroy(static_cast<Target *>(vec_at(targets, i)));
  vec_destroy(targets);
}
