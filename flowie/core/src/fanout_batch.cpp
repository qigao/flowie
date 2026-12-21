#include "fanout_batch.h"

#include <core/error.h>

#include <cstdlib>

namespace {

using Append = flowie_protocol_delivery_append_t;

/* The endpoint owns the deliveries and packets. Only the temporary append
 * records are ours. Rollback can fail, so it is explicit and never deferred
 * to the destructor. */
class FanoutBatch final {
public:
  FanoutBatch(flowie_fanout_delivery_t *deliveries, size_t count,
              const flowie_fanout_batch_ops_t &ops, flowie_fanout_batch_result_t &result) noexcept
      : deliveries_(deliveries), count_(count), ops_(ops), result_(result) {}

  FanoutBatch(const FanoutBatch &) = delete;
  FanoutBatch &operator=(const FanoutBatch &) = delete;

  ~FanoutBatch() noexcept {
    if (entries_ != &single_) std::free(entries_);
  }

  int commit(flowie_protocol_repository_t *repository) noexcept {
    for (size_t i = 0; i < count_; ++i)
      if (deliveries_[i].qos) ++result_.qos_count;
    if (!result_.qos_count) return SALTS_OK;

    // Allocate all undo records before mutating the first session.
    if (result_.qos_count > 1) {
      if (result_.qos_count > SIZE_MAX / sizeof(Append)) return SALTS_ERANGE;
      entries_ = static_cast<Append *>(std::malloc(result_.qos_count * sizeof(Append)));
      if (!entries_) return SALTS_ENOMEM;
    }

    for (size_t i = 0; i < count_; ++i) {
      if (!deliveries_[i].qos) continue;
      const int rc = ops_.stage(&deliveries_[i], &entries_[staged_]);
      if (rc != SALTS_OK) {
        rollback(i);
        return rc;
      }
      ++staged_;
    }
    if (!repository) return SALTS_OK;

    const int rc = ops_.append(repository, entries_, staged_);
    if (rc != SALTS_OK) {
      result_.store_failed = 1;
      rollback(count_);
    }
    return rc;
  }

private:
  void rollback(size_t end) noexcept {
    // A repeated session forms a revision chain. Skip QoS 0 in both
    // directions so each undo sees its own append record.
    while (end) {
      auto &delivery = deliveries_[--end];
      if (!delivery.qos) continue;
      const int rc = ops_.undo(&delivery, &entries_[--staged_]);
      if (rc != SALTS_OK && result_.undo_status == SALTS_OK) result_.undo_status = rc;
    }
  }

  flowie_fanout_delivery_t *const deliveries_;
  const size_t count_;
  const flowie_fanout_batch_ops_t &ops_;
  flowie_fanout_batch_result_t &result_;
  Append single_;
  Append *entries_ = &single_;
  size_t staged_ = 0;
};

} // namespace

int flowie_fanout_batch_commit(flowie_fanout_delivery_t *deliveries, size_t count,
                               int persistence_enabled, flowie_protocol_repository_t *repository,
                               const flowie_fanout_batch_ops_t *ops,
                               flowie_fanout_batch_result_t *result) noexcept {
  if (!result) return SALTS_EINVAL;
  *result = {};
  if ((!deliveries && count) || !ops || !ops->stage || !ops->undo ||
      (persistence_enabled && (!repository || !ops->append))) {
    result->status = SALTS_EINVAL;
    return result->status;
  }
  FanoutBatch batch(deliveries, count, *ops, *result);
  result->status = batch.commit(persistence_enabled ? repository : nullptr);
  return result->undo_status != SALTS_OK ? result->undo_status : result->status;
}
