#ifndef FLOWIE_IO_POLICY_INTERNAL_H
#define FLOWIE_IO_POLICY_INTERNAL_H

#include <threads/threads.h>

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum flowie_io_admission_policy_e {
  FLOWIE_IO_ADMISSION_FAIL = 0,
  FLOWIE_IO_ADMISSION_BLOCK
} flowie_io_admission_policy_t;

typedef struct flowie_io_budget_config_s {
  size_t max_messages;
  size_t max_bytes;
  flowie_io_admission_policy_t admission;
  /** BLOCK only. Zero checks immediately; UINT64_MAX waits without a deadline. */
  uint64_t wait_timeout_ms;
} flowie_io_budget_config_t;

typedef struct flowie_io_budget_snapshot_s {
  size_t messages;
  size_t bytes;
  size_t max_messages;
  size_t max_bytes;
  int accepting;
} flowie_io_budget_snapshot_t;

/**
 * Composite message/byte admission budget.
 *
 * One mutex owns both counters so a reservation is committed atomically across
 * the two limits. The owner must close admission before destroying the budget.
 */
typedef struct flowie_io_budget_s {
  sync_mutex_t mutex;
  sync_cond_t changed;
  size_t messages;
  size_t bytes;
  size_t max_messages;
  size_t max_bytes;
  uint64_t wait_timeout_ms;
  flowie_io_admission_policy_t admission;
  int accepting;
  int initialized;
} flowie_io_budget_t;

int flowie_io_budget_init(flowie_io_budget_t *budget, const flowie_io_budget_config_t *config);
void flowie_io_budget_destroy(flowie_io_budget_t *budget);
int flowie_io_budget_open(flowie_io_budget_t *budget);
void flowie_io_budget_close(flowie_io_budget_t *budget);
int flowie_io_budget_acquire(flowie_io_budget_t *budget, size_t bytes);
int flowie_io_budget_release(flowie_io_budget_t *budget, size_t bytes);
int flowie_io_budget_drain(flowie_io_budget_t *budget, uint64_t timeout_ms);
int flowie_io_budget_snapshot(flowie_io_budget_t *budget, flowie_io_budget_snapshot_t *out);

typedef struct flowie_round_robin_s {
  atomic_uint_fast64_t cursor;
} flowie_round_robin_t;

void flowie_round_robin_init(flowie_round_robin_t *selector);
int flowie_round_robin_next(flowie_round_robin_t *selector, size_t candidate_count, size_t *index);

#ifdef __cplusplus
}
#endif

#endif
