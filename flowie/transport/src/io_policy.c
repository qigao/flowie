#include "io_policy.h"

#include <core/platform.h>
#include <core/error.h>

#include <limits.h>
#include <string.h>

#define FLOWIE_IO_NANOSECONDS_PER_MILLISECOND UINT64_C(1000000)

static int flowie_io_budget_config_valid(const flowie_io_budget_config_t *config) {
  if (!config ||
      (config->admission != FLOWIE_IO_ADMISSION_FAIL && config->admission != FLOWIE_IO_ADMISSION_BLOCK)) {
    return 0;
  }
  return config->admission == FLOWIE_IO_ADMISSION_BLOCK || config->wait_timeout_ms == 0u;
}

static int flowie_io_budget_fits(const flowie_io_budget_t *budget, size_t bytes) {
  if (budget->messages == SIZE_MAX || budget->bytes > SIZE_MAX - bytes) return 0;
  if (budget->max_messages != 0 && budget->messages >= budget->max_messages) return 0;
  if (budget->max_bytes != 0 && bytes > budget->max_bytes - budget->bytes) return 0;
  return 1;
}

static uint64_t flowie_io_deadline_ns(uint64_t timeout_ms) {
  uint64_t now = hrtime();
  if (timeout_ms > (UINT64_MAX - now) / FLOWIE_IO_NANOSECONDS_PER_MILLISECOND) return UINT64_MAX;
  return now + timeout_ms * FLOWIE_IO_NANOSECONDS_PER_MILLISECOND;
}

static int flowie_io_wait_changed(flowie_io_budget_t *budget, uint64_t deadline_ns) {
  uint64_t now;
  if (deadline_ns == UINT64_MAX) {
    sync_cond_wait(&budget->changed, &budget->mutex);
    return SALTS_OK;
  }
  now = hrtime();
  if (now >= deadline_ns) return SALTS_ETIMEDOUT;
  return sync_cond_timedwait(&budget->changed, &budget->mutex, deadline_ns - now) == 0
             ? SALTS_OK
             : SALTS_ETIMEDOUT;
}

int flowie_io_budget_init(flowie_io_budget_t *budget, const flowie_io_budget_config_t *config) {
  if (!budget || !flowie_io_budget_config_valid(config)) return SALTS_EINVAL;
  memset(budget, 0, sizeof(*budget));
  sync_mutex_init(&budget->mutex);
  sync_cond_init(&budget->changed);
  budget->max_messages = config->max_messages;
  budget->max_bytes = config->max_bytes;
  budget->admission = config->admission;
  budget->wait_timeout_ms = config->wait_timeout_ms;
  budget->initialized = 1;
  return SALTS_OK;
}

void flowie_io_budget_destroy(flowie_io_budget_t *budget) {
  if (!budget || !budget->initialized) return;
  flowie_io_budget_close(budget);
  sync_cond_destroy(&budget->changed);
  sync_mutex_destroy(&budget->mutex);
  memset(budget, 0, sizeof(*budget));
}

int flowie_io_budget_open(flowie_io_budget_t *budget) {
  if (!budget || !budget->initialized) return SALTS_EINVAL;
  sync_mutex_lock(&budget->mutex);
  if (budget->messages != 0 || budget->bytes != 0) {
    sync_mutex_unlock(&budget->mutex);
    return SALTS_EBUSY;
  }
  budget->accepting = 1;
  sync_cond_broadcast(&budget->changed);
  sync_mutex_unlock(&budget->mutex);
  return SALTS_OK;
}

void flowie_io_budget_close(flowie_io_budget_t *budget) {
  if (!budget || !budget->initialized) return;
  sync_mutex_lock(&budget->mutex);
  budget->accepting = 0;
  sync_cond_broadcast(&budget->changed);
  sync_mutex_unlock(&budget->mutex);
}

int flowie_io_budget_acquire(flowie_io_budget_t *budget, size_t bytes) {
  uint64_t deadline_ns = UINT64_MAX;
  int rc = SALTS_OK;
  if (!budget || !budget->initialized) return SALTS_EINVAL;
  if (budget->max_bytes != 0 && bytes > budget->max_bytes) return SALTS_ENOSPC;
  if (budget->admission == FLOWIE_IO_ADMISSION_BLOCK && budget->wait_timeout_ms != UINT64_MAX) {
    deadline_ns = flowie_io_deadline_ns(budget->wait_timeout_ms);
  }
  sync_mutex_lock(&budget->mutex);
  for (;;) {
    if (!budget->accepting) {
      rc = SALTS_ESHUTDOWN;
      break;
    }
    if (flowie_io_budget_fits(budget, bytes)) {
      budget->messages += 1u;
      budget->bytes += bytes;
      break;
    }
    if (budget->admission == FLOWIE_IO_ADMISSION_FAIL) {
      rc = SALTS_ENOSPC;
      break;
    }
    rc = flowie_io_wait_changed(budget, deadline_ns);
    if (rc != SALTS_OK) break;
  }
  sync_mutex_unlock(&budget->mutex);
  return rc;
}

int flowie_io_budget_release(flowie_io_budget_t *budget, size_t bytes) {
  if (!budget || !budget->initialized) return SALTS_EINVAL;
  sync_mutex_lock(&budget->mutex);
  if (budget->messages == 0 || budget->bytes < bytes) {
    sync_mutex_unlock(&budget->mutex);
    return SALTS_ERANGE;
  }
  budget->messages -= 1u;
  budget->bytes -= bytes;
  sync_cond_broadcast(&budget->changed);
  sync_mutex_unlock(&budget->mutex);
  return SALTS_OK;
}

int flowie_io_budget_drain(flowie_io_budget_t *budget, uint64_t timeout_ms) {
  uint64_t deadline_ns = timeout_ms == UINT64_MAX ? UINT64_MAX : flowie_io_deadline_ns(timeout_ms);
  int rc = SALTS_OK;
  if (!budget || !budget->initialized) return SALTS_EINVAL;
  sync_mutex_lock(&budget->mutex);
  while (budget->messages != 0) {
    if (timeout_ms == 0) {
      rc = SALTS_ETIMEDOUT;
      break;
    }
    rc = flowie_io_wait_changed(budget, deadline_ns);
    if (rc != SALTS_OK) break;
  }
  sync_mutex_unlock(&budget->mutex);
  return rc;
}

int flowie_io_budget_snapshot(flowie_io_budget_t *budget, flowie_io_budget_snapshot_t *out) {
  if (!budget || !budget->initialized || !out) return SALTS_EINVAL;
  sync_mutex_lock(&budget->mutex);
  out->messages = budget->messages;
  out->bytes = budget->bytes;
  out->max_messages = budget->max_messages;
  out->max_bytes = budget->max_bytes;
  out->accepting = budget->accepting;
  sync_mutex_unlock(&budget->mutex);
  return SALTS_OK;
}

void flowie_round_robin_init(flowie_round_robin_t *selector) {
  if (!selector) return;
  atomic_init(&selector->cursor, 0u);
}

int flowie_round_robin_next(flowie_round_robin_t *selector, size_t candidate_count, size_t *index) {
  uint_fast64_t ticket;
  if (!selector || !index || candidate_count == 0) return SALTS_EINVAL;
  ticket = atomic_fetch_add_explicit(&selector->cursor, 1u, memory_order_relaxed);
  *index = (size_t)(ticket % candidate_count);
  return SALTS_OK;
}

