#include "execution.h"

#include <threads/threads.h>

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

typedef struct flowie_execution_call_s {
  flowie_execution_call_fn fn;
  void *arg;
  sync_mutex_t mutex;
  sync_cond_t changed;
  atomic_int refs;
  int started;
  int canceled;
  int done;
  int status;
} flowie_execution_call_t;

static size_t flowie_execution_next_power_of_two(size_t value) {
  size_t result = 1u;
  while (result < value && result <= SIZE_MAX / 2u)
    result *= 2u;
  return result < value ? 0u : result;
}

static void flowie_execution_call_release(flowie_execution_call_t *call) {
  if (call == NULL || atomic_fetch_sub_explicit(&call->refs, 1, memory_order_acq_rel) != 1)
    return;
  sync_cond_destroy(&call->changed);
  sync_mutex_destroy(&call->mutex);
  free(call);
}

static void flowie_execution_call_run(coro_t *coroutine, void *arg) {
  flowie_execution_call_t *call = (flowie_execution_call_t *)arg;
  int status;
  (void)coroutine;
  sync_mutex_lock(&call->mutex);
  if (call->canceled) {
    sync_mutex_unlock(&call->mutex);
    return;
  }
  call->started = 1;
  sync_cond_signal(&call->changed);
  sync_mutex_unlock(&call->mutex);
  status = call->fn(call->arg);
  sync_mutex_lock(&call->mutex);
  call->status = status;
  call->done = 1;
  sync_cond_signal(&call->changed);
  sync_mutex_unlock(&call->mutex);
}

static void flowie_execution_call_cancel(void *arg, int status) {
  flowie_execution_call_t *call = (flowie_execution_call_t *)arg;
  sync_mutex_lock(&call->mutex);
  call->started = 1;
  call->status = status;
  call->done = 1;
  sync_cond_signal(&call->changed);
  sync_mutex_unlock(&call->mutex);
}

static void flowie_execution_call_finalize(void *arg) {
  flowie_execution_call_release((flowie_execution_call_t *)arg);
}

int flowie_execution_init(flowie_execution_t *execution, const flowie_execution_binding_t *binding,
                          size_t coroutine_capacity, size_t stack_size) {
  int status;
  if (execution == NULL || coroutine_capacity == 0u || coroutine_capacity > SIZE_MAX / 2u)
    return SALTS_EINVAL;
  memset(execution, 0, sizeof(*execution));
  status = flowie_execution_binding_validate(binding);
  if (status != SALTS_OK) return status;
  execution->kind = binding->kind;
  if (binding->kind == FLOWIE_EXECUTION_PRIVATE) {
    coro_executor_config_t config = CORO_EXECUTOR_CONFIG_DEFAULT;
    config.worker_count = 1u;
    config.queue_capacity_per_worker = flowie_execution_next_power_of_two(coroutine_capacity * 2u);
    config.coroutine_pool.initial_capacity = coroutine_capacity < 16u ? coroutine_capacity : 16u;
    config.coroutine_pool.max_capacity = coroutine_capacity;
    config.coroutine_pool.stack_size = stack_size;
    if (config.queue_capacity_per_worker == 0u) return SALTS_ERANGE;
    execution->executor = coro_executor_create(&config);
    if (execution->executor == NULL) return SALTS_ENOMEM;
    execution->owns_executor = 1;
    execution->shard = 0u;
  } else {
    execution->executor = binding->executor;
    execution->shard = binding->shard;
    execution->owns_executor = binding->kind == FLOWIE_EXECUTION_OWNED_EXECUTOR;
  }
  return SALTS_OK;
}

int flowie_execution_start(flowie_execution_t *execution) {
  return execution == NULL || execution->executor == NULL ? SALTS_EINVAL : SALTS_OK;
}

int flowie_execution_post(flowie_execution_t *execution, coro_fn fn, void *arg) {
  coro_executor_task_t task;
  if (execution == NULL || execution->executor == NULL || fn == NULL) return SALTS_EINVAL;
  task = (coro_executor_task_t){fn, NULL, NULL, arg};
  return coro_executor_submit_to(execution->executor, execution->shard, &task);
}

static int flowie_execution_call_common(flowie_execution_t *execution, flowie_execution_call_fn fn, void *arg,
                                    uint64_t timeout_ns) {
  flowie_execution_call_t *call;
  coro_executor_task_t task;
  int status;
  if (execution == NULL || execution->executor == NULL || fn == NULL || timeout_ns == 0u)
    return SALTS_EINVAL;
  if (coro_executor_current() == execution->executor &&
      coro_executor_current_shard(execution->executor) == execution->shard)
    return fn(arg);
  call = (flowie_execution_call_t *)calloc(1u, sizeof(*call));
  if (call == NULL) return SALTS_ENOMEM;
  call->fn = fn;
  call->arg = arg;
  call->status = SALTS_EALREADY;
  atomic_init(&call->refs, 2);
  sync_mutex_init(&call->mutex);
  sync_cond_init(&call->changed);
  if (call->mutex == NULL || call->changed == NULL) {
    atomic_store(&call->refs, 1);
    flowie_execution_call_release(call);
    return SALTS_ENOMEM;
  }
  task = (coro_executor_task_t){flowie_execution_call_run, flowie_execution_call_cancel,
                                      flowie_execution_call_finalize, call};
  status = coro_executor_submit_to(execution->executor, execution->shard, &task);
  if (status != SALTS_OK) {
    flowie_execution_call_release(call);
    flowie_execution_call_release(call);
    return status;
  }
  sync_mutex_lock(&call->mutex);
  while (!call->started && !call->done) {
    if (sync_cond_timedwait(&call->changed, &call->mutex, timeout_ns) != SALTS_OK) break;
  }
  if (!call->started && !call->done) {
    call->canceled = 1;
    status = SALTS_ETIMEDOUT;
  } else {
    while (!call->done)
      sync_cond_wait(&call->changed, &call->mutex);
    status = call->status;
  }
  sync_mutex_unlock(&call->mutex);
  flowie_execution_call_release(call);
  return status;
}

int flowie_execution_call(flowie_execution_t *execution, flowie_execution_call_fn fn, void *arg,
                          uint64_t timeout_ns) {
  return flowie_execution_call_common(execution, fn, arg, timeout_ns);
}

int flowie_execution_call_coro(flowie_execution_t *execution, flowie_execution_call_fn fn, void *arg,
                               uint64_t timeout_ns) {
  return flowie_execution_call_common(execution, fn, arg, timeout_ns);
}

void flowie_execution_stop(flowie_execution_t *execution) {
  (void)execution;
}

void flowie_execution_destroy(flowie_execution_t *execution) {
  if (execution == NULL) return;
  if (execution->owns_executor && execution->executor != NULL) {
    (void)coro_executor_shutdown(execution->executor);
    (void)coro_executor_wait(execution->executor);
    (void)coro_executor_destroy(execution->executor);
  }
  memset(execution, 0, sizeof(*execution));
}
