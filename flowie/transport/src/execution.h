#ifndef FLOWIE_EXECUTION_INTERNAL_H
#define FLOWIE_EXECUTION_INTERNAL_H

#include "flowie/execution.h"

typedef struct flowie_execution_s {
  coro_executor_t *executor;
  size_t shard;
  flowie_execution_kind_t kind;
  int owns_executor;
} flowie_execution_t;

typedef int (*flowie_execution_call_fn)(void *arg);

int flowie_execution_init(flowie_execution_t *execution, const flowie_execution_binding_t *binding,
                          size_t coroutine_capacity, size_t stack_size);
int flowie_execution_start(flowie_execution_t *execution);
int flowie_execution_post(flowie_execution_t *execution, coro_fn fn, void *arg);
int flowie_execution_call(flowie_execution_t *execution, flowie_execution_call_fn fn, void *arg,
                          uint64_t timeout_ns);
int flowie_execution_call_coro(flowie_execution_t *execution, flowie_execution_call_fn fn, void *arg,
                               uint64_t timeout_ns);
void flowie_execution_stop(flowie_execution_t *execution);
void flowie_execution_destroy(flowie_execution_t *execution);

#endif /* FLOWIE_EXECUTION_INTERNAL_H */
