#ifndef FLOWIE_IO_POLICY_INTERNAL_H
#define FLOWIE_IO_POLICY_INTERNAL_H

#include "io_budget.h"

#include <stdatomic.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct flowie_round_robin_s {
  atomic_uint_fast64_t cursor;
} flowie_round_robin_t;

void flowie_round_robin_init(flowie_round_robin_t *selector);
int flowie_round_robin_next(flowie_round_robin_t *selector, size_t candidate_count, size_t *index);

#ifdef __cplusplus
}
#endif

#endif
