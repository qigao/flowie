#ifndef FLOWIE_CONTROL_RELEASE_REDIS_H
#define FLOWIE_CONTROL_RELEASE_REDIS_H

#include "control_release_store.h"
#include <redis_reply.h>

typedef struct flowie_release_redis_s flowie_release_redis_t;

typedef struct flowie_release_redis_arg_s {
  const void *data;
  size_t size;
} flowie_release_redis_arg_t;

const char *flowie_release_redis_script(size_t *size);
int flowie_release_redis_open(uint16_t port, const char *namespace_name,
    const char *environment, const char *domain, flowie_release_redis_t **out);
void flowie_release_redis_close(flowie_release_redis_t *redis);
int flowie_release_redis_ready(const flowie_release_redis_t *redis);
int flowie_release_redis_call(flowie_release_redis_t *redis, const char *operation,
    const flowie_release_journal_scope_t *scope, const flowie_release_redis_arg_t *args,
    size_t count, uint64_t deadline, redis_reply_t **out);

#endif
