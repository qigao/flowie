#include "control_release_redis.h"

#include <core/clock.h>
#include <core/error.h>
#include <redis_cflow.h>
#include <threads/threads.h>

#include <inttypes.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { REDIS_ARGUMENT_MAX = 16, REDIS_IO_TIMEOUT_MS = 1000,
       REDIS_REPLY_LIMIT = 512 * 1024, REDIS_COMMAND_LIMIT = 256 * 1024 };

typedef struct flowie_release_redis_request_s {
  uint64_t deadline;
  int count;
  const char *argv[REDIS_ARGUMENT_MAX];
  size_t sizes[REDIS_ARGUMENT_MAX];
  redis_reply_t *reply;
  int status;
} flowie_release_redis_request_t;

struct flowie_release_redis_s {
  redis_io_runtime runtime;
  redis_cflow_connection connection;
  sync_mutex_t gate;
  sync_cond_t changed;
  sync_cond_t available;
  sync_thread_t thread;
  flowie_release_redis_request_t *pending;
  int occupied;
  uint16_t port;
  int initialized;
  int closing;
  atomic_int fault;
  char environment[FLOWIE_SECURITY_ID_MAX + 1u];
  char domain[FLOWIE_SECURITY_ID_MAX + 1u];
  char key[4 * FLOWIE_SECURITY_ID_MAX];
};

static int redis_wait(flowie_release_redis_t *redis, uint64_t deadline) {
  const uint64_t now = monotonic_ms();
  if (now >= deadline) return SALTS_ETIMEDOUT;
  return redis_io_runtime_wait_idle(&redis->runtime, (deadline - now) * UINT64_C(1000000));
}

static int redis_command(flowie_release_redis_t *redis, int argc, const char **argv,
    const size_t *sizes, uint64_t deadline, redis_reply_t **out) {
  *out = NULL;
  redis_cflow_stream stream = {0};
  int rc = redis_cflow_command_open(&redis->connection, argc, argv, sizes, REDIS_REPLY_LIMIT, &stream);
  if (rc != SALTS_OK) return rc;
  for (;;) {
    redis_cflow_stream_step step = redis_cflow_stream_next(&stream);
    if (step.kind == REDIS_CFLOW_STREAM_WAIT) {
      rc = redis_wait(redis, deadline);
      if (rc != SALTS_OK) break;
    } else if (step.kind == REDIS_CFLOW_STREAM_ITEM && !*out) {
      *out = step.item;
    } else {
      redis_reply_free(step.item);
      if (step.kind == REDIS_CFLOW_STREAM_ERROR) rc = step.status;
      else if (step.kind != REDIS_CFLOW_STREAM_DONE || !*out) rc = SALTS_EPROTO;
      break;
    }
  }
  const int closed = redis_cflow_stream_destroy(&stream);
  if (rc == SALTS_OK) rc = closed;
  if (rc != SALTS_OK) {
    redis_reply_free(*out);
    *out = NULL;
  }
  return rc;
}

static int redis_wait_aof(flowie_release_redis_t *redis, uint64_t deadline) {
  const uint64_t now = monotonic_ms();
  if (now >= deadline) return SALTS_ETIMEDOUT;
  char timeout[24];
  snprintf(timeout, sizeof(timeout), "%" PRIu64, deadline - now);
  const char *argv[] = {"WAITAOF", "1", "0", timeout};
  redis_reply_t *reply;
  int rc = redis_command(redis, 4, argv, NULL, deadline, &reply);
  if (rc == SALTS_OK) {
    if (reply->type != REDIS_REPLY_ARRAY || reply->element_count != 2u ||
        reply->elements[0]->type != REDIS_REPLY_INTEGER) rc = SALTS_EPROTO;
    else if (reply->elements[0]->integer < 1) rc = SALTS_ETIMEDOUT;
  }
  redis_reply_free(reply);
  return rc;
}

static int redis_check_persistence(flowie_release_redis_t *redis, uint64_t deadline) {
  const char *argv[] = {"CONFIG", "GET", "maxmemory-policy"};
  redis_reply_t *reply;
  int rc = redis_command(redis, 3, argv, NULL, deadline, &reply);
  if (rc == SALTS_OK && (reply->type != REDIS_REPLY_ARRAY || reply->element_count != 2u ||
      reply->elements[1]->type != REDIS_REPLY_BULK_STRING ||
      strcmp(reply->elements[1]->str, "noeviction") != 0)) rc = SALTS_EPROTO;
  redis_reply_free(reply);
  return rc == SALTS_OK ? redis_wait_aof(redis, deadline) : rc;
}

static int redis_connect(flowie_release_redis_t *redis) {
  const redis_io_runtime_config io = {redis_io_default_backend_kind(), 1u, 1u};
  int rc = redis_io_runtime_init(&redis->runtime, &io);
  if (rc != SALTS_OK) return rc;
  const redis_cflow_open_config open = {&redis->runtime, "127.0.0.1", redis->port, 1u,
      REDIS_COMMAND_LIMIT, 4096u, REDIS_REPLY_LIMIT, 16384u, UINT64_C(1000000000)};
  rc = redis_cflow_connection_open(&redis->connection, &open);
  const uint64_t deadline = monotonic_ms() + REDIS_IO_TIMEOUT_MS;
  while (rc == SALTS_OK) {
    const redis_cflow_connect_step step = redis_cflow_connection_connect_next(&redis->connection);
    if (step.kind == REDIS_CFLOW_CONNECT_DONE) return redis_check_persistence(redis, deadline);
    if (step.kind == REDIS_CFLOW_CONNECT_ERROR) return step.status;
    rc = redis_wait(redis, deadline);
  }
  return rc;
}

static int redis_run_request(flowie_release_redis_t *redis, flowie_release_redis_request_t *request) {
  const uint64_t deadline = request->deadline;
  int rc = redis_command(redis, request->count, request->argv, request->sizes, deadline,
      &request->reply);
  if (rc != SALTS_OK) return rc;
  const redis_reply_t *reply = request->reply;
  if (reply->type != REDIS_REPLY_ARRAY || reply->element_count < 2u ||
      reply->elements[0]->type != REDIS_REPLY_INTEGER ||
      reply->elements[1]->type != REDIS_REPLY_INTEGER) return SALTS_EPROTO;
  if (reply->elements[0]->integer == 4) return SALTS_EIO;
  if (reply->elements[1]->integer) return redis_wait_aof(redis, deadline);
  return SALTS_OK;
}

static void redis_owner(void *context) {
  flowie_release_redis_t *redis = context;
  int status = redis_connect(redis);
  sync_mutex_lock(&redis->gate);
  atomic_store(&redis->fault, status);
  redis->initialized = 1;
  sync_cond_signal(&redis->changed);
  while (!redis->closing) {
    while (!redis->pending && !redis->closing) sync_cond_wait(&redis->changed, &redis->gate);
    if (redis->closing) break;
    flowie_release_redis_request_t *request = redis->pending;
    sync_mutex_unlock(&redis->gate);
    const int expired = monotonic_ms() >= request->deadline;
    status = expired ? SALTS_ETIMEDOUT : redis_run_request(redis, request);
    sync_mutex_lock(&redis->gate);
    /* A lost or unqualified result may already have changed Redis. Reopen
     * through normal journal recovery before issuing another command. */
    if (!expired && status != SALTS_OK) atomic_store(&redis->fault, status);
    request->status = status;
    redis->pending = NULL;
    sync_cond_signal(&redis->changed);
  }
  sync_mutex_unlock(&redis->gate);
  if (redis->connection.impl) (void)redis_cflow_connection_destroy(&redis->connection);
  if (redis->runtime.impl) (void)redis_io_runtime_destroy(&redis->runtime);
}

int flowie_release_redis_open(uint16_t port, const char *namespace_name,
    const char *environment, const char *domain, flowie_release_redis_t **out) {
  *out = NULL;
  if (!port || !namespace_name[0] ||
      namespace_name[strspn(namespace_name,
          "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.")]) return SALTS_EINVAL;
  flowie_release_redis_t *redis = calloc(1u, sizeof(*redis));
  if (!redis) return SALTS_ENOMEM;
  const int size = snprintf(redis->key, sizeof(redis->key), "flowie:rules:%s:%zu:%s:%s",
      namespace_name, strlen(environment), environment, domain);
  if (size < 0 || (size_t)size >= sizeof(redis->key)) {
    free(redis);
    return SALTS_ERANGE;
  }
  redis->port = port;
  atomic_init(&redis->fault, SALTS_OK);
  strcpy(redis->environment, environment);
  strcpy(redis->domain, domain);
  sync_mutex_init(&redis->gate);
  sync_cond_init(&redis->changed);
  sync_cond_init(&redis->available);
  int rc = sync_thread_create(&redis->thread, redis_owner, redis);
  if (rc != SALTS_OK) {
    sync_cond_destroy(&redis->available);
    sync_cond_destroy(&redis->changed);
    sync_mutex_destroy(&redis->gate);
    free(redis);
    return rc;
  }
  sync_mutex_lock(&redis->gate);
  while (!redis->initialized) sync_cond_wait(&redis->changed, &redis->gate);
  rc = atomic_load(&redis->fault);
  sync_mutex_unlock(&redis->gate);
  if (rc != SALTS_OK) flowie_release_redis_close(redis);
  else *out = redis;
  return rc;
}

int flowie_release_redis_ready(const flowie_release_redis_t *redis) {
  return atomic_load(&redis->fault) == SALTS_OK;
}

void flowie_release_redis_close(flowie_release_redis_t *redis) {
  sync_mutex_lock(&redis->gate);
  redis->closing = 1;
  sync_cond_signal(&redis->changed);
  sync_mutex_unlock(&redis->gate);
  (void)sync_thread_join(&redis->thread);
  sync_cond_destroy(&redis->available);
  sync_cond_destroy(&redis->changed);
  sync_mutex_destroy(&redis->gate);
  free(redis);
}

int flowie_release_redis_call(flowie_release_redis_t *redis, const char *operation,
    const flowie_release_journal_scope_t *scope, const flowie_release_redis_arg_t *args,
    size_t count, uint64_t deadline, redis_reply_t **out) {
  if (out) *out = NULL;
  /* A full slot is transient contention for normal journal settlement.
   * Worker calls instead report exhaustion of their explicit time budget. */
  const int slot_expired = deadline ? SALTS_ETIMEDOUT : SALTS_EBUSY;
  const uint64_t io_limit = monotonic_ms() + REDIS_IO_TIMEOUT_MS;
  if (!deadline || deadline > io_limit) deadline = io_limit;
  if (scope && (strcmp(scope->environment, redis->environment) != 0 ||
                strcmp(scope->domain, redis->domain) != 0)) return SALTS_EINVAL;
  const uint8_t *digest = scope ? scope->digest : NULL;
  char generation[24], pending_limit[16], history_limit[16];
  snprintf(generation, sizeof(generation), "%" PRIu64, scope ? scope->generation : 0u);
  snprintf(pending_limit, sizeof(pending_limit), "%u", FLOWIE_RULE_PENDING_MAX);
  snprintf(history_limit, sizeof(history_limit), "%u", FLOWIE_RULE_HISTORY_MAX);
  size_t script_size;
  const char *script = flowie_release_redis_script(&script_size);
  flowie_release_redis_request_t request = {.deadline = deadline, .count = 9,
      .argv = {"EVAL", script, "1", redis->key, operation, generation,
          digest ? (const char *)digest : "", pending_limit, history_limit},
      .sizes = {4u, script_size, 1u, strlen(redis->key), strlen(operation), strlen(generation),
          digest ? FLOWIE_RELEASE_DIGEST_BYTES : 0u, strlen(pending_limit), strlen(history_limit)}};
  if (count > REDIS_ARGUMENT_MAX - (size_t)request.count) return SALTS_EINVAL;
  for (size_t i = 0; i < count; ++i) {
    request.argv[request.count] = args[i].data;
    request.sizes[request.count++] = args[i].size;
  }
  sync_mutex_lock(&redis->gate);
  /* Only the current slot owner can wait on changed alongside the I/O
   * thread. Other callers have not lent their buffers and can time out. */
  int rc = SALTS_OK;
  while (redis->occupied) {
    const uint64_t now = monotonic_ms();
    if (now >= deadline) {
      rc = slot_expired;
      break;
    }
    rc = sync_cond_timedwait(&redis->available, &redis->gate,
        (deadline - now) * UINT64_C(1000000));
    if (rc != SALTS_OK) {
      if (monotonic_ms() >= deadline) rc = slot_expired;
      break;
    }
  }
  if (rc == SALTS_OK && !flowie_release_redis_ready(redis)) rc = SALTS_ESHUTDOWN;
  if (rc == SALTS_OK && monotonic_ms() >= deadline) rc = slot_expired;
  if (rc == SALTS_OK) {
    redis->occupied = 1;
    redis->pending = &request;
    sync_cond_signal(&redis->changed);
    while (redis->pending) sync_cond_wait(&redis->changed, &redis->gate);
    rc = request.status;
    /* Only a request expired before dispatch leaves the connection usable.
     * A timeout after dispatch is ambiguous and remains a hard failure. */
    if (rc == SALTS_ETIMEDOUT && flowie_release_redis_ready(redis)) rc = slot_expired;
    redis->occupied = 0;
    sync_cond_broadcast(&redis->available);
  }
  sync_mutex_unlock(&redis->gate);
  if (rc == SALTS_OK) {
    switch (request.reply->elements[0]->integer) {
    case 0:
      if (out) {
        *out = request.reply;
        return SALTS_OK;
      }
      break;
    case 1: rc = SALTS_ENOENT; break;
    case 2: rc = SALTS_ENOSPC; break;
    case 3: rc = SALTS_EPROTO; break;
    default: rc = SALTS_EIO; break;
    }
  }
  redis_reply_free(request.reply);
  return rc;
}
