#include "control_release_consumer.h"

#include <core/clock.h>
#include <core/error.h>
#include <core/tlog.h>
#include <threads/threads.h>

#include <stdlib.h>

#define FLOWIE_RELEASE_RETRY_MS UINT64_C(250)
#define NS_PER_MS UINT64_C(1000000)

struct flowie_control_release_consumer_s {
  flowie_control_release_consumer_config_t config;
  sync_thread_t thread;
  sync_mutex_t mutex;
  sync_cond_t changed;
  flowie_control_release_active_t active;
  int has_work;
  int recover;
  int initialized;
  int closing;
  int finished;
  int status;
};

typedef struct flowie_release_completion_s {
  int64_t sequence;
  int status;
  flowie_release_delivery_outcome_t delivery;
} flowie_release_completion_t;

static void consumer_wait_until(flowie_control_release_consumer_t *consumer, uint64_t until) {
  uint64_t now;
  while (!consumer->closing && (now = monotonic_ms()) < until)
    sync_cond_timedwait(&consumer->changed, &consumer->mutex, (until - now) * NS_PER_MS);
}

int flowie_control_release_consumer_retry(flowie_control_release_consumer_t *consumer,
    int status, uint64_t deadline) {
  if ((status != SALTS_EBUSY && status != SALTS_EIO) ||
      !flowie_control_release_journal_ready(consumer->config.journal)) return 0;
  const uint64_t now = monotonic_ms();
  if (now >= deadline) return 0;
  const uint64_t until = deadline - now < FLOWIE_RELEASE_RETRY_MS ?
      deadline : now + FLOWIE_RELEASE_RETRY_MS;
  sync_mutex_lock(&consumer->mutex);
  consumer_wait_until(consumer, until);
  const int retry = !consumer->closing && monotonic_ms() < deadline;
  sync_mutex_unlock(&consumer->mutex);
  return retry;
}

static int consumer_run(flowie_control_release_consumer_t *consumer,
    const flowie_release_journal_scope_t *scope, flowie_release_completion_t *completion) {
  const flowie_control_release_consumer_config_t *config = &consumer->config;
  if (consumer->recover) {
    const int rc = flowie_control_release_interrupt(config->journal, scope);
    if (rc != SALTS_OK) return rc;
    consumer->recover = 0;
  }
  if (!completion->sequence) {
    flowie_release_job_t job;
    const int rc = flowie_control_release_claim(config->journal, scope, &job);
    if (rc != SALTS_OK) return rc;
    completion->sequence = job.sequence;
    completion->status = config->process(config->context, scope, &job, &completion->delivery);
  }
  flowie_release_delivery_outcome_t *delivery = &completion->delivery;
  if (delivery->key[0]) {
    const int rc = flowie_control_release_finish_output(config->journal, delivery->key,
        delivery->status, delivery->http_status, 0);
    if (rc != SALTS_OK) return rc;
    delivery->key[0] = 0;
  }
  const int rc = flowie_control_release_finish(config->journal, scope,
      completion->sequence, completion->status);
  if (rc == SALTS_OK) completion->sequence = 0;
  return rc;
}

static void consumer_thread(void *context) {
  flowie_control_release_consumer_t *consumer = context;
  const flowie_control_release_consumer_config_t *config = &consumer->config;
  int status = config->open(config->context);
  sync_mutex_lock(&consumer->mutex);
  consumer->status = status;
  consumer->initialized = 1;
  sync_cond_signal(&consumer->changed);
  flowie_release_completion_t completion = {0};
  int last_error = SALTS_OK;
  while (!consumer->finished) {
    while ((!consumer->active.generation || !consumer->has_work) && !consumer->closing)
      sync_cond_wait(&consumer->changed, &consumer->mutex);
    const int closing = consumer->closing;
    const flowie_control_release_active_t active = consumer->active;
    consumer->has_work = 0;
    sync_mutex_unlock(&consumer->mutex);
    if (closing) {
      status = config->close(config->context);
    } else {
      const flowie_release_journal_scope_t scope = {config->environment, config->domain,
          active.generation, active.digest};
      status = consumer_run(consumer, &scope, &completion);
      if (status != SALTS_OK && status != SALTS_ENOENT && status != last_error) {
        SALTS_LOG_ERRORF(tlog_peek_default(), "Flowie.Control.Release",
            "journal domain={} generation={} status={} ({})", scope.domain,
            (unsigned long long)scope.generation, status, error_code_string(status));
      }
      last_error = status;
    }
    sync_mutex_lock(&consumer->mutex);
    consumer->status = status;
    if (closing) {
      consumer->closing = 0;
      consumer->finished = status == SALTS_OK;
      sync_cond_signal(&consumer->changed);
    } else if (status == SALTS_OK || ((status == SALTS_EBUSY || status == SALTS_EIO) &&
               flowie_control_release_journal_ready(config->journal))) {
      consumer->has_work = 1;
      if (status != SALTS_OK) consumer_wait_until(consumer, monotonic_ms() + FLOWIE_RELEASE_RETRY_MS);
    }
  }
  sync_mutex_unlock(&consumer->mutex);
}

int flowie_control_release_consumer_open(const flowie_control_release_consumer_config_t *config,
    flowie_control_release_consumer_t **out) {
  if (!out) return SALTS_EINVAL;
  *out = NULL;
  if (!config || !config->journal || !config->environment || !config->domain ||
      !config->open || !config->close || !config->process) return SALTS_EINVAL;
  flowie_control_release_consumer_t *consumer = calloc(1u, sizeof(*consumer));
  if (!consumer) return SALTS_ENOMEM;
  consumer->config = *config;
  sync_mutex_init(&consumer->mutex);
  sync_cond_init(&consumer->changed);
  int rc = sync_thread_create(&consumer->thread, consumer_thread, consumer);
  if (rc != SALTS_OK) {
    sync_cond_destroy(&consumer->changed);
    sync_mutex_destroy(&consumer->mutex);
    free(consumer);
    return rc;
  }
  *out = consumer;
  sync_mutex_lock(&consumer->mutex);
  while (!consumer->initialized) sync_cond_wait(&consumer->changed, &consumer->mutex);
  rc = consumer->status;
  sync_mutex_unlock(&consumer->mutex);
  return rc;
}

int flowie_control_release_consumer_close(flowie_control_release_consumer_t **owner) {
  flowie_control_release_consumer_t *consumer = *owner;
  if (!consumer) return SALTS_OK;
  sync_mutex_lock(&consumer->mutex);
  if (!consumer->finished) {
    consumer->closing = 1;
    sync_cond_signal(&consumer->changed);
    while (consumer->closing) sync_cond_wait(&consumer->changed, &consumer->mutex);
  }
  const int status = consumer->status;
  sync_mutex_unlock(&consumer->mutex);
  if (status != SALTS_OK) return status;
  const int joined = sync_thread_join(&consumer->thread);
  if (joined != SALTS_OK) return joined;
  sync_cond_destroy(&consumer->changed);
  sync_mutex_destroy(&consumer->mutex);
  free(consumer);
  *owner = NULL;
  return SALTS_OK;
}

void flowie_control_release_consumer_activate(flowie_control_release_consumer_t *consumer,
    const flowie_control_release_active_t *active, int recovered) {
  sync_mutex_lock(&consumer->mutex);
  if (!consumer->active.generation) {
    consumer->active = *active;
    consumer->recover = recovered;
    consumer->has_work = 1;
    sync_cond_signal(&consumer->changed);
  }
  sync_mutex_unlock(&consumer->mutex);
}

void flowie_control_release_consumer_notify(flowie_control_release_consumer_t *consumer) {
  sync_mutex_lock(&consumer->mutex);
  consumer->has_work = 1;
  sync_cond_signal(&consumer->changed);
  sync_mutex_unlock(&consumer->mutex);
}
