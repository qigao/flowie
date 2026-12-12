#ifndef FLOWIE_CONTROL_RELEASE_CONSUMER_H
#define FLOWIE_CONTROL_RELEASE_CONSUMER_H

#include "control_release_store.h"

#include <core/uuid.h>

enum { FLOWIE_RELEASE_DELIVERY_KEY_MAX = SALTS_UUID_STRING_SIZE + 32u };

typedef struct flowie_control_release_consumer_s flowie_control_release_consumer_t;

/* The processor fills this only when a delivery outcome still needs to be
 * committed. The consumer settles it before completing the claimed input. */
typedef struct flowie_release_delivery_outcome_s {
  char key[FLOWIE_RELEASE_DELIVERY_KEY_MAX];
  int status;
  unsigned int http_status;
} flowie_release_delivery_outcome_t;

typedef struct flowie_control_release_consumer_config_s {
  flowie_control_release_store_t *journal;
  const char *environment;
  const char *domain;
  void *context;
  /* Callbacks run on the consumer thread. Scope and input are borrowed
   * until process returns. */
  int (*open)(void *context);
  int (*close)(void *context);
  int (*process)(void *context, const flowie_release_journal_scope_t *scope,
      const flowie_release_job_t *job, flowie_release_delivery_outcome_t *delivery);
} flowie_control_release_consumer_config_t;

/* One consumer claims and completes jobs in FIFO order for the published
 * generation. The journal and processor context are borrowed until close.
 * A non-NULL owner returned on failure must still be closed. */
int flowie_control_release_consumer_open(const flowie_control_release_consumer_config_t *config,
    flowie_control_release_consumer_t **out);
int flowie_control_release_consumer_close(flowie_control_release_consumer_t **owner);
void flowie_control_release_consumer_activate(flowie_control_release_consumer_t *consumer,
    const flowie_control_release_active_t *active, int recovered);
void flowie_control_release_consumer_notify(flowie_control_release_consumer_t *consumer);

/* The processor may wait for a local journal retry up to its deadline.
 * Closing wakes the wait. The caller retains the delivery and its outcome. */
int flowie_control_release_consumer_retry(flowie_control_release_consumer_t *consumer,
    int status, uint64_t deadline);

#endif
