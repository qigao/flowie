#ifndef FLOWIE_RULESFORGE_PIPELINE_INTERNAL_H
#define FLOWIE_RULESFORGE_PIPELINE_INTERNAL_H

#include "control_release_mqtt.h"
#include "server_config.h"

typedef struct flowie_rulesforge_pipeline_s flowie_rulesforge_pipeline_t;

typedef struct flowie_rulesforge_pipeline_provider_s {
  const flowie_server_release_config_t *config;
  flowie_control_release_store_t *store;
  /* At most the retired predecessor and the last active generation can need cleanup. */
  flowie_rulesforge_pipeline_t *retired[2];
} flowie_rulesforge_pipeline_provider_t;

/* Deployment configuration borrows through release destruction. */
int flowie_rulesforge_pipeline_prepare(void *context, const flowie_release_archive_t *archive,
    void **out);
int flowie_rulesforge_pipeline_close(void *context, void *handle);
int flowie_rulesforge_pipeline_reap(flowie_rulesforge_pipeline_provider_t *provider);
const char *flowie_rulesforge_pipeline_route(void *handle, flowie_mqtt_span_t topic);
void flowie_rulesforge_pipeline_notify(void *handle);
void flowie_rulesforge_pipeline_activate(void *handle, const flowie_control_release_active_t *active,
    int recovered);
int flowie_rulesforge_pipeline_ready(void *handle);
flowie_release_window_t flowie_rulesforge_pipeline_window(void *handle);

#endif
