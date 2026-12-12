#ifndef FLOWIE_CONTROL_AUTH_SERVICE_INTERNAL_H
#define FLOWIE_CONTROL_AUTH_SERVICE_INTERNAL_H

#include "control_auth_cache.h"
#include "control_auth_rate_limiter.h"
#include "control_external_authenticator.h"
#include "control_principal_cache.h"
#include "control_security_limits.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct flowie_control_auth_service_s flowie_control_auth_service_t;
typedef uint64_t (*flowie_control_auth_clock_fn)(void *ctx);

typedef enum flowie_control_service_permission_e {
  FLOWIE_CONTROL_SERVICE_AUTHENTICATE = 1u << 0,
  FLOWIE_CONTROL_SERVICE_RELEASE_READ = 1u << 2,
  FLOWIE_CONTROL_SERVICE_RELEASE_UPLOAD = 1u << 3,
  FLOWIE_CONTROL_SERVICE_RELEASE_VALIDATE = 1u << 4,
  FLOWIE_CONTROL_SERVICE_RELEASE_ACTIVATE = 1u << 5,
  FLOWIE_CONTROL_RELEASE_SYSTEM_EXECUTE = 1u << 6
} flowie_control_service_permission_t;

typedef struct flowie_control_auth_service_config_s {
  size_t size;
  const flowie_control_repository_t *repository;
  const char *method;
  uint64_t principal_ttl_seconds;
  flowie_control_auth_cache_config_t credential_cache;
  /* The same bounded TTL/capacity policy is used for derived principal snapshots. */
  flowie_control_auth_cache_config_t principal_cache;
  flowie_control_auth_rate_limiter_config_t rate_limiter;
  /** Optional pair. Configure both to replace local credential verification for this method. */
  const flowie_control_external_authenticator_t *external_authenticator;
  const flowie_control_external_identity_mapper_t *external_identity_mapper;
  flowie_control_auth_clock_fn clock_seconds;
  void *clock_ctx;
} flowie_control_auth_service_config_t;

#define FLOWIE_CONTROL_AUTH_SERVICE_CONFIG_INIT                                                    \
  {sizeof(flowie_control_auth_service_config_t),                                                   \
   NULL,                                                                                           \
   "password",                                                                                     \
   FLOWIE_CONTROL_AUTH_DEFAULT_PRINCIPAL_TTL_SECONDS,                                              \
   FLOWIE_CONTROL_AUTH_CACHE_CONFIG_INIT,                                                          \
   FLOWIE_CONTROL_AUTH_CACHE_CONFIG_INIT,                                                          \
   FLOWIE_CONTROL_AUTH_RATE_LIMITER_CONFIG_INIT,                                                   \
   NULL,                                                                                           \
   NULL,                                                                                           \
   NULL,                                                                                           \
   NULL}

/**
 * Request-local Broker service identity produced by the service-credential resolver.
 *
 * The bearer token selects service_id and domain_id. peer_certificate_sha256 is present only
 * when that credential also requires a verified client certificate.
 */
typedef struct flowie_control_verified_caller_s {
  size_t size;
  const char *listener_id;
  const char *service_id;
  const char *domain_id;
  const char *peer_certificate_sha256;
  uint32_t permissions;
  int authenticated;
  char resolved_listener_id[FLOWIE_SECURITY_ID_MAX + 1u];
  char resolved_service_id[FLOWIE_SECURITY_ID_MAX + 1u];
  char resolved_domain_id[FLOWIE_SECURITY_ID_MAX + 1u];
} flowie_control_verified_caller_t;

#define FLOWIE_CONTROL_VERIFIED_CALLER_INIT                                                        \
  {sizeof(flowie_control_verified_caller_t), NULL, NULL, NULL, NULL, 0u, 0, {0}, {0}, {0}}

typedef struct flowie_control_authenticate_request_s {
  size_t size;
  const flowie_control_verified_caller_t *caller;
  const char *identity;
  const char *method;
  const uint8_t *secret;
  size_t secret_size;
  const char *protocol;
  const char *remote_address;
  /** MQTT TLS/WSS client identity asserted by the trusted Broker caller. */
  const char *peer_certificate_sha256;
} flowie_control_authenticate_request_t;

#define FLOWIE_CONTROL_AUTHENTICATE_REQUEST_INIT                                                   \
  {sizeof(flowie_control_authenticate_request_t), NULL, NULL, NULL, NULL, 0u, NULL, NULL, NULL}

/**
 * Create an immutable, thread-safe authentication service core.
 *
 * The service owns copied bindings and its credential cache. It borrows the repository and clock callback state until destroy. Destroy requires no concurrent authenticate calls.
 */
int flowie_control_auth_service_create(const flowie_control_auth_service_config_t *config,
                                       flowie_control_auth_service_t **out);
void flowie_control_auth_service_destroy(flowie_control_auth_service_t *service);

/**
 * Authenticate one request inside the Domain selected by a verified service credential.
 * Unknown callers and credential failures return SALTS_EPERM without cross-Root probing.
 */
int flowie_control_auth_service_authenticate(flowie_control_auth_service_t *service,
                                             const flowie_control_authenticate_request_t *request,
                                             flowie_security_principal_t *principal_out,
                                             int *credential_cache_hit_out);

/**
 * Authenticate a human login inside an explicitly presented Domain.
 *
 * The Domain is untrusted input and never grants authority by itself: the credential or
 * external assertion must resolve to an enabled local principal in that Domain. caller_scope
 * is used only for bounded rate limiting. Set use_principal_cache to zero to read an authoritative identity snapshot.
 */
int flowie_control_auth_service_authenticate_root(
    flowie_control_auth_service_t *service, const char *domain_id, const char *caller_scope,
    const flowie_control_authenticate_request_t *request, int use_principal_cache,
    const flowie_control_credential_resolution_t *resolved_credential,
    flowie_security_principal_t *principal_out, int *credential_cache_hit_out);

#ifdef __cplusplus
}
#endif

#endif
