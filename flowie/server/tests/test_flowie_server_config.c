#include "server_config.h"

#include "flowie.h"

#include "tinytest.h"
#include <core/error.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

spec("Flowie standalone YAML configuration") {
  static flowie_server_config_t *placement_config;
  before_each() { placement_config = NULL; }
  after_each() { flowie_server_config_destroy(placement_config); }

  it("loads network owner count and aggregate mailbox budget") {
    flowie_server_config_t *config = NULL;
    flowie_server_config_error_t error = FLOWIE_SERVER_CONFIG_ERROR_INIT;
    const flowie_endpoint_config_t *endpoint;
    check_equal(flowie_server_config_load(FLOWIE_TEST_MULTI_CONFIG, "multicore", 0,
                                           &config, &error), SALTS_OK);
    endpoint = flowie_server_config_endpoint(config);
    check_equal(endpoint->network_workers, 2u);
    check_equal(endpoint->max_connections, 3u);
    check_equal(endpoint->network_command_bytes, 8192u);
    check_equal(endpoint->network_policy, FLOWIE_NETWORK_LEAST_CONNECTIONS);
    check_equal(endpoint->network_cpu_count, 2u);
    check_equal(endpoint->network_cpus[0], 2u);
    check_equal(endpoint->network_cpus[1], 4u);
    flowie_server_config_destroy(config);
  }

  it("rejects network partitions larger than capacity") {
    flowie_server_config_t *config = NULL;
    flowie_server_config_error_t error = FLOWIE_SERVER_CONFIG_ERROR_INIT;
    check_equal(flowie_server_config_load(FLOWIE_TEST_MULTI_CONFIG, "too_many", 0,
                                           &config, &error), SALTS_ERANGE);
    check_null(config);
  }

  it("loads CHttp WebSocket owner placement through the server YAML entry") {
    static const struct {
      const char *profile;
      flowie_transport_t transport;
      flowie_network_policy_t policy;
    } cases[] = {
      {"websocket", FLOWIE_TRANSPORT_WS, FLOWIE_NETWORK_LEAST_CONNECTIONS},
      {"secure_websocket", FLOWIE_TRANSPORT_WSS, FLOWIE_NETWORK_ROUND_ROBIN}};
    for (size_t index = 0u; index < sizeof(cases) / sizeof(cases[0]); ++index) {
      flowie_server_config_error_t error = FLOWIE_SERVER_CONFIG_ERROR_INIT;
      check_equal(flowie_server_config_load(FLOWIE_TEST_MULTI_CONFIG, cases[index].profile,
                                            0, &placement_config, &error), SALTS_OK);
      const flowie_endpoint_config_t *endpoint = flowie_server_config_endpoint(placement_config);
      check_not_null(endpoint);
      check_equal(endpoint->transport, cases[index].transport);
      check_equal(endpoint->network_workers, 2u);
      check_equal(endpoint->network_policy, cases[index].policy);
      check_equal(endpoint->network_cpu_count, 0u);
      flowie_server_config_destroy(placement_config);
      placement_config = NULL;
    }
  }

  it("validates YAML owner placement and accepts explicit OS scheduling") {
    static const struct { const char *profile; int status; } cases[] = {
      {"bad_policy", SALTS_EINVAL}, {"bad_cpu_count", SALTS_EINVAL},
      {"bad_cpu_value", SALTS_EINVAL}, {"bad_cpu_type", SALTS_EPROTO},
      {"udp_placement", SALTS_ENOTSUP}, {"udp_workers", SALTS_ENOTSUP},
      {"websocket_cpu", SALTS_ENOTSUP}, {"secure_websocket_cpu", SALTS_ENOTSUP}};
    flowie_server_config_t *config = NULL;
    flowie_server_config_error_t error = FLOWIE_SERVER_CONFIG_ERROR_INIT;
    const flowie_endpoint_config_t *endpoint;
    for (size_t index = 0u; index < sizeof(cases) / sizeof(cases[0]); ++index) {
      check_equal(flowie_server_config_load(FLOWIE_TEST_MULTI_CONFIG, cases[index].profile,
                                            0, &config, &error), cases[index].status);
      check_null(config);
    }
    check_equal(flowie_server_config_load(FLOWIE_TEST_MULTI_CONFIG, "default_placement",
                                          0, &config, &error), SALTS_OK);
    endpoint = flowie_server_config_endpoint(config);
    check_equal(endpoint->network_policy, FLOWIE_NETWORK_ROUND_ROBIN);
    check_equal(endpoint->network_cpu_count, 0u);
    flowie_server_config_destroy(config);
  }

  it("parses CLI placement strictly and preserves settings after invalid input") {
    flowie_endpoint_config_t config = FLOWIE_ENDPOINT_CONFIG_INIT;
    static const char *invalid[] = {"", "-1", "+1", " 1", "1,", ",1", "1,,2", "1,a", "0x2"};
    check_equal(flowie_server_network_policy_parse("least-connections", &config), SALTS_OK);
    check_equal(config.network_policy, FLOWIE_NETWORK_LEAST_CONNECTIONS);
    check_equal(flowie_server_network_policy_parse("random", &config), SALTS_EINVAL);
    check_equal(config.network_policy, FLOWIE_NETWORK_LEAST_CONNECTIONS);
    check_equal(flowie_server_network_policy_parse("round-robin", &config), SALTS_OK);
    check_equal(config.network_policy, FLOWIE_NETWORK_ROUND_ROBIN);
    check_equal(flowie_server_network_cpus_parse("2,4", &config), SALTS_OK);
    for (size_t index = 0u; index < sizeof(invalid) / sizeof(invalid[0]); ++index) {
      check_equal(flowie_server_network_cpus_parse(invalid[index], &config), SALTS_EINVAL);
      check_equal(config.network_cpu_count, 2u);
      check_equal(config.network_cpus[0], 2u);
      check_equal(config.network_cpus[1], 4u);
    }
    check_equal(flowie_server_network_cpus_parse("4294967296", &config), SALTS_ERANGE);
    check_equal(config.network_cpus[0], 2u);
    check_equal(flowie_server_network_cpus_parse("0,0", &config), SALTS_OK);
    check_equal(config.network_cpus[0], 0u);
    check_equal(config.network_cpus[1], 0u);
  }

  it("loads the signed ACL and RulesForge deployment profile") {
    flowie_server_config_t *config = NULL;
    flowie_server_config_error_t error = FLOWIE_SERVER_CONFIG_ERROR_INIT;
    const char *path = FLOWIE_TEST_GATEWAY_CONFIG;
    const char *journal = "/var/lib/flowie/rules-journal.sqlite3";
#if defined(_WIN32)
    char *fixture = tt_make_temp_file("flowie-gateway-config", ".yml");
    check_not_null(fixture);
    FILE *input = fopen(path, "rb");
    FILE *output = fopen(fixture, "wb");
    check_not_null(input);
    check_not_null(output);
    char line[1024];
    while (fgets(line, sizeof(line), input)) {
      char *absolute = strstr(line, ": /");
      if (absolute) {
        absolute += 2;
        fprintf(output, "%.*sC:%s", (int)(absolute - line), line, absolute);
      } else {
        fputs(line, output);
      }
    }
    check_equal(fclose(input), 0);
    check_equal(fclose(output), 0);
    path = fixture;
    journal = "C:/var/lib/flowie/rules-journal.sqlite3";
#endif
    const int rc = flowie_server_config_load(path, "flowie", 1, &config, &error);
#if defined(_WIN32)
    check_equal(tt_remove_file(fixture), 0);
    free(fixture);
#endif
    check_equal(rc, SALTS_OK);
    const flowie_server_release_config_t *release = flowie_server_config_release(config);
    check_not_null(release);
    check_equal(release->domain, "device-a");
    check_equal(release->queue.journal_file, journal);
    check_equal(release->rulesforge.timeout_ms, 2000u);
    check_equal(release->auth.url, "https://auth.internal.example/identity/authenticate");
    flowie_server_config_destroy(config);
  }

  it("rejects the remote ACL profile even without the security flag") {
    flowie_server_config_t *config = NULL;
    flowie_server_config_error_t error = FLOWIE_SERVER_CONFIG_ERROR_INIT;
    check_equal(flowie_server_config_load(FLOWIE_TEST_LEGACY_HTTP_CONFIG, "flowie", 0,
                                         &config, &error), SALTS_EINVAL);
    check_null(config);
    check_equal(error.path, "$.profiles.*.domain_release");
  }

  it("fails closed when security is required but the profile has no auth provider") {
    flowie_server_config_t *config = NULL;
    flowie_server_config_error_t error = FLOWIE_SERVER_CONFIG_ERROR_INIT;

    check_equal(flowie_server_config_load(FLOWIE_TEST_INSECURE_CONFIG, "flowie", 1, &config,
                                          &error),
                SALTS_EINVAL);
    check_null(config);
    check_true(error.path[0] != '\0');
  }
}
