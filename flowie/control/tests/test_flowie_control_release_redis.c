#include "control_release_store.h"
#include "test_cnet.h"

#include <core/error.h>
#include <core/uuid.h>
#include <stdlib.h>
#include <tinytest.h>

/* Alter only the uniquely named test journal through a separate connection.
 * Production journal operations deliberately cannot manufacture this state. */
static void test_redis_damage(uint16_t port, const char *name, const char *command,
    const char *suffix, const char *result) {
  char wire[192];
  const int size = snprintf(wire, sizeof(wire), "%s flowie:rules:%s:2:qa:device-a%s\r\n",
      command, name, suffix);
  check_true(size > 0 && (size_t)size < sizeof(wire));
  flowie_test_cnet_client_t *client = flowie_test_cnet_connect(port);
  check_not_null(client);
  uint8_t reply[4];
  int rc = flowie_test_cnet_send(client, (const uint8_t *)wire, (size_t)size);
  if (rc == SALTS_OK) rc = flowie_test_cnet_recv_exact(client, reply, sizeof(reply));
  flowie_test_cnet_close(client);
  check_equal(rc, SALTS_OK);
  check_equal(memcmp(reply, result, sizeof(reply)), 0);
}

spec("Redis RulesForge journal") {
  static flowie_control_release_store_t *journal;
  static uint16_t port;
  static char namespace_name[SALTS_UUID_STRING_SIZE];
  static const uint8_t digest[FLOWIE_RELEASE_DIGEST_BYTES] = {1};
  static const flowie_release_journal_scope_t scope = {"qa", "device-a", 1u, digest};

  before_each() {
    const char *configured_port = getenv("FLOWIE_TEST_REDIS_PORT");
    check_not_null(configured_port);
    char *end = NULL;
    const unsigned long number = strtoul(configured_port, &end, 10);
    check_true(!*end && number > 0 && number <= UINT16_MAX);
    port = (uint16_t)number;
    uint8_t id[SALTS_UUID_SIZE];
    check_equal(uuid_v4_generate(id), SALTS_OK);
    check_equal(uuid_format(id, namespace_name, sizeof(namespace_name)), SALTS_OK);
    check_equal(flowie_control_release_journal_open_redis(port, namespace_name,
        scope.environment, scope.domain, &journal), SALTS_OK);
  }

  after_each() {
    flowie_control_release_store_close(journal);
    journal = NULL;
  }

  it("rejects an orphaned stream instead of initializing an empty namespace") {
    check_equal(flowie_control_release_journal_verify(journal, &scope), SALTS_OK);
    check_equal(flowie_control_release_enqueue(journal, &scope, "writer", "device-a/event",
        "a", 1u, NULL), SALTS_OK);
    test_redis_damage(port, namespace_name, "DEL", "", ":1\r\n");
    check_equal(flowie_control_release_journal_verify(journal, &scope), SALTS_EIO);
    check_false(flowie_control_release_journal_ready(journal));
  }

  it("rejects a cursor beyond the committed sequence") {
    check_equal(flowie_control_release_enqueue(journal, &scope, "writer", "device-a/event",
        "a", 1u, NULL), SALTS_OK);
    test_redis_damage(port, namespace_name, "HSET", " cursor 2", ":1\r\n");
    check_equal(flowie_control_release_journal_verify(journal, &scope), SALTS_EIO);
  }

  it("rejects a missing running entry even when the tail is intact") {
    for (int i = 0; i < 2; ++i)
      check_equal(flowie_control_release_enqueue(journal, &scope, "writer", "device-a/event",
          "a", 1u, NULL), SALTS_OK);
    flowie_release_job_t job;
    check_equal(flowie_control_release_claim(journal, &scope, &job), SALTS_OK);
    test_redis_damage(port, namespace_name, "XDEL", ":events 1-0", ":1\r\n");
    check_equal(flowie_control_release_journal_verify(journal, &scope), SALTS_EIO);
  }

  it("rejects a cursor advanced past an unsettled event") {
    check_equal(flowie_control_release_enqueue(journal, &scope, "writer", "device-a/event",
        "a", 1u, NULL), SALTS_OK);
    test_redis_damage(port, namespace_name, "HSET", " cursor 1", ":1\r\n");
    check_equal(flowie_control_release_journal_verify(journal, &scope), SALTS_EIO);
  }

  it("expires a queued output before dispatch without poisoning the connection") {
    check_equal(flowie_control_release_enqueue(journal, &scope, "writer", "device-a/event",
        "a", 1u, NULL), SALTS_OK);
    flowie_release_job_t job;
    check_equal(flowie_control_release_claim(journal, &scope, &job), SALTS_OK);
    check_equal(flowie_control_release_record_output(journal, &scope, job.sequence, "expired",
        "alerts", "body", 4u, monotonic_ms()), SALTS_ETIMEDOUT);
    check_true(flowie_control_release_journal_ready(journal));
    check_equal(flowie_control_release_finish(journal, &scope, job.sequence, SALTS_ETIMEDOUT), SALTS_OK);
  }

  it("retains FIFO and the admission receipt across an interrupted delivery") {
    const uint8_t first[] = {0, 255, 1};
    const uint8_t second[] = {2};
    uint8_t exchange[SALTS_UUID_SIZE];
    check_equal(uuid_v4_generate(exchange), SALTS_OK);
    check_equal(flowie_control_release_enqueue(journal, &scope, "writer", "device-a/event",
        first, sizeof(first), exchange), SALTS_OK);
    check_equal(flowie_control_release_enqueue(journal, &scope, "writer", "device-a/event",
        first, sizeof(first), exchange), SALTS_OK);
    check_equal(flowie_control_release_enqueue(journal, &scope, "writer", "device-a/event",
        second, sizeof(second), NULL), SALTS_OK);
    const flowie_release_journal_scope_t other = {"qa", "device-a", 2u, digest};
    check_equal(flowie_control_release_journal_verify(journal, &other), SALTS_EPROTO);
    flowie_release_job_t job;
    check_equal(flowie_control_release_claim(journal, &scope, &job), SALTS_OK);
    check_equal(job.sequence, 1);
    check_equal(job.size, sizeof(first));
    check_equal(job.payload, first, sizeof(first));
    check_equal(flowie_control_release_record_output(journal, &scope, job.sequence, "first-output",
        "alerts", first, sizeof(first), 0), SALTS_OK);
    flowie_control_release_store_close(journal);
    journal = NULL;

    check_equal(flowie_control_release_journal_open_redis(port, namespace_name,
        scope.environment, scope.domain, &journal), SALTS_OK);
    check_equal(flowie_control_release_journal_verify(journal, &scope), SALTS_OK);
    check_equal(flowie_control_release_interrupt(journal, &scope), SALTS_OK);
    check_equal(flowie_control_release_finish_output(journal, "first-output", SALTS_ECANCELED, 0u, 0),
        SALTS_OK);
    int found = 0;
    check_equal(flowie_control_release_admission_find(journal, scope.environment, scope.domain,
        exchange, &found), SALTS_OK);
    check_equal(found, 1);
    check_equal(flowie_control_release_claim(journal, &scope, &job), SALTS_OK);
    check_equal(job.sequence, 2);
    check_equal(job.payload, second, sizeof(second));
    check_equal(flowie_control_release_record_output(journal, &scope, job.sequence, "second-output",
        "alerts", second, sizeof(second), 0), SALTS_OK);
    check_equal(flowie_control_release_finish_output(journal, "second-output", SALTS_EIO, 0u,
        monotonic_ms()), SALTS_ETIMEDOUT);
    check_equal(flowie_control_release_finish_output(journal, "second-output", SALTS_OK, 202u, 0), SALTS_OK);
    check_equal(flowie_control_release_finish_output(journal, "second-output", SALTS_OK, 202u, 0), SALTS_OK);
    check_equal(flowie_control_release_finish(journal, &scope, job.sequence, SALTS_OK), SALTS_OK);
    check_equal(flowie_control_release_finish(journal, &scope, job.sequence, SALTS_OK), SALTS_OK);
    check_equal(flowie_control_release_claim(journal, &scope, &job), SALTS_ENOENT);
    check_equal(flowie_control_release_journal_verify(journal, &other), SALTS_OK);
    check_equal(flowie_control_release_admission_forget(journal, scope.environment, scope.domain,
        exchange), SALTS_OK);
    check_equal(flowie_control_release_admission_find(journal, scope.environment, scope.domain,
        exchange, &found), SALTS_OK);
    check_equal(found, 0);
  }

  it("rejects new admission at the pending limit") {
    for (unsigned i = 0; i < FLOWIE_RULE_PENDING_MAX; ++i)
      check_equal(flowie_control_release_enqueue(journal, &scope, "writer", "device-a/event",
          "x", 1u, NULL), SALTS_OK);
    check_equal(flowie_control_release_journal_verify(journal, &scope), SALTS_OK);
    check_equal(flowie_control_release_enqueue(journal, &scope, "writer", "device-a/event",
        "x", 1u, NULL), SALTS_ENOSPC);
    flowie_release_job_t job;
    check_equal(flowie_control_release_claim(journal, &scope, &job), SALTS_OK);
    check_equal(job.sequence, 1);
    check_equal(flowie_control_release_finish(journal, &scope, job.sequence, SALTS_OK), SALTS_OK);
    check_equal(flowie_control_release_enqueue(journal, &scope, "writer", "device-a/event",
        "x", 1u, NULL), SALTS_OK);
  }
}
