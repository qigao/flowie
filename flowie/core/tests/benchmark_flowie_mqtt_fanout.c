#include "test_mqtt_broker.h"
#include "tinytest.h"

#include <inttypes.h>
#include <stdio.h>

#if defined(_WIN32)
  #include <windows.h>
  #include <psapi.h>
#else
  #include <sys/resource.h>
#endif

enum {
  BENCH_WARMUP = 64,
  BENCH_MESSAGES = 1000,
  BENCH_MAX_MESSAGES = 10000,
  BENCH_PAYLOAD_BYTES = 128,
  BENCH_QOS = 1,
  BENCH_WIDE = 32,
  BENCH_SLOW_BATCH = 4
};

static const char topic[] = "bench/value";
static const flowie_endurance_client_profile_t publisher = {
    1u, "publisher", "bench-pub", FLOWIE_MQTT_VERSION_5, FLOWIE_ENDURANCE_ROLE_PUBLISHER,
    1u, 60u, 0u, FLOWIE_ENDURANCE_READ_NORMAL};
static const flowie_endurance_client_profile_t subscriber = {
    2u, "subscriber", "bench-sub", FLOWIE_MQTT_VERSION_5, FLOWIE_ENDURANCE_ROLE_SUBSCRIBER,
    1u, 60u, 1u, FLOWIE_ENDURANCE_READ_NORMAL};

typedef struct fanout_scenario_s {
  const char *name;
  size_t subscribers;
  size_t batch;
  int sqlite;
} fanout_scenario_t;

static const fanout_scenario_t scenarios[] = {
    {"memory", 1, 1, 0},
    {"sqlite", 1, 1, 1},
    {"wide", BENCH_WIDE, 1, 0},
    {"slow", 2, BENCH_SLOW_BATCH, 0},
};

typedef struct fanout_bench_s {
  flowie_protocol_repository_t *repository;
  flowie_endpoint_core_t *endpoint;
  flowie_endurance_client_t pub;
  flowie_endurance_client_t subs[BENCH_WIDE];
  flowie_endurance_client_profile_t profiles[BENCH_WIDE];
  char ids[BENCH_WIDE][32];
  const fanout_scenario_t *scenario;
  char *path;
  uint64_t *latencies;
} fanout_bench_t;

/* The process high-water mark includes both CNet peers. Run each backend
 * in its own process when comparing peaks. */
static int peak_rss(uint64_t *bytes) {
#if defined(_WIN32)
  PROCESS_MEMORY_COUNTERS memory = {0};
  memory.cb = sizeof(memory);
  if (!GetProcessMemoryInfo(GetCurrentProcess(), &memory, sizeof(memory))) return SALTS_EIO;
  *bytes = memory.PeakWorkingSetSize;
#else
  struct rusage usage;
  if (getrusage(RUSAGE_SELF, &usage) != 0 || usage.ru_maxrss < 0) return SALTS_EIO;
  *bytes = (uint64_t)usage.ru_maxrss;
  #if defined(__linux__)
  if (*bytes > UINT64_MAX / 1024u) return SALTS_ERANGE;
  *bytes *= 1024u;
  #endif
#endif
  return *bytes ? SALTS_OK : SALTS_EIO;
}

static int latency_order(const void *left, const void *right) {
  const uint64_t a = *(const uint64_t *)left, b = *(const uint64_t *)right;
  return (a > b) - (a < b);
}

/* Time through the full subscriber packet read. PUBACK submission counts
 * towards throughput. Read peers in connection order so that a sample includes
 * any time spent waiting for the publisher's PUBACK and reading earlier peers. */
static int receive_copy(flowie_endurance_client_t *client, const uint8_t *payload,
                        uint64_t start, uint64_t *latencies, size_t index) {
  uint64_t end = 0;
  int rc = flowie_endurance_recv_raw_v5_at(client, topic, payload, BENCH_PAYLOAD_BYTES,
                                           BENCH_QOS, &end);
  if (rc != SALTS_OK) return rc;
  if (end <= start) return SALTS_EIO;
  if (latencies) latencies[index] = end - start;
  return SALTS_OK;
}

/* The slow peer advertises Receive Maximum 1. Let the fast peer acknowledge
 * each message, then consume the slow peer's bounded backlog without sleeps. */
static int exchange_messages(fanout_bench_t *bench, uint32_t first, size_t count,
                             uint64_t *latencies) {
  uint8_t payload[BENCH_SLOW_BATCH][BENCH_PAYLOAD_BYTES] = {0};
  uint64_t starts[BENCH_SLOW_BATCH];
  const size_t peers = bench->scenario->subscribers;
  const size_t batch = bench->scenario->batch;
  const size_t immediate = peers - (batch > 1u);
  for (size_t offset = 0; offset < count; offset += batch) {
    const size_t n = count - offset < batch ? count - offset : batch;
    for (size_t i = 0; i < n; ++i) {
      flowie_endurance_store_u32(payload[i], first + (uint32_t)(offset + i));
      starts[i] = hrtime();
      int rc = flowie_endurance_publish_raw_v5(&bench->pub, topic, payload[i], sizeof(payload[i]),
                                               BENCH_QOS, NULL, 0u);
      if (rc != SALTS_OK) return rc;
      for (size_t j = 0; j < immediate; ++j) {
        rc = receive_copy(&bench->subs[j], payload[i], starts[i], latencies, (offset + i) * peers + j);
        if (rc != SALTS_OK) return rc;
      }
    }
    if (batch > 1u) {
      for (size_t i = 0; i < n; ++i) {
        int rc = receive_copy(&bench->subs[immediate], payload[i], starts[i], latencies,
                              (offset + i) * peers + immediate);
        if (rc != SALTS_OK) return rc;
      }
    }
  }
  return SALTS_OK;
}

static int sync_subscribers(fanout_bench_t *bench) {
  for (size_t j = 0; j < bench->scenario->subscribers; ++j) {
    int rc = flowie_endurance_ping(&bench->subs[j]);
    if (rc != SALTS_OK) return rc;
  }
  return SALTS_OK;
}

spec("Managed MQTT 5 loopback fanout") {
  static fanout_bench_t bench;

  before_each() {
    bench = (fanout_bench_t){0};
    bench.pub.profile = &publisher;
  }

  after_each() {
    flowie_test_cnet_close(bench.pub.client);
    for (size_t j = 0; j < BENCH_WIDE; ++j) flowie_test_cnet_close(bench.subs[j].client);
    flowie_endpoint_core_destroy(bench.endpoint);
    flowie_protocol_repository_close(bench.repository);
    free(bench.latencies);
    if (bench.path) {
      const int rc = tt_remove_file(bench.path);
      free(bench.path);
      check_equal(rc, 0);
    }
  }

  for (size_t mode = 0; mode < sizeof(scenarios) / sizeof(scenarios[0]); ++mode) {
    it("measures QoS 1 delivery with %s", scenarios[mode].name) {
      bench.scenario = &scenarios[mode];
      const size_t peers = bench.scenario->subscribers;
      size_t count = 0u;
      uint64_t peak = 0u, elapsed = 0u;
      int status = SALTS_EIO;
      flowie_endurance_final_snapshot_t final = {0};
      check_equal(flowie_endurance_env_size("FLOWIE_BENCH_MESSAGES", BENCH_MESSAGES,
                                             BENCH_MAX_MESSAGES, &count), SALTS_OK);
      /* count <= 10000 and peers <= 32, including on 32-bit hosts. */
      const size_t deliveries = count * peers;
      bench.latencies = calloc(deliveries, sizeof(*bench.latencies));
      check_not_null(bench.latencies);
      if (bench.scenario->sqlite) {
        bench.path = tt_make_temp_file("flowie-bench", ".sqlite3");
        check_not_null(bench.path);
        check_equal(flowie_endurance_open_repository(bench.path, &bench.repository), SALTS_OK);
      }
      const unsigned short port = flowie_test_cnet_port();
      check_greater(port, 0);
      const size_t capacity = peers + 1u > FLOWIE_ENDURANCE_MAX_SESSIONS
                                  ? peers + 1u : FLOWIE_ENDURANCE_MAX_SESSIONS;
      bench.endpoint = flowie_test_broker_create(port, FLOWIE_ENDURANCE_SEND_HWM_BYTES,
                                                  FLOWIE_ENDURANCE_MAX_INFLIGHT_PER_SESSION,
                                                  capacity, capacity, bench.repository);
      check_not_null(bench.endpoint);
      check_equal(flowie_endpoint_core_start(bench.endpoint), SALTS_OK);
      check_equal(flowie_endurance_connect_at(&bench.pub, port, 0u), SALTS_OK);
      for (size_t j = 0; j < peers; ++j) {
        bench.profiles[j] = subscriber;
        if (j > 0u) {
          int len = snprintf(bench.ids[j], sizeof(bench.ids[j]), "bench-sub-%zu", j);
          check_true(len > 0 && (size_t)len < sizeof(bench.ids[j]));
          bench.profiles[j].client_id = bench.ids[j];
          bench.profiles[j].id += (uint32_t)j;
        }
        bench.subs[j].profile = &bench.profiles[j];
        check_equal(flowie_endurance_connect_at(&bench.subs[j], port, 0u), SALTS_OK);
        check_equal(flowie_endurance_subscribe_filter_qos(&bench.subs[j], topic, BENCH_QOS), SALTS_OK);
      }
      check_equal(exchange_messages(&bench, 0u, BENCH_WARMUP, NULL), SALTS_OK);
      check_equal(sync_subscribers(&bench), SALTS_OK);

      benchmark_ops("verified subscriber deliveries", 1, deliveries) {
        const uint64_t start = hrtime();
        status = exchange_messages(&bench, BENCH_WARMUP, count, bench.latencies);
        elapsed = hrtime() - start;
      }
      check_equal(status, SALTS_OK);
      check_true(elapsed > 0u);
      check_equal(sync_subscribers(&bench), SALTS_OK);
      check_equal(flowie_endurance_ping(&bench.pub), SALTS_OK);
      check_equal(peak_rss(&peak), SALTS_OK);
      check_equal(flowie_endurance_stop_drained(bench.endpoint, peers + 1u, &final), SALTS_OK);
      check_equal(final.endpoint.delivery_store_failures, 0u);
      qsort(bench.latencies, deliveries, sizeof(*bench.latencies), latency_order);
      printf("FANOUT_METRIC scenario=%s backend=%s subscribers=%zu batch=%zu qos=%u payload=%u"
             " warmup=%u n=%zu deliveries=%zu elapsed_ns=%" PRIu64 " deliveries_s=%.3f"
             " p50_ns=%" PRIu64 " p95_ns=%" PRIu64 " p99_ns=%" PRIu64
             " max_ns=%" PRIu64 " process_peak_bytes=%" PRIu64 "\n",
             bench.scenario->name, bench.scenario->sqlite ? "sqlite" : "memory", peers,
             bench.scenario->batch, (unsigned)BENCH_QOS, (unsigned)BENCH_PAYLOAD_BYTES,
             (unsigned)BENCH_WARMUP, count, deliveries, elapsed, (double)deliveries * 1e9 / (double)elapsed,
             bench.latencies[(deliveries * 50u + 99u) / 100u - 1u],
             bench.latencies[(deliveries * 95u + 99u) / 100u - 1u],
             bench.latencies[(deliveries * 99u + 99u) / 100u - 1u], bench.latencies[deliveries - 1u], peak);
    }
  }
}
