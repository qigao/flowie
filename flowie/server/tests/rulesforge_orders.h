#ifndef FLOWIE_TEST_RULESFORGE_ORDERS_H
#define FLOWIE_TEST_RULESFORGE_ORDERS_H

#include "control_release_consumer.h"
#include "control_test_turbodb.h"
#include <core/error_codes.h>
#include <inttypes.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
  ORDER_DAYS_DEFAULT = 7, ORDER_DAYS_MAX = 3660,
  ORDER_FACTS = 4, ORDER_MARKS = 6, ORDER_JOBS = ORDER_FACTS + ORDER_MARKS,
  ORDER_WINDOW_MS = 100
};

/* One day's packet IDs also reserve a slot for an ACL-denied order. */
_Static_assert(ORDER_DAYS_MAX * (ORDER_JOBS + 1) <= UINT16_MAX, "MQTT packet id overflow");

typedef struct order_message_s {
  const char *topic;
  char payload[160];
} order_message_t;

typedef char order_key_t[FLOWIE_RELEASE_DELIVERY_KEY_MAX];

typedef struct order_receipts_s {
  order_key_t *keys;
  unsigned days;
  atomic_uint posts;
} order_receipts_t;

static unsigned order_days(void) {
  const char *text = getenv("FLOWIE_TEST_RULESFORGE_DAYS");
  if (!text) return ORDER_DAYS_DEFAULT;
  unsigned days = 0;
  for (; *text; ++text) {
    if (*text < '0' || *text > '9') return 0;
    days = days * 10u + (unsigned)(*text - '0');
    if (days > ORDER_DAYS_MAX) return 0;
  }
  return days;
}

/* Exact quarter units keep the pricing boundary independent of floating-point rounding.
   The second fact can refund part of the first order. */
static const int order_quarters[][ORDER_FACTS] = {
    { 40,  60,   1, 100}, {101, -20,  40,  99}, { 99,   2, 101,  1},
    {  1,  98,   1, 101}, {120, -40, 140, 100}, {100,   1,  99, 25},
    { 80, -60,  75, 104}
};
static const unsigned order_time[ORDER_FACTS] = {0, 40, 99, 199};
static const unsigned order_mark[ORDER_MARKS] = {0, 40, 99, 100, 140, 199};

static int order_amount(unsigned day, unsigned fact) {
  return order_quarters[day % (sizeof(order_quarters) / sizeof(order_quarters[0]))][fact];
}

static int order_message(unsigned day, unsigned job, order_message_t *message) {
  /* 2023-12-31 23:59:59.950 UTC, one burst straddling midnight per business day. */
  const uint64_t start = UINT64_C(1704067199950) + UINT64_C(86400000) * day;
  int n;
  if (job < ORDER_FACTS) {
    static const unsigned arrival[ORDER_FACTS] = {2, 0, 3, 1};
    const unsigned fact = arrival[job];
    const int amount = order_amount(day, fact);
    message->topic = "device-a/event";
    n = snprintf(message->payload, sizeof(message->payload),
        "{\"id\":\"order-%u-%u\",\"time_ms\":%" PRIu64 ","
        "\"data\":{\"amount\":%s%d.%02d,\"total\":0,\"done\":false}}",
        day, fact, start + order_time[fact], amount < 0 ? "-" : "", abs(amount) / 4,
        abs(amount) % 4 * 25);
  } else {
    message->topic = "device-a/watermark";
    n = snprintf(message->payload, sizeof(message->payload),
        "{\"time_ms\":%" PRIu64 "}", start + order_mark[job - ORDER_FACTS]);
  }
  return n > 0 && (size_t)n < sizeof(message->payload) ? SALTS_OK : SALTS_ENOSPC;
}

/* Rescan the input ledger at each watermark. No state or arithmetic is shared
   with the worker's incremental window or the Toad pricing script. */
static const char *order_expected(unsigned ordinal) {
  const unsigned day = ordinal / ORDER_MARKS;
  const unsigned mark = order_mark[ordinal % ORDER_MARKS];
  int sum = 0;
  for (unsigned i = 0; i < ORDER_FACTS; ++i) {
    if (order_time[i] <= mark && mark - order_time[i] < ORDER_WINDOW_MS)
      sum += order_amount(day, i);
  }
  return sum + 5 * 4 > 30 * 4 ? "high" : "normal";
}

static int order_rejected(unsigned ordinal) {
  return ordinal / ORDER_MARKS % 7 == 2 && ordinal % ORDER_MARKS == 2;
}

static int order_compare_keys(const void *a, const void *b) {
  return strcmp((const char *)a, (const char *)b);
}

static int order_column_matches(flowie_control_statement_t *row, int col, const char *expected) {
  const size_t length = strlen(expected);
  const void *data = flowie_control_database_column_type(row, col) == FLOWIE_CONTROL_DB_TEXT
      ? flowie_control_database_column_text(row, col) : flowie_control_database_column_blob(row, col);
  return data && flowie_control_database_column_bytes(row, col) == (int)length &&
      !memcmp(data, expected, length);
}

static int order_journal_row(flowie_control_statement_t *row, unsigned sequence,
    const order_receipts_t *receipts) {
  const unsigned day = (sequence - 1) / ORDER_JOBS;
  const unsigned job = (sequence - 1) % ORDER_JOBS;
  order_message_t expected;
  if (order_message(day, job, &expected) != SALTS_OK ||
      flowie_control_database_column_int(row, 0) != (int)sequence ||
      !order_column_matches(row, 1, expected.topic) ||
      !order_column_matches(row, 2, expected.payload)) return 0;
  if (job < ORDER_FACTS)
    return flowie_control_database_column_int(row, 3) == SALTS_OK &&
        flowie_control_database_column_type(row, 4) == FLOWIE_CONTROL_DB_NULL;
  const unsigned ordinal = day * ORDER_MARKS + job - ORDER_FACTS;
  const int rejected = order_rejected(ordinal);
  const int status = rejected ? SALTS_EPROTO : SALTS_OK;
  return flowie_control_database_column_int(row, 3) == status &&
      order_column_matches(row, 4, receipts->keys[ordinal]) &&
      order_column_matches(row, 5, order_expected(ordinal)) &&
      flowie_control_database_column_int(row, 6) == status &&
      flowie_control_database_column_int(row, 7) == (rejected ? 503 : 202);
}

/* Called only after shutdown. A left join also detects unexpected outputs on
   facts and duplicated/missing outputs on watermarks. */
static int order_journal_verify(const char *path, const order_receipts_t *receipts) {
  static const char query[] =
      "SELECT e.sequence,e.topic,e.payload,e.status,o.output_key,o.body,o.status,o.http_status "
      "FROM flowie_rule_event e LEFT JOIN flowie_rule_output o "
      "USING(environment,domain_id,generation,sequence) "
      "WHERE e.environment='qa' AND e.domain_id='device-a' AND e.generation=1 "
      "AND e.principal='writer' AND e.started_at IS NOT NULL AND e.finished_at IS NOT NULL "
      "AND e.status IS NOT NULL AND (o.output_key IS NULL OR "
      "(o.sink='alerts' AND o.finished_at IS NOT NULL AND o.status IS NOT NULL)) ORDER BY e.sequence";
  flowie_control_database_t *db = NULL;
  if (flowie_control_test_database_open(path, &db) != FLOWIE_CONTROL_DB_OK) return SALTS_EIO;
  flowie_control_statement_t *row = NULL;
  const unsigned last = receipts->days * ORDER_JOBS;
  unsigned sequence = last > FLOWIE_RULE_HISTORY_MAX ? last - FLOWIE_RULE_HISTORY_MAX + 1 : 1;
  int rc = flowie_control_database_prepare(db, query, -1, &row, NULL);
  if (rc == FLOWIE_CONTROL_DB_OK) {
    while ((rc = flowie_control_database_step(row)) == FLOWIE_CONTROL_DB_ROW) {
      if (sequence > last || !order_journal_row(row, sequence, receipts)) break;
      ++sequence;
    }
  }
  const int finalized = flowie_control_database_finalize(row);
  const int closed = flowie_control_database_close(db);
  if (rc != FLOWIE_CONTROL_DB_DONE || sequence != last + 1 ||
      finalized != FLOWIE_CONTROL_DB_OK || closed != FLOWIE_CONTROL_DB_OK) {
    fprintf(stderr, "Order journal mismatch at sequence %u of %u (step %d)\n", sequence, last, rc);
    return SALTS_EIO;
  }
  return SALTS_OK;
}

#endif
