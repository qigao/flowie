#ifndef FLOWIE_TEST_PROTOCOL_SQLITE_H
#define FLOWIE_TEST_PROTOCOL_SQLITE_H

#include "orm_flow.h"
#include <core/error.h>

/* Run fixture DDL on a separate connection to the file under test. */
static int repository_execute_sqlite(const char *path, const char *sql) {
  orm_error_t error;
  orm_option_t filename;
  orm_config_t config;
  orm_connection_t *connection = NULL;
  orm_query_t *query = NULL;
  orm_result_t *result = NULL;
  orm_status_t status;
  orm_error_init(&error);
  orm_config(&config);
  filename.keyword = orm_view("filename");
  filename.value = orm_view(path);
  config.driver = orm_view("sqlite");
  config.options = &filename;
  config.option_count = 1u;
  status = flowie_orm_connect(&config, &connection, &error);
  if (status == ORM_STATUS_OK) status = orm_raw(connection, orm_view(sql), &query, &error);
  if (status == ORM_STATUS_OK) status = orm_query_execute(query, &result, &error);
  orm_result_destroy(result);
  orm_query_destroy(query);
  orm_disconnect(connection);
  return status == ORM_STATUS_OK ? SALTS_OK : SALTS_EIO;
}

#endif
