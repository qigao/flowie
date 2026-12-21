#include "reply_request.h"
#include "stl_error.h"

#include <cstdlib>
#include <type_traits>

static_assert(std::is_trivial<flowie_reply_request_t>::value,
              "Requests use zero-initialized C storage");

namespace {

int reserve(flowie_reply_charge_t &charge, flowie_io_budget_t *budget, size_t bytes) {
  if (charge.budget) return SALTS_EALREADY;
  if (!bytes) return SALTS_EINVAL;
  const int rc = flowie_io_budget_acquire(budget, bytes);
  if (rc == SALTS_OK) charge = {budget, bytes};
  return rc;
}

int release(flowie_reply_charge_t &charge) {
  if (!charge.budget) return SALTS_OK;
  const auto owned = charge;
  charge = {};
  return flowie_io_budget_release(owned.budget, owned.bytes);
}

void release_packet(void *data, void *) {
  tstr_free(static_cast<tstr>(data));
}

} // namespace

int flowie_reply_request_create(flowie_io_budget_t *budget, size_t bytes,
                                flowie_reply_request_t **out) {
  if (!out || (!budget && bytes)) return SALTS_EINVAL;
  *out = nullptr;
  flowie_reply_charge_t charge{};
  if (budget) {
    const int rc = reserve(charge, budget, bytes);
    if (rc != SALTS_OK) return rc;
  }
  auto *request = static_cast<flowie_reply_request_t *>(std::calloc(1, sizeof(flowie_reply_request_t)));
  if (!request) {
    const int rc = release(charge);
    return rc == SALTS_OK ? SALTS_ENOMEM : rc;
  }
  request->endpoint_charge = charge;
  *out = request;
  return SALTS_OK;
}

int flowie_reply_request_set_payload(flowie_reply_request_t *request, mem_buffer_t *buffer,
                                     const void *data, size_t bytes) {
  if (!request || !data || !bytes) return SALTS_EINVAL;
  if (request->packet || request->packet_buffer) return SALTS_EALREADY;
  if (request->endpoint_charge.budget && request->endpoint_charge.bytes != bytes) return SALTS_EINVAL;
  // A message may own a buffer while its current payload points elsewhere.
  // Retain only a complete span within the used portion of that buffer.
  if (buffer) {
    const auto base = reinterpret_cast<uintptr_t>(mem_buffer_const_data(buffer));
    const auto start = reinterpret_cast<uintptr_t>(data);
    const size_t used = mem_buffer_used(buffer);
    if (start >= base && start - base <= used) {
      const size_t offset = static_cast<size_t>(start - base);
      if (bytes <= used - offset) {
        request->packet_buffer = mem_buffer_retain(buffer);
        if (!request->packet_buffer) return SALTS_ENOMEM;
        request->packet_offset = offset;
        request->packet_size = bytes;
        return SALTS_OK;
      }
    }
  }
  request->packet = tstr_new_len(data, bytes);
  return request->packet ? SALTS_OK : SALTS_ENOMEM;
}

int flowie_reply_request_make_retainable(flowie_reply_request_t *request) {
  if (!request) return SALTS_EINVAL;
  if (request->packet_buffer) return SALTS_OK;
  const size_t bytes = flowie_reply_packet_size(request);
  if (!request->packet || !bytes) return SALTS_EINVAL;
  auto *buffer = mem_wrap_external(request->packet, bytes, release_packet, nullptr);
  if (!buffer) return SALTS_ENOMEM;
  request->packet_buffer = buffer;
  request->packet_size = bytes;
  request->packet_offset = 0;
  request->packet = nullptr;
  return SALTS_OK;
}

int flowie_reply_reserve_endpoint(flowie_reply_request_t *request, flowie_io_budget_t *budget) {
  if (!request) return SALTS_EINVAL;
  return reserve(request->endpoint_charge, budget, flowie_reply_packet_size(request));
}

int flowie_reply_return_endpoint(flowie_reply_request_t *request) {
  if (!request || !request->endpoint_charge.budget || request->connection_charge.budget)
    return SALTS_EINVAL;
  return release(request->endpoint_charge);
}

int flowie_reply_queue_push(flowie_reply_request_t *request, deque_t *queue,
                            flowie_io_budget_t *budget, size_t *terminal_counter) {
  if (!request || !request->endpoint_charge.budget || !queue || !terminal_counter)
    return SALTS_EINVAL;
  if (request->preserve_on_terminal_error && *terminal_counter == SIZE_MAX) return SALTS_ERANGE;
  int rc = reserve(request->connection_charge, budget, flowie_reply_packet_size(request));
  if (rc != SALTS_OK) return rc;
  const size_t count = deque_size(queue);
  if (count == SIZE_MAX) return SALTS_ERANGE;
  rc = flowie_stl_error(deque_reserve(queue, count + 1));
  if (rc != SALTS_OK) return rc;
  rc = flowie_stl_error(deque_push_back(queue, &request));
  if (rc == SALTS_OK && request->preserve_on_terminal_error) {
    ++*terminal_counter;
    request->terminal_counter = terminal_counter;
  }
  return rc;
}

int flowie_reply_request_dispose(flowie_reply_request_t *request) {
  if (!request) return SALTS_OK;
  int rc = SALTS_OK;
  if (request->terminal_counter) {
    if (*request->terminal_counter) --*request->terminal_counter;
    else rc = SALTS_EPROTO;
  }
  const int connection_rc = release(request->connection_charge);
  if (rc == SALTS_OK) rc = connection_rc;
  tstr_freep(&request->packet);
  mem_buffer_release(request->packet_buffer);
  const int endpoint_rc = release(request->endpoint_charge);
  std::free(request);
  return rc == SALTS_OK ? endpoint_rc : rc;
}
