-- One standalone Redis namespace serves one Flowie Domain and one active consumer.
local meta = KEYS[1]
local stream = meta .. ':events'
local receipts = meta .. ':receipts'
local completed = meta .. ':completed'
local prunable = meta .. ':prunable'
local outputs = meta .. ':outputs'
local output_lists = meta .. ':output-lists'
local output_history = meta .. ':output-history'
local op, generation, digest = ARGV[1], ARGV[2], ARGV[3]
local pending_max, history_max = tonumber(ARGV[4]), tonumber(ARGV[5])
local ok, empty, full, invalid, corrupt = 0, 1, 2, 3, 4

local function read(status, ...)
    return {status, 0, ...}
end

if redis.call('HEXISTS', meta, 'editing') == 1 then return read(corrupt) end

-- Redis scripts serialize changes. If a command errors after a partial update,
-- the persistent marker fences subsequent admissions and recovery.
local function begin()
    redis.call('HSET', meta, 'editing', '1')
end

local function commit(...)
    redis.call('HDEL', meta, 'editing')
    return {ok, 1, ...}
end

local current = redis.call('HGET', meta, 'generation')
local sequence_text = redis.call('HGET', meta, 'sequence')
local cursor_text = redis.call('HGET', meta, 'cursor') or '0'
local running = redis.call('HGET', meta, 'running')
-- Only an entirely unused namespace can start with an implicit zero cursor
-- and sequence. The cursor is first written on completion of the first job.
if not current then
    if redis.call('EXISTS', meta, stream, receipts, completed, prunable, outputs,
                  output_lists, output_history) ~= 0 then return read(corrupt) end
    current, sequence_text = '0', '0'
elseif not string.match(current, '^[1-9]%d*$') or not sequence_text then
    return read(corrupt)
end
local sequence, cursor = tonumber(sequence_text), tonumber(cursor_text)
if not sequence or not cursor or cursor < 0 or cursor > sequence or
   sequence > 9007199254740991 or sequence - cursor > pending_max or
   string.format('%.0f', sequence) ~= sequence_text or
   string.format('%.0f', cursor) ~= cursor_text or
   (current ~= '0' and sequence == 0) or
   (running and (cursor == sequence or running ~= string.format('%.0f', cursor + 1))) then
    return read(corrupt)
end
local function valid_generation()
    if current == generation then
        return current == '0' or redis.call('HGET', meta, 'digest') == digest
    end
    return cursor == sequence and (#generation > #current or
        (#generation == #current and generation > current))
end

local function current_time()
    return redis.call('TIME')[1]
end

local function load_output(key)
    local data = redis.call('HGET', outputs, key)
    if data then return cmsgpack.unpack(data) end
end

local function job_outputs(id)
    local data = redis.call('HGET', output_lists, id)
    return data and cmsgpack.unpack(data) or {}
end

local function prune_one()
    local id = redis.call('LPOP', prunable)
    if not id then return false end
    for _, key in ipairs(job_outputs(id)) do
        redis.call('HDEL', outputs, key)
        redis.call('ZREM', output_history, key)
    end
    redis.call('HDEL', output_lists, id)
    redis.call('HDEL', completed, id)
    redis.call('XDEL', stream, id .. '-0')
    return true
end

if op == 'verify' then
    if current ~= '0' then
        local bound = redis.call('HGET', meta, 'digest')
        local started = redis.call('HGET', meta, 'started_at')
        local length = redis.call('XLEN', stream)
        if not bound or #bound ~= 32 or (not running) ~= (not started) or
           length > history_max or length ~= redis.call('HLEN', completed) + (sequence - cursor) then
            return read(corrupt)
        end
        local tail = redis.call('XREVRANGE', stream, '+', '-', 'COUNT', 1)
        if #tail ~= 1 or tail[1][1] ~= sequence_text .. '-0' then return read(corrupt) end
        -- Validate at most pending_max entries one at a time. Settled history
        -- can have gaps after rotation, the unclaimed suffix cannot.
        for n = cursor + 1, sequence do
            local id = string.format('%.0f', n)
            local row = redis.call('XRANGE', stream, id .. '-0', id .. '-0')
            if #row ~= 1 or row[1][2][7] ~= 'generation' or row[1][2][8] ~= current or
               redis.call('HEXISTS', completed, id) == 1 or
               (id ~= running and redis.call('HEXISTS', output_lists, id) == 1) then
                return read(corrupt)
            end
        end
        if running then
            for _, key in ipairs(job_outputs(running)) do
                local output = load_output(key)
                if not output or output.sequence ~= running or output.generation ~= current then
                    return read(corrupt)
                end
            end
        end
    end
    return read(valid_generation() and ok or invalid)
end
if op == 'pending' then
    return read(ok, current == generation and cursor < sequence and 1 or 0)
end
if op == 'receipts' then
    return read(ok, redis.call('SMEMBERS', receipts))
end
if op == 'forget' then
    if redis.call('SISMEMBER', receipts, ARGV[6]) == 0 then return read(ok) end
    begin()
    redis.call('SREM', receipts, ARGV[6])
    return commit()
end
if op == 'reconcile' then
    local ids = ARGV[6]
    if #ids % 16 ~= 0 or #ids > history_max * 16 then return read(invalid) end
    if #ids == 0 then return read(ok) end
    begin()
    for first = 1, #ids, 16 do
        redis.call('SREM', receipts, string.sub(ids, first, first + 15))
    end
    return commit()
end
if op == 'find' or op == 'enqueue' then
    local exchange = ARGV[6]
    if exchange ~= '' and redis.call('SISMEMBER', receipts, exchange) == 1 then
        -- A write on this connection lets WAITAOF also qualify the observed receipt.
        begin()
        return commit(1)
    end
    if op == 'find' then return read(ok, 0) end
    if generation == '0' or not valid_generation() then return read(invalid) end
    if sequence - cursor >= pending_max or
       (exchange ~= '' and redis.call('SCARD', receipts) >= history_max) then
        return read(full)
    end
    local trim = redis.call('XLEN', stream) >= history_max
    if trim and redis.call('LLEN', prunable) == 0 then return read(full) end
    if sequence >= 9007199254740991 then return read(full) end
    local id = string.format('%.0f', sequence + 1)
    begin()
    if trim then prune_one() end
    redis.call('XADD', stream, id .. '-0', 'principal', ARGV[7], 'topic', ARGV[8],
        'payload', ARGV[9], 'generation', generation, 'received_at', current_time())
    redis.call('HSET', meta, 'sequence', id, 'generation', generation, 'digest', digest)
    if exchange ~= '' then redis.call('SADD', receipts, exchange) end
    return commit(0)
end
if op == 'finish-output' then
    local key, result, http_status = ARGV[6], ARGV[7], ARGV[8]
    local output = load_output(key)
    if not output then return read(invalid) end
    if output.finished_at and (output.status ~= result or output.http_status ~= http_status) then
        return read(invalid)
    end
    output.finished_at = output.finished_at or current_time()
    output.status, output.http_status = result, http_status
    begin()
    redis.call('HSET', outputs, key, cmsgpack.pack(output))
    return commit()
end

if not valid_generation() then return read(invalid) end
if op == 'claim' then
    if running then return read(corrupt) end
    if cursor == sequence then return read(empty) end
    local id = string.format('%.0f', cursor + 1)
    local rows = redis.call('XRANGE', stream, id .. '-0', id .. '-0')
    if #rows ~= 1 or rows[1][2][8] ~= generation then return read(corrupt) end
    local fields = rows[1][2]
    begin()
    redis.call('HSET', meta, 'running', id, 'started_at', current_time())
    return commit(cursor + 1, fields[2], fields[4], fields[6])
end
if op == 'record-output' then
    local id, key, sink, payload = ARGV[6], ARGV[7], ARGV[8], ARGV[9]
    if id ~= running then return read(invalid) end
    local output = load_output(key)
    if output then
        if output.sequence ~= id or output.sink ~= sink or output.body ~= payload then
            return read(invalid)
        end
        begin()
        return commit()
    end
    local trim = redis.call('HLEN', outputs) >= history_max
    if trim and redis.call('ZCARD', output_history) == 0 then return read(full) end
    begin()
    if trim then
        local oldest = redis.call('ZPOPMIN', output_history)
        redis.call('HDEL', outputs, oldest[1])
    end
    local keys = job_outputs(id)
    keys[#keys + 1] = key
    redis.call('HSET', output_lists, id, cmsgpack.pack(keys))
    redis.call('HSET', outputs, key, cmsgpack.pack({
        sequence = id, generation = generation, sink = sink, body = payload,
        recorded_at = current_time()
    }))
    return commit()
end
if op == 'finish' or op == 'interrupt' then
    local interrupt = op == 'interrupt'
    if interrupt and not running then return read(ok) end
    local id, result = interrupt and running or ARGV[6], ARGV[7]
    if id ~= running then
        local done = redis.call('HGET', completed, id)
        if not done or cmsgpack.unpack(done).status ~= result then return read(invalid) end
        begin()
        return commit()
    end
    local now = current_time()
    local eligible = true
    local keys = job_outputs(id)
    local unfinished = {}
    for _, key in ipairs(keys) do
        local output = load_output(key)
        if not output then return read(corrupt) end
        if not output.finished_at then
            if not interrupt then return read(invalid) end
            output.finished_at, output.status, output.http_status = now, result, '0'
            unfinished[key] = cmsgpack.pack(output)
        end
        if output.status ~= '0' and output.http_status == '0' then eligible = false end
    end
    begin()
    for key, saved in pairs(unfinished) do redis.call('HSET', outputs, key, saved) end
    redis.call('HSET', completed, id, cmsgpack.pack({
        started_at = redis.call('HGET', meta, 'started_at'), finished_at = now, status = result
    }))
    if eligible then
        redis.call('RPUSH', prunable, id)
        for _, key in ipairs(keys) do redis.call('ZADD', output_history, id, key) end
    end
    redis.call('HSET', meta, 'cursor', id)
    redis.call('HDEL', meta, 'running', 'started_at')
    return commit()
end
return read(invalid)
