#!lua flags=allow-oom
-- One read of the item under KEYS[1], as one atomic step.
--
-- The first line has to stay the first line: the server looks for it at
-- byte 0. Without `allow-oom` a full store would refuse to run this script,
-- and a read is what gives a full store its room back.
--
-- A stored value is one counter byte followed by the blob. The counter is
-- 1 to 254 reads, or 255 for any number of them. Every item has a lifetime.
--
-- The answer says what happened by its shape:
--
--   false               nothing is stored under the key
--   0                   what was stored was no item, and has been destroyed
--   { value, lifetime } one read: the value as it was before this read, and
--                       the milliseconds it had left to live
--
-- What this read does to the counter is decided here, because only here is
-- it one step with the read itself. The caller works the reads that are left
-- out of the counter byte it is handed, by the same rule.

local key = KEYS[1]

-- A value that this script hands out stays behind in the server's Lua memory
-- as garbage, and Lua by itself takes its time to free it: the values of two
-- reads then lie there at once, each as large as a blob. Some servers count
-- that memory against `maxmemory`, and refuse to store anything in a store
-- that holds nothing. So what the reads before this one left is freed here,
-- first. The value of this read stays until the next one: it is the answer,
-- and still in use when the script ends.
collectgarbage('collect')

-- A command that the ACL refuses inside a script is not answered with NOPERM
-- as it is outside one: the server says `ERR ACL failure in script`, and ERR
-- is its word for most other things too. So the server is asked first, and
-- the refusal is answered under the code that means it. Nothing has been
-- read or changed by then. (The code needs words after it: the server puts
-- ERR before a reply of one word.)
local needed = {
    { 'GET', key },
    { 'PTTL', key },
    { 'SETRANGE', key, 0, 'x' },
    { 'DEL', key },
}
for _, command in ipairs(needed) do
    if not redis.acl_check_cmd(unpack(command)) then
        return redis.error_reply('NOPERM the ACL does not allow the take script its commands')
    end
end

-- Asked with `pcall`, which hands an error back where `call` would end the
-- script with it. The one error that a GET of this key can meet is that the
-- key holds another type than a string: a list, a hash. No item is one, and
-- this service can store none, so it goes the way of everything else that is
-- no item. Any other error is passed on as it came.
local value = redis.pcall('GET', key)
if type(value) == 'table' and value.err then
    if string.sub(value.err, 1, 9) ~= 'WRONGTYPE' then
        return value
    end
    redis.call('DEL', key)
    return 0
end
if not value then
    return false
end

-- Time stands still while a script runs, so the key that was just read is
-- still there, and this is -1 only if it has no lifetime at all.
local lifetime = redis.call('PTTL', key)
local reads = string.byte(value, 1)

-- Fail closed. A value without a counter, a counter of zero and an item that
-- would never expire are things this service never stores, so none of them
-- is handed out: a counter that is wrong must not turn into reads.
if reads == nil or reads == 0 or lifetime < 0 then
    redis.call('DEL', key)
    return 0
end

if reads == 1 then
    redis.call('DEL', key)
elseif reads ~= 255 then
    -- One byte is overwritten in place. SETRANGE leaves the lifetime alone,
    -- where a SET would have to be told to keep it.
    redis.call('SETRANGE', key, 0, string.char(reads - 1))
end

return { value, lifetime }
