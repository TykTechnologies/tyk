local key = KEYS[1]

local max_allowed = tonumber(ARGV[1])
local per_seconds = tonumber(ARGV[2])
-- Optional: the window count at which a hit is blocked. When it is given,
-- spike arrest is off: the hit is recorded only while fewer than block_at
-- hits are in the window, and a hit that is not recorded is blocked. Without
-- it every hit is recorded, blocked ones included, and the caller decides.
local block_at = tonumber(ARGV[3])
-- Optional, with block_at: "1" when the hit was already let through, by the
-- sentinel rate limiter. It is recorded whatever the count, as it reached the
-- upstream, and block_at is the window count from which later hits must be
-- blocked: remaining is 0 once the window holds block_at hits with this one.
local let_through = block_at ~= nil and ARGV[4] == "1"

-- Redis < 5 needs effects replication to allow writes after TIME.
if redis.replicate_commands then
	redis.replicate_commands()
end

-- Redis server time is the single clock for every gateway sharing this key.
-- Timestamps are built as strings: nanoseconds since epoch exceed Lua's
-- double precision, and members must stay numeric for older gateways.
local t = redis.call("TIME")
local micros = string.format("%06d", tonumber(t[2]))
local now_str = t[1] .. micros .. "000"
local window_start_str = (tonumber(t[1]) - per_seconds) .. micros .. "000"

redis.call("ZREMRANGEBYSCORE", key, "-inf", window_start_str)

local count = redis.call("ZCARD", key)

local recorded = 1
if block_at ~= nil and not let_through and count >= block_at then
	recorded = 0
end

-- TIME has microsecond resolution, but scripts run one at a time and take
-- longer than that, so two hits never share a microsecond in normal operation.
-- The branch below covers a redis clock stepped backwards (clock_settime,
-- chrony makestep; slewed NTP corrections via adjtimex stay monotonic) and an
-- older gateway writing a nanosecond member here during a rolling upgrade.
-- Hits of a microsecond written by this script are scored with that
-- microsecond and numbered from 000, so counting entries with this exact
-- score is a good first guess for a free suffix. It is only a guess: a
-- nanosecond member from an older gateway rounds onto the same score (a
-- double is precise to about 256 ns here) with an arbitrary suffix, so
-- probe upwards until a member is free.
local member = now_str
local seq = 0
if recorded == 1 then
	if redis.call("ZADD", key, "NX", now_str, member) == 0 then
		local prefix = now_str:sub(1, -4)
		seq = redis.call("ZCOUNT", key, now_str, now_str)
		while true do
			if seq > 999 then
				redis.log(redis.LOG_WARNING, "sliding log " .. key .. ": no free member at " .. now_str)
				return redis.error_reply("sliding log full at " .. now_str)
			end
			member = prefix .. string.format("%03d", seq)
			if redis.call("ZADD", key, "NX", now_str, member) == 1 then
				break
			end
			seq = seq + 1
		end
	end

	redis.call("EXPIRE", key, per_seconds)
end

-- A hit that is not recorded is blocked, so it has no slot left.
local remaining = max_allowed - count - recorded
if recorded == 0 or remaining < 0 then
	remaining = 0
end
if let_through and count + 1 >= block_at then
	remaining = 0
end

local earliest_next = now_str
if block_at == nil then
	if count >= max_allowed then
		local oldest = redis.call("ZRANGE", key, -max_allowed, -max_allowed)
		if #oldest > 0 then
			earliest_next = oldest[1]
		end
	end
elseif remaining == 0 then
	-- Spike arrest off: the window holds only recorded (allowed) hits, so
	-- retries never move this moment. A blocked hit waits until fewer than
	-- block_at hits are left, which is when the block_at-th newest entry
	-- leaves the window. The last allowed hit is in the set already, and the
	-- next slot frees when the max_allowed-th newest entry leaves. A hit let
	-- through is in the set too, and later hits are blocked until the window
	-- holds fewer than block_at hits.
	local slot = max_allowed
	if recorded == 0 or let_through then
		slot = block_at
	end
	if slot > 0 then
		local oldest = redis.call("ZRANGE", key, -slot, -slot)
		if #oldest > 0 then
			earliest_next = oldest[1]
		end
	end
end

return { count, remaining, earliest_next, now_str, seq, recorded }
