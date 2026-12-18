package gateway

import (
	"context"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/drl"

	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/header"
	"github.com/TykTechnologies/tyk/internal/rate"
	"github.com/TykTechnologies/tyk/internal/uuid"
	"github.com/TykTechnologies/tyk/test"
	"github.com/TykTechnologies/tyk/user"
)

// Tests for config.RateLimit.DisableRateLimitSpikeArrest (TT-18061).

// newSpikeArrestLimiter returns a session limiter for the config set by mutate.
//
// The limiter reads only its config and its own Redis client, so no gateway is
// started: a gateway per subtest leaves its Redis connections open, and
// repeated runs (-count) run out of them.
func newSpikeArrestLimiter(t *testing.T, mutate func(*config.Config)) SessionLimiter {
	t.Helper()

	var cfg config.Config
	require.NoError(t, config.WriteDefault("", &cfg))
	mutate(&cfg)

	// not t.Context(): it is done before cleanups run, and the key cleanups use it
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	limiter := NewSessionLimiter(ctx, &cfg, &drl.DRL{}, &cfg.ExternalServices)

	// NewSessionLimiter opens a Redis client and nothing closes it. Cleanups run
	// last in first out, so the key cleanups registered later still have it.
	t.Cleanup(func() {
		_ = limiter.limiterStorage.Close()
	})

	return limiter
}

// newSpikeArrestKey returns a fresh rate limiter key, deleted with its sentinel key after the test.
func newSpikeArrestKey(t *testing.T, limiter SessionLimiter) string {
	t.Helper()

	key := "spike-arrest-" + uuid.New()
	t.Cleanup(func() {
		limiter.limiterStorage.Del(limiter.Context(), key, key+SentinelRateLimitKeyPostfix)
	})

	return key
}

func newSpikeArrestRequest(t *testing.T) *http.Request {
	t.Helper()

	r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	require.NoError(t, err)

	return r
}

func logLength(t *testing.T, limiter SessionLimiter, key string) int64 {
	t.Helper()

	count, err := limiter.limiterStorage.ZCard(limiter.Context(), key).Result()
	require.NoError(t, err)

	return count
}

func TestLimitRedis_SpikeArrest(t *testing.T) {
	apiLimit := &user.APILimit{RateLimit: user.RateLimit{Rate: 2, Per: 60}}

	t.Run("on by default: blocked hits are recorded", func(t *testing.T) {
		limiter := newSpikeArrestLimiter(t, func(c *config.Config) {
			c.EnableRedisRollingLimiter = true
		})
		require.False(t, limiter.config.DisableRateLimitSpikeArrest)

		key := newSpikeArrestKey(t, limiter)
		r := newSpikeArrestRequest(t)

		var blocked int
		for range 6 {
			if _, block := limiter.limitRedis(r, &user.SessionState{}, key, apiLimit, false); block {
				blocked++
			}
		}

		assert.Equal(t, 4, blocked)
		assert.Equal(t, int64(6), logLength(t, limiter, key))
	})

	t.Run("off: blocked hits are not recorded and the reset stays put", func(t *testing.T) {
		limiter := newSpikeArrestLimiter(t, func(c *config.Config) {
			c.EnableRedisRollingLimiter = true
			c.DisableRateLimitSpikeArrest = true
		})

		key := newSpikeArrestKey(t, limiter)
		r := newSpikeArrestRequest(t)
		session := &user.SessionState{}

		stats, block := limiter.limitRedis(r, session, key, apiLimit, false)
		assert.False(t, block)
		assert.Equal(t, 1, stats.Remaining)
		assert.Zero(t, stats.Reset)

		stats, block = limiter.limitRedis(r, session, key, apiLimit, false)
		assert.False(t, block)
		assert.Equal(t, 0, stats.Remaining)
		assert.InDelta(t, 60, stats.Reset.Seconds(), .1)
		resetAt := time.Now().Add(stats.Reset)

		for i := range 5 {
			time.Sleep(20 * time.Millisecond)

			stats, block = limiter.limitRedis(r, session, key, apiLimit, false)
			assert.True(t, block, "hit %d", i)
			assert.Equal(t, 0, stats.Remaining)
			assert.Equal(t, 2, stats.Limit)
			assert.WithinDuration(t, resetAt, time.Now().Add(stats.Reset), 50*time.Millisecond, "reset must not move with retries")
		}

		assert.Equal(t, int64(2), logLength(t, limiter, key))
	})

	t.Run("off: a retrying client is let through when the window slides", func(t *testing.T) {
		limiter := newSpikeArrestLimiter(t, func(c *config.Config) {
			c.EnableRedisRollingLimiter = true
			c.DisableRateLimitSpikeArrest = true
		})

		key := newSpikeArrestKey(t, limiter)
		r := newSpikeArrestRequest(t)
		session := &user.SessionState{}
		limit := &user.APILimit{RateLimit: user.RateLimit{Rate: 2, Per: 1}}

		start := time.Now()
		for range 2 {
			_, block := limiter.limitRedis(r, session, key, limit, false)
			require.False(t, block)
		}

		var allowedAfter time.Duration
		for time.Since(start) < 3*time.Second {
			time.Sleep(50 * time.Millisecond)

			if _, block := limiter.limitRedis(r, session, key, limit, false); !block {
				allowedAfter = time.Since(start)
				break
			}
		}

		require.NotZero(t, allowedAfter, "retrying client was never let through")
		assert.InDelta(t, 1, allowedAfter.Seconds(), .2)
	})

	t.Run("on: a retrying client stays blocked", func(t *testing.T) {
		limiter := newSpikeArrestLimiter(t, func(c *config.Config) {
			c.EnableRedisRollingLimiter = true
		})

		key := newSpikeArrestKey(t, limiter)
		r := newSpikeArrestRequest(t)
		session := &user.SessionState{}
		limit := &user.APILimit{RateLimit: user.RateLimit{Rate: 2, Per: 1}}

		start := time.Now()
		for range 2 {
			_, block := limiter.limitRedis(r, session, key, limit, false)
			require.False(t, block)
		}

		for time.Since(start) < 2*time.Second {
			time.Sleep(100 * time.Millisecond)

			_, block := limiter.limitRedis(r, session, key, limit, false)
			require.True(t, block, "let through %s after the first hit", time.Since(start))
		}
	})
}

// TestLimitRedis_SpikeArrestDRLSentinelFallback covers the DRL fallback with
// drl_enable_sentinel_rate_limiter, which calls limitRedis on the request path:
// the sliding log decides, with the preemptive limit, and sets the sentinel key.
func TestLimitRedis_SpikeArrestDRLSentinelFallback(t *testing.T) {
	// rate 3 per 3s: the preemptive limit blocks the third hit
	limit := &user.APILimit{RateLimit: user.RateLimit{Rate: 3, Per: 3}}

	for _, tc := range []struct {
		name        string
		disable     bool
		wantSeconds float64
		wantLogLen  int64
	}{
		// the third hit comes 1s after the first two: a whole period on,
		// and with spike arrest off until the first hit leaves the window
		{name: "spike arrest on: whole period", disable: false, wantSeconds: 3, wantLogLen: 3},
		{name: "spike arrest off: until the window slides", disable: true, wantSeconds: 2, wantLogLen: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			limiter := newSpikeArrestLimiter(t, func(c *config.Config) {
				c.DRLEnableSentinelRateLimiter = true
				c.DisableRateLimitSpikeArrest = tc.disable
			})

			key := newSpikeArrestKey(t, limiter)
			r := newSpikeArrestRequest(t)
			session := &user.SessionState{}

			for range 2 {
				_, block := limiter.limitRedis(r, session, key, limit, false)
				require.False(t, block)
			}

			time.Sleep(time.Second)

			stats, block := limiter.limitRedis(r, session, key, limit, false)
			require.True(t, block)
			assert.Equal(t, tc.wantLogLen, logLength(t, limiter, key))

			ttl, err := limiter.limiterStorage.PTTL(limiter.Context(), key+SentinelRateLimitKeyPostfix).Result()
			require.NoError(t, err)
			assert.InDelta(t, tc.wantSeconds, ttl.Seconds(), .15)

			if tc.disable {
				assert.InDelta(t, stats.Reset.Seconds(), ttl.Seconds(), .05, "sentinel expires with the reset")
			}
		})
	}
}

// sentinelLimiter runs requests through the Sentinel Rate Limiter the way
// ForwardMessage does: newRateLimitChecker, then Check.
type sentinelLimiter struct {
	t        *testing.T
	limiter  SessionLimiter
	session  *user.SessionState
	rlKey    string
	key      string // the sliding log key
	apiLimit *user.APILimit
}

func newSentinelLimiter(t *testing.T, disable bool, rateLimit, per float64) *sentinelLimiter {
	t.Helper()

	limiter := newSpikeArrestLimiter(t, func(c *config.Config) {
		c.EnableSentinelRateLimiter = true
		c.DisableRateLimitSpikeArrest = disable
	})

	session := &user.SessionState{}
	rlKey := "spike-arrest-sentinel-" + uuid.New()
	key := rate.LimiterKey(session, "", rlKey, false)
	t.Cleanup(func() {
		limiter.limiterStorage.Del(limiter.Context(), key, key+SentinelRateLimitKeyPostfix)
	})

	return &sentinelLimiter{
		t:        t,
		limiter:  limiter,
		session:  session,
		rlKey:    rlKey,
		key:      key,
		apiLimit: &user.APILimit{RateLimit: user.RateLimit{Rate: rateLimit, Per: per}},
	}
}

// check runs one request and returns true if it is let through to the upstream.
func (s *sentinelLimiter) check() bool {
	s.t.Helper()

	r := newSpikeArrestRequest(s.t)
	checker := s.limiter.newRateLimitChecker(r, s.session, s.rlKey, "", true, false, s.apiLimit, "", "")
	require.NotNil(s.t, checker)

	_, block, err := checker.Check()
	require.NoError(s.t, err)

	return !block
}

// eventuallyLogLength waits for the sliding log, updated after the request is answered, to hold want hits.
func (s *sentinelLimiter) eventuallyLogLength(want int64) {
	s.t.Helper()

	assert.Eventually(s.t, func() bool {
		return logLength(s.t, s.limiter, s.key) == want
	}, time.Second, 10*time.Millisecond, "sliding log length: want %d, have %d", want, logLength(s.t, s.limiter, s.key))
}

// eventuallySentinelSet waits for the sentinel key. The background sliding log
// sets it in a separate call after recording the hit, so a full log does not
// mean the sentinel is set yet.
func (s *sentinelLimiter) eventuallySentinelSet() {
	s.t.Helper()

	require.Eventually(s.t, func() bool {
		return s.sentinelTTL() > 0
	}, time.Second, 10*time.Millisecond, "sentinel key not set")
}

func (s *sentinelLimiter) sentinelTTL() time.Duration {
	s.t.Helper()

	ttl, err := s.limiter.limiterStorage.PTTL(s.limiter.Context(), s.key+SentinelRateLimitKeyPostfix).Result()
	require.NoError(s.t, err)

	return ttl
}

// maxInWindow returns the most requests let through within any window of
// length per, less a margin for the time between answering and recording.
func maxInWindow(passes []time.Duration, per time.Duration) int {
	var most int
	for i, from := range passes {
		n := 0
		for _, at := range passes[i:] {
			if at < from+per-100*time.Millisecond {
				n++
			}
		}
		most = max(most, n)
	}

	return most
}

// TestRateLimitChecker_SpikeArrestSentinel covers the Sentinel Rate Limiter: the
// sentinel key answers the request, then the sliding log runs in the background.
// With spike arrest off the sliding log must follow the sentinel's answer.
func TestRateLimitChecker_SpikeArrestSentinel(t *testing.T) {
	// Requests spread over the window, then a client retrying every 50ms: the
	// upstream must never get more than the rate within a window. It failed twice:
	//   - the third request was let through but not recorded, and the upstream
	//     got 5 requests within a window for a rate of 3;
	//   - the sentinel was read with TTL, in whole seconds rounded to the nearest,
	//     so its last half second let every request through.
	//
	// Only with spike arrest off: with it on, the sentinel is still read with TTL
	// and lets requests through in its last half second, as it always has.
	t.Run("spike arrest off: the upstream never gets more than the rate", func(t *testing.T) {
		const rateLimit, per = 3, 2 * time.Second

		s := newSentinelLimiter(t, true, rateLimit, per.Seconds())

		var passes []time.Duration
		start := time.Now()
		send := func() {
			if s.check() {
				passes = append(passes, time.Since(start))
			}
		}

		for _, at := range []time.Duration{0, per / 3, 2 * per / 3} {
			time.Sleep(at - time.Since(start))
			send()
		}
		require.Len(t, passes, rateLimit, "the first %d requests are let through", rateLimit)

		for time.Since(start) < 5*time.Second {
			time.Sleep(50 * time.Millisecond)
			send()
		}

		assert.LessOrEqual(t, maxInWindow(passes, per), rateLimit, "let through at %v", passes)

		// a slot frees about every per/3 from 2s on: the retrying client gets them
		assert.GreaterOrEqual(t, len(passes), 2*rateLimit, "let through at %v", passes)
	})

	// A sentinel with less than half a second left must still block: TTL would
	// read it as 0 seconds.
	for _, tc := range []struct {
		name        string
		disable     bool
		wantBlocked bool
	}{
		{name: "spike arrest off: a sentinel under half a second blocks", disable: true, wantBlocked: true},
		{name: "spike arrest on: sentinel read in whole seconds, as before", disable: false, wantBlocked: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSentinelLimiter(t, tc.disable, 3, 10)

			require.NoError(t, s.limiter.limiterStorage.Set(s.limiter.Context(), s.key+SentinelRateLimitKeyPostfix, "1", 400*time.Millisecond).Err())

			expires, blocked := s.limiter.limitSentinel(newSpikeArrestRequest(t), s.session, s.key, s.apiLimit, false)
			assert.Equal(t, tc.wantBlocked, blocked)

			if tc.wantBlocked {
				assert.InDelta(t, .4, expires.Seconds(), .1, "expiry read in milliseconds")
			}

			// let the background sliding log update finish before the keys are deleted
			time.Sleep(50 * time.Millisecond)
		})
	}

	t.Run("spike arrest off: every request let through is recorded", func(t *testing.T) {
		const per = 10

		s := newSentinelLimiter(t, true, 3, per)

		// requests at once: they pass the sentinel check before any of them sets it,
		// and every one that reached the upstream must be in the log
		var wg sync.WaitGroup
		var passed atomic.Int64
		for range 6 {
			wg.Go(func() {
				if s.check() {
					passed.Add(1)
				}
			})
		}
		wg.Wait()

		require.GreaterOrEqual(t, passed.Load(), int64(3))
		s.eventuallyLogLength(passed.Load())

		// the window holds 6 hits: blocked until the 3rd newest leaves it, about a whole period
		s.eventuallySentinelSet()
		assert.InDelta(t, per, s.sentinelTTL().Seconds(), .5)
		assert.False(t, s.check())
	})

	t.Run("spike arrest off: the request that fills the window sets the sentinel", func(t *testing.T) {
		// rate 3 per 3s: two requests, then a third 1s later
		s := newSentinelLimiter(t, true, 3, 3)

		require.True(t, s.check())
		require.True(t, s.check())
		s.eventuallyLogLength(2)
		assert.LessOrEqual(t, s.sentinelTTL(), time.Duration(0), "window not full yet")

		time.Sleep(time.Second)

		require.True(t, s.check(), "no sentinel yet: let through")
		s.eventuallyLogLength(3)
		s.eventuallySentinelSet()

		// blocked until the first request leaves the window, 2s from now
		assert.InDelta(t, 2, s.sentinelTTL().Seconds(), .15)
		assert.False(t, s.check())
	})

	for _, tc := range []struct {
		name       string
		disable    bool
		wantLogLen int64
	}{
		{name: "spike arrest on: a blocked request is recorded", disable: false, wantLogLen: 3},
		{name: "spike arrest off: a blocked request is never recorded", disable: true, wantLogLen: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSentinelLimiter(t, tc.disable, 3, 10)

			// a sentinel shorter than the window, as one rounded up to the millisecond
			// is: the sliding log has room, but the requests were blocked
			require.NoError(t, s.limiter.limiterStorage.Set(s.limiter.Context(), s.key+SentinelRateLimitKeyPostfix, "1", time.Second).Err())

			for range 3 {
				require.False(t, s.check())
			}

			s.eventuallyLogLength(tc.wantLogLen)
			time.Sleep(100 * time.Millisecond)
			assert.Equal(t, tc.wantLogLen, logLength(t, s.limiter, s.key))
			assert.LessOrEqual(t, s.sentinelTTL(), time.Second, "a blocked request must not extend the sentinel")
		})
	}
}

// TestSlidingLog_SentinelDecision covers slidingLog with the sentinel's answer
// passed in, synchronously, as limitSentinel runs it in the background.
func TestSlidingLog_SentinelDecision(t *testing.T) {
	limit := &user.APILimit{RateLimit: user.RateLimit{Rate: 2, Per: 10}}

	newLimiter := func(t *testing.T, disable bool) (SessionLimiter, string, *http.Request) {
		t.Helper()

		limiter := newSpikeArrestLimiter(t, func(c *config.Config) {
			c.EnableSentinelRateLimiter = true
			c.DisableRateLimitSpikeArrest = disable
		})

		return limiter, newSpikeArrestKey(t, limiter), newSpikeArrestRequest(t)
	}

	sentinelExists := func(t *testing.T, limiter SessionLimiter, key string) bool {
		t.Helper()

		n, err := limiter.limiterStorage.Exists(limiter.Context(), key+SentinelRateLimitKeyPostfix).Result()
		require.NoError(t, err)

		return n == 1
	}

	t.Run("let through: recorded whatever the window count", func(t *testing.T) {
		limiter, key, r := newLimiter(t, true)

		stats, block := limiter.slidingLog(r, &user.SessionState{}, key, limit, false, sentinelLetThrough)
		assert.False(t, block)
		assert.Equal(t, 1, stats.Remaining)
		assert.False(t, sentinelExists(t, limiter, key))

		// fills the window: later hits must be blocked
		stats, block = limiter.slidingLog(r, &user.SessionState{}, key, limit, false, sentinelLetThrough)
		assert.False(t, block)
		assert.Equal(t, 0, stats.Remaining)
		assert.InDelta(t, 10, stats.Reset.Seconds(), .1)
		assert.True(t, sentinelExists(t, limiter, key))

		// over the limit, as when requests come at once: still recorded
		_, block = limiter.slidingLog(r, &user.SessionState{}, key, limit, false, sentinelLetThrough)
		assert.False(t, block)
		assert.Equal(t, int64(3), logLength(t, limiter, key))
	})

	t.Run("let through on a dry run: recorded, no sentinel", func(t *testing.T) {
		limiter, key, r := newLimiter(t, true)

		for range 2 {
			limiter.slidingLog(r, &user.SessionState{}, key, limit, true, sentinelLetThrough)
		}

		assert.Equal(t, int64(2), logLength(t, limiter, key))
		assert.False(t, sentinelExists(t, limiter, key))
	})

	t.Run("blocked: never recorded, never sets the sentinel", func(t *testing.T) {
		limiter, key, r := newLimiter(t, true)

		limiter.slidingLog(r, &user.SessionState{}, key, limit, false, sentinelLetThrough)

		stats, block := limiter.slidingLog(r, &user.SessionState{}, key, limit, false, sentinelBlocked)
		assert.True(t, block)
		assert.Equal(t, 1, stats.Count, "the window is still read")
		assert.Equal(t, int64(1), logLength(t, limiter, key))
		assert.False(t, sentinelExists(t, limiter, key), "the sentinel that blocked it has expired: don't set a new one")
	})

	t.Run("spike arrest on: the answer is ignored", func(t *testing.T) {
		limiter, key, r := newLimiter(t, false)

		var blocked []bool
		for _, decision := range []sentinelDecision{sentinelLetThrough, sentinelBlocked, sentinelLetThrough} {
			_, block := limiter.slidingLog(r, &user.SessionState{}, key, limit, false, decision)
			blocked = append(blocked, block)
		}

		// preemptive limit: blocked from the second hit, every hit recorded
		assert.Equal(t, []bool{false, true, true}, blocked)
		assert.Equal(t, int64(3), logLength(t, limiter, key))
		assert.True(t, sentinelExists(t, limiter, key))
	})
}

func TestLimitRedis_SpikeArrestSmoothing(t *testing.T) {
	// smoothing starts at the threshold, 2, well below the rate of 10
	limit := &user.APILimit{
		RateLimit: user.RateLimit{
			Rate: 10,
			Per:  60,
			Smoothing: &apidef.RateLimitSmoothing{
				Enabled:   true,
				Threshold: 2,
				Trigger:   0.5,
				Step:      1,
				Delay:     30,
			},
		},
	}

	for _, disable := range []bool{false, true} {
		t.Run("spike arrest disabled "+strconv.FormatBool(disable), func(t *testing.T) {
			limiter := newSpikeArrestLimiter(t, func(c *config.Config) {
				c.EnableRedisRollingLimiter = true
				c.EnableRateLimitSmoothing = true
				c.DisableRateLimitSpikeArrest = disable
			})

			key := newSpikeArrestKey(t, limiter)
			t.Cleanup(func() {
				limiter.limiterStorage.Del(limiter.Context(), rate.Prefix(key, "allowance"))
			})
			r := newSpikeArrestRequest(t)
			session := &user.SessionState{}

			var decisions []bool
			for range 4 {
				_, block := limiter.limitRedis(r, session, key, limit, false)
				decisions = append(decisions, block)
			}

			assert.Equal(t, []bool{false, false, true, true}, decisions, "the smoothing allowance limits both modes alike")

			wantLogLen := int64(4)
			if disable {
				wantLogLen = 2
			}
			assert.Equal(t, wantLogLen, logLength(t, limiter, key))

			allowance, err := limiter.limiterStorage.HGetAll(limiter.Context(), rate.Prefix(key, "allowance")).Result()
			require.NoError(t, err)
			assert.Equal(t, "2", allowance["current"], "smoothing still keeps its allowance")
		})
	}

	t.Run("smoothing config on the session", func(t *testing.T) {
		limiter := newSpikeArrestLimiter(t, func(c *config.Config) {
			c.EnableRedisRollingLimiter = true
			c.EnableRateLimitSmoothing = true
			c.DisableRateLimitSpikeArrest = true
		})

		key := newSpikeArrestKey(t, limiter)
		t.Cleanup(func() {
			limiter.limiterStorage.Del(limiter.Context(), rate.Prefix(key, "allowance"))
		})
		r := newSpikeArrestRequest(t)
		session := &user.SessionState{Smoothing: limit.Smoothing}
		apiLimit := &user.APILimit{RateLimit: user.RateLimit{Rate: 10, Per: 60}}

		var blocked int
		for range 4 {
			if _, block := limiter.limitRedis(r, session, key, apiLimit, false); block {
				blocked++
			}
		}

		assert.Equal(t, 2, blocked)
		assert.Equal(t, int64(2), logLength(t, limiter, key))
	})
}

// TestRateLimitChecker_SpikeArrestDRLFallback covers DRL falling back to the
// Redis rate limiter for a low rate across several gateways.
func TestRateLimitChecker_SpikeArrestDRLFallback(t *testing.T) {
	for _, disable := range []bool{false, true} {
		t.Run("spike arrest disabled "+strconv.FormatBool(disable), func(t *testing.T) {
			limiter := newSpikeArrestLimiter(t, func(c *config.Config) {
				c.DisableRateLimitSpikeArrest = disable
			})

			// two gateways: n * drl_threshold = 10 >= 2 requests per second, so DRL falls back
			servers := drl.NewCache(time.Minute)
			t.Cleanup(servers.Close)
			servers.Set("gw-1", drl.Server{ID: "gw-1"})
			servers.Set("gw-2", drl.Server{ID: "gw-2"})
			limiter.drlManager = &drl.DRL{Servers: servers}

			session := &user.SessionState{}
			rateLimitKey := "spike-arrest-drl-" + uuid.New()
			limiterKey := rate.LimiterKey(session, "", rateLimitKey, false)
			t.Cleanup(func() { limiter.limiterStorage.Del(limiter.Context(), limiterKey) })

			apiLimit := &user.APILimit{RateLimit: user.RateLimit{Rate: 2, Per: 1}}
			r := newSpikeArrestRequest(t)

			check := func() bool {
				t.Helper()

				checker := limiter.newRateLimitChecker(r, session, rateLimitKey, "", true, false, apiLimit, "", "")
				require.NotNil(t, checker)

				_, block, err := checker.Check()
				require.NoError(t, err)

				return block
			}

			start := time.Now()
			require.False(t, check())
			require.False(t, check())

			var allowedAfter time.Duration
			for time.Since(start) < 2*time.Second {
				time.Sleep(50 * time.Millisecond)

				if !check() {
					allowedAfter = time.Since(start)
					break
				}
			}

			if disable {
				require.NotZero(t, allowedAfter, "retrying client was never let through")
				assert.InDelta(t, 1, allowedAfter.Seconds(), .2)
				return
			}

			assert.Zero(t, allowedAfter, "spike arrest must keep a retrying client out")
		})
	}
}

// TestRateLimitResponseHeaders_SpikeArrest checks X-RateLimit-Reset on HTTP 429
// responses with rate_limit_response_headers set to rate_limits.
func TestRateLimitResponseHeaders_SpikeArrest(t *testing.T) {
	const per = 2

	for _, disable := range []bool{false, true} {
		t.Run("spike arrest disabled "+strconv.FormatBool(disable), func(t *testing.T) {
			ts := StartTest(func(c *config.Config) {
				c.RateLimitResponseHeaders = config.SourceRateLimits
				c.EnableRedisRollingLimiter = true
				c.DisableRateLimitSpikeArrest = disable
			})
			t.Cleanup(ts.Close)

			api := ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
				spec.Proxy.ListenPath = "/spike-arrest"
				spec.UseKeylessAccess = false
			})[0]

			_, authKey := ts.CreateSession(func(s *user.SessionState) {
				s.AccessRights = map[string]user.AccessDefinition{
					api.APIID: {
						APIName:        api.Name,
						APIID:          api.APIID,
						Limit:          user.APILimit{RateLimit: user.RateLimit{Rate: 2, Per: per}},
						AllowanceScope: api.APIID,
					},
				}
				s.OrgID = api.OrgID
			})

			send := func(code int) int64 {
				t.Helper()

				resp, err := ts.Run(t, test.TestCase{
					Headers: map[string]string{header.Authorization: authKey},
					Path:    "/spike-arrest",
					Code:    code,
				})
				require.NoError(t, err)

				reset, err := strconv.ParseInt(resp.Header.Get(header.XRateLimitReset), 10, 64)
				require.NoError(t, err)
				assert.Equal(t, "2", resp.Header.Get(header.XRateLimitLimit))

				return reset
			}

			start := time.Now()
			send(http.StatusOK)
			lastAllowedReset := send(http.StatusOK)

			// retry for longer than the window
			var resets []int64
			for time.Since(start) < per*time.Second+300*time.Millisecond {
				time.Sleep(250 * time.Millisecond)

				resp, err := ts.Run(t, test.TestCase{
					Headers: map[string]string{header.Authorization: authKey},
					Path:    "/spike-arrest",
				})
				require.NoError(t, err)

				if resp.StatusCode == http.StatusOK {
					require.True(t, disable, "spike arrest on: retries must stay blocked")
					assert.GreaterOrEqual(t, time.Now().Unix(), lastAllowedReset, "let through no earlier than the reported reset")

					// the header is in whole seconds, so allow one for rounding
					for _, reset := range resets {
						assert.InDelta(t, lastAllowedReset, reset, 1, "spike arrest off: an HTTP 429 must not move the reset")
					}
					return
				}

				require.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
				assert.Equal(t, "0", resp.Header.Get(header.XRateLimitRemaining))

				reset, err := strconv.ParseInt(resp.Header.Get(header.XRateLimitReset), 10, 64)
				require.NoError(t, err)
				resets = append(resets, reset)
			}

			require.False(t, disable, "spike arrest off: a retrying client must be let through once the window slides")
			require.NotEmpty(t, resets)
			assert.Greater(t, resets[len(resets)-1], resets[0], "spike arrest on: every HTTP 429 moves the reset later")
		})
	}
}

func TestSessionLimiter_SentinelTTL(t *testing.T) {
	for _, tc := range []struct {
		name    string
		disable bool
		reset   time.Duration
		want    time.Duration
	}{
		{name: "spike arrest on: whole period", reset: 2 * time.Second, want: 10 * time.Second},
		{name: "spike arrest off: reset", disable: true, reset: 2500 * time.Millisecond, want: 2500 * time.Millisecond},
		{name: "spike arrest off: rounded up to a millisecond", disable: true, reset: 1500*time.Millisecond + time.Microsecond, want: 1501 * time.Millisecond},
		{name: "spike arrest off: under a millisecond", disable: true, reset: time.Nanosecond, want: time.Millisecond},
		{name: "spike arrest off: unknown reset", disable: true, reset: 0, want: 10 * time.Second},
		{name: "spike arrest off: never past the period", disable: true, reset: 11 * time.Second, want: 10 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			limiter := SessionLimiter{config: &config.Config{RateLimit: config.RateLimit{DisableRateLimitSpikeArrest: tc.disable}}}
			assert.Equal(t, tc.want, limiter.sentinelTTL(rate.Stats{Reset: tc.reset}, 10))
		})
	}
}

func TestSessionLimiter_RateLimitSubtractor(t *testing.T) {
	for _, tc := range []struct {
		name string
		conf config.RateLimit
		want int64
	}{
		{name: "redis", conf: config.RateLimit{EnableRedisRollingLimiter: true}, want: 1},
		{name: "DRL redis fallback", conf: config.RateLimit{}, want: 1},
		{name: "sentinel", conf: config.RateLimit{EnableSentinelRateLimiter: true}, want: 2},
		{name: "DRL sentinel fallback", conf: config.RateLimit{DRLEnableSentinelRateLimiter: true}, want: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			limiter := SessionLimiter{config: &config.Config{RateLimit: tc.conf}}
			assert.Equal(t, tc.want, limiter.rateLimitSubtractor())
		})
	}
}

func TestSessionLimiter_SmoothingConf(t *testing.T) {
	valid := func(threshold int64) *apidef.RateLimitSmoothing {
		return &apidef.RateLimitSmoothing{Enabled: true, Threshold: threshold, Trigger: 0.5, Step: 1, Delay: 30}
	}

	for _, tc := range []struct {
		name     string
		enabled  bool
		session  *apidef.RateLimitSmoothing
		apiLimit *user.APILimit
		want     *apidef.RateLimitSmoothing
	}{
		{name: "smoothing off in gateway config", enabled: false, session: valid(1), want: nil},
		{name: "session", enabled: true, session: valid(1), want: valid(1)},
		{name: "api limit wins", enabled: true, session: valid(1), apiLimit: &user.APILimit{RateLimit: user.RateLimit{Smoothing: valid(2)}}, want: valid(2)},
		{name: "invalid api limit: session", enabled: true, session: valid(1), apiLimit: &user.APILimit{RateLimit: user.RateLimit{Smoothing: &apidef.RateLimitSmoothing{}}}, want: valid(1)},
		{name: "nothing valid", enabled: true, apiLimit: &user.APILimit{}, want: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			limiter := SessionLimiter{config: &config.Config{RateLimit: config.RateLimit{EnableRateLimitSmoothing: tc.enabled}}}
			assert.Equal(t, tc.want, limiter.smoothingConf(&user.SessionState{Smoothing: tc.session}, tc.apiLimit))
		})
	}
}
