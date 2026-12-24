package rate

import (
	"context"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Tests for the sliding log with spike arrest off (DoWithoutSpikeArrest),
// see config.RateLimit.DisableRateLimitSpikeArrest. They run in SlidingLogSuite.

// failSmoothing fails the test if the smoothing function is called.
func (s *SlidingLogSuite) failSmoothing(_ context.Context, _ string, _, _ int64) bool {
	s.Fail("smoothing function must not be called with spike arrest off")
	return true
}

func (s *SlidingLogSuite) zcard() int64 {
	count, err := s.db.ZCard(s.ctx(), s.key).Result()
	s.Require().NoError(err)

	return count
}

// resetAt turns the relative reset of res into a point in time.
func resetAt(res Stats) time.Time {
	return time.Now().Add(res.Reset)
}

func (s *SlidingLogSuite) TestWithoutSpikeArrestAllowsUpToTheLimit() {
	rl := NewSlidingLogRedis(s.db, s.failSmoothing)

	res, blocked, err := rl.DoWithoutSpikeArrest(s.ctx(), s.key, 3, 10, 3)
	s.Require().NoError(err)
	s.False(blocked)
	s.Equal(Stats{Count: 0, Limit: 3, Remaining: 2, Reset: 0}, res)

	res, blocked, err = rl.DoWithoutSpikeArrest(s.ctx(), s.key, 3, 10, 3)
	s.Require().NoError(err)
	s.False(blocked)
	s.Equal(Stats{Count: 1, Limit: 3, Remaining: 1, Reset: 0}, res)

	// last slot: the window is full now, the next slot frees with the oldest entry
	res, blocked, err = rl.DoWithoutSpikeArrest(s.ctx(), s.key, 3, 10, 3)
	s.Require().NoError(err)
	s.False(blocked)
	s.Equal(2, res.Count)
	s.Equal(0, res.Remaining)
	s.InDelta(10, res.Reset.Seconds(), .1)

	s.Equal(int64(3), s.zcard())

	ttl, err := s.db.TTL(s.ctx(), s.key).Result()
	s.Require().NoError(err)
	s.InDelta(float64(10), ttl.Seconds(), .1)
}

func (s *SlidingLogSuite) TestWithoutSpikeArrestDoesNotRecordBlockedHits() {
	rl := NewSlidingLogRedis(s.db, s.failSmoothing)

	for range 3 {
		_, blocked, err := rl.DoWithoutSpikeArrest(s.ctx(), s.key, 3, 10, 3)
		s.Require().NoError(err)
		s.Require().False(blocked)
	}

	var first time.Time
	for i := range 10 {
		res, blocked, err := rl.DoWithoutSpikeArrest(s.ctx(), s.key, 3, 10, 3)
		s.Require().NoError(err)
		s.True(blocked, "hit %d", i)
		s.Equal(3, res.Count, "blocked hits must not count")
		s.Equal(0, res.Remaining)
		s.Equal(3, res.Limit)
		s.Positive(res.Reset)

		if i == 0 {
			first = resetAt(res)
			continue
		}

		s.WithinDuration(first, resetAt(res), 50*time.Millisecond, "a retry must not move the reset later")
		time.Sleep(20 * time.Millisecond)
	}

	s.Equal(int64(3), s.zcard())
}

// TestWithoutSpikeArrestLetsRetriesThrough covers the ticket's main case: a client
// that keeps retrying is let through as soon as the oldest allowed hit leaves the window.
func (s *SlidingLogSuite) TestWithoutSpikeArrestLetsRetriesThrough() {
	const limit, per = int64(2), int64(1)

	rl := NewSlidingLogRedis(s.db, s.failSmoothing)

	start := time.Now()
	for range limit {
		_, blocked, err := rl.DoWithoutSpikeArrest(s.ctx(), s.key, limit, per, limit)
		s.Require().NoError(err)
		s.Require().False(blocked)
	}

	res, blocked, err := rl.DoWithoutSpikeArrest(s.ctx(), s.key, limit, per, limit)
	s.Require().NoError(err)
	s.Require().True(blocked)
	opensAt := resetAt(res)

	var allowedAt time.Time
	for time.Since(start) < 3*time.Second {
		time.Sleep(50 * time.Millisecond)

		_, blocked, err := rl.DoWithoutSpikeArrest(s.ctx(), s.key, limit, per, limit)
		s.Require().NoError(err)

		if !blocked {
			allowedAt = time.Now()
			break
		}
	}

	s.Require().False(allowedAt.IsZero(), "retrying client was never let through")
	s.WithinDuration(opensAt, allowedAt, 150*time.Millisecond, "let through when the reported reset is reached")
	s.InDelta(float64(per), allowedAt.Sub(start).Seconds(), .2)
}

// TestSpikeArrestKeepsRetriesOut is the backward compatible counterpart of
// TestWithoutSpikeArrestLetsRetriesThrough: with spike arrest on, every blocked
// hit is recorded, a retrying client stays out and the reset moves later.
func (s *SlidingLogSuite) TestSpikeArrestKeepsRetriesOut() {
	const limit, per = int64(2), int64(1)

	rl := NewSlidingLogRedis(s.db, blockAtLimit)

	start := time.Now()
	for range limit {
		_, blocked, err := rl.Do(s.ctx(), s.key, limit, per)
		s.Require().NoError(err)
		s.Require().False(blocked)
	}

	var resets []time.Time
	for time.Since(start) < 2*time.Second {
		res, blocked, err := rl.Do(s.ctx(), s.key, limit, per)
		s.Require().NoError(err)
		s.Require().True(blocked, "spike arrest must keep a retrying client out, %s after the first hit", time.Since(start))
		resets = append(resets, resetAt(res))
		time.Sleep(100 * time.Millisecond)
	}

	s.Require().Greater(len(resets), 5)
	s.True(resets[len(resets)-1].After(resets[0].Add(time.Second)), "the reset must move later with retries")
}

func (s *SlidingLogSuite) TestSpikeArrestRecordsBlockedHits() {
	rl := NewSlidingLogRedis(s.db, blockAtLimit)

	for range 5 {
		_, _, err := rl.Do(s.ctx(), s.key, 2, 10)
		s.Require().NoError(err)
	}

	s.Equal(int64(5), s.zcard())
}

// TestWithoutSpikeArrestBlockAtBelowLimit covers smoothing and the sentinel's
// preemptive limit: hits are blocked below the configured limit.
func (s *SlidingLogSuite) TestWithoutSpikeArrestBlockAtBelowLimit() {
	rl := NewSlidingLogRedis(s.db, s.failSmoothing)

	for i := range 3 {
		res, blocked, err := rl.DoWithoutSpikeArrest(s.ctx(), s.key, 5, 10, 3)
		s.Require().NoError(err)
		s.False(blocked)
		s.Equal(i, res.Count)
		s.Equal(5-i-1, res.Remaining, "remaining is against the configured limit")
		s.Zero(res.Reset)
	}

	res, blocked, err := rl.DoWithoutSpikeArrest(s.ctx(), s.key, 5, 10, 3)
	s.Require().NoError(err)
	s.True(blocked)
	s.Equal(3, res.Count)
	s.Equal(0, res.Remaining, "a blocked hit has no slot left")
	s.Equal(5, res.Limit)
	s.InDelta(10, res.Reset.Seconds(), .1, "slot frees when the oldest of the last 3 entries leaves")

	s.Equal(int64(3), s.zcard())
}

// TestWithoutSpikeArrestBlockAtZero covers a limit that blocks every hit, such as
// a rate of 1 with the sentinel's preemptive limit: nothing is ever recorded.
func (s *SlidingLogSuite) TestWithoutSpikeArrestBlockAtZero() {
	rl := NewSlidingLogRedis(s.db, s.failSmoothing)

	for _, blockAt := range []int64{0, -1} {
		res, blocked, err := rl.DoWithoutSpikeArrest(s.ctx(), s.key, 1, 10, blockAt)
		s.Require().NoError(err)
		s.True(blocked)
		s.Equal(0, res.Count)
		s.Equal(0, res.Remaining)
		s.InDelta(10, res.Reset.Seconds(), .1)
	}

	exists, err := s.db.Exists(s.ctx(), s.key).Result()
	s.Require().NoError(err)
	s.Zero(exists, "no hit recorded, no key written")
}

// TestWithoutSpikeArrestKeepsExpiry checks that a blocked hit doesn't refresh the key expiry.
func (s *SlidingLogSuite) TestWithoutSpikeArrestKeepsExpiry() {
	rl := NewSlidingLogRedis(s.db, s.failSmoothing)

	_, blocked, err := rl.DoWithoutSpikeArrest(s.ctx(), s.key, 1, 5, 1)
	s.Require().NoError(err)
	s.Require().False(blocked)

	time.Sleep(1100 * time.Millisecond)

	_, blocked, err = rl.DoWithoutSpikeArrest(s.ctx(), s.key, 1, 5, 1)
	s.Require().NoError(err)
	s.Require().True(blocked)

	ttl, err := s.db.TTL(s.ctx(), s.key).Result()
	s.Require().NoError(err)
	s.LessOrEqual(ttl, 4*time.Second, "expiry set by the allowed hit, not the blocked one")
}

// TestWithoutSpikeArrestDrainsEarlierEntries covers turning spike arrest off, or
// gateways with it on sharing the key: blocked hits recorded earlier stay in the
// window until they age out, and the reset follows them.
func (s *SlidingLogSuite) TestWithoutSpikeArrestDrainsEarlierEntries() {
	now := s.redisNow()
	s.seed(
		now.Add(-9*time.Second),
		now.Add(-8*time.Second),
		now.Add(-7*time.Second), // with a limit of 3, these two were blocked hits
		now.Add(-6*time.Second), // recorded by a gateway with spike arrest on
	)

	rl := NewSlidingLogRedis(s.db, s.failSmoothing)

	res, blocked, err := rl.DoWithoutSpikeArrest(s.ctx(), s.key, 3, 10, 3)
	s.Require().NoError(err)
	s.True(blocked)
	s.Equal(4, res.Count)
	s.InDelta(2, res.Reset.Seconds(), .1, "the window holds fewer than 3 hits once the -8s entry leaves")
	s.Equal(int64(4), s.zcard())
}

func (s *SlidingLogSuite) TestWithoutSpikeArrestTwoNodes() {
	const limit, per = int64(3), int64(10)

	nodeA := NewSlidingLogRedis(s.db, s.failSmoothing)
	nodeB := NewSlidingLogRedis(s.db, s.failSmoothing)

	for i, node := range []*SlidingLog{nodeA, nodeB, nodeA} {
		res, blocked, err := node.DoWithoutSpikeArrest(s.ctx(), s.key, limit, per, limit)
		s.Require().NoError(err)
		s.False(blocked)
		s.Equal(i, res.Count, "nodes share the window")
	}

	for _, node := range []*SlidingLog{nodeB, nodeA, nodeB} {
		res, blocked, err := node.DoWithoutSpikeArrest(s.ctx(), s.key, limit, per, limit)
		s.Require().NoError(err)
		s.True(blocked)
		s.Equal(3, res.Count)
	}

	s.Equal(int64(3), s.zcard())
}

// TestWithoutSpikeArrestConcurrent checks that the decision and the write are
// atomic: concurrent hits never let more than the limit through.
func (s *SlidingLogSuite) TestWithoutSpikeArrestConcurrent() {
	const limit, hits = 10, 100

	rl := NewSlidingLogRedis(s.db, s.failSmoothing)

	var (
		wg      sync.WaitGroup
		allowed atomic.Int64
		errs    atomic.Int64
	)

	for range hits {
		wg.Go(func() {
			_, blocked, err := rl.DoWithoutSpikeArrest(s.ctx(), s.key, limit, 10, limit)
			if err != nil {
				errs.Add(1)
				return
			}
			if !blocked {
				allowed.Add(1)
			}
		})
	}
	wg.Wait()

	s.Zero(errs.Load())
	s.Equal(int64(limit), allowed.Load())
	s.Equal(int64(limit), s.zcard())
}

func (s *SlidingLogSuite) TestWithoutSpikeArrestScriptErrorBlocks() {
	s.Require().NoError(s.db.Set(s.ctx(), s.key, "not a sorted set", 0).Err())

	rl := NewSlidingLogRedis(s.db, s.failSmoothing)

	res, blocked, err := rl.DoWithoutSpikeArrest(s.ctx(), s.key, 3, 10, 3)
	s.Error(err)
	s.True(blocked)
	s.Equal(NewEmptyStats(), res)
}

// TestDoIgnoresRecordedField checks that Do still leaves the decision to the smoothing function.
func (s *SlidingLogSuite) TestDoIgnoresRecordedField() {
	rl := NewSlidingLogRedis(s.db, allowAll)

	for range 5 {
		_, blocked, err := rl.Do(s.ctx(), s.key, 2, 10)
		s.Require().NoError(err)
		s.False(blocked)
	}

	s.Equal(int64(5), s.zcard())
}

func (s *SlidingLogSuite) TestParseSlidingLogAddReplyRecorded() {
	base := []any{int64(3), int64(0), "1700000000000000000", "1700000000000005000", int64(0)}
	with := func(v any) []any {
		return append(append([]any{}, base...), v)
	}

	s.Run("5 fields: recorded", func() {
		reply, err := parseSlidingLogAddReply(base)
		s.Require().NoError(err)
		s.False(reply.notRecorded)
	})

	s.Run("recorded", func() {
		reply, err := parseSlidingLogAddReply(with(int64(1)))
		s.Require().NoError(err)
		s.Equal(slidingLogAddReply{count: 3, remaining: 0, earliestNano: 1700000000000000000, nowNano: 1700000000000005000}, reply)
	})

	s.Run("not recorded", func() {
		reply, err := parseSlidingLogAddReply(with(int64(0)))
		s.Require().NoError(err)
		s.True(reply.notRecorded)
		s.Equal(int64(3), reply.count)
	})

	s.Run("wrong type", func() {
		reply, err := parseSlidingLogAddReply(with("0"))
		s.ErrorIs(err, ErrUnexpectedResponse)
		s.ErrorContains(err, "field 5")
		s.False(reply.notRecorded, "an unreadable field must not report a blocked hit")
	})

	for _, n := range []int{4, 7} {
		s.Run(strconv.Itoa(n)+" fields", func() {
			res := with(int64(1))
			for len(res) < n {
				res = append(res, int64(0))
			}

			_, err := parseSlidingLogAddReply(res[:n])
			s.ErrorIs(err, ErrUnexpectedResponse)
		})
	}
}

// TestDoLetThroughRecordsEveryHit covers the sentinel rate limiter: hits it let
// through reached the upstream, so they are recorded even over the limit.
func (s *SlidingLogSuite) TestDoLetThroughRecordsEveryHit() {
	rl := NewSlidingLogRedis(s.db, s.failSmoothing)

	res, full, err := rl.DoLetThrough(s.ctx(), s.key, 3, 10, 3)
	s.Require().NoError(err)
	s.False(full)
	s.Equal(Stats{Count: 0, Limit: 3, Remaining: 2, Reset: 0}, res)

	res, full, err = rl.DoLetThrough(s.ctx(), s.key, 3, 10, 3)
	s.Require().NoError(err)
	s.False(full)
	s.Equal(1, res.Remaining)

	// this hit fills the window: later hits must be blocked until the oldest leaves
	res, full, err = rl.DoLetThrough(s.ctx(), s.key, 3, 10, 3)
	s.Require().NoError(err)
	s.True(full)
	s.Equal(2, res.Count)
	s.Equal(0, res.Remaining)
	s.InDelta(10, res.Reset.Seconds(), .1)

	// over the limit, as when hits pass the sentinel at once: still recorded
	for i := range 3 {
		res, full, err = rl.DoLetThrough(s.ctx(), s.key, 3, 10, 3)
		s.Require().NoError(err)
		s.True(full)
		s.Equal(3+i, res.Count)
	}

	s.Equal(int64(6), s.zcard())
}

// TestDoLetThroughReset checks that the reset is when the window holds fewer
// than limit hits again, counting the hit being recorded.
func (s *SlidingLogSuite) TestDoLetThroughReset() {
	now := s.redisNow()
	s.seed(now.Add(-8*time.Second), now.Add(-5*time.Second))

	rl := NewSlidingLogRedis(s.db, s.failSmoothing)

	res, full, err := rl.DoLetThrough(s.ctx(), s.key, 3, 10, 3)
	s.Require().NoError(err)
	s.True(full)
	s.InDelta(2, res.Reset.Seconds(), .1, "the -8s entry leaves first")
	s.Equal(int64(3), s.zcard())
}

// TestDoLetThroughResetBelowLimit is TestDoLetThroughReset with a limit below
// the configured one, as with smoothing.
func (s *SlidingLogSuite) TestDoLetThroughResetBelowLimit() {
	now := s.redisNow()
	s.seed(now.Add(-8*time.Second), now.Add(-5*time.Second))

	rl := NewSlidingLogRedis(s.db, s.failSmoothing)

	// full at 2: fewer than 2 hits once the -5s entry leaves
	res, full, err := rl.DoLetThrough(s.ctx(), s.key, 5, 10, 2)
	s.Require().NoError(err)
	s.True(full)
	s.Equal(0, res.Remaining)
	s.Equal(5, res.Limit)
	s.InDelta(5, res.Reset.Seconds(), .1)
	s.Equal(int64(3), s.zcard())
}

func (s *SlidingLogSuite) TestDoLetThroughBelowLimitAndZero() {
	rl := NewSlidingLogRedis(s.db, s.failSmoothing)

	res, full, err := rl.DoLetThrough(s.ctx(), s.key, 5, 10, 3)
	s.Require().NoError(err)
	s.False(full)
	s.Equal(4, res.Remaining, "remaining is against the configured limit")

	// a limit of 0 blocks every later hit for a whole period, and still records
	res, full, err = rl.DoLetThrough(s.ctx(), s.key, 5, 10, 0)
	s.Require().NoError(err)
	s.True(full)
	s.InDelta(10, res.Reset.Seconds(), .1)
	s.Equal(int64(2), s.zcard())

	ttl, err := s.db.TTL(s.ctx(), s.key).Result()
	s.Require().NoError(err)
	s.InDelta(float64(10), ttl.Seconds(), .1)
}

func (s *SlidingLogSuite) TestDoLetThroughScriptErrorBlocks() {
	s.Require().NoError(s.db.Set(s.ctx(), s.key, "not a sorted set", 0).Err())

	rl := NewSlidingLogRedis(s.db, s.failSmoothing)

	res, full, err := rl.DoLetThrough(s.ctx(), s.key, 3, 10, 3)
	s.Error(err)
	s.True(full)
	s.Equal(NewEmptyStats(), res)
}

func BenchmarkSlidingLogWithoutSpikeArrest(b *testing.B) {
	ctx := b.Context()
	db := connectRedis(b)

	b.Run("allowed", func(b *testing.B) {
		rl := NewSlidingLogRedis(db, allowAll)
		key := newKey(b, db)

		for i := 0; i < b.N; i++ {
			_, blocked, err := rl.DoWithoutSpikeArrest(ctx, key, int64(b.N)+1, 60, int64(b.N)+1)
			if err != nil || blocked {
				b.Fatal(err, blocked)
			}
		}
	})

	// a retry storm: every hit is blocked and not written
	b.Run("blocked", func(b *testing.B) {
		rl := NewSlidingLogRedis(db, allowAll)
		key := newKey(b, db)

		_, _, err := rl.DoWithoutSpikeArrest(ctx, key, 1, 60, 1)
		if err != nil {
			b.Fatal(err)
		}

		for i := 0; i < b.N; i++ {
			_, blocked, err := rl.DoWithoutSpikeArrest(ctx, key, 1, 60, 1)
			if err != nil || !blocked {
				b.Fatal(err, blocked)
			}
		}
	})
}
