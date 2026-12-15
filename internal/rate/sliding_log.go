package rate

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/samber/lo"
	"github.com/sirupsen/logrus"

	"github.com/TykTechnologies/tyk/internal/rate/model"
	"github.com/TykTechnologies/tyk/internal/redis"
)

//go:embed scripts/*.lua
var fs embed.FS

func mustScript(path string) *redis.Script {
	return redis.NewScript(string(lo.Must(fs.ReadFile(path))))
}

var (
	slidingLogAdd = mustScript("scripts/sliding_log_add.lua")
)

// SlidingLog implements sliding log storage in redis.
type SlidingLog struct {
	conn   redis.UniversalClient
	logger logrus.FieldLogger

	// smoothingFn will evaluate the current rate and must return true if
	// the request should be blocked. It's required.
	smoothingFn SmoothingFn
}

// Option configures a SlidingLog.
type Option func(*SlidingLog)

// WithLogger sets the logger. By default nothing is logged.
func WithLogger(logger logrus.FieldLogger) Option {
	return func(r *SlidingLog) {
		r.logger = logger
	}
}

// ErrRedisClientProvider is returned if NewSlidingLog isn't passed a valid RedisClientProvider parameter.
var (
	ErrRedisClientProvider = errors.New("client doesn't implement RedisClientProvider")
	ErrUnexpectedResponse  = errors.New("unexpected response")
)

// NewSlidingLog creates a new SlidingLog instance with a storage.Handler. In case
// the storage is offline, it's expected to return nil and an error to handle.
func NewSlidingLog(client any, smoothingFn SmoothingFn, opts ...Option) (*SlidingLog, error) {
	cluster, ok := client.(model.RedisClientProvider)
	if !ok {
		return nil, ErrRedisClientProvider
	}

	conn, err := cluster.Client()
	if err != nil {
		return nil, err
	}

	return NewSlidingLogRedis(conn, smoothingFn, opts...), nil
}

// NewSlidingLogRedis creates a new SlidingLog instance with a redis.UniversalClient.
func NewSlidingLogRedis(conn redis.UniversalClient, smoothingFn SmoothingFn, opts ...Option) *SlidingLog {
	r := &SlidingLog{
		conn:        conn,
		logger:      defaultLogger,
		smoothingFn: smoothingFn,
	}

	for _, opt := range opts {
		opt(r)
	}

	return r
}

// Do returns the window stats, whether the request should be blocked, and an error.
// On error the request is blocked: no rate limit can be enforced without storage.
func (r *SlidingLog) Do(ctx context.Context, key string, maxAllowed, per int64) (Stats, bool, error) {
	stats, err := r.invokeSlidingLogAdd(ctx, key, maxAllowed, per)

	if err != nil {
		return NewEmptyStats(), true, err
	}

	return stats, r.smoothingFn(ctx, key, int64(stats.Count), maxAllowed), err
}

// DoWithoutSpikeArrest is Do with spike arrest off: a hit is recorded only if
// fewer than blockAt hits are in the window, and a hit that is not recorded is
// blocked. Blocked hits don't count towards the rate limit, so a client that
// keeps retrying doesn't move the reset time later, and it's let through again
// as soon as enough allowed hits have left the window.
//
// blockAt is the window count at which hits are blocked: maxAllowed for a plain
// rate limit, lower with smoothing or the sentinel's preemptive limit. The
// decision is taken in redis, atomically with the write, so the smoothing
// function is not called. On error the request is blocked.
func (r *SlidingLog) DoWithoutSpikeArrest(ctx context.Context, key string, maxAllowed, per, blockAt int64) (Stats, bool, error) {
	reply, err := r.run(ctx, key, maxAllowed, per, blockAt)
	if err != nil {
		return NewEmptyStats(), true, err
	}

	return r.statsFrom(reply, key, maxAllowed, per), reply.notRecorded, nil
}

// DoLetThrough records a hit that was already let through, by the sentinel
// rate limiter, with spike arrest off. The hit reached the upstream, so it is
// recorded whatever the window count. It returns true if the window holds limit
// hits or more with this one: later hits must then be blocked until Stats.Reset,
// when the window holds fewer than limit hits again.
//
// On error it returns true: no rate limit can be enforced without storage.
func (r *SlidingLog) DoLetThrough(ctx context.Context, key string, maxAllowed, per, limit int64) (Stats, bool, error) {
	reply, err := r.run(ctx, key, maxAllowed, per, limit, 1)
	if err != nil {
		return NewEmptyStats(), true, err
	}

	stats := r.statsFrom(reply, key, maxAllowed, per)

	return stats, stats.Remaining == 0, nil
}

// run runs sliding_log_add.lua and parses its reply.
func (r *SlidingLog) run(ctx context.Context, key string, args ...any) (slidingLogAddReply, error) {
	res, err := slidingLogAdd.Run(ctx, r.conn, []string{key}, args...).Slice()
	if err != nil {
		return slidingLogAddReply{}, err
	}

	return parseSlidingLogAddReply(res)
}

// invokeSlidingLogAdd records a hit and returns the window occupation before it.
// Time comes from the redis server, so gateways with skewed clocks agree on the window.
func (r *SlidingLog) invokeSlidingLogAdd(ctx context.Context, key string, maxAllowed, per int64) (Stats, error) {
	res, err := slidingLogAdd.Run(ctx, r.conn, []string{key}, maxAllowed, per).Slice()
	if err != nil {
		return NewEmptyStats(), err
	}

	return r.statsFromReply(res, key, maxAllowed, per)
}

// slidingLogAddReply is the result of sliding_log_add.lua.
type slidingLogAddReply struct {
	count        int64
	remaining    int64
	earliestNano int64
	nowNano      int64
	collisions   int64

	// notRecorded is set when spike arrest is off and the hit was blocked,
	// so it was not written to the log. A 5 field reply has it unset.
	notRecorded bool
}

func parseSlidingLogAddReply(res []any) (slidingLogAddReply, error) {
	if len(res) != 5 && len(res) != 6 {
		return slidingLogAddReply{}, fmt.Errorf("%w: %d fields", ErrUnexpectedResponse, len(res))
	}

	var reply slidingLogAddReply
	var errs [6]error

	reply.count, errs[0] = intField(res, 0)
	reply.remaining, errs[1] = intField(res, 1)
	reply.earliestNano, errs[2] = nanoField(res, 2)
	reply.nowNano, errs[3] = nanoField(res, 3)
	reply.collisions, errs[4] = intField(res, 4)

	if len(res) == 6 {
		var recorded int64
		recorded, errs[5] = intField(res, 5)
		reply.notRecorded = errs[5] == nil && recorded == 0
	}

	return reply, errors.Join(errs[:]...)
}

func intField(res []any, i int) (int64, error) {
	v, ok := res[i].(int64)
	if !ok {
		return 0, fmt.Errorf("%w: field %d is %T", ErrUnexpectedResponse, i, res[i])
	}

	return v, nil
}

func nanoField(res []any, i int) (int64, error) {
	str, ok := res[i].(string)
	if !ok {
		return 0, fmt.Errorf("%w: field %d is %T", ErrUnexpectedResponse, i, res[i])
	}

	v, err := strconv.ParseInt(str, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%w: field %d: %w", ErrUnexpectedResponse, i, err)
	}

	return v, nil
}

// statsFromReply turns the result of sliding_log_add.lua into Stats.
func (r *SlidingLog) statsFromReply(res []any, key string, maxAllowed, per int64) (Stats, error) {
	reply, err := parseSlidingLogAddReply(res)
	if err != nil {
		return NewEmptyStats(), err
	}

	return r.statsFrom(reply, key, maxAllowed, per), nil
}

// statsFrom turns a parsed reply of sliding_log_add.lua into Stats.
func (r *SlidingLog) statsFrom(reply slidingLogAddReply, key string, maxAllowed, per int64) Stats {
	if reply.collisions > 0 {
		r.logger.
			WithField("key", key).
			WithField("collisions", reply.collisions).
			Debug("sliding log: hits in the same microsecond")
	}

	var reset time.Duration
	if reply.remaining == 0 {
		reset = time.Duration(reply.earliestNano + per*int64(time.Second) - reply.nowNano)
	}

	if reset < 0 {
		reset = 0
	}

	return Stats{
		Count:     int(reply.count),
		Remaining: int(reply.remaining),
		Limit:     int(maxAllowed),
		Reset:     reset,
	}
}

// defaultLogger is shared by every SlidingLog built without WithLogger;
// NewSlidingLogRedis runs per request, so it must not allocate a logger.
var defaultLogger = discardLogger()

func discardLogger() logrus.FieldLogger {
	logger := logrus.New()
	logger.SetOutput(io.Discard)
	return logger
}
