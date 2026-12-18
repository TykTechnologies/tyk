package gateway

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/TykTechnologies/drl"

	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/internal/httputil"
	"github.com/TykTechnologies/tyk/internal/memorycache"
	"github.com/TykTechnologies/tyk/internal/model"
	"github.com/TykTechnologies/tyk/internal/rate"
	"github.com/TykTechnologies/tyk/internal/rate/limiter"
	"github.com/TykTechnologies/tyk/internal/redis"
	"github.com/TykTechnologies/tyk/regexp"
	"github.com/TykTechnologies/tyk/storage"
	"github.com/TykTechnologies/tyk/user"
)

type PublicSession struct {
	Quota struct {
		QuotaMax       int64 `json:"quota_max"`
		QuotaRemaining int64 `json:"quota_remaining"`
		QuotaRenews    int64 `json:"quota_renews"`
	} `json:"quota"`
	RateLimit struct {
		Rate float64 `json:"requests"`
		Per  float64 `json:"per_unit"`
	} `json:"rate_limit"`
}

const (
	// QuotaKeyPrefix serves as a standard prefix for generating quota keys.
	QuotaKeyPrefix = "quota-"

	// RateLimitKeyPrefix serves as a standard prefix for generating rate limiter keys.
	RateLimitKeyPrefix = rate.LimiterKeyPrefix

	// SentinelRateLimitKeyPostfix is appended to the rate limiting key to combine into a sentinel key.
	SentinelRateLimitKeyPostfix = ".BLOCKED"
)

// SessionLimiter is the rate limiter for the API, use ForwardMessage() to
// check if a message should pass through or not
type SessionLimiter struct {
	ctx            context.Context
	drlManager     *drl.DRL
	config         *config.Config
	bucketStore    model.BucketStorage
	limiterStorage redis.UniversalClient
	smoothing      *rate.Smoothing
}

// NewSessionLimiter initializes the session limiter.
//
// The session limiter initializes the storage required for rate limiters.
// It supports two storage types: `redis` and `local`. If redis storage is
// configured, then redis will be used. If local storage is configured, then
// in-memory counters will be used. If no storage is configured, it falls
// back onto the default gateway storage configuration.
func NewSessionLimiter(
	ctx context.Context,
	conf *config.Config,
	drlManager *drl.DRL,
	externalServicesConfig *config.ExternalServiceConfig,
) SessionLimiter {

	sessionLimiter := SessionLimiter{
		ctx:         ctx,
		drlManager:  drlManager,
		config:      conf,
		bucketStore: memorycache.New(ctx),
	}

	log.Infof("[RATELIMIT] %s", conf.RateLimit.String())

	storageConf := conf.GetRateLimiterStorage()

	switch storageConf.Type {
	case "redis":
		limiterStorage, err := rate.NewStorage(storageConf, externalServicesConfig)
		if err != nil {
			// A misconfigured IAM credentials provider is an unrecoverable
			// startup error: without storage the redis rate limiter would nil
			// panic at request time, so fail loudly here instead.
			log.WithError(err).Fatal("[RATELIMIT] failed to initialise rate limiter redis storage")
		}
		sessionLimiter.limiterStorage = limiterStorage
	}

	sessionLimiter.smoothing = rate.NewSmoothing(sessionLimiter.limiterStorage)

	return sessionLimiter
}

func (l *SessionLimiter) Context() context.Context {
	return l.ctx
}

// sentinelDecision is what limitSentinel decided on a hit before the sliding log runs.
type sentinelDecision int

const (
	// sentinelUndecided leaves the decision to the sliding log.
	sentinelUndecided sentinelDecision = iota
	// sentinelLetThrough means the sentinel key was not set: the hit reached the upstream.
	sentinelLetThrough
	// sentinelBlocked means the sentinel key was set: the hit was blocked.
	sentinelBlocked
)

func (l *SessionLimiter) limitRedis(r *http.Request, session *user.SessionState, rateLimiterKey string, apiLimit *user.APILimit, dryRun bool) (rate.Stats, bool) {
	return l.slidingLog(r, session, rateLimiterKey, apiLimit, dryRun, sentinelUndecided)
}

// slidingLog runs the Redis sliding log for a hit and sets the sentinel key when
// later hits must be blocked. With spike arrest on, decision is ignored: every
// hit is recorded and the sliding log decides, as it always has.
func (l *SessionLimiter) slidingLog(
	r *http.Request,
	session *user.SessionState,
	rateLimiterKey string,
	apiLimit *user.APILimit,
	dryRun bool,
	decision sentinelDecision,
) (rate.Stats, bool) {
	ctx := l.Context()
	rateLimiterSentinelKey := rateLimiterKey + SentinelRateLimitKeyPostfix

	var per, cost float64

	if apiLimit != nil { // respect limit on API level
		per = apiLimit.Per
		cost = apiLimit.Rate
	}

	smoothingFn := func(_ context.Context, key string, currentRate, maxAllowedRate int64) bool {
		allowedRate := maxAllowedRate

		// Smoothing of the defined rate limits
		if smoothingConf := l.smoothingConf(session, apiLimit); smoothingConf != nil {
			// Do rate limit smoothing
			allowance, err := l.smoothing.Do(r, smoothingConf, key, currentRate, maxAllowedRate)

			// If smoothing change returned any error, log it.
			if err != nil {
				log.Warn(err)
			}

			// Use provided allowance
			if allowance != nil {
				allowedRate = allowance.Get()
			}
		}

		return currentRate > allowedRate-l.rateLimitSubtractor()
	}

	ratelimit := rate.NewSlidingLogRedis(l.limiterStorage, smoothingFn, rate.WithLogger(log))

	var (
		stats       rate.Stats
		shouldBlock bool
		setSentinel bool
		err         error
	)

	if l.config.DisableRateLimitSpikeArrest {
		stats, shouldBlock, setSentinel, err = l.limitRedisWithoutSpikeArrest(r, session, ratelimit, rateLimiterKey, apiLimit, int64(cost), int64(per), decision)
	} else {
		stats, shouldBlock, err = ratelimit.Do(ctx, rateLimiterKey, int64(cost), int64(per))
		setSentinel = shouldBlock
	}

	if setSentinel && !dryRun && l.sentinelEnabled() {
		l.limiterStorage.SetNX(ctx, rateLimiterSentinelKey, "1", l.sentinelTTL(stats, per))
	}

	if err != nil {
		log.WithError(err).Error("error writing sliding log")
	}

	return stats, shouldBlock
}

// limitRedisWithoutSpikeArrest runs the sliding log with spike arrest off (see
// config.RateLimit.DisableRateLimitSpikeArrest): only hits that are let through
// are recorded. It returns whether the hit is blocked, and whether the sentinel
// key must be set because later hits must be blocked.
//
// Who decides on the hit depends on decision:
//   - sentinelUndecided: the sliding log script, against the same limit the
//     smoothing function in limitRedis applies. Used by the Redis Rate Limiter
//     and the DRL fallbacks, which call limitRedis on the request path.
//   - sentinelLetThrough, sentinelBlocked: the Sentinel Rate Limiter, which has
//     already answered the request. The sliding log must follow: a hit let
//     through is recorded whatever the window count, as it reached the upstream,
//     and the sentinel key is set once the window holds the allowed rate, which
//     is when the smoothing function would block the next hit. A blocked hit is
//     never recorded and never sets the sentinel key.
func (l *SessionLimiter) limitRedisWithoutSpikeArrest(
	r *http.Request,
	session *user.SessionState,
	ratelimit *rate.SlidingLog,
	rateLimiterKey string,
	apiLimit *user.APILimit,
	maxAllowed, per int64,
	decision sentinelDecision,
) (stats rate.Stats, shouldBlock, setSentinel bool, err error) {
	ctx := l.Context()
	smoothingConf := l.smoothingConf(session, apiLimit)

	switch decision {
	case sentinelBlocked:
		// A window count of 0 blocks: the script records nothing and only reads the window,
		// which smoothing still needs.
		stats, shouldBlock, err = ratelimit.DoWithoutSpikeArrest(ctx, rateLimiterKey, maxAllowed, per, 0)

	case sentinelLetThrough:
		limit := min(l.allowedRate(ctx, smoothingConf, rateLimiterKey, maxAllowed), maxAllowed)
		stats, setSentinel, err = ratelimit.DoLetThrough(ctx, rateLimiterKey, maxAllowed, per, limit)

	default:
		// The smoothing function blocks when count > allowedRate - subtractor,
		// so hits are blocked from this window count on.
		blockAt := l.allowedRate(ctx, smoothingConf, rateLimiterKey, maxAllowed) - l.rateLimitSubtractor() + 1
		stats, shouldBlock, err = ratelimit.DoWithoutSpikeArrest(ctx, rateLimiterKey, maxAllowed, per, blockAt)
		setSentinel = shouldBlock
	}

	// Keep the allowance moving with the window count, as the smoothing function does.
	if err == nil && smoothingConf != nil {
		if _, err := l.smoothing.Do(r, smoothingConf, rateLimiterKey, int64(stats.Count), maxAllowed); err != nil {
			log.Warn(err)
		}
	}

	return stats, shouldBlock, setSentinel, err
}

// allowedRate returns the rate in effect for the sliding log: the smoothing
// allowance if smoothing is on, maxAllowed otherwise. The script needs it
// before it runs, so it is read without changing it.
func (l *SessionLimiter) allowedRate(ctx context.Context, smoothingConf *apidef.RateLimitSmoothing, rateLimiterKey string, maxAllowed int64) int64 {
	if smoothingConf == nil {
		return maxAllowed
	}

	allowance, err := l.smoothing.Current(ctx, smoothingConf, rateLimiterKey)
	if err != nil {
		log.Warn(err)
	}

	if allowance == nil {
		return maxAllowed
	}

	return allowance.Get()
}

// smoothingConf returns the rate limit smoothing settings in effect, or nil if
// smoothing is off. Settings on the API limit win over the session's.
func (l *SessionLimiter) smoothingConf(session *user.SessionState, apiLimit *user.APILimit) *apidef.RateLimitSmoothing {
	if !l.config.EnableRateLimitSmoothing {
		return nil
	}

	smoothingConf := session.Smoothing
	if apiLimit != nil && apiLimit.Smoothing.Valid() {
		smoothingConf = apiLimit.Smoothing
	}

	if !smoothingConf.Valid() {
		return nil
	}

	return smoothingConf
}

// rateLimitSubtractor is how far below the allowed rate the sliding log
// window count starts to block.
func (l *SessionLimiter) rateLimitSubtractor() int64 {
	// Subtract by 1 because of the delayed add in the window
	var subtractor int64 = 1
	if l.sentinelEnabled() {
		// and another subtraction because of the preemptive limit
		subtractor = 2
	}

	return subtractor
}

// sentinelEnabled returns true if a blocked sliding log hit sets the sentinel key.
func (l *SessionLimiter) sentinelEnabled() bool {
	return l.config.EnableSentinelRateLimiter || l.config.DRLEnableSentinelRateLimiter
}

// sentinelTTL returns how long the sentinel key blocks requests after a blocked hit.
// With spike arrest on that's a whole period. With it off, the block lasts until
// the sliding log lets hits through again; a whole period if that is unknown.
func (l *SessionLimiter) sentinelTTL(stats rate.Stats, per float64) time.Duration {
	period := time.Second * time.Duration(per)

	if !l.config.DisableRateLimitSpikeArrest || stats.Reset <= 0 {
		return period
	}

	// Redis expiry has millisecond resolution: round up, so a block never becomes 0 ms.
	return min((stats.Reset + time.Millisecond - 1).Truncate(time.Millisecond), period)
}

func (l *SessionLimiter) limitSentinel(
	r *http.Request,
	session *user.SessionState,
	rateLimiterKey string,
	apiLimit *user.APILimit,
	dryRun bool,
) (expires time.Duration, blocked bool) {

	defer func() {
		// The sliding log runs after the request is answered. Tell it the answer:
		// with spike arrest off it records only the hits let through here.
		decision := sentinelLetThrough
		if blocked {
			decision = sentinelBlocked
		}

		go l.slidingLog(r, session, rateLimiterKey, apiLimit, dryRun, decision)
	}()

	// TTL rounds to the nearest second, so a sentinel with less than half a second
	// left reads as expired and lets every hit through. With spike arrest off the
	// sentinel lasts until the window slides, often under a second, so read it in
	// milliseconds. With spike arrest on, TTL is kept as it was.
	ttl := l.limiterStorage.TTL
	if l.config.DisableRateLimitSpikeArrest {
		ttl = l.limiterStorage.PTTL
	}

	expires, err := ttl(l.Context(), rateLimiterKey+SentinelRateLimitKeyPostfix).Result()

	if err != nil {
		return 0, false
	}

	if expires < 0 {
		expires = 0
	}

	return expires, expires > 0
}

func (l *SessionLimiter) limitDRL(bucketKey string, apiLimit *user.APILimit, dryRun bool) (model.BucketState, bool) {
	currRate := apiLimit.Rate
	per := apiLimit.Per

	tokenValue := uint(l.drlManager.CurrentTokenValue())

	// DRL will always overflow with more servers on low rates
	cost := uint(currRate * float64(l.drlManager.RequestTokenValue))
	if cost < tokenValue {
		cost = tokenValue
	}

	userBucket, err := l.bucketStore.Create(bucketKey, cost, time.Duration(per)*time.Second)
	if err != nil {
		log.Error("Failed to create bucket!")
		return model.BucketState{}, true
	}

	if dryRun {
		state := userBucket.State()
		return state, state.Remaining < tokenValue && time.Now().Before(state.Reset)
	}

	state, errF := userBucket.Add(tokenValue)
	return state, errF != nil
}

func (l *SessionLimiter) RateLimitInfo(r *http.Request, api *APISpec, endpoints user.Endpoints) (*user.EndpointRateLimitInfo, bool) {
	// Hook per-api settings here (m.Spec...)
	isPrefixMatch := l.config.HttpServerOptions.EnablePathPrefixMatching
	isSuffixMatch := l.config.HttpServerOptions.EnablePathSuffixMatching

	urlPaths := []string{
		api.stripListenPathFor(r, r.URL.Path),
		r.URL.Path,
	}
	if isOwnMCPJSONRPCVirtualEndpointHop(api, r) {
		// Virtual endpoint paths do not contain the public listen path. For
		// example, stripping /mcp from /mcp-tool:name would corrupt the match.
		// A request another API looped into api, carrying that API's routing
		// state, arrives on api's listen path and is matched like any other.
		urlPaths = []string{r.URL.Path}
	}

	for _, endpoint := range endpoints {
		if !endpoint.Methods.Contains(r.Method) {
			continue
		}

		pattern := httputil.PreparePathRegexp(endpoint.Path, isPrefixMatch, isSuffixMatch)

		asRegex, err := regexp.Compile(pattern)
		if err != nil {
			log.WithError(err).Error("endpoint rate limit: error compiling regex")
			continue
		}

		for _, urlPath := range urlPaths {
			match := asRegex.MatchString(urlPath)
			if !match {
				break
			}

			for _, endpointMethod := range endpoint.Methods {
				if !strings.EqualFold(endpointMethod.Name, r.Method) {
					continue
				}

				return &user.EndpointRateLimitInfo{
					KeySuffix: storage.HashStr(fmt.Sprintf("%s:%s", endpointMethod.Name, endpoint.Path)),
					Rate:      endpointMethod.Limit.Rate,
					Per:       endpointMethod.Limit.Per,
				}, true
			}
		}
	}
	return nil, false

}

// ForwardMessage will enforce rate limiting, returning a non-zero
// sessionFailReason if session limits have been exceeded.
// Key values to manage rate are Rate and Per, e.g. Rate of 10 messages
// Per 10 seconds
func (l *SessionLimiter) ForwardMessage(
	r *http.Request,
	session *user.SessionState,
	rateLimitKey string,
	quotaKey string,
	enableRL, enableQ bool,
	api *APISpec,
	dryRun bool,
	headerSender rate.HeaderSender,
) sessionFailReason {
	// check for limit on API level (set to session by ApplyPolicies)
	accessDef, allowanceScope, err := GetAccessDefinitionByAPIIDOrSession(session, api)
	if err != nil {
		log.WithField("apiID", api.APIID).Debugf("[RATE] %s", err.Error())
		return sessionFailRateLimit
	}

	var (
		apiLimit            = accessDef.Limit.Clone()
		endpointRLKeySuffix = ""
	)

	endpointRLInfo, doEndpointRL := l.RateLimitInfo(r, api, accessDef.Endpoints)
	if doEndpointRL {
		apiLimit.Rate = endpointRLInfo.Rate
		apiLimit.Per = endpointRLInfo.Per
		endpointRLKeySuffix = endpointRLInfo.KeySuffix
	}

	if rl := l.newRateLimitChecker(r, session, rateLimitKey, quotaKey, enableRL, dryRun, apiLimit, endpointRLKeySuffix, allowanceScope); rl != nil {
		stats, shouldBlock, err := rl.Check()

		if err != nil {
			log.WithField("apiID", api.APIID).WithError(err).Error("[RATE] failed run rate limit checker")
			return sessionFailInternalServerError
		}

		// Inject rate limit headers early in the request lifecycle so they are present
		// even if the request is subsequently blocked (429).
		// Quota headers are injected later in the chain (e.g., HandleResponse)
		// to preserve backward compatibility.
		if headerSender != nil {
			headerSender.SendRateLimits(stats)
		}

		l.extendContextWithLimits(r, stats, api.EnableContextVars)

		if shouldBlock {
			return sessionFailRateLimit
		}
	}

	// If rate is -1 or 0, it means unlimited and no need for rate limiting.
	if enableQ {
		if l.config.LegacyEnableAllowanceCountdown {
			session.Allowance = session.Allowance - 1
		}

		if l.RedisQuotaExceeded(r, session, quotaKey, allowanceScope, apiLimit, l.config.HashKeys, api.EnableContextVars) {
			return sessionFailQuota
		}
	}

	return sessionFailNone
}

func (l *SessionLimiter) newRateLimitChecker(
	r *http.Request,
	session *user.SessionState,
	rateLimitKey string,
	quotaKey string,
	enableRL bool,
	dryRun bool,
	apiLimit *user.APILimit,
	endpointRLKeySuffix string,
	allowanceScope string,
) rate.Checker {

	if !enableRL || apiLimit.Rate <= 0 {
		return nil
	}

	// If quotaKey is not set then the default ratelimit keys should be used.
	useCustomKey := quotaKey != ""

	// If rate is -1 or 0, it means unlimited and no need for rate limiting.
	log.Debug("[RATELIMIT] Inbound raw key is: ", rateLimitKey)

	// This limiter key should be used consistently here out.
	limiterKey := rate.LimiterKey(session, allowanceScope, rateLimitKey, useCustomKey)

	if endpointRLKeySuffix != "" {
		log.Debugf("[RATELIMIT] applying endpoint rate limit key suffix: %s: %s", limiterKey, endpointRLKeySuffix)
		limiterKey = rate.Prefix(limiterKey, endpointRLKeySuffix)
	}

	log.Debug("[RATELIMIT] Rate limiter key is: ", limiterKey)
	limiterFn := rate.Limiter(l.config, l.limiterStorage)

	switch {
	case limiterFn != nil:

		return rate.AnonChecker(func() (rate.Stats, bool, error) {
			waitTime, err := limiterFn(r.Context(), limiterKey, apiLimit.Rate, apiLimit.Per)

			switch {
			case errors.Is(err, rate.ErrLimitExhausted):
				return rate.Stats{
					Limit:     int(apiLimit.Rate),
					Reset:     waitTime,
					Remaining: -1,
				}, true, nil

			case err != nil:
				return rate.NewEmptyStats(), true, err

			default:

				return rate.Stats{
					Limit:     int(apiLimit.Rate),
					Reset:     waitTime,
					Remaining: -1,
				}, waitTime > 0, nil
			}
		})

	case l.config.EnableSentinelRateLimiter:
		ttl, shouldBlock := l.limitSentinel(r, session, limiterKey, apiLimit, dryRun)
		return newAnonTtlChecker(apiLimit.Rate, ttl, shouldBlock)
	case l.config.EnableRedisRollingLimiter:
		return newStaticTtlChecker(l.limitRedis(r, session, limiterKey, apiLimit, dryRun))
	default:
		var n float64
		if l.drlManager.Servers != nil {
			n = float64(l.drlManager.Servers.Count())
		}
		cost := apiLimit.Rate / apiLimit.Per
		c := l.config.DRLThreshold
		if c == 0 {
			// defaults to 5
			c = 5
		}

		if n <= 1 || n*c < cost {
			// If we have 1 server, there is no need to strain redis at all the leaky
			// bucket algorithm will suffice.

			bucketKey := limiterKey + ":" + session.LastUpdated
			if useCustomKey {
				bucketKey = limiterKey
			}

			state, shouldBlock := l.limitDRL(bucketKey, apiLimit, dryRun)
			tokenValue := uint(l.drlManager.CurrentTokenValue())

			return newBucketStateChecker(apiLimit.Rate, state, shouldBlock, tokenValue)
		} else {
			// sliding window
			return newStaticTtlChecker(l.limitRedis(r, session, limiterKey, apiLimit, dryRun))
		}
	}
}

// RedisQuotaExceeded returns true if the request should be blocked as over quota.
func (l *SessionLimiter) RedisQuotaExceeded(
	r *http.Request,
	session *user.SessionState,
	quotaKey, scope string,
	limit *user.APILimit,
	hashKeys bool,
	enableCtxVars bool,
) bool {

	logger := log.WithFields(logrus.Fields{
		"quotaMax":         limit.QuotaMax,
		"quotaRenewalRate": limit.QuotaRenewalRate,
	})

	if limit.QuotaMax <= 0 {
		return false
	}

	// don't use the requests cancellation context
	ctx := context.Background()

	quotaScope := ""
	if scope != "" {
		quotaScope = scope + "-"
	}

	key := session.KeyID
	if hashKeys {
		key = storage.HashStr(session.KeyID)
	}
	if quotaKey != "" {
		key = quotaKey
	}

	now := time.Now()

	// rawKey is the redis key for quota
	rawKey := QuotaKeyPrefix + quotaScope + key

	var quotaRenewalRate time.Duration
	if limit.QuotaRenewalRate > 0 {
		quotaRenewalRate = time.Second * time.Duration(limit.QuotaRenewalRate)
	}

	conn := l.limiterStorage

	var expired, exists bool
	var expiredAt time.Time

	dur, err := conn.PTTL(ctx, rawKey).Result()
	if err != nil && !errors.Is(err, redis.Nil) {
		logger.WithError(err).Error("error getting key TTL, blocking")
		return true
	}

	// The command returns -2 if the key does not exist.
	// The command returns -1 if the key exists but has no associated expire.
	expired = dur < 0
	exists = dur != -2

	expiredAt = now.Add(dur)

	logger = logger.WithFields(logrus.Fields{
		"exists":  exists,
		"expired": expired,
		"rawKey":  rawKey,
	})

	increment := func() bool {
		var res *redis.IntCmd
		// todo: change to lua script, it does not works like author suppose
		_, err := conn.Pipelined(ctx, func(pipe redis.Pipeliner) error {
			res = pipe.Incr(ctx, rawKey)
			if res.Val() == 1 && quotaRenewalRate > 0 {
				pipe.Expire(ctx, rawKey, quotaRenewalRate)
			}
			return nil
		})
		if err != nil {
			logger.WithError(err).Error("error incrementing quota key")
			return true
		}

		quota := res.Val()
		blocked := quota-1 >= limit.QuotaMax
		remaining := limit.QuotaMax - quota
		if blocked {
			remaining = 0
		}

		logger = logger.WithField("quota", quota-1)
		logger = logger.WithField("blocked", blocked)
		logger = logger.WithField("remaining", remaining)
		logger.Debug("[QUOTA] Update quota key")

		l.updateSessionQuota(session, scope, remaining, expiredAt.Unix())
		l.extendContextWithQuota(r, int(limit.QuotaMax), int(remaining), int(expiredAt.Unix()), enableCtxVars)

		return blocked
	}

	// If exists and not expired, just increment it.
	if exists && !expired {
		return increment()
	}

	// if key is expired and can't renew, update the counter and
	// block traffic going forward.
	if limit.QuotaRenewalRate <= 0 {
		return increment()
	}

	// First, ensure a distributed lock
	locker := limiter.NewLimiter(conn).Locker(rawKey)

	// Lock the key
	if err := locker.Lock(ctx); err != nil {
		// Increment the key if lock fails
		return increment()
	}

	// Unlock the key when done
	defer func() {
		if err := locker.Unlock(ctx); err != nil {
			logger.WithError(err).Error("error unlocking quota key")
		}
	}()

	// locked: reset quota + increment
	conn.Set(ctx, rawKey, 0, quotaRenewalRate)
	expiredAt = now.Add(quotaRenewalRate)
	return increment()
}

func GetAccessDefinitionByAPIIDOrSession(session *user.SessionState, api *APISpec) (accessDef *user.AccessDefinition, allowanceScope string, err error) {
	accessDef = &user.AccessDefinition{}
	if len(session.AccessRights) > 0 {
		if rights, ok := session.AccessRights[api.APIID]; !ok {
			return nil, "", errors.New("unexpected apiID")
		} else {
			accessDef.Limit = rights.Limit
			accessDef.FieldAccessRights = rights.FieldAccessRights
			accessDef.RestrictedTypes = rights.RestrictedTypes
			accessDef.AllowedTypes = rights.AllowedTypes
			accessDef.DisableIntrospection = rights.DisableIntrospection
			accessDef.Endpoints = rights.Endpoints
			allowanceScope = rights.AllowanceScope
		}
	}
	if accessDef.Limit.IsEmpty() {
		accessDef.Limit = session.APILimit()
	}

	return accessDef, allowanceScope, nil
}

// updateSessionQuota updates session attached access rights.
//
// When limits are defined, QuotaRemaining and QuotaRenews is updated for a matching
// access rights definition for an api, and the session root.
func (*SessionLimiter) updateSessionQuota(session *user.SessionState, scope string, remaining int64, renews int64) {
	if remaining < 0 {
		remaining = 0
	}

	for k, v := range session.AccessRights {
		if v.Limit.IsEmpty() {
			continue
		}

		if v.AllowanceScope == scope {
			v.Limit.QuotaRemaining = remaining
			v.Limit.QuotaRenews = renews
		}
		session.AccessRights[k] = v
	}

	if scope == "" {
		session.QuotaRemaining = remaining
		session.QuotaRenews = renews
	}

	session.Touch()
}

func (l *SessionLimiter) extendContextWithQuota(r *http.Request, quotaMax, remaining, reset int, enableCtxVars bool) {
	if !enableCtxVars {
		return
	}
	data := ctxGetOrCreateData(r)
	data[ctxDataKeyQuotaLimit] = quotaMax
	data[ctxDataKeyQuotaRemaining] = remaining
	data[ctxDataKeyQuotaReset] = reset
}

func (l *SessionLimiter) extendContextWithLimits(r *http.Request, stats rate.Stats, enableCtxVars bool) {
	if !enableCtxVars {
		return
	}
	data := ctxGetOrCreateData(r)

	data[ctxDataKeyRateLimitLimit] = stats.Limit
	data[ctxDataKeyRateLimitRemaining] = stats.Remaining

	resetTime := time.Now().Add(stats.Reset).Unix()
	data[ctxDataKeyRateLimitReset] = int(resetTime)
}

type sessionFailReason uint

const (
	sessionFailNone sessionFailReason = iota
	sessionFailRateLimit
	sessionFailQuota
	sessionFailInternalServerError
)

func (sfr sessionFailReason) String() string {
	switch sfr {
	case sessionFailNone:
		return "sessionFailNone"
	case sessionFailRateLimit:
		return "sessionFailRateLimit"
	case sessionFailQuota:
		return "sessionFailQuota"
	case sessionFailInternalServerError:
		return "sessionFailInternalServerError"
	default:
		return "invalid session fail reason"
	}
}

func newAnonTtlChecker(
	rateLimit float64,
	ttl time.Duration,
	shouldBlock bool,
) rate.AnonChecker {

	return func() (rate.Stats, bool, error) {
		return rate.Stats{
			Limit:     int(rateLimit),
			Reset:     ttl,
			Remaining: -1,
		}, shouldBlock, nil
	}
}

func newBucketStateChecker(
	rateLimit float64,
	state model.BucketState,
	shouldBlock bool,
	tokenValue uint,
) rate.AnonChecker {

	return func() (rate.Stats, bool, error) {
		remaining := int(state.Remaining)
		if tokenValue > 0 {
			remaining = int(state.Remaining) / int(tokenValue)
		}

		return rate.Stats{
			Limit:     int(rateLimit),
			Reset:     time.Until(state.Reset),
			Remaining: remaining,
		}, shouldBlock, nil
	}
}

func newStaticTtlChecker(
	stats rate.Stats,
	shouldBlock bool,
) rate.AnonChecker {

	return func() (rate.Stats, bool, error) {
		return stats, shouldBlock, nil
	}
}
