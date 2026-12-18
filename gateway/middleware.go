package gateway

import (
	"bytes"
	"crypto/md5"
	"errors"
	"fmt"
	"io"
	"io/ioutil"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/gocraft/health"
	"github.com/justinas/alice"
	"github.com/paulbellamy/ratecounter"
	"github.com/sirupsen/logrus"
	"golang.org/x/sync/singleflight"

	"github.com/TykTechnologies/tyk-pump/analytics"
	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/ctx"
	"github.com/TykTechnologies/tyk/header"
	"github.com/TykTechnologies/tyk/internal/cache"
	"github.com/TykTechnologies/tyk/internal/event"
	"github.com/TykTechnologies/tyk/internal/httpctx"
	"github.com/TykTechnologies/tyk/internal/httputil/accesslog"
	"github.com/TykTechnologies/tyk/internal/middleware"
	"github.com/TykTechnologies/tyk/internal/otel"
	"github.com/TykTechnologies/tyk/internal/otel/apimetrics"
	"github.com/TykTechnologies/tyk/internal/policy"
	"github.com/TykTechnologies/tyk/internal/service/newrelic"
	"github.com/TykTechnologies/tyk/pkg/errpack"
	"github.com/TykTechnologies/tyk/request"
	"github.com/TykTechnologies/tyk/rpc"
	"github.com/TykTechnologies/tyk/storage"
	"github.com/TykTechnologies/tyk/trace"
	"github.com/TykTechnologies/tyk/user"
)

const (
	DEFAULT_ORG_SESSION_EXPIRATION = int64(604800)
)

var (
	GlobalRate            = ratecounter.NewRateCounter(1 * time.Second)
	orgSessionExpiryCache singleflight.Group
)

type TykMiddleware interface {
	Base() *BaseMiddleware
	GetSpec() *APISpec

	Init()
	Logger() *logrus.Entry
	Config() (interface{}, error)
	ProcessRequest(w http.ResponseWriter, r *http.Request, conf interface{}) (error, int) // Handles request
	EnabledForSpec() bool
	Name() string

	Unload()
}

type TraceMiddleware struct {
	TykMiddleware
}

func (tr TraceMiddleware) ProcessRequest(w http.ResponseWriter, r *http.Request, conf interface{}) (error, int) {
	if trace.IsEnabled() {
		span, ctx := trace.Span(r.Context(),
			tr.Name(),
		)
		defer span.Finish()
		setContext(r, ctx)
		return tr.TykMiddleware.ProcessRequest(w, r, conf)
	}

	if baseMw := tr.Base(); baseMw != nil {
		cfg := baseMw.Gw.GetConfig()
		if cfg.OpenTelemetry.TracesEnabled() {
			otel.AddTraceID(r.Context(), w)

			span := otel.SpanFromContext(r.Context())
			err, i := tr.TykMiddleware.ProcessRequest(w, r, conf)
			if err != nil && span != nil {
				span.SetStatus(otel.SPAN_STATUS_ERROR, err.Error())
			}

			attrs := ctxGetSpanAttributes(r, tr.TykMiddleware.Name())
			if len(attrs) > 0 {
				span.SetAttributes(attrs...)
			}

			return err, i
		}
	}

	return tr.TykMiddleware.ProcessRequest(w, r, conf)
}

func (gw *Gateway) createDynamicMiddleware(name string, isPre, useSession bool, baseMid *BaseMiddleware) func(http.Handler) http.Handler {
	dMiddleware := &DynamicMiddleware{
		BaseMiddleware:      baseMid, // already a Copy from api_loader.
		MiddlewareClassName: name,
		Pre:                 isPre,
		UseSession:          useSession,
	}

	return gw.createMiddleware(dMiddleware)
}

// Generic middleware caller to make extension easier
func (gw *Gateway) createMiddleware(actualMW TykMiddleware) func(http.Handler) http.Handler {
	mw := &TraceMiddleware{
		TykMiddleware: actualMW,
	}
	// construct a new instance
	mw.Init()
	mw.Base().SetName(mw.Name())
	mw.Logger().Debug("Init")

	spec := mw.GetSpec()
	spec.AddUnloadHook(actualMW.Unload)

	// Pull the configuration
	mwConf, err := mw.Config()
	if err != nil {
		mw.Logger().Fatal("[Middleware] Configuration load failed")
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Create span early if OpenTelemetry is enabled
			if baseMw := mw.Base(); baseMw != nil {
				cfg := baseMw.Gw.GetConfig()
				if cfg.OpenTelemetry.TracesEnabled() && baseMw.Spec.DetailedTracing {
					ctx, span := baseMw.Gw.TracerProvider.Tracer().Start(r.Context(), mw.Name())
					setContext(r, ctx)
					defer func() {
						attrs := ctxGetSpanAttributes(r, mw.Name())
						if len(attrs) > 0 {
							span.SetAttributes(attrs...)
						}
						span.End()
					}()
				}
			}

			logger := mw.Base().SetRequestLogger(r)

			if txn := newrelic.FromContext(r.Context()); txn != nil {
				defer txn.StartSegment(mw.Name()).End()
			}

			job := instrument.NewJob("MiddlewareCall")
			meta := health.Kvs{}
			eventName := mw.Name() + "." + "executed"

			if instrumentationEnabled {
				meta = health.Kvs{
					"from_ip":  request.RealIP(r),
					"method":   r.Method,
					"endpoint": r.URL.Path,
					"raw_url":  r.URL.String(),
					"size":     strconv.Itoa(int(r.ContentLength)),
					"mw_name":  mw.Name(),
				}
				job.EventKv("executed", meta)
				job.EventKv(eventName, meta)
			}

			startTime := time.Now()
			logger.WithField("ts", startTime.UnixNano()).WithField("mw", mw.Name()).Debug("Started")

			// Browser preflights still require MCP Origin validation.
			_, originGuard := actualMW.(*MCPOriginValidationMiddleware)
			if !originGuard && mw.Base().Spec.CORS.OptionsPassthrough && r.Method == "OPTIONS" {
				next.ServeHTTP(w, r)
				return
			}

			err, errCode := mw.ProcessRequest(w, r, mwConf)

			// Direct JSON-RPC rejections have already written their response. Record
			// them through the normal error analytics path exactly once.
			ingress := httpctx.GetMCPProtocolContext(r)
			protocolRejected := ingress != nil && ingress.Validation.HTTPStatus >= 400
			if err == nil && errCode == middleware.StatusRespond && mw.Base().Spec.IsMCP() && (ctxGetJSONRPCErrorCode(r) != 0 || protocolRejected) {
				status, message := http.StatusForbidden, "MCP request rejected"
				if ingress := httpctx.GetMCPProtocolContext(r); ingress != nil && ingress.Validation.HTTPStatus != 0 {
					status, message = ingress.Validation.HTTPStatus, ingress.Validation.Message
				}
				handler := ErrorHandler{mw.Base()}
				handler.HandleError(w, r, message, status, false)
			}

			// Workaround
			// ProcessRequest signature is too narrow it has to be extended to handle cases like this
			// Abstraction should not know anything about implementation
			if errors.Is(err, ErrResponseSucceed) {
				err = nil
			}

			if err != nil {
				// Prevent double error write
				writeResponse := true
				if goPlugin, isGoPlugin := actualMW.(*GoPluginMiddleware); isGoPlugin && goPlugin.handler != nil || errors.Is(err, ErrResponseErrorSent) || errors.Is(err, middleware.ErrResponseRendered) {
					writeResponse = false
				}

				(&ErrorHandler{mw.Base()}).handleErrorExtended(w, r, err, errCode, writeResponse)

				meta["error"] = err.Error()

				finishTime := time.Since(startTime)

				if instrumentationEnabled {
					job.TimingKv("exec_time", finishTime.Nanoseconds(), meta)
					job.TimingKv(eventName+".exec_time", finishTime.Nanoseconds(), meta)
				}

				finishedLogger := logger.
					WithError(err).
					WithField("code", errCode).
					WithField("ns", finishTime.Nanoseconds())
				if rpcCode := ctxGetJSONRPCErrorCode(r); rpcCode != 0 {
					finishedLogger = finishedLogger.WithField("jsonrpc_error_code", rpcCode)
				}
				finishedLogger.Log(errpack.LogLevel(err, logrus.DebugLevel), "Finished")

				return
			}

			finishTime := time.Since(startTime)

			if instrumentationEnabled {
				job.TimingKv("exec_time", finishTime.Nanoseconds(), meta)
				job.TimingKv(eventName+".exec_time", finishTime.Nanoseconds(), meta)
			}

			finishedLogger := logger.WithField("code", errCode).WithField("ns", finishTime.Nanoseconds())
			if rpcCode := ctxGetJSONRPCErrorCode(r); rpcCode != 0 {
				finishedLogger = finishedLogger.WithField("jsonrpc_error_code", rpcCode)
			}
			finishedLogger.Debug("Finished")

			mw.Base().UpdateRequestSession(r)
			// Special code, bypasses all other execution
			if errCode != middleware.StatusRespond {
				// No error, carry on...
				meta["bypass"] = "1"
				next.ServeHTTP(w, r)
			}
		})
	}
}

// isDisabledForMCP returns true if the given middleware should be disabled for MCP APIs.
// Centralizes all MCP middleware restrictions for easy maintenance.
func (gw *Gateway) isDisabledForMCP(mw TykMiddleware) bool {
	spec := mw.Base().Spec
	if !spec.IsMCP() {
		return false
	}

	return false
}

func (gw *Gateway) mwAppendEnabled(chain *[]alice.Constructor, mw TykMiddleware) bool {
	if gw.isDisabledForMCP(mw) {
		return false
	}

	if mw.EnabledForSpec() {
		*chain = append(*chain, gw.createMiddleware(mw))
		return true
	}
	return false
}

// mwAppendEnabledForRequest evaluates the request predicate before entering the
// traced middleware handler, so skipped requests emit no middleware telemetry.
func (gw *Gateway) mwAppendEnabledForRequest(chain *[]alice.Constructor, mw TykMiddleware, enabled func(*http.Request) bool) bool {
	if gw.isDisabledForMCP(mw) || !mw.EnabledForSpec() {
		return false
	}

	tracedConstructor := gw.createMiddleware(mw)
	*chain = append(*chain, func(next http.Handler) http.Handler {
		tracedHandler := tracedConstructor(next)

		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !enabled(r) {
				next.ServeHTTP(w, r)
				return
			}

			tracedHandler.ServeHTTP(w, r)
		})
	})
	return true
}

func (gw *Gateway) responseMWAppendEnabled(chain *[]TykResponseHandler, responseMW TykResponseHandler) bool {
	if responseMW.Enabled() {
		*chain = append(*chain, responseMW)
		return true
	}

	return false
}

func (gw *Gateway) mwList(mws ...TykMiddleware) []alice.Constructor {
	var list []alice.Constructor
	for _, mw := range mws {
		gw.mwAppendEnabled(&list, mw)
	}
	return list
}

// BaseMiddleware wraps up the ApiSpec and Proxy objects to be included in a
// middleware handler, this can probably be handled better.
type BaseMiddleware struct {
	Spec  *APISpec
	Proxy ReturningHttpHandler
	Gw    *Gateway `json:"-"`

	loggerMu sync.Mutex
	logger   *logrus.Entry
}

// NewBaseMiddleware creates a new *BaseMiddleware.
// The passed logrus.Entry is duplicated.
// BaseMiddleware keeps the pointer to *Gateway and *APISpec, as well as Proxy.
// The logger duplication is used so that basemiddleware copies can be created for different middleware.
func NewBaseMiddleware(gw *Gateway, spec *APISpec, proxy ReturningHttpHandler, logger *logrus.Entry) *BaseMiddleware {
	if logger == nil {
		logger = log.NewEntry()
	}
	baseMid := &BaseMiddleware{
		Spec:   spec,
		Proxy:  proxy,
		logger: logger.Dup(),
		Gw:     gw,
	}

	for _, v := range baseMid.Spec.VersionData.Versions {
		if len(v.ExtendedPaths.CircuitBreaker) > 0 {
			baseMid.Spec.CircuitBreakerEnabled = true
		}
		if len(v.ExtendedPaths.HardTimeouts) > 0 {
			baseMid.Spec.EnforcedTimeoutEnabled = true
		}
		if !v.GlobalEnforceTimeoutDisabled && v.GlobalEnforceTimeout != 0 {
			baseMid.Spec.EnforcedTimeoutEnabled = true
		}
	}

	return baseMid
}

// Copy returns a BaseMiddleware with its own logger scope. Spec, Proxy and
// Gw are shared. loggerMu guards t.logger against concurrent mutation by
// SetName / Logger / SetRequestLogger.
func (t *BaseMiddleware) Copy() *BaseMiddleware {
	t.loggerMu.Lock()
	logger := t.logger
	t.loggerMu.Unlock()

	var dupedLogger *logrus.Entry
	if logger != nil {
		dupedLogger = logger.Dup()
	}
	return &BaseMiddleware{logger: dupedLogger, Spec: t.Spec, Proxy: t.Proxy, Gw: t.Gw}
}

// Base serves to provide the full BaseMiddleware API. It's part of the TykMiddleware interface.
// It escapes to a wider API surface than TykMiddleware, used by middlewares, etc.
func (t *BaseMiddleware) Base() *BaseMiddleware {
	return t
}

func (t *BaseMiddleware) SetName(name string) {
	t.loggerMu.Lock()
	defer t.loggerMu.Unlock()

	if t.logger == nil {
		t.logger = log.NewEntry()
	}
	t.logger = t.logger.WithField("mw", name)
}

// Logger is used by middleware process functions.
func (t *BaseMiddleware) Logger() *logrus.Entry {
	t.loggerMu.Lock()
	defer t.loggerMu.Unlock()

	if t.logger == nil {
		t.logger = log.NewEntry()
	}
	return t.logger
}

func (t *BaseMiddleware) SetRequestLogger(r *http.Request) *logrus.Entry {
	t.loggerMu.Lock()
	defer t.loggerMu.Unlock()

	if t.logger == nil {
		t.logger = log.NewEntry()
	}
	t.logger = t.Gw.getLogEntryForRequest(t.logger, r, ctxGetAuthToken(r), nil)
	return t.logger
}

func (t *BaseMiddleware) Init() {}
func (t *BaseMiddleware) EnabledForSpec() bool {
	return true
}
func (t *BaseMiddleware) Config() (interface{}, error) {
	return nil, nil
}

// Unload unloads the middleware and frees resources
func (t *BaseMiddleware) Unload() {
	// methos created to satisfy middleware contract
}

// GetSpec returns the spec of the middleware
func (t *BaseMiddleware) GetSpec() *APISpec {
	return t.Spec
}

func (t *BaseMiddleware) OrgSession(orgID string) (user.SessionState, bool) {

	if rpc.IsEmergencyMode() {
		return user.SessionState{}, false
	}

	// Try and get the session from the session store
	session, found := t.Spec.OrgSessionManager.SessionDetail(orgID, orgID, false)
	if found && t.Spec.GlobalConfig.EnforceOrgDataAge {
		// If exists, assume it has been authorized and pass on
		// We cache org expiry data
		t.Logger().Debug("Setting data expiry: ", orgID)

		t.Gw.ExpiryCache.Set(session.OrgID, session.DataExpires, cache.DefaultExpiration)
	}

	session.SetKeyHash(storage.HashKey(orgID, t.Gw.GetConfig().HashKeys))

	return session.Clone(), found
}

func (t *BaseMiddleware) SetOrgExpiry(orgid string, expiry int64) {
	t.Gw.ExpiryCache.Set(orgid, expiry, cache.DefaultExpiration)
}

func (t *BaseMiddleware) OrgSessionExpiry(orgid string) int64 {
	t.Logger().Debug("Checking: ", orgid)

	if rpc.IsEmergencyMode() {
		return DEFAULT_ORG_SESSION_EXPIRATION
	}

	// Try to get from cache first
	cachedVal, found := t.Gw.ExpiryCache.Get(orgid)
	if found {
		return cachedVal.(int64)
	}

	// Start async refresh in background
	go t.refreshOrgSessionExpiry(orgid)

	return DEFAULT_ORG_SESSION_EXPIRATION
}

func (t *BaseMiddleware) refreshOrgSessionExpiry(orgid string) {
	orgSessionExpiryCache.Do(orgid, func() (interface{}, error) {
		s, found := t.OrgSession(orgid)
		if found && t.Spec.GlobalConfig.EnforceOrgDataAge {
			t.SetOrgExpiry(orgid, s.DataExpires)
			return s.DataExpires, nil
		}
		// On failure or if not found, cache the default value
		t.SetOrgExpiry(orgid, DEFAULT_ORG_SESSION_EXPIRATION)
		return DEFAULT_ORG_SESSION_EXPIRATION, nil
	})
}

func (t *BaseMiddleware) UpdateRequestSession(r *http.Request) bool {
	session := ctxGetSession(r)
	token := ctxGetAuthToken(r)

	if session == nil || token == "" {
		return false
	}

	if !session.IsModified() {
		return false
	}

	lifetime := session.Lifetime(t.Spec.GetSessionLifetimeRespectsKeyExpiration(), t.Spec.SessionLifetime, t.Gw.GetConfig().ForceGlobalSessionLifetime, t.Gw.GetConfig().GlobalSessionLifetime)
	if err := t.Gw.GlobalSessionManager.UpdateSession(token, session, lifetime, false); err != nil {
		t.Logger().WithError(err).Error("Can't update session")
		return false
	}

	// Reset session state, useful for benchmarks when request object stays the same.
	session.Reset()
	// Mark session as restored; (makes invoke `SET key val XX` in further calls)
	session.MarkAsRestored()

	if !t.Spec.GlobalConfig.LocalSessionCache.DisableCacheSessionState {
		t.Gw.SessionCache.Set(session.KeyHash(), session.Clone(), cache.DefaultExpiration)
	}

	return true
}

// ApplyPolicies will check if any policies are loaded. If any are, it
// will overwrite the session state to use the policy values.
func (t *BaseMiddleware) ApplyPolicies(session *user.SessionState) error {
	var orgID *string
	if t.Spec != nil {
		orgID = &t.Spec.OrgID
	}
	store := policy.New(orgID, t.Gw.policies, log)
	return store.Apply(session)
}

// RecordAccessLog is used for Success/Error handler logging.
// It emits a log entry with populated access log fields.
func (t *BaseMiddleware) RecordAccessLog(req *http.Request, resp *http.Response, latency analytics.Latency) {
	if !t.Spec.GlobalConfig.AccessLogs.Enabled {
		return
	}

	gw := t.Gw
	gwConfig := gw.GetConfig()

	hashKeys := gwConfig.HashKeys
	allowedFields := gwConfig.AccessLogs.Template

	// Set the access log fields
	accessLog := accesslog.NewRecord()
	accessLog.WithAPIID(t.Spec.APIID, t.Spec.Name, t.Spec.OrgID)
	accessLog.WithApiKey(req, hashKeys, gw.obfuscateKey)
	accessLog.WithRequest(req, latency)
	accessLog.WithOriginalPath(req)
	accessLog.WithResponse(resp)

	// Add error classification if present (only on error requests)
	if errClass := ctx.GetErrorClassification(req); errClass != nil {
		accessLog.WithErrorClassification(errClass)
	}

	// Only include trace_id when OpenTelemetry is enabled
	if gwConfig.OpenTelemetry.TracesEnabled() {
		accessLog.WithTraceID(req)
	}

	accessLog.WithAPIType(t.Spec.APIType())

	if t.Spec.IsMCP() {
		accessLog.WithMCP(req)
	}

	logFields := accessLog.Fields(allowedFields)

	t.Logger().WithFields(logFields).Info()
}

// RecordMetrics builds a RequestContext from the current request state and
// records all configured OTEL metric instruments. Pass the upstream response
// when available (success path); nil is safe (error path). The ResponseWriter
// is used as a fallback source for response headers when the proxy response
// object does not carry them (e.g. when enable_detailed_recording is false).
func (t *BaseMiddleware) RecordMetrics(w http.ResponseWriter, r *http.Request, statusCode int, latency analytics.Latency, response *http.Response) {
	if t.Spec.DoNotTrack || ctxGetDoNotTrack(r) {
		return
	}

	rc := &apimetrics.RequestContext{
		Request:         r,
		StatusCode:      statusCode,
		APIID:           t.Spec.APIID,
		APIName:         t.Spec.Name,
		OrgID:           t.Spec.OrgID,
		ListenPath:      t.Spec.Proxy.ListenPath,
		Endpoint:        ctxGetTrackedPath(r),
		IPAddress:       request.RealIP(r),
		LatencyTotal:    latency.Total,
		LatencyUpstream: latency.Upstream,
		LatencyGateway:  latency.Gateway,
	}
	if v := t.Spec.getVersionFromRequest(r); v != "" {
		rc.APIVersion = v
	}
	if t.Gw.MetricInstruments.NeedsSession() {
		rc.Session = ctxGetSession(r)
		rc.Token = ctxGetAuthToken(r)
	}
	if t.Gw.MetricInstruments.NeedsContext() {
		rc.ContextVariables = ctxGetData(r)
	}
	if t.Gw.MetricInstruments.NeedsResponse() {
		if response != nil && response.Header != nil {
			rc.Response = response
		} else if w != nil {
			// The proxy response may not carry headers when
			// enable_detailed_recording is false. Fall back to
			// the ResponseWriter which HandleResponse already
			// populated with upstream headers.
			rc.Response = &http.Response{
				StatusCode: statusCode,
				Header:     w.Header(),
			}
		}
	}
	if errClass := ctx.GetErrorClassification(r); errClass != nil {
		rc.ErrorClassification = string(errClass.Flag)
	}
	if t.Gw.MetricInstruments.NeedsMCP() {
		rc.MCPMethod = ctxGetMCPMethod(r)
		rc.MCPPrimitiveType = ctxGetMCPPrimitiveType(r)
		rc.MCPPrimitiveName = ctxGetMCPPrimitiveName(r)
		rc.MCPErrorCode = ctxGetJSONRPCErrorCode(r)
	}
	if t.Gw.MetricInstruments.NeedsConfigData() && !t.Spec.ConfigDataDisabled && len(t.Spec.ConfigData) > 0 {
		rc.ConfigData = t.Spec.ConfigData
	}
	t.Gw.MetricInstruments.RecordRequest(r.Context())
	t.Gw.MetricInstruments.RecordAPIMetrics(r.Context(), rc)
}

func copyAllowedURLs(input []user.AccessSpec) []user.AccessSpec {
	if input == nil {
		return nil
	}

	copied := make([]user.AccessSpec, len(input))

	for i, as := range input {
		copied[i] = user.AccessSpec{
			URL: as.URL,
		}
		if as.Methods != nil {
			copied[i].Methods = make([]string, len(as.Methods))
			copy(copied[i].Methods, as.Methods)
		}
		// Conditions decide access, so a copy that dropped them would widen
		// it. They are copied by value: AccessCondition holds maps, which are
		// shared with the input, but nothing mutates them after load.
		if as.Conditions != nil {
			copied[i].Conditions = make([]user.AccessCondition, len(as.Conditions))
			copy(copied[i].Conditions, as.Conditions)
		}
	}

	return copied
}

// defaultMinTokenLength is the floor applied to key length when min_token_length
// is unset. It is enforced at both create time (handleAddOrUpdate) and auth time
// so the two cannot drift (see TT-17585).
// See https://github.com/TykTechnologies/tyk/issues/1681.
const defaultMinTokenLength = 3

// effectiveMinTokenLength returns the configured min_token_length, or the
// default floor when it is unset (0).
func effectiveMinTokenLength(configured int) int {
	if configured == 0 {
		return defaultMinTokenLength
	}
	return configured
}

// CheckSessionAndIdentityForValidKey will check first the Session store for a valid key, if not found, it will try
// the Auth Handler, if not found it will fail. A JWT claims-only session is never valid here: only the
// JWT middleware may use it, after the token's claims passed validation.
func (t *BaseMiddleware) CheckSessionAndIdentityForValidKey(originalKey string, r *http.Request) (user.SessionState, bool) {
	session, found := t.checkSessionAndIdentityForValidKey(originalKey, r)
	if found && isJWTClaimsOnlySession(&session) {
		t.Logger().Warning("Refused a JWT claims-only session key presented as a credential")
		return user.SessionState{}, false
	}

	return session, found
}

func (t *BaseMiddleware) checkSessionAndIdentityForValidKey(originalKey string, _ *http.Request) (user.SessionState, bool) {
	key := originalKey
	minLength := effectiveMinTokenLength(t.Spec.GlobalConfig.MinTokenLength)

	if len(key) < minLength {
		return user.SessionState{IsInactive: true}, false
	}

	// Try and get the session from the session store
	t.Logger().Debug("Querying local cache")
	keyHash := key
	cacheKey := key
	if t.Spec.GlobalConfig.HashKeys {
		cacheKey = storage.HashStr(key, storage.HashMurmur64) // always hash cache keys with murmur64 to prevent collisions
	}

	// Check in-memory cache
	if !t.Spec.GlobalConfig.LocalSessionCache.DisableCacheSessionState {
		cachedVal, found := t.Gw.SessionCache.Get(cacheKey)
		if found {
			t.Logger().Debug("--> Key found in local cache")
			session := cachedVal.(user.SessionState).Clone()
			session.MarkAsRestored()
			if err := t.ApplyPolicies(&session); err != nil {
				t.Logger().Error(err)
				return session, false
			}
			NormalizeMCPEndpoints(&session)
			return session, true
		}
	}

	// Check session store
	t.Logger().Debug("Querying keystore")
	session, found := t.Gw.GlobalSessionManager.SessionDetail(t.Spec.OrgID, key, false)

	if found {
		if t.Spec.GlobalConfig.HashKeys {
			keyHash = storage.HashStr(session.KeyID)
		}
		session := session.Clone()
		session.SetKeyHash(keyHash)
		// If exists, assume it has been authorized and pass on
		// cache it
		if !t.Spec.GlobalConfig.LocalSessionCache.DisableCacheSessionState {
			t.Gw.SessionCache.Set(cacheKey, session.Clone(), cache.DefaultExpiration)
		}

		// Check for a policy, if there is a policy, pull it and overwrite the session values
		if err := t.ApplyPolicies(&session); err != nil {
			t.Logger().Error(err)
			return session, false
		}
		NormalizeMCPEndpoints(&session)
		t.Logger().Debug("Got key")
		return session, true
	}

	// The API's auth manager usually reads the same Redis keys as the global
	// session manager, so asking it would repeat the miss above.
	if sameSessionLookup(t.Spec.AuthManager, t.Gw.GlobalSessionManager) {
		session.KeyID = key
		return session, false
	}

	if _, ok := t.Spec.AuthManager.Store().(*RPCStorageHandler); ok && rpc.IsEmergencyMode() {
		session.KeyID = key
		return session.Clone(), false
	}

	// Only search in RPC if it's not in emergency mode
	t.Logger().Debug("Querying authstore")
	// 2. If not there, get it from the AuthorizationHandler
	session, found = t.Spec.AuthManager.SessionDetail(t.Spec.OrgID, key, false)
	if found {
		key = session.KeyID
		if t.Spec.GlobalConfig.HashKeys {
			// Hash the same way as the local session store path above, so that the
			// raw key never ends up in session.keyHash (used for OTel span attributes,
			// rate limiter keys and the in-memory session cache).
			keyHash = storage.HashStr(session.KeyID)
		}
		session := session.Clone()
		session.SetKeyHash(keyHash)
		// If not in Session, and got it from AuthHandler, create a session with a new TTL
		t.Logger().Info("Recreating session for key: ", t.Gw.obfuscateKey(key))

		// insert new session
		if t.Gw.GlobalSessionManager.Store() != t.Spec.AuthManager.Store() {
			clonedSession := session.Clone()
			clonedSession.MarkAsNew()

			lifetime := clonedSession.Lifetime(t.Spec.GetSessionLifetimeRespectsKeyExpiration(), t.Spec.SessionLifetime, t.Gw.GetConfig().ForceGlobalSessionLifetime, t.Gw.GetConfig().GlobalSessionLifetime)
			if err := t.Gw.GlobalSessionManager.UpdateSession(key, &clonedSession, lifetime, false); err != nil {
				t.Logger().WithError(err).Error("Cant copy session from AuthManager into GlobalSessionManager")
				return user.SessionState{}, false
			}
		}

		// cache it
		if !t.Spec.GlobalConfig.LocalSessionCache.DisableCacheSessionState {
			go t.Gw.SessionCache.Set(cacheKey, session.Clone(), cache.DefaultExpiration)
		}

		// Check for a policy, if there is a policy, pull it and overwrite the session values
		if err := t.ApplyPolicies(&session); err != nil {
			t.Logger().Error(err)
			return session, false
		}
		NormalizeMCPEndpoints(&session)

		t.Logger().Debug("Lifetime is: ", session.Lifetime(t.Spec.GetSessionLifetimeRespectsKeyExpiration(), t.Spec.SessionLifetime, t.Gw.GetConfig().ForceGlobalSessionLifetime, t.Gw.GetConfig().GlobalSessionLifetime))

		session.Touch()

		return session, found
	}

	// session not found
	session.KeyID = key

	return session, false
}

// sameSessionLookup reports whether SessionDetail on both managers reads the
// same keys from the same Redis, so that a miss on one is a miss on the other.
// It holds only for two DefaultSessionManagers of one gateway, which derive the
// candidate keys (key hashing, hash function fallbacks) from the same config,
// on Redis stores with the same connection, prefix and hashing. Any other
// manager or store (RPC, LDAP, a custom one) is looked up as before.
func sameSessionLookup(a, b SessionHandler) bool {
	ma, okA := a.(*DefaultSessionManager)
	mb, okB := b.(*DefaultSessionManager)
	if !okA || !okB || ma.Gw != mb.Gw {
		return false
	}
	return sameKeyStore(ma.store, mb.store)
}

// sameKeyStore reports whether two handlers read the same keys from the same
// Redis. A reload builds a new store for the global session manager while
// unchanged APIs keep the one they were loaded with, so pointer identity alone
// misses most matches.
func sameKeyStore(a, b storage.Handler) bool {
	if a == b {
		return true
	}
	ra, okA := a.(*storage.RedisCluster)
	rb, okB := b.(*storage.RedisCluster)
	return okA && okB && ra != nil && rb != nil &&
		ra.ConnectionHandler == rb.ConnectionHandler &&
		ra.RedisController == rb.RedisController &&
		ra.KeyPrefix == rb.KeyPrefix &&
		ra.HashKeys == rb.HashKeys &&
		ra.IsCache == rb.IsCache &&
		ra.IsAnalytics == rb.IsAnalytics
}

// FireEvent is added to the BaseMiddleware object so it is available across the entire stack
func (t *BaseMiddleware) FireEvent(name apidef.TykEvent, meta interface{}) {
	fireEvent(name, meta, t.Spec.EventPaths)
}

// emitRateLimitEvents emits rate limit related events based on the request context.
func (t *BaseMiddleware) emitRateLimitEvents(r *http.Request, rateLimitKey string) {
	// Emit events triggered from request context.
	if events := event.Get(r.Context()); len(events) > 0 {
		for _, e := range events {
			switch e {
			case event.RateLimitSmoothingUp, event.RateLimitSmoothingDown:
				t.emitRateLimitEvent(r, e, "", rateLimitKey)
			}
		}
	}
}

// emitRateLimitEvent emits a specific rate limit event with an optional custom message.
func (t *BaseMiddleware) emitRateLimitEvent(r *http.Request, e event.Event, message string, rateLimitKey string) {
	if message == "" {
		message = event.String(e)
	}

	t.Logger().WithField("key", t.Gw.obfuscateKey(rateLimitKey)).Info(message)

	t.FireEvent(e, EventKeyFailureMeta{
		EventMetaDefault: EventMetaDefault{
			Message:            message,
			OriginatingRequest: EncodeRequestToEvent(r),
		},
		Path:   r.URL.Path,
		Origin: request.RealIP(r),
		Key:    rateLimitKey,
	})
}

// handleRateLimitFailure handles the actions to be taken when a rate limit failure occurs.
func (t *BaseMiddleware) handleRateLimitFailure(r *http.Request, e event.Event, message string, rateLimitKey string) (error, int) {
	t.emitRateLimitEvent(r, e, message, rateLimitKey)

	// Report in health check
	reportHealthValue(t.Spec, Throttle, "-1")

	return errors.New(message), http.StatusTooManyRequests
}

func (t *BaseMiddleware) getAuthType() string {
	return ""
}

func (t *BaseMiddleware) getAuthToken(authType string, r *http.Request) (string, apidef.AuthConfig) {
	spec := t.Base().Spec
	config, ok := spec.AuthConfigs[authType]
	// Auth is deprecated. To maintain backward compatibility authToken and jwt cases are added.
	if !ok && (authType == apidef.AuthTokenType || authType == apidef.JWTType) {
		config = spec.Auth
	}

	var (
		key         string
		defaultName = header.Authorization
	)

	headerName := config.AuthHeaderName
	if !config.DisableHeader {
		if headerName == "" {
			headerName = defaultName
		} else {
			defaultName = headerName
		}

		key = r.Header.Get(headerName)
	}

	paramName := config.ParamName
	if config.UseParam {
		if paramName == "" {
			paramName = defaultName
		}

		paramValue := r.URL.Query().Get(paramName)

		// Only use the paramValue if it has an actual value
		if paramValue != "" {
			key = paramValue
		}
	}

	cookieName := config.CookieName
	if config.UseCookie {
		if cookieName == "" {
			cookieName = defaultName
		}

		authCookie, err := r.Cookie(cookieName)
		cookieValue := ""
		if err == nil {
			cookieValue = authCookie.Value
		}

		if cookieValue != "" {
			key = cookieValue
		}
	}

	return key, config
}

func (t *BaseMiddleware) generateSessionID(id string) string {
	// generate a virtual token
	data := []byte(id)
	keyID := fmt.Sprintf("%x", md5.Sum(data))
	return t.Gw.generateToken(t.Spec.OrgID, keyID)
}

type ResponseMwLogger interface {
	setLogger(entry *logrus.Entry)
	logger() *logrus.Entry
}

type TykResponseHandler interface {
	ResponseMwLogger
	Enabled() bool
	Init(interface{}, *APISpec) error
	Name() string
	HandleResponse(http.ResponseWriter, *http.Response, *http.Request, *user.SessionState) error
	HandleError(http.ResponseWriter, *http.Request)
	Base() *BaseTykResponseHandler
}

type TykGoPluginResponseHandler interface {
	TykResponseHandler
	HandleGoPluginResponse(http.ResponseWriter, *http.Response, *http.Request) error
}

func (gw *Gateway) responseProcessorByName(name string, baseHandler BaseTykResponseHandler) TykResponseHandler {
	switch name {
	case "response_body_transform_jq":
		return &ResponseTransformJQMiddleware{BaseTykResponseHandler: baseHandler}
	case "header_transform":
		return &HeaderTransform{BaseTykResponseHandler: baseHandler}
	case "custom_mw_res_hook":
		return &CustomMiddlewareResponseHook{BaseTykResponseHandler: baseHandler}
	case "custom_mw_js_res_hook":
		return &JSResponseMiddleware{BaseTykResponseHandler: baseHandler}
	case "goplugin_res_hook":
		return &ResponseGoPluginMiddleware{BaseTykResponseHandler: baseHandler}
	case "llm_reponse_reporter":
		return &LLMResponseReporter{BaseTykResponseHandler: baseHandler}

	}

	return nil
}

func handleResponseChain(chain []TykResponseHandler, rw http.ResponseWriter, res *http.Response, req *http.Request, ses *user.SessionState) (abortRequest bool, err error) {

	if res.Request != nil {
		// res.Request context contains otel information from the otel roundtripper
		setContext(req, res.Request.Context())
	}

	traceIsEnabled := trace.IsEnabled()
	for _, rh := range chain {
		if err := handleResponse(rh, rw, res, req, ses, traceIsEnabled); err != nil {
			// Abort the request if this handler is a response middleware hook:
			if rh.Name() == "CustomMiddlewareResponseHook" || rh.Name() == "JSResponseMiddleware" {
				rh.HandleError(rw, req)
				return true, err
			}
			return false, err
		}
	}

	return false, nil
}

func handleResponse(rh TykResponseHandler, rw http.ResponseWriter, res *http.Response, req *http.Request, ses *user.SessionState, shouldTrace bool) error {
	if shouldTrace {
		span, ctx := trace.Span(req.Context(), rh.Name())
		defer span.Finish()
		req = req.WithContext(ctx)
	} else {
		cfg := rh.Base().Gw.GetConfig()
		if cfg.OpenTelemetry.TracesEnabled() {
			return handleOtelTracedResponse(rh, rw, res, req, ses)
		}
	}
	return rh.HandleResponse(rw, res, req, ses)
}

// handleOtelTracedResponse handles the tracing for the response middlewares when
// otel is enabled in the gateway
func handleOtelTracedResponse(rh TykResponseHandler, rw http.ResponseWriter, res *http.Response, req *http.Request, ses *user.SessionState) error {
	var span otel.Span
	var err error

	baseMw := rh.Base()
	if baseMw == nil {
		return errors.New("unsupported base middleware")
	}

	// ResponseCacheMiddleware always executes but not always caches,so check if we must create the span
	shouldTrace := shouldPerformTracing(rh, baseMw)
	ctx := req.Context()
	if shouldTrace {
		if baseMw.Spec.DetailedTracing {
			ctx, span = baseMw.Gw.TracerProvider.Tracer().Start(ctx, rh.Name())
			defer span.End()
			setContext(req, ctx)
		} else {
			span = otel.SpanFromContext(ctx)
		}

		err = rh.HandleResponse(rw, res, req, ses)

		if err != nil {
			span.SetStatus(otel.SPAN_STATUS_ERROR, err.Error())
		}

		attrs := ctxGetSpanAttributes(req, rh.Name())
		if len(attrs) > 0 {
			span.SetAttributes(attrs...)
		}
	} else {
		err = rh.HandleResponse(rw, res, req, ses)
	}

	return err
}

func shouldPerformTracing(rh TykResponseHandler, baseMw *BaseTykResponseHandler) bool {
	return rh.Name() != "ResponseCacheMiddleware" || baseMw.Spec.CacheOptions.EnableCache
}

func parseForm(r *http.Request) {
	// https://golang.org/pkg/net/http/#Request.ParseForm
	// ParseForm drains the request body for a request with Content-Type of
	// application/x-www-form-urlencoded
	if r.Header.Get("Content-Type") == "application/x-www-form-urlencoded" && r.Form == nil {
		var b bytes.Buffer
		r.Body = ioutil.NopCloser(io.TeeReader(r.Body, &b))

		r.ParseForm()

		r.Body = ioutil.NopCloser(&b)
		return
	}

	r.ParseForm()
}

type BaseTykResponseHandler struct {
	Spec *APISpec `json:"-"`
	Gw   *Gateway `json:"-"`
	log  *logrus.Entry
}

func (b *BaseTykResponseHandler) Enabled() bool {
	return true
}

func (b *BaseTykResponseHandler) Init(i interface{}, spec *APISpec) error {
	return nil
}

func (b *BaseTykResponseHandler) Name() string {
	return "BaseTykResponseHandler"
}

func (b *BaseTykResponseHandler) HandleResponse(rw http.ResponseWriter, res *http.Response, req *http.Request, ses *user.SessionState) error {
	return nil
}

func (b *BaseTykResponseHandler) HandleError(writer http.ResponseWriter, h *http.Request) {}

func (b *BaseTykResponseHandler) setLogger(logger *logrus.Entry) {
	b.log = logger
}

func (b *BaseTykResponseHandler) logger() *logrus.Entry {
	if b.log == nil {
		return log.NewEntry()
	}
	return b.log
}
