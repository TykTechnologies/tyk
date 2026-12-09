package gateway

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"io/ioutil"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/TykTechnologies/tyk-pump/analytics"
	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/ctx"
	"github.com/TykTechnologies/tyk/header"
	tykerrors "github.com/TykTechnologies/tyk/internal/errors"
	graphqlinternal "github.com/TykTechnologies/tyk/internal/graphql"
	"github.com/TykTechnologies/tyk/internal/httpctx"
	"github.com/TykTechnologies/tyk/internal/httputil"
	"github.com/TykTechnologies/tyk/internal/otel"
	"github.com/TykTechnologies/tyk/request"
	"github.com/TykTechnologies/tyk/user"
)

const (
	keyDataDeveloperID    = "tyk_developer_id"
	keyDataDeveloperEmail = "tyk_developer_email"
)

type ProxyResponse struct {
	Response *http.Response
	// UpstreamLatency the time it takes to do roundtrip to upstream. Total time
	// taken for the gateway to receive response from upstream host.
	UpstreamLatency time.Duration

	// sentHeader is a snapshot of the response headers exactly as they were
	// written to the client (upstream headers merged with headers set on the
	// ResponseWriter by request-phase middleware, e.g. CORS, version/expiry
	// headers, rate limit headers or custom plugins). It is only populated when
	// the response is recorded in detail and is used for the analytics
	// RawResponse, so the recorded headers match the ones the client received.
	sentHeader http.Header
}

type ReturningHttpHandler interface {
	ServeHTTP(http.ResponseWriter, *http.Request) ProxyResponse
	ServeHTTPForCache(http.ResponseWriter, *http.Request) ProxyResponse
	CopyResponse(io.Writer, io.Reader, time.Duration) error
}

// SuccessHandler represents the final ServeHTTP() request for a proxied API request
type SuccessHandler struct {
	*BaseMiddleware
}

func tagHeaders(r *http.Request, th []string, tags []string) []string {
	for k, v := range r.Header {
		cleanK := strings.ToLower(k)
		ok := false
		for _, hname := range th {
			if hname == cleanK {
				ok = true
				break
			}
		}

		if ok {
			for _, val := range v {
				tagName := cleanK + "-" + val
				tags = append(tags, tagName)
			}
		}
	}

	return tags
}

func addVersionHeader(w http.ResponseWriter, r *http.Request, globalConf config.Config) {
	if ctxGetDefaultVersion(r) {
		if vinfo := ctxGetVersionInfo(r); vinfo != nil {
			if globalConf.VersionHeader != "" {
				w.Header().Set(globalConf.VersionHeader, vinfo.Name)
			}
		}
	}
}

func estimateTagsCapacity(session *user.SessionState, apiSpec *APISpec) int {
	size := 5 // that number of tags expected to be added at least before we record hit
	if session != nil {
		size += len(session.Tags)

		size += len(session.ApplyPolicies)

		if session.MetaData != nil {
			if _, ok := session.MetaData[keyDataDeveloperID]; ok {
				size += 1
			}
		}
	}

	if apiSpec.GlobalConfig.DBAppConfOptions.NodeIsSegmented {
		size += len(apiSpec.GlobalConfig.DBAppConfOptions.Tags)
	}

	size += len(apiSpec.TagHeaders)

	return size
}

func getSessionTags(session *user.SessionState) []string {
	tags := make([]string, 0, len(session.Tags)+len(session.ApplyPolicies)+1)

	// add policy IDs
	for _, polID := range session.ApplyPolicies {
		tags = append(tags, "pol-"+polID)
	}

	if session.MetaData != nil {
		if developerID, ok := session.MetaData[keyDataDeveloperID].(string); ok {
			tags = append(tags, "dev-"+developerID)
		}
	}

	tags = append(tags, session.Tags...)

	return tags
}

func recordGraphDetails(rec *analytics.AnalyticsRecord, r *http.Request, resp *http.Response, spec *APISpec) {
	if !spec.GraphQL.Enabled || spec.GraphQL.ExecutionMode == apidef.GraphQLExecutionModeSubgraph {
		return
	}
	logger := log.WithField("location", "recordGraphDetails")
	if r.Body == nil {
		return
	}
	body, err := io.ReadAll(r.Body)
	defer func() {
		_ = r.Body.Close()
		r.Body = io.NopCloser(bytes.NewBuffer(body))
	}()
	if err != nil {
		logger.WithError(err).Error("error recording graph analytics")
		return
	}
	var (
		respBody []byte
	)
	if resp.Body != nil {
		httputil.RemoveResponseTransferEncoding(resp, "chunked")
		// respBodyReader tries to decompress the response body if the Accept-Encoding
		// header is a non-empty string.
		resp.Body = respBodyReader(r, resp)
		respBody, err = io.ReadAll(resp.Body)
		defer func() {
			_ = resp.Body.Close()
			// Create a new Reader and assign it to the response body.
			resp.Body = io.NopCloser(bytes.NewBuffer(respBody))
		}()
		if err != nil {
			logger.WithError(err).Error("error recording graph analytics")
			return
		}
	}

	extractor := graphqlinternal.NewGraphStatsExtractor()
	stats, err := extractor.ExtractStats(string(body), string(respBody), spec.GraphQL.Schema)
	if err != nil {
		logger.WithError(err).Error("error recording graph analytics")
		return
	}
	rec.GraphQLStats = stats
}

func recordMCPDetails(rec *analytics.AnalyticsRecord, r *http.Request) {
	rec.MCPStats = analytics.MCPStats{
		IsMCP:            true,
		JSONRPCErrorCode: ctxGetJSONRPCErrorCode(r),
		JSONRPCMethod:    ctxGetMCPMethod(r),
		PrimitiveType:    ctxGetMCPPrimitiveType(r),
		PrimitiveName:    ctxGetMCPPrimitiveName(r),
	}
	if protocolContext := httpctx.GetMCPProtocolContext(r); protocolContext != nil {
		if rec.MCPStats.JSONRPCMethod == "" && protocolContext.Envelope != nil {
			rec.MCPStats.JSONRPCMethod = protocolContext.Envelope.Method
			rec.MCPStats.PrimitiveType = primitiveTypeForMethod(protocolContext.Envelope.Method)
		}
		rec.MCPStats.EffectiveProtocolVersion = protocolContext.EffectiveProtocolVersion
		rec.MCPStats.DeclaredProtocolVersion = protocolContext.DeclaredProtocolVersion
		rec.MCPStats.ProtocolVersionSource = string(protocolContext.ProtocolVersionSource)
	}
	recordMCPAggregatorOrigin(rec, r)
}

const traceTagPrefix = "trace-id-"

func (s *SuccessHandler) addTraceIDTag(reqCtx context.Context, tags []string) []string {
	if !s.Gw.GetConfig().OpenTelemetry.TracesEnabled() {
		return tags
	}
	if id := otel.ExtractTraceID(reqCtx); id != "" {
		tags = append(tags, traceTagPrefix+id)
	}
	return tags
}

func (s *SuccessHandler) RecordHit(r *http.Request, timing analytics.Latency, code int, responseCopy *http.Response, cached bool) {
	s.recordHit(r, timing, code, responseCopy, cached, nil)
}

// recordHit records the analytics hit. When sentHeader is not nil it is used as
// the header set of the recorded RawResponse instead of responseCopy.Header, so
// the recorded response reflects the headers that were sent to the client.
// responseCopy itself is never modified with sentHeader.
func (s *SuccessHandler) recordHit(r *http.Request, timing analytics.Latency, code int, responseCopy *http.Response, cached bool, sentHeader http.Header) {

	if s.Spec.DoNotTrack || ctxGetDoNotTrack(r) || skipsMCPAggregatorCatalogueHopRecord(r, code) {
		return
	}

	ip := request.RealIP(r)
	if s.Spec.GlobalConfig.StoreAnalytics(ip) {
		s.recordAnalytics(r, ip, timing, code, responseCopy, cached, sentHeader)
	}

	// Report in health check
	reportHealthValue(s.Spec, RequestLog, strconv.FormatInt(timing.Total, 10))
}

// recordAnalytics builds the analytics record of the hit and stores it.
func (s *SuccessHandler) recordAnalytics(r *http.Request, ip string, timing analytics.Latency, code int, responseCopy *http.Response, cached bool, sentHeader http.Header) {
	t := time.Now()

	// Track the key ID if it exists
	token := ctxGetAuthToken(r)

	// Track version data
	version := s.Spec.getVersionFromRequest(r)
	if version == "" {
		version = "Non Versioned"
	}

	// If OAuth, we need to grab it from the session, which may or may not exist
	oauthClientID := ""
	var alias string
	session := ctxGetSession(r)
	if session != nil {
		oauthClientID = session.OauthClientID
		alias = session.Alias
	}

	tags := s.recordTags(r, session, cached)

	rawRequest, rawResponse := s.rawRecordedPayload(r, responseCopy, sentHeader)

	trackEP := false
	trackedPath := r.URL.Path
	if p := ctxGetTrackedPath(r); p != "" {
		trackEP = true
		trackedPath = p
	}

	host := r.URL.Host
	if host == "" && s.Spec.target != nil {
		host = s.Spec.target.Host
	}

	record := analytics.AnalyticsRecord{
		Method:        r.Method,
		Host:          host,
		Path:          trackedPath,
		RawPath:       r.URL.Path,
		OriginalPath:  ctxGetOriginalRequestPath(r),
		ListenPath:    s.Spec.Proxy.ListenPath,
		ContentLength: r.ContentLength,
		UserAgent:     r.Header.Get(header.UserAgent),
		Day:           t.Day(),
		Month:         t.Month(),
		Year:          t.Year(),
		Hour:          t.Hour(),
		ResponseCode:  code,
		APIKey:        token,
		TimeStamp:     t,
		APIVersion:    version,
		APIName:       s.Spec.Name,
		APIID:         s.Spec.APIID,
		OrgID:         s.Spec.OrgID,
		OauthID:       oauthClientID,
		RequestTime:   timing.Total,
		RawRequest:    rawRequest,
		RawResponse:   rawResponse,
		IPAddress:     ip,
		Geo:           analytics.GeoData{},
		Network:       analytics.NetworkStats{},
		Latency:       timing,
		Tags:          tags,
		Alias:         alias,
		TrackPath:     trackEP,
		ExpireAt:      t,
	}

	if s.Spec.GlobalConfig.AnalyticsConfig.EnableGeoIP {
		record.GetGeo(ip, s.Gw.Analytics.GeoIPDB)
	}

	recordGraphDetails(&record, r, responseCopy, s.Spec)
	// skip tagging subgraph requests for graphpump, it only handles generated supergraph requests
	if s.Spec.GraphQL.Enabled && s.Spec.GraphQL.ExecutionMode != apidef.GraphQLExecutionModeSubgraph {
		record.Tags = append(record.Tags, "tyk-graph-analytics")
		record.ApiSchema = base64.StdEncoding.EncodeToString([]byte(s.Spec.GraphQL.Schema))
	}

	// An API-to-MCP proxy is MCP-managed without being marked MCP; its
	// records describe MCP traffic too.
	if s.Spec.IsMCPManaged() {
		recordMCPDetails(&record, r)
	}

	record.SetExpiry(s.analyticsExpiry())

	if s.Spec.GlobalConfig.AnalyticsConfig.NormaliseUrls.Enabled {
		NormalisePath(&record, &s.Spec.GlobalConfig)
	}

	if s.Spec.AnalyticsPlugin.Enabled {

		//send to plugin
		_ = s.Spec.AnalyticsPluginConfig.processRecord(&record)

	}

	err := s.Gw.Analytics.RecordHit(&record)
	if err != nil {
		log.WithError(err).Error("could not store analytic record")
	}
}

// recordTags returns the tags of the analytics record: session tags, tag
// headers, API tags, the cached-response tag and the trace ID tag.
func (s *SuccessHandler) recordTags(r *http.Request, session *user.SessionState, cached bool) []string {
	tags := make([]string, 0, estimateTagsCapacity(session, s.Spec))
	if session != nil {
		tags = append(tags, getSessionTags(session)...)
	}

	if len(s.Spec.TagHeaders) > 0 {
		tags = tagHeaders(r, s.Spec.TagHeaders, tags)
	}

	if len(s.Spec.Tags) > 0 {
		tags = append(tags, s.Spec.Tags...)
	}

	if cached {
		tags = append(tags, "cached-response")
	}

	return s.addTraceIDTag(r.Context(), tags)
}

// rawRecordedPayload returns the base64 encoded wire format of the request and
// of the response for the analytics record. Both are empty when the hit is not
// recorded in detail. When sentHeader is not nil it is recorded as the
// response headers, see recordHit.
func (s *SuccessHandler) rawRecordedPayload(r *http.Request, responseCopy *http.Response, sentHeader http.Header) (rawRequest, rawResponse string) {
	if !recordDetail(r, s.Spec) {
		return "", ""
	}

	rawRequest = getRawRequest(r, s.Spec)

	// responseCopy, unlike requestCopy, can be nil
	// here - if the response was cached in
	// mw_redis_cache, RecordHit gets passed a nil
	// response copy.
	// TODO: pass a copy of the cached response in
	// mw_redis_cache instead? is there a reason not
	// to include that in the analytics?
	if responseCopy == nil || responseCopy.Body == nil {
		return rawRequest, ""
	}

	// we need to delete the chunked transfer encoding header to avoid malformed body in our rawResponse
	httputil.RemoveResponseTransferEncoding(responseCopy, "chunked")

	responseContent, err := io.ReadAll(responseCopy.Body)
	if err != nil {
		log.Error("Couldn't read response body", err)
	}

	responseCopy.Body = respBodyReader(r, responseCopy)

	// Get the wire format representation
	var wireFormatRes bytes.Buffer
	if writeErr := writeRawResponse(&wireFormatRes, responseCopy, sentHeader); writeErr != nil {
		log.WithError(writeErr).Warning("Couldn't write the response for analytics")
	}
	responseCopy.Body = ioutil.NopCloser(bytes.NewBuffer(responseContent))

	return rawRequest, base64.StdEncoding.EncodeToString(wireFormatRes.Bytes())
}

// analyticsExpiry returns the expiry of the analytics record: the API setting,
// or the organisation data age when it is enforced and set.
func (s *SuccessHandler) analyticsExpiry() int64 {
	expiresAfter := s.Spec.ExpireAnalyticsAfter

	if s.Spec.GlobalConfig.EnforceOrgDataAge {
		orgExpireDataTime := s.OrgSessionExpiry(s.Spec.OrgID)

		if orgExpireDataTime > 0 {
			expiresAfter = orgExpireDataTime
		}
	}

	return expiresAfter
}

// classifyUpstreamError classifies upstream responses for structured access logs.
// Currently handles 5XX status codes; can be extended for other error classifications.
// If a classification was already set earlier in the request lifecycle (e.g. NHU from
// the load balancer director), it is preserved.
func (s *SuccessHandler) classifyUpstreamError(r *http.Request, statusCode int) {
	if statusCode >= 500 && statusCode <= 599 {
		// Don't overwrite a more specific classification set earlier (e.g. NHU).
		if ctx.GetErrorClassification(r) != nil {
			return
		}
		target := r.URL.Host
		if target == "" && s.Spec.target != nil {
			target = s.Spec.target.Host
		}
		errClass := tykerrors.ClassifyUpstreamResponse(statusCode, target)
		ctx.SetErrorClassification(r, errClass)
	}
}

// ServeHTTP will store the request details in the analytics store if necessary and proxy the request to it's
// final destination, this is invoked by the ProxyHandler or right at the start of a request chain if the URL
// Spec states the path is Ignored
func (s *SuccessHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) *http.Response {
	log.Debug("Started proxy")
	defer s.Base().UpdateRequestSession(r)

	// Make sure we get the correct target URL
	s.Spec.SanitizeProxyPaths(r)

	addVersionHeader(w, r, s.Spec.GlobalConfig)

	proxyWriter := w
	var mcpResponseObserver *mcpCompletionObserver
	if s.Spec.IsMCP() && !s.Spec.IsSyntheticMCPAdapter() {
		mcpResponseObserver, proxyWriter = observeMCPCompletion(w)
	}

	t1 := time.Now()
	var resp ProxyResponse
	if s.Spec.GraphQL.Enabled {
		resp = s.Proxy.ServeHTTPForCache(proxyWriter, r)
	} else {
		resp = s.Proxy.ServeHTTP(proxyWriter, r)
	}

	t2 := time.Now()
	if mcpResponseObserver != nil {
		if code, ok := jsonRPCCompletionErrorCode(mcpResponseObserver.observedBody()); ok {
			ctxSetJSONRPCErrorCode(r, code)
		}
	}
	proxyDuration := t2.Sub(t1)
	millisec := DurationToMillisecond(proxyDuration)
	log.Debug("Upstream request took (ms): ", millisec)

	if resp.Response != nil {
		upstreamMs := int64(DurationToMillisecond(resp.UpstreamLatency))

		// Calculate total time including all middlewares
		var totalMs int64
		requestStartTime := ctxGetRequestStartTime(r)
		if !requestStartTime.IsZero() {
			totalMs = int64(DurationToMillisecond(t2.Sub(requestStartTime)))
			log.Debugf("Request start time found (UTC): %s, total time: %dms", requestStartTime.UTC().Format(time.RFC3339), totalMs)
		} else {
			// Fallback to proxy duration if start time not set
			totalMs = int64(millisec)
			log.Debug("Request start time NOT found, using proxy duration as fallback")
		}

		latency := analytics.Latency{
			Total:    totalMs,
			Upstream: upstreamMs,
			Gateway:  totalMs - upstreamMs,
		}

		s.classifyUpstreamError(r, resp.Response.StatusCode)

		s.recordHit(r, latency, resp.Response.StatusCode, resp.Response, false, resp.sentHeader)
		s.RecordAccessLog(r, resp.Response, latency)

		s.Base().RecordMetrics(w, r, resp.Response.StatusCode, latency, resp.Response)
	}
	log.Debug("Done proxy")

	return nil
}

// ServeHTTPWithCache will store the request details in the analytics store if necessary and proxy the request to it's
// final destination, this is invoked by the ProxyHandler or right at the start of a request chain if the URL
// Spec states the path is Ignored Itwill also return a response object for the cache
func (s *SuccessHandler) ServeHTTPWithCache(w http.ResponseWriter, r *http.Request) ProxyResponse {

	// Make sure we get the correct target URL
	s.Spec.SanitizeProxyPaths(r)

	t1 := time.Now()
	inRes := s.Proxy.ServeHTTPForCache(w, r)
	t2 := time.Now()
	proxyDuration := t2.Sub(t1)
	millisec := DurationToMillisecond(proxyDuration)

	addVersionHeader(w, r, s.Spec.GlobalConfig)

	log.Debug("Upstream request took (ms): ", millisec)

	if inRes.Response != nil {
		upstreamMs := int64(DurationToMillisecond(inRes.UpstreamLatency))

		// Calculate total time including all middlewares
		var totalMs int64
		if requestStartTime := ctxGetRequestStartTime(r); !requestStartTime.IsZero() {
			totalMs = int64(DurationToMillisecond(t2.Sub(requestStartTime)))
		} else {
			// Fallback to proxy duration if start time not set
			totalMs = int64(millisec)
		}

		latency := analytics.Latency{
			Total:    totalMs,
			Upstream: upstreamMs,
			Gateway:  totalMs - upstreamMs,
		}

		s.classifyUpstreamError(r, inRes.Response.StatusCode)

		s.recordHit(r, latency, inRes.Response.StatusCode, inRes.Response, false, inRes.sentHeader)
		s.RecordAccessLog(r, inRes.Response, latency)

		s.Base().RecordMetrics(w, r, inRes.Response.StatusCode, latency, inRes.Response)
	}

	return inRes
}
