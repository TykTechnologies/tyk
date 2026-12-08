package gateway

// Tests for TT-18239: response headers written by the Gateway to the client
// during the request phase (CORS, API expiry/version headers, rate limit
// headers, request-phase plugins, ...) must be part of the response recorded
// in AnalyticsRecord.RawResponse (Dashboard Log Browser / Pump sinks).
//
// Every test compares the headers received by the HTTP client with the headers
// stored in RawResponse. Tests prefixed with "Regression" document behaviour
// that is already correct and must not change with the fix.

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk-pump/analytics"
	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/header"
	"github.com/TykTechnologies/tyk/internal/uuid"
	"github.com/TykTechnologies/tyk/test"
)

const (
	rawRespListenPath     = "/analytics-headers"
	rawRespUpstream       = "raw-resp-upstream"
	rawRespUpstreamCORS   = "raw-resp-upstream-cors"
	rawRespOrigin         = "http://example.com"
	rawRespVersionHeader  = "X-Tyk-Default-Version-Used"
	rawRespUpstreamHeader = "X-Upstream"
)

// rawResponseWireOnlyHeaders are headers which are either added by net/http
// when the response is written to the connection, or are written by
// http.Response.Write from struct fields rather than from Header. They are not
// part of the header set controlled by the Gateway, so they are excluded from
// the client vs. recorded comparison.
var rawResponseWireOnlyHeaders = []string{
	"Date",
	"Content-Length",
	"Transfer-Encoding",
	"Trailer",
	"Connection",
	"Keep-Alive",
}

type analyticsRecordCapture struct {
	mu      sync.Mutex
	records []analytics.AnalyticsRecord
}

// captureAnalyticsRecords switches the analytics handler into mock mode and
// collects every record passed to RecordHit.
func captureAnalyticsRecords(t *testing.T, ts *Test) *analyticsRecordCapture {
	t.Helper()

	c := &analyticsRecordCapture{}
	ts.Gw.Analytics.mockRecordHit = func(record *analytics.AnalyticsRecord) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.records = append(c.records, *record)
	}
	ts.Gw.Analytics.mockEnabled = true

	t.Cleanup(func() {
		ts.Gw.Analytics.mockEnabled = false
		ts.Gw.Analytics.mockRecordHit = nil
	})

	return c
}

func (c *analyticsRecordCapture) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.records = nil
}

func (c *analyticsRecordCapture) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.records)
}

// waitForSingle waits until exactly one record was captured and returns it.
// RecordHit is called after the response has been written, so the client may
// observe the response before the record exists.
func (c *analyticsRecordCapture) waitForSingle(t *testing.T) analytics.AnalyticsRecord {
	t.Helper()

	require.Eventually(t, func() bool { return c.count() >= 1 }, 5*time.Second, 10*time.Millisecond,
		"expected an analytics record to be produced")
	// give a potential (unexpected) second record a chance to show up
	time.Sleep(20 * time.Millisecond)

	c.mu.Lock()
	defer c.mu.Unlock()
	require.Len(t, c.records, 1, "expected exactly one analytics record")
	return c.records[0]
}

// recordedResponse decodes AnalyticsRecord.RawResponse into an *http.Response.
func recordedResponse(t *testing.T, record analytics.AnalyticsRecord) *http.Response {
	t.Helper()

	require.NotEmpty(t, record.RawResponse, "detailed recording is enabled, RawResponse must not be empty")

	raw, err := base64.StdEncoding.DecodeString(record.RawResponse)
	require.NoError(t, err)

	res, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(raw)), nil)
	require.NoError(t, err, "RawResponse must be a valid HTTP response, got: %q", string(raw))
	t.Cleanup(func() { _ = res.Body.Close() })

	return res
}

func withoutWireOnlyHeaders(h http.Header) http.Header {
	out := h.Clone()
	if out == nil {
		out = http.Header{}
	}
	for _, k := range rawResponseWireOnlyHeaders {
		out.Del(k)
	}
	return out
}

// assertRecordedHeadersMatchClient is the core assertion of TT-18239 (AC1):
// the response headers stored in analytics must be exactly the headers the
// client received (same keys, same values, same value order).
func assertRecordedHeadersMatchClient(t *testing.T, client, recorded http.Header) {
	t.Helper()

	assert.Equal(t, withoutWireOnlyHeaders(client), withoutWireOnlyHeaders(recorded),
		"response headers recorded in analytics (actual) must match the headers received by the client (expected)")
}

// assertHeaderRecorded asserts that a specific header was both received by the
// client and recorded with the same values. Gives a precise failure message in
// addition to the full parity assertion.
func assertHeaderRecorded(t *testing.T, name string, client, recorded http.Header) {
	t.Helper()

	require.NotEmpty(t, client.Values(name), "precondition: client must receive header %q", name)
	assert.Equal(t, client.Values(name), recorded.Values(name),
		"header %q received by the client must be recorded in analytics RawResponse", name)
}

func startRawRespTest(t *testing.T, confGen ...func(*config.Config)) *Test {
	t.Helper()

	ts := StartTest(func(c *config.Config) {
		c.AnalyticsConfig.EnableDetailedRecording = true
		c.VersionHeader = rawRespVersionHeader
		for _, gen := range confGen {
			gen(c)
		}
	})
	t.Cleanup(ts.Close)

	ts.AddDynamicHandler(rawRespUpstream, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(header.ContentType, header.ApplicationJSON)
		w.Header().Set(rawRespUpstreamHeader, "upstream-value")
		w.Header().Set("Cache-Control", "max-age=60")
		w.WriteHeader(http.StatusOK)
		_, err := w.Write([]byte(`{"upstream":true}`))
		assert.NoError(t, err)
	})

	ts.AddDynamicHandler(rawRespUpstreamCORS, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(header.ContentType, header.ApplicationJSON)
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set(rawRespUpstreamHeader, "upstream-value")
		w.WriteHeader(http.StatusOK)
		_, err := w.Write([]byte(`{"upstream":true}`))
		assert.NoError(t, err)
	})

	return ts
}

// rawRespAPI returns a single API generator (BuildAndLoadAPI creates one API
// per generator) proxying to the given dynamic upstream handler.
func rawRespAPI(upstream string, mods ...func(spec *APISpec)) func(spec *APISpec) {
	return func(spec *APISpec) {
		spec.APIID = "raw-resp"
		spec.Proxy.ListenPath = rawRespListenPath
		spec.Proxy.TargetURL = TestHttpAny + "/" + upstream
		spec.Proxy.StripListenPath = true
		spec.UseKeylessAccess = true
		spec.EnableDetailedRecording = true
		for _, mod := range mods {
			mod(spec)
		}
	}
}

func rawRespCORS(spec *APISpec) {
	spec.CORS = apidef.CORSConfig{
		Enable:         true,
		AllowedOrigins: []string{rawRespOrigin},
		AllowedMethods: []string{http.MethodGet},
		ExposedHeaders: []string{rawRespUpstreamHeader},
	}
}

func originHeaders() map[string]string {
	return map[string]string{"Origin": rawRespOrigin}
}

// TestAnalyticsRawResponse_RequestPhaseGatewayHeaders covers AC1, AC2 and AC5
// for headers the Gateway writes to the client before proxying.
func TestAnalyticsRawResponse_RequestPhaseGatewayHeaders(t *testing.T) {
	ts := startRawRespTest(t)
	records := captureAnalyticsRecords(t, ts)

	t.Run("CORS headers on a proxied request are recorded", func(t *testing.T) {
		ts.Gw.BuildAndLoadAPI(rawRespAPI(rawRespUpstream, rawRespCORS))
		records.reset()

		resp, err := ts.Run(t, test.TestCase{
			Path:    rawRespListenPath,
			Headers: originHeaders(),
			Code:    http.StatusOK,
		})
		require.NoError(t, err)

		recorded := recordedResponse(t, records.waitForSingle(t))

		assertHeaderRecorded(t, "Access-Control-Allow-Origin", resp.Header, recorded.Header)
		assertHeaderRecorded(t, "Access-Control-Expose-Headers", resp.Header, recorded.Header)
		assertHeaderRecorded(t, "Vary", resp.Header, recorded.Header)
		assertHeaderRecorded(t, rawRespUpstreamHeader, resp.Header, recorded.Header)
		assertRecordedHeadersMatchClient(t, resp.Header, recorded.Header)
	})

	t.Run("CORS header also sent by upstream: recorded value is the one sent to the client", func(t *testing.T) {
		// copyHeader/removeDuplicateCORSHeader drops the upstream CORS headers when
		// the Gateway already set them, so the client gets the Gateway value only.
		ts.Gw.BuildAndLoadAPI(rawRespAPI(rawRespUpstreamCORS, rawRespCORS))
		records.reset()

		resp, err := ts.Run(t, test.TestCase{
			Path:    rawRespListenPath,
			Headers: originHeaders(),
			Code:    http.StatusOK,
		})
		require.NoError(t, err)
		require.Equal(t, []string{rawRespOrigin}, resp.Header.Values("Access-Control-Allow-Origin"),
			"precondition: Gateway CORS value must win over the upstream one on the wire")

		recorded := recordedResponse(t, records.waitForSingle(t))

		assertHeaderRecorded(t, "Access-Control-Allow-Origin", resp.Header, recorded.Header)
		assertRecordedHeadersMatchClient(t, resp.Header, recorded.Header)
	})

	t.Run("x-tyk-api-expires header is recorded", func(t *testing.T) {
		ts.Gw.BuildAndLoadAPI(rawRespAPI(rawRespUpstream, func(spec *APISpec) {
			spec.Expiration = time.Now().AddDate(1, 0, 0).Format(apidef.ExpirationTimeFormat)
		}))
		records.reset()

		resp, err := ts.Run(t, test.TestCase{
			Path: rawRespListenPath,
			Code: http.StatusOK,
		})
		require.NoError(t, err)

		recorded := recordedResponse(t, records.waitForSingle(t))

		assertHeaderRecorded(t, XTykAPIExpires, resp.Header, recorded.Header)
		assertRecordedHeadersMatchClient(t, resp.Header, recorded.Header)
	})

	t.Run("default version header (version_header) is recorded", func(t *testing.T) {
		ts.Gw.BuildAndLoadAPI(rawRespAPI(rawRespUpstream, func(spec *APISpec) {
			// versioned API, version taken from the "version" header (see sampleAPI),
			// request without that header falls back to the default version.
			spec.VersionData.NotVersioned = false
			spec.VersionData.DefaultVersion = "v1"
		}))
		records.reset()

		resp, err := ts.Run(t, test.TestCase{
			Path: rawRespListenPath,
			Code: http.StatusOK,
		})
		require.NoError(t, err)

		recorded := recordedResponse(t, records.waitForSingle(t))

		assertHeaderRecorded(t, rawRespVersionHeader, resp.Header, recorded.Header)
		assertRecordedHeadersMatchClient(t, resp.Header, recorded.Header)
	})
}

// TestAnalyticsRawResponse_RateLimitHeadersMode covers AC5 for rate limit
// headers which, with rate_limit_response_headers=rate_limits, are written to
// the client in the request phase (SessionLimiter.ForwardMessage).
func TestAnalyticsRawResponse_RateLimitHeadersMode(t *testing.T) {
	ts := startRawRespTest(t, func(c *config.Config) {
		c.RateLimitResponseHeaders = config.SourceRateLimits
		c.EnableRedisRollingLimiter = true
	})
	records := captureAnalyticsRecords(t, ts)

	ts.Gw.BuildAndLoadAPI(rawRespAPI(rawRespUpstream, func(spec *APISpec) {
		spec.UseKeylessAccess = false
	}))
	key := CreateSession(ts.Gw)
	records.reset()

	resp, err := ts.Run(t, test.TestCase{
		Path:    rawRespListenPath,
		Headers: map[string]string{header.Authorization: key},
		Code:    http.StatusOK,
	})
	require.NoError(t, err)

	recorded := recordedResponse(t, records.waitForSingle(t))

	assertHeaderRecorded(t, header.XRateLimitLimit, resp.Header, recorded.Header)
	assertHeaderRecorded(t, header.XRateLimitRemaining, resp.Header, recorded.Header)
	assertHeaderRecorded(t, header.XRateLimitReset, resp.Header, recorded.Header)
	assertRecordedHeadersMatchClient(t, resp.Header, recorded.Header)
}

// TestAnalyticsRawResponse_ErrorResponse covers AC1/AC5 on the ErrorHandler
// path: headers written to the client before the request was rejected.
func TestAnalyticsRawResponse_ErrorResponse(t *testing.T) {
	ts := startRawRespTest(t)
	records := captureAnalyticsRecords(t, ts)

	ts.Gw.BuildAndLoadAPI(rawRespAPI(rawRespUpstream, rawRespCORS, func(spec *APISpec) {
		spec.UseKeylessAccess = false
	}))
	records.reset()

	// no credentials -> 401 from the auth middleware, CORS ran before it
	resp, err := ts.Run(t, test.TestCase{
		Path:    rawRespListenPath,
		Headers: originHeaders(),
		Code:    http.StatusUnauthorized,
	})
	require.NoError(t, err)

	record := records.waitForSingle(t)
	require.Equal(t, http.StatusUnauthorized, record.ResponseCode)
	recorded := recordedResponse(t, record)

	assertHeaderRecorded(t, "Access-Control-Allow-Origin", resp.Header, recorded.Header)
	assertRecordedHeadersMatchClient(t, resp.Header, recorded.Header)
}

// TestAnalyticsRawResponse_CacheHit covers AC1/AC5 on both the cache miss
// (proxied) and the cache hit (RedisCacheMiddleware) path.
//
// Redis is not flushed between test runs and the cache key is method + URL +
// client IP, so the listen path (and API ID) is unique per run: otherwise an
// entry cached by a previous run (cache_timeout=60s) would turn the "miss"
// request into a hit. Both requests are sent by the parent test, so each
// subtest can also be run on its own with -run.
func TestAnalyticsRawResponse_CacheHit(t *testing.T) {
	ts := startRawRespTest(t)
	records := captureAnalyticsRecords(t, ts)

	runID := uuid.NewHex()
	listenPath := rawRespListenPath + "-" + runID

	ts.Gw.BuildAndLoadAPI(rawRespAPI(rawRespUpstream, rawRespCORS, func(spec *APISpec) {
		spec.APIID = "raw-resp-cache-" + runID
		spec.Proxy.ListenPath = listenPath
		spec.CacheOptions.EnableCache = true
		spec.CacheOptions.CacheAllSafeRequests = true
		spec.CacheOptions.CacheTimeout = 60
	}))

	type step struct {
		name     string
		cached   bool
		resp     *http.Response
		recorded *http.Response
	}

	steps := []*step{
		{name: "cache miss (proxied)", cached: false},
		{name: "cache hit", cached: true},
	}

	for _, s := range steps {
		records.reset()

		resp, err := ts.Run(t, test.TestCase{
			Path:    listenPath,
			Headers: originHeaders(),
			Code:    http.StatusOK,
		})
		require.NoError(t, err, s.name)

		s.resp = resp
		s.recorded = recordedResponse(t, records.waitForSingle(t))
	}

	for _, s := range steps {
		t.Run(s.name, func(t *testing.T) {
			if s.cached {
				require.Equal(t, "1", s.resp.Header.Get(cachedResponseHeader), "precondition: response must come from cache")
			} else {
				require.Empty(t, s.resp.Header.Get(cachedResponseHeader), "precondition: response must not come from cache")
			}

			assertHeaderRecorded(t, "Access-Control-Allow-Origin", s.resp.Header, s.recorded.Header)
			assertRecordedHeadersMatchClient(t, s.resp.Header, s.recorded.Header)
		})
	}
}

// TestAnalyticsRawResponse_Regression documents behaviour that already works
// and must keep working after the fix (these subtests pass before the fix).
func TestAnalyticsRawResponse_Regression(t *testing.T) {
	t.Run("upstream and response-phase headers are recorded, removed headers are not", func(t *testing.T) {
		ts := startRawRespTest(t)
		records := captureAnalyticsRecords(t, ts)

		ts.Gw.BuildAndLoadAPI(rawRespAPI(rawRespUpstream, func(spec *APISpec) {
			spec.UseKeylessAccess = false
			UpdateAPIVersion(spec, "v1", func(v *apidef.VersionInfo) {
				v.UseExtendedPaths = true
				v.GlobalResponseHeaders = map[string]string{"X-Response-Phase": "injected"}
				v.GlobalResponseHeadersRemove = []string{"Cache-Control"}
			})
		}))
		key := CreateSession(ts.Gw)
		records.reset()

		resp, err := ts.Run(t, test.TestCase{
			Path:    rawRespListenPath,
			Headers: map[string]string{header.Authorization: key},
			Code:    http.StatusOK,
		})
		require.NoError(t, err)

		recorded := recordedResponse(t, records.waitForSingle(t))

		assertHeaderRecorded(t, rawRespUpstreamHeader, resp.Header, recorded.Header)
		assertHeaderRecorded(t, header.ContentType, resp.Header, recorded.Header)
		assertHeaderRecorded(t, "X-Response-Phase", resp.Header, recorded.Header)
		// quota headers (default rate_limit_response_headers=quotas) are set in HandleResponse
		assertHeaderRecorded(t, header.XRateLimitLimit, resp.Header, recorded.Header)
		assertHeaderRecorded(t, header.XRateLimitRemaining, resp.Header, recorded.Header)

		assert.Empty(t, resp.Header.Get("Cache-Control"), "precondition: header removed by response middleware")
		assert.Empty(t, recorded.Header.Get("Cache-Control"), "header removed before reaching the client must not be recorded")

		assertRecordedHeadersMatchClient(t, resp.Header, recorded.Header)
	})

	t.Run("status code and body are still recorded", func(t *testing.T) {
		ts := startRawRespTest(t)
		records := captureAnalyticsRecords(t, ts)

		ts.Gw.BuildAndLoadAPI(rawRespAPI(rawRespUpstream, rawRespCORS))
		records.reset()

		_, err := ts.Run(t, test.TestCase{
			Path:    rawRespListenPath,
			Headers: originHeaders(),
			Code:    http.StatusOK,
		})
		require.NoError(t, err)

		recorded := recordedResponse(t, records.waitForSingle(t))
		assert.Equal(t, http.StatusOK, recorded.StatusCode)

		var body bytes.Buffer
		_, err = body.ReadFrom(recorded.Body)
		require.NoError(t, err)
		assert.Equal(t, `{"upstream":true}`, body.String())
	})

	t.Run("RawResponse stays empty when detailed recording is disabled", func(t *testing.T) {
		ts := startRawRespTest(t, func(c *config.Config) {
			c.AnalyticsConfig.EnableDetailedRecording = false
		})
		records := captureAnalyticsRecords(t, ts)

		ts.Gw.BuildAndLoadAPI(rawRespAPI(rawRespUpstream, rawRespCORS, func(spec *APISpec) {
			spec.EnableDetailedRecording = false
		}))
		records.reset()

		_, err := ts.Run(t, test.TestCase{
			Path:    rawRespListenPath,
			Headers: originHeaders(),
			Code:    http.StatusOK,
		})
		require.NoError(t, err)

		record := records.waitForSingle(t)
		assert.Empty(t, record.RawResponse, "the fix must not start recording responses when detailed recording is off")
	})
}
