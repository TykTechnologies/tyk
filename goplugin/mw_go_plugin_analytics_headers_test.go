//go:build goplugin
// +build goplugin

package goplugin_test

// Tests for TT-18239: response headers written by Go plugins in request-phase
// hooks (pre, auth_check, post_key_auth, post, per-endpoint) must be recorded
// in AnalyticsRecord.RawResponse exactly as they were sent to the client.
//
// The plugins come from ./test/goplugins/test_goplugin.go (no new symbols),
// build them with `make build-plugins` (or `task test:plugins`) first.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/vmihailenco/msgpack.v2"

	"github.com/TykTechnologies/tyk-pump/analytics"
	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/apidef/oas"
	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/gateway"
	"github.com/TykTechnologies/tyk/header"
	"github.com/TykTechnologies/tyk/test"
)

const (
	rawRespAnalyticsKey = "tyk-system-analytics"
	rawRespUpstream     = "raw-resp-goplugin-upstream"
)

// headers added by net/http on the wire or written by http.Response.Write
// from struct fields; not part of the header set controlled by the Gateway.
var rawRespWireOnlyHeaders = []string{"Date", "Content-Length", "Transfer-Encoding", "Trailer", "Connection", "Keep-Alive"}

func rawRespWaitForRecords(t *testing.T, ts *gateway.Test, n int) []analytics.AnalyticsRecord {
	t.Helper()

	// RecordHit happens after the response was written; give it a moment
	// before the first Flush so the record is not dropped while stopping.
	time.Sleep(50 * time.Millisecond)

	var records []analytics.AnalyticsRecord
	require.Eventually(t, func() bool {
		ts.Gw.Analytics.Flush()
		for _, raw := range ts.Gw.Analytics.Store.GetAndDeleteSet(rawRespAnalyticsKey) {
			var record analytics.AnalyticsRecord
			if err := msgpack.Unmarshal([]byte(raw.(string)), &record); err == nil {
				records = append(records, record)
			}
		}
		return len(records) >= n
	}, 5*time.Second, 100*time.Millisecond, "expected %d analytics record(s)", n)

	return records
}

func rawRespRecordedResponse(t *testing.T, record analytics.AnalyticsRecord) *http.Response {
	t.Helper()

	require.NotEmpty(t, record.RawResponse, "detailed recording is enabled, RawResponse must not be empty")
	raw, err := base64.StdEncoding.DecodeString(record.RawResponse)
	require.NoError(t, err)

	res, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(raw)), nil)
	require.NoError(t, err, "RawResponse must be a valid HTTP response, got: %q", string(raw))
	t.Cleanup(func() { _ = res.Body.Close() })

	return res
}

func rawRespWithoutWireOnly(h http.Header) http.Header {
	out := h.Clone()
	if out == nil {
		out = http.Header{}
	}
	for _, k := range rawRespWireOnlyHeaders {
		out.Del(k)
	}
	return out
}

// rawRespRunAndCompare sends a request, waits for its analytics record and
// asserts that every header in expectHeaders, and the full header set, match
// between the client response and the recorded RawResponse.
func rawRespRunAndCompare(t *testing.T, ts *gateway.Test, tc test.TestCase, expectHeaders ...string) {
	t.Helper()

	ts.Gw.Analytics.Flush()
	ts.Gw.Analytics.Store.GetAndDeleteSet(rawRespAnalyticsKey)

	resp, err := ts.Run(t, tc)
	require.NoError(t, err)

	records := rawRespWaitForRecords(t, ts, 1)
	require.Len(t, records, 1)
	recorded := rawRespRecordedResponse(t, records[0])

	for _, name := range expectHeaders {
		require.NotEmpty(t, resp.Header.Values(name), "precondition: client must receive header %q", name)
		assert.Equal(t, resp.Header.Values(name), recorded.Header.Values(name),
			"header %q received by the client must be recorded in analytics RawResponse", name)
	}

	assert.Equal(t, rawRespWithoutWireOnly(resp.Header), rawRespWithoutWireOnly(recorded.Header),
		"response headers recorded in analytics (actual) must match the headers received by the client (expected)")
}

func startRawRespGoPluginTest(t *testing.T) *gateway.Test {
	t.Helper()

	ts := gateway.StartTest(func(c *config.Config) {
		c.PublicKeyPath = ""
		c.AnalyticsConfig.EnableDetailedRecording = true
	})
	t.Cleanup(ts.Close)

	upstream := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(header.ContentType, header.ApplicationJSON)
		w.Header().Set("X-Upstream", "upstream-value")
		// same key as the one added by MyPluginPerPathFoo, to verify merging (AC3)
		w.Header().Set("X-Foo", "upstream-foo")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"upstream":true}`))
	}
	ts.AddDynamicHandler(rawRespUpstream, upstream)
	ts.AddDynamicHandler(rawRespUpstream+"/bar", upstream)

	return ts
}

func rawRespGoPluginAPI(apiID string, mod func(spec *gateway.APISpec)) func(spec *gateway.APISpec) {
	return func(spec *gateway.APISpec) {
		spec.APIID = apiID
		spec.Proxy.ListenPath = "/" + apiID
		spec.Proxy.TargetURL = gateway.TestHttpAny + "/" + rawRespUpstream
		spec.Proxy.StripListenPath = true
		spec.UseKeylessAccess = true
		spec.UseStandardAuth = false
		spec.EnableDetailedRecording = true
		mod(spec)
	}
}

func rawRespGoPluginAuth(spec *gateway.APISpec) {
	spec.UseKeylessAccess = false
	spec.UseGoPluginAuth = true
	spec.CustomMiddleware.Driver = apidef.GoPluginDriver
	spec.CustomMiddleware.AuthCheck = apidef.MiddlewareDefinition{
		Name: "MyPluginAuthCheck",
		Path: goPluginFilename(),
	}
}

// TestGoPlugin_RequestPhaseHeadersRecordedInAnalytics covers AC1, AC2 and AC3.
func TestGoPlugin_RequestPhaseHeadersRecordedInAnalytics(t *testing.T) {
	ts := startRawRespGoPluginTest(t)

	ts.Gw.BuildAndLoadAPI(
		rawRespGoPluginAPI("raw-resp-pre", func(spec *gateway.APISpec) {
			spec.CustomMiddleware = apidef.MiddlewareSection{
				Driver: apidef.GoPluginDriver,
				Pre:    []apidef.MiddlewareDefinition{{Name: "MyPluginPre", Path: goPluginFilename()}},
			}
		}),
		rawRespGoPluginAPI("raw-resp-auth-check", rawRespGoPluginAuth),
		rawRespGoPluginAPI("raw-resp-post-key-auth", func(spec *gateway.APISpec) {
			rawRespGoPluginAuth(spec)
			spec.CustomMiddleware.PostKeyAuth = []apidef.MiddlewareDefinition{
				{Name: "MyPluginPostKeyAuth", Path: goPluginFilename()},
			}
		}),
		rawRespGoPluginAPI("raw-resp-post", func(spec *gateway.APISpec) {
			spec.CustomMiddleware = apidef.MiddlewareSection{
				Driver: apidef.GoPluginDriver,
				// MyPluginPerPathFoo adds "X-Foo: foo" and lets the request continue
				Post: []apidef.MiddlewareDefinition{{Name: "MyPluginPerPathFoo", Path: goPluginFilename()}},
			}
		}),
		rawRespGoPluginAPI("raw-resp-per-path", func(spec *gateway.APISpec) {
			v := spec.VersionData.Versions["v1"]
			v.UseExtendedPaths = true
			v.ExtendedPaths.GoPlugin = []apidef.GoPluginMeta{{
				Path:       "/bar",
				Method:     http.MethodGet,
				PluginPath: goPluginFilename(),
				SymbolName: "MyPluginPerPathBar",
			}}
			spec.VersionData.Versions["v1"] = v
		}),
		rawRespGoPluginAPI("raw-resp-all-hooks", func(spec *gateway.APISpec) {
			rawRespGoPluginAuth(spec)
			spec.CustomMiddleware.Pre = []apidef.MiddlewareDefinition{
				{Name: "MyPluginPre", Path: goPluginFilename()},
			}
			spec.CustomMiddleware.PostKeyAuth = []apidef.MiddlewareDefinition{
				{Name: "MyPluginPostKeyAuth", Path: goPluginFilename()},
			}
			spec.CustomMiddleware.Post = []apidef.MiddlewareDefinition{
				{Name: "MyPluginPerPathFoo", Path: goPluginFilename()},
			}
		}),
	)

	auth := map[string]string{header.Authorization: "abc"}

	t.Run("pre hook", func(t *testing.T) {
		rawRespRunAndCompare(t, ts, test.TestCase{Path: "/raw-resp-pre", Code: http.StatusOK},
			header.XInitialURI, "X-Upstream")
	})

	t.Run("auth_check hook", func(t *testing.T) {
		rawRespRunAndCompare(t, ts, test.TestCase{Path: "/raw-resp-auth-check", Headers: auth, Code: http.StatusOK},
			header.XAuthResult, "X-Upstream")
	})

	t.Run("post_key_auth hook", func(t *testing.T) {
		rawRespRunAndCompare(t, ts, test.TestCase{Path: "/raw-resp-post-key-auth", Headers: auth, Code: http.StatusOK},
			header.XSessionAlias, "X-Upstream")
	})

	t.Run("post hook, header also sent by upstream is merged (AC3)", func(t *testing.T) {
		// client receives both values: the plugin one first, then the upstream one
		rawRespRunAndCompare(t, ts, test.TestCase{Path: "/raw-resp-post", Code: http.StatusOK},
			"X-Foo", "X-Upstream")
	})

	t.Run("endpoint-level go_plugin", func(t *testing.T) {
		rawRespRunAndCompare(t, ts, test.TestCase{Path: "/raw-resp-per-path/bar", Method: http.MethodGet, Code: http.StatusOK},
			"X-Bar", "X-Upstream")
	})

	t.Run("all request-phase hooks together", func(t *testing.T) {
		rawRespRunAndCompare(t, ts, test.TestCase{Path: "/raw-resp-all-hooks", Headers: auth, Code: http.StatusOK},
			header.XInitialURI, header.XAuthResult, header.XSessionAlias, "X-Foo", "X-Upstream")
	})
}

// TestGoPlugin_OASRequestPhaseHeadersRecordedInAnalytics is the reproduction
// from the ticket (OAS API, plugin adding headers with rw.Header().Add).
func TestGoPlugin_OASRequestPhaseHeadersRecordedInAnalytics(t *testing.T) {
	ts := startRawRespGoPluginTest(t)

	const oasDocTitle = "TT-18239 OAS Documentation"

	oasDoc := oas.OAS{}
	oasDoc.OpenAPI = "3.0.3"
	oasDoc.Info = &openapi3.Info{
		Version: "1",
		Title:   oasDocTitle,
	}
	oasDoc.Paths = openapi3.NewPaths()
	oasDoc.SetTykExtension(&oas.XTykAPIGateway{})
	require.NoError(t, oasDoc.Validate(context.Background()))

	ts.Gw.BuildAndLoadAPI(func(spec *gateway.APISpec) {
		spec.IsOAS = true
		spec.OAS = oasDoc
		spec.Proxy.ListenPath = "/raw-resp-oas-goplugin/"
		spec.UseKeylessAccess = true
		spec.UseStandardAuth = false
		spec.EnableDetailedRecording = true
		spec.CustomMiddleware = apidef.MiddlewareSection{
			Driver: apidef.GoPluginDriver,
			Pre: []apidef.MiddlewareDefinition{
				{Name: "MyPluginAccessingOASAPI", Path: goPluginFilename()},
			},
		}
	})

	rawRespRunAndCompare(t, ts, test.TestCase{Path: "/raw-resp-oas-goplugin/get", Code: http.StatusOK},
		"X-OAS-Doc-Title", "X-My-Plugin-Accessing-OAS-API")
}

// TestGoPlugin_EarlyResponseHeadersRecordedInAnalytics_Regression documents
// the Go plugin early-exit path which already records rw.Header()
// (customResponseWriter.getHttpResponse). Expected to pass before the fix.
func TestGoPlugin_EarlyResponseHeadersRecordedInAnalytics_Regression(t *testing.T) {
	ts := startRawRespGoPluginTest(t)

	ts.Gw.BuildAndLoadAPI(rawRespGoPluginAPI("raw-resp-early-exit", func(spec *gateway.APISpec) {
		spec.CustomMiddleware = apidef.MiddlewareSection{
			Driver: apidef.GoPluginDriver,
			Pre:    []apidef.MiddlewareDefinition{{Name: "MyPluginPre", Path: goPluginFilename()}},
			// MyPluginPost writes the response itself, the upstream is not called
			Post: []apidef.MiddlewareDefinition{{Name: "MyPluginPost", Path: goPluginFilename()}},
		}
	}))

	rawRespRunAndCompare(t, ts, test.TestCase{Path: "/raw-resp-early-exit", Code: http.StatusOK},
		header.XInitialURI, "X-Plugin-Data", header.ContentType)
}
