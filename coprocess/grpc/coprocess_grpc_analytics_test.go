package grpc

// Tests for TT-18239: when a coprocess (gRPC/Python/Lua) plugin ends a request
// early using return overrides, the headers sent to the client must also be
// present in the response recorded in AnalyticsRecord.RawResponse (AC4).

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/vmihailenco/msgpack.v2"

	"github.com/TykTechnologies/tyk-pump/analytics"
	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/gateway"
	"github.com/TykTechnologies/tyk/test"
)

const rawRespAnalyticsKey = "tyk-system-analytics"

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

func TestGRPCReturnOverrides_AnalyticsRecordsResponseHeaders(t *testing.T) {
	ts, cleanupFn := startTestServices(t)
	t.Cleanup(cleanupFn)

	newAPI := func(listenPath, hookName string) func(spec *gateway.APISpec) {
		return func(spec *gateway.APISpec) {
			spec.APIID = "raw-resp-" + hookName
			spec.OrgID = gateway.MockOrgID
			spec.Proxy.ListenPath = listenPath
			spec.Proxy.StripListenPath = true
			spec.UseKeylessAccess = true
			spec.EnableDetailedRecording = true
			spec.CustomMiddleware = apidef.MiddlewareSection{
				Driver: apidef.GrpcDriver,
				Pre: []apidef.MiddlewareDefinition{
					{Name: hookName},
				},
			}
		}
	}

	ts.Gw.BuildAndLoadAPI(
		newAPI("/raw-resp-overrides/", "testPreHookReturnOverrides"),
		newAPI("/raw-resp-overrides-error/", "testPreHookReturnOverridesError"),
		newAPI("/raw-resp-overrides-override-error/", "testPreHookReturnOverridesOverrideError"),
	)

	testCases := []struct {
		name         string
		path         string
		code         int
		pluginHeader string
	}{
		{
			name:         "status below 400 (request ends in the coprocess middleware)",
			path:         "/raw-resp-overrides/",
			code:         http.StatusOK,
			pluginHeader: "X-Override",
		},
		{
			name:         "status 400 or above (request ends in the error handler)",
			path:         "/raw-resp-overrides-error/",
			code:         http.StatusForbidden,
			pluginHeader: "X-Override-Error",
		},
		{
			name:         "status 400 or above with override_error (request ends in the coprocess middleware)",
			path:         "/raw-resp-overrides-override-error/",
			code:         http.StatusTeapot,
			pluginHeader: "X-Override-Error",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// drop anything recorded so far
			ts.Gw.Analytics.Flush()
			ts.Gw.Analytics.Store.GetAndDeleteSet(rawRespAnalyticsKey)

			resp, err := ts.Run(t, test.TestCase{
				Path:   tc.path,
				Method: http.MethodGet,
				Code:   tc.code,
			})
			require.NoError(t, err)
			require.NotEmpty(t, resp.Header.Get(tc.pluginHeader), "precondition: client must receive the override header")

			records := rawRespWaitForRecords(t, ts, 1)
			require.Len(t, records, 1)
			require.Equal(t, tc.code, records[0].ResponseCode)

			recorded := rawRespRecordedResponse(t, records[0])

			assert.Equal(t, resp.Header.Values(tc.pluginHeader), recorded.Header.Values(tc.pluginHeader),
				"override header %q received by the client must be recorded in analytics", tc.pluginHeader)
			assert.Equal(t, rawRespWithoutWireOnly(resp.Header), rawRespWithoutWireOnly(recorded.Header),
				"response headers recorded in analytics (actual) must match the headers received by the client (expected)")
		})
	}
}
