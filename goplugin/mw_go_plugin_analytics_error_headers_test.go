//go:build goplugin
// +build goplugin

package goplugin_test

import (
	"io"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/gateway"
	"github.com/TykTechnologies/tyk/header"
	"github.com/TykTechnologies/tyk/test"
)

func TestGoPlugin_ErrorResponseRecordedInAnalytics(t *testing.T) {
	ts := startRawRespGoPluginTest(t)

	ts.Gw.BuildAndLoadAPI(
		// MyPluginAuthCheck writes 401/403 with "X-Auth-Result: failed" and body
		// "auth failed" for an invalid token, without setting a Content-Type.
		rawRespGoPluginAPI("raw-resp-auth-check-fail", rawRespGoPluginAuth),
		// same, with a header added by an earlier (pre) hook
		rawRespGoPluginAPI("raw-resp-pre-auth-check-fail", func(spec *gateway.APISpec) {
			rawRespGoPluginAuth(spec)
			spec.CustomMiddleware.Pre = []apidef.MiddlewareDefinition{
				{Name: "MyPluginPre", Path: goPluginFilename()},
			}
		}),
	)

	testCases := []struct {
		name          string
		path          string
		token         string
		code          int
		expectHeaders []string
	}{
		{
			name:          "auth_check plugin rejects with 401",
			path:          "/raw-resp-auth-check-fail",
			token:         "unauthorized_token",
			code:          http.StatusUnauthorized,
			expectHeaders: []string{header.XAuthResult},
		},
		{
			name:          "auth_check plugin rejects with 403",
			path:          "/raw-resp-auth-check-fail",
			token:         "invalid",
			code:          http.StatusForbidden,
			expectHeaders: []string{header.XAuthResult},
		},
		{
			name:          "auth_check plugin rejects, header from pre hook is recorded too",
			path:          "/raw-resp-pre-auth-check-fail",
			token:         "unauthorized_token",
			code:          http.StatusUnauthorized,
			expectHeaders: []string{header.XAuthResult, header.XInitialURI},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ts.Gw.Analytics.Flush()
			ts.Gw.Analytics.Store.GetAndDeleteSet(rawRespAnalyticsKey)

			resp, err := ts.Run(t, test.TestCase{
				Path:      tc.path,
				Headers:   map[string]string{header.Authorization: tc.token},
				Code:      tc.code,
				BodyMatch: "auth failed",
			})
			require.NoError(t, err)

			records := rawRespWaitForRecords(t, ts, 1)
			require.Len(t, records, 1)
			assert.Equal(t, tc.code, records[0].ResponseCode)

			recorded := rawRespRecordedResponse(t, records[0])

			assert.Equal(t, tc.code, recorded.StatusCode, "recorded status must be the one the plugin sent")

			body, err := io.ReadAll(recorded.Body)
			require.NoError(t, err)
			assert.Equal(t, "auth failed", string(body), "recorded body must be the one the plugin sent")

			for _, name := range tc.expectHeaders {
				require.NotEmpty(t, resp.Header.Values(name), "precondition: client must receive header %q", name)
				assert.Equal(t, resp.Header.Values(name), recorded.Header.Values(name),
					"header %q received by the client must be recorded in analytics RawResponse", name)
			}

			// the plugin doesn't set Content-Type, net/http sniffs it on the wire
			assert.Equal(t, resp.Header.Values(header.ContentType), recorded.Header.Values(header.ContentType),
				"sniffed Content-Type received by the client must be recorded")

			assert.Equal(t, rawRespWithoutWireOnly(resp.Header), rawRespWithoutWireOnly(recorded.Header),
				"response headers recorded in analytics (actual) must match the headers received by the client (expected)")
		})
	}
}
