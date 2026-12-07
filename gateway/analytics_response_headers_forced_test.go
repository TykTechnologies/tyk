package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/apidef/oas"
	"github.com/TykTechnologies/tyk/header"
	"github.com/TykTechnologies/tyk/test"
)

const (
	tt18239MockHeader    = "X-Mock"
	tt18239VirtualHeader = "X-Virtual"
	tt18239VirtualPath   = "/tt18239-virtual"
	tt18239MockPath      = "/tt18239-mock"
)

const tt18239VirtualJS = `
function tt18239Virtual(request, session, config) {
	var resp = {
		Body: "{\"virtual\":true}",
		Headers: {
			"Content-Type": "application/json",
			"X-Virtual": "virtual-value"
		},
		Code: 202
	}
	return TykJsResponse(resp, session.meta_data)
}
`

func tt18239MockOAS(t *testing.T) oas.OAS {
	t.Helper()

	const operationID = "tt18239Mock"

	oasDoc := oas.OAS{}
	oasDoc.OpenAPI = "3.0.3"
	oasDoc.Info = &openapi3.Info{Version: "1", Title: "TT-18239 mock"}

	desc := "desc"
	responses := openapi3.NewResponses()
	responses.Delete("default")
	responses.Set("200", &openapi3.ResponseRef{Value: &openapi3.Response{Description: &desc}})

	paths := openapi3.NewPaths()
	paths.Set(tt18239MockPath, &openapi3.PathItem{
		Get: &openapi3.Operation{OperationID: operationID, Responses: responses},
	})
	oasDoc.Paths = paths
	require.NoError(t, oasDoc.Validate(context.Background()))

	cors := &oas.CORS{}
	cors.Fill(apidef.CORSConfig{
		Enable:         true,
		AllowedOrigins: []string{tt18239Origin},
		AllowedMethods: []string{http.MethodGet},
		ExposedHeaders: []string{tt18239MockHeader},
	})

	oasDoc.SetTykExtension(&oas.XTykAPIGateway{
		Middleware: &oas.Middleware{
			Global: &oas.Global{CORS: cors},
			Operations: oas.Operations{
				operationID: {
					MockResponse: &oas.MockResponse{
						Enabled: true,
						Code:    http.StatusTeapot,
						Body:    `{"mock":true}`,
						Headers: []oas.Header{
							{Name: header.ContentType, Value: header.ApplicationJSON},
							{Name: tt18239MockHeader, Value: "mock-value"},
						},
					},
				},
			},
		},
	})

	return oasDoc
}

// TestAnalyticsRawResponse_MockResponse covers OAS mock responses, which are
// recorded by mockResponseMiddleware (realHitRecorder.hit).
func TestAnalyticsRawResponse_MockResponse(t *testing.T) {
	ts := startTT18239Test(t)
	records := captureAnalyticsRecords(t, ts)

	oasDoc := tt18239MockOAS(t)
	ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
		spec.APIID = "tt18239-mock"
		spec.Proxy.ListenPath = "/"
		spec.UseKeylessAccess = true
		spec.EnableDetailedRecording = true
		spec.IsOAS = true
		spec.OAS = oasDoc
		// keep the classic definition in line with the OAS one
		tt18239CORS(spec)
		spec.CORS.ExposedHeaders = []string{tt18239MockHeader}
	})
	records.reset()

	resp, err := ts.Run(t, test.TestCase{
		Path:      tt18239MockPath,
		Headers:   originHeaders(),
		Code:      http.StatusTeapot,
		BodyMatch: `{"mock":true}`,
	})
	require.NoError(t, err)

	record := records.waitForSingle(t)
	assert.Equal(t, http.StatusTeapot, record.ResponseCode)
	recorded := recordedResponse(t, record)

	assertHeaderRecorded(t, "Access-Control-Allow-Origin", resp.Header, recorded.Header)
	assertHeaderRecorded(t, "Access-Control-Expose-Headers", resp.Header, recorded.Header)
	assertHeaderRecorded(t, tt18239MockHeader, resp.Header, recorded.Header)
	assertRecordedHeadersMatchClient(t, resp.Header, recorded.Header)
}

// TestAnalyticsRawResponse_VirtualEndpoint covers virtual endpoints, which are
// recorded by VirtualEndpoint.ServeHTTPForCache.
func TestAnalyticsRawResponse_VirtualEndpoint(t *testing.T) {
	ts := startTT18239Test(t)
	records := captureAnalyticsRecords(t, ts)

	ts.Gw.BuildAndLoadAPI(tt18239API(tt18239Upstream, tt18239CORS, func(spec *APISpec) {
		spec.Proxy.ListenPath = "/"
		spec.Proxy.StripListenPath = false
		spec.CORS.ExposedHeaders = []string{tt18239VirtualHeader}
		spec.CustomMiddleware.Driver = apidef.OttoDriver
		UpdateAPIVersion(spec, "v1", func(v *apidef.VersionInfo) {
			v.UseExtendedPaths = true
			v.ExtendedPaths.Virtual = []apidef.VirtualMeta{{
				ResponseFunctionName: "tt18239Virtual",
				FunctionSourceType:   apidef.UseBlob,
				FunctionSourceURI:    base64.StdEncoding.EncodeToString([]byte(tt18239VirtualJS)),
				Path:                 tt18239VirtualPath,
				Method:               http.MethodGet,
			}}
		})
	}))
	records.reset()

	resp, err := ts.Run(t, test.TestCase{
		Path:      tt18239VirtualPath,
		Headers:   originHeaders(),
		Code:      http.StatusAccepted,
		BodyMatch: `{"virtual":true}`,
	})
	require.NoError(t, err)

	record := records.waitForSingle(t)
	assert.Equal(t, http.StatusAccepted, record.ResponseCode)
	recorded := recordedResponse(t, record)

	assertHeaderRecorded(t, "Access-Control-Allow-Origin", resp.Header, recorded.Header)
	assertHeaderRecorded(t, "Access-Control-Expose-Headers", resp.Header, recorded.Header)
	assertHeaderRecorded(t, tt18239VirtualHeader, resp.Header, recorded.Header)
	assertRecordedHeadersMatchClient(t, resp.Header, recorded.Header)

	var body bytes.Buffer
	_, err = body.ReadFrom(recorded.Body)
	require.NoError(t, err)
	assert.Equal(t, `{"virtual":true}`, body.String())
}

// TestCustomResponseWriter_SentHeaderSnapshot covers the snapshot handed to the
// ErrorHandler when a Go plugin writes an error response itself (AC4). Uses a
// real HTTP server, as httptest.ResponseRecorder doesn't sniff Content-Type the
// way net/http does. Runs without building Go plugins.
func TestCustomResponseWriter_SentHeaderSnapshot(t *testing.T) {
	// serve runs plugin with a customResponseWriter on a real server and returns
	// the headers received by the client and the writer used by the plugin.
	serve := func(t *testing.T, copyData bool, plugin func(w http.ResponseWriter)) (http.Header, []byte, *customResponseWriter) {
		t.Helper()

		writers := make(chan *customResponseWriter, 1)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			cw := &customResponseWriter{ResponseWriter: w, copyData: copyData}
			defer func() { writers <- cw }()
			plugin(cw)
		}))
		t.Cleanup(srv.Close)

		resp, err := http.Get(srv.URL)
		require.NoError(t, err)
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)

		return resp.Header, body, <-writers
	}

	t.Run("headers set before WriteHeader are captured, later changes are not", func(t *testing.T) {
		client, _, w := serve(t, true, func(w http.ResponseWriter) {
			w.Header().Set("X-Earlier-Middleware", "cors-like")
			w.Header().Set(header.ContentType, header.ApplicationJSON)
			w.Header().Set(header.XAuthResult, "failed")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"auth failed"}`))
			w.Header().Set("X-After-Write", "not-sent")
		})

		require.Empty(t, client.Get("X-After-Write"), "precondition: header set after write is not sent")
		assert.Equal(t, withoutWireOnlyHeaders(client), withoutWireOnlyHeaders(w.sentHeader))
	})

	t.Run("sniffed Content-Type is recorded like net/http sends it", func(t *testing.T) {
		client, _, w := serve(t, true, func(w http.ResponseWriter) {
			w.Header().Set(header.XAuthResult, "failed")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("auth failed"))
		})

		require.Equal(t, "text/plain; charset=utf-8", client.Get(header.ContentType),
			"precondition: net/http sniffs the Content-Type")
		assert.Equal(t, withoutWireOnlyHeaders(client), withoutWireOnlyHeaders(w.sentHeader))
	})

	t.Run("implicit 200 on Write", func(t *testing.T) {
		client, _, w := serve(t, true, func(w http.ResponseWriter) {
			w.Header().Set("X-Plugin", "value")
			_, _ = w.Write([]byte(`<html></html>`))
		})

		assert.Equal(t, withoutWireOnlyHeaders(client), withoutWireOnlyHeaders(w.sentHeader))
	})

	t.Run("no sniffing without body", func(t *testing.T) {
		client, _, w := serve(t, true, func(w http.ResponseWriter) {
			w.WriteHeader(http.StatusUnauthorized)
		})

		require.Empty(t, client.Values(header.ContentType), "precondition: no Content-Type without body")
		assert.Equal(t, withoutWireOnlyHeaders(client), withoutWireOnlyHeaders(w.sentHeader))
	})

	t.Run("nothing captured without detailed recording", func(t *testing.T) {
		_, _, w := serve(t, false, func(w http.ResponseWriter) {
			w.Header().Set("X-Plugin", "value")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("auth failed"))
		})

		assert.Nil(t, w.sentHeader)
	})

	t.Run("recorded response carries status, headers and body", func(t *testing.T) {
		client, clientBody, w := serve(t, true, func(w http.ResponseWriter) {
			w.Header().Set(header.XAuthResult, "failed")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("auth failed"))
		})

		res := w.getHttpResponse(httptest.NewRequest(http.MethodGet, "/", nil))
		res.Header = w.sentHeader

		var raw bytes.Buffer
		require.NoError(t, writeRawResponse(&raw, res, nil))

		parsed, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(raw.Bytes())), nil)
		require.NoError(t, err)
		defer parsed.Body.Close()

		assert.Equal(t, http.StatusUnauthorized, parsed.StatusCode)
		assert.Equal(t, withoutWireOnlyHeaders(client), withoutWireOnlyHeaders(parsed.Header))
		body, err := io.ReadAll(parsed.Body)
		require.NoError(t, err)
		assert.Equal(t, string(clientBody), string(body))
	})
}
