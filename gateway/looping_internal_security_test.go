package gateway

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/test"
)

// rawRequest sends target exactly as given in the request line, which
// test.TestCase cannot do for characters Go's HTTP client normalises.
func rawRequest(t *testing.T, base, target string) (int, string) {
	t.Helper()

	u, err := url.Parse(base)
	require.NoError(t, err)

	conn, err := net.Dial("tcp", u.Host)
	require.NoError(t, err)
	defer conn.Close()

	_, err = fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target, u.Host)
	require.NoError(t, err)

	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	return resp.StatusCode, string(body)
}

// An internal endpoint with no method covers every method, as an empty method
// does for the ignored, allow and block lists. It must refuse direct requests
// and accept loops, with and without an allow list.
func TestInternalEndpointWithoutMethod(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	load := func(t *testing.T, withAllowList bool) {
		t.Helper()
		ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
			version := spec.VersionData.Versions["v1"]
			paths := `{
				"use_extended_paths": true,
				"extended_paths": {
					"internal": [{"path": "/secret", "method": ""}],
					"url_rewrites": [{
						"path": "/entry", "match_pattern": "/entry", "method": "GET",
						"rewrite_to": "tyk://self/secret"
					}]`
			if withAllowList {
				paths += `,
					"white_list": [{"path": "/entry", "method_actions": {"GET": {"action": "no_action", "code": 200}}}]`
			}
			paths += `}}`
			require.NoError(t, json.Unmarshal([]byte(paths), &version))
			spec.VersionData.Versions["v1"] = version
			spec.Proxy.ListenPath = "/"
		})
	}

	for _, withAllowList := range []bool{false, true} {
		name := "without allow list"
		if withAllowList {
			name = "with allow list"
		}

		t.Run(name, func(t *testing.T) {
			load(t, withAllowList)

			_, _ = ts.Run(t, []test.TestCase{
				{Method: http.MethodGet, Path: "/secret", Code: http.StatusForbidden},
				{Method: http.MethodPost, Path: "/secret", Code: http.StatusForbidden},
				{Method: http.MethodGet, Path: "/entry", Code: http.StatusOK, BodyMatch: `"Url":"/secret"`},
			}...)
		})
	}
}

// The method, loop limit and limit checks of a looped request come from the
// rewrite target the API defines, never from what the client sends.
func TestLoopControlParamsAreNotClientControlled(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
		version := spec.VersionData.Versions["v1"]
		require.NoError(t, json.Unmarshal([]byte(`{
			"use_extended_paths": true,
			"extended_paths": {
				"internal": [
					{"path": "/secret/{id}", "method": "GET"},
					{"path": "/secret/{id}", "method": "DELETE"}
				],
				"url_rewrites": [
					{
						"path": "/items/{rest}", "match_pattern": "/items/(.*)", "method": "GET",
						"rewrite_to": "tyk://self/secret/$1"
					},
					{
						"path": "/remove/{rest}", "match_pattern": "/remove/(.*)", "method": "GET",
						"rewrite_to": "tyk://self/secret/$1?method=DELETE"
					},
					{
						"path": "/routed/{rest}", "match_pattern": "/routed/(.*)", "method": "GET",
						"rewrite_to": "tyk://self/secret/$1",
						"triggers": [{
							"on": "any",
							"options": {"header_matches": {"X-Remove": {"match_rx": "yes"}}},
							"rewrite_to": "tyk://self/secret/$1?method=DELETE"
						}]
					},
					{
						"path": "/ctx/{rest}", "match_pattern": "/ctx/(.*)", "method": "GET",
						"rewrite_to": "tyk://self/secret/x?note=$tyk_context.headers_X_Note"
					},
					{
						"path": "/loop/{rest}", "match_pattern": "/loop/(.*)", "method": "GET",
						"rewrite_to": "tyk://self/loop/$1"
					},
					{
						"path": "/upper/{rest}", "match_pattern": "/upper/(.*)", "method": "GET",
						"rewrite_to": "TYK://self/secret/$1"
					}
				]
			}
		}`), &version))
		spec.VersionData.Versions["v1"] = version
		spec.Proxy.ListenPath = "/"
		spec.EnableContextVars = true
	})

	t.Run("capture group cannot change the method", func(t *testing.T) {
		_, _ = ts.Run(t, []test.TestCase{
			{Method: http.MethodGet, Path: "/items/42?method=DELETE", Code: http.StatusOK, BodyMatch: `"Method":"GET"`},
			{Method: http.MethodGet, Path: "/items/42%3Fmethod%3DDELETE", Code: http.StatusOK, BodyMatch: `"Method":"GET"`},
		}...)
	})

	t.Run("a context variable cannot change the method", func(t *testing.T) {
		_, _ = ts.Run(t, test.TestCase{
			Method: http.MethodGet, Path: "/ctx/a",
			Headers: map[string]string{"X-Note": "http&method=DELETE"},
			Code:    http.StatusOK, BodyMatch: `"Method":"GET"`,
		})
	})

	// Go's HTTP client never sends a fragment, but a raw request line can carry
	// a literal "#", which then reaches the capture group.
	t.Run("a fragment in the request line cannot carry control params", func(t *testing.T) {
		for target, want := range map[string]string{
			"/items/42?method=DELETE#;":     `"Method":"GET"`,
			"/items/42?x=1&method=DELETE#;": `"Method":"GET"`,
			"/loop/a?loop_limit=50#;":       "Found more than 5 loops",
			"/remove/42?method=GET#;":       `"Method":"DELETE"`,
		} {
			_, body := rawRequest(t, ts.URL, target)
			require.Contains(t, body, want, target)
		}
	})

	t.Run("an upper case loop scheme in the template is still covered", func(t *testing.T) {
		_, body := rawRequest(t, ts.URL, "/upper/42?method=DELETE")
		require.Contains(t, body, `"Url":"/secret/42"`)
		require.Contains(t, body, `"Method":"GET"`)
	})

	t.Run("capture group cannot raise the loop limit", func(t *testing.T) {
		_, _ = ts.Run(t, test.TestCase{
			Method: http.MethodGet, Path: "/loop/a?loop_limit=50",
			Code:      http.StatusInternalServerError,
			BodyMatch: "Found more than 5 loops",
		})
	})

	t.Run("method set in the rewrite target still applies", func(t *testing.T) {
		_, _ = ts.Run(t, test.TestCase{
			Method: http.MethodGet, Path: "/remove/42",
			Code: http.StatusOK, BodyMatch: `"Method":"DELETE"`,
		})
	})

	t.Run("method set in the matched trigger's target applies", func(t *testing.T) {
		_, _ = ts.Run(t, []test.TestCase{
			{
				Method: http.MethodGet, Path: "/routed/42",
				Headers: map[string]string{"X-Remove": "yes"},
				Code:    http.StatusOK, BodyMatch: `"Method":"DELETE"`,
			},
			{Method: http.MethodGet, Path: "/routed/42", Code: http.StatusOK, BodyMatch: `"Method":"GET"`},
			{Method: http.MethodGet, Path: "/routed/42?method=DELETE", Code: http.StatusOK, BodyMatch: `"Method":"GET"`},
		}...)
	})
}

// A client cannot start a loop itself by sending a tyk:// URL as an
// absolute-form request target.
func TestClientCannotSendLoopURL(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
		version := spec.VersionData.Versions["v1"]
		require.NoError(t, json.Unmarshal([]byte(`{
			"use_extended_paths": true,
			"extended_paths": {"internal": [{"path": "/secret", "method": "DELETE"}]}
		}`), &version))
		spec.VersionData.Versions["v1"] = version
		spec.Proxy.ListenPath = "/"
	})

	for _, target := range []string{
		"tyk://self/secret?method=DELETE",
		"TYK://self/secret?method=DELETE",
		"tyk-internal://self/secret",
		"ws://example.com/secret",
	} {
		code, body := rawRequest(t, ts.URL, target)
		require.Equal(t, http.StatusBadRequest, code, target)
		require.NotContains(t, body, `"Method"`, target)
	}

	code, body := rawRequest(t, ts.URL, "http://example.com/open")
	require.Equal(t, http.StatusOK, code)
	require.Contains(t, body, `"Method":"GET"`)
}
