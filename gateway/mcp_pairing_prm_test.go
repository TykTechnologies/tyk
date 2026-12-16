package gateway

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/golang-jwt/jwt/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/apidef/oas"
	"github.com/TykTechnologies/tyk/header"
	"github.com/TykTechnologies/tyk/internal/mcp"
)

const (
	prmTestResource            = "https://api.example.com/orders-mcp"
	prmTestAuthorizationServer = "https://kc.example.com/realms/test"
	prmTestUpstreamResource    = "https://upstream.example.com/mcp"
	prmWellKnown               = "/.well-known/oauth-protected-resource"
)

func staticOAuth2PRM() *oas.OAuth2PRM {
	return &oas.OAuth2PRM{
		Enabled:              true,
		Resource:             prmTestResource,
		AuthorizationServers: []string{prmTestAuthorizationServer},
	}
}

// mcpProxyWithOAuth2 is an MCP proxy protected by an oauth2 scheme named
// corpOAuth. With paired set it is an API-to-MCP proxy over orders-rest;
// otherwise it is a plain MCP proxy over upstreamURL. configure sets where, if
// anywhere, its PRM is published.
func mcpProxyWithOAuth2(apiID, upstreamURL string, paired bool, configure func(doc *oas.OAS, scheme *oas.OAuth2)) *APISpec {
	if paired {
		upstreamURL = oas.AdapterLoopURL("orders-rest")
	}
	doc := mcpRuntimeDoc(apiID, upstreamURL)
	if paired {
		doc.SetTykMCPServerExtension(allowMCPServerPrimitives("list_orders"))
	}
	doc.Components = &openapi3.Components{SecuritySchemes: openapi3.SecuritySchemes{
		"corpOAuth": &openapi3.SecuritySchemeRef{Value: &openapi3.SecurityScheme{
			Type: "oauth2",
			Flows: &openapi3.OAuthFlows{AuthorizationCode: &openapi3.OAuthFlow{
				AuthorizationURL: prmTestAuthorizationServer + "/auth",
				TokenURL:         prmTestAuthorizationServer + "/token",
				Scopes:           map[string]string{},
			}},
		}},
	}}
	doc.Security = openapi3.SecurityRequirements{{"corpOAuth": {}}}
	scheme := &oas.OAuth2{Enabled: true}
	doc.GetTykExtension().Server.Authentication = &oas.Authentication{
		Enabled:         true,
		SecuritySchemes: oas.SecuritySchemes{"corpOAuth": scheme},
	}
	configure(doc, scheme)
	return requireToken(mcpRuntimeOASSpec(doc, !paired))
}

type prmResponse struct {
	status int
	header http.Header
	body   string
}

func callPRMTest(t *testing.T, ts *Test, method, path string, hdr map[string]string) prmResponse {
	t.Helper()
	var payload io.Reader
	if method == http.MethodPost {
		payload = strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`)
	}
	req, err := http.NewRequest(method, ts.URL+path, payload)
	require.NoError(t, err)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return prmResponse{status: resp.StatusCode, header: resp.Header, body: string(body)}
}

func TestMCPProxiesServeTheirProtectedResourceMetadata(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(header.ContentType, "application/json")
		_, err := w.Write([]byte(`{"resource":"` + prmTestUpstreamResource + `","authorization_servers":["https://upstream-as.example.com"]}`))
		assert.NoError(t, err)
	}))
	t.Cleanup(upstream.Close)

	ts := StartTest(nil)
	t.Cleanup(ts.Close)

	scopeChecked := mcpProxyWithOAuth2("a2m-scope", "", true, func(doc *oas.OAS, scheme *oas.OAuth2) {
		scheme.ScopeCheck = &oas.OAuth2ScopeCheck{Enabled: true, ScopeSource: oas.OAuth2ScopeSourceGlobal}
		doc.Security = openapi3.SecurityRequirements{{"corpOAuth": {"orders:read"}}}
	})
	scopeChecked.UseKeylessAccess = true
	scopeChecked.UseStandardAuth = false

	ts.Gw.LoadAPI(
		ordersRESTSourceSpec(TestHttpAny, false),
		mcpProxyWithOAuth2("a2m-oauth2", "", true, func(_ *oas.OAS, s *oas.OAuth2) {
			s.ProtectedResourceMetadata = staticOAuth2PRM()
		}),
		mcpProxyWithOAuth2("a2m-legacy", "", true, func(doc *oas.OAS, _ *oas.OAuth2) {
			doc.GetTykExtension().Server.Authentication.ProtectedResourceMetadata = &oas.ProtectedResourceMetadata{
				Enabled:              true,
				Resource:             prmTestResource,
				AuthorizationServers: []string{prmTestAuthorizationServer},
			}
		}),
		mcpProxyWithOAuth2("a2m-custom", "", true, func(_ *oas.OAS, s *oas.OAuth2) {
			s.ProtectedResourceMetadata = staticOAuth2PRM()
			s.ProtectedResourceMetadata.WellKnownPath = "/.well-known/custom-prm"
		}),
		mcpProxyWithOAuth2("a2m-both", "", true, func(doc *oas.OAS, s *oas.OAuth2) {
			s.ProtectedResourceMetadata = staticOAuth2PRM()
			doc.GetTykExtension().Server.Authentication.ProtectedResourceMetadata = &oas.ProtectedResourceMetadata{
				Enabled:              true,
				Resource:             "https://legacy.example.com/",
				AuthorizationServers: []string{"https://legacy-as.example.com"},
			}
		}),
		mcpProxyWithOAuth2("a2m-disabled", "", true, func(_ *oas.OAS, s *oas.OAuth2) {
			s.Enabled = false
			s.ProtectedResourceMetadata = staticOAuth2PRM()
		}),
		mcpProxyWithOAuth2("a2m-none", "", true, func(*oas.OAS, *oas.OAuth2) {}),
		mcpProxyWithOAuth2("a2m-mirror", "", true, func(_ *oas.OAS, s *oas.OAuth2) {
			s.ProtectedResourceMetadata = &oas.OAuth2PRM{Enabled: true}
		}),
		scopeChecked,
		mcpProxyWithOAuth2("plain-mcp", TestHttpAny, false, func(_ *oas.OAS, s *oas.OAuth2) {
			s.ProtectedResourceMetadata = staticOAuth2PRM()
		}),
		mcpProxyWithOAuth2("plain-mirror", upstream.URL, false, func(*oas.OAS, *oas.OAuth2) {}),
	)

	modern := map[string]string{mcp.HeaderProtocolVersion: mcp.ModernProtocolVersion}
	older := map[string]string{mcp.HeaderProtocolVersion: "2025-06-18"}
	jsonRPC := map[string]string{header.ContentType: "application/json", "Accept": "application/json, text/event-stream"}

	served := func(t *testing.T, res prmResponse, resource string) {
		t.Helper()
		require.Equal(t, http.StatusOK, res.status, res.body)
		assert.Equal(t, "application/json", res.header.Get(header.ContentType))
		assert.Contains(t, res.body, `"resource":"`+resource+`"`)
	}
	refused := func(t *testing.T, res prmResponse) {
		t.Helper()
		assert.Equal(t, http.StatusMethodNotAllowed, res.status, res.body)
		assert.Equal(t, http.MethodPost, res.header.Get("Allow"))
	}
	advertises := func(t *testing.T, res prmResponse, path string) {
		t.Helper()
		assert.Contains(t, res.header.Get(header.WWWAuthenticate), `resource_metadata="`+ts.URL+path+`"`)
	}
	advertisesNothing := func(t *testing.T, res prmResponse) {
		t.Helper()
		assert.NotContains(t, res.header.Get(header.WWWAuthenticate), "resource_metadata")
	}

	t.Run("an API-to-MCP proxy serves the document its 401 advertises", func(t *testing.T) {
		challenge := callPRMTest(t, ts, http.MethodPost, "/a2m-oauth2/", jsonRPC)
		require.Equal(t, http.StatusUnauthorized, challenge.status, challenge.body)
		advertises(t, challenge, "/a2m-oauth2"+prmWellKnown)
		served(t, callPRMTest(t, ts, http.MethodGet, "/a2m-oauth2"+prmWellKnown, nil), prmTestResource)
	})

	t.Run("the deprecated block and a custom path are served too", func(t *testing.T) {
		served(t, callPRMTest(t, ts, http.MethodGet, "/a2m-legacy"+prmWellKnown, nil), prmTestResource)
		served(t, callPRMTest(t, ts, http.MethodGet, "/a2m-custom/.well-known/custom-prm", nil), prmTestResource)
	})

	t.Run("the oauth2 block wins over the deprecated one", func(t *testing.T) {
		served(t, callPRMTest(t, ts, http.MethodGet, "/a2m-both"+prmWellKnown, nil), prmTestResource)
	})

	t.Run("a disabled oauth2 scheme still publishes its PRM", func(t *testing.T) {
		served(t, callPRMTest(t, ts, http.MethodGet, "/a2m-disabled"+prmWellKnown, nil), prmTestResource)
	})

	t.Run("a GET with MCP-Protocol-Version is served on every MCP proxy", func(t *testing.T) {
		served(t, callPRMTest(t, ts, http.MethodGet, "/a2m-oauth2"+prmWellKnown, modern), prmTestResource)
		served(t, callPRMTest(t, ts, http.MethodGet, "/a2m-oauth2"+prmWellKnown, older), prmTestResource)
		served(t, callPRMTest(t, ts, http.MethodGet, "/plain-mcp"+prmWellKnown, modern), prmTestResource)
		served(t, callPRMTest(t, ts, http.MethodGet, "/plain-mirror"+prmWellKnown, modern), ts.URL+"/plain-mirror/")
	})

	t.Run("a query string is ignored", func(t *testing.T) {
		served(t, callPRMTest(t, ts, http.MethodGet, "/a2m-oauth2"+prmWellKnown+"?x=1", nil), prmTestResource)
	})

	t.Run("the MCP endpoint stays POST-only", func(t *testing.T) {
		refused(t, callPRMTest(t, ts, http.MethodGet, "/a2m-oauth2/", nil))
		refused(t, callPRMTest(t, ts, http.MethodDelete, "/a2m-oauth2/", nil))
	})

	t.Run("only GET on the exact path of a published document gets through", func(t *testing.T) {
		refused(t, callPRMTest(t, ts, http.MethodDelete, "/a2m-oauth2"+prmWellKnown, nil))
		refused(t, callPRMTest(t, ts, http.MethodHead, "/a2m-oauth2"+prmWellKnown, nil))
		refused(t, callPRMTest(t, ts, http.MethodGet, "/a2m-oauth2"+prmWellKnown+"/", nil))
		refused(t, callPRMTest(t, ts, http.MethodGet, "/a2m-none"+prmWellKnown, nil))
		refused(t, callPRMTest(t, ts, http.MethodGet, "/a2m-mirror"+prmWellKnown, nil))
	})

	t.Run("an API-to-MCP proxy without a static document advertises nothing", func(t *testing.T) {
		for _, path := range []string{"/a2m-none/", "/a2m-mirror/"} {
			res := callPRMTest(t, ts, http.MethodPost, path, jsonRPC)
			require.Equal(t, http.StatusUnauthorized, res.status, path)
			advertisesNothing(t, res)
		}

		withJSONRPC := map[string]string{header.Authorization: "Bearer " + makeUnverifiedJWT(t, jwt.MapClaims{"scope": "openid"})}
		for k, v := range jsonRPC {
			withJSONRPC[k] = v
		}
		res := callPRMTest(t, ts, http.MethodPost, "/a2m-scope/", withJSONRPC)
		require.Equal(t, http.StatusForbidden, res.status, res.body)
		assert.Contains(t, res.header.Get(header.WWWAuthenticate), `error="insufficient_scope"`)
		advertisesNothing(t, res)
	})

	t.Run("plain MCP proxies keep advertising and mirroring", func(t *testing.T) {
		res := callPRMTest(t, ts, http.MethodPost, "/plain-mcp/", jsonRPC)
		require.Equal(t, http.StatusUnauthorized, res.status, res.body)
		advertises(t, res, "/plain-mcp"+prmWellKnown)

		res = callPRMTest(t, ts, http.MethodPost, "/plain-mirror/", jsonRPC)
		require.Equal(t, http.StatusUnauthorized, res.status, res.body)
		advertises(t, res, "/plain-mirror"+prmWellKnown)
		served(t, callPRMTest(t, ts, http.MethodGet, "/plain-mirror"+prmWellKnown, nil), ts.URL+"/plain-mirror/")
	})
}
