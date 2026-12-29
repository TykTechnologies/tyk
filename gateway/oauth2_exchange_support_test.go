package gateway

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/apidef/oas"
	"github.com/TykTechnologies/tyk/header"
	"github.com/TykTechnologies/tyk/test"
)

const idJAGNotSupported = `oauth2 scheme "corpOAuth": tokenExchange.provider "corp-idp" grantType "id-jag" is not supported by this gateway`

func idJAGTestProvider() oas.OAuth2TokenExchangeProvider {
	return oas.OAuth2TokenExchangeProvider{
		Name:               "corp-idp",
		GrantType:          oas.OAuth2ProviderGrantIDJAG,
		StartingCredential: oas.OAuth2StartingCredentialAccessToken,
		ExpectedAudience:   "https://tyk.example.com",
		Issuers:            []string{"https://idp.example.com"},
		TokenEndpoint:      "https://idp.example.com/token",
		ClientAuth:         &oas.OAuth2ClientAuth{ClientID: "tyk-broker"},
		DefaultTarget:      &oas.OAuth2DefaultTarget{Audience: "https://auth.jira.example"},
		TargetServer: &oas.OAuth2TargetServer{
			TokenEndpoint: "https://auth.jira.example/token",
			ClientAuth:    &oas.OAuth2ClientAuth{ClientID: "tyk-jira"},
		},
	}
}

func exchangeTestProvider() oas.OAuth2TokenExchangeProvider {
	return oas.OAuth2TokenExchangeProvider{
		Name:          "plain-idp",
		Issuers:       []string{"https://plain.example.com"},
		TokenEndpoint: "https://plain.example.com/token",
		ClientAuth:    &oas.OAuth2ClientAuth{ClientID: "tyk-gateway"},
		DefaultTarget: &oas.OAuth2DefaultTarget{Audience: "upstream"},
	}
}

func exchangeTestAuth(providers ...oas.OAuth2TokenExchangeProvider) *oas.Authentication {
	return &oas.Authentication{
		Enabled: true,
		SecuritySchemes: oas.SecuritySchemes{
			"corpOAuth": &oas.OAuth2{
				Enabled:       true,
				TokenExchange: &oas.OAuth2TokenExchange{Enabled: true, Providers: providers},
			},
		},
	}
}

func exchangeTestDocument(t *testing.T, id, upstreamURL string, auth *oas.Authentication) *oas.OAS {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"openapi": "3.0.3",
		"info":    map[string]any{"title": id, "version": "1.0.0"},
		"paths":   map[string]any{},
		oas.ExtensionTykAPIGateway: oas.XTykAPIGateway{
			Info:     oas.Info{ID: id, Name: id, State: oas.State{Active: true}},
			Server:   oas.Server{ListenPath: oas.ListenPath{Value: "/" + id + "/", Strip: true}, Authentication: auth},
			Upstream: oas.Upstream{URL: upstreamURL},
		},
	})
	require.NoError(t, err)

	var doc oas.OAS
	require.NoError(t, json.Unmarshal(raw, &doc))
	return &doc
}

func exchangeTestSpec(t *testing.T, id, upstreamURL string, auth *oas.Authentication) *APISpec {
	t.Helper()
	return BuildAPI(func(spec *APISpec) {
		spec.OAS = *exchangeTestDocument(t, id, upstreamURL, auth)
		spec.OAS.ExtractTo(spec.APIDefinition)
		spec.IsOAS = true
		spec.UseKeylessAccess = true
	})[0]
}

func countingUpstream(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	t.Cleanup(srv.Close)
	return srv.URL, &hits
}

// An API holding an ID-JAG provider is never served, whatever is switched off
// around the provider: this gateway cannot run the exchange, and serving the
// API would forward the caller's sign-in token.
func TestIDJAG_RefusedAtLoad(t *testing.T) {
	cases := map[string]func() *oas.Authentication{
		"token exchange on": func() *oas.Authentication {
			return exchangeTestAuth(idJAGTestProvider())
		},
		"token exchange off": func() *oas.Authentication {
			auth := exchangeTestAuth(idJAGTestProvider())
			auth.SecuritySchemes["corpOAuth"].(*oas.OAuth2).TokenExchange.Enabled = false
			return auth
		},
		"scheme off": func() *oas.Authentication {
			auth := exchangeTestAuth(idJAGTestProvider())
			auth.SecuritySchemes["corpOAuth"].(*oas.OAuth2).Enabled = false
			return auth
		},
		"authentication off": func() *oas.Authentication {
			auth := exchangeTestAuth(idJAGTestProvider())
			auth.Enabled = false
			return auth
		},
		"one of two providers": func() *oas.Authentication {
			return exchangeTestAuth(exchangeTestProvider(), idJAGTestProvider())
		},
		"one of two schemes": func() *oas.Authentication {
			auth := exchangeTestAuth(idJAGTestProvider())
			auth.SecuritySchemes["another"] = &oas.OAuth2{
				Enabled:       true,
				TokenExchange: &oas.OAuth2TokenExchange{Enabled: true, Providers: []oas.OAuth2TokenExchangeProvider{exchangeTestProvider()}},
			}
			return auth
		},
	}

	ts := StartTest(nil)
	t.Cleanup(ts.Close)

	for name, auth := range cases {
		t.Run(name, func(t *testing.T) {
			upstream, hits := countingUpstream(t)
			logs := recordRemoteMCPLogs(t, "id-jag-api")

			ts.Gw.LoadAPI(
				exchangeTestSpec(t, "id-jag-api", upstream, auth()),
				BuildAPI(func(spec *APISpec) {
					spec.APIID = "neighbour"
					spec.Proxy.ListenPath = "/neighbour/"
				})[0],
			)

			_, _ = ts.Run(t, []test.TestCase{
				{Path: "/id-jag-api/", Headers: map[string]string{header.Authorization: "Bearer sign-in"}, Code: http.StatusNotFound},
				{Path: "/neighbour/", Code: http.StatusOK},
			}...)
			assert.Zero(t, hits.Load(), "the upstream must not be called")

			assert.Equal(t, 1, logs.count(logrus.ErrorLevel, `"id-jag" is not supported by this gateway`), "one error per load attempt")
			assert.NotNil(t, logs.find(logrus.ErrorLevel, "corpOAuth", "corp-idp"), "the error names the scheme and the provider")
		})
	}
}

// Loading types each scheme by its OpenAPI component, which drops the token
// exchange block of any component that is not oauth2.
func TestIDJAG_RefusedAtLoadWithAnyComponentType(t *testing.T) {
	ts := StartTest(nil)
	t.Cleanup(ts.Close)

	for name, component := range map[string]*openapi3.SecurityScheme{
		"oauth2": {Type: "oauth2", Flows: &openapi3.OAuthFlows{}},
		"jwt":    {Type: "http", Scheme: "bearer", BearerFormat: "JWT"},
		"bearer": {Type: "http", Scheme: "bearer"},
		"basic":  {Type: "http", Scheme: "basic"},
		"apiKey": {Type: "apiKey", In: "header", Name: header.Authorization},
	} {
		t.Run(name, func(t *testing.T) {
			upstream, hits := countingUpstream(t)
			logs := recordRemoteMCPLogs(t, "id-jag-api")

			spec := exchangeTestSpec(t, "id-jag-api", upstream, exchangeTestAuth(idJAGTestProvider()))
			spec.OAS.Components = &openapi3.Components{SecuritySchemes: openapi3.SecuritySchemes{"corpOAuth": {Value: component}}}
			ts.Gw.LoadAPI(spec)

			_, _ = ts.Run(t, test.TestCase{Path: "/id-jag-api/", Headers: map[string]string{header.Authorization: "Bearer sign-in"}, Code: http.StatusNotFound})
			assert.Zero(t, hits.Load(), "the upstream must not be called")
			assert.Equal(t, 1, logs.count(logrus.ErrorLevel, `"id-jag" is not supported by this gateway`))
		})
	}
}

func TestIDJAG_MCPProxyRefusedAtLoad(t *testing.T) {
	ts := StartTest(nil)
	t.Cleanup(ts.Close)
	upstream, hits := countingUpstream(t)
	logs := recordRemoteMCPLogs(t, "id-jag-mcp")

	spec := exchangeTestSpec(t, "id-jag-mcp", upstream, exchangeTestAuth(idJAGTestProvider()))
	spec.MarkAsMCP()
	ts.Gw.LoadAPI(spec)

	_, _ = ts.Run(t, test.TestCase{Method: http.MethodPost, Path: "/id-jag-mcp/", Headers: map[string]string{header.Authorization: "Bearer sign-in"}, Code: http.StatusNotFound})
	assert.Zero(t, hits.Load(), "the upstream must not be called")
	assert.Equal(t, 1, logs.count(logrus.ErrorLevel, `"id-jag" is not supported by this gateway`))
}

func TestIDJAG_RunningAPIStopsBeingServed(t *testing.T) {
	ts := StartTest(nil)
	t.Cleanup(ts.Close)
	upstream, hits := countingUpstream(t)

	// The exchange itself is off so that both builds serve the API.
	auth := exchangeTestAuth(exchangeTestProvider())
	auth.SecuritySchemes["corpOAuth"].(*oas.OAuth2).TokenExchange.Enabled = false
	ts.Gw.LoadAPI(exchangeTestSpec(t, "switched", upstream, auth))
	_, _ = ts.Run(t, test.TestCase{Path: "/switched/", Code: http.StatusOK})
	require.EqualValues(t, 1, hits.Load())

	ts.Gw.LoadAPI(exchangeTestSpec(t, "switched", upstream, exchangeTestAuth(idJAGTestProvider())))
	_, _ = ts.Run(t, test.TestCase{Path: "/switched/", Code: http.StatusNotFound})
	assert.EqualValues(t, 1, hits.Load())
}

func TestIDJAG_RefusedByGatewayAPI(t *testing.T) {
	ts := StartTest(nil)
	t.Cleanup(ts.Close)
	upstream, _ := countingUpstream(t)

	plainAuth := func() *oas.Authentication {
		auth := exchangeTestAuth(exchangeTestProvider())
		auth.SecuritySchemes["corpOAuth"].(*oas.OAuth2).TokenExchange.Enabled = false
		return auth
	}
	idJAGOff := exchangeTestAuth(idJAGTestProvider())
	idJAGOff.SecuritySchemes["corpOAuth"].(*oas.OAuth2).TokenExchange.Enabled = false

	savedFiles := func() []string {
		entries, err := os.ReadDir(ts.Gw.GetConfig().AppPath)
		require.NoError(t, err)
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		return names
	}

	for _, base := range []string{"/tyk/apis/oas", "/tyk/mcps"} {
		t.Run(base, func(t *testing.T) {
			id := "existing" + map[string]string{"/tyk/apis/oas": "-oas", "/tyk/mcps": "-mcp"}[base]
			existing := exchangeTestDocument(t, id, upstream, plainAuth())
			_, _ = ts.Run(t, test.TestCase{AdminAuth: true, Method: http.MethodPost, Path: base, Data: existing, Code: http.StatusOK})
			ts.Gw.DoReload()
			before := savedFiles()

			refused := []test.TestCase{
				{Method: http.MethodPost, Path: base, Data: exchangeTestDocument(t, "new", upstream, exchangeTestAuth(idJAGTestProvider()))},
				{Method: http.MethodPost, Path: base, Data: exchangeTestDocument(t, "new", upstream, idJAGOff)},
				{Method: http.MethodPut, Path: base + "/" + id, Data: exchangeTestDocument(t, id, upstream, exchangeTestAuth(idJAGTestProvider()))},
			}
			if base == "/tyk/apis/oas" {
				refused = append(refused, test.TestCase{Method: http.MethodPatch, Path: base + "/" + id, Data: exchangeTestDocument(t, id, upstream, exchangeTestAuth(idJAGTestProvider()))})
			}
			for _, tc := range refused {
				tc.AdminAuth = true
				tc.Code = http.StatusBadRequest
				tc.BodyMatchFunc = func(body []byte) bool {
					var msg apiStatusMessage
					return json.Unmarshal(body, &msg) == nil && msg.Message == idJAGNotSupported
				}
				_, _ = ts.Run(t, tc)
			}

			assert.Equal(t, before, savedFiles(), "nothing is saved")
			ts.Gw.DoReload()
			_, _ = ts.Run(t, test.TestCase{AdminAuth: true, Path: base + "/" + id, Code: http.StatusOK, BodyNotMatch: "id-jag"})
		})
	}
}

func TestIDJAG_RefusedByDebugEndpoint(t *testing.T) {
	ts := StartTest(nil)
	t.Cleanup(ts.Close)
	upstream, hits := countingUpstream(t)

	body, err := json.Marshal(traceRequest{
		Request: &traceHttpRequest{Method: http.MethodGet, Path: "/", Headers: http.Header{header.Authorization: {"Bearer sign-in"}}},
		OAS:     exchangeTestDocument(t, "debugged", upstream, exchangeTestAuth(idJAGTestProvider())),
	})
	require.NoError(t, err)

	w := httptest.NewRecorder()
	ts.Gw.traceHandler(w, httptest.NewRequest(http.MethodPost, "/tyk/debug", bytes.NewReader(body)))

	assert.Equal(t, http.StatusBadRequest, w.Code)
	var msg apiStatusMessage
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &msg))
	assert.Equal(t, idJAGNotSupported, msg.Message)
	assert.Zero(t, hits.Load(), "the upstream must not be called")
}
