package gateway

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/apidef/oas"
	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/header"
)

func newTestORWrapperSpec(t *testing.T, prmEnabled bool, schemes openapi3.SecuritySchemes, reqs [][]string, configure func(*APISpec)) *APISpec {
	t.Helper()
	oasDoc := oas.OAS{
		T: openapi3.T{
			OpenAPI: "3.0.3",
			Info:    &openapi3.Info{Title: "MCP OR PRM Test", Version: "1.0.0"},
			Paths:   openapi3.NewPaths(),
			Components: &openapi3.Components{
				SecuritySchemes: schemes,
			},
		},
	}

	auth := &oas.Authentication{
		Enabled:                true,
		SecurityProcessingMode: oas.SecurityProcessingModeCompliant,
	}
	if prmEnabled {
		auth.ProtectedResourceMetadata = &oas.ProtectedResourceMetadata{
			Enabled:              true,
			Resource:             "https://api.example.com",
			AuthorizationServers: []string{"https://auth.example.com"},
		}
	}

	oasDoc.SetTykExtension(&oas.XTykAPIGateway{
		Info: oas.Info{
			ID:    "mcp-or-prm",
			Name:  "MCP OR PRM Test",
			State: oas.State{Active: true},
		},
		Server: oas.Server{
			ListenPath: oas.ListenPath{
				Value: "/mcp-or/",
				Strip: true,
			},
			Authentication: auth,
		},
		Upstream: oas.Upstream{URL: "http://upstream.example.com"},
	})

	spec := &APISpec{
		APIDefinition: &apidef.APIDefinition{
			APIID: "mcp-or-prm",
			Name:  "MCP OR PRM Test",
			Proxy: apidef.ProxyConfig{
				ListenPath: "/mcp-or/",
			},
			IsOAS:                true,
			SecurityRequirements: reqs,
		},
		OAS: oasDoc,
	}
	if configure != nil {
		configure(spec)
	}
	return spec
}

func newTestORWrapper(spec *APISpec) *AuthORWrapper {
	gw := &Gateway{}
	gw.SetConfig(config.Config{})
	wrapper := &AuthORWrapper{
		BaseMiddleware: BaseMiddleware{
			Spec: spec,
			Gw:   gw,
		},
	}
	wrapper.Init()
	return wrapper
}

func TestAuthORWrapper_PRMWWWAuthenticate(t *testing.T) {
	defaultTykErrors()
	expectedMetadata := `resource_metadata="http://gateway.example.com/mcp-or/.well-known/oauth-protected-resource"`

	apiKeyAndJWTSchemes := func() openapi3.SecuritySchemes {
		return openapi3.SecuritySchemes{
			"apikey": &openapi3.SecuritySchemeRef{
				Value: &openapi3.SecurityScheme{
					Type: "apiKey",
					In:   "header",
					Name: "X-API-Key",
				},
			},
			"jwt": &openapi3.SecuritySchemeRef{
				Value: &openapi3.SecurityScheme{
					Type:         "http",
					Scheme:       "bearer",
					BearerFormat: "JWT",
				},
			},
		}
	}

	t.Run("API key OR JWT with PRM enabled preserves Bearer resource_metadata on 401", func(t *testing.T) {
		spec := newTestORWrapperSpec(t, true, apiKeyAndJWTSchemes(), [][]string{{"apikey"}, {"jwt"}}, func(s *APISpec) {
			s.UseStandardAuth = true
			s.AuthConfigs = map[string]apidef.AuthConfig{
				"authToken": {AuthHeaderName: "X-API-Key"},
			}
			s.EnableJWT = true
			s.JWTSigningMethod = HMACSign
		})

		wrapper := newTestORWrapper(spec)
		req := httptest.NewRequest(http.MethodPost, "http://gateway.example.com/mcp-or/", nil)
		w := httptest.NewRecorder()

		err, code := wrapper.ProcessRequest(w, req, nil)
		require.Error(t, err)
		assert.Equal(t, http.StatusUnauthorized, code)

		wwwAuth := w.Header().Get(header.WWWAuthenticate)
		assert.Contains(t, wwwAuth, `Bearer realm="tyk"`)
		assert.Contains(t, wwwAuth, expectedMetadata)
	})

	t.Run("JWT OR API key with PRM enabled preserves Bearer resource_metadata on 401", func(t *testing.T) {
		spec := newTestORWrapperSpec(t, true, apiKeyAndJWTSchemes(), [][]string{{"jwt"}, {"apikey"}}, func(s *APISpec) {
			s.UseStandardAuth = true
			s.AuthConfigs = map[string]apidef.AuthConfig{
				"authToken": {AuthHeaderName: "X-API-Key"},
			}
			s.EnableJWT = true
			s.JWTSigningMethod = HMACSign
		})

		wrapper := newTestORWrapper(spec)
		req := httptest.NewRequest(http.MethodPost, "http://gateway.example.com/mcp-or/", nil)
		w := httptest.NewRecorder()

		err, code := wrapper.ProcessRequest(w, req, nil)
		require.Error(t, err)
		assert.Equal(t, http.StatusUnauthorized, code)

		wwwAuth := w.Header().Get(header.WWWAuthenticate)
		assert.Contains(t, wwwAuth, `Bearer realm="tyk"`)
		assert.Contains(t, wwwAuth, expectedMetadata)
	})

	t.Run("Basic OR JWT with PRM enabled returns selected Bearer challenge without leaking Basic challenge", func(t *testing.T) {
		schemes := openapi3.SecuritySchemes{
			"basic": &openapi3.SecuritySchemeRef{
				Value: &openapi3.SecurityScheme{
					Type:   "http",
					Scheme: "basic",
				},
			},
			"jwt": &openapi3.SecuritySchemeRef{
				Value: &openapi3.SecurityScheme{
					Type:         "http",
					Scheme:       "bearer",
					BearerFormat: "JWT",
				},
			},
		}
		spec := newTestORWrapperSpec(t, true, schemes, [][]string{{"basic"}, {"jwt"}}, func(s *APISpec) {
			s.UseBasicAuth = true
			s.EnableJWT = true
			s.JWTSigningMethod = HMACSign
		})

		wrapper := newTestORWrapper(spec)
		req := httptest.NewRequest(http.MethodPost, "http://gateway.example.com/mcp-or/", nil)
		w := httptest.NewRecorder()

		err, code := wrapper.ProcessRequest(w, req, nil)
		require.Error(t, err)
		assert.Equal(t, http.StatusUnauthorized, code)

		wwwAuthValues := w.Header().Values(header.WWWAuthenticate)
		require.Len(t, wwwAuthValues, 1)
		assert.Contains(t, wwwAuthValues[0], `Bearer realm="tyk"`)
		assert.Contains(t, wwwAuthValues[0], expectedMetadata)
		assert.NotContains(t, wwwAuthValues[0], "Basic")
	})

	t.Run("copyResponseHeaders preserves existing headers and copies only selected handler headers", func(t *testing.T) {
		dst := http.Header{}
		dst.Set("X-Existing-Middleware", "preserved")

		selected := http.Header{}
		selected.Set(header.WWWAuthenticate, `Bearer realm="tyk", `+expectedMetadata)
		selected.Set("X-Selected-Header", "kept")

		copyResponseHeaders(dst, selected)
		assert.Equal(t, "preserved", dst.Get("X-Existing-Middleware"))
		assert.Equal(t, "kept", dst.Get("X-Selected-Header"))
		assert.Equal(t, selected.Get(header.WWWAuthenticate), dst.Get(header.WWWAuthenticate))
	})

	t.Run("API key OR JWT with PRM disabled emits no WWW-Authenticate header", func(t *testing.T) {
		spec := newTestORWrapperSpec(t, false, apiKeyAndJWTSchemes(), [][]string{{"apikey"}, {"jwt"}}, func(s *APISpec) {
			s.UseStandardAuth = true
			s.AuthConfigs = map[string]apidef.AuthConfig{
				"authToken": {AuthHeaderName: "X-API-Key"},
			}
			s.EnableJWT = true
			s.JWTSigningMethod = HMACSign
		})

		wrapper := newTestORWrapper(spec)
		req := httptest.NewRequest(http.MethodPost, "http://gateway.example.com/mcp-or/", nil)
		w := httptest.NewRecorder()

		err, code := wrapper.ProcessRequest(w, req, nil)
		require.Error(t, err)
		assert.Equal(t, http.StatusBadRequest, code)
		assert.Empty(t, w.Header().Get(header.WWWAuthenticate))
	})
}
