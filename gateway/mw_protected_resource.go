package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/TykTechnologies/tyk/apidef/oas"
	"github.com/TykTechnologies/tyk/header"
	"github.com/TykTechnologies/tyk/internal/mcp"
	"github.com/TykTechnologies/tyk/internal/middleware"
)

// prmResponseDocument represents the OAuth 2.0 Protected Resource Metadata
// response document as defined in RFC 9728.
type prmResponseDocument struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers,omitempty"`
	ScopesSupported        []string `json:"scopes_supported,omitempty"`
	BearerMethodsSupported []string `json:"bearer_methods_supported,omitempty"`
}

// prmBearerMethodsSupported is the fixed `bearer_methods_supported` —
// Tyk only accepts bearer tokens in the Authorization header
// (RFC 9728 §2 / RFC 6750 §2.1).
var prmBearerMethodsSupported = []string{"header"}

// PRMMiddleware intercepts GET requests to the PRM well-known path and serves
// the OAuth 2.0 Protected Resource Metadata document (RFC 9728).
// It runs after MiddlewareContextVars (so $tyk_context.* is available) but before
// authentication middlewares, allowing the endpoint to be accessed without auth.
type PRMMiddleware struct {
	*BaseMiddleware
}

func (m *PRMMiddleware) Name() string {
	return "PRMMiddleware"
}

func (m *PRMMiddleware) EnabledForSpec() bool {
	return m.Spec.IsPRMEnabled()
}

//nolint:staticcheck // ST1008: middleware interface requires (error, int) return order
func (m *PRMMiddleware) ProcessRequest(w http.ResponseWriter, r *http.Request, _ interface{}) (error, int) {
	// New location wins: when oauth2.protectedResourceMetadata is set it
	// is the sole authority; the deprecated top-level block is not consulted.
	if name, prm := m.Spec.GetOAuth2PRMConfig(); prm != nil {
		if r.Method != http.MethodGet || r.URL.Path != oauth2PRMWellKnownPath(m.Spec, prm) {
			return nil, http.StatusOK // pass through to next middleware
		}
		return m.serveOAuth2PRM(w, r, name, prm)
	}

	prm := m.Spec.GetPRMConfig()
	if prm == nil {
		return nil, http.StatusOK // pass through
	}

	// Only intercept GET requests to the well-known path
	if r.Method != http.MethodGet || r.URL.Path != prmWellKnownPath(m.Spec, prm) {
		return nil, http.StatusOK // pass through to next middleware
	}

	// Mirror mode: fetch from upstream, rewrite resource, serve.
	if prm.IsMirrorMode(m.Spec.IsMCPManaged()) {
		if err := m.serveMirroredPRM(w, r); err != nil {
			log.WithError(err).Warn("PRM mirror failed; passing through to upstream")
			return nil, http.StatusOK
		}
		return nil, middleware.StatusRespond
	}

	// Static mode: assemble doc from configured fields.
	resource := prm.Resource
	if resource != "" {
		resource = m.Gw.ReplaceTykVariables(r, resource, false)
	}

	doc := prmResponseDocument{
		Resource:             resource,
		AuthorizationServers: prm.AuthorizationServers,
		ScopesSupported:      prm.ScopesSupported,
	}

	w.Header().Set(header.ContentType, header.ApplicationJSON)
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(doc); err != nil {
		log.WithError(err).Error("Failed to encode PRM response document")
	}

	return nil, middleware.StatusRespond // terminate chain — response already written
}

// serveOAuth2PRM assembles and writes the PRM document from the
// new-style oauth2.protectedResourceMetadata block. `scopes_supported`
// comes from OAS.OAuth2PRMScopesSupported; `bearer_methods_supported`
// is always ["header"].
//
//nolint:staticcheck // ST1008: middleware interface requires (error, int) return order
func (m *PRMMiddleware) serveOAuth2PRM(w http.ResponseWriter, r *http.Request, name string, prm *oas.OAuth2PRM) (error, int) {
	// Mirror mode (MCP-managed, no static fields): serve the upstream's
	// PRM doc, same as the deprecated top-level block. The new block wins
	// over the old one, so the mirror path must live here too — otherwise
	// a migrated mirror-shape MCP API serves an empty static document.
	if prm.IsMirrorMode(m.Spec.IsMCPManaged()) {
		if err := m.serveMirroredPRM(w, r); err != nil {
			log.WithError(err).Warn("PRM mirror failed; passing through to upstream")
			return nil, http.StatusOK
		}
		return nil, middleware.StatusRespond
	}

	resource := prm.Resource
	if resource != "" {
		resource = m.Gw.ReplaceTykVariables(r, resource, false)
	}

	doc := prmResponseDocument{
		Resource:               resource,
		AuthorizationServers:   prm.AuthorizationServers,
		ScopesSupported:        m.Spec.OAS.OAuth2PRMScopesSupported(name),
		BearerMethodsSupported: prmBearerMethodsSupported,
	}

	w.Header().Set(header.ContentType, header.ApplicationJSON)
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(doc); err != nil {
		log.WithError(err).Error("Failed to encode PRM response document")
	}
	return nil, middleware.StatusRespond
}

// serveMirroredPRM fetches the upstream's PRM doc, rewrites `resource` to
// the gateway URL the client connected to, redirects `authorization_servers`
// at Tyk's per-API AS-proxy URL so RFC 8707 `resource`-parameter rewriting
// can intercept the OAuth flow, and writes the result to w. The fetched
// document is cached per upstream URL with TTL.
func (m *PRMMiddleware) serveMirroredPRM(w http.ResponseWriter, r *http.Request) error {
	doc, err := m.Gw.upstreamPRMDoc(r.Context(), m.Spec)
	if err != nil {
		return err
	}

	brokerEnabled := m.Spec.MCP != nil && m.Spec.MCP.OAuthBroker != nil && m.Spec.MCP.OAuthBroker.Enabled
	if brokerEnabled {
		doc.SetResource(m.Spec.MCP.OAuthBroker.PublicResource)
		doc.Raw["authorization_servers"] = []any{m.Spec.MCP.OAuthBroker.PublicOrigin + mcpASProxyPathPrefix + m.Spec.APIID}
	} else {
		// Rewrite resource to the gateway URL — what the client connected to.
		doc.SetResource(gatewayResourceURL(r, m.Spec))

		// Redirect the AS to Tyk's per-API proxy so we can rewrite the
		// `resource` parameter (RFC 8707) on its way to the upstream AS.
		doc.Raw["authorization_servers"] = []any{mcpASProxyBaseURL(r, m.Spec)}
	}

	w.Header().Set(header.ContentType, header.ApplicationJSON)
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(doc); err != nil {
		return fmt.Errorf("encode PRM: %w", err)
	}
	return nil
}

// upstreamPRMDoc returns a (cached) clone of the upstream's PRM document
// for the given MCP API. Used by both PRM mirror serving and the AS-proxy
// flow to derive the upstream authorization-server URL. The PRM URL is
// auto-derived from the API's upstream URL via the path-suffix variant
// (RFC 9728 §3.1).
func (gw *Gateway) upstreamPRMDoc(ctx context.Context, spec *APISpec) (*mcp.PRMDocument, error) {
	if spec.GetPRMConfig() == nil {
		return nil, fmt.Errorf("API %q has no PRM config", spec.APIID)
	}
	upstreamPRMURL, err := mcp.DeriveUpstreamPRMURL(spec.Proxy.TargetURL)
	if err != nil {
		return nil, fmt.Errorf("derive upstream PRM URL: %w", err)
	}

	cache := gw.PRMCache()
	if doc, ok := cache.Get(upstreamPRMURL); ok {
		return doc, nil
	}

	fetchCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	doc, err := mcp.FetchUpstreamPRM(fetchCtx, http.DefaultClient, upstreamPRMURL)
	if err != nil {
		return nil, err
	}
	cache.Put(upstreamPRMURL, doc)
	return doc, nil
}

// gatewayResourceURL builds the URL the MCP client thinks it's talking to:
// scheme + host + the API's listen path. Used as the rewritten `resource`
// field so RFC 9728 §3.3 origin validation passes.
func gatewayResourceURL(r *http.Request, spec *APISpec) string {
	listen := spec.Proxy.ListenPath
	if !strings.HasSuffix(listen, "/") {
		listen += "/"
	}
	return advertisedOriginForSpec(r, spec) + listen
}

// prmWellKnownPath returns the full well-known path for the PRM endpoint,
// prefixed with the API's listen path.
func prmWellKnownPath(spec *APISpec, prm *oas.ProtectedResourceMetadata) string {
	return path.Join(spec.Proxy.ListenPath, prm.GetWellKnownPath())
}

// oauth2PRMWellKnownPath returns the full well-known path for the
// new-style oauth2.protectedResourceMetadata endpoint, prefixed with the
// API's listen path.
func oauth2PRMWellKnownPath(spec *APISpec, prm *oas.OAuth2PRM) string {
	return path.Join(spec.Proxy.ListenPath, prm.GetWellKnownPath())
}

// prmDocumentPath returns the path of the PRM document this API publishes,
// and false when it publishes none. The new oauth2.protectedResourceMetadata
// location wins when configured, otherwise the deprecated top-level block.
//
// An API-to-MCP proxy publishes only a static document: a mirrored one is the
// upstream MCP server's, and an API-to-MCP proxy has no upstream MCP server.
// Advertising and serving both go through here, so a challenge never points
// at a URL the Gateway refuses.
func prmDocumentPath(spec *APISpec) (string, bool) {
	if spec == nil {
		return "", false
	}
	var wellKnown string
	var mirrored bool
	if _, prm := spec.GetOAuth2PRMConfig(); prm != nil {
		wellKnown, mirrored = oauth2PRMWellKnownPath(spec, prm), prm.IsMirrorMode(spec.IsMCPManaged())
	} else if prm := spec.GetPRMConfig(); prm != nil {
		wellKnown, mirrored = prmWellKnownPath(spec, prm), prm.IsMirrorMode(spec.IsMCPManaged())
	} else {
		return "", false
	}
	if mirrored && spec.IsPairedMCPAdapterProxy() {
		return "", false
	}
	return wellKnown, true
}

// prmMetadataURL returns the absolute URL of the PRM document this API
// publishes (see prmDocumentPath), or "" when it publishes none. Used to fill
// the RFC 9728 §5.1 `resource_metadata` parameter on Bearer challenges.
func prmMetadataURL(r *http.Request, spec *APISpec) string {
	wellKnown, ok := prmDocumentPath(spec)
	if !ok {
		return ""
	}
	return advertisedOriginForSpec(r, spec) + wellKnown
}

// setPRMWWWAuthenticateHeader sets the WWW-Authenticate header with a Bearer challenge
// that includes the resource_metadata URL pointing to the PRM well-known endpoint.
// This is a no-op if PRM is not enabled for the API spec.
func setPRMWWWAuthenticateHeader(w http.ResponseWriter, r *http.Request, spec *APISpec) {
	metadataURL := prmMetadataURL(r, spec)
	if metadataURL == "" {
		return
	}
	w.Header().Set(header.WWWAuthenticate, fmt.Sprintf(`Bearer realm="tyk", resource_metadata="%s"`, metadataURL))
}

// prmError sets the WWW-Authenticate header with PRM metadata and returns
// the given error and status code. This is a convenience wrapper to avoid
// separate setPRMWWWAuthenticateHeader calls at every auth error return site.
//
//nolint:staticcheck // ST1008: middleware interface requires (error, int) return order
func (b *BaseMiddleware) prmError(w http.ResponseWriter, r *http.Request, err error, code int) (error, int) {
	setPRMWWWAuthenticateHeader(w, r, b.Spec)
	return err, code
}

// prmInvalidTokenError is the 401 analogue of prmError for tokens that are
// invalid (malformed, bad signature, unknown key, unexpected signing method):
// it sets an RFC 6750 Bearer challenge with error="invalid_token" and the
// resource_metadata URL alongside a 401 status. Not for missing credentials.
//
//nolint:staticcheck // ST1008: middleware interface requires (error, int) return order
func (b *BaseMiddleware) prmInvalidTokenError(w http.ResponseWriter, r *http.Request, err error) (error, int) {
	metadataURL := prmMetadataURL(r, b.Spec)
	if metadataURL != "" {
		w.Header().Set(header.WWWAuthenticate, fmt.Sprintf(`Bearer realm="tyk", error="invalid_token", resource_metadata="%s"`, metadataURL))
	}
	return err, http.StatusUnauthorized
}

// prmErrorAndStatusCode sets the WWW-Authenticate header with PRM metadata and
// returns the error and status code for the given error type from TykErrors.
//
//nolint:staticcheck // ST1008: middleware interface requires (error, int) return order
func (b *BaseMiddleware) prmErrorAndStatusCode(w http.ResponseWriter, r *http.Request, errType string) (error, int) {
	setPRMWWWAuthenticateHeader(w, r, b.Spec)
	return errorAndStatusCode(errType)
}
