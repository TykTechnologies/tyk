package gateway

import (
	"net/http"
	"net/netip"

	"github.com/sirupsen/logrus"

	internalhttputil "github.com/TykTechnologies/tyk/internal/httputil"
	"github.com/TykTechnologies/tyk/internal/middleware"
)

// MCPOriginValidationMiddleware protects MCP endpoints from DNS rebinding and
// cross-origin browser requests before request bodies, credentials, policies,
// or quotas are processed.
type MCPOriginValidationMiddleware struct {
	*BaseMiddleware
}

func (m *MCPOriginValidationMiddleware) Name() string {
	return "MCPOriginValidationMiddleware"
}

func (m *MCPOriginValidationMiddleware) EnabledForSpec() bool {
	return m.Spec.IsMCPManaged()
}

// ProcessRequest allows requests without Origin, the API's own public origin,
// and explicitly trusted origins. Invalid origins receive a plain HTTP 403.
//
//nolint:staticcheck // middleware interface requires the status return value
func (m *MCPOriginValidationMiddleware) ProcessRequest(w http.ResponseWriter, r *http.Request, _ interface{}) (error, int) {
	if m.Spec != nil && m.Spec.IsSyntheticMCPAdapter() {
		if !validMCPAdapterOriginHop(r, m.Gw, m.Spec) {
			return rejectMCPOrigin(w)
		}
		return nil, http.StatusOK
	}
	originHeaders := r.Header.Values("Origin")
	if len(originHeaders) == 0 {
		acceptMCPOrigin(r, m.Spec, "")
		return nil, http.StatusOK
	}
	if len(originHeaders) != 1 {
		return rejectMCPOrigin(w)
	}

	origin, err := internalhttputil.CanonicalOrigin(originHeaders[0])
	if err != nil {
		return rejectMCPOrigin(w)
	}
	external, err := externalOriginForSpec(r, m.Spec)
	if err != nil {
		return rejectMCPOrigin(w)
	}
	if origin == external || origin == tlsTerminatedOriginForSpec(r, m.Spec) {
		acceptMCPOrigin(r, m.Spec, origin)
		return nil, http.StatusOK
	}

	if m.Spec != nil {
		if configErr := m.Spec.prepareMCPOriginConfig(); configErr != nil {
			return rejectMCPOrigin(w)
		}
		if _, allowed := m.Spec.mcpTrustedOrigins[origin]; allowed {
			acceptMCPOrigin(r, m.Spec, origin)
			return nil, http.StatusOK
		}
	}

	// The rejected Origin value is client-controlled, so it is not logged.
	fields := logrus.Fields{"gateway_origin": external}
	if m.Spec != nil {
		fields["api_id"] = m.Spec.APIID
	}
	log.WithFields(fields).
		Debug("MCP Origin validation rejected an origin that is neither the Gateway's own nor trusted")
	return rejectMCPOrigin(w)
}

// tlsTerminatedOriginForSpec returns the HTTPS origin a client saw when TLS
// ended at a proxy and trusted_proxy_cidrs is not set, or "" when that does
// not apply. Its configuration was already prepared by externalOriginForSpec.
func tlsTerminatedOriginForSpec(r *http.Request, spec *APISpec) string {
	var prefixes []netip.Prefix
	if spec != nil {
		prefixes = spec.mcpTrustedProxyPrefixes
	}
	origin, ok := internalhttputil.TLSTerminatedOrigin(r, prefixes)
	if !ok {
		return ""
	}
	return origin
}

// advertisedOriginForSpec is the origin used in URLs the Gateway advertises:
// the PRM resource and authorization_servers, the mirrored AS endpoints and
// the resource_metadata in WWW-Authenticate challenges. It is the origin the
// Origin middleware and the broker validate, so what is advertised and what
// is accepted cannot drift apart. If the API's origin configuration cannot be
// loaded, it falls back to the request's Host and ForwardedScheme.
func advertisedOriginForSpec(r *http.Request, spec *APISpec) string {
	origin, err := externalOriginForSpec(r, spec)
	if err != nil {
		return internalhttputil.ForwardedScheme(r) + "://" + r.Host
	}
	if terminated := tlsTerminatedOriginForSpec(r, spec); terminated != "" {
		return terminated
	}
	return origin
}

func externalOriginForSpec(r *http.Request, spec *APISpec) (string, error) {
	if spec == nil {
		return internalhttputil.ExternalOriginWithTrustedProxies(r, nil)
	}
	if err := spec.prepareMCPOriginConfig(); err != nil {
		return "", err
	}
	return internalhttputil.ExternalOriginWithTrustedProxies(r, spec.mcpTrustedProxyPrefixes)
}

func (spec *APISpec) prepareMCPOriginConfig() error {
	spec.mcpOriginConfigOnce.Do(func() {
		var configuredOrigins []string
		if spec.MCP != nil {
			configuredOrigins = spec.MCP.TrustedOrigins
		} else if spec.CORS.Enable {
			// CORS wildcards and patterns never confer MCP trust.
			for _, candidate := range spec.CORS.AllowedOrigins {
				if origin, err := internalhttputil.CanonicalOrigin(candidate); err == nil {
					configuredOrigins = append(configuredOrigins, origin)
				}
			}
		}
		origins, err := internalhttputil.CanonicalOrigins(configuredOrigins)
		if err != nil {
			spec.mcpOriginConfigErr = err
			return
		}
		spec.mcpTrustedOrigins = make(map[string]struct{}, len(origins))
		for _, origin := range origins {
			spec.mcpTrustedOrigins[origin] = struct{}{}
		}

		spec.mcpTrustedProxyPrefixes, spec.mcpOriginConfigErr = internalhttputil.ParseTrustedProxyCIDRs(
			spec.GlobalConfig.HttpServerOptions.TrustedProxyCIDRs,
		)
	})
	return spec.mcpOriginConfigErr
}

//nolint:staticcheck // middleware helpers use the interface's (error, status) return order.
func rejectMCPOrigin(w http.ResponseWriter) (error, int) {
	http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
	return nil, middleware.StatusRespond
}
