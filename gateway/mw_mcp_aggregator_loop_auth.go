package gateway

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/TykTechnologies/tyk/ctx"
	"github.com/TykTechnologies/tyk/internal/httpctx"
	"github.com/TykTechnologies/tyk/internal/mcp"
	"github.com/TykTechnologies/tyk/user"
)

const (
	mcpAggregatorLoopTrustKey       mcpContextKey = "mcp_aggregator_loop_trust"
	mcpAggregatorLoopAuthSkippedKey mcpContextKey = "mcp_aggregator_loop_auth_skipped"

	mcpAggregatorLoopSessionMetaKey = "mcp_aggregator_api_id"
)

// mcpAggregatorLoopTrust marks an in-process call from an aggregator to one of
// its aggregated MCP proxies. The aggregator has already authenticated the
// caller, so the aggregated proxy's own client authentication is skipped.
//
// A probe is the admission-time version check of an aggregator that may not
// be loaded yet; it is trusted for read-only discovery methods only.
type mcpAggregatorLoopTrust struct {
	OrgID           string
	AggregatorAPIID string
	UpstreamAPIID   string
	Probe           bool
	// VersionAPIID is the child version of UpstreamAPIID that serves the
	// call, set when the aggregated proxy's VersionCheck hands it over.
	VersionAPIID string
}

var errMCPAggregatorLoopTrustMismatch = errors.New("MCP aggregator loop trust descriptor does not match an admitted aggregated MCP proxy")

func ctxSetMCPAggregatorLoopTrust(r *http.Request, trust *mcpAggregatorLoopTrust) {
	setCtxValue(r, mcpAggregatorLoopTrustKey, trust)
}

func ctxGetMCPAggregatorLoopTrust(r *http.Request) (*mcpAggregatorLoopTrust, bool) {
	trust, ok := r.Context().Value(mcpAggregatorLoopTrustKey).(*mcpAggregatorLoopTrust)
	return trust, ok && trust != nil
}

// handOverMCPAggregatorLoopTrust lets the child version that serves a call to
// a versioned aggregated MCP proxy accept the loop trust issued for its base.
func handOverMCPAggregatorLoopTrust(r *http.Request, base, child *APISpec) {
	if trust, ok := ctxGetMCPAggregatorLoopTrust(r); ok && child != nil && child.APIDefinition != nil && trust.UpstreamAPIID == base.APIID {
		trust.VersionAPIID = child.APIID
	}
}

func isMCPAggregatorLoopRequest(r *http.Request) bool {
	_, ok := ctxGetMCPAggregatorLoopTrust(r)
	return ok
}

func ctxMCPAggregatorLoopAuthBypassed(r *http.Request) bool {
	skipped, ok := r.Context().Value(mcpAggregatorLoopAuthSkippedKey).(bool)
	return ok && skipped
}

func mcpAggregatorLoopAuthEnabledForSpec(spec *APISpec) bool {
	return spec != nil && spec.APIDefinition != nil && spec.IsMCPManaged() && !spec.IsMCPAggregator() && !spec.IsSyntheticMCPAdapter()
}

// MCPAggregatorLoopAuthBypassMiddleware admits trusted in-process calls from an
// MCP aggregator into one of its aggregated MCP proxies.
type MCPAggregatorLoopAuthBypassMiddleware struct {
	*BaseMiddleware
}

func (m *MCPAggregatorLoopAuthBypassMiddleware) Name() string {
	return "MCPAggregatorLoopAuthBypassMiddleware"
}

func (m *MCPAggregatorLoopAuthBypassMiddleware) EnabledForSpec() bool {
	return mcpAggregatorLoopAuthEnabledForSpec(m.Spec)
}

//nolint:staticcheck // ST1008: middleware interface requires (error, int).
func (m *MCPAggregatorLoopAuthBypassMiddleware) ProcessRequest(_ http.ResponseWriter, r *http.Request, _ interface{}) (error, int) {
	trust, ok := ctxGetMCPAggregatorLoopTrust(r)
	if !ok {
		return nil, http.StatusOK
	}
	// The trust stays on the request for the aggregated proxy's own self-loops
	// and is checked again on each; endMCPAggregatorLoopSession drops it
	// before the request reaches another API.
	if !m.validLoopTrust(r, trust) {
		m.Logger().WithFields(map[string]interface{}{
			"api_id":            m.Spec.APIID,
			"aggregator_api_id": trust.AggregatorAPIID,
			"upstream_api_id":   trust.UpstreamAPIID,
		}).Warn(errMCPAggregatorLoopTrustMismatch.Error())
		return errMCPAggregatorLoopTrustMismatch, http.StatusForbidden
	}

	session := user.NewSessionState()
	session.OrgID = m.Spec.OrgID
	session.KeyID = fmt.Sprintf("mcp-aggregator:%s:%s", trust.AggregatorAPIID, trust.UpstreamAPIID)
	// Scoped to the admitted aggregated proxy, so the session grants nothing
	// on any other API it might reach.
	session.AccessRights = map[string]user.AccessDefinition{
		m.Spec.APIID: {APIID: m.Spec.APIID, APIName: m.Spec.Name},
	}
	session.MetaData = map[string]interface{}{
		mcpAggregatorLoopSessionMetaKey: trust.AggregatorAPIID,
		"mcp_upstream_api_id":           trust.UpstreamAPIID,
	}
	ctxSetMCPAdapterLoopSession(r, session, gatewayHashKeys(m.Gw))
	setCtxValue(r, mcpAggregatorLoopAuthSkippedKey, true)
	ctxSetRequestStatus(r, StatusOkAndIgnore)
	return nil, http.StatusOK
}

func (m *MCPAggregatorLoopAuthBypassMiddleware) validLoopTrust(r *http.Request, trust *mcpAggregatorLoopTrust) bool {
	return validMCPAggregatorLoopTrust(m.Gw, m.Spec, r, trust)
}

// validMCPAggregatorLoopTrust reports whether trust admits r into spec, an
// aggregated MCP proxy that the trust's aggregator references.
func validMCPAggregatorLoopTrust(gw *Gateway, spec *APISpec, r *http.Request, trust *mcpAggregatorLoopTrust) bool {
	servedAPIID := trust.UpstreamAPIID
	if trust.VersionAPIID != "" {
		servedAPIID = trust.VersionAPIID
	}
	if gw == nil || servedAPIID != spec.APIID || trust.OrgID != spec.OrgID {
		return false
	}
	if trust.Probe {
		method := ctxGetMCPMethod(r)
		return method == mcp.MethodServerDiscover || method == mcp.MethodToolsList
	}
	agg, ok := gw.mcpAggregatorIndex.Lookup(trust.AggregatorAPIID)
	return ok && agg.OrgID == trust.OrgID && gw.mcpAggregatorIndex.Allows(trust.AggregatorAPIID, trust.UpstreamAPIID)
}

// isTrustedMCPAggregatorLoop reports whether r is an aggregator's in-process
// call into spec carrying a valid loop trust.
func isTrustedMCPAggregatorLoop(gw *Gateway, spec *APISpec, r *http.Request) bool {
	trust, ok := ctxGetMCPAggregatorLoopTrust(r)
	return ok && mcpAggregatorLoopAuthEnabledForSpec(spec) && validMCPAggregatorLoopTrust(gw, spec, r, trust)
}

// MCPAggregatorLoopAuthRestoreMiddleware ends the authentication skip started
// by MCPAggregatorLoopAuthBypassMiddleware.
type MCPAggregatorLoopAuthRestoreMiddleware struct {
	*BaseMiddleware
}

func (m *MCPAggregatorLoopAuthRestoreMiddleware) Name() string {
	return "MCPAggregatorLoopAuthRestoreMiddleware"
}

func (m *MCPAggregatorLoopAuthRestoreMiddleware) EnabledForSpec() bool {
	return mcpAggregatorLoopAuthEnabledForSpec(m.Spec)
}

//nolint:staticcheck // ST1008: middleware interface requires (error, int).
func (m *MCPAggregatorLoopAuthRestoreMiddleware) ProcessRequest(_ http.ResponseWriter, r *http.Request, _ interface{}) (error, int) {
	if ctxGetRequestStatus(r) == StatusOkAndIgnore {
		ctxSetRequestStatus(r, StatusOk)
	}
	setCtxValue(r, mcpAggregatorLoopAuthSkippedKey, false)
	return nil, http.StatusOK
}

// endMCPAggregatorLoopSession drops an aggregator loop trust and session
// before the aggregated proxy loops into another API, which must then
// authenticate the request on its own terms.
func endMCPAggregatorLoopSession(r *http.Request) {
	ctxSetMCPAggregatorLoopTrust(r, nil)
	session := ctxGetSession(r)
	if session == nil || session.MetaData[mcpAggregatorLoopSessionMetaKey] == nil {
		return
	}
	setCtxValue(r, ctx.SessionData, (*user.SessionState)(nil))
	httpctx.SetSelfLooping(r, false)
}

// isMCPAggregatorCatalogueHop reports whether r is an aggregator listing the
// tools of spec, one of its aggregated MCP proxies, or discovering it.
func isMCPAggregatorCatalogueHop(spec *APISpec, r *http.Request) bool {
	if _, ok := mcpAggregatorOriginOf(r, spec.APIID); !ok {
		return false
	}
	method := ctxGetMCPMethod(r)
	return method == mcp.MethodToolsList || method == mcp.MethodServerDiscover
}
