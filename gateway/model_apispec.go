package gateway

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/routers"

	"github.com/TykTechnologies/tyk-pump/analytics"
	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/apidef/oas"
	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/ctx"
	"github.com/TykTechnologies/tyk/internal/agentprotocol"
	"github.com/TykTechnologies/tyk/internal/certcheck"
	"github.com/TykTechnologies/tyk/internal/errors"
	"github.com/TykTechnologies/tyk/internal/graphengine"
	"github.com/TykTechnologies/tyk/internal/httpctx"
	"github.com/TykTechnologies/tyk/internal/httputil"
	"github.com/TykTechnologies/tyk/internal/jsonrpc"
	restmcpadapter "github.com/TykTechnologies/tyk/internal/mcp/adapter"
	"github.com/TykTechnologies/tyk/internal/mcp/tooloverride"

	_ "github.com/TykTechnologies/tyk/internal/mcp" // registers MCP VEM prefixes
)

// APISpec represents a path specification for an API, to avoid enumerating multiple nested lists, a single
// flattened URL list is checked for matching paths and then it's status evaluated if found.
type APISpec struct {
	*apidef.APIDefinition
	OAS oas.OAS

	sync.RWMutex

	Checksum         string
	RxPaths          map[string][]URLSpec
	WhiteListEnabled map[string]bool
	target           *url.URL
	AuthManager      SessionHandler
	OAuthManager     OAuthManagerInterface

	OrgSessionManager        SessionHandler
	EventPaths               map[apidef.TykEvent][]config.TykEventHandler
	Health                   HealthChecker
	JSVM                     JSVM
	GojaJSVM                 GojaJSVM
	ResponseChain            []TykResponseHandler
	RoundRobin               RoundRobin
	URLRewriteEnabled        bool
	CircuitBreakerEnabled    bool
	EnforcedTimeoutEnabled   bool
	LastGoodHostList         *apidef.HostList
	HasRun                   bool
	ServiceRefreshInProgress bool
	HTTPTransport            *TykRoundTripper
	HTTPTransportCreated     time.Time
	WSTransport              http.RoundTripper
	WSTransportCreated       time.Time
	GlobalConfig             config.Config
	OrgHasNoSession          bool
	AnalyticsPluginConfig    *GoAnalyticsPlugin

	// Chosen once in MakeSpec from the API type and the Gateway config.
	// Read through matcher().
	endpointMatcher endpointMatcher

	// Swapped by a reload while requests read it, so the reads stay lock-free.
	dnsDiscovery atomic.Pointer[dnsDiscoveryPlan]

	// So reconciling a spec twice does not stack unload hooks.
	dnsDiscoveryHooked bool

	unloadHooks []func()

	network analytics.NetworkStats

	GraphEngine graphengine.Engine

	oasRouter routers.Router
	// oasToolCallRouter routes MCP tool calls, which carry no listen path,
	// into an API with a templated listen path. Nil for other APIs.
	oasToolCallRouter routers.Router

	// UpstreamCertExpiryBatcher handles upstream certificate expiry checking
	UpstreamCertExpiryBatcher      certcheck.BackgroundBatcher
	upstreamCertExpiryCheckContext context.Context
	upstreamCertExpiryCancelFunc   context.CancelFunc
	upstreamCertExpiryInitOnce     sync.Once

	// MCPPrimitives maps primitive identifiers to their VEM paths for JSON-RPC routing.
	// Key format: "tool:{name}", "resource:{pattern}", "prompt:{name}"
	// Value: VEM path (e.g., "/mcp-tool:get-weather")
	MCPPrimitives map[string]string

	// MCPAdapter holds runtime-only REST-as-MCP synthetic adapter state. It is
	// never extracted to/persisted from API definitions or OAS documents.
	MCPAdapter MCPAdapterRuntime

	// mcpToolView is the admitted x-tyk-mcp-server tool view of a remote MCP
	// proxy; nil serves upstream tools unchanged. See loadRemoteMCPToolView.
	mcpToolView      atomic.Pointer[tooloverride.View]
	mcpToolViewState remoteMCPToolViewState
	// mcpResponseWarnings rate limits per-request MCP response warnings.
	mcpResponseWarnings mcpWarningLimiter

	JSONRPCRouter jsonrpc.Router

	// OperationsAllowListEnabled is true if any JSON-RPC operation (method-level) has
	// an allow rule enabled. Pre-calculated during API loading.
	OperationsAllowListEnabled bool

	// ToolsAllowListEnabled is true if any MCP tool has an allow rule enabled.
	// Pre-calculated during API loading.
	ToolsAllowListEnabled bool

	// ResourcesAllowListEnabled is true if any MCP resource has an allow rule enabled.
	// Pre-calculated during API loading.
	ResourcesAllowListEnabled bool

	// PromptsAllowListEnabled is true if any MCP prompt has an allow rule enabled.
	// Pre-calculated during API loading.
	PromptsAllowListEnabled bool

	// MCPAllowListEnabled is true if any MCP primitive (tool, resource, prompt) has an
	// allow rule enabled. Pre-calculated during API loading to avoid iterating through
	// all primitives on every JSON-RPC request that doesn't match a VEM.
	// This is a convenience flag that combines ToolsAllowListEnabled, ResourcesAllowListEnabled, and PromptsAllowListEnabled.
	MCPAllowListEnabled bool

	// compiledErrorOverrides holds the indexed error override rules for O(1) lookup.
	// Built from apidef.ErrorOverrides during gateway startup.
	compiledErrorOverrides atomic.Pointer[CompiledErrorOverrides]

	// MCP origin-security configuration is immutable for a loaded spec. Parse it
	// once and retain the canonical origins/proxy networks off the request path.
	mcpOriginConfigOnce     sync.Once
	mcpTrustedOrigins       map[string]struct{}
	mcpTrustedProxyPrefixes []netip.Prefix
	mcpOriginConfigErr      error

	// WebSocket origin checking is immutable for a loaded spec. Build the
	// checker once, off the request path.
	webSocketOriginOnce sync.Once
	webSocketOrigin     *httputil.WebSocketOriginChecker
	webSocketOriginErr  error
}

// MCPAdapterRuntime groups runtime-only state for a synthetic REST-as-MCP
// adapter API.
type MCPAdapterRuntime struct {
	Synthetic                bool
	SourceRESTAPIID          string
	SDKAdapter               *restmcpadapter.SDKAdapter
	AllowedCallerProxyAPIIDs []string
	ToolViews                map[string]oas.MCPToolView
	UnionTools               []oas.DerivedTool
}

// GetJSRunner returns the active JSRunner for this API spec based on the
// configured middleware driver. Returns nil if no JS VM is initialized.
func (a *APISpec) GetJSRunner() JSRunner {
	if a.CustomMiddleware.Driver == apidef.JavaScriptDriver {
		if a.GojaJSVM.Ready() {
			return &a.GojaJSVM
		}
		return nil
	}
	if a.JSVM.Ready() {
		return &a.JSVM
	}
	return nil
}

// CheckSpecMatchesStatus checks if a URL spec has a specific status.
// Deprecated: The function doesn't follow go return conventions (T, ok); use FindSpecMatchesStatus;
func (a *APISpec) CheckSpecMatchesStatus(r *http.Request, rxPaths []URLSpec, mode URLStatus) (bool, interface{}) {
	matchPath, method := a.getMatchPathAndMethod(r, mode)

	for i := range rxPaths {
		if rxPaths[i].Status != mode {
			continue
		}
		if !rxPaths[i].matchesMethod(method) {
			continue
		}
		if !rxPaths[i].matchesPath(r, matchPath, a) {
			continue
		}

		if spec, ok := rxPaths[i].modeSpecificSpec(mode); ok {
			return true, spec
		}
	}
	return false, nil
}

func (a *APISpec) GetTykExtension() *oas.XTykAPIGateway {
	if !a.IsOAS {
		return nil
	}
	res := a.OAS.GetTykExtension()
	if res == nil {
		log.Warn("APISpec is an invalid OAS API")
	}
	return res
}

// GetCompiledErrorOverrides returns the compiled error overrides for O(1) lookup.
func (a *APISpec) GetCompiledErrorOverrides() *CompiledErrorOverrides {
	return a.compiledErrorOverrides.Load()
}

// SetCompiledErrorOverrides stores the compiled error overrides.
func (a *APISpec) SetCompiledErrorOverrides(compiled *CompiledErrorOverrides) {
	a.compiledErrorOverrides.Store(compiled)
}

// GetPRMConfig returns the Protected Resource Metadata configuration
// for the API.
//
// Resolution order:
//  1. If the OAS doc has an explicit `protectedResourceMetadata` block with
//     `enabled: true`, return it as configured.
//  2. If the API is MCP-managed and no explicit PRM block is provided (or the
//     authentication block is missing entirely), synthesise a default
//     `enabled: true, mode: ""` so mirror mode kicks in automatically.
//     The empty-mode + no-resource shape resolves to mirror in
//     EffectiveMode, so users can put Tyk in front of an MCP-managed API
//     with zero PRM-specific config.
//  3. Otherwise return nil — the API has no PRM serving.
func (a *APISpec) GetPRMConfig() *oas.ProtectedResourceMetadata {
	ext := a.GetTykExtension()
	var prm *oas.ProtectedResourceMetadata
	if ext != nil && ext.Server.Authentication != nil {
		prm = ext.Server.Authentication.ProtectedResourceMetadata
	}

	if prm != nil && prm.Enabled {
		return prm
	}

	// MCP-managed default: mirror without any explicit PRM config.
	if prm == nil && a.IsMCPManaged() {
		return &oas.ProtectedResourceMetadata{Enabled: true}
	}
	return nil
}

// GetOAuth2Config returns a configured oauth2 security scheme on this
// API, if any. Returns the scheme's name and the typed config.
// Duplicate oauth2 schemes are not validated at load time (matching the
// behaviour of every other auth scheme on this map); when more than one
// is configured, the choice is map-iteration dependent.
func (a *APISpec) GetOAuth2Config() (string, *oas.OAuth2) {
	if !a.IsOAS {
		return "", nil
	}
	ext := a.GetTykExtension()
	if ext == nil || ext.Server.Authentication == nil {
		return "", nil
	}
	for name := range ext.Server.Authentication.SecuritySchemes {
		if cfg := a.OAS.GetTykOAuth2Config(name); cfg != nil {
			return name, cfg
		}
	}
	return "", nil
}

// GetOAuth2PRMConfig returns the new-style PRM config carried under the
// oauth2 security scheme and its scheme name, when enabled; ("", nil)
// otherwise. Wins over the deprecated top-level block (GetPRMConfig)
// when both exist.
func (a *APISpec) GetOAuth2PRMConfig() (string, *oas.OAuth2PRM) {
	name, cfg := a.GetOAuth2Config()
	if cfg == nil || cfg.ProtectedResourceMetadata == nil || !cfg.ProtectedResourceMetadata.Enabled {
		return "", nil
	}
	return name, cfg.ProtectedResourceMetadata
}

// IsPRMEnabled reports whether this API serves Protected Resource Metadata
// via either location: the new oauth2 security scheme block
// (GetOAuth2PRMConfig, which wins) or the deprecated top-level block
// (GetPRMConfig). Callers that only need to know "is PRM on" should use this
// rather than probing one location, so both config styles are honoured.
func (a *APISpec) IsPRMEnabled() bool {
	if name, _ := a.GetOAuth2PRMConfig(); name != "" {
		return true
	}
	return a.GetPRMConfig() != nil
}

// FindSpecMatchesStatus checks if a URL spec has a specific status and returns the URLSpec for it.
func (a *APISpec) FindSpecMatchesStatus(r *http.Request, rxPaths []URLSpec, mode URLStatus) (*URLSpec, bool) {
	matchPath, method := a.getMatchPathAndMethod(r, mode)

	for i := range rxPaths {
		if rxPaths[i].Status != mode {
			continue
		}
		if !rxPaths[i].matchesMethod(method) {
			continue
		}
		if !rxPaths[i].matchesPath(r, matchPath, a) {
			continue
		}

		return &rxPaths[i], true
	}
	return nil, false
}

// isJSONRPCVEMPath returns true if the request is a JSON-RPC routed request
// targeting a protocol VEM path. In this case, the listen path should not be
// stripped as the VEM path is already in its final form.
func isJSONRPCVEMPath(r *http.Request, path string) bool {
	return httpctx.IsJsonRPCRouting(r) && agentprotocol.IsProtocolVEMPath(path)
}

// getMatchPathAndMethod retrieves the match path and method from the request based on the mode.
func (a *APISpec) getMatchPathAndMethod(r *http.Request, mode URLStatus) (string, string) {
	var (
		matchPath = r.URL.Path
		method    = r.Method
	)

	if mode == TransformedJQResponse || mode == HeaderInjectedResponse || mode == TransformedResponse {
		matchPath = ctxGetUrlRewritePath(r)
		method = ctxGetRequestMethod(r)
		if matchPath == "" {
			matchPath = r.URL.Path
		}
	}

	matchPath = a.matcher().matchPath(r, matchPath, a)

	if !strings.HasPrefix(matchPath, "/") {
		matchPath = "/" + matchPath
	}

	return matchPath, method
}

func (a *APISpec) injectIntoReqContext(req *http.Request) {
	if a.IsOAS {
		ctx.SetOASDefinition(req, &a.OAS)
	} else {
		ctx.SetDefinition(req, a.APIDefinition)
	}
}

// findOASRoute matches the request to an OAS route via the API's OAS
// router (path templates included). Returns nil when none matches.
func (a *APISpec) findOASRoute(r *http.Request) (*routers.Route, map[string]string) {
	router := a.oasRouterFor(r)
	if router == nil {
		log.Warningf("OAS router not initialized properly. Unable to find route for %s %v", r.Method, r.URL)
		return nil, nil
	}

	rClone := *r
	rClone.URL = ctxGetInternalRedirectTarget(r)

	route, pathParams, err := router.FindRoute(&rClone)

	if errors.Is(err, routers.ErrPathNotFound) {
		log.Tracef("Unable to find route for %s %v at spec %v", r.Method, r.URL, a.Id)
		return nil, nil
	}

	if err != nil {
		log.Errorf("Error finding route: %v", err)
		return nil, nil
	}

	return route, pathParams
}

// oasRouterFor returns the OAS router for r. A tool call that keeps a
// templated listen path has no listen path for oasRouter to match, so it is
// routed without one.
func (a *APISpec) oasRouterFor(r *http.Request) routers.Router {
	if a.oasToolCallRouter != nil && mcpToolCallKeepsListenPath(r, a.APIID) {
		return a.oasToolCallRouter
	}
	return a.oasRouter
}

func (a *APISpec) findOperation(r *http.Request) *Operation {
	middleware := a.OAS.GetTykMiddleware()
	if middleware == nil {
		return nil
	}

	route, pathParams := a.findOASRoute(r)
	if route == nil {
		return nil
	}

	operation, ok := middleware.Operations[route.Operation.OperationID]
	if !ok {
		log.Warningf("No operation found for ID: %s", route.Operation.OperationID)
		return nil
	}

	return &Operation{
		Operation:  operation,
		route:      route,
		pathParams: pathParams,
	}
}

// findRouteForOASPath finds the OAS route using the OAS path pattern (e.g., "/users/{id}")
// and method, rather than the actual request path. This is used when gateway path matching
// (prefix/suffix) matches a broader pattern than the exact OAS path.
// The actualPath parameter is the request path stripped of the listen path.
// The fullRequestPath is the original request path (used for regexp listen paths).
func (a *APISpec) findRouteForOASPath(r *http.Request, oasPath, method, actualPath, fullRequestPath string) (*routers.Route, map[string]string, error) {
	router := a.oasRouterFor(r)
	if router == nil {
		return nil, nil, errors.New("OAS router not initialized")
	}

	// For listen paths with mux-style variables (regexp), we need to use the actual
	// request path because the OAS router's server URL contains the variable pattern.
	// For regular listen paths, we build a synthetic path. A tool call routed
	// without its templated listen path uses the OAS path alone.
	var routePath string
	if router != a.oasRouter {
		routePath = oasPath
	} else if httputil.IsMuxTemplate(a.Proxy.ListenPath) {
		// For regexp listen paths like /product-regexp1/{name:.*}
		// Use the full request path as the OAS router expects actual values
		routePath = fullRequestPath
	} else {
		// For regular listen paths, combine listen path + OAS path
		routePath = strings.TrimSuffix(a.Proxy.ListenPath, "/") + oasPath
	}

	syntheticURL, err := url.Parse(routePath)
	if err != nil {
		return nil, nil, err
	}

	syntheticReq := &http.Request{
		Method: method,
		URL:    syntheticURL,
	}

	route, _, err := router.FindRoute(syntheticReq)
	if err != nil {
		return nil, nil, err
	}

	// Extract path parameters from the actual request path by matching against
	// the OAS path pattern. This handles cases where the OAS path has parameters
	// like /users/{id} and we need to extract the actual id value from the request.
	pathParams := extractPathParams(oasPath, actualPath)

	return route, pathParams, nil
}

// endpointMatcher decides how a request path is matched against the endpoint
// specs of an API. One implementation per matching mode, chosen once per API
// in MakeSpec, so no per-request code consults the mode.
type endpointMatcher interface {
	// matchPath returns the request path CheckSpecMatchesStatus and
	// FindSpecMatchesStatus hand to matchesPath.
	matchPath(r *http.Request, path string, api *APISpec) string
	// matchesPath reports whether the request path matches the spec regex.
	matchesPath(r *http.Request, spec *URLSpec, reqPath string, api *APISpec) bool
	// grants reports whether a matched allow or ignoreAuthentication entry
	// applies to the request.
	grants(r *http.Request, spec *URLSpec, api *APISpec) bool
}

// matcher returns the API's endpoint matcher. A spec built outside MakeSpec
// has none and keeps the matching every API used before TT-18034.
func (a *APISpec) matcher() endpointMatcher {
	if a.endpointMatcher == nil {
		return legacyEndpointMatcher{}
	}
	return a.endpointMatcher
}

// newEndpointMatcher picks the matcher for the API. Tyk OAS endpoints, and the
// allow list and ignoreAuthentication entries of Tyk Classic APIs, match the
// path proxied upstream; allow_unsafe_listen_path_matching restores
// legacyEndpointMatcher for both.
func newEndpointMatcher(spec *APISpec) endpointMatcher {
	switch {
	case spec.GlobalConfig.AllowUnsafeListenPathMatching:
		return legacyEndpointMatcher{}
	case spec.IsOAS:
		return oasEndpointMatcher{}
	default:
		return classicEndpointMatcher{}
	}
}

// legacyEndpointMatcher is the matching every API used before TT-18034: the
// listen path is stripped before matching, and the regex is tried against the
// path with listen path and version stripped, with the listen path stripped,
// and against the full URL including the listen path. Customers declare
// Classic endpoint paths that include the listen path, so the last step stays.
type legacyEndpointMatcher struct{}

func (legacyEndpointMatcher) matchPath(r *http.Request, path string, api *APISpec) string {
	if api.Proxy.ListenPath != "/" && !isJSONRPCVEMPath(r, path) {
		return api.stripListenPathFor(r, path)
	}
	return path
}

func (legacyEndpointMatcher) matchesPath(r *http.Request, spec *URLSpec, reqPath string, api *APISpec) bool {
	clean := api.stripListenPathFor(r, reqPath)
	noVersion := api.StripVersionPath(clean)
	// match /users
	if noVersion != clean && spec.spec.MatchString(noVersion) {
		return true
	}
	// match /v3/users
	if spec.spec.MatchString(clean) {
		return true
	}
	// match /listenpath/v3/users
	if spec.spec.MatchString(reqPath) {
		return true
	}
	return false
}

func (legacyEndpointMatcher) grants(*http.Request, *URLSpec, *APISpec) bool {
	return true
}

// oasEndpointMatcher matches Tyk OAS endpoints against the path proxied
// upstream only: the listen path is stripped once, in matchesPath, and the
// full URL is never tried, so what the allow list approves is what the
// upstream receives. Allow and ignoreAuthentication entries additionally
// require the exact declared operation.
type oasEndpointMatcher struct{}

func (oasEndpointMatcher) matchPath(_ *http.Request, path string, _ *APISpec) string {
	return path
}

func (oasEndpointMatcher) matchesPath(r *http.Request, spec *URLSpec, reqPath string, api *APISpec) bool {
	clean := api.stripListenPathFor(r, reqPath)
	noVersion := api.StripVersionPath(clean)
	// match /users
	if noVersion != clean && spec.spec.MatchString(noVersion) {
		return true
	}
	// match /v3/users
	if spec.spec.MatchString(clean) {
		return true
	}
	// Denying entries keep the full URL step: narrowing a denial is not safe.
	// VEM paths are internal looping targets without a listen path, so the
	// full URL is the only form they can be matched against.
	if spec.Status == BlackList || spec.Status == Internal || agentprotocol.IsProtocolVEMPath(reqPath) {
		return spec.spec.MatchString(reqPath)
	}
	return false
}

func (oasEndpointMatcher) grants(r *http.Request, spec *URLSpec, api *APISpec) bool {
	return api.oasOperationMatches(r, spec)
}

// classicEndpointMatcher keeps legacyEndpointMatcher for Tyk Classic APIs,
// except for allow list and ignoreAuthentication entries on APIs that strip the
// listen path: those are matched only against the path proxied upstream, as
// matching them against the full URL or a version-stripped form can approve
// one endpoint and proxy another. Endpoint-level middleware, block list and
// internal entries, VEM paths and APIs that do not strip the listen path keep
// the legacy matching unchanged. For the latter, legacy matching also accepts
// the path with the listen path stripped, which is not the path proxied
// upstream.
type classicEndpointMatcher struct{}

func (classicEndpointMatcher) matchPath(r *http.Request, path string, api *APISpec) string {
	return legacyEndpointMatcher{}.matchPath(r, path, api)
}

func (classicEndpointMatcher) matchesPath(r *http.Request, spec *URLSpec, reqPath string, api *APISpec) bool {
	if !grantsAccess(spec) || fullPathIsProxied(api) || agentprotocol.IsProtocolVEMPath(reqPath) {
		return legacyEndpointMatcher{}.matchesPath(r, spec, reqPath, api)
	}

	// Match only the path proxied upstream. The full URL is not it, and
	// neither is StripVersionPath(clean): VersionCheck has already removed a
	// stripped URL version segment from the request path, and with header or
	// query versioning there is none, so StripVersionPath would drop a
	// segment that is still proxied (/admin/users would match /users).
	return spec.spec.MatchString(api.stripListenPathFor(r, reqPath))
}

// grantsAccess reports whether a matched entry lets a request through the
// allow list or past authentication.
func grantsAccess(spec *URLSpec) bool {
	return spec.Status == WhiteList || spec.Status == Ignored
}

func (classicEndpointMatcher) grants(*http.Request, *URLSpec, *APISpec) bool {
	return true
}

// fullPathIsProxied reports whether the full request path, including the listen
// path, is the path proxied upstream, i.e. a Tyk Classic API that does not strip
// the listen path. Such APIs keep the legacy matching, which also accepts the
// path with the listen path stripped: entries may be written either relative to
// the listen path or with it, and the gateway cannot tell which. Tyk OAS
// endpoint paths are relative to the listen path by definition, so this only
// applies to Tyk Classic APIs.
func fullPathIsProxied(api *APISpec) bool {
	return !api.IsOAS && !api.Proxy.StripListenPath
}

// oasOperationMatches reports whether the request targets exactly the OAS
// operation an allow or ignoreAuthentication entry was declared for, path
// parameter schemas included. Other entries, and entries not declared in the
// OAS document, keep the regex verdict.
func (a *APISpec) oasOperationMatches(r *http.Request, spec *URLSpec) bool {
	if !spec.oasExact.enabled {
		return true
	}

	meta := spec.Whitelist
	if spec.Status == Ignored {
		meta = spec.Ignored
	}

	pathItem := a.OAS.Paths.Value(meta.Path)
	if pathItem == nil {
		return true
	}

	method := meta.Method
	if method == "" {
		method = r.Method
	}

	operation := pathItem.GetOperation(strings.ToUpper(method))
	if operation == nil {
		return true
	}

	// Versioning has already removed a stripped version from the path, so
	// StripVersionPath, which drops any first segment, is not applied here.
	clean := a.stripBaseListenPath(r, a.stripListenPathFor(r, oasMatchPath(r.URL)))
	for _, candidate := range []string{a.stripURLVersionSegment(r, clean), clean} {
		params, ok := spec.oasExact.matches(candidate)
		if !ok {
			continue
		}
		// validateRequest on the operation keeps answering invalid parameter
		// values with its configured status code. It runs after authentication,
		// so an ignoreAuthentication entry still checks the parameters itself.
		if spec.Status == WhiteList && a.validateRequestEnabled(operation.OperationID) {
			return true
		}
		return pathParamsMatchParameters(params, pathParameters(pathItem, operation))
	}

	return false
}

// stripBaseListenPath makes the path of a child version relative to the
// listen path of a base API that kept it in the path. A tool call into a
// base API with a templated listen path has none to strip.
func (a *APISpec) stripBaseListenPath(r *http.Request, path string) string {
	if a.VersionDefinition.BaseID == "" || mcpToolCallKeepsListenPath(r, a.VersionDefinition.BaseID) {
		return path
	}

	listenPath := ctxGetBaseListenPath(r)
	if listenPath == "" {
		return path
	}

	return httputil.StripListenPath(listenPath, path)
}

// stripURLVersionSegment removes the URL version segment that versioning left
// in the path, on the base API and on its child versions. OAS paths never
// contain it, whether or not the upstream receives it.
func (a *APISpec) stripURLVersionSegment(r *http.Request, path string) string {
	if a.VersionDefinition.Location != apidef.URLLocation && a.VersionDefinition.BaseID == "" {
		return path
	}

	segment := ctxGetURLVersionSegment(r)
	if segment == "" {
		return path
	}

	if rest, ok := strings.CutPrefix(path, "/"+segment+"/"); ok {
		return "/" + rest
	}

	return path
}

// pathParameters returns the operation parameters plus the path item
// parameters the operation does not override (same name and location).
func pathParameters(pathItem *openapi3.PathItem, operation *openapi3.Operation) openapi3.Parameters {
	if len(pathItem.Parameters) == 0 {
		return operation.Parameters
	}

	merged := make(openapi3.Parameters, 0, len(operation.Parameters)+len(pathItem.Parameters))
	merged = append(merged, operation.Parameters...)
	for _, ref := range pathItem.Parameters {
		if ref == nil || ref.Value == nil {
			continue
		}
		overridden := false
		for _, opRef := range operation.Parameters {
			if opRef != nil && opRef.Value != nil && opRef.Value.Name == ref.Value.Name && opRef.Value.In == ref.Value.In {
				overridden = true
				break
			}
		}
		if !overridden {
			merged = append(merged, ref)
		}
	}

	return merged
}

// validateRequestEnabled reports whether the Tyk validateRequest middleware
// is enabled on the OAS operation.
func (a *APISpec) validateRequestEnabled(operationID string) bool {
	middleware := a.OAS.GetTykMiddleware()
	if middleware == nil {
		return false
	}
	operation := middleware.Operations[operationID]
	return operation != nil && operation.ValidateRequest != nil && operation.ValidateRequest.Enabled
}

// matchCandidatePath looks up the path item and operation from the OAS spec for a
// candidate path+method, extracts path parameters from the actual request path, and
// validates them against the operation's path parameter schemas. Returns the operation,
// path params, and true if the candidate matches; false otherwise.
// This is the shared disambiguation logic used by both validate request and mock response.
func (a *APISpec) matchCandidatePath(oasPath, oasMethod, strippedPath string) (*openapi3.PathItem, *openapi3.Operation, map[string]string, bool) {
	pathItem := a.OAS.Paths.Value(oasPath)
	if pathItem == nil {
		return nil, nil, nil, false
	}
	operation := pathItem.GetOperation(oasMethod)
	if operation == nil {
		return nil, nil, nil, false
	}

	pathParams := extractPathParams(oasPath, strippedPath)
	if !pathParamsMatchOperation(pathParams, operation) {
		return nil, nil, nil, false
	}

	return pathItem, operation, pathParams, true
}

// extractPathParams extracts path parameter values from actualPath based on the
// OAS path pattern. For example, if oasPath is "/users/{id}" and actualPath is
// "/users/123", it returns map[string]string{"id": "123"}.
func extractPathParams(oasPath, actualPath string) map[string]string {
	params := make(map[string]string)

	oasParts := strings.Split(strings.Trim(oasPath, "/"), "/")
	actualParts := strings.Split(strings.Trim(actualPath, "/"), "/")

	for i, oasPart := range oasParts {
		if i >= len(actualParts) {
			break
		}
		// Check if this is a path parameter (wrapped in {})
		if strings.HasPrefix(oasPart, "{") && strings.HasSuffix(oasPart, "}") {
			paramName := oasPart[1 : len(oasPart)-1]
			params[paramName] = actualParts[i]
		}
	}

	return params
}

// APIType returns the api_type string for the given API spec.
// Precedence: mcp > graphql > oas > classic.
func (a *APISpec) APIType() string {
	switch {
	case a.IsMCP():
		return "mcp"
	case a.GraphQL.Enabled:
		return "graphql"
	case a.IsOAS:
		return "oas"
	default:
		return "classic"
	}
}

// IsSyntheticMCPAdapter reports whether this spec is a hidden runtime-only
// adapter synthesized for a REST-as-MCP proxy/source pairing.
func (a *APISpec) IsSyntheticMCPAdapter() bool {
	return a != nil && a.MCPAdapter.Synthetic
}

// IsMCPAggregator reports whether this spec is an MCP aggregator: an MCP API
// with the reserved aggregator upstream and an x-tyk-mcp-aggregator extension.
func (a *APISpec) IsMCPAggregator() bool {
	return a != nil && a.APIDefinition.IsMCPAggregator() && a.OAS.GetTykMCPAggregatorExtension() != nil
}
