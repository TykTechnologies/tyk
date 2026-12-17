package gateway

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/sirupsen/logrus"

	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/apidef/oas"
	"github.com/TykTechnologies/tyk/ctx"
	"github.com/TykTechnologies/tyk/internal/httputil"
	"github.com/TykTechnologies/tyk/internal/mcp"
	restmcpadapter "github.com/TykTechnologies/tyk/internal/mcp/adapter"
	"github.com/TykTechnologies/tyk/internal/mcp/pairing"
)

const (
	mcpProxyPairingOmittedMsg  = "REST-as-MCP proxy omitted from pairing"
	mcpSourceAdapterOmittedMsg = "REST-as-MCP adapter omitted for source API"
)

type mcpAdapterCatalogue struct {
	unionTools []oas.DerivedTool
	toolViews  map[string]oas.MCPToolView
}

type mcpPairingSynthesisAnalysis struct {
	snapshot        pairing.Snapshot
	sourcesByID     map[string]*APISpec
	proxiesByRESTID map[string][]*APISpec
}

type pendingMCPProxyPairing struct {
	spec      *APISpec
	restAPIID string
}

// synthesizeMCPAdapterSpecs appends one hidden adapter per paired REST source.
// A source whose adapter cannot be built is left out with a warning, and the
// returned snapshot pairs only the proxies whose adapter was synthesised.
func synthesizeMCPAdapterSpecs(specs []*APISpec, existing map[string]*APISpec) ([]*APISpec, pairing.Snapshot, error) {
	analysis, err := analyzeMCPPairingsForSynthesis(specs)
	if err != nil {
		return specs, pairing.Snapshot{}, err
	}

	out := append([]*APISpec(nil), specs...)
	omittedSource := false
	for _, restID := range analysis.snapshot.ReferencedRESTAPIIDs() {
		proxies := analysis.proxiesByRESTID[restID]
		adapterID := pairing.CanonicalAdapterAPIID(restID)
		adapterSpec, err := buildMCPAdapterSpec(analysis.sourcesByID[restID], proxies, existing[adapterID])
		if err != nil {
			logMCPSourceAdapterOmitted(restID, callerProxyIDs(proxies), err.Error())
			delete(analysis.proxiesByRESTID, restID)
			omittedSource = true
			continue
		}
		out = append(out, adapterSpec)
	}

	if omittedSource {
		if analysis.snapshot, err = newMCPPairingSnapshot(analysis.proxiesByRESTID, analysis.sourcesByID); err != nil {
			return specs, pairing.Snapshot{}, err
		}
	}
	return out, analysis.snapshot, nil
}

func (gw *Gateway) currentSyntheticMCPAdapterSpecs() map[string]*APISpec {
	out := map[string]*APISpec{}
	if gw == nil {
		return out
	}

	gw.apisMu.RLock()
	defer gw.apisMu.RUnlock()

	for apiID, spec := range gw.apisByID {
		if spec != nil && spec.IsSyntheticMCPAdapter() {
			out[apiID] = spec
		}
	}
	return out
}

func (gw *Gateway) findInternalHTTPHandlerForLoop(apiNameOrID string, caller *APISpec, r *http.Request) (handler http.Handler, targetAPI *APISpec, ok bool) {
	targetName := apiNameOrID
	if caller == nil || caller.APIDefinition == nil || !caller.IsPairedMCPAdapterProxy() {
		if r != nil {
			// An unrelated internal loop must not reuse an earlier adapter hop.
			setCtxValue(r, mcpOriginHopKey, mcpOriginHop{})
		}
		return gw.findInternalHttpHandlerByNameOrID(targetName)
	}
	_, restAPIID, paired := pairedMCPAdapterTarget(caller.Proxy.TargetURL)
	if !paired {
		return nil, nil, false
	}
	targetName = pairing.CanonicalAdapterAPIID(restAPIID)
	handler, targetAPI, ok = gw.findInternalHttpHandlerByNameOrID(targetName)
	if !ok || r == nil || !establishMCPAdapterOriginHop(r, gw, caller, targetAPI) {
		// Keep denial local and before any adapter body parsing or SDK work.
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
		}), targetAPI, true
	}
	return handler, targetAPI, true
}

// computeMCPPairing returns the pairing snapshot loadApps would install for specs.
func computeMCPPairing(specs []*APISpec) (pairing.Snapshot, error) {
	_, snapshot, err := synthesizeMCPAdapterSpecs(specs, nil)
	return snapshot, err
}

// analyzeMCPPairingsForSynthesis indexes the specs and pairs each MCP proxy
// with its source REST API. A proxy whose source cannot be paired is left out
// with a warning; the other proxies are unaffected.
func analyzeMCPPairingsForSynthesis(specs []*APISpec) (mcpPairingSynthesisAnalysis, error) {
	analysis := mcpPairingSynthesisAnalysis{
		sourcesByID:     make(map[string]*APISpec, len(specs)),
		proxiesByRESTID: map[string][]*APISpec{},
	}
	pairedProxies := make([]pendingMCPProxyPairing, 0)

	for _, spec := range specs {
		if spec == nil || spec.APIDefinition == nil || spec.IsSyntheticMCPAdapter() {
			continue
		}
		analysis.sourcesByID[spec.APIID] = spec

		if !spec.IsPairedMCPAdapterProxy() {
			continue
		}
		if _, restAPIID, ok := pairedMCPAdapterTarget(spec.Proxy.TargetURL); ok {
			pairedProxies = append(pairedProxies, pendingMCPProxyPairing{spec: spec, restAPIID: restAPIID})
		}
	}

	for _, paired := range pairedProxies {
		if reason := mcpProxyPairingRefusal(paired.spec, analysis.sourcesByID[paired.restAPIID]); reason != "" {
			logMCPProxyPairingOmitted(paired.spec.APIID, paired.restAPIID, reason)
			continue
		}
		analysis.proxiesByRESTID[paired.restAPIID] = append(analysis.proxiesByRESTID[paired.restAPIID], paired.spec)
	}

	for _, proxies := range analysis.proxiesByRESTID {
		sort.Slice(proxies, func(i, j int) bool { return proxies[i].APIID < proxies[j].APIID })
	}

	snapshot, err := newMCPPairingSnapshot(analysis.proxiesByRESTID, analysis.sourcesByID)
	if err != nil {
		return mcpPairingSynthesisAnalysis{}, err
	}
	analysis.snapshot = snapshot
	return analysis, nil
}

// mcpProxyPairingRefusal returns why proxy cannot be paired with source, or
// an empty string when it can.
func mcpProxyPairingRefusal(proxy, source *APISpec) string {
	switch {
	case source == nil || source.APIDefinition == nil:
		return "source API not loaded"
	case !source.IsOAS:
		return "source API is a Classic API; REST-as-MCP sources must be Tyk OAS APIs"
	case !pairing.OrgsCompatible(source.OrgID, proxy.OrgID):
		return "source API belongs to another organisation"
	}
	return ""
}

func newMCPPairingSnapshot(proxiesByRESTID map[string][]*APISpec, sourcesByID map[string]*APISpec) (pairing.Snapshot, error) {
	var records []pairing.Record
	for restID, proxies := range proxiesByRESTID {
		for _, proxy := range proxies {
			records = append(records, pairing.Record{
				SourceRESTAPIID:  restID,
				SourceOrgID:      sourcesByID[restID].OrgID,
				CallerProxyAPIID: proxy.APIID,
				CallerProxyOrgID: proxy.OrgID,
			})
		}
	}
	return pairing.NewSnapshot(records)
}

func logMCPProxyPairingOmitted(proxyAPIID, sourceRESTAPIID, reason string) {
	log.WithFields(logrus.Fields{
		"proxy_api_id":       proxyAPIID,
		"source_rest_api_id": sourceRESTAPIID,
		"reason":             reason,
	}).Warn(mcpProxyPairingOmittedMsg)
}

func logMCPSourceAdapterOmitted(sourceRESTAPIID string, proxyAPIIDs []string, reason string) {
	log.WithFields(logrus.Fields{
		"source_rest_api_id": sourceRESTAPIID,
		"proxy_api_ids":      proxyAPIIDs,
		"reason":             reason,
	}).Warn(mcpSourceAdapterOmittedMsg)
}

func buildMCPAdapterSpec(rest *APISpec, proxies []*APISpec, existing *APISpec) (*APISpec, error) {
	if rest == nil || rest.APIDefinition == nil {
		return nil, fmt.Errorf("REST-as-MCP source spec is nil")
	}
	catalogue, err := deriveMCPAdapterCatalogue(rest, proxies)
	if err != nil {
		return nil, err
	}

	adapterID := pairing.CanonicalAdapterAPIID(rest.APIID)
	gw := gatewayForSyntheticAdapter(rest, existing)
	sdkAdapter := (*restmcpadapter.SDKAdapter)(nil)
	if existing != nil {
		sdkAdapter = existing.MCPAdapter.SDKAdapter
	}
	if sdkAdapter == nil {
		sdkAdapter, err = restmcpadapter.NewSDKAdapter(restmcpadapter.SDKServerConfig{
			Name:                  adapterID,
			Version:               "1.0",
			Tools:                 catalogue.unionTools,
			CallTool:              defaultMCPAdapterCallTool,
			RequireRequestBinding: true,
		})
		if err != nil {
			return nil, err
		}
	} else {
		if err := sdkAdapter.UpdateCallTool(defaultMCPAdapterCallTool); err != nil {
			return nil, err
		}
		if err := sdkAdapter.UpdateTools(catalogue.unionTools); err != nil {
			return nil, err
		}
	}

	allowedCallers := callerProxyIDs(proxies)
	adapterVersion := apidef.VersionInfo{UseExtendedPaths: true}
	adapterDef := &apidef.APIDefinition{
		APIID:    adapterID,
		Name:     adapterID,
		OrgID:    rest.OrgID,
		Active:   true,
		IsOAS:    true,
		Internal: true,
		// The public paired proxy owns MCP completion analytics. Suppress only
		// this hidden protocol adapter; the source REST API keeps its record.
		DoNotTrack: true,
		// The hidden adapter is only reachable through paired MCP proxies.
		// Caller-facing auth and policies are enforced on those proxies.
		UseKeylessAccess: true,
		VersionData: apidef.VersionData{
			NotVersioned: true,
			Versions: map[string]apidef.VersionInfo{
				"": adapterVersion,
			},
		},
		Proxy: apidef.ProxyConfig{
			ListenPath: "/" + adapterID + "/",
			TargetURL:  "http://127.0.0.1",
		},
	}
	adapterDef.MarkAsMCP()

	doc := oas.OAS{T: openapi3.T{
		OpenAPI: "3.0.3",
		Info:    &openapi3.Info{Title: adapterID, Version: "1.0.0"},
		Paths: openapi3.NewPaths(
			openapi3.WithPath(oas.AdapterLoopPath, &openapi3.PathItem{
				Post: &openapi3.Operation{OperationID: "mcp"},
			}),
		),
	}}
	doc.SetTykExtension(&oas.XTykAPIGateway{
		Info: oas.Info{
			ID:    adapterID,
			OrgID: rest.OrgID,
			Name:  adapterID,
			State: oas.State{Active: true},
		},
		Server: oas.Server{
			ListenPath: oas.ListenPath{Value: "/" + adapterID + "/"},
		},
		Upstream: oas.Upstream{URL: "http://127.0.0.1"},
	})

	return &APISpec{
		APIDefinition: adapterDef,
		OAS:           doc,
		Health: &DefaultHealthChecker{
			Gw:    gw,
			APIID: adapterID,
		},
		RxPaths: map[string][]URLSpec{
			adapterVersion.Name: {},
		},
		WhiteListEnabled: map[string]bool{
			adapterVersion.Name: false,
		},
		AuthManager: &DefaultSessionManager{Gw: gw},
		OrgSessionManager: &DefaultSessionManager{
			orgID: rest.OrgID,
			Gw:    gw,
		},
		GlobalConfig:    rest.GlobalConfig,
		endpointMatcher: rest.endpointMatcher,
		MCPAdapter: MCPAdapterRuntime{
			Synthetic:                true,
			SourceRESTAPIID:          rest.APIID,
			SDKAdapter:               sdkAdapter,
			AllowedCallerProxyAPIIDs: allowedCallers,
			ToolViews:                catalogue.toolViews,
			UnionTools:               append([]oas.DerivedTool(nil), catalogue.unionTools...),
		},
		JSONRPCRouter: mcp.NewRouter(),
	}, nil
}

func gatewayForSyntheticAdapter(specs ...*APISpec) *Gateway {
	for _, spec := range specs {
		if spec == nil {
			continue
		}
		if manager, ok := spec.AuthManager.(*DefaultSessionManager); ok && manager.Gw != nil {
			return manager.Gw
		}
		if manager, ok := spec.OrgSessionManager.(*DefaultSessionManager); ok && manager.Gw != nil {
			return manager.Gw
		}
		if health, ok := spec.Health.(*DefaultHealthChecker); ok && health.Gw != nil {
			return health.Gw
		}
	}
	return nil
}

func deriveMCPAdapterCatalogue(rest *APISpec, proxies []*APISpec) (mcpAdapterCatalogue, error) {
	if rest == nil {
		return mcpAdapterCatalogue{}, fmt.Errorf("REST-as-MCP source spec is nil")
	}

	unionByName := map[string]oas.DerivedTool{}
	toolViews := make(map[string]oas.MCPToolView, len(proxies))

	for _, proxy := range proxies {
		if proxy == nil || proxy.APIDefinition == nil {
			continue
		}
		view, warnings, err := oas.DeriveMCPToolView(&rest.OAS, proxy.OAS.GetTykMCPServerExtension())
		logMCPDeriveWarnings(proxy.APIID, rest.APIID, warnings)
		if err != nil {
			return mcpAdapterCatalogue{}, fmt.Errorf("build MCP tool view for proxy %q: %w", proxy.APIID, err)
		}
		if len(view.Tools) == 0 {
			log.WithFields(logrus.Fields{
				"api_id":      proxy.APIID,
				"api_name":    proxy.Name,
				"rest_api_id": rest.APIID,
			}).Warnf("REST-as-MCP proxy exposes no tools: no primitive in %s has allow: true for an existing source operation", oas.ExtensionTykMCPServer)
		}

		toolViews[proxy.APIID] = view
		for _, tool := range view.Tools {
			existing, duplicate := unionByName[tool.Name]
			if duplicate && derivedToolSourceIdentity(existing) != derivedToolSourceIdentity(tool) {
				return mcpAdapterCatalogue{}, fmt.Errorf("MCP tool alias conflict for %q: sources %q and %q", tool.Name, derivedToolSourceIdentity(existing), derivedToolSourceIdentity(tool))
			}
			unionByName[tool.Name] = tool
		}
	}

	unionTools := make([]oas.DerivedTool, 0, len(unionByName))
	for _, tool := range unionByName {
		unionTools = append(unionTools, tool)
	}
	sort.Slice(unionTools, func(i, j int) bool { return unionTools[i].Name < unionTools[j].Name })

	return mcpAdapterCatalogue{
		unionTools: unionTools,
		toolViews:  toolViews,
	}, nil
}

func (gw *Gateway) pairedMCPProxyIDsReferencingRESTSource(restAPIID string) []string {
	if gw == nil || restAPIID == "" {
		return nil
	}

	source, ok := gw.mcpPairingIndex.LookupSource(restAPIID)
	if !ok {
		return nil
	}
	return source.CallerProxyAPIIDs
}

func callerProxyIDs(proxies []*APISpec) []string {
	ids := make([]string, 0, len(proxies))
	for _, proxy := range proxies {
		if proxy != nil && proxy.APIID != "" {
			ids = append(ids, proxy.APIID)
		}
	}
	sort.Strings(ids)
	return ids
}

func defaultMCPAdapterCallTool(ctx context.Context, tool *oas.DerivedTool, args map[string]any) (*restmcpadapter.Recorder, error) {
	operationCtx := ctx
	current, ok := restmcpadapter.CurrentRequestContext(ctx)
	if !ok {
		return nil, fmt.Errorf("REST-as-MCP current request binding is missing")
	}
	ctx = current
	gw := mcpAdapterGatewayFromContext(ctx)
	adapterSpec := mcpAdapterSpecFromContext(ctx)
	parentReq := mcpAdapterParentRequestFromContext(ctx)
	if gw == nil || adapterSpec == nil || parentReq == nil {
		return nil, fmt.Errorf("REST-as-MCP adapter callback is not installed")
	}
	return gw.callMCPAdapterTool(operationCtx, parentReq, adapterSpec, tool, args)
}

func (gw *Gateway) callMCPAdapterTool(operationCtx context.Context, parentReq *http.Request, adapterSpec *APISpec, tool *oas.DerivedTool, args map[string]any) (*restmcpadapter.Recorder, error) {
	if gw == nil {
		return nil, fmt.Errorf("gateway is nil")
	}
	if parentReq == nil {
		return nil, fmt.Errorf("REST-as-MCP parent request is nil")
	}
	if adapterSpec == nil || !adapterSpec.IsSyntheticMCPAdapter() {
		return nil, fmt.Errorf("REST-as-MCP adapter spec is invalid")
	}
	if tool == nil {
		return nil, fmt.Errorf("REST-as-MCP tool is nil")
	}

	callerProxyID := ctxGetMCPAdapterCallerProxyID(parentReq)
	if callerProxyID == "" {
		return nil, fmt.Errorf("caller proxy is required")
	}
	if !gw.mcpPairingIndex.AllowsCaller(adapterSpec.APIID, callerProxyID) {
		return nil, fmt.Errorf("caller proxy is not allowed for REST-as-MCP adapter")
	}

	view, ok := adapterSpec.MCPAdapter.ToolViews[callerProxyID]
	if !ok {
		return nil, fmt.Errorf("caller proxy has no REST-as-MCP tool view")
	}
	callerTool, ok := view.ToolByName(tool.Name)
	if !ok {
		logMCPToolHiddenFromCaller(adapterSpec, callerProxyID, tool.Name)
		return nil, fmt.Errorf("tool not found")
	}

	sourceRESTAPIID := adapterSpec.MCPAdapter.SourceRESTAPIID
	upstreamReq, err := restmcpadapter.BuildUpstreamRequestWithContext(parentReq, operationCtx, &callerTool, sourceRESTAPIID, args)
	if err != nil {
		return nil, err
	}
	ctxSetMCPAdapterLoopTrust(upstreamReq, mcpAdapterLoopTrust{
		SourceRESTAPIID:  sourceRESTAPIID,
		AdapterAPIID:     adapterSpec.APIID,
		CallerProxyAPIID: callerProxyID,
	})

	handler, sourceSpec, ok := gw.findInternalHttpHandlerByNameOrID(sourceRESTAPIID)
	if !ok {
		return nil, fmt.Errorf("source REST API %q handler not found", sourceRESTAPIID)
	}
	pinSourceVersionArgument(upstreamReq, sourceSpec)
	addSourceURLVersion(upstreamReq, sourceSpec)
	addSourceListenPath(upstreamReq, sourceSpec)
	// The tool call carries the context of the request that looped into the
	// adapter, including the internal redirect target of that loop. Clear it,
	// so the source API routes the tool call's own, current URL: versioning
	// may still change it. An untyped nil, as a typed nil *url.URL would be
	// returned as the target.
	setCtxValue(upstreamReq, ctx.InternalRedirectTarget, nil)
	// The version resolved for the proxy must not pick the source API's
	// version: the version key or path segment pinned above does, and
	// getVersionFromRequest then strips it, or keeps it, as for a direct call.
	ctxSetVersionInfo(upstreamReq, nil)
	ctxSetVersionName(upstreamReq, nil)

	rec := restmcpadapter.NewRecorder()
	handler.ServeHTTP(rec, upstreamReq)
	return rec, nil
}

// pinSourceVersionArgument sets the version key of a tool call to a source
// API versioned by header or query parameter to the source API's own version.
// The tool call's tools come from that API's own OAS document, so the call goes
// to it, as addSourceURLVersion does for versioning by URL, and not to the
// default version or one a tool argument names. The key is set, not removed,
// as the operation may require it.
func pinSourceVersionArgument(r *http.Request, sourceSpec *APISpec) {
	version := sourceVersionName(sourceSpec)
	if version == "" {
		return
	}
	key := sourceSpec.VersionDefinition.Key
	if key == "" {
		return
	}
	switch sourceSpec.VersionDefinition.Location {
	case apidef.HeaderLocation:
		r.Header.Set(key, version)
	case apidef.URLParamLocation:
		if query := r.URL.Query(); query.Get(key) != version || len(query[key]) != 1 {
			query.Set(key, version)
			r.URL.RawQuery = query.Encode()
		}
	}
}

// sourceVersionName is the source API's own version name, or "" when the
// source API is not versioned. A child version, paired with an adapter of its
// own, has no versioning of its own and gets nothing pinned.
func sourceVersionName(sourceSpec *APISpec) string {
	if sourceSpec == nil || sourceSpec.APIDefinition == nil || !sourceSpec.VersionDefinition.Enabled {
		return ""
	}
	return sourceSpec.VersionDefinition.Name
}

// addSourceURLVersion puts the source API's own version in front of a tool
// call to a source API versioned by URL, so it reaches that version as a direct
// call naming it does, instead of taking the operation path's first segment
// for the version.
func addSourceURLVersion(r *http.Request, sourceSpec *APISpec) {
	version := sourceVersionName(sourceSpec)
	if version == "" || sourceSpec.VersionDefinition.Location != apidef.URLLocation {
		return
	}
	r.URL.Path = "/" + version + r.URL.Path
	if r.URL.RawPath != "" {
		r.URL.RawPath = (&url.URL{Path: "/" + version}).EscapedPath() + r.URL.RawPath
	}
}

// addSourceListenPath sends a tool call to the source API as a direct call to
// the operation: its path starts with the source API's listen path, which the
// source API then strips, or keeps, by its own setting, before it looks up the
// operation. Without it, an operation path that starts with the listen path
// loses that part, and an API that keeps its listen path never sends it
// upstream.
//
// A templated listen path (/{tenant}/) has no value to put in front. The call
// is marked instead, so the source API strips nothing from its path: the
// operation's middleware applies, and a source API that strips its listen path
// sends upstream what a direct call sends. One that keeps its listen path sends
// the operation path without the tenant, as a tool call has none to send.
func addSourceListenPath(r *http.Request, sourceSpec *APISpec) {
	if sourceSpec == nil || sourceSpec.APIDefinition == nil {
		return
	}
	listenPath := strings.TrimSuffix(sourceSpec.Proxy.ListenPath, "/")
	if listenPath == "" {
		return
	}
	if httputil.IsMuxTemplate(listenPath) {
		ctxSetMCPToolCallKeepsListenPath(r, sourceSpec.APIID)
		return
	}
	r.URL.Path = listenPath + r.URL.Path
	if r.URL.RawPath != "" {
		r.URL.RawPath = (&url.URL{Path: listenPath}).EscapedPath() + r.URL.RawPath
	}
}

func logMCPToolHiddenFromCaller(adapterSpec *APISpec, callerProxyID, toolName string) {
	log.WithFields(logrus.Fields{
		"tool_name":          toolName,
		"proxy_api_id":       callerProxyID,
		"source_rest_api_id": adapterSpec.MCPAdapter.SourceRESTAPIID,
		"adapter_api_id":     adapterSpec.APIID,
	}).Warn("MCP tool is not exposed for caller proxy")
}
