package gateway

import (
	"net/http"
	"net/http/httptest"
	"sort"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/apidef/oas"
	"github.com/TykTechnologies/tyk/internal/mcp/pairing"
	mockstorage "github.com/TykTechnologies/tyk/storage/mock"
)

func TestComputeMCPPairing(t *testing.T) {
	rest := restSourceSpec("rest-1", "org-1", true)
	proxy := pairedMCPProxySpec("proxy-1", "org-1", "rest-1", nil)

	snapshot, err := computeMCPPairing([]*APISpec{rest, proxy})
	require.NoError(t, err)

	source, ok := snapshot.LookupSource("rest-1")
	require.True(t, ok)
	assert.Equal(t, "rest-1__mcp-server", source.AdapterAPIID)
	assert.Equal(t, []string{"proxy-1"}, source.CallerProxyAPIIDs)
}

func TestComputeMCPPairing_CrossOrgProxyLeftOut(t *testing.T) {
	rest := restSourceSpec("rest-1", "org-rest", true)
	proxy := pairedMCPProxySpec("proxy-1", "org-proxy", "rest-1", nil)

	snapshot, err := computeMCPPairing([]*APISpec{rest, proxy})
	require.NoError(t, err)
	assert.Empty(t, snapshot.ReferencedRESTAPIIDs())
	assert.False(t, snapshot.AllowsCaller("rest-1__mcp-server", "proxy-1"))
}

func TestReferencedMCPAdapterRESTIDs_AreProxyDriven(t *testing.T) {
	rest := restSourceSpec("rest-1", "org-1", true)
	unreferenced := restSourceSpec("rest-2", "org-1", true)
	proxy := pairedMCPProxySpec("proxy-1", "org-1", "rest-1", nil)

	snapshot, err := computeMCPPairing([]*APISpec{rest, unreferenced, proxy})
	require.NoError(t, err)

	assert.Equal(t, []string{"rest-1"}, snapshot.ReferencedRESTAPIIDs())
}

func TestReferencedMCPAdapterRESTIDs_RemainsAfterOneProxyRemoved(t *testing.T) {
	rest := restSourceSpec("rest-1", "org-1", true)
	proxy := pairedMCPProxySpec("proxy-remaining", "org-1", "rest-1", nil)

	snapshot, err := computeMCPPairing([]*APISpec{rest, proxy})
	require.NoError(t, err)

	source, ok := snapshot.LookupSource("rest-1")
	require.True(t, ok)
	assert.Equal(t, []string{"proxy-remaining"}, source.CallerProxyAPIIDs)
	assert.False(t, snapshot.AllowsCaller(pairing.CanonicalAdapterAPIID("rest-1"), "proxy-removed"))
}

func TestComputeMCPPairing_DuplicateProxyTargetsAllowed(t *testing.T) {
	rest := restSourceSpec("rest-1", "org-1", true)
	proxy1 := pairedMCPProxySpec("proxy-1", "org-1", "rest-1", nil)
	proxy2 := pairedMCPProxySpec("proxy-2", "org-1", "rest-1", nil)

	snapshot, err := computeMCPPairing([]*APISpec{rest, proxy1, proxy2})
	require.NoError(t, err)

	source, ok := snapshot.LookupSource("rest-1")
	require.True(t, ok)
	assert.Equal(t, []string{"proxy-1", "proxy-2"}, source.CallerProxyAPIIDs)
}

func TestAnalyzeMCPPairingsForSynthesis_BuildsLookupsAndSnapshot(t *testing.T) {
	rest := restSourceSpec("rest-1", "org-1", true)
	unreferenced := restSourceSpec("rest-2", "org-1", true)
	proxy2 := pairedMCPProxySpec("proxy-2", "org-1", "rest-1", nil)
	proxy1 := pairedMCPProxySpec("proxy-1", "org-1", "rest-1", nil)

	analysis, err := analyzeMCPPairingsForSynthesis([]*APISpec{rest, unreferenced, proxy2, proxy1})
	require.NoError(t, err)

	assert.Same(t, rest, analysis.sourcesByID["rest-1"])
	assert.Same(t, unreferenced, analysis.sourcesByID["rest-2"])
	assert.Equal(t, []string{"proxy-1", "proxy-2"}, callerProxyIDs(analysis.proxiesByRESTID["rest-1"]))
	assert.Equal(t, []string{"rest-1"}, analysis.snapshot.ReferencedRESTAPIIDs())

	source, ok := analysis.snapshot.LookupSource("rest-1")
	require.True(t, ok)
	assert.Equal(t, []string{"proxy-1", "proxy-2"}, source.CallerProxyAPIIDs)
}

func TestDeriveMCPAdapterCatalogue_BuildsProxySpecificToolViewsAndUnion(t *testing.T) {
	rest := restSourceSpec("rest-1", "org-1", true)
	proxy1 := pairedMCPProxySpec("proxy-1", "org-1", "rest-1", &oas.TykMCPServer{
		Primitives: []oas.TykMCPServerPrimitive{
			{Source: oas.TykMCPServerSource{OperationID: "list_orders"}, Name: "orders", Description: "orders visible to proxy one", Allow: boolPtr(true)},
		},
	})
	proxy2 := pairedMCPProxySpec("proxy-2", "org-1", "rest-1", &oas.TykMCPServer{
		Primitives: []oas.TykMCPServerPrimitive{
			{Source: oas.TykMCPServerSource{OperationID: "create_order"}, Name: "make_order", Description: "orders visible to proxy two", Allow: boolPtr(true)},
		},
	})

	catalogue, err := deriveMCPAdapterCatalogue(rest, []*APISpec{proxy1, proxy2})
	require.NoError(t, err)

	assert.Equal(t, []string{"make_order", "orders"}, derivedToolNames(catalogue.unionTools))
	assert.Equal(t, []string{"orders"}, catalogue.toolViews["proxy-1"].ToolNames())
	assert.Equal(t, []string{"make_order"}, catalogue.toolViews["proxy-2"].ToolNames())
	assert.Equal(t, "orders visible to proxy one", catalogue.toolViews["proxy-1"].Tools[0].Description)
	assert.Equal(t, "orders visible to proxy two", catalogue.toolViews["proxy-2"].Tools[0].Description)
}

func TestDeriveMCPAdapterCatalogue_SkipsStaleOverrideAndLogsWarning(t *testing.T) {
	hook := log.GetTestHook(t)

	rest := restSourceSpec("rest-1", "org-1", true)
	proxy := pairedMCPProxySpec("proxy-1", "org-1", "rest-1", &oas.TykMCPServer{
		Primitives: []oas.TykMCPServerPrimitive{
			{Source: oas.TykMCPServerSource{OperationID: "list_orders"}, Name: "orders", Allow: boolPtr(true)},
			{Source: oas.TykMCPServerSource{OperationID: "deleted_order"}, Name: "stale_orders", Allow: boolPtr(true)},
		},
	})

	catalogue, err := deriveMCPAdapterCatalogue(rest, []*APISpec{proxy})
	require.NoError(t, err)

	assert.Equal(t, []string{"orders"}, derivedToolNames(catalogue.unionTools))
	assert.Equal(t, []string{"orders"}, catalogue.toolViews["proxy-1"].ToolNames())

	var warningEntry *logrus.Entry
	for _, entry := range hook.AllEntries() {
		if entry.Level == logrus.WarnLevel && entry.Message == "REST-as-MCP derivation warning" {
			warningEntry = entry
			break
		}
	}
	require.NotNil(t, warningEntry)
	assert.Equal(t, "proxy-1", warningEntry.Data["api_id"])
	assert.Equal(t, "rest-1", warningEntry.Data["rest_api_id"])
	assert.Equal(t, "operationId:deleted_order", warningEntry.Data["operation"])
	assert.Equal(t, "operationId:deleted_order", warningEntry.Data["source"])
	assert.Equal(t, "stale_orders", warningEntry.Data["tool_name"])
	assert.Equal(t, "x-tyk-mcp-server primitive references non-exposable source - skipped", warningEntry.Data["reason"])
}

func TestBuildAdapterSpec_ReusesSDKAdapterAndUpdatesTools(t *testing.T) {
	rest := restSourceSpec("rest-1", "org-1", true)
	proxy := pairedMCPProxySpec("proxy-1", "org-1", "rest-1", &oas.TykMCPServer{
		Primitives: []oas.TykMCPServerPrimitive{
			{Source: oas.TykMCPServerSource{OperationID: "list_orders"}, Allow: boolPtr(true)},
		},
	})

	first, err := buildMCPAdapterSpec(rest, []*APISpec{proxy}, nil)
	require.NoError(t, err)
	require.True(t, first.IsSyntheticMCPAdapter())
	require.NotNil(t, first.MCPAdapter.SDKAdapter)
	assert.Equal(t, "rest-1__mcp-server", first.APIID)
	assert.Equal(t, "rest-1", first.MCPAdapter.SourceRESTAPIID)
	assert.Equal(t, []string{"proxy-1"}, first.MCPAdapter.AllowedCallerProxyAPIIDs)
	assert.True(t, first.UseKeylessAccess)
	assert.True(t, first.VersionData.NotVersioned)
	assert.Contains(t, first.VersionData.Versions, "")
	assert.Contains(t, first.RxPaths, "")
	assert.Contains(t, first.WhiteListEnabled, "")
	valid, status := first.RequestValid(httptest.NewRequest(http.MethodPost, "/rest-1__mcp-server/mcp", nil))
	assert.True(t, valid)
	assert.Equal(t, StatusOk, status)

	rest.OAS.Paths.Set("/orders", &openapi3.PathItem{
		Get: &openapi3.Operation{OperationID: "list_orders", Summary: "updated list orders"},
	})

	reused, err := buildMCPAdapterSpec(rest, []*APISpec{proxy}, first)
	require.NoError(t, err)
	assert.Same(t, first.MCPAdapter.SDKAdapter, reused.MCPAdapter.SDKAdapter)
	tool, ok := reused.MCPAdapter.ToolViews["proxy-1"].ToolByName("list_orders")
	require.True(t, ok)
	assert.Equal(t, "updated list orders", tool.Description)
}

func TestBuildAdapterSpec_InitializesManagerFields(t *testing.T) {
	rest := restSourceSpec("rest-1", "org-1", true)
	proxy := pairedMCPProxySpec("proxy-1", "org-1", "rest-1", nil)

	adapterSpec, err := buildMCPAdapterSpec(rest, []*APISpec{proxy}, nil)
	require.NoError(t, err)

	ctrl := gomock.NewController(t)
	store := mockstorage.NewMockHandler(ctrl)
	store.EXPECT().Connect().Return(true).Times(2)

	require.NotPanics(t, func() {
		adapterSpec.Init(store, store, store)
	})
}

func TestSynthesizeMCPAdapterSpecs_AppendsHiddenInternalAdapters(t *testing.T) {
	rest := restSourceSpec("rest-1", "org-1", true)
	proxy := pairedMCPProxySpec("proxy-1", "org-1", "rest-1", nil)

	specs, snapshot, err := synthesizeMCPAdapterSpecs([]*APISpec{rest, proxy}, nil)
	require.NoError(t, err)

	require.Len(t, specs, 3)
	adapterSpec := specs[2]
	assert.True(t, adapterSpec.IsSyntheticMCPAdapter())
	assert.True(t, adapterSpec.Internal)
	assert.Equal(t, "rest-1__mcp-server", adapterSpec.APIID)
	assert.False(t, mcpProxy(adapterSpec))
	assert.True(t, snapshot.AllowsCaller("rest-1__mcp-server", "proxy-1"))
}

func TestSynthesizeMCPAdapterSpecs_LeavesOutOnlyTheUnpairableProxy(t *testing.T) {
	tests := []struct {
		name         string
		orphanSource *APISpec
		reason       string
	}{
		{name: "source not loaded", reason: "source API not loaded"},
		{name: "classic source", orphanSource: restSourceSpec("rest-orphan", "org-1", false), reason: "source API is a Classic API; REST-as-MCP sources must be Tyk OAS APIs"},
		{name: "source in another org", orphanSource: restSourceSpec("rest-orphan", "org-2", true), reason: "source API belongs to another organisation"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			hook := log.GetTestHook(t)
			specs := []*APISpec{
				restSourceSpec("rest-1", "org-1", true),
				pairedMCPProxySpec("proxy-1", "org-1", "rest-1", nil),
				restSourceSpec("rest-2", "org-1", true),
				pairedMCPProxySpec("proxy-2", "org-1", "rest-2", nil),
				pairedMCPProxySpec("proxy-orphan", "org-1", "rest-orphan", nil),
			}
			if tc.orphanSource != nil {
				specs = append(specs, tc.orphanSource)
			}

			out, snapshot, err := synthesizeMCPAdapterSpecs(specs, nil)
			require.NoError(t, err)

			assert.Equal(t, []string{"rest-1__mcp-server", "rest-2__mcp-server"}, syntheticAdapterIDs(out))
			assert.True(t, snapshot.AllowsCaller("rest-1__mcp-server", "proxy-1"))
			assert.True(t, snapshot.AllowsCaller("rest-2__mcp-server", "proxy-2"))
			assert.False(t, snapshot.AllowsCaller("rest-orphan__mcp-server", "proxy-orphan"))

			warnings := logEntriesWithMessage(hook, mcpProxyPairingOmittedMsg)
			require.Len(t, warnings, 1)
			assert.Equal(t, "proxy-orphan", warnings[0].Data["proxy_api_id"])
			assert.Equal(t, "rest-orphan", warnings[0].Data["source_rest_api_id"])
			assert.Equal(t, tc.reason, warnings[0].Data["reason"])
		})
	}
}

func TestSynthesizeMCPAdapterSpecs_CrossOrgProxyDoesNotAffectSameSourceProxies(t *testing.T) {
	out, snapshot, err := synthesizeMCPAdapterSpecs([]*APISpec{
		restSourceSpec("rest-1", "org-1", true),
		pairedMCPProxySpec("proxy-1", "org-1", "rest-1", nil),
		pairedMCPProxySpec("proxy-foreign", "org-2", "rest-1", nil),
	}, nil)
	require.NoError(t, err)

	assert.Equal(t, []string{"rest-1__mcp-server"}, syntheticAdapterIDs(out))
	assert.True(t, snapshot.AllowsCaller("rest-1__mcp-server", "proxy-1"))
	assert.False(t, snapshot.AllowsCaller("rest-1__mcp-server", "proxy-foreign"))
}

func TestSynthesizeMCPAdapterSpecs_LeavesOutSourceWithToolAliasConflict(t *testing.T) {
	hook := log.GetTestHook(t)
	specs := []*APISpec{
		restSourceSpec("rest-1", "org-1", true),
		pairedMCPProxySpec("proxy-1", "org-1", "rest-1", &oas.TykMCPServer{
			Primitives: []oas.TykMCPServerPrimitive{
				{Source: oas.TykMCPServerSource{OperationID: "list_orders"}, Name: "orders", Allow: boolPtr(true)},
			},
		}),
		pairedMCPProxySpec("proxy-2", "org-1", "rest-1", &oas.TykMCPServer{
			Primitives: []oas.TykMCPServerPrimitive{
				{Source: oas.TykMCPServerSource{OperationID: "create_order"}, Name: "orders", Allow: boolPtr(true)},
			},
		}),
		restSourceSpec("rest-2", "org-1", true),
		pairedMCPProxySpec("proxy-3", "org-1", "rest-2", nil),
	}

	out, snapshot, err := synthesizeMCPAdapterSpecs(specs, nil)
	require.NoError(t, err)

	assert.Equal(t, []string{"rest-2__mcp-server"}, syntheticAdapterIDs(out))
	assert.True(t, snapshot.AllowsCaller("rest-2__mcp-server", "proxy-3"))
	assert.False(t, snapshot.AllowsCaller("rest-1__mcp-server", "proxy-1"))
	assert.False(t, snapshot.AllowsCaller("rest-1__mcp-server", "proxy-2"))
	_, referenced := snapshot.LookupSource("rest-1")
	assert.False(t, referenced)

	warnings := logEntriesWithMessage(hook, mcpSourceAdapterOmittedMsg)
	require.Len(t, warnings, 1)
	assert.Equal(t, "rest-1", warnings[0].Data["source_rest_api_id"])
	assert.Equal(t, []string{"proxy-1", "proxy-2"}, warnings[0].Data["proxy_api_ids"])
	assert.Contains(t, warnings[0].Data["reason"], `MCP tool alias conflict for "orders"`)
}

func TestPairedMCPProxyIDsReferencingRESTSource_UsesPairingIndex(t *testing.T) {
	snapshot, err := pairing.NewSnapshot([]pairing.Record{
		{SourceRESTAPIID: "rest-1", SourceOrgID: "org-1", CallerProxyAPIID: "proxy-2", CallerProxyOrgID: "org-1"},
		{SourceRESTAPIID: "rest-1", SourceOrgID: "org-1", CallerProxyAPIID: "proxy-1", CallerProxyOrgID: "org-1"},
	})
	require.NoError(t, err)

	gw := &Gateway{apisByID: map[string]*APISpec{}}
	gw.mcpPairingIndex.Set(snapshot)

	assert.Equal(t, []string{"proxy-1", "proxy-2"}, gw.pairedMCPProxyIDsReferencingRESTSource("rest-1"))
}

func pairedMCPProxySpec(proxyID, orgID, restID string, ext *oas.TykMCPServer) *APISpec {
	doc := pairedMCPProxyOAS(proxyID, orgID, restID)
	if ext != nil {
		doc.SetTykMCPServerExtension(ext)
	}
	api := &apidef.APIDefinition{}
	doc.ExtractTo(api)
	api.APIID = proxyID
	api.OrgID = orgID
	api.IsOAS = true

	return &APISpec{
		APIDefinition: api,
		OAS:           *doc,
	}
}

func derivedToolNames(tools []oas.DerivedTool) []string {
	names := make([]string, 0, len(tools))
	for _, tool := range tools {
		names = append(names, tool.Name)
	}
	return names
}

func syntheticAdapterIDs(specs []*APISpec) []string {
	var ids []string
	for _, spec := range specs {
		if spec.IsSyntheticMCPAdapter() {
			ids = append(ids, spec.APIID)
		}
	}
	sort.Strings(ids)
	return ids
}

func logEntriesWithMessage(hook interface{ AllEntries() []*logrus.Entry }, msg string) []*logrus.Entry {
	var out []*logrus.Entry
	for _, entry := range hook.AllEntries() {
		if entry.Level == logrus.WarnLevel && entry.Message == msg {
			out = append(out, entry)
		}
	}
	return out
}
