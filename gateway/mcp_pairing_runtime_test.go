package gateway

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/apidef/oas"
	"github.com/TykTechnologies/tyk/internal/mcp"
	"github.com/TykTechnologies/tyk/user"
)

func TestMCPProxyWithMissingSourceDoesNotBreakOtherProxies(t *testing.T) {
	ts := StartTest(nil)
	t.Cleanup(ts.Close)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte(`[]`)); err != nil {
			t.Errorf("w.Write: %v", err)
		}
	}))
	t.Cleanup(backend.Close)

	healthy := []*APISpec{
		ordersRESTSourceSpec(backend.URL, false),
		ordersMCPProxyRuntimeSpec(),
		runtimeRESTSourceSpec("billing-rest", backend.URL, "list_invoices"),
		runtimeMCPProxySpec("billing-mcp", "billing-rest", "list_invoices"),
		runtimeMCPProxySpec("inventory-mcp", "inventory-rest", "list_items"),
		foreignOrdersProxy(),
	}
	hook := log.GetTestHook(t)
	ts.Gw.LoadAPI(healthy...)

	_, key := ts.CreateSession(func(s *user.SessionState) {
		s.OrgID = mcpAggregatorRuntimeOrg
		s.AccessRights = map[string]user.AccessDefinition{}
		for _, id := range []string{"orders-mcp", "billing-mcp", "inventory-mcp"} {
			s.AccessRights[id] = user.AccessDefinition{APIID: id, APIName: id}
		}
	})

	orders := postModernToolsList(t, ts, "/orders-mcp/", key)
	require.Equal(t, http.StatusOK, orders.status, orders.body)
	assert.Equal(t, []string{"create_order", "list_orders"}, orders.tools)
	billing := postModernToolsList(t, ts, "/billing-mcp/", key)
	require.Equal(t, http.StatusOK, billing.status, billing.body)
	assert.Equal(t, []string{"list_invoices"}, billing.tools)
	status, body := postModernToolsCall(t, ts, "/billing-mcp/", key, "list_invoices")
	require.Equal(t, http.StatusOK, status, body)
	assert.NotContains(t, body, `"error"`)

	orphan := postModernToolsList(t, ts, "/inventory-mcp/", key)
	assert.Equal(t, http.StatusForbidden, orphan.status, orphan.body)

	_, foreignKey := ts.CreateSession(func(s *user.SessionState) {
		s.OrgID = "other-org"
		s.AccessRights = map[string]user.AccessDefinition{"foreign-orders-mcp": {APIID: "foreign-orders-mcp", APIName: "foreign-orders-mcp"}}
	})
	foreign := postModernToolsList(t, ts, "/foreign-orders-mcp/", foreignKey)
	assert.Equal(t, http.StatusForbidden, foreign.status, foreign.body)
	// Plain "Forbidden" is the adapter-hop denial, not an auth or org failure.
	assert.Equal(t, "Forbidden\n", orphan.body)
	assert.Equal(t, "Forbidden\n", foreign.body)

	reasons := map[string]any{}
	for _, warning := range logEntriesWithMessage(hook, mcpProxyPairingOmittedMsg) {
		reasons[fmt.Sprintf("%v -> %v", warning.Data["proxy_api_id"], warning.Data["source_rest_api_id"])] = warning.Data["reason"]
	}
	assert.Equal(t, map[string]any{
		"inventory-mcp -> inventory-rest":   "source API not loaded",
		"foreign-orders-mcp -> orders-rest": "source API belongs to another organisation",
	}, reasons)
	for _, entry := range hook.AllEntries() {
		assert.False(t, entry.Level <= logrus.ErrorLevel && entry.Message == "failed to synthesize REST-as-MCP adapters")
	}

	ts.Gw.LoadAPI(append(healthy, runtimeRESTSourceSpec("inventory-rest", backend.URL, "list_items"))...)

	recovered := postModernToolsList(t, ts, "/inventory-mcp/", key)
	require.Equal(t, http.StatusOK, recovered.status, recovered.body)
	assert.Equal(t, []string{"list_items"}, recovered.tools)
}

// foreignOrdersProxy pairs with the healthy orders-rest source from another org,
// so the orders adapter exists but must refuse this caller.
func foreignOrdersProxy() *APISpec {
	doc := mcpRuntimeDoc("foreign-orders-mcp", oas.AdapterLoopURL("orders-rest"))
	doc.GetTykExtension().Info.OrgID = "other-org"
	doc.SetTykMCPServerExtension(allowMCPServerPrimitives("list_orders", "create_order"))
	return requireToken(mcpRuntimeOASSpec(doc, false))
}

func runtimeRESTSourceSpec(apiID, upstreamURL, operationID string) *APISpec {
	doc := mcpRuntimeDoc(apiID, upstreamURL)
	doc.Paths.Set("/"+operationID, &openapi3.PathItem{
		Get: &openapi3.Operation{OperationID: operationID, Summary: operationID, Responses: openapi3.NewResponses()},
	})
	return requireToken(mcpRuntimeOASSpec(doc, false))
}

// runtimeMCPProxySpec is an API-to-MCP proxy over restAPIID that allows the given operations.
func runtimeMCPProxySpec(apiID, restAPIID string, operationIDs ...string) *APISpec {
	doc := mcpRuntimeDoc(apiID, oas.AdapterLoopURL(restAPIID))
	doc.SetTykMCPServerExtension(allowMCPServerPrimitives(operationIDs...))
	return requireToken(mcpRuntimeOASSpec(doc, false))
}

func postModernToolsCall(t *testing.T, ts *Test, listenPath, key, tool string) (int, string) {
	t.Helper()

	body := `{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"` + tool + `","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
	req, err := http.NewRequest(http.MethodPost, ts.URL+listenPath, strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", key)
	req.Header.Set(mcp.HeaderProtocolVersion, mcp.ModernProtocolVersion)
	req.Header.Set(mcp.HeaderMethod, mcp.MethodToolsCall)
	req.Header.Set(mcp.HeaderName, tool)

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(raw)
}
