package gateway

import (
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
		_, _ = w.Write([]byte(`[]`))
	}))
	t.Cleanup(backend.Close)

	healthy := []*APISpec{
		ordersRESTSourceSpec(backend.URL, false),
		ordersMCPProxyRuntimeSpec(),
		runtimeRESTSourceSpec("billing-rest", backend.URL, "list_invoices"),
		runtimeMCPProxySpec("billing-mcp", "billing-rest"),
		runtimeMCPProxySpec("inventory-mcp", "inventory-rest"),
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

	warnings := logEntriesWithMessage(hook, mcpProxyPairingOmittedMsg)
	require.Len(t, warnings, 1)
	assert.Equal(t, "inventory-mcp", warnings[0].Data["proxy_api_id"])
	assert.Equal(t, "inventory-rest", warnings[0].Data["source_rest_api_id"])
	assert.Equal(t, "source API not loaded", warnings[0].Data["reason"])
	for _, entry := range hook.AllEntries() {
		assert.False(t, entry.Level <= logrus.ErrorLevel && entry.Message == "failed to synthesize REST-as-MCP adapters")
	}

	ts.Gw.LoadAPI(append(healthy, runtimeRESTSourceSpec("inventory-rest", backend.URL, "list_items"))...)

	recovered := postModernToolsList(t, ts, "/inventory-mcp/", key)
	require.Equal(t, http.StatusOK, recovered.status, recovered.body)
	assert.Equal(t, []string{"list_items"}, recovered.tools)
}

func runtimeRESTSourceSpec(apiID, upstreamURL, operationID string) *APISpec {
	doc := mcpRuntimeDoc(apiID, upstreamURL)
	doc.Paths.Set("/"+operationID, &openapi3.PathItem{
		Get: &openapi3.Operation{OperationID: operationID, Summary: operationID, Responses: openapi3.NewResponses()},
	})
	return requireToken(mcpRuntimeOASSpec(doc, false))
}

func runtimeMCPProxySpec(apiID, restAPIID string) *APISpec {
	return requireToken(mcpRuntimeOASSpec(mcpRuntimeDoc(apiID, oas.AdapterLoopURL(restAPIID)), false))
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
