package gateway

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/apidef/oas"
)

// TestAPIToMCPProxyWithEveryPrimitiveDisallowedRefusesToolCalls checks that a
// proxy whose primitives are all allow:false loads with a warning, lists no
// tools and refuses tools/call without reaching the source upstream. Alone on
// its source, the shared adapter does not know the tool at all. With a sibling
// proxy that allows it, the adapter knows it and the per-proxy view refuses it
// ("tool not found", reported to the caller as an internal tool error).
func TestAPIToMCPProxyWithEveryPrimitiveDisallowedRefusesToolCalls(t *testing.T) {
	for name, tc := range map[string]struct {
		sibling bool
		wantErr string
	}{
		"only proxy on the source":           {wantErr: `unknown tool "list_orders"`},
		"sibling proxy allows the same tool": {sibling: true, wantErr: "internal tool error"},
	} {
		t.Run(name, func(t *testing.T) {
			ts := StartTest(nil)
			t.Cleanup(ts.Close)
			hook := log.GetTestHook(t)

			var upstreamHits atomic.Int32
			ordersBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				upstreamHits.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`[]`))
			}))
			t.Cleanup(ordersBackend.Close)

			doc := mcpRuntimeDoc("orders-closed", oas.AdapterLoopURL("orders-rest"))
			doc.SetTykMCPServerExtension(&oas.TykMCPServer{Primitives: []oas.TykMCPServerPrimitive{
				{Source: oas.TykMCPServerSource{OperationID: "list_orders"}, Allow: boolPtr(false)},
				{Source: oas.TykMCPServerSource{OperationID: "create_order"}, Allow: boolPtr(false)},
			}})
			specs := []*APISpec{ordersRESTSourceSpec(ordersBackend.URL, false), requireToken(mcpRuntimeOASSpec(doc, false))}
			if tc.sibling {
				specs = append(specs, ordersMCPProxyRuntimeSpec())
			}
			ts.Gw.LoadAPI(specs...)
			key := mcpProxyKey(t, ts, "orders-closed")

			listed := postModernToolsList(t, ts, "/orders-closed/", key)
			require.Equal(t, http.StatusOK, listed.status, listed.body)
			assert.Empty(t, listed.tools)

			res := postMCPToolsCallTo(t, ts, "/orders-closed/", key, toolCallParams("list_orders", `{}`, ""))
			require.NotNil(t, res.rpc.Error, res.body)
			assert.Contains(t, res.rpc.Error.Message, tc.wantErr)
			assert.Zero(t, upstreamHits.Load(), "a disallowed tool must not reach the source upstream")

			var noTools, hidden []*logrus.Entry
			for _, entry := range hook.AllEntries() {
				switch {
				case entry.Level == logrus.WarnLevel && strings.HasPrefix(entry.Message, "REST-as-MCP proxy exposes no tools"):
					noTools = append(noTools, entry)
				case entry.Level == logrus.WarnLevel && entry.Message == "MCP tool is not exposed for caller proxy":
					hidden = append(hidden, entry)
				}
			}
			require.Len(t, noTools, 1)
			assert.Equal(t, "orders-closed", noTools[0].Data["api_id"])
			assert.Equal(t, "orders-closed", noTools[0].Data["api_name"])
			assert.Equal(t, "orders-rest", noTools[0].Data["rest_api_id"])
			assert.Contains(t, noTools[0].Message, "allow: true")
			assert.Contains(t, noTools[0].Message, oas.ExtensionTykMCPServer)
			assert.Equal(t, tc.sibling, len(hidden) == 1, "hidden-tool warnings: %d", len(hidden))
		})
	}
}
