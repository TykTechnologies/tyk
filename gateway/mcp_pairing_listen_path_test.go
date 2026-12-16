package gateway

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/apidef/oas"
	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/internal/mcp"
	"github.com/TykTechnologies/tyk/user"
)

// recordingBackend answers 200 to any request and records the method and
// escaped path of each.
type recordingBackend struct {
	*httptest.Server
	mu       sync.Mutex
	requests []string
}

func newRecordingBackend(t *testing.T) *recordingBackend {
	t.Helper()
	b := &recordingBackend{}
	b.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		b.requests = append(b.requests, r.Method+" "+r.URL.EscapedPath())
		b.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, err := w.Write([]byte(`{"from":"backend"}`))
		assert.NoError(t, err)
	}))
	t.Cleanup(b.Close)
	return b
}

// take returns the requests received since the last call.
func (b *recordingBackend) take() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	requests := b.requests
	b.requests = nil
	return requests
}

type sourceAPIOptions struct {
	listenPath string
	strip      bool
	middleware map[string]*oas.Operation
	// withRecords adds POST /records (post_records), the path a tool call
	// for send_order used to be matched as.
	withRecords bool
	// withQuantity gives send_order an optional body whose qty must be at least 1.
	withQuantity bool
}

// ordersSourceAPI is a source REST API with POST /orders/records (send_order)
// and POST /orders/{id}/cancel (cancel_order).
func ordersSourceAPI(upstream string, opts sourceAPIOptions) *APISpec {
	doc := mcpRuntimeDoc("orders-rest", upstream)
	doc.GetTykExtension().Server.ListenPath = oas.ListenPath{Value: opts.listenPath, Strip: opts.strip}

	sendOrder := &openapi3.Operation{OperationID: "send_order", Summary: "Send an order", Responses: openapi3.NewResponses()}
	if opts.withQuantity {
		qty := openapi3.NewIntegerSchema()
		minimum := 1.0
		qty.Min = &minimum
		sendOrder.RequestBody = &openapi3.RequestBodyRef{Value: openapi3.NewRequestBody().
			WithJSONSchema(openapi3.NewObjectSchema().WithProperty("qty", qty))}
	}
	doc.Paths.Set("/orders/records", &openapi3.PathItem{Post: sendOrder})
	doc.Paths.Set("/orders/{id}/cancel", &openapi3.PathItem{Post: &openapi3.Operation{
		OperationID: "cancel_order",
		Summary:     "Cancel an order",
		Parameters: openapi3.Parameters{{Value: &openapi3.Parameter{
			Name: "id", In: "path", Required: true,
			Schema: &openapi3.SchemaRef{Value: openapi3.NewStringSchema()},
		}}},
		Responses: openapi3.NewResponses(),
	}})
	if opts.withRecords {
		doc.Paths.Set("/records", &openapi3.PathItem{Post: &openapi3.Operation{
			OperationID: "post_records", Summary: "Post records", Responses: openapi3.NewResponses(),
		}})
	}
	if len(opts.middleware) > 0 {
		doc.GetTykExtension().Middleware = &oas.Middleware{Operations: opts.middleware}
	}
	return requireToken(mcpRuntimeOASSpec(doc, false))
}

func mockedOperation(code int, from string) *oas.Operation {
	return &oas.Operation{MockResponse: &oas.MockResponse{Enabled: true, Code: code, Body: `{"from":"` + from + `"}`}}
}

type toolResult struct {
	UpstreamStatus int
	IsError        bool
	Text           string
}

// startOrdersTools loads the source API and an API-to-MCP proxy allowing
// send_order and cancel_order, and returns a key for both.
func startOrdersTools(t *testing.T, source *APISpec, configure ...func(*config.Config)) (*Test, string) {
	t.Helper()
	var conf func(*config.Config)
	if len(configure) > 0 {
		conf = configure[0]
	}
	ts := StartTest(conf)
	t.Cleanup(ts.Close)
	ts.Gw.LoadAPI(source, runtimeMCPProxySpec("orders-mcp", "orders-rest", "send_order", "cancel_order"))
	_, key := ts.CreateSession(func(s *user.SessionState) {
		s.OrgID = mcpAggregatorRuntimeOrg
		s.AccessRights = map[string]user.AccessDefinition{
			"orders-rest": {APIID: "orders-rest", APIName: "orders-rest"},
			"orders-mcp":  {APIID: "orders-mcp", APIName: "orders-mcp"},
		}
	})
	return ts, key
}

func callOrdersTool(t *testing.T, ts *Test, key, tool, arguments string) toolResult {
	t.Helper()
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + arguments +
		`,"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/orders-mcp/", strings.NewReader(body))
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
	require.Equal(t, http.StatusOK, resp.StatusCode, string(raw))

	var envelope struct {
		Result struct {
			Meta struct {
				UpstreamHTTPStatus int `json:"upstreamHttpStatus"`
			} `json:"_meta"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	require.NoError(t, json.Unmarshal(raw, &envelope), string(raw))
	result := toolResult{UpstreamStatus: envelope.Result.Meta.UpstreamHTTPStatus, IsError: envelope.Result.IsError}
	if len(envelope.Result.Content) > 0 {
		result.Text = envelope.Result.Content[0].Text
	}
	return result
}

func callOrdersDirectly(t *testing.T, ts *Test, key, path, body string) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, ts.URL+path, strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Authorization", key)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	_, err = io.Copy(io.Discard, resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	return resp.StatusCode
}

func TestToolCallsReachTheSourceAPIAsDirectCallsDo(t *testing.T) {
	setups := []struct {
		name       string
		listenPath string
		strip      bool
		backend    string // the path the backend receives for send_order
	}{
		{"same prefix, strip on", "/orders/", true, "POST /orders/records"},
		{"same prefix, strip off", "/orders/", false, "POST /orders/orders/records"},
		{"different prefix, strip on", "/stock/", true, "POST /orders/records"},
		{"different prefix, strip off", "/stock/", false, "POST /stock/orders/records"},
	}

	for _, setup := range setups {
		t.Run("the backend receives the path a direct call sends: "+setup.name, func(t *testing.T) {
			backend := newRecordingBackend(t)
			ts, key := startOrdersTools(t, ordersSourceAPI(backend.URL, sourceAPIOptions{listenPath: setup.listenPath, strip: setup.strip}))

			require.Equal(t, http.StatusOK, callOrdersDirectly(t, ts, key, setup.listenPath+"orders/records", ""))
			require.Equal(t, []string{setup.backend}, backend.take())

			result := callOrdersTool(t, ts, key, "send_order", `{}`)
			assert.Equal(t, http.StatusOK, result.UpstreamStatus)
			assert.Equal(t, []string{setup.backend}, backend.take())
		})

		t.Run("the tool call is matched to its own operation: "+setup.name, func(t *testing.T) {
			backend := newRecordingBackend(t)
			ts, key := startOrdersTools(t, ordersSourceAPI(backend.URL, sourceAPIOptions{
				listenPath: setup.listenPath, strip: setup.strip,
				middleware: map[string]*oas.Operation{"send_order": mockedOperation(http.StatusCreated, "send_order mock")},
			}))

			result := callOrdersTool(t, ts, key, "send_order", `{}`)
			assert.Equal(t, http.StatusCreated, result.UpstreamStatus)
			assert.Contains(t, result.Text, "send_order mock")
			assert.Empty(t, backend.take())
		})
	}

	t.Run("no other operation's middleware runs for the tool call", func(t *testing.T) {
		// With prefix and suffix matching, /records does not match inside
		// /orders/records, so only a wrongly stripped path reaches post_records.
		backend := newRecordingBackend(t)
		ts, key := startOrdersTools(t, ordersSourceAPI(backend.URL, sourceAPIOptions{
			listenPath: "/orders/", strip: true, withRecords: true,
			middleware: map[string]*oas.Operation{"post_records": mockedOperation(http.StatusAccepted, "post_records mock")},
		}), func(c *config.Config) {
			c.HttpServerOptions.EnablePathPrefixMatching = true
			c.HttpServerOptions.EnablePathSuffixMatching = true
		})

		require.Equal(t, http.StatusOK, callOrdersDirectly(t, ts, key, "/orders/orders/records", ""))
		require.Equal(t, []string{"POST /orders/records"}, backend.take())

		result := callOrdersTool(t, ts, key, "send_order", `{}`)
		assert.Equal(t, http.StatusOK, result.UpstreamStatus)
		assert.NotContains(t, result.Text, "post_records mock")
		assert.Equal(t, []string{"POST /orders/records"}, backend.take())
	})

	t.Run("a tool call gets the middleware a direct call gets with default path matching", func(t *testing.T) {
		// Default path matching is not anchored, so /records matches inside
		// /orders/records for a direct call too. A tool call gets the same.
		backend := newRecordingBackend(t)
		ts, key := startOrdersTools(t, ordersSourceAPI(backend.URL, sourceAPIOptions{
			listenPath: "/orders/", strip: true, withRecords: true,
			middleware: map[string]*oas.Operation{"post_records": mockedOperation(http.StatusAccepted, "post_records mock")},
		}))

		direct := callOrdersDirectly(t, ts, key, "/orders/orders/records", "")
		directBackend := backend.take()

		result := callOrdersTool(t, ts, key, "send_order", `{}`)
		assert.Equal(t, direct, result.UpstreamStatus)
		assert.Equal(t, directBackend, backend.take())
	})

	t.Run("validateRequest refuses an invalid tool call before the backend", func(t *testing.T) {
		backend := newRecordingBackend(t)
		ts, key := startOrdersTools(t, ordersSourceAPI(backend.URL, sourceAPIOptions{
			listenPath: "/orders/", strip: true, withQuantity: true,
			middleware: map[string]*oas.Operation{"send_order": {ValidateRequest: &oas.ValidateRequest{Enabled: true}}},
		}))

		require.Equal(t, http.StatusUnprocessableEntity, callOrdersDirectly(t, ts, key, "/orders/orders/records", `{"qty":0}`))
		require.Empty(t, backend.take())

		result := callOrdersTool(t, ts, key, "send_order", `{"qty":0}`)
		assert.Equal(t, http.StatusUnprocessableEntity, result.UpstreamStatus)
		assert.True(t, result.IsError)
		assert.Contains(t, result.Text, "must be at least 1")
		assert.Empty(t, backend.take())

		result = callOrdersTool(t, ts, key, "send_order", `{"qty":1}`)
		assert.Equal(t, http.StatusOK, result.UpstreamStatus)
		assert.Equal(t, []string{"POST /orders/records"}, backend.take())
	})

	t.Run("the operation's rate limit counts tool calls", func(t *testing.T) {
		backend := newRecordingBackend(t)
		ts, key := startOrdersTools(t, ordersSourceAPI(backend.URL, sourceAPIOptions{
			listenPath: "/orders/", strip: true,
			middleware: map[string]*oas.Operation{"send_order": {RateLimit: &oas.RateLimitEndpoint{
				Enabled: true, Rate: 1, Per: oas.ReadableDuration(time.Minute),
			}}},
		}))

		assert.Equal(t, http.StatusOK, callOrdersTool(t, ts, key, "send_order", `{}`).UpstreamStatus)
		assert.Equal(t, http.StatusTooManyRequests, callOrdersTool(t, ts, key, "send_order", `{}`).UpstreamStatus)
		assert.Equal(t, []string{"POST /orders/records"}, backend.take())
	})

	t.Run("an operation with path parameters gets the path a direct call sends", func(t *testing.T) {
		backend := newRecordingBackend(t)
		ts, key := startOrdersTools(t, ordersSourceAPI(backend.URL, sourceAPIOptions{listenPath: "/orders/", strip: true}))

		require.Equal(t, http.StatusOK, callOrdersDirectly(t, ts, key, "/orders/orders/42/cancel", ""))
		direct := backend.take()

		result := callOrdersTool(t, ts, key, "cancel_order", `{"id":"42"}`)
		assert.Equal(t, http.StatusOK, result.UpstreamStatus)
		assert.Equal(t, direct, backend.take())
		assert.Equal(t, []string{"POST /orders/42/cancel"}, direct)
	})
}
