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

	"github.com/TykTechnologies/tyk/apidef"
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
	apiID      string
	listenPath string
	strip      bool
	middleware map[string]*oas.Operation
	// withRecords adds POST /records (post_records), the path a tool call
	// for send_order used to be matched as.
	withRecords bool
	// withQuantity gives send_order an optional body whose qty must be at least 1.
	withQuantity bool
	// withStock adds POST /stock/items (stock_items).
	withStock bool
}

// ordersSourceAPI is a source REST API with POST /orders/records (send_order)
// and POST /orders/{id}/cancel (cancel_order).
func ordersSourceAPI(upstream string, opts sourceAPIOptions) *APISpec {
	if opts.apiID == "" {
		opts.apiID = "orders-rest"
	}
	doc := mcpRuntimeDoc(opts.apiID, upstream)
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
	if opts.withStock {
		doc.Paths.Set("/stock/items", &openapi3.PathItem{Post: &openapi3.Operation{
			OperationID: "stock_items", Summary: "Stock items", Responses: openapi3.NewResponses(),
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

// startOrdersTools loads the source API, any extra APIs (child versions) and
// an API-to-MCP proxy allowing send_order and cancel_order, and returns a key
// for the source API and the proxy.
func startOrdersTools(t *testing.T, source *APISpec, configure func(*config.Config), extra ...*APISpec) (*Test, string) {
	t.Helper()
	ts := StartTest(configure)
	t.Cleanup(ts.Close)
	specs := append([]*APISpec{source}, extra...)
	specs = append(specs, runtimeMCPProxySpec("orders-mcp", source.APIID, "send_order", "cancel_order"))
	ts.Gw.LoadAPI(specs...)
	_, key := ts.CreateSession(func(s *user.SessionState) {
		s.OrgID = mcpAggregatorRuntimeOrg
		s.AccessRights = map[string]user.AccessDefinition{
			source.APIID: {APIID: source.APIID, APIName: source.APIID},
			"orders-mcp": {APIID: "orders-mcp", APIName: "orders-mcp"},
		}
		for _, spec := range extra {
			s.AccessRights[spec.APIID] = user.AccessDefinition{APIID: spec.APIID, APIName: spec.APIID}
		}
	})
	return ts, key
}

func callOrdersTool(t *testing.T, ts *Test, key, tool, arguments string) toolResult {
	t.Helper()
	return callOrdersToolWith(t, ts, key, tool, arguments, nil)
}

// callOrdersToolWith calls a tool of the orders-mcp proxy with extra headers.
func callOrdersToolWith(t *testing.T, ts *Test, key, tool, arguments string, headers map[string]string) toolResult {
	t.Helper()
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + arguments +
		`,"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/orders-mcp/", strings.NewReader(body))
	require.NoError(t, err)
	for name, value := range headers {
		req.Header.Set(name, value)
	}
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

type directResult struct {
	Status int
	Body   string
}

func callOrdersDirectly(t *testing.T, ts *Test, key, path, body string) directResult {
	t.Helper()
	return callOrdersDirectlyWith(t, ts, key, path, body, nil)
}

// callOrdersDirectlyWith calls the source API directly with extra headers.
func callOrdersDirectlyWith(t *testing.T, ts *Test, key, path, body string, headers map[string]string) directResult {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, ts.URL+path, strings.NewReader(body))
	require.NoError(t, err)
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	req.Header.Set("Authorization", key)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return directResult{Status: resp.StatusCode, Body: string(raw)}
}

// assertToolCallMatchesDirectCall makes a direct call to path, then the
// send_order tool call, and checks both get the same status, the same body
// and the same request at the backend.
func assertToolCallMatchesDirectCall(t *testing.T, ts *Test, key string, backend *recordingBackend, path string) (directResult, []string) {
	t.Helper()
	return assertToolCallMatchesDirectCallWith(t, ts, key, backend, path, nil)
}

// assertToolCallMatchesDirectCallWith is assertToolCallMatchesDirectCall with
// extra headers on the direct call.
func assertToolCallMatchesDirectCallWith(t *testing.T, ts *Test, key string, backend *recordingBackend, path string, headers map[string]string) (directResult, []string) {
	t.Helper()
	direct := callOrdersDirectlyWith(t, ts, key, path, "", headers)
	directBackend := backend.take()

	result := callOrdersTool(t, ts, key, "send_order", `{}`)
	assert.Equal(t, direct.Status, result.UpstreamStatus)
	assert.JSONEq(t, direct.Body, result.Text)
	assert.Equal(t, directBackend, backend.take())
	return direct, directBackend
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
		t.Run("direct calls are unchanged: "+setup.name, func(t *testing.T) {
			backend := newRecordingBackend(t)
			ts, key := startOrdersTools(t, ordersSourceAPI(backend.URL, sourceAPIOptions{listenPath: setup.listenPath, strip: setup.strip}), nil)

			assert.Equal(t, http.StatusOK, callOrdersDirectly(t, ts, key, setup.listenPath+"orders/records", "").Status)
			assert.Equal(t, []string{setup.backend}, backend.take())
		})

		t.Run("the backend receives the path a direct call sends: "+setup.name, func(t *testing.T) {
			backend := newRecordingBackend(t)
			ts, key := startOrdersTools(t, ordersSourceAPI(backend.URL, sourceAPIOptions{listenPath: setup.listenPath, strip: setup.strip}), nil)

			result := callOrdersTool(t, ts, key, "send_order", `{}`)
			assert.Equal(t, http.StatusOK, result.UpstreamStatus)
			assert.Equal(t, []string{setup.backend}, backend.take())
		})

		t.Run("the tool call is matched to its own operation: "+setup.name, func(t *testing.T) {
			backend := newRecordingBackend(t)
			ts, key := startOrdersTools(t, ordersSourceAPI(backend.URL, sourceAPIOptions{
				listenPath: setup.listenPath, strip: setup.strip,
				middleware: map[string]*oas.Operation{"send_order": mockedOperation(http.StatusCreated, "send_order mock")},
			}), nil)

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

		require.Equal(t, http.StatusOK, callOrdersDirectly(t, ts, key, "/orders/orders/records", "").Status)
		require.Equal(t, []string{"POST /orders/records"}, backend.take())

		result := callOrdersTool(t, ts, key, "send_order", `{}`)
		assert.Equal(t, http.StatusOK, result.UpstreamStatus)
		assert.NotContains(t, result.Text, "post_records mock")
		assert.Equal(t, []string{"POST /orders/records"}, backend.take())
	})

	t.Run("control: with default path matching a tool call gets the same middleware as a direct call", func(t *testing.T) {
		// Default path matching is not anchored, so /records matches inside
		// /orders/records for a direct call too. A tool call gets the same.
		backend := newRecordingBackend(t)
		ts, key := startOrdersTools(t, ordersSourceAPI(backend.URL, sourceAPIOptions{
			listenPath: "/orders/", strip: true, withRecords: true,
			middleware: map[string]*oas.Operation{"post_records": mockedOperation(http.StatusAccepted, "post_records mock")},
		}), nil)

		assertToolCallMatchesDirectCall(t, ts, key, backend, "/orders/orders/records")
	})

	t.Run("validateRequest refuses an invalid tool call before the backend", func(t *testing.T) {
		backend := newRecordingBackend(t)
		ts, key := startOrdersTools(t, ordersSourceAPI(backend.URL, sourceAPIOptions{
			listenPath: "/orders/", strip: true, withQuantity: true,
			middleware: map[string]*oas.Operation{"send_order": {ValidateRequest: &oas.ValidateRequest{Enabled: true}}},
		}), nil)

		require.Equal(t, http.StatusUnprocessableEntity, callOrdersDirectly(t, ts, key, "/orders/orders/records", `{"qty":0}`).Status)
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

	rateLimited := func(backendURL string) *APISpec {
		return ordersSourceAPI(backendURL, sourceAPIOptions{
			listenPath: "/orders/", strip: true,
			middleware: map[string]*oas.Operation{"send_order": {RateLimit: &oas.RateLimitEndpoint{
				Enabled: true, Rate: 1, Per: oas.ReadableDuration(time.Minute),
			}}},
		})
	}

	t.Run("the operation's rate limit counts tool calls", func(t *testing.T) {
		backend := newRecordingBackend(t)
		ts, key := startOrdersTools(t, rateLimited(backend.URL), nil)

		assert.Equal(t, http.StatusOK, callOrdersTool(t, ts, key, "send_order", `{}`).UpstreamStatus)
		assert.Equal(t, http.StatusTooManyRequests, callOrdersTool(t, ts, key, "send_order", `{}`).UpstreamStatus)
		assert.Equal(t, []string{"POST /orders/records"}, backend.take())
	})

	t.Run("a tool call and a direct call share the operation's rate limit", func(t *testing.T) {
		backend := newRecordingBackend(t)
		ts, key := startOrdersTools(t, rateLimited(backend.URL), nil)

		assert.Equal(t, http.StatusOK, callOrdersTool(t, ts, key, "send_order", `{}`).UpstreamStatus)
		assert.Equal(t, http.StatusTooManyRequests, callOrdersDirectly(t, ts, key, "/orders/orders/records", "").Status)
		assert.Equal(t, []string{"POST /orders/records"}, backend.take())
	})

	t.Run("a direct call and a tool call share the operation's rate limit", func(t *testing.T) {
		backend := newRecordingBackend(t)
		ts, key := startOrdersTools(t, rateLimited(backend.URL), nil)

		assert.Equal(t, http.StatusOK, callOrdersDirectly(t, ts, key, "/orders/orders/records", "").Status)
		assert.Equal(t, http.StatusTooManyRequests, callOrdersTool(t, ts, key, "send_order", `{}`).UpstreamStatus)
		assert.Equal(t, []string{"POST /orders/records"}, backend.take())
	})

	t.Run("an operation with path parameters gets the path a direct call sends", func(t *testing.T) {
		backend := newRecordingBackend(t)
		ts, key := startOrdersTools(t, ordersSourceAPI(backend.URL, sourceAPIOptions{listenPath: "/orders/", strip: true}), nil)

		require.Equal(t, http.StatusOK, callOrdersDirectly(t, ts, key, "/orders/orders/42/cancel", "").Status)
		direct := backend.take()

		result := callOrdersTool(t, ts, key, "cancel_order", `{"id":"42"}`)
		assert.Equal(t, http.StatusOK, result.UpstreamStatus)
		assert.Equal(t, direct, backend.take())
		assert.Equal(t, []string{"POST /orders/42/cancel"}, direct)
	})

	t.Run("an escaped path parameter keeps its encoding", func(t *testing.T) {
		backend := newRecordingBackend(t)
		ts, key := startOrdersTools(t, ordersSourceAPI(backend.URL, sourceAPIOptions{listenPath: "/orders/", strip: true}), nil)

		require.Equal(t, http.StatusOK, callOrdersDirectly(t, ts, key, "/orders/orders/a%2Fb/cancel", "").Status)
		direct := backend.take()

		result := callOrdersTool(t, ts, key, "cancel_order", `{"id":"a/b"}`)
		assert.Equal(t, http.StatusOK, result.UpstreamStatus)
		assert.Equal(t, direct, backend.take())
		assert.Equal(t, []string{"POST /orders/a%2Fb/cancel"}, direct)
	})

	t.Run("the operation's allow list entry admits the tool call", func(t *testing.T) {
		backend := newRecordingBackend(t)
		ts, key := startOrdersTools(t, ordersSourceAPI(backend.URL, sourceAPIOptions{
			listenPath: "/orders/", strip: true, withRecords: true,
			middleware: map[string]*oas.Operation{
				"send_order":   {Allow: &oas.Allowance{Enabled: true}},
				"cancel_order": {Allow: &oas.Allowance{Enabled: true}},
			},
		}), nil)

		// /orders/records is not on the allow list once the listen path is stripped.
		require.Equal(t, http.StatusForbidden, callOrdersDirectly(t, ts, key, "/orders/records", "").Status)
		require.Empty(t, backend.take())

		_, directBackend := assertToolCallMatchesDirectCall(t, ts, key, backend, "/orders/orders/records")
		assert.Equal(t, []string{"POST /orders/records"}, directBackend)
	})
}

// A templated listen path has no value a tool call could put in front, so a
// tool call into such a source API keeps its path whole instead.
func TestToolCallsIntoATemplatedListenPath(t *testing.T) {
	t.Run("strip on: the backend receives the path a direct call sends", func(t *testing.T) {
		backend := newRecordingBackend(t)
		ts, key := startOrdersTools(t, ordersSourceAPI(backend.URL, sourceAPIOptions{listenPath: "/{tenant}/", strip: true}), nil)

		_, directBackend := assertToolCallMatchesDirectCall(t, ts, key, backend, "/acme/orders/records")
		assert.Equal(t, []string{"POST /orders/records"}, directBackend)
	})

	t.Run("strip on: the tool call is matched to its own operation", func(t *testing.T) {
		backend := newRecordingBackend(t)
		ts, key := startOrdersTools(t, ordersSourceAPI(backend.URL, sourceAPIOptions{
			listenPath: "/{tenant}/", strip: true,
			middleware: map[string]*oas.Operation{"send_order": mockedOperation(http.StatusCreated, "send_order mock")},
		}), nil)

		result := callOrdersTool(t, ts, key, "send_order", `{}`)
		assert.Equal(t, http.StatusCreated, result.UpstreamStatus)
		assert.Contains(t, result.Text, "send_order mock")
		assert.Empty(t, backend.take())
	})

	t.Run("strip on: validateRequest refuses an invalid tool call before the backend", func(t *testing.T) {
		backend := newRecordingBackend(t)
		ts, key := startOrdersTools(t, ordersSourceAPI(backend.URL, sourceAPIOptions{
			listenPath: "/{tenant}/", strip: true, withQuantity: true,
			middleware: map[string]*oas.Operation{"send_order": {ValidateRequest: &oas.ValidateRequest{Enabled: true}}},
		}), nil)

		result := callOrdersTool(t, ts, key, "send_order", `{"qty":0}`)
		assert.Equal(t, http.StatusUnprocessableEntity, result.UpstreamStatus)
		assert.True(t, result.IsError)
		assert.Empty(t, backend.take())

		result = callOrdersTool(t, ts, key, "send_order", `{"qty":1}`)
		assert.Equal(t, http.StatusOK, result.UpstreamStatus)
		assert.Equal(t, []string{"POST /orders/records"}, backend.take())
	})

	t.Run("strip on: an operation with path parameters gets the path a direct call sends", func(t *testing.T) {
		backend := newRecordingBackend(t)
		ts, key := startOrdersTools(t, ordersSourceAPI(backend.URL, sourceAPIOptions{listenPath: "/{tenant}/", strip: true}), nil)

		require.Equal(t, http.StatusOK, callOrdersDirectly(t, ts, key, "/acme/orders/42/cancel", "").Status)
		direct := backend.take()

		result := callOrdersTool(t, ts, key, "cancel_order", `{"id":"42"}`)
		assert.Equal(t, http.StatusOK, result.UpstreamStatus)
		assert.Equal(t, direct, backend.take())
		assert.Equal(t, []string{"POST /orders/42/cancel"}, direct)
	})

	t.Run("strip off: the tool call is matched to its own operation", func(t *testing.T) {
		backend := newRecordingBackend(t)
		ts, key := startOrdersTools(t, ordersSourceAPI(backend.URL, sourceAPIOptions{
			listenPath: "/{tenant}/", strip: false,
			middleware: map[string]*oas.Operation{"send_order": mockedOperation(http.StatusCreated, "send_order mock")},
		}), nil)

		result := callOrdersTool(t, ts, key, "send_order", `{}`)
		assert.Equal(t, http.StatusCreated, result.UpstreamStatus)
		assert.Contains(t, result.Text, "send_order mock")
		assert.Empty(t, backend.take())
	})

	t.Run("strip off: the backend does not receive the tenant", func(t *testing.T) {
		// A direct call sends the tenant it was called with. A tool call has
		// no tenant to send, so the backend receives the operation path only.
		backend := newRecordingBackend(t)
		ts, key := startOrdersTools(t, ordersSourceAPI(backend.URL, sourceAPIOptions{listenPath: "/{tenant}/", strip: false}), nil)

		require.Equal(t, http.StatusOK, callOrdersDirectly(t, ts, key, "/acme/orders/records", "").Status)
		require.Equal(t, []string{"POST /acme/orders/records"}, backend.take())

		result := callOrdersTool(t, ts, key, "send_order", `{}`)
		assert.Equal(t, http.StatusOK, result.UpstreamStatus)
		assert.Equal(t, []string{"POST /orders/records"}, backend.take())
	})

	t.Run("strip on: a URL-versioned source API serves the tool call as a direct call to its default version", func(t *testing.T) {
		backend := newRecordingBackend(t)
		source := ordersSourceAPI(backend.URL, sourceAPIOptions{listenPath: "/{tenant}/", strip: true})
		source.VersionDefinition = apidef.VersionDefinition{
			Enabled: true, Name: "v1", Default: apidef.Self, Location: apidef.URLLocation, Key: "x-api-version",
		}
		ts, key := startOrdersTools(t, source, nil)

		_, directBackend := assertToolCallMatchesDirectCall(t, ts, key, backend, "/acme/v1/orders/records")
		assert.Equal(t, []string{"POST /v1/orders/records"}, directBackend)
	})

	for _, stripVersion := range []bool{false, true} {
		name := "strip on, URL-versioned, version kept"
		if stripVersion {
			name = "strip on, URL-versioned, version stripped"
		}

		t.Run(name+": validateRequest treats an invalid tool call as it does a direct call", func(t *testing.T) {
			backend := newRecordingBackend(t)
			source := ordersSourceAPI(backend.URL, sourceAPIOptions{
				listenPath: "/{tenant}/", strip: true, withQuantity: true,
				middleware: map[string]*oas.Operation{"send_order": {ValidateRequest: &oas.ValidateRequest{Enabled: true}}},
			})
			source.VersionDefinition = apidef.VersionDefinition{
				Enabled: true, Name: "v1", Default: apidef.Self, Location: apidef.URLLocation, Key: "x-api-version",
				StripVersioningData: stripVersion,
			}
			ts, key := startOrdersTools(t, source, nil)

			direct := callOrdersDirectly(t, ts, key, "/acme/v1/orders/records", `{"qty":0}`)
			directBackend := backend.take()
			if stripVersion {
				require.Equal(t, http.StatusUnprocessableEntity, direct.Status)
			}

			result := callOrdersTool(t, ts, key, "send_order", `{"qty":0}`)
			assert.Equal(t, direct.Status, result.UpstreamStatus)
			assert.Equal(t, directBackend, backend.take())
			if stripVersion {
				assert.True(t, result.IsError)
				assert.Empty(t, directBackend)
			}
		})
	}

	t.Run("strip on: validateRequest in a self loop refuses an invalid tool call as it does a direct call", func(t *testing.T) {
		backend := newRecordingBackend(t)
		source := ordersSourceAPI(backend.URL, sourceAPIOptions{
			listenPath: "/a2/{tenant}/", strip: true, withQuantity: true,
			middleware: map[string]*oas.Operation{
				"send_order": {URLRewrite: &oas.URLRewrite{
					Enabled: true, Pattern: ".*", RewriteTo: "tyk://self/a2/acme/stock/items",
				}},
				"stock_items": {ValidateRequest: &oas.ValidateRequest{Enabled: true}},
			},
		})
		qty := openapi3.NewIntegerSchema()
		minimum := 1.0
		qty.Min = &minimum
		source.OAS.Paths.Set("/stock/items", &openapi3.PathItem{Post: &openapi3.Operation{
			OperationID: "stock_items", Summary: "Stock items", Responses: openapi3.NewResponses(),
			RequestBody: &openapi3.RequestBodyRef{Value: openapi3.NewRequestBody().
				WithJSONSchema(openapi3.NewObjectSchema().WithProperty("qty", qty))},
		}})
		ts, key := startOrdersTools(t, source, func(c *config.Config) {
			c.HttpServerOptions.EnablePathPrefixMatching = true
		})

		require.Equal(t, http.StatusUnprocessableEntity, callOrdersDirectly(t, ts, key, "/a2/acme/orders/records", `{"qty":0}`).Status)
		require.Empty(t, backend.take())

		result := callOrdersTool(t, ts, key, "send_order", `{"qty":0}`)
		assert.Equal(t, http.StatusUnprocessableEntity, result.UpstreamStatus)
		assert.True(t, result.IsError)
		assert.Empty(t, backend.take())
	})

	t.Run("strip on: a self loop matches its operation as it does for a direct call", func(t *testing.T) {
		// The loop's path carries a tenant, so the source API strips it to
		// match stock_items whether a direct call or a tool call entered the loop.
		backend := newRecordingBackend(t)
		ts, key := startOrdersTools(t, ordersSourceAPI(backend.URL, sourceAPIOptions{
			listenPath: "/{tenant}/", strip: true, withStock: true,
			middleware: map[string]*oas.Operation{
				"send_order": {URLRewrite: &oas.URLRewrite{
					Enabled: true, Pattern: ".*", RewriteTo: "tyk://self/acme/stock/items",
				}},
				"stock_items": mockedOperation(http.StatusAccepted, "stock_items mock"),
			},
		}), func(c *config.Config) {
			// Anchored matching, so /stock/items does not match inside /acme/stock/items.
			c.HttpServerOptions.EnablePathPrefixMatching = true
		})

		direct, _ := assertToolCallMatchesDirectCall(t, ts, key, backend, "/acme/orders/records")
		assert.Equal(t, http.StatusAccepted, direct.Status)
		assert.Contains(t, direct.Body, "stock_items mock")
	})

	for _, strip := range []bool{true, false} {
		name := "strip on"
		if !strip {
			name = "strip off"
		}

		t.Run(name+": the operation's allow list entry admits the tool call", func(t *testing.T) {
			backend := newRecordingBackend(t)
			ts, key := startOrdersTools(t, ordersSourceAPI(backend.URL, sourceAPIOptions{
				listenPath: "/{tenant}/", strip: strip,
				middleware: map[string]*oas.Operation{
					"send_order":   {Allow: &oas.Allowance{Enabled: true}},
					"cancel_order": {Allow: &oas.Allowance{Enabled: true}},
				},
			}), nil)

			require.Equal(t, http.StatusForbidden, callOrdersDirectly(t, ts, key, "/acme/stock/items", "").Status)
			require.Equal(t, http.StatusOK, callOrdersDirectly(t, ts, key, "/acme/orders/records", "").Status)
			backend.take()

			result := callOrdersTool(t, ts, key, "send_order", `{}`)
			assert.Equal(t, http.StatusOK, result.UpstreamStatus)
			assert.Equal(t, []string{"POST /orders/records"}, backend.take())
		})

		t.Run(name+": the paired base version serves the tool call, not the default child", func(t *testing.T) {
			backend := newRecordingBackend(t)
			base, child := versionedOrdersAPIsOn(backend.URL, "/{tenant}/", strip, apidef.VersionDefinition{
				Location: apidef.HeaderLocation, Key: "x-api-version", Default: "v2",
			})
			ts, key := startOrdersTools(t, base, nil, child)

			result := callOrdersTool(t, ts, key, "send_order", `{}`)
			assert.Equal(t, http.StatusOK, result.UpstreamStatus)
			assert.NotContains(t, result.Text, "v2 send_order mock")
			assert.Equal(t, []string{"POST /orders/records"}, backend.take())
		})
	}

	t.Run("direct calls still strip the templated listen path", func(t *testing.T) {
		backend := newRecordingBackend(t)
		ts, key := startOrdersTools(t, ordersSourceAPI(backend.URL, sourceAPIOptions{
			listenPath: "/{tenant}/", strip: true,
			middleware: map[string]*oas.Operation{"send_order": mockedOperation(http.StatusCreated, "send_order mock")},
		}), nil)

		direct := callOrdersDirectly(t, ts, key, "/acme/orders/records", "")
		assert.Equal(t, http.StatusCreated, direct.Status)
		assert.Contains(t, direct.Body, "send_order mock")
		assert.Empty(t, backend.take())
	})
}

// versionedOrdersAPIs is a versioned orders source API, listening on /orders/,
// with a child version v2 on /orders-v2/. The child mocks send_order, so a
// response from the mock proves the child matched the call to send_order.
func versionedOrdersAPIs(backendURL string, strip bool, versioning apidef.VersionDefinition) (base, child *APISpec) {
	return versionedOrdersAPIsOn(backendURL, "/orders/", strip, versioning)
}

// versionedOrdersAPIsOn is versionedOrdersAPIs with the base on listenPath.
func versionedOrdersAPIsOn(backendURL, listenPath string, strip bool, versioning apidef.VersionDefinition) (base, child *APISpec) {
	child = ordersSourceAPI(backendURL, sourceAPIOptions{
		apiID: "orders-rest-v2", listenPath: "/orders-v2/", strip: strip,
		middleware: map[string]*oas.Operation{"send_order": mockedOperation(http.StatusCreated, "v2 send_order mock")},
	})
	child.Internal = true
	child.VersionDefinition.BaseID = "orders-rest"

	base = ordersSourceAPI(backendURL, sourceAPIOptions{listenPath: listenPath, strip: strip})
	versioning.Enabled = true
	versioning.Name = "v1"
	versioning.Versions = map[string]string{"v2": child.APIID}
	base.VersionDefinition = versioning
	return base, child
}

// The ticket lists versioned source APIs and allow-list mode as not yet
// checked. A tool call targets the source API its proxy is paired with, so it
// is compared with a direct call naming that API's own version.
func TestToolCallsIntoAVersionedSourceAPI(t *testing.T) {
	v1 := map[string]string{"x-api-version": "v1"}
	for _, strip := range []bool{true, false} {
		name := "base strip on"
		if !strip {
			name = "base strip off"
		}

		t.Run("the paired base serves the tool call, not the default child: "+name, func(t *testing.T) {
			backend := newRecordingBackend(t)
			base, child := versionedOrdersAPIs(backend.URL, strip, apidef.VersionDefinition{
				Location: apidef.HeaderLocation, Key: "x-api-version", Default: "v2",
			})
			ts, key := startOrdersTools(t, base, nil, child)

			direct, _ := assertToolCallMatchesDirectCallWith(t, ts, key, backend, "/orders/orders/records", v1)
			assert.Equal(t, http.StatusOK, direct.Status)
			assert.Contains(t, direct.Body, "backend")
		})

		urlVersioned := []struct {
			name       string
			versioning apidef.VersionDefinition
		}{
			{"base default", apidef.VersionDefinition{Default: apidef.Self}},
			{"child default", apidef.VersionDefinition{Default: "v2"}},
			{"version stripped", apidef.VersionDefinition{Default: apidef.Self, StripVersioningData: true}},
		}
		for _, tc := range urlVersioned {
			t.Run("a URL-versioned source API serves the tool call as a direct call to its own version: "+tc.name+", "+name, func(t *testing.T) {
				backend := newRecordingBackend(t)
				tc.versioning.Location = apidef.URLLocation
				tc.versioning.Key = "x-api-version"
				base, child := versionedOrdersAPIs(backend.URL, strip, tc.versioning)
				ts, key := startOrdersTools(t, base, nil, child)

				direct, _ := assertToolCallMatchesDirectCall(t, ts, key, backend, "/orders/v1/orders/records")
				assert.Contains(t, direct.Body, "backend")
			})
		}
	}
}

// A tool call goes to the source API its proxy is paired with, even when the
// source API declares the version key as an operation parameter that a tool
// argument could set. Another version keeps its own access rights.
func TestToolCallsGoToTheirPairedSourceVersion(t *testing.T) {
	for _, location := range []string{apidef.HeaderLocation, apidef.URLParamLocation} {
		t.Run(location, func(t *testing.T) {
			backend := newRecordingBackend(t)
			base, v2 := versionedOrdersAPIs(backend.URL, true, apidef.VersionDefinition{
				Location: location, Key: "x-api-version", Default: "v2", FallbackToDefault: true,
			})
			v3 := ordersSourceAPI(backend.URL, sourceAPIOptions{
				apiID: "orders-rest-v3", listenPath: "/orders-v3/", strip: true,
				middleware: map[string]*oas.Operation{"send_order": mockedOperation(http.StatusCreated, "v3 send_order mock")},
			})
			v3.Internal = true
			v3.VersionDefinition.BaseID = base.APIID
			base.VersionDefinition.Versions["v3"] = v3.APIID

			in := "header"
			if location == apidef.URLParamLocation {
				in = "query"
			}
			sendOrder := base.OAS.Paths.Value("/orders/records").Post
			sendOrder.Parameters = append(sendOrder.Parameters, &openapi3.ParameterRef{Value: &openapi3.Parameter{
				Name: "x-api-version", In: in, Schema: &openapi3.SchemaRef{Value: openapi3.NewStringSchema()},
			}})

			ts, _ := startOrdersTools(t, base, nil, v2, v3)
			// The key may use the base, v2 and the proxy, but not v3.
			_, key := ts.CreateSession(func(s *user.SessionState) {
				s.OrgID = mcpAggregatorRuntimeOrg
				s.AccessRights = map[string]user.AccessDefinition{
					base.APIID:   {APIID: base.APIID, APIName: base.APIID},
					v2.APIID:     {APIID: v2.APIID, APIName: v2.APIID},
					"orders-mcp": {APIID: "orders-mcp", APIName: "orders-mcp"},
				}
			})

			req, err := http.NewRequest(http.MethodPost, ts.URL+"/orders/orders/records", nil)
			require.NoError(t, err)
			req.Header.Set("Authorization", key)
			if in == "header" {
				req.Header.Set("x-api-version", "v3")
			} else {
				req.URL.RawQuery = "x-api-version=v3"
			}
			resp, err := http.DefaultClient.Do(req)
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			require.Equal(t, http.StatusForbidden, resp.StatusCode)

			for _, arguments := range []string{`{"x-api-version":"v3"}`, `{"x-api-version":"v2"}`, `{}`, `{"x-api-version":"v9"}`} {
				result := callOrdersTool(t, ts, key, "send_order", arguments)
				assert.Equal(t, http.StatusOK, result.UpstreamStatus, arguments)
				assert.NotContains(t, result.Text, "send_order mock", arguments)
				assert.Equal(t, []string{"POST /orders/records"}, backend.take(), arguments)
			}
		})
	}
}

// A versioned API-to-MCP proxy pairs each version with a version of the source
// API. Each version's tool call reaches the source version it is paired with.
func TestVersionedMCPProxyToolCallsReachTheirPairedSourceVersions(t *testing.T) {
	backend := newRecordingBackend(t)
	source, sourceV2 := versionedOrdersAPIs(backend.URL, true, apidef.VersionDefinition{
		Location: apidef.HeaderLocation, Key: "x-api-version", Default: "v2",
	})

	proxy := runtimeMCPProxySpec("orders-mcp", source.APIID, "send_order", "cancel_order")
	proxy.VersionDefinition = apidef.VersionDefinition{
		Enabled: true, Name: "v1", Default: "v2", Location: apidef.HeaderLocation, Key: "x-api-version",
		Versions: map[string]string{"v2": "orders-mcp-v2"},
	}
	proxyV2 := runtimeMCPProxySpec("orders-mcp-v2", sourceV2.APIID, "send_order", "cancel_order")
	proxyV2.VersionDefinition.BaseID = proxy.APIID

	ts := StartTest(nil)
	t.Cleanup(ts.Close)
	ts.Gw.LoadAPI(source, sourceV2, proxy, proxyV2)
	_, key := ts.CreateSession(func(s *user.SessionState) {
		s.OrgID = mcpAggregatorRuntimeOrg
		s.AccessRights = map[string]user.AccessDefinition{}
		for _, id := range []string{source.APIID, sourceV2.APIID, proxy.APIID, proxyV2.APIID} {
			s.AccessRights[id] = user.AccessDefinition{APIID: id, APIName: id}
		}
	})

	v1 := callOrdersToolWith(t, ts, key, "send_order", `{}`, map[string]string{"x-api-version": "v1"})
	assert.Equal(t, http.StatusOK, v1.UpstreamStatus)
	assert.NotContains(t, v1.Text, "v2 send_order mock")
	assert.Equal(t, []string{"POST /orders/records"}, backend.take())

	for name, headers := range map[string]map[string]string{"v2": {"x-api-version": "v2"}, "default": nil} {
		result := callOrdersToolWith(t, ts, key, "send_order", `{}`, headers)
		assert.Equal(t, http.StatusCreated, result.UpstreamStatus, name)
		assert.Contains(t, result.Text, "v2 send_order mock", name)
		assert.Empty(t, backend.take(), name)
	}
}

// A source API can require its version key as an operation parameter, so the
// tool call must still send it: it sends the paired source version's name,
// whatever the argument says.
func TestToolCallsSendTheirSourceVersionForARequiredVersionParameter(t *testing.T) {
	for _, location := range []string{apidef.HeaderLocation, apidef.URLParamLocation} {
		t.Run(location, func(t *testing.T) {
			backend := newRecordingBackend(t)
			base, child := versionedOrdersAPIs(backend.URL, true, apidef.VersionDefinition{
				Location: location, Key: "x-api-version", Default: apidef.Self,
			})
			in := "header"
			if location == apidef.URLParamLocation {
				in = "query"
			}
			sendOrder := base.OAS.Paths.Value("/orders/records").Post
			sendOrder.Parameters = append(sendOrder.Parameters, &openapi3.ParameterRef{Value: &openapi3.Parameter{
				Name: "x-api-version", In: in, Required: true, Schema: &openapi3.SchemaRef{Value: openapi3.NewStringSchema()},
			}})
			base.OAS.GetTykExtension().Middleware = &oas.Middleware{Operations: oas.Operations{
				"send_order": {ValidateRequest: &oas.ValidateRequest{Enabled: true}},
			}}
			ts, key := startOrdersTools(t, base, nil, child)

			req, err := http.NewRequest(http.MethodPost, ts.URL+"/orders/orders/records", nil)
			require.NoError(t, err)
			req.Header.Set("Authorization", key)
			if in == "header" {
				req.Header.Set("x-api-version", "v1")
			} else {
				req.URL.RawQuery = "x-api-version=v1"
			}
			resp, err := http.DefaultClient.Do(req)
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			require.Equal(t, http.StatusOK, resp.StatusCode)
			direct := backend.take()

			// v2 is a child version: the tool call still reaches the paired base.
			for _, arguments := range []string{`{"x-api-version":"v1"}`, `{"x-api-version":"v2"}`} {
				result := callOrdersTool(t, ts, key, "send_order", arguments)
				assert.Equal(t, http.StatusOK, result.UpstreamStatus, arguments)
				assert.NotContains(t, result.Text, "v2 send_order mock", arguments)
				assert.Equal(t, direct, backend.take(), arguments)
			}
		})
	}
}

// A version map that names another organisation's API does not carry the
// tool call's loop trust to that API. The loader binds every API a version map
// names as a child version, so the organisation is what tells them apart.
func TestToolCallsAreNotTrustedByAVersionOfAnotherOrganisation(t *testing.T) {
	backend := newRecordingBackend(t)
	stock := ordersSourceAPI(backend.URL, sourceAPIOptions{apiID: "stock-rest", listenPath: "/stock/", strip: true})
	stock.OrgID = "other-org"
	base := ordersSourceAPI(backend.URL, sourceAPIOptions{listenPath: "/orders/", strip: true})
	base.VersionDefinition = apidef.VersionDefinition{
		Enabled: true, Name: "v1", Default: "v2", Location: apidef.HeaderLocation, Key: "x-api-version",
		Versions: map[string]string{"v2": stock.APIID},
	}
	ts, key := startOrdersTools(t, base, nil, stock)

	result := callOrdersTool(t, ts, key, "send_order", `{}`)
	assert.Equal(t, http.StatusForbidden, result.UpstreamStatus)
	assert.Contains(t, result.Text, errMCPLoopTrustMismatch.Error())
	assert.Empty(t, backend.take())
}

// The mark a tool call into a templated listen path carries applies to its
// source API and that API's child versions only: a loop from the source API
// into another API, and any request without the mark, strip as before.
func TestToolCallKeepsOnlyTheSourceAPIListenPath(t *testing.T) {
	spec := func(apiID, listenPath, baseID string) *APISpec {
		s := &APISpec{APIDefinition: &apidef.APIDefinition{APIID: apiID}}
		s.Proxy.ListenPath = listenPath
		s.VersionDefinition.BaseID = baseID
		return s
	}
	source := spec("orders-rest", "/{tenant}/", "")
	child := spec("orders-rest-v2", "/orders-v2/", "orders-rest")
	other := spec("stock-rest", "/{tenant}/", "")

	marked := httptest.NewRequest(http.MethodPost, "/orders/records", nil)
	ctxSetMCPToolCallKeepsListenPath(marked, source.APIID)
	ctxSetBaseListenPath(marked, source.Proxy.ListenPath)
	unmarked := httptest.NewRequest(http.MethodPost, "/orders/records", nil)
	ctxSetBaseListenPath(unmarked, source.Proxy.ListenPath)

	assert.Equal(t, "/orders/records", source.stripListenPathFor(marked, marked.URL.Path))
	assert.Equal(t, "/orders/records", child.stripBaseListenPath(marked, marked.URL.Path))
	assert.Equal(t, "/records", other.stripListenPathFor(marked, marked.URL.Path))

	assert.Equal(t, "/records", source.stripListenPathFor(unmarked, unmarked.URL.Path))
	assert.Equal(t, "/records", child.stripBaseListenPath(unmarked, unmarked.URL.Path))
	assert.Equal(t, "/records", source.stripListenPathFor(nil, "/orders/records"))
}

func TestMCPAdapterLoopTrustHandOverOnlyAppliesToTheSourceItWasIssuedFor(t *testing.T) {
	base := &APISpec{APIDefinition: &apidef.APIDefinition{APIID: "orders-rest", OrgID: "acme"}}
	base.VersionDefinition = apidef.VersionDefinition{
		Default:  "v2",
		Versions: map[string]string{"v2": "orders-rest-v2", "v3": "orders-rest-v3"},
	}
	child := &APISpec{APIDefinition: &apidef.APIDefinition{APIID: "orders-rest-v2", OrgID: "acme"}}
	child.VersionDefinition.BaseID = "orders-rest"
	other := &APISpec{APIDefinition: &apidef.APIDefinition{APIID: "stock-rest", OrgID: "acme"}}

	req := httptest.NewRequest(http.MethodPost, "/", nil)
	ctxSetMCPAdapterLoopTrust(req, mcpAdapterLoopTrust{SourceRESTAPIID: "orders-rest", AdapterAPIID: "a", CallerProxyAPIID: "p"})

	handOverMCPAdapterLoopTrust(req, other, child)
	trust, _ := ctxGetMCPAdapterLoopTrust(req)
	assert.Empty(t, trust.VersionAPIID, "a versioned API other than the trusted source does not take the trust")

	notChild := &APISpec{APIDefinition: &apidef.APIDefinition{APIID: "stock-rest", OrgID: "acme"}}
	handOverMCPAdapterLoopTrust(req, base, notChild)
	trust, _ = ctxGetMCPAdapterLoopTrust(req)
	assert.Empty(t, trust.VersionAPIID, "an API that is not a child version of the source does not take the trust")

	nonDefaultChild := &APISpec{APIDefinition: &apidef.APIDefinition{APIID: "orders-rest-v3", OrgID: "acme"}}
	nonDefaultChild.VersionDefinition.BaseID = "orders-rest"
	handOverMCPAdapterLoopTrust(req, base, nonDefaultChild)
	trust, _ = ctxGetMCPAdapterLoopTrust(req)
	assert.Empty(t, trust.VersionAPIID, "a child version other than the default does not take the trust")

	foreignChild := &APISpec{APIDefinition: &apidef.APIDefinition{APIID: "orders-rest-v4", OrgID: "other-org"}}
	foreignChild.VersionDefinition.BaseID = "orders-rest"
	handOverMCPAdapterLoopTrust(req, base, foreignChild)
	trust, _ = ctxGetMCPAdapterLoopTrust(req)
	assert.Empty(t, trust.VersionAPIID, "a child version of another organisation does not take the trust")

	handOverMCPAdapterLoopTrust(req, base, child)
	trust, _ = ctxGetMCPAdapterLoopTrust(req)
	assert.Equal(t, "orders-rest-v2", trust.VersionAPIID)

	unmarked := httptest.NewRequest(http.MethodPost, "/", nil)
	handOverMCPAdapterLoopTrust(unmarked, base, child)
	_, ok := ctxGetMCPAdapterLoopTrust(unmarked)
	assert.False(t, ok, "a request without loop trust gets none")
}

// The listen path and version put in front of an escaped path stay
// escaped, so RawPath remains a valid encoding of Path.
func TestToolCallPathPrefixesKeepTheEscapedPathValid(t *testing.T) {
	source := &APISpec{APIDefinition: &apidef.APIDefinition{APIID: "orders-rest"}}
	source.Proxy.ListenPath = "/my orders/"
	source.VersionDefinition = apidef.VersionDefinition{Enabled: true, Location: apidef.URLLocation, Name: "v 1", Default: "v 1"}

	req := httptest.NewRequest(http.MethodPost, "/orders/a%2Fb/cancel", nil)
	addDefaultURLVersion(req, source)
	addSourceListenPath(req, source)

	assert.Equal(t, "/my orders/v 1/orders/a/b/cancel", req.URL.Path)
	assert.Equal(t, "/my%20orders/v%201/orders/a%2Fb/cancel", req.URL.EscapedPath())
}

// The loader can replace the listen path after MakeSpec, from the KV store.
// A tool call marked for the listen path it resolved to still keeps it.
func TestToolCallKeepsAListenPathResolvedAfterMakeSpec(t *testing.T) {
	ts := StartTest(nil)
	t.Cleanup(ts.Close)
	ts.Gw.LoadAPI(ordersSourceAPI("http://upstream.invalid", sourceAPIOptions{listenPath: "/orders/", strip: true}))
	loaded := ts.Gw.getApiSpec("orders-rest")
	require.NotNil(t, loaded)
	loaded.Proxy.ListenPath = "/{tenant}/"

	req := httptest.NewRequest(http.MethodPost, "/orders/records", nil)
	addSourceListenPath(req, loaded)

	assert.Equal(t, "/orders/records", req.URL.Path)
	assert.Equal(t, "/orders/records", loaded.stripListenPathFor(req, req.URL.Path))
}
