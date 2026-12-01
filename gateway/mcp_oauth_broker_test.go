package gateway

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/gorilla/mux"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/apidef/oas"
	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/header"
	"github.com/TykTechnologies/tyk/test"
)

type faultingMCPOAuthBrokerStore struct {
	mcpOAuthBrokerStore
	getPrefix     string
	putPrefix     string
	beginFailure  bool
	abortFailure  bool
	commitFailure bool
	revokeFailure bool
}

type revokingMCPOAuthBrokerIssueStore struct {
	mcpOAuthBrokerStore
	broker   *mcpOAuthBroker
	familyID string
}

func (s revokingMCPOAuthBrokerIssueStore) Issue(ctx context.Context, revokedKey string, records []mcpOAuthBrokerIssueRecord) error {
	if err := s.broker.putRecord(ctx, s.broker.revokedFamilyKey(s.familyID), map[string]bool{"revoked": true}, mcpOAuthBrokerReplayMarkerTTL); err != nil {
		return err
	}
	return s.mcpOAuthBrokerStore.Issue(ctx, revokedKey, records)
}

type failingMCPOAuthBrokerIssueStore struct {
	mcpOAuthBrokerStore
}

type cancelOnMCPOAuthClientPutStore struct {
	mcpOAuthBrokerStore
	cancel context.CancelFunc
}

type failingMCPOAuthClientReplaceStore struct{ mcpOAuthBrokerStore }

func (s failingMCPOAuthClientReplaceStore) ReplaceClaimedClient(context.Context, string, string, string, string, []byte, time.Duration) error {
	return errors.New("injected OAuth broker client replacement failure")
}

func (s cancelOnMCPOAuthClientPutStore) Put(context.Context, string, []byte, time.Duration) error {
	s.cancel()
	return errors.New("injected persistence failure after request cancellation")
}

func (s failingMCPOAuthBrokerIssueStore) Issue(context.Context, string, []mcpOAuthBrokerIssueRecord) error {
	return errors.New("injected atomic issue failure")
}

func (s faultingMCPOAuthBrokerStore) Get(ctx context.Context, key string) ([]byte, bool, error) {
	if strings.Contains(key, s.getPrefix) && s.getPrefix != "" {
		return nil, false, errors.New("injected OAuth broker get failure")
	}
	return s.mcpOAuthBrokerStore.Get(ctx, key)
}

func (s faultingMCPOAuthBrokerStore) Put(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	if strings.Contains(key, s.putPrefix) && s.putPrefix != "" {
		return errors.New("injected OAuth broker put failure")
	}
	return s.mcpOAuthBrokerStore.Put(ctx, key, value, ttl)
}

func (s faultingMCPOAuthBrokerStore) BeginRefresh(ctx context.Context, attempt mcpOAuthBrokerRefreshAttempt, ttl time.Duration) error {
	if s.beginFailure {
		return errors.New("injected OAuth broker refresh begin failure")
	}
	return s.mcpOAuthBrokerStore.BeginRefresh(ctx, attempt, ttl)
}

func (s faultingMCPOAuthBrokerStore) AbortRefresh(ctx context.Context, attempt mcpOAuthBrokerRefreshAttempt) error {
	if s.abortFailure {
		return errors.New("injected OAuth broker refresh abort failure")
	}
	return s.mcpOAuthBrokerStore.AbortRefresh(ctx, attempt)
}

func (s faultingMCPOAuthBrokerStore) CommitRefresh(ctx context.Context, attempt mcpOAuthBrokerRefreshAttempt, records []mcpOAuthBrokerIssueRecord) error {
	if s.commitFailure {
		return errors.New("injected OAuth broker refresh commit failure")
	}
	return s.mcpOAuthBrokerStore.CommitRefresh(ctx, attempt, records)
}

func (s faultingMCPOAuthBrokerStore) RevokeRefreshFamily(ctx context.Context, attempt *mcpOAuthBrokerRefreshAttempt, record mcpOAuthBrokerIssueRecord) error {
	if s.revokeFailure {
		return errors.New("injected OAuth broker refresh revocation failure")
	}
	return s.mcpOAuthBrokerStore.RevokeRefreshFamily(ctx, attempt, record)
}

func (s faultingMCPOAuthBrokerStore) RegisterClient(ctx context.Context, indexKey, clientKey, member string, value []byte, ttl time.Duration, limit int64) error {
	if strings.Contains(clientKey, s.putPrefix) && s.putPrefix != "" {
		return errors.New("injected OAuth broker client registration failure")
	}
	return s.mcpOAuthBrokerStore.RegisterClient(ctx, indexKey, clientKey, member, value, ttl, limit)
}

func (s cancelOnMCPOAuthClientPutStore) RegisterClient(ctx context.Context, indexKey, clientKey, member string, value []byte, ttl time.Duration, limit int64) error {
	s.cancel()
	return errors.New("injected persistence failure after request cancellation")
}

type mcpOAuthBrokerUpstreamCapture struct {
	mu                    sync.Mutex
	metadataHeaders       []http.Header
	registrationHeaders   []http.Header
	registeredRedirects   []string
	registeredClientID    string
	registrationResponse  string
	registrationToken     string
	registrationRequests  int
	registrationDeletes   int
	registrationUpdates   int
	unrelatedDeletes      int
	lastDeleteAuth        string
	lastUpdateAuth        string
	updatedClientID       string
	updatedRedirects      []string
	deleteStatus          int
	deleteRedirect        string
	deleteBody            string
	updateStatus          int
	updateResponse        string
	authorizationRequests int
	tokenRequests         int
	runtimeRequests       int
	lastTokenForm         url.Values
	lastRuntimeAuth       string
	lastRuntimePath       string
	codeChallenges        map[string]string
	refreshToken          string
	refreshDelay          time.Duration
	refreshStatus         int
	refreshResponse       string
	refreshStarted        chan struct{}
	refreshRelease        chan struct{}
}

func newMCPBrokerTest(t *testing.T, listenPath string) (*Test, *httptest.Server, *mcpOAuthBrokerUpstreamCapture) {
	t.Helper()
	var gatewayCallbackURL string
	capture := &mcpOAuthBrokerUpstreamCapture{
		registeredClientID: "upstream-public-client",
		registrationToken:  "upstream-management-secret",
		deleteStatus:       http.StatusNoContent,
		updateStatus:       http.StatusOK,
		codeChallenges:     map[string]string{},
		refreshToken:       "upstream-refresh-1",
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(upstream.Close)
	upstreamResource := upstream.URL + "/v1/mcp"
	upstream.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/oauth-protected-resource/v1/mcp":
			capture.mu.Lock()
			capture.metadataHeaders = append(capture.metadataHeaders, r.Header.Clone())
			capture.mu.Unlock()
			_, _ = fmt.Fprintf(w, `{"resource":%q,"authorization_servers":[%q]}`, upstreamResource, upstream.URL)
		case "/.well-known/oauth-authorization-server":
			capture.mu.Lock()
			capture.metadataHeaders = append(capture.metadataHeaders, r.Header.Clone())
			capture.mu.Unlock()
			_, _ = fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"registration_endpoint":%q,"scopes_supported":["mcp"],"authorization_response_iss_parameter_supported":true,"service_documentation":"https://docs.example/mcp","signed_metadata":"must-not-copy"}`,
				upstream.URL, upstream.URL+"/authorize", upstream.URL+"/token", upstream.URL+"/register")
		case "/register":
			capture.mu.Lock()
			capture.registrationRequests++
			capture.registrationHeaders = append(capture.registrationHeaders, r.Header.Clone())
			var registration struct {
				RedirectURIs []string `json:"redirect_uris"`
			}
			_ = json.NewDecoder(r.Body).Decode(&registration)
			capture.registeredRedirects = append([]string(nil), registration.RedirectURIs...)
			responseBody := capture.registrationResponse
			if responseBody == "" {
				responseBody = fmt.Sprintf(`{"client_id":%q,"token_endpoint_auth_method":"none","registration_client_uri":%q,"registration_access_token":%q}`,
					capture.registeredClientID, upstream.URL+"/register/"+capture.registeredClientID, capture.registrationToken)
			}
			capture.mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, responseBody)
		case "/register/upstream-public-client":
			if r.Method == http.MethodPut {
				capture.mu.Lock()
				capture.registrationUpdates++
				capture.lastUpdateAuth = r.Header.Get(header.Authorization)
				var registration struct {
					ClientID     string   `json:"client_id"`
					RedirectURIs []string `json:"redirect_uris"`
				}
				_ = json.NewDecoder(r.Body).Decode(&registration)
				capture.updatedClientID = registration.ClientID
				capture.updatedRedirects = append([]string(nil), registration.RedirectURIs...)
				status := capture.updateStatus
				responseBody := capture.updateResponse
				if responseBody == "" {
					responseBody = fmt.Sprintf(`{"client_id":%q,"token_endpoint_auth_method":"none","redirect_uris":[%q],"registration_client_uri":%q,"registration_access_token":"upstream-management-secret-rotated"}`,
						capture.registeredClientID, gatewayCallbackURL, upstream.URL+"/register/"+capture.registeredClientID)
				}
				capture.mu.Unlock()
				w.WriteHeader(status)
				_, _ = io.WriteString(w, responseBody)
				return
			}
			if r.Method != http.MethodDelete {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			capture.mu.Lock()
			capture.registrationDeletes++
			capture.lastDeleteAuth = r.Header.Get(header.Authorization)
			deleteStatus := capture.deleteStatus
			deleteRedirect := capture.deleteRedirect
			deleteBody := capture.deleteBody
			capture.mu.Unlock()
			if deleteRedirect != "" {
				http.Redirect(w, r, deleteRedirect, http.StatusFound)
				return
			}
			w.WriteHeader(deleteStatus)
			_, _ = io.WriteString(w, deleteBody)
		case "/unrelated-registration":
			capture.mu.Lock()
			capture.unrelatedDeletes++
			capture.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case "/authorize":
			capture.mu.Lock()
			capture.authorizationRequests++
			code := fmt.Sprintf("upstream-code-%d", capture.authorizationRequests)
			capture.codeChallenges[code] = r.URL.Query().Get("code_challenge")
			capture.mu.Unlock()
			target, _ := url.Parse(r.URL.Query().Get("redirect_uri"))
			query := target.Query()
			query.Set("code", code)
			query.Set("state", r.URL.Query().Get("state"))
			query.Set("iss", upstream.URL)
			target.RawQuery = query.Encode()
			http.Redirect(w, r, target.String(), http.StatusFound)
		case "/token":
			_ = r.ParseForm()
			capture.mu.Lock()
			capture.tokenRequests++
			capture.lastTokenForm = cloneURLValues(r.PostForm)
			grantType := r.PostForm.Get("grant_type")
			challenge := capture.codeChallenges[r.PostForm.Get("code")]
			refreshDelay := capture.refreshDelay
			refreshStatus := capture.refreshStatus
			refreshResponse := capture.refreshResponse
			refreshStarted := capture.refreshStarted
			refreshRelease := capture.refreshRelease
			capture.mu.Unlock()

			if grantType == "refresh_token" {
				if refreshStarted != nil {
					select {
					case refreshStarted <- struct{}{}:
					default:
					}
				}
				if refreshRelease != nil {
					select {
					case <-refreshRelease:
					case <-r.Context().Done():
						return
					}
				}
				if refreshDelay > 0 {
					timer := time.NewTimer(refreshDelay)
					defer timer.Stop()
					select {
					case <-timer.C:
					case <-r.Context().Done():
						return
					}
				}
				if refreshStatus != 0 || refreshResponse != "" {
					status := refreshStatus
					if status == 0 {
						status = http.StatusOK
					}
					w.WriteHeader(status)
					_, _ = io.WriteString(w, refreshResponse)
					return
				}
			}

			capture.mu.Lock()
			defer capture.mu.Unlock()
			if grantType == "authorization_code" {
				if challenge == "" || mcpOAuthPKCEChallenge(r.PostForm.Get("code_verifier")) != challenge {
					w.WriteHeader(http.StatusBadRequest)
					_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
					return
				}
			} else if grantType != "refresh_token" || r.PostForm.Get("refresh_token") != capture.refreshToken {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
				return
			}
			access := fmt.Sprintf("upstream-access-%d", capture.tokenRequests)
			capture.refreshToken = fmt.Sprintf("upstream-refresh-%d", capture.tokenRequests+1)
			refresh := capture.refreshToken
			_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":3600,"refresh_token":%q,"scope":"mcp"}`, access, refresh)
		case "/", "/v1/mcp", "/v1/mcp/":
			capture.mu.Lock()
			capture.runtimeRequests++
			capture.lastRuntimeAuth = r.Header.Get("Authorization")
			capture.lastRuntimePath = r.URL.RequestURI()
			capture.mu.Unlock()
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"fixture","version":"1"}}}`)
		default:
			if r.Method == http.MethodPost {
				capture.mu.Lock()
				capture.runtimeRequests++
				capture.lastRuntimeAuth = r.Header.Get("Authorization")
				capture.lastRuntimePath = r.URL.RequestURI()
				capture.mu.Unlock()
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"fixture","version":"1"}}}`)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}
	})

	ts := StartTest(nil)
	t.Cleanup(ts.Close)
	gatewayCallbackURL = ts.URL + "/__tyk-as/test/callback"
	doc := oas.OAS{T: openapi3.T{OpenAPI: "3.0.3", Info: &openapi3.Info{Title: "broker", Version: "1"}, Paths: openapi3.NewPaths()}}
	doc.SetTykExtension(&oas.XTykAPIGateway{
		Info:     oas.Info{Name: "broker", State: oas.State{Active: true}},
		Upstream: oas.Upstream{URL: upstreamResource},
		Server: oas.Server{
			ListenPath:     oas.ListenPath{Value: listenPath, Strip: true},
			Authentication: &oas.Authentication{ProtectedResourceMetadata: &oas.ProtectedResourceMetadata{Enabled: true}},
		},
	})
	ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
		spec.UseKeylessAccess = true
		spec.MarkAsMCP()
		spec.Proxy.ListenPath = listenPath
		spec.Proxy.TargetURL = upstreamResource
		spec.Proxy.StripListenPath = true
		spec.IsOAS = true
		spec.OAS = doc
		spec.MCP = &apidef.MCPConfig{OAuthBroker: &apidef.MCPOAuthBrokerConfig{
			Enabled: true, PublicOrigin: ts.URL, PublicResource: ts.URL + listenPath,
			UpstreamResource: upstreamResource, AllowInsecureLoopback: true,
		}}
	})
	ts.Gw.PRMCache().Invalidate(upstream.URL + "/.well-known/oauth-protected-resource/v1/mcp")
	return ts, upstream, capture
}

func TestMCPOAuthBrokerMetadataAndRootRoutes(t *testing.T) {
	for _, listenPath := range []string{"/mcp/", "/"} {
		t.Run(listenPath, func(t *testing.T) {
			ts, _, capture := newMCPBrokerTest(t, listenPath)
			prmPath := "/.well-known/oauth-protected-resource" + strings.TrimRight(listenPath, "/")
			if listenPath == "/" {
				prmPath = "/.well-known/oauth-protected-resource"
			}
			prmResponse, _ := ts.Run(t, test.TestCase{Method: http.MethodGet, Path: prmPath, Code: http.StatusOK})
			var prm map[string]any
			require.NoError(t, json.NewDecoder(prmResponse.Body).Decode(&prm))
			require.Equal(t, ts.URL+listenPath, prm["resource"])
			require.Equal(t, []any{ts.URL + "/__tyk-as/test"}, prm["authorization_servers"])
			for _, path := range []string{
				"/.well-known/oauth-authorization-server/__tyk-as/test",
				"/__tyk-as/test/.well-known/oauth-authorization-server",
			} {
				response, _ := ts.Run(t, test.TestCase{Method: http.MethodGet, Path: path, Code: http.StatusOK})
				var metadata map[string]any
				require.NoError(t, json.NewDecoder(response.Body).Decode(&metadata))
				require.Equal(t, ts.URL+"/__tyk-as/test", metadata["issuer"])
				require.Equal(t, ts.URL+"/__tyk-as/test/register", metadata["registration_endpoint"])
				require.Equal(t, "https://docs.example/mcp", metadata["service_documentation"])
				require.NotContains(t, metadata, "signed_metadata")
			}

			request, err := http.NewRequest(http.MethodGet, ts.URL+"/.well-known/oauth-authorization-server/__tyk-as/test", nil)
			require.NoError(t, err)
			request.Host = "attacker.example"
			response, err := http.DefaultClient.Do(request)
			require.NoError(t, err)
			_ = response.Body.Close()
			require.Equal(t, http.StatusBadRequest, response.StatusCode)

			request, err = http.NewRequest(http.MethodGet, ts.URL+"/.well-known/oauth-authorization-server/__tyk-as/test", nil)
			require.NoError(t, err)
			request.Header.Set("Forwarded", `for=192.0.2.1;proto=https;host=attacker.example`)
			request.Header.Set("X-Forwarded-Host", "attacker.example")
			response, err = http.DefaultClient.Do(request)
			require.NoError(t, err)
			defer response.Body.Close()
			require.Equal(t, http.StatusOK, response.StatusCode, "untrusted forwarding headers must not become authority")

			capture.mu.Lock()
			defer capture.mu.Unlock()
			for _, headers := range capture.metadataHeaders {
				require.Empty(t, headers.Get("Authorization"))
				require.Empty(t, headers.Get("MCP-Protocol-Version"))
				require.Equal(t, "application/json", headers.Get("Accept"))
			}
		})
	}
}

func registerMCPBrokerClient(t *testing.T, ts *Test, redirectURI string) string {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"redirect_uris": []string{redirectURI}, "token_endpoint_auth_method": "none", "client_name": "fixture",
	})
	require.NoError(t, err)
	response, _ := ts.Run(t, test.TestCase{
		Method: http.MethodPost, Path: "/__tyk-as/test/register", Data: string(body),
		Headers: map[string]string{"Content-Type": "application/json"}, Code: http.StatusCreated,
	})
	var registration map[string]any
	require.NoError(t, json.NewDecoder(response.Body).Decode(&registration))
	clientID, _ := registration["client_id"].(string)
	require.NotEmpty(t, clientID)
	require.NotEqual(t, "upstream-public-client", clientID)
	return clientID
}

type mcpBrokerRegistration struct {
	ClientID                string `json:"client_id"`
	RegistrationClientURI   string `json:"registration_client_uri"`
	RegistrationAccessToken string `json:"registration_access_token"`
}

func registerManagedMCPBrokerClient(t *testing.T, ts *Test, redirectURI string) mcpBrokerRegistration {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"redirect_uris": []string{redirectURI}, "token_endpoint_auth_method": "none", "client_name": "managed fixture",
	})
	require.NoError(t, err)
	response, _ := ts.Run(t, test.TestCase{
		Method: http.MethodPost, Path: "/__tyk-as/test/register", Data: string(body),
		Headers: map[string]string{"Content-Type": "application/json"}, Code: http.StatusCreated,
	})
	var registration mcpBrokerRegistration
	require.NoError(t, json.NewDecoder(response.Body).Decode(&registration))
	require.NotEmpty(t, registration.ClientID)
	require.Equal(t, ts.URL+"/__tyk-as/test/register/"+registration.ClientID, registration.RegistrationClientURI)
	require.NotEmpty(t, registration.RegistrationAccessToken)
	return registration
}

func runMCPBrokerRegistrationWithFailedPersistence(t *testing.T, ts *Test) *httptest.ResponseRecorder {
	t.Helper()
	broker := newMCPOAuthBroker(ts.Gw, ts.Gw.getApiSpec("test"))
	broker.store = faultingMCPOAuthBrokerStore{mcpOAuthBrokerStore: broker.store, putPrefix: ":client:"}
	body := `{"redirect_uris":["https://client.example/callback"],"token_endpoint_auth_method":"none"}`
	request := httptest.NewRequest(http.MethodPost, ts.URL+"/__tyk-as/test/register", strings.NewReader(body))
	request.Header.Set(header.ContentType, header.ApplicationJSON)
	response := httptest.NewRecorder()
	broker.registrationHandler(response, request)
	return response
}

func TestMCPOAuthBrokerDCRRollsBackFailedPersistence(t *testing.T) {
	ts, _, capture := newMCPBrokerTest(t, "/mcp/")
	response := runMCPBrokerRegistrationWithFailedPersistence(t, ts)
	require.Equal(t, http.StatusServiceUnavailable, response.Code)
	require.Equal(t, `{"error":"temporarily_unavailable"}`+"\n", response.Body.String())
	capture.mu.Lock()
	defer capture.mu.Unlock()
	require.Equal(t, 1, capture.registrationRequests)
	require.Equal(t, 1, capture.registrationDeletes)
	require.Zero(t, capture.unrelatedDeletes)
	require.Equal(t, "Bearer "+capture.registrationToken, capture.lastDeleteAuth)
	require.NotContains(t, response.Body.String(), capture.registrationToken)
}

func TestMCPOAuthBrokerDCRRollbackSurvivesRequestCancellationAtPersistenceFailure(t *testing.T) {
	ts, _, capture := newMCPBrokerTest(t, "/mcp/")
	broker := newMCPOAuthBroker(ts.Gw, ts.Gw.getApiSpec("test"))
	requestContext, cancel := context.WithCancel(context.Background())
	broker.store = cancelOnMCPOAuthClientPutStore{mcpOAuthBrokerStore: broker.store, cancel: cancel}
	body := `{"redirect_uris":["https://client.example/callback"],"token_endpoint_auth_method":"none"}`
	request := httptest.NewRequest(http.MethodPost, ts.URL+"/__tyk-as/test/register", strings.NewReader(body)).WithContext(requestContext)
	request.Header.Set(header.ContentType, header.ApplicationJSON)
	response := httptest.NewRecorder()
	broker.registrationHandler(response, request)
	require.Equal(t, http.StatusServiceUnavailable, response.Code)
	capture.mu.Lock()
	defer capture.mu.Unlock()
	require.Equal(t, 1, capture.registrationRequests)
	require.Equal(t, 1, capture.registrationDeletes)
	require.Zero(t, capture.unrelatedDeletes)
}

func TestMCPOAuthBrokerDCRRollbackFailuresAreBoundedAndSanitized(t *testing.T) {
	for _, testCase := range []struct {
		name       string
		configure  func(*mcpOAuthBrokerUpstreamCapture, string)
		wantDelete int
	}{
		{
			name: "delete rejected",
			configure: func(capture *mcpOAuthBrokerUpstreamCapture, _ string) {
				capture.deleteStatus = http.StatusInternalServerError
				capture.deleteBody = "provider failure containing " + capture.registrationToken
			},
			wantDelete: 1,
		},
		{
			name: "redirect is not followed",
			configure: func(capture *mcpOAuthBrokerUpstreamCapture, upstreamURL string) {
				capture.deleteRedirect = upstreamURL + "/unrelated-registration"
			},
			wantDelete: 1,
		},
		{
			name: "oversized delete response",
			configure: func(capture *mcpOAuthBrokerUpstreamCapture, _ string) {
				capture.deleteStatus = http.StatusOK
				capture.deleteBody = strings.Repeat("x", mcpOAuthBrokerBodyMax+1)
			},
			wantDelete: 1,
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			ts, upstream, capture := newMCPBrokerTest(t, "/mcp/")
			capture.mu.Lock()
			testCase.configure(capture, upstream.URL)
			capture.mu.Unlock()
			hook := log.GetTestHook(t)

			response := runMCPBrokerRegistrationWithFailedPersistence(t, ts)
			require.Equal(t, http.StatusServiceUnavailable, response.Code)
			require.NotContains(t, response.Body.String(), capture.registrationToken)
			capture.mu.Lock()
			require.Equal(t, testCase.wantDelete, capture.registrationDeletes)
			require.Zero(t, capture.unrelatedDeletes)
			capture.mu.Unlock()
			require.NotEmpty(t, hook.AllEntries())
			rollbackWarning := false
			for _, entry := range hook.AllEntries() {
				rollbackWarning = rollbackWarning || entry.Message == "MCP OAuth upstream registration rollback failed"
				require.NotContains(t, entry.Message, capture.registrationToken)
				require.NotContains(t, fmt.Sprint(entry.Data), capture.registrationToken)
			}
			require.True(t, rollbackWarning, "capture the broker rollback warning specifically")
		})
	}
}

func TestMCPOAuthBrokerDCRRejectsInvalidManagementMetadata(t *testing.T) {
	for _, testCase := range []struct {
		name     string
		response func(string) string
	}{
		{name: "missing management URI", response: func(string) string {
			return `{"client_id":"upstream-public-client","token_endpoint_auth_method":"none","registration_access_token":"management-secret"}`
		}},
		{name: "missing management bearer", response: func(upstreamURL string) string {
			return fmt.Sprintf(`{"client_id":"upstream-public-client","token_endpoint_auth_method":"none","registration_client_uri":%q}`, upstreamURL+"/register/upstream-public-client")
		}},
		{name: "wrong authority", response: func(string) string {
			return `{"client_id":"upstream-public-client","token_endpoint_auth_method":"none","registration_client_uri":"https://attacker.example/register/upstream-public-client","registration_access_token":"management-secret"}`
		}},
		{name: "malformed URI", response: func(upstreamURL string) string {
			return fmt.Sprintf(`{"client_id":"upstream-public-client","token_endpoint_auth_method":"none","registration_client_uri":%q,"registration_access_token":"management-secret"}`, upstreamURL+"/register/%zz")
		}},
		{name: "management URI query", response: func(upstreamURL string) string {
			return fmt.Sprintf(`{"client_id":"upstream-public-client","token_endpoint_auth_method":"none","registration_client_uri":%q,"registration_access_token":"management-secret"}`, upstreamURL+"/register/upstream-public-client?target=unrelated")
		}},
		{name: "invalid bearer", response: func(upstreamURL string) string {
			return fmt.Sprintf(`{"client_id":"upstream-public-client","token_endpoint_auth_method":"none","registration_client_uri":%q,"registration_access_token":" management-secret"}`, upstreamURL+"/register/upstream-public-client")
		}},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			ts, upstream, capture := newMCPBrokerTest(t, "/mcp/")
			capture.mu.Lock()
			capture.registrationResponse = testCase.response(upstream.URL)
			capture.mu.Unlock()
			body := `{"redirect_uris":["https://client.example/callback"],"token_endpoint_auth_method":"none"}`
			response, _ := ts.Run(t, test.TestCase{
				Method: http.MethodPost, Path: "/__tyk-as/test/register", Data: body,
				Headers: map[string]string{"Content-Type": "application/json"}, Code: http.StatusBadGateway,
			})
			responseBody, err := io.ReadAll(response.Body)
			require.NoError(t, err)
			require.NotContains(t, string(responseBody), "management-secret")
			capture.mu.Lock()
			require.Equal(t, 1, capture.registrationRequests)
			require.Zero(t, capture.registrationDeletes)
			require.Zero(t, capture.unrelatedDeletes)
			capture.mu.Unlock()
		})
	}
}

func TestMCPOAuthBrokerDCRManagementCredentialsAreSealed(t *testing.T) {
	ts, _, capture := newMCPBrokerTest(t, "/mcp/")
	registration := registerManagedMCPBrokerClient(t, ts, "https://client.example/callback")
	broker := newMCPOAuthBroker(ts.Gw, ts.Gw.getApiSpec("test"))
	clientKey := broker.clientKey(registration.ClientID)
	sealed, found, err := broker.store.Get(context.Background(), clientKey)
	require.NoError(t, err)
	require.True(t, found)
	require.NotContains(t, string(sealed), capture.registrationToken)
	require.NotContains(t, string(sealed), registration.RegistrationAccessToken)

	var mapping mcpOAuthClientMapping
	require.NoError(t, broker.openRecord(clientKey, sealed, &mapping))
	require.Equal(t, capture.registrationToken, mapping.UpstreamManagementToken)
	require.Equal(t, mcpOAuthManagementTokenHash(registration.RegistrationAccessToken), mapping.ManagementTokenHash)
	require.NotEqual(t, registration.RegistrationAccessToken, mapping.ManagementTokenHash)
}

func TestMCPOAuthBrokerDCRAuthenticatedDelete(t *testing.T) {
	ts, _, capture := newMCPBrokerTest(t, "/mcp/")
	registration := registerManagedMCPBrokerClient(t, ts, "https://client.example/callback")
	managementURL, err := url.Parse(registration.RegistrationClientURI)
	require.NoError(t, err)

	wrong, _ := ts.Run(t, test.TestCase{
		Method: http.MethodDelete, Path: managementURL.Path,
		Headers: map[string]string{header.Authorization: "Bearer wrong-token"}, Code: http.StatusUnauthorized,
	})
	require.Equal(t, `Bearer error="invalid_token"`, wrong.Header.Get("WWW-Authenticate"))
	require.Equal(t, "no-store", wrong.Header.Get(header.CacheControl))

	deleted, _ := ts.Run(t, test.TestCase{
		Method: http.MethodDelete, Path: managementURL.Path,
		Headers: map[string]string{header.Authorization: "Bearer " + registration.RegistrationAccessToken}, Code: http.StatusNoContent,
	})
	require.Equal(t, "no-store", deleted.Header.Get(header.CacheControl))

	replayed, _ := ts.Run(t, test.TestCase{
		Method: http.MethodDelete, Path: managementURL.Path,
		Headers: map[string]string{header.Authorization: "Bearer " + registration.RegistrationAccessToken}, Code: http.StatusUnauthorized,
	})
	require.Equal(t, `Bearer error="invalid_token"`, replayed.Header.Get("WWW-Authenticate"))

	capture.mu.Lock()
	defer capture.mu.Unlock()
	require.Equal(t, 1, capture.registrationDeletes)
	require.Equal(t, "Bearer "+capture.registrationToken, capture.lastDeleteAuth)
	require.Zero(t, capture.unrelatedDeletes)
}

func TestMCPOAuthBrokerDCRDeleteRestoresMappingAfterUpstreamFailure(t *testing.T) {
	ts, _, capture := newMCPBrokerTest(t, "/mcp/")
	registration := registerManagedMCPBrokerClient(t, ts, "https://client.example/callback")
	managementURL, err := url.Parse(registration.RegistrationClientURI)
	require.NoError(t, err)
	capture.mu.Lock()
	capture.deleteStatus = http.StatusInternalServerError
	capture.mu.Unlock()

	ts.Run(t, test.TestCase{
		Method: http.MethodDelete, Path: managementURL.Path,
		Headers: map[string]string{header.Authorization: "Bearer " + registration.RegistrationAccessToken}, Code: http.StatusBadGateway,
	})
	broker := newMCPOAuthBroker(ts.Gw, ts.Gw.getApiSpec("test"))
	var restored mcpOAuthClientMapping
	found, err := broker.getRecord(context.Background(), broker.clientKey(registration.ClientID), &restored)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, registration.ClientID, restored.DownstreamClientID)

	capture.mu.Lock()
	capture.deleteStatus = http.StatusNoContent
	capture.mu.Unlock()
	ts.Run(t, test.TestCase{
		Method: http.MethodDelete, Path: managementURL.Path,
		Headers: map[string]string{header.Authorization: "Bearer " + registration.RegistrationAccessToken}, Code: http.StatusNoContent,
	})
}

func TestMCPOAuthBrokerDCRConcurrentDeleteCallsUpstreamOnce(t *testing.T) {
	ts, _, capture := newMCPBrokerTest(t, "/mcp/")
	registration := registerManagedMCPBrokerClient(t, ts, "https://client.example/callback")
	const attempts = 16
	statuses := make(chan int, attempts)
	var wg sync.WaitGroup
	for range attempts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			request, err := http.NewRequest(http.MethodDelete, registration.RegistrationClientURI, nil)
			if err != nil {
				statuses <- 0
				return
			}
			request.Header.Set(header.Authorization, "Bearer "+registration.RegistrationAccessToken)
			response, err := http.DefaultClient.Do(request)
			if err != nil {
				statuses <- 0
				return
			}
			_ = response.Body.Close()
			statuses <- response.StatusCode
		}()
	}
	wg.Wait()
	close(statuses)
	succeeded := 0
	unauthorized := 0
	for status := range statuses {
		switch status {
		case http.StatusNoContent:
			succeeded++
		case http.StatusUnauthorized:
			unauthorized++
		default:
			t.Fatalf("unexpected concurrent deletion status %d", status)
		}
	}
	require.Equal(t, 1, succeeded)
	require.Equal(t, attempts-1, unauthorized)
	capture.mu.Lock()
	defer capture.mu.Unlock()
	require.Equal(t, 1, capture.registrationDeletes)
}

func managedMCPBrokerUpdateBody(t *testing.T, clientID, redirectURI string) string {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"client_id": clientID, "redirect_uris": []string{redirectURI},
		"token_endpoint_auth_method": "none", "response_types": []string{"code"},
		"grant_types": []string{"authorization_code", "refresh_token"}, "client_name": "rotated fixture",
	})
	require.NoError(t, err)
	return string(body)
}

func TestMCPOAuthBrokerDCRAuthenticatedUpdateRotatesCredentials(t *testing.T) {
	ts, _, capture := newMCPBrokerTest(t, "/mcp/")
	registration := registerManagedMCPBrokerClient(t, ts, "https://client.example/old-callback")
	managementURL, err := url.Parse(registration.RegistrationClientURI)
	require.NoError(t, err)
	newRedirect := "https://client.example/new-callback"
	response, _ := ts.Run(t, test.TestCase{
		Method: http.MethodPut, Path: managementURL.Path,
		Data: managedMCPBrokerUpdateBody(t, registration.ClientID, newRedirect),
		Headers: map[string]string{
			header.Authorization: "Bearer " + registration.RegistrationAccessToken,
			header.ContentType:   header.ApplicationJSON,
		}, Code: http.StatusOK,
	})
	var rotated mcpBrokerRegistration
	require.NoError(t, json.NewDecoder(response.Body).Decode(&rotated))
	require.Equal(t, registration.ClientID, rotated.ClientID)
	require.Equal(t, registration.RegistrationClientURI, rotated.RegistrationClientURI)
	require.NotEmpty(t, rotated.RegistrationAccessToken)
	require.NotEqual(t, registration.RegistrationAccessToken, rotated.RegistrationAccessToken)
	require.Equal(t, "no-store", response.Header.Get(header.CacheControl))

	ts.Run(t, test.TestCase{
		Method: http.MethodPut, Path: managementURL.Path,
		Data: managedMCPBrokerUpdateBody(t, registration.ClientID, newRedirect),
		Headers: map[string]string{
			header.Authorization: "Bearer " + registration.RegistrationAccessToken,
			header.ContentType:   header.ApplicationJSON,
		}, Code: http.StatusUnauthorized,
	})
	ts.Run(t, test.TestCase{
		Method: http.MethodDelete, Path: managementURL.Path,
		Headers: map[string]string{header.Authorization: "Bearer " + rotated.RegistrationAccessToken}, Code: http.StatusNoContent,
	})

	capture.mu.Lock()
	defer capture.mu.Unlock()
	require.Equal(t, 1, capture.registrationUpdates)
	require.Equal(t, "Bearer "+capture.registrationToken, capture.lastUpdateAuth)
	require.Equal(t, capture.registeredClientID, capture.updatedClientID)
	require.Equal(t, []string{ts.URL + "/__tyk-as/test/callback"}, capture.updatedRedirects)
	require.Equal(t, "Bearer upstream-management-secret-rotated", capture.lastDeleteAuth)
}

func TestMCPOAuthBrokerDCRUpdatePreservesMappingOnUpstreamFailure(t *testing.T) {
	ts, _, capture := newMCPBrokerTest(t, "/mcp/")
	registration := registerManagedMCPBrokerClient(t, ts, "https://client.example/old-callback")
	managementURL, err := url.Parse(registration.RegistrationClientURI)
	require.NoError(t, err)
	capture.mu.Lock()
	capture.updateStatus = http.StatusInternalServerError
	capture.mu.Unlock()
	ts.Run(t, test.TestCase{
		Method: http.MethodPut, Path: managementURL.Path,
		Data: managedMCPBrokerUpdateBody(t, registration.ClientID, "https://client.example/new-callback"),
		Headers: map[string]string{
			header.Authorization: "Bearer " + registration.RegistrationAccessToken,
			header.ContentType:   header.ApplicationJSON,
		}, Code: http.StatusBadGateway,
	})

	// The same downstream management credential still controls the restored
	// mapping, and the original upstream management bearer remains pinned.
	ts.Run(t, test.TestCase{
		Method: http.MethodDelete, Path: managementURL.Path,
		Headers: map[string]string{header.Authorization: "Bearer " + registration.RegistrationAccessToken}, Code: http.StatusNoContent,
	})
	capture.mu.Lock()
	defer capture.mu.Unlock()
	require.Equal(t, 1, capture.registrationUpdates)
	require.Equal(t, "Bearer "+capture.registrationToken, capture.lastDeleteAuth)
}

func TestMCPOAuthBrokerDCRUpdateRejectsInvalidManagementResponse(t *testing.T) {
	for _, testCase := range []struct {
		name     string
		response func(gatewayURL, upstreamURL string) string
	}{
		{name: "changed client identity", response: func(gatewayURL, upstreamURL string) string {
			return fmt.Sprintf(`{"client_id":"different-client","token_endpoint_auth_method":"none","redirect_uris":[%q],"registration_client_uri":%q,"registration_access_token":"rotated"}`,
				gatewayURL+"/__tyk-as/test/callback", upstreamURL+"/register/upstream-public-client")
		}},
		{name: "cross-authority management URI", response: func(gatewayURL, _ string) string {
			return fmt.Sprintf(`{"client_id":"upstream-public-client","token_endpoint_auth_method":"none","redirect_uris":[%q],"registration_client_uri":"https://attacker.example/client","registration_access_token":"rotated"}`,
				gatewayURL+"/__tyk-as/test/callback")
		}},
		{name: "invalid management bearer", response: func(gatewayURL, upstreamURL string) string {
			return fmt.Sprintf(`{"client_id":"upstream-public-client","token_endpoint_auth_method":"none","redirect_uris":[%q],"registration_client_uri":%q,"registration_access_token":" rotated"}`,
				gatewayURL+"/__tyk-as/test/callback", upstreamURL+"/register/upstream-public-client")
		}},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			ts, upstream, capture := newMCPBrokerTest(t, "/mcp/")
			registration := registerManagedMCPBrokerClient(t, ts, "https://client.example/old-callback")
			managementURL, err := url.Parse(registration.RegistrationClientURI)
			require.NoError(t, err)
			capture.mu.Lock()
			capture.updateResponse = testCase.response(ts.URL, upstream.URL)
			capture.mu.Unlock()
			response, _ := ts.Run(t, test.TestCase{
				Method: http.MethodPut, Path: managementURL.Path,
				Data: managedMCPBrokerUpdateBody(t, registration.ClientID, "https://client.example/new-callback"),
				Headers: map[string]string{
					header.Authorization: "Bearer " + registration.RegistrationAccessToken,
					header.ContentType:   header.ApplicationJSON,
				}, Code: http.StatusBadGateway,
			})
			responseBody, err := io.ReadAll(response.Body)
			require.NoError(t, err)
			require.NotContains(t, string(responseBody), "rotated")
			// A malformed 2xx response is an ambiguous provider success. The
			// broker fails closed instead of restoring potentially stale credentials.
			ts.Run(t, test.TestCase{
				Method: http.MethodDelete, Path: managementURL.Path,
				Headers: map[string]string{header.Authorization: "Bearer " + registration.RegistrationAccessToken}, Code: http.StatusUnauthorized,
			})
			capture.mu.Lock()
			require.Zero(t, capture.registrationDeletes)
			capture.mu.Unlock()
		})
	}
}

func TestMCPOAuthBrokerDCRUpdateReplacementFailureCleansUpAndFailsClosed(t *testing.T) {
	ts, _, capture := newMCPBrokerTest(t, "/mcp/")
	registration := registerManagedMCPBrokerClient(t, ts, "https://client.example/old-callback")
	broker := newMCPOAuthBroker(ts.Gw, ts.Gw.getApiSpec("test"))
	baseStore := broker.store
	broker.store = failingMCPOAuthClientReplaceStore{mcpOAuthBrokerStore: baseStore}
	request := httptest.NewRequest(http.MethodPut, registration.RegistrationClientURI,
		strings.NewReader(managedMCPBrokerUpdateBody(t, registration.ClientID, "https://client.example/new-callback")))
	request = mux.SetURLVars(request, map[string]string{"client_id": registration.ClientID})
	request.Header.Set(header.Authorization, "Bearer "+registration.RegistrationAccessToken)
	request.Header.Set(header.ContentType, header.ApplicationJSON)
	response := httptest.NewRecorder()
	broker.registrationUpdateHandler(response, request)
	require.Equal(t, http.StatusServiceUnavailable, response.Code)
	require.NotContains(t, response.Body.String(), "upstream-management-secret-rotated")

	_, mappingFound, err := baseStore.Get(context.Background(), broker.clientKey(registration.ClientID))
	require.NoError(t, err)
	require.False(t, mappingFound)
	_, claimFound, err := baseStore.Get(context.Background(), broker.clientClaimKey(registration.ClientID))
	require.NoError(t, err)
	require.False(t, claimFound)
	capture.mu.Lock()
	defer capture.mu.Unlock()
	require.Equal(t, 1, capture.registrationUpdates)
	require.Equal(t, 1, capture.registrationDeletes)
	require.Equal(t, "Bearer upstream-management-secret-rotated", capture.lastDeleteAuth)
}

func TestMCPOAuthBrokerDCRConcurrentUpdateCallsUpstreamOnce(t *testing.T) {
	ts, _, capture := newMCPBrokerTest(t, "/mcp/")
	registration := registerManagedMCPBrokerClient(t, ts, "https://client.example/old-callback")
	body := managedMCPBrokerUpdateBody(t, registration.ClientID, "https://client.example/new-callback")
	const attempts = 16
	statuses := make(chan int, attempts)
	var wg sync.WaitGroup
	for range attempts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			request, err := http.NewRequest(http.MethodPut, registration.RegistrationClientURI, strings.NewReader(body))
			if err != nil {
				statuses <- 0
				return
			}
			request.Header.Set(header.Authorization, "Bearer "+registration.RegistrationAccessToken)
			request.Header.Set(header.ContentType, header.ApplicationJSON)
			response, err := http.DefaultClient.Do(request)
			if err != nil {
				statuses <- 0
				return
			}
			_ = response.Body.Close()
			statuses <- response.StatusCode
		}()
	}
	wg.Wait()
	close(statuses)
	succeeded := 0
	unauthorized := 0
	for status := range statuses {
		switch status {
		case http.StatusOK:
			succeeded++
		case http.StatusUnauthorized:
			unauthorized++
		default:
			t.Fatalf("unexpected concurrent update status %d", status)
		}
	}
	require.Equal(t, 1, succeeded)
	require.Equal(t, attempts-1, unauthorized)
	capture.mu.Lock()
	defer capture.mu.Unlock()
	require.Equal(t, 1, capture.registrationUpdates)
}

func TestRedisMCPOAuthBrokerRegistrationLimitIsAtomicAndExpires(t *testing.T) {
	ts, _, _ := newMCPBrokerTest(t, "/mcp/")
	broker := newMCPOAuthBroker(ts.Gw, ts.Gw.getApiSpec("test"))
	stores := []mcpOAuthBrokerStore{newRedisMCPOAuthBrokerStore(ts.Gw), newRedisMCPOAuthBrokerStore(ts.Gw)}
	suffix, err := randomMCPOAuthValue()
	require.NoError(t, err)
	indexKey := mcpOAuthBrokerKey("client-limit-test", broker.spec.OrgID, broker.spec.APIID, suffix)
	const limit = int64(5)
	const attempts = 24
	ttl := 500 * time.Millisecond
	var successes atomic.Int64
	var unexpected atomic.Int64
	var wg sync.WaitGroup
	for index := 0; index < attempts; index++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			clientKey := mcpOAuthBrokerKey("client-limit-record", broker.spec.OrgID, broker.spec.APIID, suffix, fmt.Sprint(index))
			err := stores[index%len(stores)].RegisterClient(context.Background(), indexKey, clientKey, clientKey,
				[]byte("sealed-placeholder"), ttl, limit)
			switch {
			case err == nil:
				successes.Add(1)
			case errors.Is(err, errMCPOAuthBrokerClientLimit):
			default:
				unexpected.Add(1)
			}
		}(index)
	}
	wg.Wait()
	require.Equal(t, limit, successes.Load())
	require.Zero(t, unexpected.Load())

	require.Eventually(t, func() bool {
		clientKey := mcpOAuthBrokerKey("client-limit-record", broker.spec.OrgID, broker.spec.APIID, suffix, "after-expiry")
		return stores[0].RegisterClient(context.Background(), indexKey, clientKey, clientKey,
			[]byte("sealed-placeholder"), ttl, limit) == nil
	}, 3*time.Second, 50*time.Millisecond)
}

func TestMCPOAuthBrokerDCRAndAuthorizeFoundation(t *testing.T) {
	ts, _, capture := newMCPBrokerTest(t, "/mcp/")
	redirectURI := "https://client.example/callback?kept=yes"
	clientID := registerMCPBrokerClient(t, ts, redirectURI)

	capture.mu.Lock()
	require.Equal(t, []string{ts.URL + "/__tyk-as/test/callback"}, capture.registeredRedirects)
	require.Len(t, capture.registrationHeaders, 1)
	require.Empty(t, capture.registrationHeaders[0].Get("Authorization"))
	require.Empty(t, capture.registrationHeaders[0].Get("MCP-Protocol-Version"))
	capture.mu.Unlock()

	challenge := strings.Repeat("a", 43)
	query := url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redirectURI},
		"state": {"downstream-state"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"resource": {ts.URL + "/mcp/"}, "scope": {"mcp"},
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Get(ts.URL + "/__tyk-as/test/authorize?" + query.Encode())
	require.NoError(t, err)
	_ = response.Body.Close()
	require.Equal(t, http.StatusFound, response.StatusCode)
	location, err := response.Location()
	require.NoError(t, err)
	require.Equal(t, "upstream-public-client", location.Query().Get("client_id"))
	require.Equal(t, ts.URL+"/__tyk-as/test/callback", location.Query().Get("redirect_uri"))
	require.Equal(t, "mcp", location.Query().Get("scope"))
	require.NotEqual(t, "downstream-state", location.Query().Get("state"))
	require.Equal(t, "S256", location.Query().Get("code_challenge_method"))
	require.NotEqual(t, challenge, location.Query().Get("code_challenge"))

	store := newRedisMCPOAuthBrokerStore(ts.Gw)
	stateRaw, found, err := store.Get(context.Background(), mcpOAuthBrokerKey("state", "default", "test", location.Query().Get("state")))
	require.NoError(t, err)
	require.True(t, found)
	require.NotContains(t, string(stateRaw), "downstream-state")
	require.NotContains(t, string(stateRaw), challenge)
	var state mcpOAuthAuthorizationState
	broker := newMCPOAuthBroker(ts.Gw, ts.Gw.getApiSpec("test"))
	require.NoError(t, broker.openRecord(mcpOAuthBrokerKey("state", "default", "test", location.Query().Get("state")), stateRaw, &state))
	require.Equal(t, "downstream-state", state.OriginalState)
	require.Equal(t, challenge, state.DownstreamChallenge)
	require.Len(t, state.UpstreamVerifier, 43)
}

func TestMCPOAuthBrokerDCRAndAuthorizeRejectAmbiguity(t *testing.T) {
	ts, _, capture := newMCPBrokerTest(t, "/mcp/")
	for _, body := range []string{
		`{"redirect_uris":["https://client.example/cb"],"Redirect_URIs":["https://attacker.example/cb"],"token_endpoint_auth_method":"none"}`,
		`{"redirect_uris":["https://client.example/cb?code=attacker"],"token_endpoint_auth_method":"none"}`,
		`{"redirect_uris":["http://client.example/cb"],"token_endpoint_auth_method":"none"}`,
		`{"redirect_uris":["https://client.example/cb"],"token_endpoint_auth_method":"client_secret_basic"}`,
		`{"redirect_uris":["https://client.example/cb"],"token_endpoint_auth_method":"none","response_types":["token"]}`,
		`{"redirect_uris":["https://client.example/cb"],"token_endpoint_auth_method":"none","grant_types":["implicit"]}`,
	} {
		response, _ := ts.Run(t, test.TestCase{
			Method: http.MethodPost, Path: "/__tyk-as/test/register", Data: body,
			Headers: map[string]string{"Content-Type": "application/json"}, Code: http.StatusBadRequest,
		})
		_ = response.Body.Close()
	}
	capture.mu.Lock()
	require.Zero(t, capture.registrationRequests)
	capture.mu.Unlock()

	clientID := registerMCPBrokerClient(t, ts, "https://client.example/cb")
	base := url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {"https://client.example/cb"},
		"state": {"state"}, "code_challenge": {strings.Repeat("a", 43)}, "code_challenge_method": {"S256"},
		"resource": {ts.URL + "/mcp/"}, "scope": {"mcp"},
	}
	for name, mutate := range map[string]func(url.Values){
		"duplicate state":   func(values url.Values) { values["state"] = []string{"one", "two"} },
		"wrong resource":    func(values url.Values) { values.Set("resource", "https://attacker.example/mcp") },
		"unknown client":    func(values url.Values) { values.Set("client_id", "unknown") },
		"unsupported scope": func(values url.Values) { values.Set("scope", "admin") },
		"foreign callback":  func(values url.Values) { values.Set("redirect_uri", "https://attacker.example/cb") },
	} {
		t.Run(name, func(t *testing.T) {
			values := cloneURLValues(base)
			mutate(values)
			response, _ := ts.Run(t, test.TestCase{Method: http.MethodGet, Path: "/__tyk-as/test/authorize?" + values.Encode(), Code: http.StatusBadRequest})
			_ = response.Body.Close()
		})
	}
}

func cloneURLValues(source url.Values) url.Values {
	result := make(url.Values, len(source))
	for key, values := range source {
		result[key] = append([]string(nil), values...)
	}
	return result
}

func TestRedisMCPOAuthBrokerStoreAtomicConsume(t *testing.T) {
	ts := StartTest(nil)
	t.Cleanup(ts.Close)
	storeA := newRedisMCPOAuthBrokerStore(ts.Gw)
	storeB := newRedisMCPOAuthBrokerStore(ts.Gw)
	key, err := randomMCPOAuthValue()
	require.NoError(t, err)
	require.NoError(t, storeA.Put(context.Background(), key, []byte("secret-state"), time.Minute))
	value, found, err := storeB.Get(context.Background(), key)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, []byte("secret-state"), value)

	var winners atomic.Int64
	var wait sync.WaitGroup
	errorsFound := make(chan error, 16)
	for index := 0; index < 16; index++ {
		wait.Add(1)
		go func(store mcpOAuthBrokerStore) {
			defer wait.Done()
			value, found, err := store.Consume(context.Background(), key)
			if err != nil {
				errorsFound <- err
				return
			}
			if found {
				if string(value) != "secret-state" {
					errorsFound <- fmt.Errorf("unexpected consumed value %q", value)
					return
				}
				winners.Add(1)
			}
		}(map[bool]mcpOAuthBrokerStore{true: storeA, false: storeB}[index%2 == 0])
	}
	wait.Wait()
	close(errorsFound)
	for err := range errorsFound {
		require.NoError(t, err)
	}
	require.EqualValues(t, 1, winners.Load())
}

func TestRedisMCPOAuthBrokerStoreAtomicIssue(t *testing.T) {
	ts := StartTest(nil)
	t.Cleanup(ts.Close)
	store := newRedisMCPOAuthBrokerStore(ts.Gw)
	newRecords := func(suffix string) []mcpOAuthBrokerIssueRecord {
		return []mcpOAuthBrokerIssueRecord{
			{key: "access:" + suffix, value: []byte("access"), ttl: time.Minute},
			{key: "refresh-family:" + suffix, value: []byte("family"), ttl: time.Minute},
			{key: "refresh:" + suffix, value: []byte("refresh"), ttl: time.Minute},
		}
	}
	assertMissing := func(t *testing.T, records []mcpOAuthBrokerIssueRecord) {
		t.Helper()
		for _, record := range records {
			_, found, err := store.Get(context.Background(), record.key)
			require.NoError(t, err)
			require.False(t, found)
		}
	}

	t.Run("revoked has no partial writes", func(t *testing.T) {
		suffix, err := randomMCPOAuthValue()
		require.NoError(t, err)
		revokedKey := "revoked-family:" + suffix
		records := newRecords(suffix)
		require.NoError(t, store.Put(context.Background(), revokedKey, []byte("revoked"), time.Minute))
		require.ErrorIs(t, store.Issue(context.Background(), revokedKey, records), errMCPOAuthBrokerFamilyRevoked)
		assertMissing(t, records)
	})

	t.Run("collision has no partial writes", func(t *testing.T) {
		suffix, err := randomMCPOAuthValue()
		require.NoError(t, err)
		records := newRecords(suffix)
		require.NoError(t, store.Put(context.Background(), records[1].key, []byte("existing"), time.Minute))
		require.ErrorIs(t, store.Issue(context.Background(), "revoked-family:"+suffix, records), errMCPOAuthBrokerStoreCollision)
		for index, record := range records {
			value, found, err := store.Get(context.Background(), record.key)
			require.NoError(t, err)
			if index == 1 {
				require.True(t, found)
				require.Equal(t, []byte("existing"), value)
			} else {
				require.False(t, found)
			}
		}
	})

	t.Run("concurrent revoke or issue leaves a revoked family", func(t *testing.T) {
		for range 16 {
			suffix, err := randomMCPOAuthValue()
			require.NoError(t, err)
			revokedKey := "revoked-family:" + suffix
			records := newRecords(suffix)
			start := make(chan struct{})
			results := make(chan error, 2)
			go func() { <-start; results <- store.Issue(context.Background(), revokedKey, records) }()
			go func() {
				<-start
				results <- store.Put(context.Background(), revokedKey, []byte("revoked"), time.Minute)
			}()
			close(start)
			first, second := <-results, <-results
			require.True(t, first == nil || errors.Is(first, errMCPOAuthBrokerFamilyRevoked))
			require.True(t, second == nil || errors.Is(second, errMCPOAuthBrokerFamilyRevoked))
			_, found, err := store.Get(context.Background(), revokedKey)
			require.NoError(t, err)
			require.True(t, found)
		}
	})
}

func TestRedisMCPOAuthBrokerStoreRefreshTransitions(t *testing.T) {
	ts := StartTest(nil)
	t.Cleanup(ts.Close)
	store := newRedisMCPOAuthBrokerStore(ts.Gw)
	ctx := context.Background()
	newAttempt := func(suffix, nonce string) mcpOAuthBrokerRefreshAttempt {
		replacements := []string{"access:" + suffix, "refresh-family:new:" + suffix, "refresh:new:" + suffix}
		return mcpOAuthBrokerRefreshAttempt{
			refreshKey: "refresh:old:" + suffix, revokedKey: "revoked:" + suffix,
			leaseKey: "lease:" + suffix, expected: []byte("sealed:" + suffix), nonce: nonce,
			replacementKeys: replacements,
			reservationKeys: []string{"reservation:access:" + suffix, "reservation:family:" + suffix, "reservation:refresh:" + suffix},
		}
	}

	t.Run("abort preserves the source and releases only the owner", func(t *testing.T) {
		attempt := newAttempt("abort", "owner")
		require.NoError(t, store.Put(ctx, attempt.refreshKey, attempt.expected, time.Minute))
		require.NoError(t, store.BeginRefresh(ctx, attempt, mcpOAuthBrokerRefreshLeaseTTL))
		value, found, err := store.Get(ctx, attempt.refreshKey)
		require.NoError(t, err)
		require.True(t, found)
		require.Equal(t, attempt.expected, value)

		competitor := attempt
		competitor.nonce = "competitor"
		require.ErrorIs(t, store.BeginRefresh(ctx, competitor, mcpOAuthBrokerRefreshLeaseTTL), errMCPOAuthBrokerRefreshBusy)
		require.ErrorIs(t, store.AbortRefresh(ctx, competitor), errMCPOAuthBrokerRefreshLease)
		require.NoError(t, store.AbortRefresh(ctx, attempt))
		require.NoError(t, store.BeginRefresh(ctx, competitor, mcpOAuthBrokerRefreshLeaseTTL), "the original grant must be retryable after abort")
		require.NoError(t, store.AbortRefresh(ctx, competitor))
	})

	t.Run("commit consumes the source and publishes every replacement", func(t *testing.T) {
		attempt := newAttempt("commit", "owner")
		require.NoError(t, store.Put(ctx, attempt.refreshKey, attempt.expected, time.Minute))
		require.NoError(t, store.BeginRefresh(ctx, attempt, mcpOAuthBrokerRefreshLeaseTTL))
		records := make([]mcpOAuthBrokerIssueRecord, len(attempt.replacementKeys))
		for index, key := range attempt.replacementKeys {
			records[index] = mcpOAuthBrokerIssueRecord{key: key, value: []byte(fmt.Sprintf("replacement:%d", index)), ttl: time.Minute}
		}
		require.NoError(t, store.CommitRefresh(ctx, attempt, records))
		_, found, err := store.Get(ctx, attempt.refreshKey)
		require.NoError(t, err)
		require.False(t, found)
		for index, record := range records {
			value, found, err := store.Get(ctx, record.key)
			require.NoError(t, err)
			require.True(t, found)
			require.Equal(t, []byte(fmt.Sprintf("replacement:%d", index)), value)
			_, reserved, err := store.Get(ctx, attempt.reservationKeys[index])
			require.NoError(t, err)
			require.False(t, reserved)
		}
		require.ErrorIs(t, store.AbortRefresh(ctx, attempt), errMCPOAuthBrokerRefreshLease)
	})

	t.Run("terminal revocation clears the owned attempt without publishing", func(t *testing.T) {
		attempt := newAttempt("revoke", "owner")
		require.NoError(t, store.Put(ctx, attempt.refreshKey, attempt.expected, time.Minute))
		require.NoError(t, store.BeginRefresh(ctx, attempt, mcpOAuthBrokerRefreshLeaseTTL))
		revocation := mcpOAuthBrokerIssueRecord{key: attempt.revokedKey, value: []byte("sealed-revocation"), ttl: time.Minute}
		require.NoError(t, store.RevokeRefreshFamily(ctx, &attempt, revocation))
		_, found, err := store.Get(ctx, attempt.refreshKey)
		require.NoError(t, err)
		require.False(t, found)
		value, found, err := store.Get(ctx, attempt.revokedKey)
		require.NoError(t, err)
		require.True(t, found)
		require.Equal(t, revocation.value, value)
		for index := range attempt.replacementKeys {
			_, found, err := store.Get(ctx, attempt.replacementKeys[index])
			require.NoError(t, err)
			require.False(t, found)
			_, found, err = store.Get(ctx, attempt.reservationKeys[index])
			require.NoError(t, err)
			require.False(t, found)
		}
		require.ErrorIs(t, store.BeginRefresh(ctx, attempt, mcpOAuthBrokerRefreshLeaseTTL), errMCPOAuthBrokerFamilyRevoked)
		require.NoError(t, store.RevokeRefreshFamily(ctx, nil, revocation), "terminal replay revocation must be idempotent")
	})
}

func TestMCPOAuthBrokerKeysShareOnlyTheirHashedAPISlot(t *testing.T) {
	access := mcpOAuthBrokerKey("access", "org-secret", "api-secret", "access-secret")
	revoked := mcpOAuthBrokerKey("revoked-family", "org-secret", "api-secret", "family-secret")
	lease := mcpOAuthBrokerKey("refresh-lease", "org-secret", "api-secret", "refresh-secret")
	reservation := mcpOAuthBrokerKey("refresh-reservation", "org-secret", "api-secret", access)
	foreign := mcpOAuthBrokerKey("access", "other-org", "api-secret", "access-secret")
	require.Equal(t, access[:strings.IndexByte(access, '}')+1], revoked[:strings.IndexByte(revoked, '}')+1])
	require.Equal(t, access[:strings.IndexByte(access, '}')+1], lease[:strings.IndexByte(lease, '}')+1])
	require.Equal(t, access[:strings.IndexByte(access, '}')+1], reservation[:strings.IndexByte(reservation, '}')+1])
	require.NotEqual(t, access[:strings.IndexByte(access, '}')+1], foreign[:strings.IndexByte(foreign, '}')+1])
	for _, secret := range []string{"org-secret", "api-secret", "access-secret", "family-secret", "refresh-secret"} {
		require.NotContains(t, access+revoked+lease+reservation+foreign, secret)
	}
}

func TestTrustedMCPOAuthEndpoint(t *testing.T) {
	for _, test := range []struct {
		name, issuer, endpoint string
		trustedOrigins         []string
		allowLoopback, want    bool
	}{
		{name: "same HTTPS authority", issuer: "https://as.example/tenant", endpoint: "https://as.example/token", want: true},
		{name: "cross authority", issuer: "https://as.example", endpoint: "https://attacker.example/token"},
		{name: "explicit cross authority", issuer: "https://as.example", endpoint: "https://tokens.example/token", trustedOrigins: []string{"https://tokens.example"}, want: true},
		{name: "trusted origin is exact", issuer: "https://as.example", endpoint: "https://tokens.example.evil/token", trustedOrigins: []string{"https://tokens.example"}},
		{name: "userinfo", issuer: "https://as.example", endpoint: "https://user@as.example/token"},
		{name: "query", issuer: "https://as.example", endpoint: "https://as.example/token?next=attacker"},
		{name: "loopback explicit", issuer: "http://127.0.0.1:8080", endpoint: "http://127.0.0.1:8080/token", allowLoopback: true, want: true},
		{name: "loopback disabled", issuer: "http://127.0.0.1:8080", endpoint: "http://127.0.0.1:8080/token"},
	} {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t, test.want, trustedMCPOAuthEndpoint(test.issuer, test.endpoint, test.allowLoopback, test.trustedOrigins...))
		})
	}
}

func TestMCPOAuthBrokerValidPublicRequestPreparesTrustedProxies(t *testing.T) {
	spec := &APISpec{
		APIDefinition: &apidef.APIDefinition{MCP: &apidef.MCPConfig{OAuthBroker: &apidef.MCPOAuthBrokerConfig{
			Enabled: true, PublicOrigin: "https://gateway.example",
		}}},
		GlobalConfig: config.Config{HttpServerOptions: config.HttpServerOptionsConfig{
			TrustedProxyCIDRs: []string{"10.0.0.0/8"},
		}},
	}
	broker := &mcpOAuthBroker{spec: spec, config: spec.MCP.OAuthBroker}
	request := httptest.NewRequest(http.MethodGet, "http://internal.example/__tyk-as/api/token", nil)
	request.RemoteAddr = "10.1.2.3:4321"
	request.Header.Set("Forwarded", `for=192.0.2.10;proto=https;host=gateway.example`)
	require.True(t, broker.validPublicRequest(request), "the broker must initialize trusted proxies on its first root-route request")
}

func TestMCPOAuthBrokerRejectsAuthorizationGrantWithoutRefresh(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"upstream-access","token_type":"Bearer","expires_in":3600,"scope":"mcp"}`)
	}))
	defer server.Close()
	brokerConfig := &apidef.MCPOAuthBrokerConfig{PublicOrigin: server.URL, AllowInsecureLoopback: true}
	broker := &mcpOAuthBroker{spec: &APISpec{APIDefinition: &apidef.APIDefinition{APIID: "api"}}, config: brokerConfig, client: server.Client()}
	_, err := broker.exchangeUpstreamCode(context.Background(), mcpOAuthAuthorizationState{
		UpstreamIssuer: server.URL, UpstreamToken: server.URL, UpstreamClientID: "client",
		UpstreamVerifier: strings.Repeat("a", 43), UpstreamResource: server.URL + "/mcp", Scope: "mcp",
	}, "code")
	require.ErrorContains(t, err, "does not support refresh")
}

func TestExactMCPOAuthJSONContentType(t *testing.T) {
	for _, testCase := range []struct {
		name    string
		header  http.Header
		matches bool
	}{
		{name: "JSON", header: http.Header{"Content-Type": {"application/json"}}, matches: true},
		{name: "parameterized JSON", header: http.Header{"Content-Type": {"application/json; charset=utf-8"}}, matches: true},
		{name: "duplicate values", header: http.Header{"Content-Type": {"application/json", "application/json"}}},
		{name: "case variant duplicate", header: http.Header{"Content-Type": {"application/json"}, "content-type": {"application/json"}}},
		{name: "comma list", header: http.Header{"Content-Type": {"application/json, text/plain"}}},
		{name: "lookalike", header: http.Header{"Content-Type": {"application/jsonp"}}},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			require.Equal(t, testCase.matches, exactMCPOAuthJSONContentType(testCase.header))
		})
	}
}

func TestFetchUpstreamASMetadataStrictBoundsAndIssuer(t *testing.T) {
	var header http.Header
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header = r.Header.Clone()
		_, _ = io.WriteString(w, strings.Repeat("x", maxUpstreamASMetadataBytes+1))
	}))
	_, err := fetchUpstreamASMetadata(context.Background(), server.URL)
	server.Close()
	require.ErrorContains(t, err, "exceeds")
	require.Empty(t, header.Get("MCP-Protocol-Version"))
	require.Equal(t, "application/json", header.Get("Accept"))

	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"issuer":"https://wrong.example"}`)
	}))
	defer server.Close()
	_, err = fetchUpstreamASMetadata(context.Background(), server.URL)
	require.ErrorContains(t, err, "does not exactly match")
}

type mcpBrokerTokens struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	Scope        string `json:"scope"`
	ExpiresIn    int64  `json:"expires_in"`
}

type mcpOAuthRoundTripFunc func(*http.Request) (*http.Response, error)

func (f mcpOAuthRoundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func runMCPBrokerAuthorization(t *testing.T, ts *Test, redirectURI, clientState string) (string, string, string) {
	t.Helper()
	clientID := registerMCPBrokerClient(t, ts, redirectURI)
	verifier := strings.Repeat("v", 43)
	query := url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redirectURI},
		"state": {clientState}, "code_challenge": {mcpOAuthPKCEChallenge(verifier)}, "code_challenge_method": {"S256"},
		"resource": {ts.URL + "/mcp/"}, "scope": {"mcp"},
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	authorize, err := client.Get(ts.URL + "/__tyk-as/test/authorize?" + query.Encode())
	require.NoError(t, err)
	_ = authorize.Body.Close()
	require.Equal(t, http.StatusFound, authorize.StatusCode)
	upstreamAuthorize, err := authorize.Location()
	require.NoError(t, err)
	upstreamResponse, err := client.Get(upstreamAuthorize.String())
	require.NoError(t, err)
	_ = upstreamResponse.Body.Close()
	require.Equal(t, http.StatusFound, upstreamResponse.StatusCode)
	callback, err := upstreamResponse.Location()
	require.NoError(t, err)
	callbackResponse, err := client.Get(callback.String())
	require.NoError(t, err)
	_ = callbackResponse.Body.Close()
	require.Equal(t, http.StatusFound, callbackResponse.StatusCode)
	downstream, err := callbackResponse.Location()
	require.NoError(t, err)
	require.Equal(t, redirectURI, downstream.Scheme+"://"+downstream.Host+downstream.Path)
	require.Equal(t, clientState, downstream.Query().Get("state"))
	require.Equal(t, ts.URL+"/__tyk-as/test", downstream.Query().Get("iss"))
	require.NotEmpty(t, downstream.Query().Get("code"))
	return clientID, verifier, downstream.Query().Get("code")
}

func exchangeMCPBrokerToken(t *testing.T, ts *Test, form url.Values, wantStatus int) mcpBrokerTokens {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, ts.URL+"/__tyk-as/test/token", strings.NewReader(form.Encode()))
	require.NoError(t, err)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := http.DefaultClient.Do(request)
	require.NoError(t, err)
	defer response.Body.Close()
	require.Equal(t, wantStatus, response.StatusCode)
	require.Equal(t, "no-store", response.Header.Get("Cache-Control"))
	require.Equal(t, "no-cache", response.Header.Get("Pragma"))
	var tokens mcpBrokerTokens
	if wantStatus == http.StatusOK {
		require.NoError(t, json.NewDecoder(response.Body).Decode(&tokens))
	}
	return tokens
}

func requireMCPBrokerAccessStatus(t *testing.T, ts *Test, accessToken string, wantStatus int) {
	t.Helper()
	spec := ts.Gw.getApiSpec("test")
	middleware := &MCPOAuthBrokerTokenMiddleware{BaseMiddleware: &BaseMiddleware{Gw: ts.Gw, Spec: spec}}
	request := httptest.NewRequest(http.MethodPost, "/mcp/", nil)
	request.Header.Set("Authorization", "Bearer "+accessToken)
	err, status := middleware.ProcessRequest(httptest.NewRecorder(), request, nil)
	require.Equal(t, wantStatus, status)
	if wantStatus == http.StatusOK {
		require.NoError(t, err)
	} else {
		require.Error(t, err)
	}
}

func issueMCPBrokerTestTokens(t *testing.T, ts *Test, state string) (string, mcpBrokerTokens) {
	t.Helper()
	redirectURI := "https://client.example/callback"
	clientID, verifier, code := runMCPBrokerAuthorization(t, ts, redirectURI, state)
	tokens := exchangeMCPBrokerToken(t, ts, url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "client_id": {clientID},
		"redirect_uri": {redirectURI}, "code_verifier": {verifier}, "resource": {ts.URL + "/mcp/"},
	}, http.StatusOK)
	return clientID, tokens
}

func refreshMCPBrokerForm(ts *Test, clientID, refreshToken string) url.Values {
	return url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {refreshToken},
		"client_id": {clientID}, "resource": {ts.URL + "/mcp/"},
	}
}

func TestMCPOAuthRefreshBindingFailuresPreserveGrantAndAccess(t *testing.T) {
	ts, _, capture := newMCPBrokerTest(t, "/mcp/")
	clientID, tokens := issueMCPBrokerTestTokens(t, ts, "binding-state")
	capture.mu.Lock()
	requestsBefore := capture.tokenRequests
	capture.mu.Unlock()

	wrongClient := refreshMCPBrokerForm(ts, "wrong-client", tokens.RefreshToken)
	exchangeMCPBrokerToken(t, ts, wrongClient, http.StatusBadRequest)
	wrongResource := refreshMCPBrokerForm(ts, clientID, tokens.RefreshToken)
	wrongResource.Set("resource", ts.URL+"/other-resource")
	exchangeMCPBrokerToken(t, ts, wrongResource, http.StatusBadRequest)
	capture.mu.Lock()
	require.Equal(t, requestsBefore, capture.tokenRequests, "binding failures must not reach the provider")
	capture.mu.Unlock()
	requireMCPBrokerAccessStatus(t, ts, tokens.AccessToken, http.StatusOK)

	rotated := exchangeMCPBrokerToken(t, ts, refreshMCPBrokerForm(ts, clientID, tokens.RefreshToken), http.StatusOK)
	require.NotEmpty(t, rotated.AccessToken, "the original refresh grant must remain usable")
}

func TestMCPOAuthRecoverableProviderFailuresPreserveGrantAndAccess(t *testing.T) {
	for _, testCase := range []struct {
		name, body string
		status     int
	}{
		{name: "rate limited", status: http.StatusTooManyRequests, body: `{"error":"temporarily_unavailable"}`},
		{name: "server failure", status: http.StatusInternalServerError, body: `{"error":"server_error"}`},
		{name: "malformed success", status: http.StatusOK, body: `{"access_token":"incomplete"}`},
		{name: "malformed OAuth error", status: http.StatusBadRequest, body: `{"error":"invalid_grant"`},
		{name: "non-terminal OAuth error", status: http.StatusBadRequest, body: `{"error":"invalid_client"}`},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			ts, _, capture := newMCPBrokerTest(t, "/mcp/")
			clientID, tokens := issueMCPBrokerTestTokens(t, ts, "recoverable-"+testCase.name)
			capture.mu.Lock()
			capture.refreshStatus = testCase.status
			capture.refreshResponse = testCase.body
			capture.mu.Unlock()

			exchangeMCPBrokerToken(t, ts, refreshMCPBrokerForm(ts, clientID, tokens.RefreshToken), http.StatusBadGateway)
			requireMCPBrokerAccessStatus(t, ts, tokens.AccessToken, http.StatusOK)
			broker := newMCPOAuthBroker(ts.Gw, ts.Gw.getApiSpec("test"))
			_, found, err := broker.store.Get(context.Background(), broker.refreshKey(tokens.RefreshToken))
			require.NoError(t, err)
			require.True(t, found, "recoverable provider failures must preserve the source grant")

			capture.mu.Lock()
			capture.refreshStatus = 0
			capture.refreshResponse = ""
			capture.mu.Unlock()
			rotated := exchangeMCPBrokerToken(t, ts, refreshMCPBrokerForm(ts, clientID, tokens.RefreshToken), http.StatusOK)
			require.NotEmpty(t, rotated.RefreshToken)
		})
	}
}

func TestMCPOAuthRefreshTransportAndCancellationPreserveGrant(t *testing.T) {
	for _, testCase := range []struct {
		name      string
		configure func(*mcpOAuthBroker, *mcpOAuthBrokerUpstreamCapture)
		context   func() (context.Context, context.CancelFunc)
	}{
		{
			name: "transport error",
			configure: func(broker *mcpOAuthBroker, _ *mcpOAuthBrokerUpstreamCapture) {
				broker.client = &http.Client{Transport: mcpOAuthRoundTripFunc(func(*http.Request) (*http.Response, error) {
					return nil, errors.New("injected transport failure")
				})}
			},
			context: func() (context.Context, context.CancelFunc) { return context.WithCancel(context.Background()) },
		},
		{
			name: "request timeout",
			configure: func(_ *mcpOAuthBroker, capture *mcpOAuthBrokerUpstreamCapture) {
				capture.mu.Lock()
				capture.refreshDelay = 200 * time.Millisecond
				capture.mu.Unlock()
			},
			context: func() (context.Context, context.CancelFunc) {
				return context.WithTimeout(context.Background(), 20*time.Millisecond)
			},
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			ts, _, capture := newMCPBrokerTest(t, "/mcp/")
			clientID, tokens := issueMCPBrokerTestTokens(t, ts, "transport-"+testCase.name)
			broker := newMCPOAuthBroker(ts.Gw, ts.Gw.getApiSpec("test"))
			testCase.configure(broker, capture)
			ctx, cancel := testCase.context()
			defer cancel()
			request := httptest.NewRequest(http.MethodPost, "/token", nil).WithContext(ctx)
			response := httptest.NewRecorder()
			broker.refreshToken(response, request, refreshMCPBrokerForm(ts, clientID, tokens.RefreshToken))
			require.Equal(t, http.StatusBadGateway, response.Code)
			_, found, err := broker.store.Get(context.Background(), broker.refreshKey(tokens.RefreshToken))
			require.NoError(t, err)
			require.True(t, found)
			requireMCPBrokerAccessStatus(t, ts, tokens.AccessToken, http.StatusOK)

			capture.mu.Lock()
			capture.refreshDelay = 0
			capture.mu.Unlock()
			rotated := exchangeMCPBrokerToken(t, ts, refreshMCPBrokerForm(ts, clientID, tokens.RefreshToken), http.StatusOK)
			require.NotEmpty(t, rotated.RefreshToken)
		})
	}
}

func TestMCPOAuthAuthenticatedInvalidGrantRevokesOnlyMappedFamily(t *testing.T) {
	ts, _, _ := newMCPBrokerTest(t, "/mcp/")
	firstClient, first := issueMCPBrokerTestTokens(t, ts, "terminal-first")
	secondClient, second := issueMCPBrokerTestTokens(t, ts, "terminal-second")
	requireMCPBrokerAccessStatus(t, ts, first.AccessToken, http.StatusOK)
	requireMCPBrokerAccessStatus(t, ts, second.AccessToken, http.StatusOK)

	// The second authorization rotates the deterministic provider fixture, so
	// the first family's upstream refresh grant now receives invalid_grant.
	exchangeMCPBrokerToken(t, ts, refreshMCPBrokerForm(ts, firstClient, first.RefreshToken), http.StatusBadRequest)
	requireMCPBrokerAccessStatus(t, ts, first.AccessToken, http.StatusUnauthorized)
	requireMCPBrokerAccessStatus(t, ts, second.AccessToken, http.StatusOK)
	rotated := exchangeMCPBrokerToken(t, ts, refreshMCPBrokerForm(ts, secondClient, second.RefreshToken), http.StatusOK)
	require.NotEmpty(t, rotated.AccessToken)
}

func TestMCPOAuthBrokerCallbackTokenRuntimeAndRefresh(t *testing.T) {
	ts, _, capture := newMCPBrokerTest(t, "/mcp/")
	hook := log.GetTestHook(t)
	redirectURI := "https://client.example/callback"
	clientID, verifier, code := runMCPBrokerAuthorization(t, ts, redirectURI, "client-state")
	tokens := exchangeMCPBrokerToken(t, ts, url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "client_id": {clientID},
		"redirect_uri": {redirectURI}, "code_verifier": {verifier}, "resource": {ts.URL + "/mcp/"},
	}, http.StatusOK)
	require.Equal(t, "Bearer", tokens.TokenType)
	require.Equal(t, "mcp", tokens.Scope)
	require.NotEmpty(t, tokens.AccessToken)
	require.NotEmpty(t, tokens.RefreshToken)
	require.Positive(t, tokens.ExpiresIn)
	require.NotContains(t, tokens.AccessToken, "upstream")
	require.NotContains(t, tokens.RefreshToken, "upstream")

	spec := ts.Gw.getApiSpec("test")
	middleware := &MCPOAuthBrokerTokenMiddleware{BaseMiddleware: &BaseMiddleware{Gw: ts.Gw, Spec: spec}}
	inbound := httptest.NewRequest(http.MethodPost, "/mcp/", nil)
	inbound.Header.Set("Authorization", "Bearer "+tokens.AccessToken)
	err, status := middleware.ProcessRequest(httptest.NewRecorder(), inbound, nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, "Bearer "+tokens.AccessToken, inbound.Header.Get("Authorization"), "inbound analytics value must remain the downstream token")
	outbound := inbound.Clone(inbound.Context())
	outbound.URL, err = url.Parse(spec.MCP.OAuthBroker.UpstreamResource)
	require.NoError(t, err)
	(&ReverseProxy{TykAPISpec: spec, Gw: ts.Gw}).addAuthInfo(outbound, inbound)
	capture.mu.Lock()
	expectedUpstream := fmt.Sprintf("Bearer upstream-access-%d", capture.tokenRequests)
	capture.mu.Unlock()
	require.Equal(t, expectedUpstream, outbound.Header.Get("Authorization"))
	require.NotContains(t, outbound.Header.Get("Authorization"), tokens.AccessToken)

	spec.EnableDetailedRecording = true
	analyticsRecord := captureAnalytics(ts)
	runtimeResponse, _ := ts.Run(t, test.TestCase{
		Method: http.MethodPost, Path: "/mcp/", Code: http.StatusOK,
		Data: `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","clientInfo":{"name":"broker-test","version":"1"},"capabilities":{}}}`,
		Headers: map[string]string{
			"Authorization": "Bearer " + tokens.AccessToken,
			"Content-Type":  "application/json",
			"Accept":        "application/json, text/event-stream",
		},
	})
	runtimeBody, err := io.ReadAll(runtimeResponse.Body)
	require.NoError(t, err)
	_ = runtimeResponse.Body.Close()
	require.NotContains(t, string(runtimeBody), "upstream-access")
	capture.mu.Lock()
	require.Equal(t, expectedUpstream, capture.lastRuntimeAuth, "final runtime target %s", capture.lastRuntimePath)
	require.Equal(t, 1, capture.runtimeRequests)
	capture.mu.Unlock()
	record := analyticsRecord.Load()
	require.NotNil(t, record)
	require.Equal(t, "test", record.APIID)
	require.Equal(t, "default", record.OrgID)
	require.Equal(t, http.StatusOK, record.ResponseCode)
	rawRequest, err := base64.StdEncoding.DecodeString(record.RawRequest)
	require.NoError(t, err)
	require.Contains(t, string(rawRequest), "Authorization: "+obfuscationToken)

	rotated := exchangeMCPBrokerToken(t, ts, url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {tokens.RefreshToken},
		"client_id": {clientID}, "resource": {ts.URL + "/mcp/"},
	}, http.StatusOK)
	require.NotEqual(t, tokens.AccessToken, rotated.AccessToken)
	require.NotEqual(t, tokens.RefreshToken, rotated.RefreshToken)

	exchangeMCPBrokerToken(t, ts, url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {tokens.RefreshToken},
		"client_id": {clientID}, "resource": {ts.URL + "/mcp/"},
	}, http.StatusBadRequest)
	capture.mu.Lock()
	requestsBeforeRevokedRefresh := capture.tokenRequests
	capture.mu.Unlock()
	exchangeMCPBrokerToken(t, ts, url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {rotated.RefreshToken},
		"client_id": {clientID}, "resource": {ts.URL + "/mcp/"},
	}, http.StatusBadRequest)
	capture.mu.Lock()
	require.Equal(t, requestsBeforeRevokedRefresh, capture.tokenRequests,
		"a revoked family must be rejected before an upstream refresh exchange")
	capture.mu.Unlock()
	err, status = middleware.ProcessRequest(httptest.NewRecorder(), inbound, nil)
	require.Error(t, err)
	require.Equal(t, http.StatusUnauthorized, status, "refresh replay revokes the token family")

	broker := newMCPOAuthBroker(ts.Gw, spec)
	sealedGrant, found, err := broker.store.Get(context.Background(), broker.accessKey(tokens.AccessToken))
	require.NoError(t, err)
	require.True(t, found)
	require.NotContains(t, string(sealedGrant), "upstream-access")
	require.NotContains(t, string(sealedGrant), "upstream-refresh")

	logBytes, err := json.Marshal(hook.AllEntries())
	require.NoError(t, err)
	analyticsBytes, err := json.Marshal(record)
	require.NoError(t, err)
	boundedEvidence := string(logBytes) + string(analyticsBytes) + string(rawRequest) + string(runtimeBody) + string(sealedGrant)
	for _, secret := range []string{
		tokens.AccessToken, tokens.RefreshToken, rotated.AccessToken, rotated.RefreshToken,
		code, verifier, clientID, "upstream-access-1", "upstream-access-2",
		"upstream-refresh-2", "upstream-refresh-3", "upstream-registration-management-bearer",
	} {
		require.NotContains(t, boundedEvidence, secret)
	}
	require.Contains(t, boundedEvidence, "test")
	require.Contains(t, boundedEvidence, "default")
}

func TestMCPOAuthBearerProviderFinalTargetBinding(t *testing.T) {
	provider, err := newMCPOAuthBearerProvider("https://trusted.example/v1/mcp", "upstream-secret")
	require.NoError(t, err)

	for _, tc := range []struct {
		name, target string
		wantBearer   bool
	}{
		{name: "exact resource", target: "https://trusted.example/v1/mcp", wantBearer: true},
		{name: "trailing slash mismatch", target: "https://trusted.example/v1/mcp/"},
		{name: "scheme rewrite", target: "http://trusted.example/v1/mcp"},
		{name: "authority rewrite", target: "https://attacker.example/v1/mcp"},
		{name: "path prefix", target: "https://trusted.example/v1/mcp/child"},
		{name: "path sibling", target: "https://trusted.example/v1/other"},
		{name: "query rewrite", target: "https://trusted.example/v1/mcp?next=attacker"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, tc.target, nil)
			request.Header.Set(header.Authorization, "Bearer downstream-secret")
			provider.Fill(request)
			if tc.wantBearer {
				require.Equal(t, "Bearer upstream-secret", request.Header.Get(header.Authorization))
			} else {
				require.Empty(t, request.Header.Get(header.Authorization))
			}
		})
	}
	trailingProvider, err := newMCPOAuthBearerProvider("https://trusted.example/v1/mcp/", "upstream-secret")
	require.NoError(t, err)
	withoutSlash := httptest.NewRequest(http.MethodPost, "https://trusted.example/v1/mcp", nil)
	withoutSlash.Header.Set(header.Authorization, "Bearer downstream-secret")
	trailingProvider.Fill(withoutSlash)
	require.Empty(t, withoutSlash.Header.Get(header.Authorization), "missing trailing slash must be an exact-path mismatch")
}

func TestMCPOAuthRefreshStoreFailuresFailClosed(t *testing.T) {
	for _, tc := range []struct {
		name          string
		getPrefix     string
		preconsume    bool
		beginFailure  bool
		revokeFailure bool
	}{
		{name: "revocation marker read", getPrefix: "revoked-family:"},
		{name: "refresh family lookup", getPrefix: "refresh-family:", preconsume: true},
		{name: "revocation marker write", revokeFailure: true, preconsume: true},
		{name: "refresh begin", beginFailure: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, _, capture := newMCPBrokerTest(t, "/mcp/")
			redirectURI := "https://client.example/callback"
			clientID, verifier, code := runMCPBrokerAuthorization(t, ts, redirectURI, "storage-state")
			tokens := exchangeMCPBrokerToken(t, ts, url.Values{
				"grant_type": {"authorization_code"}, "code": {code}, "client_id": {clientID},
				"redirect_uri": {redirectURI}, "code_verifier": {verifier}, "resource": {ts.URL + "/mcp/"},
			}, http.StatusOK)
			broker := newMCPOAuthBroker(ts.Gw, ts.Gw.getApiSpec("test"))
			if tc.preconsume {
				var grant mcpOAuthTokenGrant
				found, err := broker.consumeRecord(context.Background(), broker.refreshKey(tokens.RefreshToken), &grant)
				require.NoError(t, err)
				require.True(t, found)
			}
			broker.store = faultingMCPOAuthBrokerStore{
				mcpOAuthBrokerStore: broker.store, getPrefix: tc.getPrefix,
				beginFailure: tc.beginFailure, revokeFailure: tc.revokeFailure,
			}
			capture.mu.Lock()
			requestsBefore := capture.tokenRequests
			capture.mu.Unlock()
			form := url.Values{
				"grant_type": {"refresh_token"}, "refresh_token": {tokens.RefreshToken},
				"client_id": {clientID}, "resource": {ts.URL + "/mcp/"},
			}
			request := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
			response := httptest.NewRecorder()
			broker.refreshToken(response, request, form)
			require.Equal(t, http.StatusServiceUnavailable, response.Code)
			capture.mu.Lock()
			require.Equal(t, requestsBefore, capture.tokenRequests, "storage failures must prevent upstream exchange")
			capture.mu.Unlock()
		})
	}
}

func TestMCPOAuthFamilyRevocationIsAtomicWithTokenIssue(t *testing.T) {
	ts, _, _ := newMCPBrokerTest(t, "/mcp/")
	broker := newMCPOAuthBroker(ts.Gw, ts.Gw.getApiSpec("test"))
	familyID, err := randomMCPOAuthValue()
	require.NoError(t, err)
	broker.store = revokingMCPOAuthBrokerIssueStore{
		mcpOAuthBrokerStore: broker.store, broker: broker, familyID: familyID,
	}
	response := httptest.NewRecorder()
	broker.issueDownstreamTokens(response, httptest.NewRequest(http.MethodPost, "/token", nil), validMCPBrokerIssueGrant(broker, familyID))
	require.Equal(t, http.StatusBadRequest, response.Code)
}

func TestMCPOAuthAtomicIssueStorageFailureEmitsNoTokens(t *testing.T) {
	ts, _, _ := newMCPBrokerTest(t, "/mcp/")
	broker := newMCPOAuthBroker(ts.Gw, ts.Gw.getApiSpec("test"))
	broker.store = failingMCPOAuthBrokerIssueStore{mcpOAuthBrokerStore: broker.store}
	response := httptest.NewRecorder()
	broker.issueDownstreamTokens(response, httptest.NewRequest(http.MethodPost, "/token", nil), validMCPBrokerIssueGrant(broker, "failed-family"))
	require.Equal(t, http.StatusServiceUnavailable, response.Code)
	require.NotContains(t, response.Body.String(), "access_token")
	require.NotContains(t, response.Body.String(), "refresh_token")
}

func validMCPBrokerIssueGrant(broker *mcpOAuthBroker, familyID string) mcpOAuthTokenGrant {
	return mcpOAuthTokenGrant{
		OrgID: broker.spec.OrgID, APIID: broker.spec.APIID,
		PublicIssuer: broker.publicIssuer(), PublicResource: broker.config.PublicResource,
		DownstreamClientID: "atomic-client", Scope: "mcp", FamilyID: familyID,
		UpstreamIssuer: "http://127.0.0.1", UpstreamResource: broker.config.UpstreamResource,
		UpstreamToken: "http://127.0.0.1/token", UpstreamClientID: "upstream-client",
		UpstreamAccessToken: "upstream-secret", UpstreamRefreshToken: "upstream-refresh",
		UpstreamExpiresAt: time.Now().Add(time.Hour).Unix(),
	}
}

func TestMCPOAuthBrokerRejectsAmbiguousUpstreamAuthentication(t *testing.T) {
	ts, _, _ := newMCPBrokerTest(t, "/mcp/")
	spec := ts.Gw.getApiSpec("test")
	spec.UpstreamAuth = apidef.UpstreamAuth{
		Enabled: true, BasicAuth: apidef.UpstreamBasicAuth{Enabled: true},
	}
	require.ErrorContains(t, spec.Validate(config.OASConfig{}), "cannot be combined")
	require.False(t, shouldLoadGenericUpstreamAuth(spec), "broker mode must suppress later generic upstream auth middleware")
}

func TestMCPOAuthBrokerCallbackRejectsIssuerAndReplay(t *testing.T) {
	ts, upstream, _ := newMCPBrokerTest(t, "/mcp/")
	clientID := registerMCPBrokerClient(t, ts, "https://client.example/callback")
	query := url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {"https://client.example/callback"},
		"state": {"client-state"}, "code_challenge": {strings.Repeat("a", 43)}, "code_challenge_method": {"S256"},
		"resource": {ts.URL + "/mcp/"}, "scope": {"mcp"},
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	authorize, err := client.Get(ts.URL + "/__tyk-as/test/authorize?" + query.Encode())
	require.NoError(t, err)
	_ = authorize.Body.Close()
	location, err := authorize.Location()
	require.NoError(t, err)
	state := location.Query().Get("state")

	badIssuer := ts.URL + "/__tyk-as/test/callback?" + url.Values{
		"state": {state}, "code": {"upstream-code"}, "iss": {upstream.URL + "/wrong"},
	}.Encode()
	response, err := client.Get(badIssuer)
	require.NoError(t, err)
	_ = response.Body.Close()
	require.Equal(t, http.StatusBadRequest, response.StatusCode)

	replay := ts.URL + "/__tyk-as/test/callback?" + url.Values{
		"state": {state}, "code": {"upstream-code"}, "iss": {upstream.URL},
	}.Encode()
	response, err = client.Get(replay)
	require.NoError(t, err)
	_ = response.Body.Close()
	require.Equal(t, http.StatusBadRequest, response.StatusCode)
}

func TestMCPOAuthBrokerCallbackForwardsProviderErrorWithPublicIdentity(t *testing.T) {
	ts, upstream, capture := newMCPBrokerTest(t, "/mcp/")
	hook := log.GetTestHook(t)
	analyticsRecord := captureAnalytics(ts)
	redirectURI := "https://client.example/callback"
	clientID := registerMCPBrokerClient(t, ts, redirectURI)
	query := url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redirectURI},
		"state": {"client-error-state"}, "code_challenge": {strings.Repeat("a", 43)}, "code_challenge_method": {"S256"},
		"resource": {ts.URL + "/mcp/"}, "scope": {"mcp"},
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	authorize, err := client.Get(ts.URL + "/__tyk-as/test/authorize?" + query.Encode())
	require.NoError(t, err)
	_ = authorize.Body.Close()
	location, err := authorize.Location()
	require.NoError(t, err)
	callback := ts.URL + "/__tyk-as/test/callback?" + url.Values{
		"state": {location.Query().Get("state")}, "error": {"access_denied"}, "iss": {upstream.URL},
	}.Encode()
	response, err := client.Get(callback)
	require.NoError(t, err)
	_ = response.Body.Close()
	require.Equal(t, http.StatusFound, response.StatusCode)
	downstream, err := response.Location()
	require.NoError(t, err)
	require.Equal(t, "access_denied", downstream.Query().Get("error"))
	require.Equal(t, "client-error-state", downstream.Query().Get("state"))
	require.Equal(t, ts.URL+"/__tyk-as/test", downstream.Query().Get("iss"))
	require.Empty(t, downstream.Query().Get("code"))
	capture.mu.Lock()
	require.Zero(t, capture.tokenRequests)
	capture.mu.Unlock()
	require.Nil(t, analyticsRecord.Load(), "broker callback routes must not create API analytics records")
	logBytes, err := json.Marshal(hook.AllEntries())
	require.NoError(t, err)
	require.NotContains(t, string(logBytes), "client-error-state")
	require.NotContains(t, string(logBytes), clientID)
}

func TestMCPOAuthBrokerCallbackRequiresAdvertisedIssuerAndRejectsHybrid(t *testing.T) {
	for name, callbackValues := range map[string]url.Values{
		"missing issuer": {"code": {"upstream-code"}},
		"hybrid":         {"code": {"upstream-code"}, "error": {"access_denied"}},
	} {
		t.Run(name, func(t *testing.T) {
			ts, upstream, capture := newMCPBrokerTest(t, "/mcp/")
			clientID := registerMCPBrokerClient(t, ts, "https://client.example/callback")
			query := url.Values{
				"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {"https://client.example/callback"},
				"state": {"client-state"}, "code_challenge": {strings.Repeat("a", 43)}, "code_challenge_method": {"S256"},
				"resource": {ts.URL + "/mcp/"}, "scope": {"mcp"},
			}
			client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			authorize, err := client.Get(ts.URL + "/__tyk-as/test/authorize?" + query.Encode())
			require.NoError(t, err)
			_ = authorize.Body.Close()
			location, err := authorize.Location()
			require.NoError(t, err)
			values := cloneURLValues(callbackValues)
			values.Set("state", location.Query().Get("state"))
			if name == "hybrid" {
				values.Set("iss", upstream.URL)
			}
			response, err := client.Get(ts.URL + "/__tyk-as/test/callback?" + values.Encode())
			require.NoError(t, err)
			_ = response.Body.Close()
			require.Equal(t, http.StatusBadRequest, response.StatusCode)
			capture.mu.Lock()
			require.Zero(t, capture.tokenRequests)
			capture.mu.Unlock()
		})
	}
}

func TestMCPOAuthBrokerTokenRejectsWrongVerifierAndIsolation(t *testing.T) {
	ts, _, capture := newMCPBrokerTest(t, "/mcp/")
	hook := log.GetTestHook(t)
	analyticsRecord := captureAnalytics(ts)
	redirectURI := "https://client.example/callback"
	clientID, correctVerifier, code := runMCPBrokerAuthorization(t, ts, redirectURI, "client-state")
	wrongVerifier := strings.Repeat("x", 43)
	wrong := exchangeMCPBrokerToken(t, ts, url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "client_id": {clientID},
		"redirect_uri": {redirectURI}, "code_verifier": {wrongVerifier}, "resource": {ts.URL + "/mcp/"},
	}, http.StatusBadRequest)
	require.Empty(t, wrong.AccessToken)
	capture.mu.Lock()
	require.Equal(t, 1, capture.tokenRequests, "only the callback may contact the upstream token endpoint")
	capture.mu.Unlock()
	require.Nil(t, analyticsRecord.Load(), "broker token routes must not create API analytics records")
	logBytes, err := json.Marshal(hook.AllEntries())
	require.NoError(t, err)
	for _, secret := range []string{clientID, code, correctVerifier, wrongVerifier, "upstream-access-1", "upstream-refresh-2"} {
		require.NotContains(t, string(logBytes), secret)
	}

	clientID, verifier, code := runMCPBrokerAuthorization(t, ts, redirectURI, "second-state")
	tokens := exchangeMCPBrokerToken(t, ts, url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "client_id": {clientID},
		"redirect_uri": {redirectURI}, "code_verifier": {verifier}, "resource": {ts.URL + "/mcp/"},
	}, http.StatusOK)
	spec := ts.Gw.getApiSpec("test")
	foreign := &APISpec{APIDefinition: &apidef.APIDefinition{
		APIID: "other-api", OrgID: spec.OrgID, MCP: spec.MCP,
	}}
	middleware := &MCPOAuthBrokerTokenMiddleware{BaseMiddleware: &BaseMiddleware{Gw: ts.Gw, Spec: foreign}}
	request := httptest.NewRequest(http.MethodPost, "/mcp/", nil)
	request.Header.Set("Authorization", "Bearer "+tokens.AccessToken)
	err, status := middleware.ProcessRequest(httptest.NewRecorder(), request, nil)
	require.Error(t, err)
	require.Equal(t, http.StatusUnauthorized, status)

	foreign = &APISpec{APIDefinition: &apidef.APIDefinition{
		APIID: spec.APIID, OrgID: "other-org", MCP: spec.MCP,
	}}
	middleware.Spec = foreign
	err, status = middleware.ProcessRequest(httptest.NewRecorder(), request, nil)
	require.Error(t, err)
	require.Equal(t, http.StatusUnauthorized, status)
}

func TestMCPOAuthBrokerRecordsAreSealedAndBoundToKey(t *testing.T) {
	ts, _, _ := newMCPBrokerTest(t, "/mcp/")
	broker := newMCPOAuthBroker(ts.Gw, ts.Gw.getApiSpec("test"))
	record := mcpOAuthTokenGrant{OrgID: "default", APIID: "test", UpstreamAccessToken: "upstream-secret-token"}
	first, err := broker.sealRecord("record-one", record)
	require.NoError(t, err)
	second, err := broker.sealRecord("record-one", record)
	require.NoError(t, err)
	require.NotEqual(t, first, second, "each record must use a fresh nonce")
	require.NotContains(t, string(first), "upstream-secret-token")
	// Preserve the persisted version/nonce/ciphertext envelope independently
	// of the broker's decoder, including the record-key associated data.
	aead, err := broker.brokerAEAD()
	require.NoError(t, err)
	require.Equal(t, mcpOAuthBrokerSealVersion, first[0])
	plain, err := aead.Open(nil, first[1:1+aead.NonceSize()], first[1+aead.NonceSize():], []byte("record-one"))
	require.NoError(t, err)
	expected, err := json.Marshal(record)
	require.NoError(t, err)
	require.JSONEq(t, string(expected), string(plain))
	var opened mcpOAuthTokenGrant
	require.NoError(t, broker.openRecord("record-one", first, &opened))
	require.Equal(t, record.UpstreamAccessToken, opened.UpstreamAccessToken)
	require.Error(t, broker.openRecord("record-two", first, &opened), "record-key AAD must prevent swapping ciphertext")
	first[len(first)-1] ^= 1
	require.Error(t, broker.openRecord("record-one", first, &opened), "tampering must fail authentication")
}

func TestMCPOAuthBrokerConcurrentRefreshIsRetryableUntilCommittedReplay(t *testing.T) {
	ts, _, capture := newMCPBrokerTest(t, "/mcp/")
	redirectURI := "https://client.example/callback"
	clientID, verifier, code := runMCPBrokerAuthorization(t, ts, redirectURI, "concurrent-state")
	tokens := exchangeMCPBrokerToken(t, ts, url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "client_id": {clientID},
		"redirect_uri": {redirectURI}, "code_verifier": {verifier}, "resource": {ts.URL + "/mcp/"},
	}, http.StatusOK)

	type refreshResult struct {
		status int
		tokens mcpBrokerTokens
		err    error
	}
	results := make(chan refreshResult, 1)
	capture.mu.Lock()
	capture.refreshStarted = make(chan struct{}, 1)
	capture.refreshRelease = make(chan struct{})
	refreshStarted := capture.refreshStarted
	refreshRelease := capture.refreshRelease
	capture.mu.Unlock()
	go func() {
		form := url.Values{
			"grant_type": {"refresh_token"}, "refresh_token": {tokens.RefreshToken},
			"client_id": {clientID}, "resource": {ts.URL + "/mcp/"},
		}
		request, err := http.NewRequest(http.MethodPost, ts.URL+"/__tyk-as/test/token", strings.NewReader(form.Encode()))
		if err != nil {
			results <- refreshResult{err: err}
			return
		}
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			results <- refreshResult{err: err}
			return
		}
		defer response.Body.Close()
		result := refreshResult{status: response.StatusCode}
		if response.StatusCode == http.StatusOK {
			result.err = json.NewDecoder(response.Body).Decode(&result.tokens)
		}
		results <- result
	}()
	select {
	case <-refreshStarted:
	case <-time.After(time.Second):
		t.Fatal("first refresh did not reach upstream")
	}

	retryable := exchangeMCPBrokerToken(t, ts, url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {tokens.RefreshToken},
		"client_id": {clientID}, "resource": {ts.URL + "/mcp/"},
	}, http.StatusServiceUnavailable)
	require.Empty(t, retryable.AccessToken)
	close(refreshRelease)
	result := <-results
	require.NoError(t, result.err)
	require.Equal(t, http.StatusOK, result.status)
	rotated := result.tokens
	require.NotEmpty(t, rotated.AccessToken)
	capture.mu.Lock()
	capture.refreshStarted = nil
	capture.refreshRelease = nil
	capture.mu.Unlock()

	spec := ts.Gw.getApiSpec("test")
	middleware := &MCPOAuthBrokerTokenMiddleware{BaseMiddleware: &BaseMiddleware{Gw: ts.Gw, Spec: spec}}
	accessTokens := []string{tokens.AccessToken, rotated.AccessToken}
	for _, accessToken := range accessTokens {
		request := httptest.NewRequest(http.MethodPost, "/mcp/", nil)
		request.Header.Set("Authorization", "Bearer "+accessToken)
		err, status := middleware.ProcessRequest(httptest.NewRecorder(), request, nil)
		require.NoError(t, err, "an in-progress loser must not revoke the family")
		require.Equal(t, http.StatusOK, status)
	}

	exchangeMCPBrokerToken(t, ts, url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {tokens.RefreshToken},
		"client_id": {clientID}, "resource": {ts.URL + "/mcp/"},
	}, http.StatusBadRequest)
	for _, accessToken := range accessTokens {
		request := httptest.NewRequest(http.MethodPost, "/mcp/", nil)
		request.Header.Set("Authorization", "Bearer "+accessToken)
		err, status := middleware.ProcessRequest(httptest.NewRecorder(), request, nil)
		require.Error(t, err)
		require.Equal(t, http.StatusUnauthorized, status, "reuse after commit must revoke only this family")
	}
}

// TestMCPOAuthBrokerAcceptsTLSTerminatedPublicOrigin covers a broker whose
// publicOrigin is HTTPS while TLS ends at a proxy the Gateway does not trust
// (Tyk Cloud, or any load balancer without trusted_proxy_cidrs). The host must
// still match exactly; only the scheme is taken from X-Forwarded-Proto.
func TestMCPOAuthBrokerAcceptsTLSTerminatedPublicOrigin(t *testing.T) {
	ts := newMCPOAuthBrokerPublicOriginTest(t, nil)

	tests := []struct {
		name    string
		host    string
		headers map[string]string
		want    int
	}{
		{name: "terminated TLS with matching host", host: "gw.example", headers: map[string]string{"X-Forwarded-Proto": "https"}, want: http.StatusOK},
		{name: "default port in Host", host: "gw.example:443", headers: map[string]string{"X-Forwarded-Proto": "https"}, want: http.StatusOK},
		{name: "upper-case forwarded proto", host: "gw.example", headers: map[string]string{"X-Forwarded-Proto": "HTTPS"}, want: http.StatusOK},
		{name: "untrusted forwarded host is ignored", host: "gw.example", headers: map[string]string{"X-Forwarded-Proto": "https", "X-Forwarded-Host": "evil.example"}, want: http.StatusOK},
		{name: "no TLS evidence", host: "gw.example", want: http.StatusBadRequest},
		{name: "forwarded http", host: "gw.example", headers: map[string]string{"X-Forwarded-Proto": "http"}, want: http.StatusBadRequest},
		{name: "different host", host: "evil.example", headers: map[string]string{"X-Forwarded-Proto": "https"}, want: http.StatusBadRequest},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assertMCPOAuthBrokerMetadataStatus(t, ts, tc.host, tc.headers, tc.want)
		})
	}
}

// TestMCPOAuthBrokerTrustedProxyCIDRsAreAuthoritative: once trusted_proxy_cidrs
// is set, only those peers may say the request arrived over HTTPS. A client
// that reaches the Gateway directly, bypassing the load balancer, is rejected.
func TestMCPOAuthBrokerTrustedProxyCIDRsAreAuthoritative(t *testing.T) {
	t.Run("untrusted peer", func(t *testing.T) {
		ts := newMCPOAuthBrokerPublicOriginTest(t, func(c *config.Config) {
			c.HttpServerOptions.TrustedProxyCIDRs = []string{"10.0.0.0/8"}
		})
		assertMCPOAuthBrokerMetadataStatus(t, ts, "gw.example", map[string]string{"X-Forwarded-Proto": "https"}, http.StatusBadRequest)
	})
	t.Run("trusted load balancer", func(t *testing.T) {
		ts := newMCPOAuthBrokerPublicOriginTest(t, func(c *config.Config) {
			c.HttpServerOptions.TrustedProxyCIDRs = []string{"127.0.0.0/8", "::1/128"}
		})
		assertMCPOAuthBrokerMetadataStatus(t, ts, "gw.example", map[string]string{"X-Forwarded-Proto": "https"}, http.StatusOK)
	})
}

// newMCPOAuthBrokerPublicOriginTest starts a Gateway with a broker API whose
// publicOrigin is https://gw.example and an upstream stub serving PRM and AS
// metadata.
func newMCPOAuthBrokerPublicOriginTest(t *testing.T, genConf func(*config.Config)) *Test {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(upstream.Close)
	upstreamResource := upstream.URL + "/v1/mcp"
	upstream.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/oauth-protected-resource/v1/mcp":
			_, _ = fmt.Fprintf(w, `{"resource":%q,"authorization_servers":[%q]}`, upstreamResource, upstream.URL)
		case "/.well-known/oauth-authorization-server":
			_, _ = fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"registration_endpoint":%q,"scopes_supported":["mcp"]}`,
				upstream.URL, upstream.URL+"/authorize", upstream.URL+"/token", upstream.URL+"/register")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	ts := StartTest(genConf)
	t.Cleanup(ts.Close)
	const listenPath = "/mcp/"
	doc := oas.OAS{T: openapi3.T{OpenAPI: "3.0.3", Info: &openapi3.Info{Title: "broker", Version: "1"}, Paths: openapi3.NewPaths()}}
	doc.SetTykExtension(&oas.XTykAPIGateway{
		Info:     oas.Info{Name: "broker", State: oas.State{Active: true}},
		Upstream: oas.Upstream{URL: upstreamResource},
		Server: oas.Server{
			ListenPath:     oas.ListenPath{Value: listenPath, Strip: true},
			Authentication: &oas.Authentication{ProtectedResourceMetadata: &oas.ProtectedResourceMetadata{Enabled: true}},
		},
	})
	ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
		spec.UseKeylessAccess = true
		spec.MarkAsMCP()
		spec.Proxy.ListenPath = listenPath
		spec.Proxy.TargetURL = upstreamResource
		spec.Proxy.StripListenPath = true
		spec.IsOAS = true
		spec.OAS = doc
		spec.MCP = &apidef.MCPConfig{OAuthBroker: &apidef.MCPOAuthBrokerConfig{
			Enabled: true, PublicOrigin: "https://gw.example", PublicResource: "https://gw.example" + listenPath,
			UpstreamResource: upstreamResource, AllowInsecureLoopback: true,
		}}
	})
	ts.Gw.PRMCache().Invalidate(upstream.URL + "/.well-known/oauth-protected-resource/v1/mcp")
	return ts
}

func assertMCPOAuthBrokerMetadataStatus(t *testing.T, ts *Test, host string, headers map[string]string, want int) {
	t.Helper()
	for _, path := range []string{
		"/.well-known/oauth-authorization-server/__tyk-as/test",
		"/__tyk-as/test/.well-known/oauth-authorization-server",
	} {
		request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+path, nil)
		require.NoError(t, err)
		request.Host = host
		for name, value := range headers {
			request.Header.Set(name, value)
		}
		response, err := http.DefaultClient.Do(request)
		require.NoError(t, err)
		body, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		require.NoError(t, err)
		require.Equal(t, want, response.StatusCode, "%s: %s", path, body)
		if want == http.StatusOK {
			var metadata map[string]any
			require.NoError(t, json.Unmarshal(body, &metadata))
			require.Equal(t, "https://gw.example/__tyk-as/test", metadata["issuer"])
			require.Equal(t, "https://gw.example/__tyk-as/test/token", metadata["token_endpoint"])
		}
	}
}
