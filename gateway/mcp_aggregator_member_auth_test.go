package gateway

import (
	"encoding/base64"
	"net/http"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/golang-jwt/jwt/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/apidef/oas"
	"github.com/TykTechnologies/tyk/storage"
	"github.com/TykTechnologies/tyk/user"
)

// authenticatedMCPProxyRuntimeSpec is a remote MCP proxy whose client
// authentication is set by configure on its classic definition.
func authenticatedMCPProxyRuntimeSpec(apiID, upstreamURL string, configure func(*apidef.APIDefinition)) *APISpec {
	doc := mcpRuntimeDoc(apiID, upstreamURL)
	api := apidef.APIDefinition{}
	doc.ExtractTo(&api)
	api.UseKeylessAccess = false
	configure(&api)
	doc.Fill(api)
	return mcpRuntimeOASSpec(doc, true)
}

func TestMCPAggregatorServesAuthenticatedMembers(t *testing.T) {
	secret := base64.StdEncoding.EncodeToString([]byte(jwtSecret))
	authConfig := func(api *apidef.APIDefinition, authType, name string) {
		api.AuthConfigs = map[string]apidef.AuthConfig{authType: {Name: name, AuthHeaderName: "Authorization"}}
	}
	for name, configure := range map[string]func(*apidef.APIDefinition){
		// Regression control: auth token members already worked before the fix.
		"auth token": func(api *apidef.APIDefinition) {
			api.UseStandardAuth = true
			authConfig(api, apidef.AuthTokenType, "authToken")
		},
		"basic": func(api *apidef.APIDefinition) {
			api.UseBasicAuth = true
			authConfig(api, apidef.BasicType, "basicAuth")
		},
		"jwt": func(api *apidef.APIDefinition) {
			api.EnableJWT = true
			api.JWTSigningMethod = HMACSign
			api.JWTSource = secret
			api.JWTIdentityBaseField = "sub"
			authConfig(api, apidef.JWTType, "jwtAuth")
		},
		"tyk oauth": func(api *apidef.APIDefinition) {
			api.UseOauth2 = true
			authConfig(api, apidef.OAuthType, "oauth")
		},
		"external oauth": func(api *apidef.APIDefinition) {
			api.ExternalOAuth = apidef.ExternalOAuth{Enabled: true, Providers: []apidef.Provider{{
				JWT: apidef.JWTValidation{Enabled: true, SigningMethod: HMACSign, Source: secret, IdentityBaseField: "sub"},
			}}}
			authConfig(api, apidef.ExternalOAuthType, "externalOAuth")
		},
		"openid": func(api *apidef.APIDefinition) {
			api.UseOpenID = true
			api.OpenIDOptions = apidef.OpenIDOptions{Providers: []apidef.OIDProviderConfig{{
				Issuer:    "https://issuer.example",
				ClientIDs: map[string]string{base64.StdEncoding.EncodeToString([]byte("client")): "policy"},
			}}}
			authConfig(api, apidef.OIDCType, "openID")
		},
	} {
		t.Run(name, func(t *testing.T) {
			ts, _, _ := startMCPAggregatorRuntimeTest(t)
			upstream := newMCPRoutingUpstream(t, namedTools("list_issues")...)
			upstream.call = answering(`{"content":[{"type":"text","text":"0 issues"}]}`)
			ts.Gw.LoadAPI(
				authenticatedMCPProxyRuntimeSpec("member-mcp", upstream.URL, configure),
				companyToolsRuntimeSpec(aggregated("member-mcp", "m")),
			)
			key := companyToolsKey(t, ts)

			list := postModernToolsList(t, ts, "/company-tools/", key)
			require.Equal(t, http.StatusOK, list.status, list.body)
			assert.Equal(t, []string{"m__list_issues"}, list.tools)

			call := postMCPToolsCall(t, ts, key, toolCallParams("m__list_issues", `{}`, ""))
			require.Equal(t, http.StatusOK, call.status, call.body)
			assert.Nil(t, call.rpc.Error, call.body)
			assert.Len(t, upstream.observed("tools/call"), 1)

			direct := postModernToolsList(t, ts, "/member-mcp/", "")
			// Tyk OAuth answers a missing credential with 400, the others with 401.
			assert.Contains(t, []int{http.StatusBadRequest, http.StatusUnauthorized}, direct.status, "the member still authenticates other callers: %s", direct.body)
		})
	}
}

// withOAuth2ToolScope adds an oauth2 scheme with an operation-level scope
// check to spec, requiring scope on its MCP tool named tool.
func withOAuth2ToolScope(spec *APISpec, tool, scope string) *APISpec {
	ext := spec.OAS.GetTykExtension()
	ext.Server.Authentication = &oas.Authentication{
		Enabled: true,
		SecuritySchemes: oas.SecuritySchemes{
			"corpOAuth": &oas.OAuth2{Enabled: true, ScopeCheck: &oas.OAuth2ScopeCheck{Enabled: true, ScopeSource: oas.OAuth2ScopeSourceOperation}},
		},
	}
	if ext.Middleware == nil {
		ext.Middleware = &oas.Middleware{}
	}
	requirement := openapi3.NewSecurityRequirement()
	requirement["corpOAuth"] = []string{scope}
	ext.Middleware.McpTools = oas.MCPPrimitives{tool: {
		Operation: oas.Operation{ScopeCheck: &oas.ScopeCheck{Enabled: true}},
		Security:  openapi3.SecurityRequirements{requirement},
	}}
	return spec
}

// scopedJWTKey stores a key whose value is a JWT carrying scopes, so both the
// auth token check and the oauth2 scope check accept it, with access to apiIDs.
func scopedJWTKey(t *testing.T, ts *Test, scopes string, apiIDs ...string) string {
	t.Helper()
	key := makeUnverifiedJWT(t, jwt.MapClaims{"sub": "agent-1", "scope": scopes, "exp": time.Now().Add(time.Hour).Unix()})
	session := CreateStandardSession()
	session.OrgID = mcpAggregatorRuntimeOrg
	session.AccessRights = map[string]user.AccessDefinition{}
	for _, apiID := range apiIDs {
		session.AccessRights[apiID] = user.AccessDefinition{APIID: apiID, APIName: apiID}
	}
	hashKeys := ts.Gw.GetConfig().HashKeys
	require.NoError(t, ts.Gw.GlobalSessionManager.UpdateSession(storage.HashKey(key, hashKeys), session, 60, hashKeys))
	return "Bearer " + key
}

func TestMCPAggregatorSkipsMemberScopeCheck(t *testing.T) {
	ts, _, _ := startMCPAggregatorRuntimeTest(t)
	upstream := newMCPRoutingUpstream(t, namedTools("generate_uuid", "validate_email")...)
	upstream.call = answering(`{"content":[{"type":"text","text":"ok"}]}`)
	ts.Gw.LoadAPI(
		withOAuth2ToolScope(remoteMCPProxyRuntimeSpec("member-mcp", upstream.URL), "generate_uuid", "uuid:gen"),
		companyToolsRuntimeSpec(aggregated("member-mcp", "m")),
	)
	key := scopedJWTKey(t, ts, "other", "company-tools", "member-mcp")

	viaAggregator := postMCPToolsCall(t, ts, key, toolCallParams("m__generate_uuid", `{}`, ""))
	require.Equal(t, http.StatusOK, viaAggregator.status, viaAggregator.body)
	assert.Nil(t, viaAggregator.rpc.Error, viaAggregator.body)

	direct := postMCPToolsCallTo(t, ts, "/member-mcp/", key, toolCallParams("generate_uuid", `{}`, ""))
	assert.Equal(t, http.StatusForbidden, direct.status, direct.body)
	assert.Contains(t, direct.header.Get("WWW-Authenticate"), `error="insufficient_scope"`)
}

func TestMCPAggregatorEnforcesItsOwnScopeCheckOnAggregatedNames(t *testing.T) {
	ts, _, _ := startMCPAggregatorRuntimeTest(t)
	upstream := newMCPRoutingUpstream(t, namedTools("generate_uuid")...)
	upstream.call = answering(`{"content":[{"type":"text","text":"ok"}]}`)
	ts.Gw.LoadAPI(
		remoteMCPProxyRuntimeSpec("member-mcp", upstream.URL),
		withOAuth2ToolScope(companyToolsRuntimeSpec(aggregated("member-mcp", "m")), "m__generate_uuid", "uuid:gen"),
	)

	denied := postMCPToolsCall(t, ts, scopedJWTKey(t, ts, "other", "company-tools"), toolCallParams("m__generate_uuid", `{}`, ""))
	assert.Equal(t, http.StatusForbidden, denied.status, denied.body)
	assert.Contains(t, denied.header.Get("WWW-Authenticate"), `error="insufficient_scope"`)
	assert.Empty(t, upstream.observed("tools/call"))

	allowed := postMCPToolsCall(t, ts, scopedJWTKey(t, ts, "uuid:gen", "company-tools"), toolCallParams("m__generate_uuid", `{}`, ""))
	require.Equal(t, http.StatusOK, allowed.status, allowed.body)
	assert.Nil(t, allowed.rpc.Error, allowed.body)
}

func TestMCPAggregatorServesMutualTLSAllowListMember(t *testing.T) {
	ts, _, _ := startMCPAggregatorRuntimeTest(t)
	upstream := newMCPRoutingUpstream(t, namedTools("list_issues")...)
	upstream.call = answering(`{"content":[{"type":"text","text":"0 issues"}]}`)
	member := remoteMCPProxyRuntimeSpec("member-mcp", upstream.URL)
	member.UseMutualTLSAuth = true
	member.ClientCertificates = []string{"unknown-cert-id"}
	ts.Gw.LoadAPI(member, companyToolsRuntimeSpec(aggregated("member-mcp", "m")))
	key := companyToolsKey(t, ts)

	list := postModernToolsList(t, ts, "/company-tools/", key)
	require.Equal(t, http.StatusOK, list.status, list.body)
	assert.Equal(t, []string{"m__list_issues"}, list.tools)

	call := postMCPToolsCall(t, ts, key, toolCallParams("m__list_issues", `{}`, ""))
	require.Equal(t, http.StatusOK, call.status, call.body)
	assert.Nil(t, call.rpc.Error, call.body)

	_, memberKey := ts.CreateSession(func(s *user.SessionState) {
		s.OrgID = mcpAggregatorRuntimeOrg
		s.AccessRights = map[string]user.AccessDefinition{"member-mcp": {APIID: "member-mcp", APIName: "member-mcp"}}
	})
	direct := postModernToolsList(t, ts, "/member-mcp/", memberKey)
	assert.Equal(t, http.StatusForbidden, direct.status, "a direct call without a client certificate is still rejected: %s", direct.body)
}
