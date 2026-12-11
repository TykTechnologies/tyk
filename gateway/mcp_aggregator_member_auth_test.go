package gateway

import (
	"encoding/base64"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/apidef"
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
