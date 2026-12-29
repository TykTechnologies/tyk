package oas

import (
	"context"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/apidef"
)

// idJAGProvider returns a provider with every ID-JAG setting filled in.
func idJAGProvider() OAuth2TokenExchangeProvider {
	return OAuth2TokenExchangeProvider{
		Name:               "corp-idp",
		GrantType:          OAuth2ProviderGrantIDJAG,
		StartingCredential: OAuth2StartingCredentialAccessToken,
		ExpectedAudience:   "https://tyk.example.com",
		Issuers:            []string{"https://idp.example.com"},
		TokenEndpoint:      "https://idp.example.com/token",
		ClientAuth:         &OAuth2ClientAuth{Method: OAuth2ClientAuthBasic, ClientID: "tyk-broker", ClientSecret: "vault://secrets/tyk-broker"},
		DefaultTarget:      &OAuth2DefaultTarget{Audience: "https://auth.jira.example", Scopes: []string{"jira:read"}},
		TargetServer: &OAuth2TargetServer{
			TokenEndpoint: "https://auth.jira.example/token",
			ClientAuth:    &OAuth2ClientAuth{Method: OAuth2ClientAuthPrivateKeyJWT, ClientID: "tyk-jira", CertID: "cert-1"},
		},
	}
}

func newOAuth2WithProvider(p OAuth2TokenExchangeProvider) *OAS {
	return newOAuth2WithTokenExchange("corpOAuth", &OAuth2TokenExchange{
		Enabled:   true,
		Providers: []OAuth2TokenExchangeProvider{p},
	})
}

func TestOAuth2TokenExchangeProvider_IsIDJAG(t *testing.T) {
	assert.True(t, (&OAuth2TokenExchangeProvider{GrantType: OAuth2ProviderGrantIDJAG}).IsIDJAG())
	assert.False(t, (&OAuth2TokenExchangeProvider{}).IsIDJAG())
	assert.False(t, (&OAuth2TokenExchangeProvider{GrantType: OAuth2ProviderGrantJWTBearer}).IsIDJAG())

	var nilProvider *OAuth2TokenExchangeProvider
	assert.False(t, nilProvider.IsIDJAG())
}

func TestOAuth2TokenExchangeProvider_IDJAG_JSON(t *testing.T) {
	t.Run("uses the agreed field names", func(t *testing.T) {
		b, err := json.Marshal(idJAGProvider())
		require.NoError(t, err)
		assert.JSONEq(t, `{
			"name": "corp-idp",
			"grantType": "id-jag",
			"startingCredential": "access_token",
			"expectedAudience": "https://tyk.example.com",
			"issuers": ["https://idp.example.com"],
			"tokenEndpoint": "https://idp.example.com/token",
			"clientAuth": {"method": "client_secret_basic", "clientId": "tyk-broker", "clientSecret": "vault://secrets/tyk-broker"},
			"defaultTarget": {"audience": "https://auth.jira.example", "scopes": ["jira:read"]},
			"targetServer": {
				"tokenEndpoint": "https://auth.jira.example/token",
				"clientAuth": {"method": "private_key_jwt", "clientId": "tyk-jira", "certId": "cert-1"}
			}
		}`, string(b))
	})

	t.Run("unset settings are omitted", func(t *testing.T) {
		b, err := json.Marshal(OAuth2TokenExchangeProvider{Name: "p"})
		require.NoError(t, err)
		for _, key := range []string{"startingCredential", "expectedAudience", "targetServer"} {
			assert.NotContains(t, string(b), key)
		}
	})
}

func TestOAS_IDJAG_ClassicConversionKeepsSetup(t *testing.T) {
	raw, err := json.Marshal(newOAuth2WithProvider(idJAGProvider()))
	require.NoError(t, err)

	var before OAS
	require.NoError(t, json.Unmarshal(raw, &before))

	var classic apidef.APIDefinition
	before.ExtractTo(&classic)

	after := before
	after.Fill(classic)

	got := after.GetTykOAuth2Config("corpOAuth")
	require.NotNil(t, got)
	require.NotNil(t, got.TokenExchange)
	assert.Equal(t, []OAuth2TokenExchangeProvider{idJAGProvider()}, got.TokenExchange.Providers)
}

func TestValidateOAuth2Schemes_IDJAG(t *testing.T) {
	const prefix = `oauth2 scheme "corpOAuth": tokenExchange.provider "corp-idp" `

	tests := []struct {
		name    string
		mutate  func(p *OAuth2TokenExchangeProvider)
		wantErr string
	}{
		{name: "full setup", mutate: func(*OAuth2TokenExchangeProvider) {}},
		{name: "starting credential id_token", mutate: func(p *OAuth2TokenExchangeProvider) {
			p.StartingCredential = OAuth2StartingCredentialIDToken
		}},
		{name: "starting credential left out", mutate: func(p *OAuth2TokenExchangeProvider) { p.StartingCredential = "" }},
		{name: "target server left out", mutate: func(p *OAuth2TokenExchangeProvider) { p.TargetServer = nil }},
		{name: "target server empty", mutate: func(p *OAuth2TokenExchangeProvider) { p.TargetServer = &OAuth2TargetServer{} }},
		{name: "target server certificate not picked yet", mutate: func(p *OAuth2TokenExchangeProvider) {
			p.TargetServer.ClientAuth.CertID = ""
		}},
		{name: "target server endpoint with a context variable", mutate: func(p *OAuth2TokenExchangeProvider) {
			p.TargetServer.TokenEndpoint = "https://$tyk_context.jwt_claims_region.example/token"
		}},
		{
			name:    "unknown starting credential",
			mutate:  func(p *OAuth2TokenExchangeProvider) { p.StartingCredential = "refresh_token" },
			wantErr: prefix + `startingCredential "refresh_token" is invalid; valid values are "id_token" and "access_token"`,
		},
		{
			name:    "target server endpoint not http",
			mutate:  func(p *OAuth2TokenExchangeProvider) { p.TargetServer.TokenEndpoint = "ftp://auth.example" },
			wantErr: prefix + `targetServer.tokenEndpoint must be an absolute http(s) URL`,
		},
		{
			name:    "target server client auth method unknown",
			mutate:  func(p *OAuth2TokenExchangeProvider) { p.TargetServer.ClientAuth.Method = "magic" },
			wantErr: prefix + `targetServer.clientAuth.method "magic" is unsupported; valid values are "client_secret_basic", "client_secret_post" and "private_key_jwt"`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := idJAGProvider()
			tc.mutate(&p)
			err := newOAuth2WithProvider(p).Validate(context.Background())
			if tc.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			assert.EqualError(t, err, tc.wantErr)
		})
	}

	for _, grant := range []string{"", OAuth2ProviderGrantTokenExchange, OAuth2ProviderGrantJWTBearer} {
		t.Run("settings ignored on grant "+grant, func(t *testing.T) {
			p := idJAGProvider()
			p.GrantType = grant
			p.StartingCredential = "refresh_token"
			p.TargetServer.TokenEndpoint = "ftp://auth.example"
			p.TargetServer.ClientAuth.Method = "magic"
			assert.NoError(t, newOAuth2WithProvider(p).ValidateOAuth2Schemes())
		})
	}

	t.Run("settings not checked while token exchange is off", func(t *testing.T) {
		p := idJAGProvider()
		p.StartingCredential = "refresh_token"
		s := newOAuth2WithProvider(p)
		s.GetTykOAuth2Config("corpOAuth").TokenExchange.Enabled = false
		assert.NoError(t, s.ValidateOAuth2Schemes())
	})
}

// The RFC 8693 "resolves no audience" rule names the token-exchange grant, so
// it must not fire for an ID-JAG provider that has no default target yet.
func TestValidateExchangeAudience_SkipsIDJAG(t *testing.T) {
	p := idJAGProvider()
	p.DefaultTarget = nil
	err := validateExchangeAudience("corpOAuth", []OAuth2TokenExchangeProvider{p}, []exchangeOverride{{label: "search"}})
	assert.NoError(t, err)
}

func TestIDJAG_DescribedInEverySchema(t *testing.T) {
	schemas := []string{
		"schema/x-tyk-api-gateway.json",
		"schema/x-tyk-api-gateway.strict.json",
		"../mcp/schema/x-tyk-api-gateway.json",
		"../streams/schema/x-tyk-api-gateway.json",
	}
	for _, path := range schemas {
		t.Run(path, func(t *testing.T) {
			data, err := os.ReadFile(path)
			require.NoError(t, err)

			type property struct {
				Enum        []string `json:"enum"`
				Description string   `json:"description"`
				Ref         string   `json:"$ref"`
			}
			var doc struct {
				Definitions map[string]struct {
					Properties map[string]property `json:"properties"`
				} `json:"definitions"`
			}
			// Definitions that do not fit this shape are not the ones under test.
			var typeErr *json.UnmarshalTypeError
			if err := json.Unmarshal(data, &doc); err != nil {
				require.ErrorAs(t, err, &typeErr)
			}

			provider := doc.Definitions["X-Tyk-OAuth2-Provider"].Properties
			assert.Equal(t, []string{"token-exchange", "jwt-bearer", "id-jag"}, provider["grantType"].Enum)
			assert.Contains(t, provider["grantType"].Description, "No gateway runs id-jag yet")
			assert.Equal(t, []string{"id_token", "access_token"}, provider["startingCredential"].Enum)
			assert.NotEmpty(t, provider["expectedAudience"].Description)
			assert.Equal(t, "#/definitions/X-Tyk-OAuth2-TargetServer", provider["targetServer"].Ref)

			target := doc.Definitions["X-Tyk-OAuth2-TargetServer"].Properties
			assert.Contains(t, target, "tokenEndpoint")
			assert.Equal(t, "#/definitions/X-Tyk-OAuth2-ClientAuth", target["clientAuth"].Ref)
		})
	}
}

func TestFindIDJAGProvider(t *testing.T) {
	document := func(grant string) *OAS {
		raw := `{"openapi":"3.0.3","info":{"title":"t","version":"1"},"paths":{},
			"components":{"securitySchemes":{"s":{"type":"http","scheme":"bearer","bearerFormat":"JWT"}}},
			"x-tyk-api-gateway":{"server":{"authentication":{"securitySchemes":{"s":{
				"source":"https://idp.example.com/jwks",
				"tokenExchange":{"providers":[{"name":"corp-idp","grantType":"` + grant + `"}]}}}}}}}`
		var doc OAS
		require.NoError(t, json.Unmarshal([]byte(raw), &doc))
		return &doc
	}

	scheme, provider, found := document(OAuth2ProviderGrantIDJAG).FindIDJAGProvider()
	assert.True(t, found)
	assert.Equal(t, "s", scheme)
	assert.Equal(t, "corp-idp", provider)

	doc := document(OAuth2ProviderGrantJWTBearer)
	_, _, found = doc.FindIDJAGProvider()
	assert.False(t, found)
	require.NotNil(t, doc.getTykJWTAuth("s"))
	assert.Equal(t, "https://idp.example.com/jwks", doc.getTykJWTAuth("s").Source, "looking must not change the scheme's type")

	_, _, found = (&OAS{}).FindIDJAGProvider()
	assert.False(t, found)
}
