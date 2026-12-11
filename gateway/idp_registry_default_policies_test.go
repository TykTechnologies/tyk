package gateway

import (
	"crypto/md5"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/apidef/oas"
	"github.com/TykTechnologies/tyk/internal/uuid"
	"github.com/TykTechnologies/tyk/test"
	"github.com/TykTechnologies/tyk/user"
)

const (
	registryDefaultsAPIID  = "idp-defaults-api"
	registryDefaultsPath   = "/idp-defaults/"
	registryDefaultsIssuer = "idp-defaults-issuer"
)

func TestUnmarshalIdPs_DefaultPolicies(t *testing.T) {
	idps, err := unmarshalIdPs([]byte(`[{
		"client_idp_id": "idp-1",
		"org_id": "org-1",
		"api_mappings": {
			"api-a": {"scope_to_policy": {"read": "pol-read"}, "default_policies": ["p1", "p2"]},
			"api-b": {"scope_to_policy": {"read": "pol-read"}}
		}
	}]`))
	require.NoError(t, err)
	require.Len(t, idps, 1)

	assert.Equal(t, []string{"p1", "p2"}, idps[0].APIMappings["api-a"].DefaultPolicies)
	assert.Empty(t, idps[0].APIMappings["api-b"].DefaultPolicies)
}

func TestIdPRegistry_RebuildCarriesDefaultPolicies(t *testing.T) {
	gw := &Gateway{apisByID: map[string]*APISpec{"api-a": specInOrg("org-1")}}
	r := newIdPRegistry(gw)

	idp := func(mapping ScopeMapping) []IdP {
		return []IdP{{
			ID:          "idp-1",
			OrgID:       "org-1",
			Issuer:      "https://i1",
			APIMappings: map[string]ScopeMapping{"api-a": mapping},
		}}
	}

	r.rebuild(idp(ScopeMapping{
		ScopeToPolicy:   map[string]string{"read": "pol-read"},
		DefaultPolicies: []string{"p1", "p2"},
	}))

	bindings := r.BindingsForAPI("api-a")
	require.Len(t, bindings, 1)
	assert.Equal(t, []string{"p1", "p2"}, bindings[0].DefaultPolicies)
	assert.Equal(t, map[string]string{"read": "pol-read"}, bindings[0].ScopeToPolicy)

	r.rebuild(idp(ScopeMapping{ScopeToPolicy: map[string]string{"read": "pol-read"}}))

	bindings = r.BindingsForAPI("api-a")
	require.Len(t, bindings, 1)
	assert.Empty(t, bindings[0].DefaultPolicies)
}

func TestDefaultPoliciesForRequest(t *testing.T) {
	apiDefaults := []string{"api-pol"}
	binding := &Binding{DefaultPolicies: []string{"idp-pol"}}

	assert.Equal(t, apiDefaults, defaultPoliciesForRequest(apiDefaults, binding))
	assert.Equal(t, binding.DefaultPolicies, defaultPoliciesForRequest(nil, binding))
	assert.Equal(t, binding.DefaultPolicies, defaultPoliciesForRequest([]string{}, binding))
	assert.Equal(t, apiDefaults, defaultPoliciesForRequest(apiDefaults, nil))
	assert.Empty(t, defaultPoliciesForRequest(nil, nil))
	assert.Empty(t, defaultPoliciesForRequest(nil, &Binding{}))

	allocs := testing.AllocsPerRun(100, func() { _ = defaultPoliciesForRequest(nil, binding) })
	assert.Zero(t, allocs)
}

func TestIdPRegistry_JWT_RegistryDefaultPolicies(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	polA, polB, polC := registryDefaultsPolicy(ts), registryDefaultsPolicy(ts), registryDefaultsPolicy(ts)
	scopeRead := map[string]string{"read": polC}

	testCases := []struct {
		name         string
		apiDefaults  []string
		apiScopes    apidef.ScopeClaim
		mapping      ScopeMapping
		idpScopes    string
		claims       jwt.MapClaims
		wantCode     int
		wantPolicies []string
	}{
		{
			name:         "registry defaults apply when the API definition sets none",
			mapping:      ScopeMapping{DefaultPolicies: []string{polA}},
			wantCode:     http.StatusOK,
			wantPolicies: []string{polA},
		},
		{
			name:         "API definition defaults win over the registry's",
			apiDefaults:  []string{polB},
			mapping:      ScopeMapping{DefaultPolicies: []string{polA}},
			wantCode:     http.StatusOK,
			wantPolicies: []string{polB},
		},
		{
			name:         "API definition defaults apply when the registry sets none",
			apiDefaults:  []string{polB},
			mapping:      ScopeMapping{},
			wantCode:     http.StatusOK,
			wantPolicies: []string{polB},
		},
		{
			name:         "mapped scope wins over registry defaults",
			mapping:      ScopeMapping{ScopeToPolicy: scopeRead, DefaultPolicies: []string{polA}},
			claims:       jwt.MapClaims{"scope": "read"},
			wantCode:     http.StatusOK,
			wantPolicies: []string{polC},
		},
		{
			name:         "mapped scope wins over API definition defaults",
			apiDefaults:  []string{polB},
			apiScopes:    apidef.ScopeClaim{ScopeToPolicy: scopeRead},
			mapping:      ScopeMapping{},
			claims:       jwt.MapClaims{"scope": "read"},
			wantCode:     http.StatusOK,
			wantPolicies: []string{polC},
		},
		{
			name:     "empty scope claim is refused with registry defaults",
			mapping:  ScopeMapping{ScopeToPolicy: scopeRead, DefaultPolicies: []string{polA}},
			claims:   jwt.MapClaims{"scope": ""},
			wantCode: http.StatusForbidden,
		},
		{
			name:        "empty scope claim is refused with API definition defaults",
			apiDefaults: []string{polB},
			apiScopes:   apidef.ScopeClaim{ScopeToPolicy: scopeRead},
			mapping:     ScopeMapping{},
			claims:      jwt.MapClaims{"scope": ""},
			wantCode:    http.StatusForbidden,
		},
		{
			name:     "unmapped scope is refused with registry defaults",
			mapping:  ScopeMapping{ScopeToPolicy: scopeRead, DefaultPolicies: []string{polA}},
			claims:   jwt.MapClaims{"scope": "other"},
			wantCode: http.StatusForbidden,
		},
		{
			name:        "unmapped scope is refused with API definition defaults",
			apiDefaults: []string{polB},
			apiScopes:   apidef.ScopeClaim{ScopeToPolicy: scopeRead},
			mapping:     ScopeMapping{},
			claims:      jwt.MapClaims{"scope": "other"},
			wantCode:    http.StatusForbidden,
		},
		{
			name:         "empty scope list gets registry defaults",
			mapping:      ScopeMapping{ScopeToPolicy: scopeRead, DefaultPolicies: []string{polA}},
			claims:       jwt.MapClaims{"scope": []string{}},
			wantCode:     http.StatusOK,
			wantPolicies: []string{polA},
		},
		{
			name:         "empty scope list gets API definition defaults",
			apiDefaults:  []string{polB},
			apiScopes:    apidef.ScopeClaim{ScopeToPolicy: scopeRead},
			mapping:      ScopeMapping{},
			claims:       jwt.MapClaims{"scope": []string{}},
			wantCode:     http.StatusOK,
			wantPolicies: []string{polB},
		},
		{
			name:         "registry defaults apply when the IdP's scope claim is missing",
			mapping:      ScopeMapping{ScopeToPolicy: scopeRead, DefaultPolicies: []string{polA}},
			idpScopes:    "scp",
			claims:       jwt.MapClaims{"scope": "read"},
			wantCode:     http.StatusOK,
			wantPolicies: []string{polA},
		},
		{
			name:         "API definition defaults apply when its scope claim is missing",
			apiDefaults:  []string{polB},
			apiScopes:    apidef.ScopeClaim{ScopeClaimName: "scp", ScopeToPolicy: scopeRead},
			mapping:      ScopeMapping{},
			claims:       jwt.MapClaims{"scope": "read"},
			wantCode:     http.StatusOK,
			wantPolicies: []string{polB},
		},
		{
			name:         "scope under the IdP's scope claim maps",
			mapping:      ScopeMapping{ScopeToPolicy: scopeRead, DefaultPolicies: []string{polA}},
			idpScopes:    "scp",
			claims:       jwt.MapClaims{"scp": "read"},
			wantCode:     http.StatusOK,
			wantPolicies: []string{polC},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			loadRegistryJWTAPI(ts, tc.apiDefaults, tc.apiScopes)
			ts.Gw.idpRegistry.rebuild([]IdP{registryDefaultsIdP("idp-1", registryDefaultsIssuer, tc.idpScopes, tc.mapping)})

			userID := uuid.New()

			_, _ = ts.Run(t, test.TestCase{
				Path:    registryDefaultsPath,
				Headers: map[string]string{"authorization": registryDefaultsToken(registryDefaultsIssuer, userID, tc.claims)},
				Code:    tc.wantCode,
			})

			if tc.wantPolicies != nil {
				assert.Equal(t, tc.wantPolicies, sessionPolicyIDs(ts, userID))
			}
		})
	}
}

func TestIdPRegistry_JWT_DefaultPoliciesPerIdP(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	polA, polD := registryDefaultsPolicy(ts), registryDefaultsPolicy(ts)

	loadRegistryJWTAPI(ts, nil, apidef.ScopeClaim{})
	ts.Gw.idpRegistry.rebuild([]IdP{
		registryDefaultsIdP("idp-partner", "partner-issuer", "", ScopeMapping{DefaultPolicies: []string{polA}}),
		registryDefaultsIdP("idp-internal", "internal-issuer", "", ScopeMapping{DefaultPolicies: []string{polD}}),
	})

	for issuer, want := range map[string]string{"partner-issuer": polA, "internal-issuer": polD} {
		userID := uuid.New()

		_, _ = ts.Run(t, test.TestCase{
			Path:    registryDefaultsPath,
			Headers: map[string]string{"authorization": registryDefaultsToken(issuer, userID, nil)},
			Code:    http.StatusOK,
		})

		assert.Equal(t, []string{want}, sessionPolicyIDs(ts, userID), issuer)
	}
}

func TestIdPRegistry_JWT_RegistryDefaultsChangeUpdatesSession(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	polA, polD := registryDefaultsPolicy(ts), registryDefaultsPolicy(ts)
	userID := uuid.New()
	call := test.TestCase{
		Path:    registryDefaultsPath,
		Headers: map[string]string{"authorization": registryDefaultsToken(registryDefaultsIssuer, userID, nil)},
	}

	bindDefaults := func(defaults ...string) {
		ts.Gw.idpRegistry.rebuild([]IdP{
			registryDefaultsIdP("idp-1", registryDefaultsIssuer, "", ScopeMapping{DefaultPolicies: defaults}),
		})
	}

	loadRegistryJWTAPI(ts, nil, apidef.ScopeClaim{})

	bindDefaults(polA)

	call.Code = http.StatusOK
	_, _ = ts.Run(t, call)
	assert.Equal(t, []string{polA}, sessionPolicyIDs(ts, userID))

	bindDefaults(polA, polD)

	_, _ = ts.Run(t, call)
	assert.Equal(t, []string{polA, polD}, sessionPolicyIDs(ts, userID))

	bindDefaults(polD)

	_, _ = ts.Run(t, call)
	assert.Equal(t, []string{polD}, sessionPolicyIDs(ts, userID))

	bindDefaults()

	call.Code = http.StatusForbidden
	_, _ = ts.Run(t, call)
}

func TestIdPRegistry_JWT_UnresolvableDefaultPolicy(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	codeFor := func(apiDefaults []string, mapping ScopeMapping) int {
		loadRegistryJWTAPI(ts, apiDefaults, apidef.ScopeClaim{})
		ts.Gw.idpRegistry.rebuild([]IdP{registryDefaultsIdP("idp-1", registryDefaultsIssuer, "", mapping)})

		resp, err := ts.Run(t, test.TestCase{
			Path:    registryDefaultsPath,
			Headers: map[string]string{"authorization": registryDefaultsToken(registryDefaultsIssuer, uuid.New(), nil)},
		})
		require.NoError(t, err)

		return resp.StatusCode
	}

	fromAPIDefinition := codeFor([]string{"deleted-policy"}, ScopeMapping{})
	fromRegistry := codeFor(nil, ScopeMapping{DefaultPolicies: []string{"deleted-policy"}})

	assert.NotEqual(t, http.StatusOK, fromAPIDefinition)
	assert.Equal(t, fromAPIDefinition, fromRegistry)
}

func TestIdPRegistry_JWT_OASRegistryDefaultsNotClaimsOnly(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	polA := registryDefaultsPolicy(ts)

	spec := buildJWTTestAPI(registryDefaultsAPIID, true, func(jwtConf *oas.JWT) {
		jwtConf.Source = ""
		jwtConf.CustomClaimValidation = blockingClaimRule("trusted-client")
	})
	spec.Proxy.ListenPath = registryDefaultsPath
	ts.Gw.LoadAPI(spec)
	ts.Gw.idpRegistry.rebuild([]IdP{
		registryDefaultsIdP("idp-1", registryDefaultsIssuer, "", ScopeMapping{DefaultPolicies: []string{polA}}),
	})

	userID := uuid.New()

	_, _ = ts.Run(t, test.TestCase{
		Path: registryDefaultsPath,
		Headers: map[string]string{"authorization": registryDefaultsToken(registryDefaultsIssuer, userID,
			jwt.MapClaims{"client_id": "trusted-client"})},
		Code: http.StatusOK,
	})

	assert.Equal(t, []string{polA}, sessionPolicyIDs(ts, userID))

	_, claimsOnlySession := ts.storedSession(ts.claimsOnlySessionID(registryDefaultsAPIID, userID))
	assert.False(t, claimsOnlySession)
}

func registryDefaultsPolicy(ts *Test) string {
	return ts.CreatePolicy(func(p *user.Policy) {
		p.AccessRights = map[string]user.AccessDefinition{registryDefaultsAPIID: {APIName: registryDefaultsAPIID}}
		p.Partitions = user.PolicyPartitions{Acl: true}
	})
}

func loadRegistryJWTAPI(ts *Test, apiDefaults []string, scopes apidef.ScopeClaim) {
	ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
		spec.APIID = registryDefaultsAPIID
		spec.OrgID = "default"
		spec.UseKeylessAccess = false
		spec.EnableJWT = true
		spec.JWTSigningMethod = RSASign
		spec.JWTSource = ""
		spec.JWTIdentityBaseField = "user_id"
		spec.JWTDefaultPolicies = apiDefaults
		spec.Scopes.JWT = scopes
		spec.Proxy.ListenPath = registryDefaultsPath
	})
}

func registryDefaultsIdP(id, issuer, scopeClaimName string, mapping ScopeMapping) IdP {
	return IdP{
		ID:             id,
		OrgID:          "default",
		Issuer:         issuer,
		JWKSURI:        testHttpJWK,
		ScopeClaimName: scopeClaimName,
		APIMappings:    map[string]ScopeMapping{registryDefaultsAPIID: mapping},
	}
}

func registryDefaultsToken(issuer, userID string, claims jwt.MapClaims) string {
	return CreateJWKToken(func(tok *jwt.Token) {
		tok.Header["kid"] = "12345"

		tokenClaims := tok.Claims.(jwt.MapClaims)
		tokenClaims["user_id"] = userID
		tokenClaims["iss"] = issuer
		tokenClaims["exp"] = time.Now().Add(time.Hour).Unix()

		for name, value := range claims {
			tokenClaims[name] = value
		}
	})
}

func sessionPolicyIDs(ts *Test, userID string) []string {
	keyID := fmt.Sprintf("%x", md5.Sum([]byte(userID)))

	session, found := ts.Gw.GlobalSessionManager.SessionDetail("default", ts.Gw.generateToken("default", keyID), false)
	if !found {
		return nil
	}

	return session.PolicyIDs()
}
