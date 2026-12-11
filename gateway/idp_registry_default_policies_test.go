package gateway

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
