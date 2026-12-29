package gateway

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/internal/uuid"
	"github.com/TykTechnologies/tyk/test"
	"github.com/TykTechnologies/tyk/user"
)

var hashKeysModes = map[string]bool{"hash_keys off": false, "hash_keys on": true}

func startOrgQuotaTest(t *testing.T, hashKeys bool) (*Test, string, *APISpec) {
	t.Helper()
	ts := StartTest(func(c *config.Config) {
		c.EnforceOrgQuotas = true
		c.HashKeys = hashKeys
		c.LocalSessionCache.DisableCacheSessionState = false
	})
	t.Cleanup(ts.Close)

	orgID := "org" + uuid.NewHex()
	api := ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
		spec.UseKeylessAccess = false
		spec.OrgID = orgID
		spec.Proxy.ListenPath = "/protected/"
	})[0]

	_, _ = ts.Run(t, test.TestCase{
		Path: "/tyk/org/keys/" + orgID, AdminAuth: true, Method: http.MethodPost, Code: http.StatusOK,
		Data: map[string]interface{}{"quota_max": 100, "quota_remaining": 100, "quota_renewal_rate": 60},
	})
	return ts, orgID, api
}

func createKeyForAPI(ts *Test, orgID string, api *APISpec) string {
	_, key := ts.CreateSession(func(s *user.SessionState) {
		s.OrgID = orgID
		s.AccessRights = map[string]user.AccessDefinition{api.APIID: {APIID: api.APIID, APIName: api.Name}}
	})
	return key
}

// The organisation quota session and API key sessions are cached locally. An
// organisation ID presented as a token must never authenticate.
func TestOrgSessionIsNotAnAPIKey(t *testing.T) {
	for name, hashKeys := range hashKeysModes {
		t.Run(name, func(t *testing.T) {
			ts, orgID, api := startOrgQuotaTest(t, hashKeys)
			key := createKeyForAPI(ts, orgID, api)

			_, _ = ts.Run(t, []test.TestCase{
				{Path: "/protected/", Code: http.StatusUnauthorized},
				{Path: "/protected/", Headers: map[string]string{"Authorization": "not-a-real-key-12345"}, Code: http.StatusForbidden},
				{Path: "/protected/", Headers: map[string]string{"Authorization": orgID}, Code: http.StatusForbidden},
				{Path: "/protected/", Headers: map[string]string{"Authorization": key}, Code: http.StatusOK},
			}...)

			_, _ = ts.Run(t, test.TestCase{
				Path: "/protected/", Headers: map[string]string{"Authorization": orgID}, Code: http.StatusForbidden,
			})

			// Guards against a vacuous pass: if the organisation session was never
			// loaded (e.g. RPC emergency mode left on by another test), there is
			// nothing for the token to collide with.
			spec := ts.Gw.getApiSpec(api.APIID)
			spec.RLock()
			noSession := spec.OrgHasNoSession
			spec.RUnlock()
			require.False(t, noSession, "organisation session was not loaded")
		})
	}
}

// Updating an organisation must still reach a gateway that has its session cached.
// With hash_keys on, organisation updates have never cleared this cache: the
// flush carries the hashed organisation ID while the entry is keyed by the raw one.
// That is unchanged here, so only hash_keys off is asserted.
func TestOrgUpdateInvalidatesCachedOrgSession(t *testing.T) {
	ts, orgID, api := startOrgQuotaTest(t, false)
	key := createKeyForAPI(ts, orgID, api)
	auth := map[string]string{"Authorization": key}

	_, _ = ts.Run(t, []test.TestCase{
		{Path: "/protected/", Headers: auth, Code: http.StatusOK},
		{
			Path: "/tyk/org/keys/" + orgID, AdminAuth: true, Method: http.MethodPut, Code: http.StatusOK,
			Data: map[string]interface{}{"quota_max": 100, "quota_remaining": 100, "quota_renewal_rate": 60, "is_inactive": true},
		},
		{Path: "/protected/", Headers: auth, Code: http.StatusForbidden},
	}...)
}

// Revoking a key must still evict it from the local cache.
func TestKeyDeletionInvalidatesCachedKeySession(t *testing.T) {
	for name, hashKeys := range hashKeysModes {
		t.Run(name, func(t *testing.T) {
			ts, orgID, api := startOrgQuotaTest(t, hashKeys)
			key := createKeyForAPI(ts, orgID, api)
			auth := map[string]string{"Authorization": key}

			_, _ = ts.Run(t, []test.TestCase{
				{Path: "/protected/", Headers: auth, Code: http.StatusOK},
				{Path: "/tyk/keys/" + key, AdminAuth: true, Method: http.MethodDelete, Code: http.StatusOK},
				{Path: "/protected/", Headers: auth, Code: http.StatusForbidden},
			}...)
		})
	}
}

// Other gateways learn about an organisation update through the key space flush
// signal; it must evict the organisation session from its own cache too.
func TestKeySpaceFlushEvictsCachedOrgSession(t *testing.T) {
	ts, orgID, _ := startOrgQuotaTest(t, false)

	ts.Gw.OrgSessionCache.Set(orgID, user.SessionState{OrgID: orgID}, 0)
	ts.Gw.handleKeySpaceEventCacheFlush(orgID)

	_, found := ts.Gw.OrgSessionCache.Get(orgID)
	assert.False(t, found, "organisation session still cached after the flush signal")
}
