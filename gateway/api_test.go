package gateway

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/ioutil"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/storage/persistent/model"
	temporalmodel "github.com/TykTechnologies/storage/temporal/model"
	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/apidef/oas"
	"github.com/TykTechnologies/tyk/certs"
	"github.com/TykTechnologies/tyk/config"
	internalmodel "github.com/TykTechnologies/tyk/internal/model"
	"github.com/TykTechnologies/tyk/internal/uuid"
	"github.com/TykTechnologies/tyk/pkg/identifier"
	"github.com/TykTechnologies/tyk/storage"
	"github.com/TykTechnologies/tyk/test"
	"github.com/TykTechnologies/tyk/user"
)

func getStrPointer(str string) *string {
	return &str
}

const apiTestDef = `{
	"api_id": "1",
	"definition": {
		"location": "header",
		"key": "version"
	},
	"auth": {"auth_header_name": "authorization"},
	"version_data": {
		"versions": {
			"v1": {"name": "v1"}
		}
	},
	"proxy": {
		"listen_path": "/v1",
		"target_url": "` + TestHttpAny + `"
	}
}`

const defaultTestPol = `{
"ID": "default-test",
"rate": 1000,
"per": 1,
"quota_max": 100,
"quota_renewal_rate": 60,
"access_rights": {
"41433797848f41a558c1573d3e55a410": {
"api_name": "My API",
"api_id": "41433797848f41a558c1573d3e55a410",
"versions": [
"Default"
]
}
},
"org_id": "54de205930c55e15bd000001",
"hmac_enabled": false

}`

func TestPolicyAPI(t *testing.T) {
	ts := StartTest(func(cnf *config.Config) {
		cnf.Policies.PolicyPath = "."
		cnf.Policies.PolicySource = "file"
		cnf.AllowUnsafePolicyIds = true
	})

	defer ts.Close()
	ts.Gw.BuildAndLoadAPI()

	// test non existing policy
	_, _ = ts.Run(t, test.TestCase{
		Path: "/tyk/policies/not-here", AdminAuth: true, Method: "GET", BodyMatch: `{"status":"error","message":"Policy not found"}`, Code: http.StatusNotFound,
	})
	// create new policy
	_, _ = ts.Run(t, test.TestCase{
		Path: "/tyk/policies/default-test", AdminAuth: true, Method: "POST", Data: defaultTestPol, BodyMatch: `{"key":"default-test","status":"ok","action":"added"}`,
	})
	_, _ = ts.Run(t, test.TestCase{
		Path: "/tyk/policies/default-test", AdminAuth: true, Method: "GET", BodyMatch: `{"status":"error","message":"Policy not found"}`, Code: http.StatusNotFound,
	})
	ts.Gw.DoReload()
	_, _ = ts.Run(t, test.TestCase{
		Path: "/tyk/policies/default-test", AdminAuth: true, Method: "GET", Code: http.StatusOK,
	})
	_, _ = ts.Run(t, test.TestCase{
		Path: "/tyk/policies/default-test", AdminAuth: true, Method: "PUT", Data: defaultTestPol, BodyMatch: `{"key":"default-test","status":"ok","action":"modified"}`,
	})
	// policy still should not be reverted
	_, _ = ts.Run(t, test.TestCase{
		Path: "/tyk/policies/not-here", AdminAuth: true, Method: "GET", BodyMatch: `{"status":"error","message":"Policy not found"}`, Code: http.StatusNotFound,
	})
	ts.Gw.DoReload()
	// after reload should revert policy
	_, _ = ts.Run(t, test.TestCase{
		Path: "/tyk/policies/default-test", AdminAuth: true, Method: "GET", Code: http.StatusOK,
	})
	_, _ = ts.Run(t, test.TestCase{
		Path: "/tyk/policies/default-test", AdminAuth: true, Method: "DELETE", BodyMatch: `{"key":"default-test","status":"ok","action":"deleted"}`,
	})
	// even we delete policy should be reverted before we reload
	_, _ = ts.Run(t, test.TestCase{
		Path: "/tyk/policies/default-test", AdminAuth: true, Method: "GET", Code: http.StatusOK,
	})
	ts.Gw.DoReload()
	_, _ = ts.Run(t, test.TestCase{
		Path: "/tyk/policies/not-here", AdminAuth: true, Method: "GET", BodyMatch: `{"status":"error","message":"Policy not found"}`, Code: http.StatusNotFound,
	})

	t.Run("fails if no MID and no ID is provided", func(t *testing.T) {
		_, _ = ts.Run(t, test.TestCase{
			Path:      "/tyk/policies",
			Method:    http.MethodPost,
			AdminAuth: true,
			Data:      serializePolicy(t, user.Policy{}),
			Code:      http.StatusBadRequest,
			BodyMatch: `{"status":"error","message":"Unable to create policy without id."}`,
		})
	})

	t.Run("fails if invalid MID and no ID is provided", func(t *testing.T) {
		_, _ = ts.Run(t, test.TestCase{
			Path:      "/tyk/policies",
			Method:    http.MethodPost,
			AdminAuth: true,
			Data:      serializePolicy(t, user.Policy{MID: "invalid"}),
			Code:      http.StatusBadRequest,
			BodyMatch: `{"status":"error","message":"Request malformed"}`,
		})
	})

	t.Run("fails if invalid config is provided", func(t *testing.T) {
		ts.setTestScopeConfig(t, func(cnf *config.Config) {
			cnf.Policies.PolicyPath = "/etc/hosts"
		})

		_, _ = ts.Run(t, test.TestCase{
			Path:      "/tyk/policies",
			Method:    http.MethodPost,
			AdminAuth: true,
			Data:      serializePolicy(t, user.Policy{MID: model.NewObjectID()}),
			Code:      http.StatusInternalServerError,
			BodyMatch: `{"status":"error","message":"Unable to access policy storage."}`,
		})
	})

	t.Run("post does not fail ID is provided", func(t *testing.T) {
		_, _ = ts.Run(t, test.TestCase{
			Path:      "/tyk/policies",
			Method:    http.MethodPost,
			AdminAuth: true,
			Data:      serializePolicy(t, user.Policy{ID: "test"}),
			Code:      http.StatusOK,
		})
	})

	t.Run("GET does not fail if existent policy has broken ID", func(t *testing.T) {
		invalidURLID := "invalid@id"

		ts.CreatePolicy(func(p *user.Policy) {
			p.ID = "invalid@id"
		})

		_, err := ts.Run(t, test.TestCase{
			Path:      "/tyk/policies/" + invalidURLID,
			Method:    http.MethodGet,
			AdminAuth: true,
			Code:      http.StatusOK,
		})

		assert.NoError(t, err)
	})

	t.Run("fails create/update if ID contains invalid characters", func(t *testing.T) {
		ts.setTestScopeConfig(t, func(cnf *config.Config) {
			cnf.AllowUnsafePolicyIds = false
		})

		invalidBodyPol := user.Policy{
			ID:           "invalid/id",
			Rate:         100,
			Per:          1,
			OrgID:        "54de205930c55e15bd000001",
			AccessRights: make(map[string]user.AccessDefinition),
		}

		_, err := ts.Run(t, test.TestCase{
			Path:      "/tyk/policies",
			Method:    http.MethodPost,
			AdminAuth: true,
			Data:      serializePolicy(t, invalidBodyPol),
			Code:      http.StatusBadRequest,
			BodyMatch: identifier.ErrInvalidCustomPolicyId.Error(),
		})
		assert.NoError(t, err)

		validID := "valid-id"

		_, err = ts.Run(t, test.TestCase{
			Path:      "/tyk/policies/" + validID,
			Method:    http.MethodPut,
			AdminAuth: true,
			Data:      serializePolicy(t, invalidBodyPol), // sending "invalid/id" in body
			Code:      http.StatusBadRequest,
			BodyMatch: identifier.ErrInvalidCustomPolicyId.Error(),
		})
		assert.NoError(t, err)
	})

	t.Run("does not fail on create/update if ID contains invalid characters and when AllowUnsafePolicyIds=true", func(t *testing.T) {
		ts.setTestScopeConfig(t, func(cnf *config.Config) {
			cnf.AllowUnsafePolicyIds = true
		})

		t.Cleanup(func() {
			_ = ts.Gw.removePersistentPolicyById("invalid@id") //nolint:errcheck
		})

		invalidBodyPol := user.Policy{
			ID:           "invalid@id",
			Rate:         100,
			Per:          1,
			OrgID:        "54de205930c55e15bd000001",
			AccessRights: make(map[string]user.AccessDefinition),
		}

		_, err := ts.Run(t, test.TestCase{
			Path:      "/tyk/policies",
			Method:    http.MethodPost,
			AdminAuth: true,
			Data:      serializePolicy(t, invalidBodyPol),
			Code:      http.StatusOK,
		})
		assert.NoError(t, err)

		_, err = ts.Run(t, test.TestCase{
			Path:      "/tyk/policies/invalid@id",
			Method:    http.MethodPut,
			AdminAuth: true,
			Data:      serializePolicy(t, invalidBodyPol),
			Code:      http.StatusOK,
		})
		assert.NoError(t, err)
	})
}

func serializePolicy(t *testing.T, pol user.Policy) string {
	t.Helper()

	data, err := json.Marshal(pol)
	assert.NoError(t, err)

	return string(data)
}

func TestHealthCheckEndpoint(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	globalConf := ts.Gw.GetConfig()
	globalConf.HealthCheck.EnableHealthChecks = true
	ts.Gw.SetConfig(globalConf)

	ts.Gw.BuildAndLoadAPI()

	_, _ = ts.Run(t, []test.TestCase{
		{Path: "/tyk/health/?api_id=test", AdminAuth: true, Code: 200},
		{Path: "/tyk/health/?api_id=unknown", AdminAuth: true, Code: 404, BodyMatch: `"message":"API ID not found"`},
	}...)
}

func TestApiHandlerPostDupPath(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	type testCase struct {
		APIID, ListenPath string
	}

	assertListenPaths := func(t *testing.T, tests []testCase) {
		t.Helper()
		for _, tc := range tests {
			s := ts.Gw.getApiSpec(tc.APIID)
			if want, got := tc.ListenPath, s.Proxy.ListenPath; want != got {
				t.Errorf("API spec %s want path %s, got %s", "2", want, got)
			}
		}
	}

	t.Run("Sequential order", func(t *testing.T) {
		// Load initial API
		ts.Gw.BuildAndLoadAPI(
			func(spec *APISpec) { spec.APIID = "1" },
		)

		ts.Gw.BuildAndLoadAPI(
			func(spec *APISpec) { spec.APIID = "1" },
			func(spec *APISpec) { spec.APIID = "2" },
			func(spec *APISpec) { spec.APIID = "3" },
		)

		assertListenPaths(t, []testCase{
			// Should retain original API
			{"1", "/sample"},
			{"2", "/sample-2"},
			{"3", "/sample-3"},
		})
	})

	t.Run("Should re-order", func(t *testing.T) {
		ts.Gw.BuildAndLoadAPI(
			func(spec *APISpec) {
				spec.APIID = "2"
			},
			func(spec *APISpec) {
				spec.APIID = "3"
			},
		)

		assertListenPaths(t, []testCase{
			{"2", "/sample-2"},
			{"3", "/sample-3"},
		})
	})

	t.Run("Restore original order", func(t *testing.T) {
		ts.Gw.BuildAndLoadAPI(
			func(spec *APISpec) { spec.APIID = "1" },
			func(spec *APISpec) {
				spec.APIID = "2"
			},
			func(spec *APISpec) {
				spec.APIID = "3"
			},
		)

		assertListenPaths(t, []testCase{
			// Since API was not loaded previously first it has prefixed id
			{"1", "/sample-1"},
			{"2", "/sample-2"},
			{"3", "/sample-3"},
		})
	})
}

func TestKeyHandler(t *testing.T) {
	t.Skip() // DeleteAllKeys interferes with other tests.

	ts := StartTest(nil)
	defer ts.Close()

	ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
		spec.UseKeylessAccess = false
		spec.Auth.UseParam = true
	})

	// Access right not specified
	masterKey := CreateStandardSession()
	masterKeyJSON := test.MarshalJSON(t)(masterKey)
	//TestTykMakeHTTPRequest
	// with access
	withAccess := CreateStandardSession()
	withAccess.AccessRights = map[string]user.AccessDefinition{"test": {
		APIID: "test", Versions: []string{"v1"},
	}}
	withAccessJSON := test.MarshalJSON(t)(withAccess)

	ts.Gw.policies.Add(user.Policy{
		Active:           true,
		QuotaMax:         5,
		QuotaRenewalRate: 300,
		AccessRights: map[string]user.AccessDefinition{"test": {
			APIID: "test", Versions: []string{"v1"},
		}},
		OrgID: "default",
		ID:    "abc_policy",
	})

	withPolicy := CreateStandardSession()
	withoutPolicyJSON := test.MarshalJSON(t)(withPolicy)

	withPolicy.ApplyPolicies = []string{
		"abc_policy",
	}
	withPolicyJSON := test.MarshalJSON(t)(withPolicy)

	// with invalid policy
	withBadPolicy := CreateStandardSession()
	withBadPolicy.AccessRights = map[string]user.AccessDefinition{"test": {
		APIID: "test", Versions: []string{"v1"},
	}}
	withBadPolicy.ApplyPolicies = []string{
		"xyz_policy",
	}
	withBadPolicyJSON := test.MarshalJSON(t)(withBadPolicy)

	withUnknownAPI := CreateStandardSession()
	withUnknownAPI.AccessRights = map[string]user.AccessDefinition{"unknown": {
		APIID: "unknown", Versions: []string{"v1"},
	}}
	withUnknownAPIJSON := test.MarshalJSON(t)(withUnknownAPI)

	t.Run("Create key", func(t *testing.T) {
		_, _ = ts.Run(t, []test.TestCase{
			// Master keys should be disabled by default
			{Method: "POST", Path: "/tyk/keys/create", Data: string(masterKeyJSON), AdminAuth: true, Code: 400, BodyMatch: "Failed to create key, keys must have at least one Access Rights record set."},
			{Method: "POST", Path: "/tyk/keys/create", Data: string(withAccessJSON), AdminAuth: true, Code: 200},
		}...)
	})

	t.Run("Create key with policy", func(t *testing.T) {
		keyID := uuid.New()

		_, _ = ts.Run(t, []test.TestCase{
			{
				Method:    "POST",
				Path:      "/tyk/keys/create",
				Data:      string(withoutPolicyJSON),
				AdminAuth: true,
				Code:      400,
			},
			{
				Method:    "POST",
				Path:      "/tyk/keys/create",
				Data:      string(withPolicyJSON),
				AdminAuth: true,
				Code:      200,
			},
			{
				Method:    "POST",
				Path:      "/tyk/keys/create",
				Data:      string(withBadPolicyJSON),
				AdminAuth: true,
				Code:      500,
			},
			{
				Method:    "POST",
				Path:      "/tyk/keys/" + keyID,
				Data:      string(withPolicyJSON),
				AdminAuth: true,
				Code:      200,
			},
			{
				Method: "GET",
				Path:   "/sample/?authorization=wrong_key_id",
				Code:   403,
			},
			{
				Method: "GET",
				Path:   "/sample/?authorization=" + keyID,
				Code:   200,
			},
			{
				Method:    "GET",
				Path:      "/tyk/keys/" + keyID + "?api_id=test",
				AdminAuth: true,
				Code:      200,
				BodyMatch: `"quota_max":5`,
			},
			{
				Method:    "GET",
				Path:      "/tyk/keys/" + keyID + "?api_id=test",
				AdminAuth: true,
				Code:      200,
				BodyMatch: `"quota_remaining":4`,
			},
		}...)

		ts.Gw.GlobalSessionManager.Store().DeleteAllKeys()
	})

	_, knownKey := ts.CreateSession(func(s *user.SessionState) {
		s.AccessRights = map[string]user.AccessDefinition{"test": {
			APIID: "test", Versions: []string{"v1"},
		}}
	})

	_, unknownOrgKey := ts.CreateSession(func(s *user.SessionState) {
		s.OrgID = "dummy"
		s.AccessRights = map[string]user.AccessDefinition{"test": {
			APIID: "test", Versions: []string{"v1"},
		}}
	})

	t.Run("Get key", func(t *testing.T) {
		_, _ = ts.Run(t, []test.TestCase{
			{Method: "GET", Path: "/tyk/keys/unknown", AdminAuth: true, Code: 404},
			{Method: "GET", Path: "/tyk/keys/" + knownKey, AdminAuth: true, Code: 200},
			{Method: "GET", Path: "/tyk/keys/" + knownKey + "?api_id=test", AdminAuth: true, Code: 200},
			{Method: "GET", Path: "/tyk/keys/" + knownKey + "?api_id=unknown", AdminAuth: true, Code: 200},
		}...)
	})

	t.Run("List keys", func(t *testing.T) {
		_, _ = ts.Run(t, []test.TestCase{
			{Method: "GET", Path: "/tyk/keys/", AdminAuth: true, Code: 200, BodyMatch: knownKey},
			{Method: "GET", Path: "/tyk/keys/?api_id=test&filter=default", AdminAuth: true, Code: 200, BodyMatch: knownKey},
			{Method: "GET", Path: "/tyk/keys/?api_id=test&filter=wrong_org", AdminAuth: true, Code: 200, BodyNotMatch: knownKey},
		}...)

		globalConf := ts.Gw.GetConfig()
		globalConf.HashKeyFunction = ""
		ts.Gw.SetConfig(globalConf)
		_, keyWithoutHash := ts.CreateSession(func(s *user.SessionState) {
			s.AccessRights = map[string]user.AccessDefinition{"test": {
				APIID: "test", Versions: []string{"v1"},
			}}
		})

		assert := func(response *http.Response, expected []string) {
			var keys apiAllKeys
			_ = json.NewDecoder(response.Body).Decode(&keys)
			actual := keys.APIKeys

			sort.Strings(expected)
			sort.Strings(actual)

			if !reflect.DeepEqual(expected, actual) {
				t.Errorf("Expected %v, actual %v", expected, actual)
			}
		}

		t.Run(`filter=""`, func(t *testing.T) {
			resp, _ := ts.Run(t, test.TestCase{Method: "GET", Path: "/tyk/keys/", AdminAuth: true, Code: 200, BodyMatch: knownKey})
			expected := []string{knownKey, unknownOrgKey, keyWithoutHash}
			assert(resp, expected)
		})

		t.Run(`filter=orgID`, func(t *testing.T) {
			resp, _ := ts.Run(t, test.TestCase{Method: "GET", Path: "/tyk/keys/?filter=" + "default", AdminAuth: true, Code: 200, BodyMatch: knownKey})
			expected := []string{knownKey, keyWithoutHash}
			assert(resp, expected)
		})
	})

	t.Run("Update key", func(t *testing.T) {
		_, _ = ts.Run(t, []test.TestCase{
			// Without data
			{Method: "PUT", Path: "/tyk/keys/" + knownKey, AdminAuth: true, Code: 400},
			{Method: "PUT", Path: "/tyk/keys/" + knownKey, Data: string(withAccessJSON), AdminAuth: true, Code: 200},
			{Method: "PUT", Path: "/tyk/keys/" + knownKey, Data: string(withUnknownAPIJSON), AdminAuth: true, Code: 200},
			{Method: "PUT", Path: "/tyk/keys/" + knownKey + "?api_id=test", Data: string(withAccessJSON), AdminAuth: true, Code: 200},
			{Method: "PUT", Path: "/tyk/keys/" + knownKey + "?api_id=none", Data: string(withAccessJSON), AdminAuth: true, Code: 200},
		}...)
	})

	t.Run("Delete key", func(t *testing.T) {
		_, _ = ts.Run(t, []test.TestCase{
			{Method: "DELETE", Path: "/tyk/keys/" + knownKey, AdminAuth: true, Code: 200, BodyMatch: `"action":"deleted"`},
			{Method: "GET", Path: "/tyk/keys/" + knownKey, AdminAuth: true, Code: 404},
		}...)
	})
}

func TestKeyHandler_UpdateKey(t *testing.T) {
	const testAPIID = "testAPIID"

	ts := StartTest(nil)
	defer ts.Close()

	ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
		spec.APIID = testAPIID
		spec.UseKeylessAccess = false
		spec.Auth.UseParam = true
		spec.OrgID = "default"
	})

	pID := ts.CreatePolicy(func(p *user.Policy) {
		p.Partitions.RateLimit = true
		p.Tags = []string{"p1-tag"}
		p.MetaData = map[string]interface{}{
			"p1-meta": "p1-value",
		}
	})

	pID2 := ts.CreatePolicy(func(p *user.Policy) {
		p.Partitions.Quota = true
		p.Tags = []string{"p2-tag"}
		p.MetaData = map[string]interface{}{
			"p2-meta": "p2-value",
		}
	})

	pIdAccess := ts.CreatePolicy(func(p *user.Policy) {
		p.Partitions.Acl = true
		p.AccessRights = map[string]user.AccessDefinition{testAPIID: {
			APIID: testAPIID, Versions: []string{"v1"},
		}}
		p.Tags = []string{"p3-tag"}
		p.MetaData = map[string]interface{}{
			"p3-meta": "p3-value",
		}
	})

	session, key := ts.CreateSession(func(s *user.SessionState) {
		s.ApplyPolicies = []string{pIdAccess, pID}
		s.Tags = []string{"key-tag1", "key-tag2"}
		s.MetaData = map[string]interface{}{
			"key-meta1": "key-value1",
			"key-meta2": "key-value2",
		}
	})

	t.Run("Add policy not enforcing acl", func(t *testing.T) {
		session.ApplyPolicies = append(session.ApplyPolicies, pID2)
		sessionData := test.MarshalJSON(t)(session)
		path := fmt.Sprintf("/tyk/keys/%s", key)

		_, _ = ts.Run(t, []test.TestCase{
			{Method: http.MethodPut, Path: path, Data: sessionData, AdminAuth: true, Code: 200},
		}...)

		sessionState, found := ts.Gw.GlobalSessionManager.SessionDetail("default", key, false)
		_, exists := sessionState.AccessRights[testAPIID]
		if !found || !exists || len(sessionState.ApplyPolicies) != 3 {
			t.Fatal("Adding policy to the list failed")
		}
	})

	t.Run("Remove policy not enforcing acl", func(t *testing.T) {
		session.ApplyPolicies = []string{}
		sessionData := test.MarshalJSON(t)(session)
		path := fmt.Sprintf("/tyk/keys/%s", key)

		_, _ = ts.Run(t, []test.TestCase{
			{Method: http.MethodPut, Path: path, Data: sessionData, AdminAuth: true, Code: 200},
		}...)

		sessionState, found := ts.Gw.GlobalSessionManager.SessionDetail("default", key, false)
		_, exists := sessionState.AccessRights[testAPIID]
		if !found || !exists || len(sessionState.ApplyPolicies) != 0 {
			t.Fatal("Removing policy from the list failed")
		}
	})

	t.Run("Tags on key level", func(t *testing.T) {
		assertTags := func(session *user.SessionState, expected []string) {
			sessionData := test.MarshalJSON(t)(session)
			path := fmt.Sprintf("/tyk/keys/%s", key)

			_, _ = ts.Run(t, []test.TestCase{
				{Method: http.MethodPut, Path: path, Data: sessionData, AdminAuth: true, Code: 200},
			}...)

			sessionState, found := ts.Gw.GlobalSessionManager.SessionDetail(session.OrgID, key, false)

			sort.Strings(sessionState.Tags)
			sort.Strings(expected)

			if !found || !reflect.DeepEqual(expected, sessionState.Tags) {
				t.Fatalf("Expected %v, returned %v", expected, sessionState.Tags)
			}
		}

		t.Run("Add", func(t *testing.T) {
			expected := []string{"p1-tag", "p2-tag", "p3-tag", "key-tag1", "key-tag2"}
			session.ApplyPolicies = []string{pID, pID2, pIdAccess}
			assertTags(session, expected)
		})

		t.Run("Make unique", func(t *testing.T) {
			expected := []string{"p1-tag", "p2-tag", "p3-tag", "key-tag1", "key-tag2"}
			session.ApplyPolicies = []string{pID, pID2, pIdAccess}
			session.Tags = append(session.Tags, "p1-tag", "key-tag1")
			assertTags(session, expected)
		})

		t.Run("Remove", func(t *testing.T) {
			expected := []string{"p1-tag", "p2-tag", "p3-tag", "key-tag2"}
			session.ApplyPolicies = []string{pID, pID2, pIdAccess}
			session.Tags = []string{"key-tag2"}
			assertTags(session, expected)
		})

	})

	t.Run("MetaData on key level", func(t *testing.T) {
		assertMetaData := func(session *user.SessionState, expected map[string]interface{}) {
			sessionData := test.MarshalJSON(t)(session)
			path := fmt.Sprintf("/tyk/keys/%s", key)

			_, _ = ts.Run(t, []test.TestCase{
				{Method: http.MethodPut, Path: path, Data: sessionData, AdminAuth: true, Code: 200},
			}...)

			sessionState, found := ts.Gw.GlobalSessionManager.SessionDetail(session.OrgID, key, false)

			if !found || !reflect.DeepEqual(expected, sessionState.MetaData) {
				t.Fatalf("Expected %v, returned %v", expected, sessionState.MetaData)
			}
		}

		t.Run("Add", func(t *testing.T) {
			expected := map[string]interface{}{
				"p1-meta":   "p1-value",
				"p2-meta":   "p2-value",
				"p3-meta":   "p3-value",
				"key-meta1": "key-value1",
				"key-meta2": "key-value2",
			}
			session.ApplyPolicies = []string{pID, pID2, pIdAccess}
			assertMetaData(session, expected)
		})

		t.Run("Make unique", func(t *testing.T) {
			expected := map[string]interface{}{
				"p1-meta":   "p1-value",
				"p2-meta":   "p2-value",
				"p3-meta":   "p3-value",
				"key-meta1": "key-value1",
				"key-meta2": "key-value2",
			}
			session.ApplyPolicies = []string{pID, pID2, pIdAccess}
			assertMetaData(session, expected)
		})

		t.Run("Remove", func(t *testing.T) {
			expected := map[string]interface{}{
				"p1-meta":   "p1-value",
				"p2-meta":   "p2-value",
				"p3-meta":   "p3-value",
				"key-meta2": "key-value2",
			}
			session.ApplyPolicies = []string{pID, pID2, pIdAccess}
			session.MetaData = map[string]interface{}{
				"key-meta2": "key-value2",
			}
			assertMetaData(session, expected)
		})
	})
}

func BenchmarkKeyHandler_CreateKeyHandler(b *testing.B) {
	ts := StartTest(nil)

	defer ts.Close()

	apiID := "testAPIID"
	secondAPIID := "secondAPI"
	ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
		spec.APIID = apiID
		spec.OrgID = "default"
		spec.Proxy.ListenPath = "/my-api"
		spec.UseKeylessAccess = false
	})
	ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
		spec.APIID = secondAPIID
		spec.OrgID = "default"
		spec.Proxy.ListenPath = "/my-api"
		spec.UseKeylessAccess = false
	})

	pid := ts.CreatePolicy(func(p *user.Policy) {
		p.OrgID = "default"
		p.QuotaMax = 1
		p.AccessRights = map[string]user.AccessDefinition{
			"test": {
				APIID:          apiID,
				AllowanceScope: "scope1",
			},
			"second": {
				APIID:          secondAPIID,
				AllowanceScope: "scope1",
			},
		}
	})

	session := user.SessionState{
		ApplyPolicies: []string{pid},
	}
	jsonData, err := json.Marshal(session)
	require.NoError(b, err)

	require.NoError(b, err)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req, err := http.NewRequest(http.MethodPost, "", bytes.NewBuffer(jsonData))
		require.NoError(b, err)
		recorder := httptest.NewRecorder()
		ts.Gw.createKeyHandler(recorder, req)
		assert.Equal(b, 200, recorder.Code)
	}
}

func TestKeyHandler_DeleteKeyWithQuota(t *testing.T) {
	const testAPIID = "testAPIID"
	const orgId = "default"

	hashCases := []struct {
		name     string
		hashKeys bool
	}{
		{
			name:     "Key Hashing disabled",
			hashKeys: false,
		},
		{
			name:     "Key hashing enabled",
			hashKeys: true,
		},
	}

	resetQuotaTestCases := []struct {
		name       string
		resetQuota bool
		quotaFound bool
	}{
		{
			name:       "Reset quota",
			resetQuota: true,
			quotaFound: false,
		},
		{
			name:       "Do not reset quota",
			resetQuota: false,
			quotaFound: true,
		},
	}

	for _, quotaTc := range resetQuotaTestCases {
		t.Run(quotaTc.name, func(t *testing.T) {
			for _, tc := range hashCases {
				t.Run(tc.name, func(t *testing.T) {
					ts := StartTest(func(globalConf *config.Config) {
						globalConf.HashKeys = tc.hashKeys
					})
					defer ts.Close()

					ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
						spec.APIID = testAPIID
						spec.UseKeylessAccess = false
						//	spec.Auth.UseParam = true
						spec.OrgID = orgId
						spec.Proxy.ListenPath = "/my-api"
					})

					pID := ts.CreatePolicy(func(p *user.Policy) {
						p.QuotaMax = 1
						p.AccessRights = map[string]user.AccessDefinition{testAPIID: {
							APIID: testAPIID,
						}}
					})

					_, key := ts.CreateSession(func(s *user.SessionState) {
						s.ApplyPolicies = []string{pID}

					})

					authHeaders := map[string]string{
						"authorization": key,
					}

					// consume api so quota is decreased
					_, _ = ts.Run(t, []test.TestCase{
						// Without data
						{Method: "GET", Path: "/my-api", Headers: authHeaders, Code: 200},
						{Method: "GET", Path: "/my-api", Headers: authHeaders, Code: 403},
					}...)

					// remove the key, but not always the quota key
					ts.Gw.handleDeleteKey(key, orgId, "-1", quotaTc.resetQuota)

					// we might remove the key, but for rpc sometimes we just remove the key and not the quota
					// so we can get the updated key and still preserving the quota count
					_, err := ts.Gw.DefaultQuotaStore.Store().GetRawKey("quota-" + storage.HashKey(key, tc.hashKeys))
					found := err == nil
					assert.Equal(t, quotaTc.quotaFound, found)
				})
			}
		})
	}

}

func TestUpdateKeyWithCert(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	apiId := "MTLSApi"
	pID := ts.CreatePolicy(func(p *user.Policy) {
		p.AccessRights = map[string]user.AccessDefinition{apiId: {
			APIID: apiId, Versions: []string{"v1"},
		}}
	})

	ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
		spec.APIID = apiId
		spec.UseKeylessAccess = false
		spec.Auth.UseCertificate = true
		spec.OrgID = "default"
		spec.UseStandardAuth = true
		spec.AuthConfigs = map[string]apidef.AuthConfig{
			"authToken": {UseCertificate: true},
		}
	})

	t.Run("Update key with valid cert", func(t *testing.T) {
		// create cert
		clientCertPem, _, _, _ := certs.GenCertificate(&x509.Certificate{}, false)
		certID, _ := ts.Gw.CertificateManager.Add(clientCertPem, "")
		defer ts.Gw.CertificateManager.Delete(certID, "")

		// new valid cert
		newClientCertPem, _, _, _ := certs.GenCertificate(&x509.Certificate{}, false)
		newCertID, _ := ts.Gw.CertificateManager.Add(newClientCertPem, "")
		defer ts.Gw.CertificateManager.Delete(newCertID, "")

		// create session base and set cert
		session, key := ts.CreateSession(func(s *user.SessionState) {
			s.ApplyPolicies = []string{pID}
			s.Certificate = certID
		})

		session.Certificate = newCertID
		sessionData := test.MarshalJSON(t)(session)

		path := fmt.Sprintf("/tyk/keys/%s", key)
		_, _ = ts.Run(t, []test.TestCase{
			{Method: http.MethodPut, Path: path, Data: sessionData, AdminAuth: true, Code: 200},
		}...)
	})

	t.Run("Update key with empty cert", func(t *testing.T) {
		clientCertPem, _, _, _ := certs.GenCertificate(&x509.Certificate{}, false)
		certID, _ := ts.Gw.CertificateManager.Add(clientCertPem, "")

		// create session base and set cert
		session, key := ts.CreateSession(func(s *user.SessionState) {
			s.ApplyPolicies = []string{pID}
			s.AccessRights = map[string]user.AccessDefinition{apiId: {
				APIID: apiId, Versions: []string{"v1"},
			}}
			s.Certificate = certID
		})

		// attempt to set an empty cert
		session.Certificate = ""
		sessionData := test.MarshalJSON(t)(session)

		path := fmt.Sprintf("/tyk/keys/%s", key)
		_, _ = ts.Run(t, []test.TestCase{
			{Method: http.MethodPut, Path: path, Data: sessionData, AdminAuth: true, Code: 400},
		}...)
	})

	t.Run("Update key with invalid cert", func(t *testing.T) {
		clientCertPem, _, _, _ := certs.GenCertificate(&x509.Certificate{}, false)
		certID, _ := ts.Gw.CertificateManager.Add(clientCertPem, "")

		// create session base and set cert
		session, key := ts.CreateSession(func(s *user.SessionState) {
			s.ApplyPolicies = []string{pID}
			s.Certificate = certID
		})

		session.Certificate = "invalid-cert-id"
		sessionData := test.MarshalJSON(t)(session)

		path := fmt.Sprintf("/tyk/keys/%s", key)
		_, _ = ts.Run(t, []test.TestCase{
			{Method: http.MethodPut, Path: path, Data: sessionData, AdminAuth: true, Code: 400},
		}...)
	})
}

func TestKeyHandler_CheckKeysNotDuplicateOnUpdate(t *testing.T) {
	t.Skip() // DeleteAllKeys interferes with other tests.

	ts := StartTest(nil)
	defer ts.Close()

	ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
		spec.UseKeylessAccess = false
		spec.Auth.UseParam = true
	})

	const shortCustomKey = "aaaa"                                     // should be bigger than 24
	const longCustomKey = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" // should be bigger than 24

	cases := []struct {
		Name     string
		KeyName  string
		HashKeys bool
	}{
		{
			Name:     "short,custom,notHashed",
			KeyName:  shortCustomKey,
			HashKeys: false,
		},
		{
			Name:     "short,custom,hashed",
			KeyName:  shortCustomKey,
			HashKeys: true,
		},
		{
			Name:     "long,custom,notHashed",
			KeyName:  longCustomKey,
			HashKeys: false,
		},
		{
			Name:     "long,custom,hashed",
			KeyName:  longCustomKey,
			HashKeys: true,
		},
		{
			Name:     "regular,notHashed",
			HashKeys: false,
		},
		{
			Name:     "regular,hashed",
			HashKeys: true,
		},
	}

	globalConf := ts.Gw.GetConfig()
	globalConf.HashKeyFunction = ""
	ts.Gw.SetConfig(globalConf)

	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			// Deletes keyspace
			ts.Gw.GlobalSessionManager.Store().DeleteAllKeys()

			session := CreateStandardSession()
			session.AccessRights = map[string]user.AccessDefinition{"test": {
				APIID: "test", Versions: []string{"v1"},
			}}

			globalConf := ts.Gw.GetConfig()
			globalConf.HashKeys = tc.HashKeys
			ts.Gw.SetConfig(globalConf)

			keyName := tc.KeyName
			if err := ts.Gw.doAddOrUpdate(ts.Gw.generateToken(session.OrgID, keyName), session, false, tc.HashKeys); err != nil {
				t.Error("Failed to create key, ensure security settings are correct:" + err.Error())
			}

			requestByte := test.MarshalJSON(t)(session)
			r := httptest.NewRequest(http.MethodPut, "/tyk/keys/"+keyName, bytes.NewReader(requestByte))
			ts.Gw.handleAddOrUpdate(keyName, r, tc.HashKeys)

			sessions := ts.Gw.GlobalSessionManager.Sessions("")
			if len(sessions) != 1 {
				t.Errorf("Sessions stored in global manager should be 1. But got: %v", len(sessions))
			}
		})
	}
}

// TestKeyHandler_RejectCustomKeyBelowMinTokenLength guards against the trap
// surfaced in TT-17065: at traffic time CheckSessionAndIdentityForValidKey
// rejects any inbound token where len(key) < MinTokenLength, but the POST
// create path historically accepted custom IDs under that bound and stored
// them, making the key unusable at auth time (403/AKI) with no create-path
// signal. This test locks the create path to return 400 for custom IDs
// strictly below MinTokenLength, while leaving autogenerated creates,
// keys exactly at MinTokenLength, and longer custom IDs untouched.
//
// Together with the operator fix in CheckSessionAndIdentityForValidKey
// (`<=` → `<`), this means the field name "min_token_length" now reads
// as it sounds: a key whose length equals min_token_length is accepted
// at both create and auth time.
func TestKeyHandler_RejectCustomKeyBelowMinTokenLength(t *testing.T) {
	ts := StartTest(func(globalConf *config.Config) {
		globalConf.MinTokenLength = 32
	})
	defer ts.Close()

	ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
		spec.UseKeylessAccess = false
		spec.APIID = "test"
		spec.Auth.AuthHeaderName = "authorization"
	})

	session := CreateStandardSession()
	session.AccessRights = map[string]user.AccessDefinition{"test": {
		APIID: "test", Versions: []string{"Default"},
	}}
	body := test.MarshalJSON(t)(session)

	cases := []struct {
		name     string
		keyID    string
		wantCode int
	}{
		{
			name:     "below_min_token_length_rejected",
			keyID:    "shortid12345678901234567890123", // 31 chars, strictly below 32
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "equal_to_min_token_length_accepted",
			keyID:    "apigeecustomkey0123456789abcdefg", // 32 chars, == MinTokenLength
			wantCode: http.StatusOK,
		},
		{
			name:     "above_min_token_length_accepted",
			keyID:    "apigeecustomkey0123456789abcdefghh", // 34 chars, above MinTokenLength
			wantCode: http.StatusOK,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _ = ts.Run(t, test.TestCase{
				Method:    http.MethodPost,
				Path:      "/tyk/keys/" + tc.keyID,
				Data:      body,
				AdminAuth: true,
				Code:      tc.wantCode,
			})
		})
	}

	// Sanity: autogenerated creates (no custom ID) remain unaffected at
	// MinTokenLength=32 because generateToken produces an envelope above that.
	t.Run("autogenerated_key_unaffected", func(t *testing.T) {
		_, _ = ts.Run(t, test.TestCase{
			Method:    http.MethodPost,
			Path:      "/tyk/keys/create",
			Data:      body,
			AdminAuth: true,
			Code:      http.StatusOK,
		})
	})
}

// TestKeyHandler_DefaultMinTokenLengthFloorOnCreate locks the create path to the
// same effective floor the auth-time gate enforces when min_token_length is
// unset. CheckSessionAndIdentityForValidKey falls back to a minimum of 3 (see
// middleware.go / issue #1681), so without an explicitly configured
// min_token_length a custom ID of length 1-2 must still be rejected at create —
// otherwise it is accepted here yet 403s (AKI) at auth, the exact silent-accept
// trap TT-17065 set out to close, just at the default-config boundary that the
// original create guard left open (reported in TT-17585).
func TestKeyHandler_DefaultMinTokenLengthFloorOnCreate(t *testing.T) {
	ts := StartTest(func(globalConf *config.Config) {
		globalConf.MinTokenLength = 0 // unset -> effective floor of 3
	})
	defer ts.Close()

	ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
		spec.UseKeylessAccess = false
		spec.APIID = "test"
		spec.Auth.AuthHeaderName = "authorization"
	})

	session := CreateStandardSession()
	session.AccessRights = map[string]user.AccessDefinition{"test": {
		APIID: "test", Versions: []string{"Default"},
	}}
	body := test.MarshalJSON(t)(session)

	cases := []struct {
		name     string
		keyID    string
		wantCode int
	}{
		{
			name:     "below_default_floor_rejected",
			keyID:    "ab", // 2 chars, strictly below the default floor of 3
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "equal_to_default_floor_accepted",
			keyID:    "abc", // 3 chars, == default floor
			wantCode: http.StatusOK,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _ = ts.Run(t, test.TestCase{
				Method:    http.MethodPost,
				Path:      "/tyk/keys/" + tc.keyID,
				Data:      body,
				AdminAuth: true,
				Code:      tc.wantCode,
			})
		})
	}
}

func TestHashKeyHandler(t *testing.T) {
	t.Skip() // DeleteAllKeys interferes with other tests.

	conf := func(globalConf *config.Config) {
		// make it to use hashes for Redis keys
		globalConf.HashKeys = true
		// enable hashed keys listing
		globalConf.EnableHashedKeysListing = true
	}
	ts := StartTest(conf)
	defer ts.Close()

	hashTests := []struct {
		hashFunction     string
		expectedHashSize int
		desc             string
	}{
		{"", 8, " Legacy tokens, fallback to murmur32"},
		{storage.HashMurmur32, 8, ""},
		{storage.HashMurmur64, 16, ""},
		{storage.HashMurmur128, 32, ""},
		{storage.HashSha256, 64, ""},
		{"wrong", 16, " Should fallback to murmur64 if wrong alg"},
	}

	for _, tc := range hashTests {
		gwConf := ts.Gw.GetConfig()
		gwConf.HashKeyFunction = tc.hashFunction
		ts.Gw.SetConfig(gwConf)
		ok := ts.Gw.GlobalSessionManager.Store().DeleteAllKeys()
		assert.True(t, ok)

		t.Run(fmt.Sprintf("%sHash fn: %s", tc.desc, tc.hashFunction), func(t *testing.T) {
			ts.testHashKeyHandlerHelper(t, tc.expectedHashSize)
		})
		t.Run(fmt.Sprintf("%sHash fn: %s and Basic Auth", tc.desc, tc.hashFunction), func(t *testing.T) {
			ts.testHashFuncAndBAHelper(t)
		})
	}
}

func TestDisableKeyActionsByUserName(t *testing.T) {
	conf := func(globalConf *config.Config) {
		globalConf.HashKeys = true
		globalConf.EnableHashedKeysListing = true
		globalConf.HashKeyFunction = storage.HashMurmur64
		globalConf.DisableKeyActionsByUsername = true
	}

	ts := StartTest(conf)
	defer ts.Close()

	session := ts.testPrepareBasicAuth(false)
	userName := "defaultuser1"
	res, _ := ts.Run(t, []test.TestCase{
		{
			Method:    http.MethodPost,
			Path:      fmt.Sprintf("/tyk/keys/%s", userName),
			Data:      session,
			AdminAuth: true,
			Code:      http.StatusOK,
		},
	}...)

	sessionToUpdate := session.Clone()
	sessionToUpdate.BasicAuthData.Password = "newpassword"

	resp, err := io.ReadAll(res.Body)
	assert.NoError(t, err)
	apiRes := apiModifyKeySuccess{}
	err = json.Unmarshal(resp, &apiRes)
	assert.NoError(t, err)

	_, _ = ts.Run(t, []test.TestCase{
		{
			Method:    http.MethodGet,
			Path:      fmt.Sprintf("/tyk/keys/%s?username=true&org_id=default", userName),
			AdminAuth: true,
			Code:      http.StatusNotFound,
		},
		// ensure that key is accessible by hash
		{
			Method:    http.MethodGet,
			Path:      fmt.Sprintf("/tyk/keys/%s?hashed=true&org_id=default", apiRes.KeyHash),
			AdminAuth: true,
			Code:      http.StatusOK,
		},
		{
			Method:    http.MethodPut,
			Path:      fmt.Sprintf("/tyk/keys/%s?username=true&org_id=default", userName),
			Data:      sessionToUpdate,
			AdminAuth: true,
			Code:      http.StatusNotFound,
		},
		// ensure that update is possible by hash
		{
			Method:    http.MethodPut,
			Path:      fmt.Sprintf("/tyk/keys/%s?hashed=true&org_id=default", apiRes.KeyHash),
			Data:      sessionToUpdate,
			AdminAuth: true,
			Code:      http.StatusOK,
		},
		{
			Method:    http.MethodDelete,
			Path:      fmt.Sprintf("/tyk/keys/%s?username=true&org_id=default", userName),
			AdminAuth: true,
			Code:      http.StatusNotFound,
		},
		// ensure that delete is possible by hash
		{
			Method:    http.MethodDelete,
			Path:      fmt.Sprintf("/tyk/keys/%s?hashed=true&org_id=default", apiRes.KeyHash),
			AdminAuth: true,
			Code:      http.StatusOK,
		},
	}...)
}
func TestHashKeyHandlerLegacyWithHashFunc(t *testing.T) {
	test.Racy(t) // TODO: TT-5233
	ts := StartTest(nil)
	defer ts.Close()

	globalConf := ts.Gw.GetConfig()

	globalConf.HashKeys = true
	globalConf.EnableHashedKeysListing = true
	// settings to create BA session with legacy key format
	globalConf.HashKeyFunction = ""
	ts.Gw.SetConfig(globalConf)

	// create session with legacy key format
	session := ts.testPrepareBasicAuth(false)

	_, _ = ts.Run(t, []test.TestCase{
		{
			Method:    "POST",
			Path:      "/tyk/keys/defaultuser",
			Data:      session,
			AdminAuth: true,
			Code:      200,
		},
		{
			Method:    "GET",
			Path:      "/tyk/keys/defaultuser?username=true&org_id=default",
			AdminAuth: true,
			Code:      200,
		},
	}...)

	// set custom hashing function and check if we still can get BA session with legacy key format
	globalConf.HashKeyFunction = storage.HashMurmur64
	ts.Gw.SetConfig(globalConf)

	_, _ = ts.Run(t, []test.TestCase{
		{
			Method:    "GET",
			Path:      "/tyk/keys/defaultuser?username=true&org_id=default",
			AdminAuth: true,
			Code:      200,
		},
		{
			Method:    "DELETE",
			Path:      "/tyk/keys/defaultuser?username=true&org_id=default",
			AdminAuth: true,
			Code:      200,
			BodyMatch: `"action":"deleted"`,
		},
	}...)
}

func (ts *Test) testHashKeyHandlerHelper(t *testing.T, expectedHashSize int) {
	t.Helper()
	ts.Gw.BuildAndLoadAPI()

	withAccess := CreateStandardSession()
	withAccess.AccessRights = map[string]user.AccessDefinition{"test": {
		APIID: "test", Versions: []string{"v1"},
	}}
	withAccessJSON := test.MarshalJSON(t)(withAccess)

	myKey := uuid.New()
	myKeyHash := storage.HashKey(ts.Gw.generateToken("default", myKey), ts.Gw.GetConfig().HashKeys)

	if len(myKeyHash) != expectedHashSize {
		t.Errorf("Expected hash size: %d, got %d. Hash: %s. Key: %s", expectedHashSize, len(myKeyHash), myKeyHash, myKey)
	}

	t.Run("Create, get and delete key with key hashing", func(t *testing.T) {
		_, _ = ts.Run(t, []test.TestCase{
			// create key
			{
				Method:    "POST",
				Path:      "/tyk/keys/create",
				Data:      string(withAccessJSON),
				AdminAuth: true,
				Code:      200,
				BodyMatch: `"key_hash"`,
			},
			{
				Method:    "POST",
				Path:      "/tyk/keys",
				Data:      string(withAccessJSON),
				AdminAuth: true,
				Code:      200,
				BodyMatch: `"key_hash"`,
			},
			// create key with custom value
			{
				Method:    "POST",
				Path:      "/tyk/keys/" + myKey,
				Data:      string(withAccessJSON),
				AdminAuth: true,
				Code:      200,
				BodyMatch: fmt.Sprintf(`"key_hash":"%s"`, myKeyHash),
			},
			// Update key by hash value with specifying hashed=true
			{
				Method:    "PUT",
				Path:      "/tyk/keys/" + myKeyHash + "?hashed=true",
				Data:      string(withAccessJSON),
				AdminAuth: true,
				Code:      200,
				BodyMatch: fmt.Sprintf(`"key":"%s"`, myKeyHash),
			},
			// get one key by key name (API specified)
			{
				Method:    "GET",
				Path:      "/tyk/keys/" + myKey + "?api_id=test",
				Data:      string(withAccessJSON),
				AdminAuth: true,
				Code:      200,
			},
			// get one key by hash value with specifying hashed=true (no API specified)
			{
				Method:    "GET",
				Path:      "/tyk/keys/" + myKeyHash + "?hashed=true",
				Data:      string(withAccessJSON),
				AdminAuth: true,
				Code:      200,
			},
			// get one key by hash value with specifying hashed=true (API specified)
			{
				Method:    "GET",
				Path:      "/tyk/keys/" + myKeyHash + "?hashed=true&api_id=test",
				Data:      string(withAccessJSON),
				AdminAuth: true,
				Code:      200,
			},
			// get list of keys' hashes, Wrong API specified (should filter out)
			{
				Method:       "GET",
				Path:         "/tyk/keys?api_id=wrong-api-id",
				Data:         string(withAccessJSON),
				AdminAuth:    true,
				Code:         200,
				BodyNotMatch: myKeyHash,
			},
			// get one key by hash value without specifying hashed=true
			{
				Method:    "GET",
				Path:      "/tyk/keys/" + myKeyHash,
				Data:      string(withAccessJSON),
				AdminAuth: true,
				Code:      404,
			},
			// get list of keys' hashes, no API specified
			{
				Method:    "GET",
				Path:      "/tyk/keys",
				Data:      string(withAccessJSON),
				AdminAuth: true,
				Code:      200,
				BodyMatch: myKeyHash,
			},
			// get list of keys' hashes, API specified
			{
				Method:    "GET",
				Path:      "/tyk/keys?api_id=test",
				Data:      string(withAccessJSON),
				AdminAuth: true,
				Code:      200,
				BodyMatch: myKeyHash,
			},
			// delete one key by hash value with specifying hashed=true
			{
				Method:    "DELETE",
				Path:      "/tyk/keys/" + myKeyHash + "?hashed=true&api_id=test",
				Data:      string(withAccessJSON),
				AdminAuth: true,
				Code:      200,
			},
			// check that key is not present any more
			{
				Method:    "GET",
				Path:      "/tyk/keys/" + myKeyHash + "?hashed=true&api_id=test",
				Data:      string(withAccessJSON),
				AdminAuth: true,
				Code:      404,
			},
		}...)
	})
}

func (ts *Test) testHashFuncAndBAHelper(t *testing.T) {
	t.Helper()
	session := ts.testPrepareBasicAuth(false)

	_, _ = ts.Run(t, []test.TestCase{
		{
			Method: http.MethodPost,
			Path:   "/tyk/keys/defaultuser",
			Data:   session,
			BodyMatchFunc: func(resp []byte) bool {
				keyResp := apiModifyKeySuccess{}
				err := json.Unmarshal(resp, &keyResp)
				assert.NoError(t, err)
				return keyResp.Key == "" && keyResp.KeyHash != ""
			},
			AdminAuth: true,
			Code:      200,
		},
		{
			Method: http.MethodGet,
			Path:   "/tyk/keys/defaultuser?username=true&org_id=default",
			BodyMatchFunc: func(resp []byte) bool {
				keyResp := user.SessionState{}
				err := json.Unmarshal(resp, &keyResp)
				assert.NoError(t, err)
				return keyResp.BasicAuthData.Password == ""
			},
			AdminAuth: true,
			Code:      200,
		},
		{
			Method:    http.MethodDelete,
			Path:      "/tyk/keys/defaultuser?username=true&org_id=default",
			AdminAuth: true,
			Code:      200,
			BodyMatch: `"action":"deleted"`,
		},
	}...)
}

func TestHashKeyListingDisabled(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	globalConf := ts.Gw.GetConfig()
	// make it to use hashes for Redis keys
	globalConf.HashKeys = true
	// disable hashed keys listing
	globalConf.EnableHashedKeysListing = false
	ts.Gw.SetConfig(globalConf)
	ts.Gw.DoReload()

	ts.Gw.BuildAndLoadAPI()

	withAccess := CreateStandardSession()
	withAccess.AccessRights = map[string]user.AccessDefinition{"test": {
		APIID: "test", Versions: []string{"v1"},
	}}
	withAccessJSON := test.MarshalJSON(t)(withAccess)

	myKey := uuid.New()
	myKeyHash := storage.HashKey(ts.Gw.generateToken("default", myKey), ts.Gw.GetConfig().HashKeys)

	// BodyMatch is a regex: the text names the product, the setting and its env var (TT-1790).
	const listingDisabledMsg = `Hashed key listing is disabled in the Gateway config: set enable_hashed_keys_listing to true in tyk\.conf \(or TYK_GW_ENABLEHASHEDKEYSLISTING\)`

	t.Run("Create, get and delete key with key hashing", func(t *testing.T) {
		_, _ = ts.Run(t, []test.TestCase{
			// create key
			{
				Method:    "POST",
				Path:      "/tyk/keys/create",
				Data:      string(withAccessJSON),
				AdminAuth: true,
				Code:      200,
				BodyMatch: `"key_hash"`,
			},
			{
				Method:    "POST",
				Path:      "/tyk/keys",
				Data:      string(withAccessJSON),
				AdminAuth: true,
				Code:      200,
				BodyMatch: `"key_hash"`,
			},
			// create key with custom value
			{
				Method:    "POST",
				Path:      "/tyk/keys/" + myKey,
				Data:      string(withAccessJSON),
				AdminAuth: true,
				Code:      200,
				BodyMatch: fmt.Sprintf(`"key_hash":"%s"`, myKeyHash),
			},
			// get one key by key name (API specified)
			{
				Method:    "GET",
				Path:      "/tyk/keys/" + myKey + "?api_id=test",
				Data:      string(withAccessJSON),
				AdminAuth: true,
				Code:      200,
			},
			// get one key by hash value with specifying hashed=true (no API specified)
			{
				Method:    "GET",
				Path:      "/tyk/keys/" + myKeyHash + "?hashed=true",
				Data:      string(withAccessJSON),
				AdminAuth: true,
				Code:      200,
			},
			// get one key by hash value with specifying hashed=true (API specified)
			{
				Method:    "GET",
				Path:      "/tyk/keys/" + myKeyHash + "?hashed=true&api_id=test",
				Data:      string(withAccessJSON),
				AdminAuth: true,
				Code:      200,
			},
			// get one key by hash value without specifying hashed=true
			{
				Method:    "GET",
				Path:      "/tyk/keys/" + myKeyHash,
				Data:      string(withAccessJSON),
				AdminAuth: true,
				Code:      404,
			},
			// get list of keys' hashes, no API specified
			{
				Method:    "GET",
				Path:      "/tyk/keys",
				Data:      string(withAccessJSON),
				AdminAuth: true,
				Code:      404,
				BodyMatch: listingDisabledMsg,
			},
			// get list of keys' hashes, API specified
			{
				Method:    "GET",
				Path:      "/tyk/keys?api_id=test",
				Data:      string(withAccessJSON),
				AdminAuth: true,
				Code:      404,
				BodyMatch: listingDisabledMsg,
			},
			// delete one key by hash value with specifying hashed=true
			{
				Method:    "DELETE",
				Path:      "/tyk/keys/" + myKeyHash + "?hashed=true&api_id=test",
				Data:      string(withAccessJSON),
				AdminAuth: true,
				Code:      200,
			},
			// check that key is not present any more
			{
				Method:    "GET",
				Path:      "/tyk/keys/" + myKeyHash + "?hashed=true&api_id=test",
				Data:      string(withAccessJSON),
				AdminAuth: true,
				Code:      404,
			},
		}...)
	})
}

func TestKeyHandler_HashingDisabled(t *testing.T) {
	test.Racy(t) // TODO: TT-5524

	ts := StartTest(nil)
	defer ts.Close()

	globalConf := ts.Gw.GetConfig()
	// make it to NOT use hashes for Redis keys
	globalConf.HashKeys = false
	ts.Gw.SetConfig(globalConf)

	ts.Gw.BuildAndLoadAPI()

	withAccess := CreateStandardSession()
	withAccess.AccessRights = map[string]user.AccessDefinition{"test": {
		APIID: "test", Versions: []string{"v1"},
	}}
	withAccessJSON := test.MarshalJSON(t)(withAccess)

	myKeyID := uuid.New()
	token := ts.Gw.generateToken("default", myKeyID)
	myKeyHash := storage.HashKey(token, ts.Gw.GetConfig().HashKeys)

	t.Run("Create, get and delete key with key hashing", func(t *testing.T) {
		_, _ = ts.Run(t, []test.TestCase{
			// create key
			{
				Method:       "POST",
				Path:         "/tyk/keys/create",
				Data:         string(withAccessJSON),
				AdminAuth:    true,
				Code:         200,
				BodyNotMatch: `"key_hash"`,
			},
			{
				Method:       "POST",
				Path:         "/tyk/keys",
				Data:         string(withAccessJSON),
				AdminAuth:    true,
				Code:         200,
				BodyNotMatch: `"key_hash"`,
			},
			// create key with custom key ID
			{
				Method:       "POST",
				Path:         "/tyk/keys/" + myKeyID,
				Data:         string(withAccessJSON),
				AdminAuth:    true,
				Code:         200,
				BodyMatch:    fmt.Sprintf(`"key":"%s"`, token),
				BodyNotMatch: fmt.Sprintf(`"key_hash":"%s"`, myKeyHash),
			},
			// get one key by generated token
			{
				Method:    "GET",
				Path:      "/tyk/keys/" + token,
				AdminAuth: true,
				Code:      200,
			},
			// get one key by hash value with specifying hashed=true (no API specified)
			{
				Method:    "GET",
				Path:      "/tyk/keys/" + myKeyHash + "?hashed=true",
				AdminAuth: true,
				Code:      400,
			},
			// get one key by hash value with specifying hashed=true (API specified)
			{
				Method:    "GET",
				Path:      "/tyk/keys/" + myKeyHash + "?hashed=true&api_id=test",
				AdminAuth: true,
				Code:      400,
			},
			// delete one key by hash value with specifying hashed=true
			{
				Method:    "DELETE",
				Path:      "/tyk/keys/" + myKeyHash + "?hashed=true&api_id=test",
				AdminAuth: true,
				Code:      200,
			},
		}...)
	})
}

func TestSessionLifetimeRespectsKeyExpiration(t *testing.T) {
	const respectingAPI = "respectingAPI"
	const overridingAPI = "overridingAPI"

	ts := StartTest(nil)
	defer ts.Close()

	t.Run("override session lifetime with api level", func(t *testing.T) {
		ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
			spec.APIID = overridingAPI
			spec.UseKeylessAccess = false
			spec.SessionLifetime = 1
			spec.SessionLifetimeRespectsKeyExpiration = false
		})

		_, toBeOverriddenKey := ts.CreateSession(func(s *user.SessionState) {
			s.AccessRights = map[string]user.AccessDefinition{overridingAPI: {
				APIID: overridingAPI,
			}}
		})

		_, _ = ts.Run(t, []test.TestCase{
			{AdminAuth: true, Path: "/tyk/keys/" + toBeOverriddenKey, Code: http.StatusOK, Delay: time.Second},
			{AdminAuth: true, Path: "/tyk/keys/" + toBeOverriddenKey, Code: http.StatusNotFound},
		}...)
	})

	t.Run("respect key expiration", func(t *testing.T) {
		ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
			spec.APIID = respectingAPI
			spec.UseKeylessAccess = false
			spec.SessionLifetime = 1
			spec.SessionLifetimeRespectsKeyExpiration = true
		})

		_, toBeRespectedKey := ts.CreateSession(func(s *user.SessionState) {
			s.AccessRights = map[string]user.AccessDefinition{respectingAPI: {
				APIID: respectingAPI,
			}}
		})

		_, _ = ts.Run(t, []test.TestCase{
			{AdminAuth: true, Path: "/tyk/keys/" + toBeRespectedKey, Code: http.StatusOK, Delay: time.Second},
			{AdminAuth: true, Path: "/tyk/keys/" + toBeRespectedKey, Code: http.StatusOK},
		}...)
	})
}

func TestInvalidateCache(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	ts.Gw.BuildAndLoadAPI()

	_, _ = ts.Run(t, []test.TestCase{
		{Method: "DELETE", Path: "/tyk/cache/test", AdminAuth: true, Code: 200},
		{Method: "DELETE", Path: "/tyk/cache/test/", AdminAuth: true, Code: 200},
	}...)
}

func TestGetOAuthClients(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
		spec.UseOauth2 = true
	})

	oauthRequest := NewClientRequest{
		ClientID:          "test",
		ClientRedirectURI: "http://localhost",
		APIID:             "test",
		ClientSecret:      "secret",
	}
	validOauthRequest := test.MarshalJSON(t)(oauthRequest)

	ts.Run(t, []test.TestCase{
		{Path: "/tyk/oauth/clients/unknown", AdminAuth: true, Code: 404},
		{Path: "/tyk/oauth/clients/test", AdminAuth: true, Code: 200, BodyMatch: `\[\]`},
		{Method: "POST", Path: "/tyk/oauth/clients/create", AdminAuth: true, Data: string(validOauthRequest), Code: 200},
		{Path: "/tyk/oauth/clients/test", AdminAuth: true, Code: 200, BodyMatch: `\[{"client_id":"test"`},
	}...)
}

func TestCreateOAuthClient(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	ts.Gw.BuildAndLoadAPI(
		func(spec *APISpec) {
			spec.UseOauth2 = true
		},
		func(spec *APISpec) {
			spec.APIID = "non_oauth_api"
			spec.UseOauth2 = false
		},
	)

	ts.CreatePolicy(func(p *user.Policy) {
		p.ID = "p1"
		p.AccessRights = map[string]user.AccessDefinition{
			"test": {
				APIID: "test",
			},
		}
	})
	ts.CreatePolicy(func(p *user.Policy) {
		p.ID = "p2"
		p.AccessRights = map[string]user.AccessDefinition{
			"test": {
				APIID: "test",
			},
			"abc": {
				APIID: "abc",
			},
		}
	})

	tests := map[string]struct {
		req       NewClientRequest
		code      int
		bodyMatch string
	}{
		"no api_id but policy_id provided": {
			req: NewClientRequest{
				ClientID: "client_test1",
				PolicyID: "p1",
			},
			code:      http.StatusOK,
			bodyMatch: `client_id":"client_test1"`,
		},
		"no policy_id but api_id provided": {
			req: NewClientRequest{
				ClientID: "client_test2",
				APIID:    "test",
			},
			code:      http.StatusOK,
			bodyMatch: `client_id":"client_test2"`,
		},
		// "both api_id and policy_id provided": {
		// 	req: NewClientRequest{
		// 		PolicyID: "p1",
		// 		APIID:    "test",
		// 	},
		// 	code:      http.StatusBadRequest,
		// 	bodyMatch: "both api_id and policy_id specified",
		// },
		"policy does not exist": {
			req: NewClientRequest{
				PolicyID: "unknown",
			},
			code:      http.StatusBadRequest,
			bodyMatch: "Policy doesn't exist",
		},
		"API does not exist": {
			req: NewClientRequest{
				APIID: "unknown",
			},
			code:      http.StatusBadRequest,
			bodyMatch: "API doesn't exist",
		},
		// "policy should contain only one API": {
		// 	req: NewClientRequest{
		// 		PolicyID: "p2",
		// 	},
		// 	code:      http.StatusBadRequest,
		// 	bodyMatch: "should contain only one API",
		// },
		"API is not OAuth": {
			req: NewClientRequest{
				APIID: "non_oauth_api",
			},
			code:      http.StatusBadRequest,
			bodyMatch: "API is not OAuth2",
		},
	}

	for testName, testData := range tests {
		t.Run(testName, func(t *testing.T) {
			requestData := test.MarshalJSON(t)(testData.req)
			_, _ = ts.Run(
				t,
				test.TestCase{
					Method:    http.MethodPost,
					Path:      "/tyk/oauth/clients/create",
					AdminAuth: true,
					Data:      string(requestData),
					Code:      testData.code,
					BodyMatch: testData.bodyMatch,
				},
			)
		})
	}
}

func TestUpdateOauthClientHandler(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	backupSecretCreator := createOauthClientSecret
	defer func() {
		createOauthClientSecret = backupSecretCreator
	}()

	hardcodedSecret := "MY_HARDCODED_SECRET"
	createOauthClientSecret = func() string {
		return hardcodedSecret
	}

	ts.Gw.BuildAndLoadAPI(
		func(spec *APISpec) {
			spec.UseOauth2 = true
		},
		func(spec *APISpec) {
			spec.APIID = "non_oauth_api"
			spec.UseOauth2 = false
		},
	)

	ts.CreatePolicy(func(p *user.Policy) {
		p.ID = "p1"
		p.AccessRights = map[string]user.AccessDefinition{
			"test": {
				APIID: "test",
			},
		}
	})
	ts.CreatePolicy(func(p *user.Policy) {
		p.ID = "p2"
		p.AccessRights = map[string]user.AccessDefinition{
			"test": {
				APIID: "test",
			},
			"abc": {
				APIID: "abc",
			},
		}
	})

	var b bytes.Buffer

	json.NewEncoder(&b).Encode(NewClientRequest{
		ClientID:    "12345",
		APIID:       "test",
		PolicyID:    "p1",
		Description: "MyOriginalDescription",
	})

	_, _ = ts.Run(
		t,
		test.TestCase{
			Method:    http.MethodPost,
			Path:      "/tyk/oauth/clients/create",
			AdminAuth: true,
			Data:      b.String(),
			Code:      http.StatusOK,
			BodyMatch: `"client_id":"12345"`,
		},
	)

	tests := map[string]struct {
		req          NewClientRequest
		code         int
		bodyMatch    string
		bodyNotMatch string
	}{
		"Update description": {
			req: NewClientRequest{
				ClientID:    "12345",
				APIID:       "test",
				PolicyID:    "p1",
				Description: "Updated field",
			},
			code:         http.StatusOK,
			bodyMatch:    `"description":"Updated field"`,
			bodyNotMatch: "",
		},
		"Secret remains the same": {
			req: NewClientRequest{
				ClientID:    "12345",
				APIID:       "test",
				PolicyID:    "p2",
				Description: "MyOriginalDescription",
			},
			code:         http.StatusOK,
			bodyMatch:    fmt.Sprintf(`"secret":"%s"`, hardcodedSecret),
			bodyNotMatch: "",
		},
		"Secret cannot be updated": {
			req: NewClientRequest{
				ClientID:     "12345",
				APIID:        "test",
				PolicyID:     "p1",
				Description:  "Updated field",
				ClientSecret: "super-new-secret",
			},
			code:         http.StatusOK,
			bodyNotMatch: `"secret":"super-new-secret"`,
			bodyMatch:    fmt.Sprintf(`"secret":"%s"`, hardcodedSecret),
		},
	}

	for testName, testData := range tests {
		t.Run(testName, func(t *testing.T) {
			requestData := test.MarshalJSON(t)(testData.req)
			testCase := test.TestCase{
				Method:    http.MethodPut,
				Path:      "/tyk/oauth/clients/test/12345",
				AdminAuth: true,
				Data:      string(requestData),
				Code:      testData.code,
			}

			if testData.bodyMatch != "" {
				testCase.BodyMatch = testData.bodyMatch
			}

			if testData.bodyNotMatch != "" {
				testCase.BodyNotMatch = testData.bodyNotMatch
			}

			_, _ = ts.Run(t, testCase)
		})
	}
}

func TestGroupResetHandler(t *testing.T) {
	ts := StartTest(nil)
	tryReloadCount := 100
	reloadCount := 0

	didSubscribe := make(chan bool, 1)
	didReload := make(chan bool, tryReloadCount)

	cacheStore := storage.RedisCluster{ConnectionHandler: ts.Gw.StorageConnectionHandler}
	cacheStore.Connect()

	// Test usually takes 0.05sec or so, timeout after 1s
	ctx, cancel := context.WithTimeout(ts.Gw.ctx, time.Second)
	defer cancel()

	// Using waitgroup to test cancellation
	var wg sync.WaitGroup
	wg.Add(1)

	go func() {
		// Clean up resources on exit
		defer func() {
			close(didReload)
			close(didSubscribe)
			wg.Done()
		}()

		err := cacheStore.StartPubSubHandler(ctx, RedisPubSubChannel, func(v interface{}) {
			msg, ok := v.(temporalmodel.Message)
			assert.True(t, ok)

			msgType := msg.Type()
			switch msgType {
			case temporalmodel.MessageTypeSubscription:
				didSubscribe <- true
			case temporalmodel.MessageTypeMessage:
				notf := Notification{Gw: ts.Gw}
				payload, err := msg.Payload()
				assert.NoError(t, err)
				err = json.Unmarshal([]byte(payload), &notf)
				assert.NoError(t, err)

				if notf.Command == NoticeGroupReload {
					didReload <- true
					reloadCount++
				}
			default:
				assert.Fail(t, "unexpected message type")
			}

		})

		select {
		case <-ctx.Done():
			// A cancelled context is expected at the end
			return
		default:
		}

		// Apart from a cancelled context, any error is
		// considered a fatal error.
		require.NoError(t, err)

	}()

	uri := "/tyk/reload/group"

	ts.Gw.apisMu.Lock()
	ts.Gw.apisByID = make(map[string]*APISpec)
	ts.Gw.apisMu.Unlock()

	ts.Gw.LoadSampleAPI(apiTestDef)

	// If we don't wait for the subscription to be done, we might do
	// the reload before pub/sub is in place to receive our message.
	<-didSubscribe
	// Do a loop of tryReloadCount reloads
	for try := 1; try <= tryReloadCount; try++ {
		req := ts.withAuth(TestReq(t, "GET", uri, nil))

		recorder := httptest.NewRecorder()
		ts.mainRouter().ServeHTTP(recorder, req)

		assert.Equal(t, http.StatusOK, recorder.Code, "Hot reload (group) failed")

		ts.Gw.apisMu.RLock()
		require.Len(t, ts.Gw.apisByID, 1, "Unexpected API count after hot reload (group) was triggered.")
		ts.Gw.apisMu.RUnlock()

		// We wait for the right notification (NoticeGroupReload), other
		// type of notifications may be received during tests, as this
		// is the cluster channel:
		select {
		case <-ctx.Done():
			t.Fatalf("Timeout waiting for reload signal, registered %d reloads", reloadCount)
		case ok := <-didReload:
			require.True(t, ok, "Reload failed (closed pubsub?)")
		}
	}

	// Close our *Test object, ensuring a cancelled context
	ts.Close()
	// Wait for our pubsub loop to exit
	wg.Wait()

	// Assert total reload count matches expected value
	assert.Equal(t, tryReloadCount, reloadCount, "Unexpected number of reloads registered from pubsub")
}

func TestHotReloadSingle(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	ts.Gw.ReloadTestCase.Enable()
	defer ts.Gw.ReloadTestCase.Disable()
	oldRouter := ts.mainRouter()

	cfg := ts.Gw.GetConfig()
	//Changing the UseSSL option so the main router change its protocol
	cfg.HttpServerOptions.UseSSL = true
	ts.Gw.SetConfig(cfg)

	var wg sync.WaitGroup
	wg.Add(1)
	ts.Gw.reloadURLStructure(wg.Done)
	ts.Gw.ReloadTestCase.TickOk(t)
	wg.Wait()
	if ts.mainRouter() == oldRouter {
		t.Fatal("router wasn't swapped")
	}
}

func BenchmarkApiReload(b *testing.B) {
	ts := StartTest(nil)
	defer ts.Close()

	b.ReportAllocs()

	specs := make([]*APISpec, 100)

	for i := 0; i < 100; i++ {
		specs[i] = ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
			spec.APIID = strconv.Itoa(i + 1)
		})[0]
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ts.Gw.loadControlAPIEndpoints(nil)
		ts.Gw.loadApps(specs)
	}
}

func TestContextData(t *testing.T) {
	r := new(http.Request)
	if ctxGetData(r) != nil {
		t.Fatal("expected ctxGetData to return nil")
	}
	ctxSetData(r, map[string]interface{}{"foo": "bar"})
	if ctxGetData(r) == nil {
		t.Fatal("expected ctxGetData to return non-nil")
	}
}

func TestContextSession(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	r := new(http.Request)
	if ctxGetSession(r) != nil {
		t.Fatal("expected ctxGetSession to return nil")
	}

	ctxSetSession(r,
		&user.SessionState{},
		false,
		false)

	if ctxGetSession(r) == nil {
		t.Fatal("expected ctxGetSession to return non-nil")
	}
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected ctxSetSession of zero val to panic")
		}
	}()
	ctxSetSession(r, nil, false, false)
}

func TestRotateClientSecretHandler(t *testing.T) {

	ts := StartTest(nil)
	defer ts.Close()

	ts.Gw.BuildAndLoadAPI(
		func(spec *APISpec) {
			spec.UseOauth2 = true
		},
		func(spec *APISpec) {
			spec.APIID = "non_oauth_api"
			spec.UseOauth2 = false
		},
	)

	ts.CreatePolicy(func(p *user.Policy) {
		p.ID = "p1"
		p.AccessRights = map[string]user.AccessDefinition{
			"test": {
				APIID: "test",
			},
		}
	})
	ts.CreatePolicy(func(p *user.Policy) {
		p.ID = "p2"
		p.AccessRights = map[string]user.AccessDefinition{
			"test": {
				APIID: "test",
			},
			"abc": {
				APIID: "abc",
			},
		}
	})

	var b bytes.Buffer

	json.NewEncoder(&b).Encode(NewClientRequest{
		ClientID: "12345",
		APIID:    "test",
		PolicyID: "p1",
	})

	resp, err := ts.Run(
		t,
		test.TestCase{
			Method:    http.MethodPost,
			Path:      "/tyk/oauth/clients/create",
			AdminAuth: true,
			Data:      b.String(),
			Code:      http.StatusOK,
			BodyMatch: `"client_id":"12345"`,
		},
	)

	if err != nil {
		t.Error(err)

	}

	var client NewClientRequest

	if err := json.NewDecoder(resp.Body).Decode(&client); err != nil {
		t.Error(err)
	}

	tests := map[string]struct {
		req          NewClientRequest
		code         int
		bodyMatch    string
		bodyNotMatch string
	}{
		"Secret can be rotated": {
			req: NewClientRequest{
				ClientID: "12345",
				APIID:    "test",
				PolicyID: "p1",
			},
			code:         http.StatusOK,
			bodyNotMatch: fmt.Sprintf(`"secret":%s`, client.ClientSecret),
		},
	}

	for testName, testData := range tests {
		t.Run(testName, func(t *testing.T) {
			requestData := test.MarshalJSON(t)(testData.req)
			testCase := test.TestCase{
				Method:    http.MethodPut,
				Path:      "/tyk/oauth/clients/test/12345/rotate",
				AdminAuth: true,
				Data:      string(requestData),
				Code:      testData.code,
			}

			if testData.bodyMatch != "" {
				testCase.BodyMatch = testData.bodyMatch
			}

			if testData.bodyNotMatch != "" {
				testCase.BodyNotMatch = testData.bodyNotMatch
			}

			_, _ = ts.Run(t, testCase)
		})
	}
}

func TestHandleAddApi(t *testing.T) {
	testFs := afero.NewMemMapFs()

	ts := StartTest(nil)
	defer ts.Close()

	t.Run("should return error when api definition json is invalid", func(t *testing.T) {
		apiDefJson := []byte("{")
		req, err := http.NewRequest(http.MethodPost, "http://gateway", bytes.NewBuffer(apiDefJson))
		require.NoError(t, err)

		response, statusCode := ts.Gw.handleAddApi(req, testFs, false)
		errorResponse, ok := response.(apiStatusMessage)
		require.True(t, ok)

		assert.Equal(t, "Request malformed", errorResponse.Message)
		assert.Equal(t, http.StatusBadRequest, statusCode)
	})

	t.Run("should return error when semantic validation fails", func(t *testing.T) {
		apiDef := apidef.DummyAPI()
		apiDef.APIID = "123"
		apiDef.GraphQL.Engine.DataSources = []apidef.GraphQLEngineDataSource{
			{
				Name: "duplicate",
			},
			{
				Name: "duplicate",
			},
		}
		apiDefJson, err := json.Marshal(apiDef)
		require.NoError(t, err)

		req, err := http.NewRequest(http.MethodPost, "http://gateway", bytes.NewBuffer(apiDefJson))
		require.NoError(t, err)

		response, statusCode := ts.Gw.handleAddApi(req, testFs, false)
		errorResponse, ok := response.(apiStatusMessage)
		require.True(t, ok)

		assert.Equal(t, "Validation of API Definition failed. Reason: duplicate data source names are not allowed.", errorResponse.Message)
		assert.Equal(t, http.StatusBadRequest, statusCode)
	})

	t.Run("should return error when load balancing enabled with all targets weight 0", func(t *testing.T) {
		apiDef := apidef.DummyAPI()
		apiDef.APIID = "124"
		apiDef.Proxy.EnableLoadBalancing = true
		apiDef.Proxy.Targets = []string{} // Empty targets list means all weights are 0
		apiDefJson, err := json.Marshal(apiDef)
		require.NoError(t, err)

		req, err := http.NewRequest(http.MethodPost, "http://gateway", bytes.NewBuffer(apiDefJson))
		require.NoError(t, err)

		response, statusCode := ts.Gw.handleAddApi(req, testFs, false)
		errorResponse, ok := response.(apiStatusMessage)
		require.True(t, ok)

		assert.Equal(t, "Validation of API Definition failed. Reason: all load balancing targets have weight 0, at least one target must have weight > 0.", errorResponse.Message)
		assert.Equal(t, http.StatusBadRequest, statusCode)
	})

	t.Run("should return error when OAS load balancing enabled with all targets weight 0", func(t *testing.T) {
		tykExt := oas.XTykAPIGateway{
			Info: oas.Info{
				Name: "test api",
				State: oas.State{
					Active: true,
				},
			},
			Upstream: oas.Upstream{
				URL: "http://example.com",
				LoadBalancing: &oas.LoadBalancing{
					Enabled: true,
					Targets: []oas.LoadBalancingTarget{
						{URL: "http://target-1", Weight: 0},
						{URL: "http://target-2", Weight: 0},
					},
				},
			},
			Server: oas.Server{
				ListenPath: oas.ListenPath{
					Value: "/test-lb-zero/",
					Strip: false,
				},
			},
		}

		oasAPI := openapi3.T{
			OpenAPI: "3.0.3",
			Info: &openapi3.Info{
				Title:   "test api",
				Version: "1",
			},
			Paths: openapi3.NewPaths(),
		}

		oasAPI.Extensions = map[string]interface{}{
			oas.ExtensionTykAPIGateway: tykExt,
		}

		_, _ = ts.Run(t, test.TestCase{
			AdminAuth: true,
			Method:    http.MethodPost,
			Path:      "/tyk/apis/oas",
			Data:      &oasAPI,
			BodyMatch: `all load balancing targets have weight 0`,
			Code:      http.StatusBadRequest,
		})
	})

	t.Run("should return success when no error occurs", func(t *testing.T) {
		apiDef := apidef.DummyAPI()
		apiDef.APIID = "123"
		apiDefJson, err := json.Marshal(apiDef)
		require.NoError(t, err)

		req, err := http.NewRequest(http.MethodPost, "http://gateway", bytes.NewBuffer(apiDefJson))
		require.NoError(t, err)

		response, statusCode := ts.Gw.handleAddApi(req, testFs, false)
		successResponse, ok := response.(apiModifyKeySuccess)
		require.True(t, ok)

		assert.Equal(t, "123", successResponse.Key)
		assert.Equal(t, "added", successResponse.Action)
		assert.Equal(t, http.StatusOK, statusCode)
	})

	t.Run("generate api id if not provided", func(t *testing.T) {
		apiDef := apidef.DummyAPI()
		apiDef.APIID = ""
		apiDefJson, err := json.Marshal(apiDef)
		require.NoError(t, err)

		req, err := http.NewRequest(http.MethodPost, "http://gateway", bytes.NewBuffer(apiDefJson))
		require.NoError(t, err)

		response, statusCode := ts.Gw.handleAddApi(req, testFs, false)
		successResponse, ok := response.(apiModifyKeySuccess)
		require.True(t, ok)

		assert.NotEmpty(t, successResponse.Key)
		assert.Equal(t, "added", successResponse.Action)
		assert.Equal(t, http.StatusOK, statusCode)
	})

}

func TestHandleAddApi_AddVersionAtomically(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	const (
		baseVersionName = "base-version-name"
		v2VersionName   = "v2-version-name"
		v2APIID         = "v2-api-id"
	)

	baseAPI := ts.Gw.BuildAndLoadAPI(func(a *APISpec) {
		a.APIID = "base-api-id"
		a.VersionDefinition.Key = ""
		a.VersionDefinition.Location = ""
	})[0]

	v2 := BuildAPI(func(spec *APISpec) {
		spec.APIID = v2APIID
	})[0]

	_, _ = ts.Run(t, []test.TestCase{
		{AdminAuth: true, Method: http.MethodPost, Data: v2,
			Path: fmt.Sprintf("/tyk/apis?base_api_id=%s&new_version_name=%s&set_default=true&base_api_version_name=%s", baseAPI.APIID, v2VersionName, baseVersionName),
			BodyMatchFunc: func(i []byte) bool {
				// Gateway addApi function modifies baseAPI in it's internal storage - gw.apisByID
				assert.Len(t, baseAPI.VersionDefinition.Versions, 1)
				ts.Gw.DoReload()
				return true
			},
			Code: http.StatusOK},
		{AdminAuth: true, Method: http.MethodGet, Path: "/tyk/reload", Code: http.StatusOK},
		{AdminAuth: true, Path: "/tyk/apis/" + baseAPI.APIID, BodyMatchFunc: func(bytes []byte) bool {
			var base apidef.APIDefinition
			err := json.Unmarshal(bytes, &base)
			assert.NoError(t, err)

			expectedVersions := map[string]string{
				v2VersionName: v2APIID,
			}

			assert.Equal(t, expectedVersions, base.VersionDefinition.Versions)
			assert.True(t, base.VersionDefinition.Enabled)
			assert.Equal(t, apidef.DefaultAPIVersionKey, base.VersionDefinition.Key)
			assert.Equal(t, apidef.HeaderLocation, base.VersionDefinition.Location)
			assert.Equal(t, baseVersionName, base.VersionDefinition.Name)
			assert.Equal(t, v2VersionName, base.VersionDefinition.Default)

			return true
		}, Code: http.StatusOK},
	}...)

	_, _ = ts.Run(t, test.TestCase{AdminAuth: true, Path: "/tyk/apis/" + v2APIID, HeadersMatch: baseAPIHeader(baseAPI.APIID), Code: http.StatusOK})
}

func TestHandleAddOASApi_AddVersionAtomically(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	const (
		baseVersionName = "base-version-name"
		v2VersionName   = "v2-version-name"
		v2APIID         = "v2-api-id"
	)

	baseOAS := oas.OAS{
		T: openapi3.T{
			OpenAPI: "3.0.3",
			Info: &openapi3.Info{
				Title:   "oas doc",
				Version: "1",
			},
			Paths: openapi3.NewPaths(),
		},
	}

	baseAPI := ts.Gw.BuildAndLoadAPI(func(a *APISpec) {
		a.SetDisabledFlags()
		a.APIID = "base-api-id"
		a.VersionDefinition.Enabled = false
		a.VersionDefinition.Key = ""
		a.VersionDefinition.Location = ""

		a.IsOAS = true
		a.OAS = baseOAS
		a.OAS.Fill(*a.APIDefinition)
	})[0]

	v2 := BuildAPI(func(a *APISpec) {
		a.SetDisabledFlags()
		a.Name = "v2"
		a.APIID = v2APIID
		a.VersionDefinition.Location = ""
		a.VersionDefinition.Key = ""

		a.IsOAS = true
		a.OAS = baseOAS
		a.OAS.Fill(*a.APIDefinition)
	})[0]

	_, _ = ts.Run(t, []test.TestCase{
		{AdminAuth: true, Method: http.MethodPost, Data: &v2.OAS,
			Path: fmt.Sprintf("/tyk/apis/oas?base_api_id=%s&new_version_name=%s&set_default=true&base_api_version_name=%s", baseAPI.APIID, v2VersionName, baseVersionName),
			BodyMatchFunc: func(i []byte) bool {
				// Gateway addApi function modifies baseAPI in it's internal storage - gw.apisByID
				assert.Len(t, baseAPI.VersionDefinition.Versions, 1)
				ts.Gw.DoReload()
				return true
			},
			Code: http.StatusOK},
		{AdminAuth: true, Method: http.MethodGet, Path: "/tyk/reload", Code: http.StatusOK},
		{AdminAuth: true, Path: "/tyk/apis/oas/" + baseAPI.APIID, BodyMatchFunc: func(bytes []byte) bool {
			var base oas.OAS
			err := json.Unmarshal(bytes, &base)
			assert.NoError(t, err)

			expectedVersions := []oas.VersionToID{
				{Name: v2VersionName, ID: v2APIID},
			}

			versioning := base.GetTykExtension().Info.Versioning

			assert.Equal(t, expectedVersions, versioning.Versions)
			assert.True(t, versioning.Enabled)
			assert.Equal(t, apidef.DefaultAPIVersionKey, versioning.Key)
			assert.Equal(t, apidef.HeaderLocation, versioning.Location)
			assert.Equal(t, baseVersionName, versioning.Name)
			assert.Equal(t, v2VersionName, versioning.Default)

			return true
		}, Code: http.StatusOK},
	}...)

	_, _ = ts.Run(t, test.TestCase{AdminAuth: true, Path: "/tyk/apis/oas/" + v2APIID, HeadersMatch: baseAPIHeader(baseAPI.APIID), Code: http.StatusOK})
}

func TestHandleDeleteAPI_RemoveVersionAtomically(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	const (
		v1VersionName = "v1-version-name"
		v2VersionName = "v2-version-name"
	)

	v1 := BuildAPI(func(a *APISpec) {
		a.APIID = "v1"
	})[0]
	v2 := BuildAPI(func(a *APISpec) {
		a.APIID = "v2"
	})[0]
	baseAPI := BuildAPI(func(a *APISpec) {
		a.APIID = "base"
		a.VersionDefinition.Versions = map[string]string{
			v1VersionName: v1.APIID,
			v2VersionName: v2.APIID,
		}
		a.VersionDefinition.Default = v1VersionName
		a.VersionDefinition.Name = v2VersionName
	})[0]

	_, _ = ts.Run(t, []test.TestCase{
		{AdminAuth: true, Method: http.MethodPost, Path: "/tyk/apis", Data: v1, Code: http.StatusOK},
		{AdminAuth: true, Method: http.MethodPost, Path: "/tyk/apis", Data: v2, Code: http.StatusOK},
		{AdminAuth: true, Method: http.MethodPost, Path: "/tyk/apis", Data: baseAPI, Code: http.StatusOK},
	}...)

	ts.Gw.DoReload()

	_, _ = ts.Run(t, []test.TestCase{
		{AdminAuth: true, Path: "/tyk/apis/" + v1.APIID, HeadersMatch: baseAPIHeader(baseAPI.APIID), Code: http.StatusOK},
		{AdminAuth: true, Path: "/tyk/apis/" + v2.APIID, HeadersMatch: baseAPIHeader(baseAPI.APIID), Code: http.StatusOK},
		{AdminAuth: true, Method: http.MethodDelete, Path: "/tyk/apis/" + v1.APIID, Code: http.StatusOK},
	}...)

	ts.Gw.DoReload()

	_, _ = ts.Run(t, []test.TestCase{
		{AdminAuth: true, Path: "/tyk/apis/" + v1.APIID, BodyMatch: "API not found", Code: http.StatusNotFound},
		{AdminAuth: true, Path: "/tyk/apis/" + v2.APIID, HeadersMatch: baseAPIHeader(baseAPI.APIID), Code: http.StatusOK},
		{AdminAuth: true, Path: "/tyk/apis/" + baseAPI.APIID, BodyMatchFunc: func(bytes []byte) bool {
			var base apidef.APIDefinition
			err := json.Unmarshal(bytes, &base)
			assert.NoError(t, err)

			expectedVersions := map[string]string{
				v2VersionName: v2.APIID,
			}

			assert.Equal(t, expectedVersions, base.VersionDefinition.Versions)
			assert.Equal(t, v2VersionName, base.VersionDefinition.Default)

			return true
		}, Code: http.StatusOK},
	}...)
}

func TestHandleDeleteOASAPI_RemoveVersionAtomically(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	const (
		v1VersionName = "v1-version-name"
		v2VersionName = "v2-version-name"
	)

	baseOAS := oas.OAS{
		T: openapi3.T{
			OpenAPI: "3.0.3",
			Info: &openapi3.Info{
				Title:   "oas doc",
				Version: "1",
			},
			Paths: openapi3.NewPaths(),
		},
	}

	v1 := BuildAPI(func(a *APISpec) {
		a.SetDisabledFlags()
		a.Name = "v1"
		a.APIID = "v1"
		a.VersionDefinition.Location = ""
		a.VersionDefinition.Key = ""

		a.IsOAS = true
		a.OAS = baseOAS
		a.OAS.Fill(*a.APIDefinition)
	})[0]
	v2 := BuildAPI(func(a *APISpec) {
		a.SetDisabledFlags()
		a.Name = "v2"
		a.APIID = "v2"
		a.VersionDefinition.Location = ""
		a.VersionDefinition.Key = ""

		a.IsOAS = true
		a.OAS = baseOAS
		a.OAS.Fill(*a.APIDefinition)
	})[0]
	baseAPI := BuildAPI(func(a *APISpec) {
		a.SetDisabledFlags()
		a.Name = "base"
		a.APIID = "base"
		a.VersionDefinition.Versions = map[string]string{
			v1VersionName: v1.APIID,
			v2VersionName: v2.APIID,
		}
		a.VersionDefinition.Default = v1VersionName
		a.VersionDefinition.Name = v2VersionName
		a.VersionDefinition.Location = apidef.HeaderLocation
		a.VersionDefinition.Key = apidef.DefaultAPIVersionKey

		a.IsOAS = true
		a.OAS = baseOAS
		a.OAS.Fill(*a.APIDefinition)
	})[0]

	_, _ = ts.Run(t, []test.TestCase{
		{AdminAuth: true, Method: http.MethodPost, Path: "/tyk/apis/oas", Data: &v1.OAS, Code: http.StatusOK},
		{AdminAuth: true, Method: http.MethodPost, Path: "/tyk/apis/oas", Data: &v2.OAS, Code: http.StatusOK},
		{AdminAuth: true, Method: http.MethodPost, Path: "/tyk/apis/oas", Data: &baseAPI.OAS, Code: http.StatusOK},
	}...)

	ts.Gw.DoReload()

	_, _ = ts.Run(t, []test.TestCase{
		{AdminAuth: true, Path: "/tyk/apis/oas/" + v1.APIID, HeadersMatch: baseAPIHeader(baseAPI.APIID), Code: http.StatusOK},
		{AdminAuth: true, Path: "/tyk/apis/oas/" + v2.APIID, HeadersMatch: baseAPIHeader(baseAPI.APIID), Code: http.StatusOK},
		{AdminAuth: true, Method: http.MethodDelete, Path: "/tyk/apis/oas/" + v1.APIID, Code: http.StatusOK},
	}...)

	ts.Gw.DoReload()

	_, _ = ts.Run(t, []test.TestCase{
		{AdminAuth: true, Path: "/tyk/apis/oas/" + v1.APIID, BodyMatch: "API not found", Code: http.StatusNotFound},
		{AdminAuth: true, Path: "/tyk/apis/oas/" + v2.APIID, HeadersMatch: baseAPIHeader(baseAPI.APIID), Code: http.StatusOK},
		{AdminAuth: true, Path: "/tyk/apis/oas/" + baseAPI.APIID, BodyMatchFunc: func(bytes []byte) bool {
			var base oas.OAS
			err := json.Unmarshal(bytes, &base)
			assert.NoError(t, err)

			expectedVersions := []oas.VersionToID{
				{Name: v2VersionName, ID: v2.APIID},
			}

			versioning := base.GetTykExtension().Info.Versioning
			assert.Equal(t, expectedVersions, versioning.Versions)
			assert.Equal(t, v2VersionName, versioning.Default)

			return true
		}, Code: http.StatusOK},
	}...)
}

func baseAPIHeader(id string) map[string]string {
	return map[string]string{
		apidef.HeaderBaseAPIID: id,
	}
}

func TestHandleUpdateApi(t *testing.T) {
	testFs := afero.NewMemMapFs()

	ts := StartTest(nil)
	defer ts.Close()

	oldAPIID := "old-api-id"

	oldAPI := BuildAPI(func(a *APISpec) {
		a.APIID = oldAPIID
		a.Name = "old api"
		a.Proxy.ListenPath = "/old-api/"
	})[0]
	// Create Old API
	_, _ = ts.Run(t, test.TestCase{AdminAuth: true, Method: http.MethodPost, Path: "/tyk/apis", Data: &oldAPI,
		BodyMatch: `"action":"added"`, Code: http.StatusOK})

	ts.Gw.DoReload()

	t.Run("should return error when api definition json is invalid", func(t *testing.T) {
		apiDefJson := []byte("{")
		req, err := http.NewRequest(http.MethodPut, "http://gateway", bytes.NewBuffer(apiDefJson))
		require.NoError(t, err)

		response, statusCode := ts.Gw.handleUpdateApi(oldAPIID, req, testFs, false)
		errorResponse, ok := response.(apiStatusMessage)
		require.True(t, ok)

		assert.Equal(t, "Request malformed", errorResponse.Message)
		assert.Equal(t, http.StatusBadRequest, statusCode)
	})

	t.Run("should return error when api ids are different", func(t *testing.T) {
		apiDef := apidef.DummyAPI()
		apiDef.APIID = "XXX"
		apiDefJson, err := json.Marshal(apiDef)
		require.NoError(t, err)

		req, err := http.NewRequest(http.MethodPut, "http://gateway", bytes.NewBuffer(apiDefJson))
		require.NoError(t, err)

		response, statusCode := ts.Gw.handleUpdateApi(oldAPIID, req, testFs, false)
		errorResponse, ok := response.(apiStatusMessage)
		require.True(t, ok)

		assert.Equal(t, "Request APIID does not match that in Definition! For Update operations these must match.", errorResponse.Message)
		assert.Equal(t, http.StatusBadRequest, statusCode)
	})

	t.Run("should return error when semantic validation fails", func(t *testing.T) {
		apiDef := apidef.DummyAPI()
		apiDef.APIID = oldAPIID
		apiDef.GraphQL.Engine.DataSources = []apidef.GraphQLEngineDataSource{
			{
				Name: "duplicate",
			},
			{
				Name: "duplicate",
			},
		}
		apiDefJson, err := json.Marshal(apiDef)
		require.NoError(t, err)

		req, err := http.NewRequest(http.MethodPut, "http://gateway", bytes.NewBuffer(apiDefJson))
		require.NoError(t, err)

		response, statusCode := ts.Gw.handleUpdateApi(oldAPIID, req, testFs, false)
		errorResponse, ok := response.(apiStatusMessage)
		require.True(t, ok)

		assert.Equal(t, "Validation of API Definition failed. Reason: duplicate data source names are not allowed.", errorResponse.Message)
		assert.Equal(t, http.StatusBadRequest, statusCode)
	})

	t.Run("should return success when no error occurs", func(t *testing.T) {
		apiDef := apidef.DummyAPI()
		apiDef.APIID = oldAPIID
		apiDefJson, err := json.Marshal(apiDef)
		require.NoError(t, err)

		req, err := http.NewRequest(http.MethodPut, "http://gateway", bytes.NewBuffer(apiDefJson))
		require.NoError(t, err)

		response, statusCode := ts.Gw.handleUpdateApi(oldAPIID, req, testFs, false)
		successResponse, ok := response.(apiModifyKeySuccess)
		require.True(t, ok)

		assert.Equal(t, oldAPIID, successResponse.Key)
		assert.Equal(t, "modified", successResponse.Action)
		assert.Equal(t, http.StatusOK, statusCode)
	})

	t.Run("API not found for non existing API", func(t *testing.T) {
		_, _ = ts.Run(t, test.TestCase{AdminAuth: true, Method: http.MethodPut, Path: "/tyk/apis/non-existing-api-id",
			BodyMatch: `"API not found"`, Code: http.StatusNotFound})
	})

}

func TestDeleteAPI(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	t.Run("API not found for non existing API", func(t *testing.T) {
		_, _ = ts.Run(t, test.TestCase{AdminAuth: true, Method: http.MethodDelete, Path: "/tyk/apis/non-existing-api-id",
			BodyMatch: `"API not found"`, Code: http.StatusNotFound})
	})
}

func TestOAS(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	const (
		oldAPIID    = "old-api-id"
		oasAPIID    = "oas-api-id"
		oasBasePath = "/tyk/apis/oas"
	)

	oldAPI := BuildAPI(func(a *APISpec) {
		a.APIID = oldAPIID
		a.Name = "old api"
		a.Proxy.ListenPath = "/old-api/"
	})[0]

	tykExtension := oas.XTykAPIGateway{
		Info: oas.Info{
			Name: "oas api",
			ID:   oasAPIID,
			State: oas.State{
				Active: false,
			},
		},
		Upstream: oas.Upstream{
			URL: TestHttpAny,
		},
		Server: oas.Server{
			ListenPath: oas.ListenPath{
				Value: "/oas-api/",
				Strip: false,
			},
		},
	}

	oasAPI := openapi3.T{
		OpenAPI: "3.0.3",
		Info: &openapi3.Info{
			Title:   "oas doc",
			Version: "1",
		},
		Paths: openapi3.NewPaths(),
	}

	oasAPI.Extensions = map[string]interface{}{
		oas.ExtensionTykAPIGateway: tykExtension,
	}

	// Create Old API
	_, _ = ts.Run(t, test.TestCase{AdminAuth: true, Method: http.MethodPost, Path: "/tyk/apis", Data: &oldAPI,
		BodyMatch: `"action":"added"`, Code: http.StatusOK})

	// Create OAS API
	_, _ = ts.Run(t, test.TestCase{AdminAuth: true, Method: http.MethodPost, Path: oasBasePath, Data: &oasAPI,
		BodyMatch: `"action":"added"`, Code: http.StatusOK})

	ts.Gw.DoReload()

	oasAPI = testGetOASAPI(t, ts, oasAPIID, "oas api", "oas doc")
	assert.NotNil(t, oasAPI.Servers)

	createdOldAPI := testGetOldAPI(t, ts, oldAPIID, "old api")
	assert.NotNil(t, createdOldAPI)

	t.Run("OAS validation - should fail without x-tyk-api-gateway", func(t *testing.T) {
		oasAPI.Paths = openapi3.NewPaths()
		delete(oasAPI.Extensions, oas.ExtensionTykAPIGateway)
		_, _ = ts.Run(t, []test.TestCase{
			{AdminAuth: true, Method: http.MethodPost, Path: "/tyk/apis/oas/", Data: &oasAPI,
				BodyMatch: apidef.ErrPayloadWithoutTykExtension.Error(), Code: http.StatusBadRequest},
		}...)

		oasAPI = testGetOASAPI(t, ts, oasAPIID, "oas api", "oas doc")
	})

	t.Run("OAS validation - should fail without paths", func(t *testing.T) {
		invalidOASAPI := oasAPI
		invalidOASAPI.Paths = nil
		_, _ = ts.Run(t, test.TestCase{
			AdminAuth: true,
			Method:    http.MethodPost,
			Path:      "/tyk/apis/oas/",
			Data:      &invalidOASAPI,
			BodyMatch: `"paths: Invalid type. Expected: object, given: null"`,
			Code:      http.StatusBadRequest,
		})
	})

	oasAPI.Paths = openapi3.NewPaths()

	t.Run("get old api in OAS format - should fail", func(t *testing.T) {
		_, _ = ts.Run(t, test.TestCase{AdminAuth: true, Method: http.MethodGet, Path: oasBasePath + "/" + oldAPIID,
			BodyMatch: apidef.ErrOASGetForOldAPI.Error(), Code: http.StatusBadRequest})
	})

	t.Run("toggle isOAS - should override", func(t *testing.T) {
		oldAPIID2 := "old-api-id-2"
		oldAPI2 := BuildAPI(func(a *APISpec) {
			a.APIID = oldAPIID2
			a.Name = "old api 2"
			a.Proxy.ListenPath = "/old-api-2/"
			a.IsOAS = true
		})[0]

		_, _ = ts.Run(t, test.TestCase{AdminAuth: true, Method: http.MethodPost, Path: "/tyk/apis", Data: &oldAPI2,
			BodyMatch: `"action":"added"`, Code: http.StatusOK})

		ts.Gw.DoReload()

		createdOldAPI2 := testGetOldAPI(t, ts, oldAPIID2, oldAPI2.Name)
		assert.False(t, createdOldAPI2.IsOAS)
	})

	t.Run("update", func(t *testing.T) {
		t.Run("old api", func(t *testing.T) {

			apiID := oldAPIID

			t.Run("with old", func(t *testing.T) {

				oldAPIInOld := testGetOldAPI(t, ts, apiID, "old api")

				oldAPIInOld.Name = "old-updated old api"
				oldAPIInOld.Proxy.ListenPath = "/updated-old-api/"
				testUpdateAPI(t, ts, &oldAPIInOld, apiID, false)

				t.Run("get", func(t *testing.T) {

					t.Run("in old", func(t *testing.T) {
						testGetOldAPI(t, ts, apiID, "old-updated old api")
					})

					t.Run("in oas - should fail", func(t *testing.T) {
						_, _ = ts.Run(t, test.TestCase{AdminAuth: true, Method: http.MethodGet, Path: oasBasePath + "/" + oldAPIID,
							BodyMatch: apidef.ErrOASGetForOldAPI.Error(), Code: http.StatusBadRequest})
					})
				})

				// Reset
				testUpdateAPI(t, ts, &oldAPI, apiID, false)
			})

			t.Run("with oas - should fail", func(t *testing.T) {

				var oldAPIInOAS oas.OAS
				oldAPI.APIDefinition.SetDisabledFlags()
				oldAPIInOAS.Fill(*oldAPI.APIDefinition)
				oldAPIInOAS.OpenAPI = "3.0.3"
				oldAPIInOAS.Info = &openapi3.Info{
					Title:   "old-api",
					Version: "1",
				}

				oldAPIInOAS.GetTykExtension().Info.Versioning = nil
				oldAPIInOAS.GetTykExtension().Server.GatewayTags = nil
				oldAPIInOAS.GetTykExtension().Upstream.MutualTLS = nil
				oldAPIInOAS.GetTykExtension().Upstream.CertificatePinning = nil

				oldAPIInOAS.Paths = openapi3.NewPaths()
				updatePath := "/tyk/apis/oas/" + apiID

				_, _ = ts.Run(t, []test.TestCase{
					{AdminAuth: true, Method: http.MethodPut, Path: updatePath, Data: &oldAPIInOAS,
						BodyMatch: apidef.ErrAPINotMigrated.Error(), Code: http.StatusBadRequest},
				}...)
			})

			// Reset
			testUpdateAPI(t, ts, &oldAPI, apiID, false)
		})

		t.Run("oas api", func(t *testing.T) {
			apiID := oasAPIID

			t.Run("with old", func(t *testing.T) {
				oasAPIInOld := testGetOldAPI(t, ts, apiID, "oas api")

				oasAPIInOld.Name = "old-updated oas api"

				t.Run("update oas API with old format - should fail", func(t *testing.T) {
					updatePath := "/tyk/apis/" + apiID

					_, _ = ts.Run(t, []test.TestCase{
						{AdminAuth: true, Method: http.MethodPut, Path: updatePath, Data: &oasAPIInOld,
							BodyMatch: apidef.ErrClassicAPIExpected.Error(), Code: http.StatusBadRequest},
					}...)
				})
			})

			t.Run("with oas and gateway tags enabled", func(t *testing.T) {
				oasAPIInOAS := testGetOASAPI(t, ts, apiID, "oas api", "oas doc")

				oasAPIInOAS.Extensions[oas.ExtensionTykAPIGateway] = oas.XTykAPIGateway{
					Info: oas.Info{Name: "oas-updated oas api", ID: apiID},
					Server: oas.Server{
						ListenPath: oas.ListenPath{
							Value: "/oas-updated",
						},
						GatewayTags: &oas.GatewayTags{
							Enabled: true,
							Tags:    []string{"rainbow"},
						},
					},
				}

				oasAPIInOAS.Paths = openapi3.NewPaths()

				oasAPIInOAS.Info.Title = "oas-updated oas doc"
				testUpdateAPI(t, ts, &oasAPIInOAS, apiID, true)

				t.Run("get", func(t *testing.T) {
					t.Run("in oas", func(t *testing.T) {
						testGetOASAPI(t, ts, apiID, "oas-updated oas api", "oas-updated oas doc")
					})

					t.Run("in old", func(t *testing.T) {
						testGetOldAPI(t, ts, apiID, "oas-updated oas api")
					})
				})

				// Reset
				testUpdateAPI(t, ts, &oasAPI, apiID, true)
			})

			t.Run("with oas", func(t *testing.T) {
				oasAPIInOAS := testGetOASAPI(t, ts, apiID, "oas api", "oas doc")

				oasAPIInOAS.Extensions[oas.ExtensionTykAPIGateway] = oas.XTykAPIGateway{
					Info: oas.Info{Name: "oas-updated oas api", ID: apiID},
					Server: oas.Server{
						ListenPath: oas.ListenPath{
							Value: "/oas-updated",
						},
					},
				}

				oasAPIInOAS.Paths = openapi3.NewPaths()

				oasAPIInOAS.Info.Title = "oas-updated oas doc"
				testUpdateAPI(t, ts, &oasAPIInOAS, apiID, true)

				t.Run("get", func(t *testing.T) {
					t.Run("in oas", func(t *testing.T) {
						testGetOASAPI(t, ts, apiID, "oas-updated oas api", "oas-updated oas doc")
					})

					t.Run("in old", func(t *testing.T) {
						testGetOldAPI(t, ts, apiID, "oas-updated oas api")
					})
				})

				// Reset
				testUpdateAPI(t, ts, &oasAPI, apiID, true)
			})

			t.Run("OAS validation", func(t *testing.T) {
				oasAPIInOAS := testGetOASAPI(t, ts, apiID, "oas api", "oas doc")

				oasAPIInOAS.Info.Title = "oas-updated oas doc"

				oasAPIInOAS.Paths = nil

				updatePath := fmt.Sprintf("/tyk/apis/oas/%s", apiID)

				_, _ = ts.Run(t, []test.TestCase{
					{AdminAuth: true, Method: http.MethodPut, Path: updatePath, Data: &oasAPIInOAS,
						BodyMatch: `"paths: Invalid type. Expected: object, given: null"`, Code: http.StatusBadRequest},
				}...)
			})
		})

		t.Run("oas api/export", func(t *testing.T) {
			apiID := oasAPIID
			oasExportPath := "/tyk/apis/oas/export"
			matchHeaders := map[string]string{
				"Content-Type": "application/octet-stream",
			}

			t.Run("with old", func(t *testing.T) {

				t.Run("get", func(t *testing.T) {
					_, _ = ts.Run(t, []test.TestCase{
						{AdminAuth: true, Method: http.MethodGet, Path: oasExportPath, BodyMatch: `\"x-tyk-api-gateway\":`,
							Code: http.StatusOK, HeadersMatch: matchHeaders},
						{AdminAuth: true, Method: http.MethodGet, Path: oasBasePath + "/" + oldAPIID + "/export",
							BodyMatch: apidef.ErrOASGetForOldAPI.Error(),
							Code:      http.StatusBadRequest},
					}...)
				})
				t.Run("get scope public", func(t *testing.T) {
					_, _ = ts.Run(t, []test.TestCase{
						{AdminAuth: true, Method: http.MethodGet, Path: oasExportPath + "?mode=public", BodyMatch: `.*info`,
							BodyNotMatch: ".*\"x-tyk-api-gateway\":", Code: http.StatusOK, HeadersMatch: matchHeaders},
						{AdminAuth: true, Method: http.MethodGet, Path: oasBasePath + "/" + oldAPIID + "/export?mode=public",
							BodyMatch: apidef.ErrOASGetForOldAPI.Error(), Code: http.StatusBadRequest},
					}...)
				})

				// Reset
				testUpdateAPI(t, ts, &oasAPI, apiID, true)
			})

			t.Run("with oas", func(t *testing.T) {
				const oasExportPath = "/tyk/apis/oas/export"

				t.Run("get", func(t *testing.T) {
					_, _ = ts.Run(t, []test.TestCase{
						{AdminAuth: true, Method: http.MethodGet, Path: oasExportPath, BodyMatch: `\"x-tyk-api-gateway\":`, Code: http.StatusOK, HeadersMatch: matchHeaders},
						{AdminAuth: true, Method: http.MethodGet, Path: oasBasePath + "/" + oasAPIID + "/export", BodyMatch: `\"x-tyk-api-gateway\":`, Code: http.StatusOK, HeadersMatch: matchHeaders},
					}...)
				})
				t.Run("get scope public", func(t *testing.T) {
					_, _ = ts.Run(t, []test.TestCase{
						{AdminAuth: true, Method: http.MethodGet, Path: oasBasePath + "/" + oasAPIID + "/export?mode=public", BodyMatch: `info`, BodyNotMatch: ".*\"x-tyk-api-gateway\":", Code: http.StatusOK, HeadersMatch: matchHeaders},
					}...)
				})
			})

			t.Run("not found", func(t *testing.T) {

				t.Run("get", func(t *testing.T) {
					_, _ = ts.Run(t, []test.TestCase{
						{AdminAuth: true, Method: http.MethodGet, Path: oasExportPath + "/invalidID/export", BodyNotMatch: ".*\"components\":", Code: http.StatusNotFound, HeadersNotMatch: matchHeaders},
					}...)
				})

				// Reset
				testUpdateAPI(t, ts, &oasAPI, apiID, true)
			})
		})
	})

	t.Run("patch", func(t *testing.T) {
		apiID := oasAPIID

		// copy OAS API, we need to manipulate tyk extension here
		copyOAS := func(oasAPI openapi3.T) oas.OAS {
			apiInOAS := oas.OAS{T: oasAPI}
			oasExt := oasAPI.Extensions
			copyExt := make(map[string]interface{})
			for k, v := range oasExt {
				copyExt[k] = v
			}
			apiInOAS.T.Extensions = copyExt
			return apiInOAS
		}

		fillPaths := func(oasAPI *oas.OAS) {
			paths := openapi3.NewPaths()

			paths.Set("/pets", &openapi3.PathItem{
				Get: &openapi3.Operation{
					Summary: "get pets",
					Responses: func() *openapi3.Responses {
						r := openapi3.NewResponses()
						r.Set("200", &openapi3.ResponseRef{
							Value: &openapi3.Response{
								Description: getStrPointer("200 response"),
								Content: openapi3.Content{
									"application/json": {
										Schema: &openapi3.SchemaRef{
											Value: &openapi3.Schema{
												Properties: openapi3.Schemas{
													"value": &openapi3.SchemaRef{
														Value: &openapi3.Schema{Type: &openapi3.Types{openapi3.TypeBoolean}},
													},
												},
											},
										},
									},
								},
							},
						})
						return r
					}(),
				},
				Post: &openapi3.Operation{
					Summary: "post pets",
					Responses: func() *openapi3.Responses {
						r := openapi3.NewResponses()
						r.Set("200", &openapi3.ResponseRef{
							Value: &openapi3.Response{
								Description: getStrPointer("200 response"),
								Content: openapi3.Content{
									"application/json": {
										Schema: &openapi3.SchemaRef{
											Value: &openapi3.Schema{
												Properties: openapi3.Schemas{
													"added": &openapi3.SchemaRef{
														Value: &openapi3.Schema{Type: &openapi3.Types{openapi3.TypeBoolean}},
													},
												},
											},
										},
									},
								},
							},
						})
						return r
					}(),
				},
			})

			oasAPI.Paths = paths
		}

		fillReqBody := func(oasDef *oas.OAS, path, method string) {
			pathItem := oasDef.Paths.Find(path)
			oasOperation := pathItem.GetOperation(method)
			reqBody := openapi3.NewRequestBody()
			reqBody.Description = "JSON req body"
			valueSchema := openapi3.NewSchema()
			valueSchema.Properties = openapi3.Schemas{
				"value": {
					Value: &openapi3.Schema{
						Type: &openapi3.Types{openapi3.TypeBoolean},
					},
				},
			}
			content := openapi3.NewContentWithSchema(valueSchema, []string{"application/json"})
			reqBody.Content = content
			oasOperation.RequestBody = &openapi3.RequestBodyRef{Value: reqBody}
		}

		t.Run("when tyk extension is provided and no params are provided - act like PUT", func(t *testing.T) {
			apiInOAS := copyOAS(oasAPI)
			fillPaths(&apiInOAS)
			tykExt := apiInOAS.GetTykExtension()
			tykExt.Info.Name = "patched-oas-api"

			apiInOAS.T.Info.Title = "patched-oas-doc"
			testPatchOAS(t, ts, apiInOAS, nil, apiID)
			patchedOASObj := testGetOASAPI(t, ts, apiID, tykExt.Info.Name, apiInOAS.T.Info.Title)
			o := oas.OAS{T: patchedOASObj}
			assert.Equal(t, tykExt, o.GetTykExtension())

			// Reset
			testUpdateAPI(t, ts, &oasAPI, apiID, true)
		})

		t.Run("when tyk extension and parameters are not provided - update OAS part only", func(t *testing.T) {
			apiInOAS := copyOAS(oasAPI)
			fillPaths(&apiInOAS)

			tykExt := apiInOAS.GetTykExtension()
			delete(apiInOAS.Extensions, oas.ExtensionTykAPIGateway)

			apiInOAS.T.Info.Title = "patched-oas-doc"
			testPatchOAS(t, ts, apiInOAS, nil, apiID)
			patchedOASObj := testGetOASAPI(t, ts, apiID, tykExt.Info.Name, apiInOAS.T.Info.Title)
			o := oas.OAS{T: patchedOASObj}

			assert.Equal(t, tykExt, o.GetTykExtension())

			// Reset
			testUpdateAPI(t, ts, &oasAPI, oasAPIID, true)
		})

		t.Run("when params are provided and no tyk extension in request - override values in existing API", func(t *testing.T) {
			apiInOAS := copyOAS(oasAPI)
			fillPaths(&apiInOAS)
			fillReqBody(&apiInOAS, "/pets", http.MethodPost)

			expectedTykExt := apiInOAS.GetTykExtension()
			delete(apiInOAS.Extensions, oas.ExtensionTykAPIGateway)

			listenPath, upstreamURL, customDomain := "/listen-api/", "https://new-upstream.org", "custom-upstream.com"

			params := map[string]string{
				"listenPath":      listenPath,
				"upstreamURL":     upstreamURL,
				"customDomain":    customDomain,
				"allowList":       "true",
				"validateRequest": "true",
				"mockResponse":    "true",
			}

			expectedTykExt.Server.ListenPath.Value = listenPath
			expectedTykExt.Upstream.URL = upstreamURL
			expectedTykExt.Server.CustomDomain = &oas.Domain{
				Enabled: true,
				Name:    customDomain,
			}

			expectedTykExt.Middleware = &oas.Middleware{
				Operations: oas.Operations{
					"petsGET": {
						Allow: &oas.Allowance{
							Enabled: true,
						},
						MockResponse: &oas.MockResponse{
							Enabled:         true,
							FromOASExamples: &oas.FromOASExamples{Enabled: true},
						},
					},
					"petsPOST": {
						Allow: &oas.Allowance{
							Enabled: true,
						},
						ValidateRequest: &oas.ValidateRequest{
							Enabled:           true,
							ErrorResponseCode: http.StatusUnprocessableEntity,
						},
						MockResponse: &oas.MockResponse{
							Enabled:         true,
							FromOASExamples: &oas.FromOASExamples{Enabled: true},
						},
					},
				},
			}

			testPatchOAS(t, ts, apiInOAS, params, apiID)
			patchedOASObj := testGetOASAPI(t, ts, apiID, expectedTykExt.Info.Name, apiInOAS.T.Info.Title)
			o := oas.OAS{T: patchedOASObj}

			assert.EqualValues(t, expectedTykExt, o.GetTykExtension())

			// Reset
			testUpdateAPI(t, ts, &oasAPI, oasAPIID, true)
		})

		t.Run("when param are provided and tyk extension in request - override values (if any) in request", func(t *testing.T) {
			apiInOAS := copyOAS(oasAPI)
			fillPaths(&apiInOAS)
			fillReqBody(&apiInOAS, "/pets", http.MethodPost)

			upstreamURL, customDomain := "https://new-upstream.org", "custom-upstream.com"

			params := map[string]string{
				"upstreamURL":     upstreamURL,
				"customDomain":    customDomain,
				"allowList":       "false",
				"validateRequest": "false",
				"mockResponse":    "false",
			}

			expectedTykExt := *apiInOAS.GetTykExtension()

			expectedTykExt.Upstream.URL = upstreamURL
			expectedTykExt.Server.CustomDomain = &oas.Domain{
				Enabled: true,
				Name:    customDomain,
			}
			expectedTykExt.Middleware = &oas.Middleware{
				Operations: oas.Operations{
					"petsGET": {
						Allow: &oas.Allowance{
							Enabled: false,
						},
						MockResponse: &oas.MockResponse{
							Enabled:         false,
							FromOASExamples: &oas.FromOASExamples{Enabled: false},
						},
					},
					"petsPOST": {
						Allow: &oas.Allowance{
							Enabled: false,
						},
						ValidateRequest: &oas.ValidateRequest{
							Enabled:           false,
							ErrorResponseCode: http.StatusUnprocessableEntity,
						},
						MockResponse: &oas.MockResponse{
							Enabled:         false,
							FromOASExamples: &oas.FromOASExamples{Enabled: false},
						},
					},
				},
			}

			testPatchOAS(t, ts, apiInOAS, params, apiID)
			patchedOASObj := testGetOASAPI(t, ts, apiID, expectedTykExt.Info.Name, apiInOAS.T.Info.Title)
			o := oas.OAS{T: patchedOASObj}

			assert.EqualValues(t, expectedTykExt, *o.GetTykExtension())

			// Reset
			testUpdateAPI(t, ts, &oasAPI, oasAPIID, true)
		})

		t.Run("retain old OAS servers", func(t *testing.T) {
			t.Run("should merge Tyk servers with user-provided servers", func(t *testing.T) {
				apiInOAS := copyOAS(oasAPI)
				fillPaths(&apiInOAS)

				tykExt := apiInOAS.GetTykExtension()
				delete(apiInOAS.Extensions, oas.ExtensionTykAPIGateway)

				apiInOAS.T.Info.Title = "patched-oas-doc"

				serverURL := "https://upstream.org/api"
				apiInOAS.Servers = openapi3.Servers{
					{
						URL: serverURL,
					},
				}

				gwServerURL := oasAPI.Servers[0].URL

				testPatchOAS(t, ts, apiInOAS, nil, apiID)
				patchedOASObj := testGetOASAPI(t, ts, apiID, tykExt.Info.Name, apiInOAS.T.Info.Title)

				assert.EqualValues(t, gwServerURL, patchedOASObj.Servers[0].URL)

				foundUserServer := false
				for _, srv := range patchedOASObj.Servers {
					if srv.URL == serverURL {
						foundUserServer = true
						break
					}
				}
				assert.True(t, foundUserServer, "User-provided server URL should be retained")
				// Reset
				testUpdateAPI(t, ts, &oasAPI, oasAPIID, true)
			})

			t.Run("should deduplicate user servers matching Tyk servers", func(t *testing.T) {
				apiInOAS := copyOAS(oasAPI)
				fillPaths(&apiInOAS)

				tykExt := apiInOAS.GetTykExtension()
				delete(apiInOAS.Extensions, oas.ExtensionTykAPIGateway)

				apiInOAS.T.Info.Title = "patched-oas-doc"

				serverURL1 := oasAPI.Servers[0].URL
				serverURL2 := "https://upstream.org/api"
				serverURL3 := "https://upstream.com/api"
				apiInOAS.Servers = openapi3.Servers{
					{
						URL: serverURL1,
					},
					{
						URL: serverURL2,
					},
					{
						URL: serverURL3,
					},
				}

				testPatchOAS(t, ts, apiInOAS, nil, apiID)
				patchedOASObj := testGetOASAPI(t, ts, apiID, tykExt.Info.Name, apiInOAS.T.Info.Title)

				require.Len(t, patchedOASObj.Servers, 4)
				assert.EqualValues(t, serverURL1, patchedOASObj.Servers[0].URL)

				foundServer2 := false
				foundServer3 := false
				for _, srv := range patchedOASObj.Servers {
					if srv.URL == serverURL2 {
						foundServer2 = true
					}
					if srv.URL == serverURL3 {
						foundServer3 = true
					}
				}
				assert.True(t, foundServer2, "User server 2 should be retained")
				assert.True(t, foundServer3, "User server 3 should be retained")
				// Reset
				testUpdateAPI(t, ts, &oasAPI, oasAPIID, true)
			})
		})

		t.Run("error on invalid upstreamURL", func(t *testing.T) {
			apiInOAS := copyOAS(oasAPI)
			fillPaths(&apiInOAS)
			delete(apiInOAS.Extensions, oas.ExtensionTykAPIGateway)

			upstreamURL := "new-upstream.org"

			params := map[string]string{
				"upstreamURL": upstreamURL,
			}

			patchPath := fmt.Sprintf("/tyk/apis/oas/%s", apiID)

			_, _ = ts.Run(t, []test.TestCase{
				{AdminAuth: true, Method: http.MethodPatch, Path: patchPath, Data: &apiInOAS,
					QueryParams: params,
					BodyMatch:   `The manually configured upstream URL is not valid. The URL must be absolute and properly formatted \(e.g. https://example.com\). Please check the URL format and try again.`,
					Code:        http.StatusBadRequest},
			}...)
		})

		t.Run("request validation", func(t *testing.T) {
			patchPath := fmt.Sprintf("/tyk/apis/oas/%s", apiID)

			t.Run("empty apiID", func(t *testing.T) {
				apiInOAS := copyOAS(oasAPI)
				fillPaths(&apiInOAS)
				delete(apiInOAS.Extensions, oas.ExtensionTykAPIGateway)

				patchPath := fmt.Sprintf("/tyk/apis/oas/%s", " ")

				_, _ = ts.Run(t, []test.TestCase{
					{AdminAuth: true, Method: http.MethodPatch, Path: patchPath, Data: &apiInOAS,
						BodyMatch: `"message":"Must specify an apiID to patch"`, Code: http.StatusBadRequest},
				}...)
			})

			t.Run("malformed body", func(t *testing.T) {
				apiInOAS := copyOAS(oasAPI)
				fillPaths(&apiInOAS)
				delete(apiInOAS.Extensions, oas.ExtensionTykAPIGateway)

				_, _ = ts.Run(t, []test.TestCase{
					{AdminAuth: true, Method: http.MethodPatch, Path: patchPath, Data: `oas-body`,
						BodyMatch: `"message":"request malformed"`, Code: http.StatusBadRequest},
				}...)
			})

			t.Run("error when APIID doesn't exist in gw", func(t *testing.T) {
				apiInOAS := copyOAS(oasAPI)
				fillPaths(&apiInOAS)

				delete(apiInOAS.Extensions, oas.ExtensionTykAPIGateway)

				nonExistingAPIID := "non-existing-api-id"
				patchPath := fmt.Sprintf("/tyk/apis/oas/%s", nonExistingAPIID)

				_, _ = ts.Run(t, []test.TestCase{
					{AdminAuth: true, Method: http.MethodPatch, Path: patchPath, Data: &apiInOAS,
						BodyMatchFunc: func(body []byte) bool {
							resp := apiStatusMessage{}
							err := json.Unmarshal(body, &resp)
							if err != nil {
								return false
							}
							return apidef.ErrAPINotFound.Error() == resp.Message
						},
						Code: http.StatusNotFound},
				}...)
			})

			t.Run("when dashboard app config set to true", func(t *testing.T) {
				apiInOAS := copyOAS(oasAPI)
				fillPaths(&apiInOAS)

				conf := ts.Gw.GetConfig()
				conf.UseDBAppConfigs = true
				ts.Gw.SetConfig(conf)

				defer func() {
					conf.UseDBAppConfigs = false
					ts.Gw.SetConfig(conf)
				}()

				delete(apiInOAS.Extensions, oas.ExtensionTykAPIGateway)

				_, _ = ts.Run(t, []test.TestCase{
					{AdminAuth: true, Method: http.MethodPatch, Path: patchPath, Data: &apiInOAS,
						BodyMatch: "Due to enabled use_db_app_configs, please use the Dashboard API",
						Code:      http.StatusInternalServerError},
				}...)
			})

			t.Run("fail when non OAS API tried to patch", func(t *testing.T) {
				oldAPI.APIDefinition.SetDisabledFlags()
				oldAPI.OAS.Fill(*oldAPI.APIDefinition)
				apiInOAS := oldAPI.OAS
				fillPaths(&apiInOAS)
				tykExt := apiInOAS.GetTykExtension()
				tykExt.Info.Name = "patched-oas-api"
				tykExt.Info.Versioning.Default = "default"
				tykExt.Info.Versioning.Versions = []oas.VersionToID{}
				tykExt.Server.GatewayTags = nil
				tykExt.Upstream.MutualTLS = nil
				tykExt.Upstream.CertificatePinning = nil
				apiInOAS.T.Info = &openapi3.Info{Title: "patched-oas-doc", Version: "1"}
				apiInOAS.OpenAPI = "3.0.3"

				patchPath := fmt.Sprintf("/tyk/apis/oas/%s", oldAPI.APIID)
				_, _ = ts.Run(t, []test.TestCase{
					{AdminAuth: true, Method: http.MethodPatch, Path: patchPath, Data: &apiInOAS,
						BodyMatch: apidef.ErrAPINotMigrated.Error(),
						Code:      http.StatusBadRequest},
				}...)
			})

		})

		t.Run("OAS validation", func(t *testing.T) {
			apiInOAS := copyOAS(oasAPI)
			fillPaths(&apiInOAS)

			delete(apiInOAS.T.Extensions, oas.ExtensionTykAPIGateway)
			apiInOAS.Paths = nil

			patchPath := fmt.Sprintf("/tyk/apis/oas/%s", apiID)

			_, _ = ts.Run(t, []test.TestCase{
				{AdminAuth: true, Method: http.MethodPatch, Path: patchPath, Data: &apiInOAS,
					BodyMatch: `"paths: Invalid type. Expected: object, given: null"`, Code: http.StatusBadRequest},
			}...)
		})

	})

	t.Run("delete", func(t *testing.T) {
		basePath := "/tyk/apis/"
		t.Run("oas", func(t *testing.T) {
			listenPath := "/" + strings.TrimSuffix(oasAPIID, "-id") + "/"
			defOASFilePath := filepath.Join(ts.Gw.GetConfig().AppPath, oasAPIID+"-oas.json")
			defFilePath := filepath.Join(ts.Gw.GetConfig().AppPath, oasAPIID+".json")

			_, err := os.Stat(defFilePath)
			assert.NoError(t, err)

			_, err = os.Stat(defOASFilePath)
			assert.NoError(t, err)

			path := basePath + oasAPIID
			oasPath := oasBasePath + "/" + oasAPIID

			_, _ = ts.Run(t, []test.TestCase{
				{Method: http.MethodGet, Path: listenPath, Code: http.StatusOK},
				{AdminAuth: true, Method: http.MethodGet, Path: path, BodyNotMatch: "info", Code: http.StatusOK},
				{AdminAuth: true, Method: http.MethodGet, Path: oasPath, BodyMatch: `info`, Code: http.StatusOK},
				{AdminAuth: true, Method: http.MethodDelete, Path: path, BodyMatch: `"action":"deleted"`, Code: http.StatusOK},
			}...)

			ts.Gw.DoReload()

			_, _ = ts.Run(t, []test.TestCase{
				{AdminAuth: true, Method: http.MethodGet, Path: oasPath,
					BodyMatch: `"message":"API not found"`, Code: http.StatusNotFound},
				{AdminAuth: true, Method: http.MethodGet, Path: path,
					BodyMatch: `"message":"API not found"`, Code: http.StatusNotFound},
				{Method: http.MethodGet, Path: listenPath, Code: http.StatusNotFound},
			}...)

			_, err = os.Stat(defFilePath)
			assert.Error(t, err)

			_, err = os.Stat(defOASFilePath)
			assert.Error(t, err)
		})

		t.Run("old api", func(t *testing.T) {
			listenPath := "/" + strings.TrimSuffix(oldAPIID, "-id") + "/"
			defOASFilePath := filepath.Join(ts.Gw.GetConfig().AppPath, oldAPIID+"-oas.json")
			defFilePath := filepath.Join(ts.Gw.GetConfig().AppPath, oldAPIID+".json")

			_, err := os.Stat(defFilePath)
			assert.NoError(t, err)

			// assert no OAS spec file saved when not in OAS mode
			_, err = os.Stat(defOASFilePath)
			assert.Error(t, err)

			path := basePath + oldAPIID
			oasPath := oasBasePath + "/" + oldAPIID

			_, _ = ts.Run(t, []test.TestCase{
				{Method: http.MethodGet, Path: listenPath, Code: http.StatusOK},
				{AdminAuth: true, Method: http.MethodGet, Path: path, BodyNotMatch: "components", Code: http.StatusOK},
				{AdminAuth: true, Method: http.MethodGet, Path: oasPath,
					BodyMatch: apidef.ErrOASGetForOldAPI.Error(), Code: http.StatusBadRequest},
				{AdminAuth: true, Method: http.MethodDelete, Path: path, BodyMatch: `"action":"deleted"`, Code: http.StatusOK},
			}...)

			ts.Gw.DoReload()

			_, _ = ts.Run(t, []test.TestCase{
				{AdminAuth: true, Method: http.MethodGet, Path: oasPath,
					BodyMatch: `"message":"API not found"`, Code: http.StatusNotFound},
				{AdminAuth: true, Method: http.MethodGet, Path: path,
					BodyMatch: `"message":"API not found"`, Code: http.StatusNotFound},
				{Method: http.MethodGet, Path: listenPath, Code: http.StatusNotFound},
			}...)

			_, err = os.Stat(defFilePath)
			assert.Error(t, err)
		})
	})

	t.Run("import/OAS", func(t *testing.T) {
		configParams := func(ext oas.TykExtensionConfigParams) map[string]string {
			params := map[string]string{}
			if ext.UpstreamURL != "" {
				params["upstreamURL"] = ext.UpstreamURL
			}

			if ext.ListenPath != "" {
				params["listenPath"] = ext.ListenPath
			}

			if ext.CustomDomain != "" {
				params["customDomain"] = ext.CustomDomain
			}

			if ext.ApiID != "" {
				params["apiID"] = ext.ApiID
			}

			return params
		}

		ext := oas.TykExtensionConfigParams{
			CustomDomain: "example.com",
			UpstreamURL:  TestHttpAny,
			ListenPath:   "/listen-path",
			ApiID:        oasAPIID,
		}

		oasCopy := func(withTykExt bool, setter func(t *openapi3.T)) []byte {
			toOas := oas.OAS{T: openapi3.T{
				OpenAPI: "3.0.3",
				Info: &openapi3.Info{
					Title:   "example oas doc",
					Version: "1",
				},
				Paths: openapi3.NewPaths(),
				Servers: openapi3.Servers{
					&openapi3.Server{
						URL:         "http://upstream.example.com",
						Description: "main server upstream",
					},
				},
			}}
			if withTykExt {
				toOas.SetTykExtension(&oas.XTykAPIGateway{
					Info: oas.Info{
						Name: "oas api",
						ID:   oasAPIID,
						State: oas.State{
							Active: false,
						},
					},
					Upstream: oas.Upstream{
						URL: TestHttpAny,
					},
					Server: oas.Server{
						ListenPath: oas.ListenPath{
							Value: "/oas-api/",
							Strip: false,
						},
					},
				})
			}
			if setter != nil {
				setter(&toOas.T)
			}
			data, _ := toOas.MarshalJSON()
			return data
		}

		t.Run("error with tyk extension", func(t *testing.T) {
			testImportOAS(t, ts, test.TestCase{
				Code: http.StatusBadRequest, BodyMatch: apidef.ErrImportWithTykExtension.Error(), Data: oasCopy(true, nil), AdminAuth: true,
			})
		})

		t.Run("success without tyk extension", func(t *testing.T) {
			params := configParams(ext)
			importedOASAPIID := testImportOAS(t, ts, test.TestCase{
				Code: http.StatusOK, QueryParams: params, BodyMatch: "added", Data: oasCopy(false, nil), AdminAuth: true,
			})

			importT := testGetOASAPI(t, ts, importedOASAPIID, "example oas doc", "example oas doc")
			importedOAS := oas.OAS{T: importT}
			assert.True(t, importedOAS.GetTykExtension().Server.ListenPath.Strip)
		})

		t.Run("missing paths from OAS", func(t *testing.T) {
			params := configParams(ext)
			data := oasCopy(false, func(t *openapi3.T) {
				t.Paths = nil
			})
			testImportOAS(t, ts, test.TestCase{Code: http.StatusBadRequest, Data: data, AdminAuth: true, QueryParams: params})
		})

		t.Run("malformed upstream URL", func(t *testing.T) {
			newParam := ext
			newParam.UpstreamURL = "upstream.example.com"
			params := configParams(newParam)
			_ = testImportOAS(t, ts, test.TestCase{QueryParams: params,
				Code: http.StatusBadRequest, Data: oasCopy(false, nil), AdminAuth: true,
				BodyMatch: `The manually configured upstream URL is not valid. The URL must be absolute and properly formatted \(e.g. https://example.com\). Please check the URL format and try again.`,
			})
		})

		t.Run("missing upstream URL", func(t *testing.T) {
			oasAPI := oasCopy(false, func(t *openapi3.T) {
				t.Servers = openapi3.Servers{}
			})
			_ = testImportOAS(t, ts, test.TestCase{Code: http.StatusBadRequest, Data: oasAPI, AdminAuth: true,
				BodyMatch: "The ‘servers’ object is empty in your OAS. You can either add a ‘servers’ section to your OpenAPI description or provide a Custom Upstream URL in the manual configuration options below."})
		})

		t.Run("success without config query params, no tyk ext", func(t *testing.T) {
			importedOASAPIID := testImportOAS(t, ts, test.TestCase{Code: http.StatusOK, Data: oasCopy(false, nil), AdminAuth: true})

			importT := testGetOASAPI(t, ts, importedOASAPIID, "example oas doc", "example oas doc")
			importedOAS := oas.OAS{T: importT}
			assert.True(t, importedOAS.GetTykExtension().Server.ListenPath.Strip)
			// ensure context variables are enabled by default in import
			assert.True(t, importedOAS.GetTykMiddleware().Global.ContextVariables.Enabled)
			// ensure traffic logs are enabled by default in import
			assert.True(t, importedOAS.GetTykMiddleware().Global.TrafficLogs.Enabled)
		})

		t.Run("block when dashboard app config set to true", func(t *testing.T) {
			apiInOAS := oasCopy(false, nil)

			conf := ts.Gw.GetConfig()
			conf.UseDBAppConfigs = true
			ts.Gw.SetConfig(conf)

			defer func() {
				conf.UseDBAppConfigs = false
				ts.Gw.SetConfig(conf)
			}()

			_, _ = ts.Run(t, []test.TestCase{
				{AdminAuth: true, Method: http.MethodPost, Path: "/tyk/apis/oas/import", Data: &apiInOAS,
					BodyMatch: "Due to enabled use_db_app_configs, please use the Dashboard API",
					Code:      http.StatusInternalServerError},
			}...)
		})

	})
}

func testUpdateAPI(t *testing.T, ts *Test, api interface{}, apiID string, oasTyped bool) {
	t.Helper()
	updatePath := "/tyk/apis/"
	if oasTyped {
		updatePath += "oas/"
	}
	updatePath += apiID

	_, _ = ts.Run(t, []test.TestCase{
		{AdminAuth: true, Method: http.MethodPut, Path: updatePath, Data: &api,
			BodyMatch: `"action":"modified"`, Code: http.StatusOK},
	}...)

	ts.Gw.DoReload()
}

func testGetOASAPI(t *testing.T, d *Test, id, name, title string) (oasDoc openapi3.T) {
	t.Helper()
	getPath := "/tyk/apis/oas/" + id
	bodyMatch := fmt.Sprintf(`{.*"info":{"title":"%s".*"x-tyk-api-gateway":{"info":{.*"name":"%s"`, title, name)

	resp, _ := d.Run(t, test.TestCase{AdminAuth: true, Method: http.MethodGet, Path: getPath,
		BodyMatch: bodyMatch, Code: http.StatusOK})

	respInBytes, _ := ioutil.ReadAll(resp.Body)
	_ = json.Unmarshal(respInBytes, &oasDoc)

	return oasDoc
}

func testGetOldAPI(t *testing.T, d *Test, id, name string) (oldAPI apidef.APIDefinition) {
	t.Helper()

	getPath := "/tyk/apis/" + id
	bodyMatch := fmt.Sprintf(`"name":"%s".*`, name)

	resp, _ := d.Run(t, test.TestCase{AdminAuth: true, Method: http.MethodGet, Path: getPath,
		BodyMatch: bodyMatch, BodyNotMatch: "components", Code: http.StatusOK})

	respInBytes, _ := ioutil.ReadAll(resp.Body)
	_ = json.Unmarshal(respInBytes, &oldAPI)

	return oldAPI
}

func testPatchOAS(t *testing.T, ts *Test, api oas.OAS, params map[string]string, apiID string) {
	t.Helper()
	patchPath := fmt.Sprintf("/tyk/apis/oas/%s", apiID)

	_, _ = ts.Run(t, []test.TestCase{
		{AdminAuth: true, Method: http.MethodPatch, Path: patchPath, Data: &api,
			QueryParams: params, BodyMatch: `"action":"modified"`, Code: http.StatusOK},
	}...)

	ts.Gw.DoReload()
}

func testImportOAS(t *testing.T, ts *Test, testCase test.TestCase) string {
	t.Helper()
	var importResp apiModifyKeySuccess

	testCase.Path = "/tyk/apis/oas/import"
	testCase.Method = http.MethodPost
	resp, _ := ts.Run(t, testCase)

	respInBytes, _ := ioutil.ReadAll(resp.Body)
	_ = json.Unmarshal(respInBytes, &importResp)

	ts.Gw.DoReload()

	return importResp.Key
}

func TestGetAPI_WithVersionBaseID(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	const (
		baseVersionName = "base-version-name"
		v1VersionName   = "v1-version-name"
		v2VersionName   = "v2-version-name"
		v3VersionName   = "v3-version-name"
	)

	v1 := BuildAPI(func(a *APISpec) {
		a.APIID = "v1-api-id"
	})[0]

	v2 := BuildAPI(func(a *APISpec) {
		a.APIID = "v2-api-id"
	})[0]

	v3 := BuildAPI(func(a *APISpec) {
		a.APIID = "v3-api-id"
	})[0]

	baseAPI := BuildAPI(func(a *APISpec) {
		a.APIID = "base-api-id"
		a.VersionDefinition.Enabled = true
		a.VersionDefinition.Name = baseVersionName
		a.VersionDefinition.Default = v2VersionName
		a.VersionDefinition.Location = apidef.URLParamLocation
		a.VersionDefinition.Key = "version"
		a.VersionDefinition.Versions = map[string]string{
			v1VersionName: v1.APIID,
			v2VersionName: v2.APIID,
		}
	})[0]

	ts.Gw.LoadAPI(v1, v2, v3, baseAPI)

	baseAPIHeader := func(id string) map[string]string {
		return map[string]string{
			apidef.HeaderBaseAPIID: id,
		}
	}

	resp, _ := ts.Run(t, test.TestCase{AdminAuth: true, Path: "/tyk/apis/" + baseAPI.APIID, Code: http.StatusOK})
	assert.NotContains(t, resp.Header, http.CanonicalHeaderKey(apidef.HeaderBaseAPIID))

	_, _ = ts.Run(t, []test.TestCase{
		{AdminAuth: true, Path: "/tyk/apis/" + v1.APIID, HeadersMatch: baseAPIHeader(baseAPI.APIID), Code: http.StatusOK},
		{AdminAuth: true, Path: "/tyk/apis/" + v2.APIID, HeadersMatch: baseAPIHeader(baseAPI.APIID), Code: http.StatusOK},
	}...)

	delete(baseAPI.VersionDefinition.Versions, v1VersionName)
	baseAPI.VersionDefinition.Versions[v3VersionName] = v3.APIID

	ts.Gw.LoadAPI(v1, v2, v3, baseAPI)

	_, _ = ts.Run(t, []test.TestCase{
		{AdminAuth: true, Path: "/tyk/apis/" + v1.APIID, HeadersNotMatch: baseAPIHeader(baseAPI.APIID), Code: http.StatusOK},
		{AdminAuth: true, Path: "/tyk/apis/" + v2.APIID, HeadersMatch: baseAPIHeader(baseAPI.APIID), Code: http.StatusOK},
		{AdminAuth: true, Path: "/tyk/apis/" + v3.APIID, HeadersMatch: baseAPIHeader(baseAPI.APIID), Code: http.StatusOK},
	}...)
}

func TestGetOASAPI_WithVersionBaseID(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	const (
		baseVersionName = "base-version-name"
		v1VersionName   = "v1-version-name"
		v2VersionName   = "v2-version-name"
		v3VersionName   = "v3-version-name"
	)

	baseOAS := oas.OAS{
		T: openapi3.T{
			OpenAPI: "3.0.3",
			Info: &openapi3.Info{
				Title:   "oas doc",
				Version: "1",
			},
			Paths: openapi3.NewPaths(),
		},
	}

	v1 := BuildAPI(func(a *APISpec) {
		a.APIID = "v1-api-id"

		a.IsOAS = true
		a.OAS = baseOAS
		a.OAS.Fill(*a.APIDefinition)
	})[0]

	v2 := BuildAPI(func(a *APISpec) {
		a.APIID = "v2-api-id"

		a.IsOAS = true
		a.OAS = baseOAS
		a.OAS.Fill(*a.APIDefinition)
	})[0]

	v3 := BuildAPI(func(a *APISpec) {
		a.APIID = "v3-api-id"

		a.IsOAS = true
		a.OAS = baseOAS
		a.OAS.Fill(*a.APIDefinition)
	})[0]

	baseAPI := BuildAPI(func(a *APISpec) {
		a.APIID = "base-api-id"
		a.VersionDefinition.Enabled = true
		a.VersionDefinition.Name = baseVersionName
		a.VersionDefinition.Default = v2VersionName
		a.VersionDefinition.Location = apidef.URLParamLocation
		a.VersionDefinition.Key = "version"
		a.VersionDefinition.Versions = map[string]string{
			v1VersionName: v1.APIID,
			v2VersionName: v2.APIID,
		}

		a.IsOAS = true
		a.OAS = baseOAS
		a.OAS.Fill(*a.APIDefinition)
	})[0]

	ts.Gw.LoadAPI(v1, v2, v3, baseAPI)

	baseAPIHeader := func(id string) map[string]string {
		return map[string]string{
			apidef.HeaderBaseAPIID: id,
		}
	}

	resp, _ := ts.Run(t, test.TestCase{AdminAuth: true, Path: "/tyk/apis/oas/" + baseAPI.APIID, Code: http.StatusOK})
	assert.NotContains(t, resp.Header, http.CanonicalHeaderKey(apidef.HeaderBaseAPIID))

	_, _ = ts.Run(t, []test.TestCase{
		{AdminAuth: true, Path: "/tyk/apis/oas/" + v1.APIID, HeadersMatch: baseAPIHeader(baseAPI.APIID), Code: http.StatusOK},
		{AdminAuth: true, Path: "/tyk/apis/oas/" + v2.APIID, HeadersMatch: baseAPIHeader(baseAPI.APIID), Code: http.StatusOK},
	}...)

	delete(baseAPI.VersionDefinition.Versions, v1VersionName)
	baseAPI.VersionDefinition.Versions[v3VersionName] = v3.APIID

	ts.Gw.LoadAPI(v1, v2, v3, baseAPI)

	_, _ = ts.Run(t, []test.TestCase{
		{AdminAuth: true, Path: "/tyk/apis/oas/" + v1.APIID, HeadersNotMatch: baseAPIHeader(baseAPI.APIID), Code: http.StatusOK},
		{AdminAuth: true, Path: "/tyk/apis/oas/" + v2.APIID, HeadersMatch: baseAPIHeader(baseAPI.APIID), Code: http.StatusOK},
		{AdminAuth: true, Path: "/tyk/apis/oas/" + v3.APIID, HeadersMatch: baseAPIHeader(baseAPI.APIID), Code: http.StatusOK},
	}...)
}

func TestApplyLifetime(t *testing.T) {

	ts := StartTest(nil)
	defer ts.Close()

	ts.Gw.BuildAndLoadAPI(
		func(spec *APISpec) {
			spec.APIID = "api1"
		},
		func(spec *APISpec) {
			spec.APIID = "api2"
			spec.SessionLifetime = 1000
		},
		func(spec *APISpec) {
			spec.APIID = "api3"
			spec.SessionLifetime = 999
		},
	)

	testCases := []struct {
		name             string
		expectedLifetime int64
		getTestSession   func() user.SessionState
	}{
		{
			name:             "single api without session lifetime set",
			expectedLifetime: 0,
			getTestSession: func() user.SessionState {
				return user.SessionState{
					AccessRights: map[string]user.AccessDefinition{
						"api1": {
							APIID: "api1", Versions: []string{"v1"},
						},
					},
				}
			},
		},
		{
			name:             "many apis, one of them with session lifetime set",
			expectedLifetime: 1000,
			getTestSession: func() user.SessionState {
				return user.SessionState{
					AccessRights: map[string]user.AccessDefinition{
						"api1": {
							APIID: "api1", Versions: []string{"v1"},
						},
						"api2": {
							APIID: "api2", Versions: []string{"v1"},
						},
					},
				}
			},
		},
		{
			name:             "many apis with session lifetime set, greater should be used",
			expectedLifetime: 1000,
			getTestSession: func() user.SessionState {
				return user.SessionState{
					AccessRights: map[string]user.AccessDefinition{
						"api2": {
							APIID: "api2", Versions: []string{"v1"},
						},
						"api3": {
							APIID: "api3", Versions: []string{"v1"},
						},
					},
				}
			},
		},
		{
			name:             "Session without access rights",
			expectedLifetime: 0,
			getTestSession: func() user.SessionState {
				return user.SessionState{}
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			session := tc.getTestSession()
			assert.Equal(t, tc.expectedLifetime, ts.Gw.ApplyLifetime(&session, nil))
		})
	}
}

func TestSyncedKeyLifetime(t *testing.T) {
	notLoaded := map[string]user.AccessDefinition{
		"not-loaded": {APIID: "not-loaded", Versions: []string{"Default"}},
	}
	remote := func(ttl int64, err error) func() (int64, error) {
		return func() (int64, error) { return ttl, err }
	}

	testCases := []struct {
		name             string
		conf             func(*config.Config)
		session          user.SessionState
		remoteTTL        func() (int64, error)
		expectRemoteCall bool
		expectedLifetime int64
		expectSkip       bool
	}{
		{
			name:             "API not loaded, management layer TTL is used",
			session:          user.SessionState{AccessRights: notLoaded},
			remoteTTL:        remote(7200, nil),
			expectRemoteCall: true,
			expectedLifetime: 7200,
		},
		{
			name:             "API not loaded, management layer key without expiry",
			session:          user.SessionState{SessionLifetime: 3600, AccessRights: notLoaded},
			remoteTTL:        remote(-1, nil),
			expectRemoteCall: true,
			expectedLifetime: -1,
		},
		{
			name:             "API not loaded, management layer error falls back to key session lifetime",
			session:          user.SessionState{SessionLifetime: 3600, AccessRights: notLoaded},
			remoteTTL:        remote(0, errors.New("rpc down")),
			expectRemoteCall: true,
			expectedLifetime: 3600,
		},
		{
			name:             "API not loaded, key missing in management layer is skipped",
			session:          user.SessionState{SessionLifetime: 3600, AccessRights: notLoaded},
			remoteTTL:        remote(-2, nil),
			expectRemoteCall: true,
			expectedLifetime: 0,
			expectSkip:       true,
		},
		{
			name:             "API not loaded, no management layer lookup falls back to key session lifetime",
			session:          user.SessionState{SessionLifetime: 3600, AccessRights: notLoaded},
			expectedLifetime: 3600,
		},
		{
			name: "API not loaded, forced global session lifetime is used",
			conf: func(c *config.Config) {
				c.ForceGlobalSessionLifetime = true
				c.GlobalSessionLifetime = 1800
			},
			session:          user.SessionState{SessionLifetime: 3600, AccessRights: notLoaded},
			remoteTTL:        remote(7200, nil),
			expectedLifetime: 1800,
		},
		{
			name: "API loaded, lifetime is calculated locally",
			session: user.SessionState{AccessRights: map[string]user.AccessDefinition{
				"loaded": {APIID: "loaded", Versions: []string{"Default"}},
			}},
			remoteTTL:        remote(7200, nil),
			expectedLifetime: 1000,
		},
		{
			name: "API not loaded, unforced global lifetime is ignored, management layer TTL is used",
			conf: func(c *config.Config) {
				c.ForceGlobalSessionLifetime = false
				c.GlobalSessionLifetime = 1800
			},
			session:          user.SessionState{SessionLifetime: 0, AccessRights: notLoaded},
			remoteTTL:        remote(-1, nil),
			expectRemoteCall: true,
			expectedLifetime: -1,
		},
		{
			name: "API not loaded, unforced global lifetime does not override key lifetime",
			conf: func(c *config.Config) {
				c.ForceGlobalSessionLifetime = false
				c.GlobalSessionLifetime = 1800
			},
			session:          user.SessionState{SessionLifetime: 3600, AccessRights: notLoaded},
			remoteTTL:        remote(3600, nil),
			expectRemoteCall: true,
			expectedLifetime: 3600,
		},
		{
			name: "API not loaded, management layer error, unforced global lifetime is not a fallback",
			conf: func(c *config.Config) {
				c.ForceGlobalSessionLifetime = false
				c.GlobalSessionLifetime = 1800
			},
			session:          user.SessionState{SessionLifetime: 0, AccessRights: notLoaded},
			remoteTTL:        remote(0, errors.New("rpc down")),
			expectRemoteCall: true,
			expectedLifetime: 0,
		},
		{
			name: "API loaded without lifetime, unforced global lifetime is ignored",
			conf: func(c *config.Config) {
				c.ForceGlobalSessionLifetime = false
				c.GlobalSessionLifetime = 1800
			},
			session: user.SessionState{AccessRights: map[string]user.AccessDefinition{
				"loaded-no-lifetime": {APIID: "loaded-no-lifetime", Versions: []string{"Default"}},
			}},
			remoteTTL:        remote(7200, nil),
			expectedLifetime: 0,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ts := StartTest(tc.conf)
			defer ts.Close()

			ts.Gw.BuildAndLoadAPI(
				func(spec *APISpec) {
					spec.APIID = "loaded"
					spec.SessionLifetime = 1000
				},
				func(spec *APISpec) {
					spec.APIID = "loaded-no-lifetime"
					spec.Proxy.ListenPath = "/loaded-no-lifetime/"
				},
			)

			remoteCalled := false
			var remoteTTL func() (int64, error)
			if tc.remoteTTL != nil {
				remoteTTL = func() (int64, error) {
					remoteCalled = true
					return tc.remoteTTL()
				}
			}

			session := tc.session
			lifetime, exists := ts.Gw.syncedKeyLifetime(&session, remoteTTL)
			assert.Equal(t, tc.expectedLifetime, lifetime)
			assert.Equal(t, !tc.expectSkip, exists)
			assert.Equal(t, tc.expectRemoteCall, remoteCalled)
		})
	}
}

func TestHandleAddKey_SetsTTLWhenAPINotLoaded(t *testing.T) {
	ts := StartTest(func(c *config.Config) {
		c.HashKeys = false
	})
	defer ts.Close()

	const keyName = "synced-key-api-not-loaded"
	sess := user.SessionState{
		OrgID: "default",
		AccessRights: map[string]user.AccessDefinition{
			"not-loaded": {APIID: "not-loaded", APIName: "not-loaded", Versions: []string{"Default"}},
		},
	}
	sessionJSON, err := json.Marshal(sess)
	require.NoError(t, err)

	ts.Gw.handleAddKey(keyName, string(sessionJSON), "default", func() (int64, error) {
		return 3600, nil
	})

	ttl, err := ts.Gw.GlobalSessionManager.Store().GetExp(keyName)
	require.NoError(t, err)
	assert.InDelta(t, 3600, ttl, 5)
}

func TestHandleAddKey_SkipsKeyRemovedFromManagementLayer(t *testing.T) {
	ts := StartTest(func(c *config.Config) {
		c.HashKeys = false
	})
	defer ts.Close()

	const keyName = "synced-key-removed-upstream"
	sess := user.SessionState{
		OrgID: "default",
		AccessRights: map[string]user.AccessDefinition{
			"not-loaded": {APIID: "not-loaded", APIName: "not-loaded", Versions: []string{"Default"}},
		},
	}
	sessionJSON, err := json.Marshal(sess)
	require.NoError(t, err)

	ts.Gw.handleAddKey(keyName, string(sessionJSON), "default", func() (int64, error) {
		return -2, nil
	})

	_, err = ts.Gw.GlobalSessionManager.Store().GetKey(keyName)
	assert.ErrorIs(t, err, storage.ErrKeyNotFound)
}

func TestApplyLifetime_PostExpiry(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	ts.Gw.BuildAndLoadAPI(
		func(spec *APISpec) {
			spec.APIID = "api1"
			spec.SessionLifetime = 60
		},
	)

	now := time.Now().Unix()

	testCases := []struct {
		name   string
		sess   user.SessionState
		wantFn func(t *testing.T, got int64)
	}{
		{
			name: "delete returns TTL from Expires",
			sess: user.SessionState{
				PostExpiryAction: user.PostExpiryActionDelete,
				Expires:          now + 300,
				AccessRights: map[string]user.AccessDefinition{
					"api1": {APIID: "api1", Versions: []string{"v1"}},
				},
			},
			wantFn: func(t *testing.T, got int64) {
				assert.InDelta(t, 300, got, 10)
			},
		},
		{
			name: "retain grace=-1 returns -1",
			sess: user.SessionState{
				PostExpiryAction:      user.PostExpiryActionRetain,
				PostExpiryGracePeriod: -1,
				Expires:               now + 300,
				AccessRights: map[string]user.AccessDefinition{
					"api1": {APIID: "api1", Versions: []string{"v1"}},
				},
			},
			wantFn: func(t *testing.T, got int64) {
				assert.Equal(t, int64(-1), got)
			},
		},
		{
			name: "retain grace=600",
			sess: user.SessionState{
				PostExpiryAction:      user.PostExpiryActionRetain,
				PostExpiryGracePeriod: 600,
				Expires:               now + 300,
				AccessRights: map[string]user.AccessDefinition{
					"api1": {APIID: "api1", Versions: []string{"v1"}},
				},
			},
			wantFn: func(t *testing.T, got int64) {
				assert.InDelta(t, 900, got, 10)
			},
		},
		{
			name: "unset fields use legacy",
			sess: user.SessionState{
				AccessRights: map[string]user.AccessDefinition{
					"api1": {APIID: "api1", Versions: []string{"v1"}},
				},
			},
			wantFn: func(t *testing.T, got int64) {
				assert.Equal(t, int64(60), got)
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sess := tc.sess
			got := ts.Gw.ApplyLifetime(&sess)
			tc.wantFn(t, got)
		})
	}
}

func TestApplyLifetime_PostExpiry_FromPolicy(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
		spec.APIID = "api1"
		spec.UseKeylessAccess = false
		spec.OrgID = "default"
	})

	pID := ts.CreatePolicy(func(p *user.Policy) {
		p.PostExpiryAction = user.PostExpiryActionDelete
		p.PostExpiryGracePeriod = 600
		p.AccessRights = map[string]user.AccessDefinition{
			"api1": {APIID: "api1", Versions: []string{"v1"}},
		}
	})

	session, _ := ts.CreateSession(func(s *user.SessionState) {
		s.ApplyPolicies = []string{pID}
	})

	assert.Equal(t, user.PostExpiryActionDelete, session.PostExpiryAction)
	assert.Equal(t, int64(600), session.PostExpiryGracePeriod)

	// Set Expires and verify ApplyLifetime returns correct TTL
	now := time.Now().Unix()
	session.Expires = now + 300

	got := ts.Gw.ApplyLifetime(session)
	// TTL = Expires - now, should be around 300
	assert.InDelta(t, 300, got, 10)
}

func TestPostExpiryFields_APIRoundTrip(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
		spec.APIID = "api1"
		spec.UseKeylessAccess = false
		spec.OrgID = "default"
	})

	t.Run("direct key creation", func(t *testing.T) {
		session := CreateStandardSession()
		session.PostExpiryAction = user.PostExpiryActionRetain
		session.PostExpiryGracePeriod = 600
		session.AccessRights = map[string]user.AccessDefinition{
			"api1": {APIID: "api1", Versions: []string{"v1"}},
		}

		resp, err := ts.Do(test.TestCase{
			Method:    http.MethodPost,
			Path:      "/tyk/keys/create",
			Data:      session,
			AdminAuth: true,
		})
		assert.NoError(t, err)

		var keyResp apiModifyKeySuccess
		err = json.NewDecoder(resp.Body).Decode(&keyResp)
		assert.NoError(t, err)
		assert.Equal(t, "ok", keyResp.Status)

		// GET the key and verify post_expiry fields are returned
		stored, ok := ts.Gw.GlobalSessionManager.SessionDetail("default", keyResp.Key, false)
		assert.True(t, ok)
		assert.Equal(t, user.PostExpiryActionRetain, stored.PostExpiryAction)
		assert.Equal(t, int64(600), stored.PostExpiryGracePeriod)

		// Also verify via HTTP GET that the fields appear in the JSON response
		resp, err = ts.Do(test.TestCase{
			Method:    http.MethodGet,
			Path:      "/tyk/keys/" + keyResp.Key,
			AdminAuth: true,
		})
		assert.NoError(t, err)

		body, _ := ioutil.ReadAll(resp.Body)
		var fetched user.SessionState
		err = json.Unmarshal(body, &fetched)
		assert.NoError(t, err)
		assert.Equal(t, user.PostExpiryActionRetain, fetched.PostExpiryAction)
		assert.Equal(t, int64(600), fetched.PostExpiryGracePeriod)
	})

	t.Run("from policy", func(t *testing.T) {
		pID := ts.CreatePolicy(func(p *user.Policy) {
			p.PostExpiryAction = user.PostExpiryActionDelete
			p.PostExpiryGracePeriod = 3600
			p.AccessRights = map[string]user.AccessDefinition{
				"api1": {APIID: "api1", Versions: []string{"v1"}},
			}
		})

		session := CreateStandardSession()
		session.ApplyPolicies = []string{pID}
		session.AccessRights = map[string]user.AccessDefinition{
			"api1": {APIID: "api1", Versions: []string{"v1"}},
		}

		resp, err := ts.Do(test.TestCase{
			Method:    http.MethodPost,
			Path:      "/tyk/keys/create",
			Data:      session,
			AdminAuth: true,
		})
		assert.NoError(t, err)

		var keyResp apiModifyKeySuccess
		err = json.NewDecoder(resp.Body).Decode(&keyResp)
		assert.NoError(t, err)

		// GET the key via HTTP and verify policy values are applied
		resp, err = ts.Do(test.TestCase{
			Method:    http.MethodGet,
			Path:      "/tyk/keys/" + keyResp.Key,
			AdminAuth: true,
		})
		assert.NoError(t, err)

		body, _ := ioutil.ReadAll(resp.Body)
		var fetched user.SessionState
		err = json.Unmarshal(body, &fetched)
		assert.NoError(t, err)
		assert.Equal(t, user.PostExpiryActionDelete, fetched.PostExpiryAction)
		assert.Equal(t, int64(3600), fetched.PostExpiryGracePeriod)
	})
}

func TestOrgKeyHandler_LastUpdated(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	ts.Gw.BuildAndLoadAPI()
	session := CreateStandardSession()
	var prevLastUpdated string

	orgHandlerEndpoint := "/tyk/org/keys/default"

	_, _ = ts.Run(t, []test.TestCase{
		{AdminAuth: true, Method: http.MethodPost, Path: orgHandlerEndpoint, Data: session, Code: http.StatusOK},
		{AdminAuth: true, Method: http.MethodGet, Path: orgHandlerEndpoint, BodyMatchFunc: func(i []byte) bool {
			var s user.SessionState
			err := json.Unmarshal(i, &s)
			assert.NoError(t, err)

			prevLastUpdated = s.LastUpdated
			assert.NotEmpty(t, prevLastUpdated)

			return true
		}, Delay: time.Second},
		{AdminAuth: true, Method: http.MethodPut, Path: orgHandlerEndpoint, Data: session, Code: http.StatusOK},
		{AdminAuth: true, Method: http.MethodGet, Path: orgHandlerEndpoint, BodyMatchFunc: func(i []byte) bool {
			var s user.SessionState
			err := json.Unmarshal(i, &s)
			assert.NoError(t, err)

			assert.Greater(t, s.LastUpdated, prevLastUpdated)

			return true
		}},
	}...)
}

func TestDeletionOfPoliciesThatFromAKeyDoesNotMakeTheAPIKeyless(t *testing.T) {
	const testAPIID = "testAPIID"

	ts := StartTest(nil)
	defer ts.Close()

	apiID1 := testAPIID + "1"
	apiID2 := testAPIID + "2"
	orgId := "default"

	ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
		spec.APIID = apiID1
		spec.UseKeylessAccess = false
		spec.OrgID = orgId
		spec.Proxy.ListenPath = "/api1"
	}, func(spec *APISpec) {
		spec.APIID = apiID2
		spec.UseKeylessAccess = false
		spec.OrgID = orgId
		spec.Proxy.ListenPath = "/api2"
	})

	policyForApi1 := ts.CreatePolicy(func(p *user.Policy) {
		p.OrgID = orgId
		p.AccessRights = map[string]user.AccessDefinition{apiID1: {
			APIID: apiID1,
		}}
	})

	policyForApi2 := ts.CreatePolicy(func(p *user.Policy) {
		p.OrgID = orgId
		p.AccessRights = map[string]user.AccessDefinition{apiID2: {
			APIID: apiID2,
		}}
	})

	_, key := ts.CreateSession(func(s *user.SessionState) {
		s.ApplyPolicies = []string{policyForApi1, policyForApi2}
	})

	authHeaders := map[string]string{
		"authorization": key,
	}

	res, err := ts.Run(t, []test.TestCase{
		{Method: "GET", Path: "/api1", Headers: authHeaders, Code: 200},
		{Method: "GET", Path: "/api2", Headers: authHeaders, Code: 200},
	}...)
	assert.NotNil(t, res)
	assert.Nil(t, err)

	ts.DeletePolicy(internalmodel.NewScopedCustomPolicyId(orgId, policyForApi2))
	res, err = ts.Run(t, []test.TestCase{
		{Method: "GET", Path: "/api1", Headers: authHeaders, Code: 200},
		{Method: "GET", Path: "/api2", Headers: authHeaders, Code: 403},
	}...)
	assert.NotNil(t, res)
	assert.Nil(t, err)

	ts.DeletePolicy(internalmodel.NewScopedCustomPolicyId(orgId, policyForApi1))
	res, err = ts.Run(t, []test.TestCase{
		{Method: "GET", Path: "/api1", Headers: authHeaders, Code: 403},
		{Method: "GET", Path: "/api2", Headers: authHeaders, Code: 403},
	}...)
	assert.NotNil(t, res)
	assert.Nil(t, err)
}

func TestPurgeOAuthClientTokensEndpoint(t *testing.T) {
	conf := func(globalConf *config.Config) {
		// set tokens to be expired after 1 second
		globalConf.OauthTokenExpire = 1
		// cleanup tokens older than 2 seconds
		globalConf.OauthTokenExpiredRetainPeriod = 2
	}

	ts := StartTest(conf)
	defer ts.Close()

	t.Run("scope validation", func(t *testing.T) {
		ts.Run(t, []test.TestCase{
			{
				AdminAuth: true,
				Path:      "/tyk/oauth/tokens/",
				Method:    http.MethodDelete,
				Code:      http.StatusUnprocessableEntity,
			},
			{
				AdminAuth:   true,
				Path:        "/tyk/oauth/tokens/",
				QueryParams: map[string]string{"scope": "expired"},
				Method:      http.MethodDelete,
				Code:        http.StatusBadRequest,
			},
		}...)
	})

	assertTokensLen := func(t *testing.T, storageManager storage.Handler, storageKey string, expectedTokensLen int) {
		t.Helper()
		nowTs := time.Now().Unix()
		startScore := strconv.FormatInt(nowTs, 10)
		tokens, _, err := storageManager.GetSortedSetRange(storageKey, startScore, "+inf")
		assert.NoError(t, err)
		assert.Equal(t, expectedTokensLen, len(tokens))
	}

	t.Run("scope=lapsed", func(t *testing.T) {
		spec := ts.LoadTestOAuthSpec()

		clientID1, clientID2 := uuid.New(), uuid.New()

		ts.createOAuthClientIDAndTokens(t, spec, clientID1)
		ts.createOAuthClientIDAndTokens(t, spec, clientID2)
		storageKey1, storageKey2 := fmt.Sprintf("%s%s", prefixClientTokens, clientID1),
			fmt.Sprintf("%s%s", prefixClientTokens, clientID2)

		storageManager := ts.Gw.getGlobalMDCBStorageHandler(generateOAuthPrefix(spec.APIID), false)
		storageManager.Connect()

		assertTokensLen(t, storageManager, storageKey1, 3)
		assertTokensLen(t, storageManager, storageKey2, 3)

		time.Sleep(time.Second * 3)
		ts.Run(t, test.TestCase{
			ControlRequest: true,
			AdminAuth:      true,
			Path:           "/tyk/oauth/tokens",
			QueryParams:    map[string]string{"scope": "lapsed"},
			Method:         http.MethodDelete,
			Code:           http.StatusOK,
		})

		assertTokensLen(t, storageManager, storageKey1, 0)
		assertTokensLen(t, storageManager, storageKey2, 0)
	})
}

func TestKeyHandler_BatchFiltering_Integration(t *testing.T) {
	ts := StartTest(func(globalConf *config.Config) {
		globalConf.HashKeys = true
		globalConf.EnableHashedKeysListing = true
		globalConf.AllowMasterKeys = true
	})
	defer ts.Close()

	keyA := "key-access-api-one"
	sessionA := CreateStandardSession()
	sessionA.AccessRights = map[string]user.AccessDefinition{
		"api-one": {APIID: "api-one", Versions: []string{"Default"}},
	}
	err := ts.Gw.GlobalSessionManager.UpdateSession(keyA, sessionA, 100, false)
	assert.NoError(t, err)

	keyB := "key-access-api-two"
	sessionB := CreateStandardSession()
	sessionB.AccessRights = map[string]user.AccessDefinition{
		"api-two": {APIID: "api-two", Versions: []string{"Default"}},
	}
	err = ts.Gw.GlobalSessionManager.UpdateSession(keyB, sessionB, 100, false)
	assert.NoError(t, err)

	keyC := "key-master"
	sessionC := CreateStandardSession()
	sessionC.AccessRights = map[string]user.AccessDefinition{}
	err = ts.Gw.GlobalSessionManager.UpdateSession(keyC, sessionC, 100, false)
	assert.NoError(t, err)

	hashA := storage.HashKey(keyA, true)
	hashB := storage.HashKey(keyB, true)
	hashC := storage.HashKey(keyC, true)

	t.Run("Filter API One", func(t *testing.T) {
		uri := "/tyk/keys/?api_id=api-one"
		req := ts.withAuth(TestReq(t, "GET", uri, nil))
		rec := httptest.NewRecorder()
		ts.mainRouter().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		body := rec.Body.String()

		assert.Contains(t, body, hashA, "Should contain Key A Hash")
		assert.Contains(t, body, hashC, "Should contain Key C Hash")
		assert.NotContains(t, body, hashB, "Should NOT contain Key B Hash")
	})

	t.Run("Filter API Two", func(t *testing.T) {
		uri := "/tyk/keys/?api_id=api-two"
		req := ts.withAuth(TestReq(t, "GET", uri, nil))
		rec := httptest.NewRecorder()
		ts.mainRouter().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		body := rec.Body.String()

		assert.Contains(t, body, hashB, "Should contain Key B Hash")
		assert.Contains(t, body, hashC, "Should contain Key C Hash")
		assert.NotContains(t, body, hashA, "Should NOT contain Key A Hash")
	})

	t.Run("Filter Unknown API", func(t *testing.T) {
		uri := "/tyk/keys/?api_id=unknown-api"
		req := ts.withAuth(TestReq(t, "GET", uri, nil))
		rec := httptest.NewRecorder()
		ts.mainRouter().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		body := rec.Body.String()

		assert.Contains(t, body, hashC, "Should contain Key C Hash (Master)")
		assert.NotContains(t, body, hashA, "Should NOT contain Key A Hash")
		assert.NotContains(t, body, hashB, "Should NOT contain Key B Hash")
	})
}

func TestKeyHandler_ContextCancellation(t *testing.T) {
	ts := StartTest(func(globalConf *config.Config) {
		globalConf.HashKeys = true
		globalConf.EnableHashedKeysListing = true
		globalConf.AllowMasterKeys = true
	})
	defer ts.Close()

	keyA := "key-slow"
	sessionA := CreateStandardSession()
	sessionA.AccessRights = map[string]user.AccessDefinition{
		"api-one": {APIID: "api-one", Versions: []string{"Default"}},
	}
	err := ts.Gw.GlobalSessionManager.UpdateSession(keyA, sessionA, 100, false)
	assert.NoError(t, err)

	uri := "/tyk/keys/?api_id=api-one"
	req := ts.withAuth(TestReq(t, "GET", uri, nil))

	ctx, cancel := context.WithCancel(req.Context())
	cancel()
	req = req.WithContext(ctx)

	rec := httptest.NewRecorder()
	ts.mainRouter().ServeHTTP(rec, req)

	assert.Equal(t, http.StatusGatewayTimeout, rec.Code)
	assert.Contains(t, rec.Body.String(), "Request timeout")
}

func TestAPIMCPListing(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	allAPIs := ts.Gw.BuildAndLoadAPI(
		func(spec *APISpec) {
			spec.APIID = "mcp-api-1"
			spec.Name = "MCP API 1"
			spec.MarkAsMCP()
		},
		func(spec *APISpec) {
			spec.APIID = "mcp-api-2"
			spec.Name = "MCP API 2"
			spec.MarkAsMCP()
		},
		func(spec *APISpec) {
			spec.APIID = "api-1"
			spec.Name = "Regular API 1"
		},
		func(spec *APISpec) {
			spec.APIID = "api-2"
			spec.Name = "Regular API 2"
		},
	)

	require.Len(t, allAPIs, 4)

	mcpAPI1 := allAPIs[0]
	mcpAPI2 := allAPIs[1]
	regularAPI1 := allAPIs[2]
	regularAPI2 := allAPIs[3]

	t.Run("/tyk/apis excludes MCP by default", func(t *testing.T) {
		req := TestReq(t, "GET", "/tyk/apis/", nil)
		req = ts.withAuth(req)
		rec := httptest.NewRecorder()
		ts.mainRouter().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)

		var apis []*apidef.APIDefinition
		err := json.Unmarshal(rec.Body.Bytes(), &apis)
		assert.NoError(t, err)
		assert.Len(t, apis, 2, "Should only return non-MCP APIs by default")

		apiIDs := make([]string, len(apis))
		for i, api := range apis {
			apiIDs[i] = api.APIID
		}
		assert.NotContains(t, apiIDs, mcpAPI1.APIID, "MCP API 1 should be excluded by default")
		assert.NotContains(t, apiIDs, mcpAPI2.APIID, "MCP API 2 should be excluded by default")
		assert.Contains(t, apiIDs, regularAPI1.APIID)
		assert.Contains(t, apiIDs, regularAPI2.APIID)
	})

	t.Run("/tyk/apis?include_types=mcp includes all APIs", func(t *testing.T) {
		req := TestReq(t, "GET", "/tyk/apis/?include_types=mcp", nil)
		req = ts.withAuth(req)
		rec := httptest.NewRecorder()
		ts.mainRouter().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)

		var apis []*apidef.APIDefinition
		err := json.Unmarshal(rec.Body.Bytes(), &apis)
		assert.NoError(t, err)
		assert.Len(t, apis, 4, "Should return all APIs including MCP when include_types=mcp")

		apiIDs := make([]string, len(apis))
		for i, api := range apis {
			apiIDs[i] = api.APIID
		}
		assert.Contains(t, apiIDs, mcpAPI1.APIID)
		assert.Contains(t, apiIDs, mcpAPI2.APIID)
		assert.Contains(t, apiIDs, regularAPI1.APIID)
		assert.Contains(t, apiIDs, regularAPI2.APIID)
	})

	t.Run("/tyk/mcps returns only MCP Proxies", func(t *testing.T) {
		req := TestReq(t, "GET", "/tyk/mcps/", nil)
		req = ts.withAuth(req)
		rec := httptest.NewRecorder()
		ts.mainRouter().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)

		var response []interface{}
		err := json.Unmarshal(rec.Body.Bytes(), &response)
		assert.NoError(t, err)
		assert.Len(t, response, 2)

		mcpAPI1Spec := ts.Gw.getApiSpec(mcpAPI1.APIID)
		assert.NotNil(t, mcpAPI1Spec)
		assert.True(t, mcpAPI1Spec.IsMCP())

		mcpAPI2Spec := ts.Gw.getApiSpec(mcpAPI2.APIID)
		assert.NotNil(t, mcpAPI2Spec)
		assert.True(t, mcpAPI2Spec.IsMCP())
	})

	t.Run("GET /tyk/mcps/{apiID} returns MCP Proxy", func(t *testing.T) {
		req := TestReq(t, "GET", "/tyk/mcps/"+mcpAPI1.APIID, nil)
		req = ts.withAuth(req)
		rec := httptest.NewRecorder()
		ts.mainRouter().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)

		var response map[string]interface{}
		err := json.Unmarshal(rec.Body.Bytes(), &response)
		assert.NoError(t, err)
		assert.NotNil(t, response)
	})

	t.Run("GET /tyk/mcps/{apiID} returns 404 for non-MCP Proxy", func(t *testing.T) {
		req := TestReq(t, "GET", "/tyk/mcps/"+regularAPI1.APIID, nil)
		req = ts.withAuth(req)
		rec := httptest.NewRecorder()
		ts.mainRouter().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusNotFound, rec.Code)
		assert.Contains(t, rec.Body.String(), "is not an MCP Proxy")
	})

	t.Run("GET /tyk/mcps/{apiID} returns 404 for non-existent API", func(t *testing.T) {
		req := TestReq(t, "GET", "/tyk/mcps/non-existent-api", nil)
		req = ts.withAuth(req)
		rec := httptest.NewRecorder()
		ts.mainRouter().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusNotFound, rec.Code)
	})

	t.Run("POST /tyk/mcps creates MCP Proxy", func(t *testing.T) {
		tykExt := oas.XTykAPIGateway{
			Info: oas.Info{
				Name: "New MCP API",
				ID:   "new-mcp-api",
				State: oas.State{
					Active: true,
				},
			},
			Upstream: oas.Upstream{
				URL: TestHttpAny,
			},
			Server: oas.Server{
				ListenPath: oas.ListenPath{
					Value: "/new-mcp/",
					Strip: false,
				},
			},
		}

		oasAPI := openapi3.T{
			OpenAPI: "3.0.3",
			Info: &openapi3.Info{
				Title:   "New MCP",
				Version: "1",
			},
			Paths: openapi3.NewPaths(),
		}

		oasAPI.Extensions = map[string]interface{}{
			oas.ExtensionTykAPIGateway: tykExt,
		}

		req := TestReq(t, "POST", "/tyk/mcps", &oasAPI)
		req = ts.withAuth(req)
		rec := httptest.NewRecorder()
		ts.mainRouter().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)

		var response apiModifyKeySuccess
		err := json.Unmarshal(rec.Body.Bytes(), &response)
		assert.NoError(t, err)
		assert.Equal(t, "new-mcp-api", response.Key)
		assert.Equal(t, "added", response.Action)

		ts.Gw.DoReload()

		api := ts.Gw.getApiSpec("new-mcp-api")
		assert.NotNil(t, api)
		assert.True(t, api.IsMCP())
		assert.Equal(t, "New MCP API", api.Name)
	})

	t.Run("POST /tyk/mcps generates API ID if not provided", func(t *testing.T) {
		tykExt := oas.XTykAPIGateway{
			Info: oas.Info{
				Name: "Auto ID MCP",
				State: oas.State{
					Active: true,
				},
			},
			Upstream: oas.Upstream{
				URL: TestHttpAny,
			},
			Server: oas.Server{
				ListenPath: oas.ListenPath{
					Value: "/auto-id-mcp/",
					Strip: false,
				},
			},
		}

		oasAPI := openapi3.T{
			OpenAPI: "3.0.3",
			Info: &openapi3.Info{
				Title:   "Auto ID MCP",
				Version: "1",
			},
			Paths: openapi3.NewPaths(),
		}

		oasAPI.Extensions = map[string]interface{}{
			oas.ExtensionTykAPIGateway: tykExt,
		}

		req := TestReq(t, "POST", "/tyk/mcps", &oasAPI)
		req = ts.withAuth(req)
		rec := httptest.NewRecorder()
		ts.mainRouter().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)

		var response apiModifyKeySuccess
		err := json.Unmarshal(rec.Body.Bytes(), &response)
		assert.NoError(t, err)
		assert.NotEmpty(t, response.Key)
		assert.Equal(t, "added", response.Action)

		ts.Gw.DoReload()

		api := ts.Gw.getApiSpec(response.Key)
		assert.NotNil(t, api)
		assert.True(t, api.IsMCP())
	})

	t.Run("POST /tyk/mcps succeeds without primitives", func(t *testing.T) {
		tykExt := oas.XTykAPIGateway{
			Info: oas.Info{
				Name: "MCP Without Primitives",
				ID:   "mcp-no-primitives",
				State: oas.State{
					Active: true,
				},
			},
			Upstream: oas.Upstream{
				URL: TestHttpAny,
			},
			Server: oas.Server{
				ListenPath: oas.ListenPath{
					Value: "/mcp-no-primitives/",
					Strip: false,
				},
			},
		}

		oasAPI := openapi3.T{
			OpenAPI: "3.0.3",
			Info: &openapi3.Info{
				Title:   "MCP Without Primitives",
				Version: "1",
			},
			Paths: openapi3.NewPaths(),
		}

		oasAPI.Extensions = map[string]interface{}{
			oas.ExtensionTykAPIGateway: tykExt,
		}

		req := TestReq(t, "POST", "/tyk/mcps", &oasAPI)
		req = ts.withAuth(req)
		rec := httptest.NewRecorder()
		ts.mainRouter().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)

		var response apiModifyKeySuccess
		err := json.Unmarshal(rec.Body.Bytes(), &response)
		assert.NoError(t, err)
		assert.Equal(t, "mcp-no-primitives", response.Key)

		ts.Gw.DoReload()

		api := ts.Gw.getApiSpec("mcp-no-primitives")
		assert.NotNil(t, api)
		assert.True(t, api.IsMCP())
	})

	t.Run("POST /tyk/mcps succeeds with valid primitives", func(t *testing.T) {
		tykExt := oas.XTykAPIGateway{
			Info: oas.Info{
				Name: "MCP With Primitives",
				ID:   "mcp-with-primitives",
				State: oas.State{
					Active: true,
				},
			},
			Upstream: oas.Upstream{
				URL: TestHttpAny,
			},
			Server: oas.Server{
				ListenPath: oas.ListenPath{
					Value: "/mcp-with-primitives/",
					Strip: false,
				},
			},
			Middleware: &oas.Middleware{
				McpTools: map[string]*oas.MCPPrimitive{
					"getTool1": {
						Operation: oas.Operation{
							Allow: &oas.Allowance{
								Enabled: true,
							},
						},
					},
				},
				McpResources: map[string]*oas.MCPPrimitive{
					"getResource1": {
						Operation: oas.Operation{
							Allow: &oas.Allowance{
								Enabled: true,
							},
						},
					},
				},
				McpPrompts: map[string]*oas.MCPPrimitive{
					"getPrompt1": {
						Operation: oas.Operation{
							Allow: &oas.Allowance{
								Enabled: true,
							},
						},
					},
				},
			},
		}

		oasAPI := openapi3.T{
			OpenAPI: "3.0.3",
			Info: &openapi3.Info{
				Title:   "MCP With Primitives",
				Version: "1",
			},
			Paths: openapi3.NewPaths(),
		}

		oasAPI.Extensions = map[string]interface{}{
			oas.ExtensionTykAPIGateway: tykExt,
		}

		req := TestReq(t, "POST", "/tyk/mcps", &oasAPI)
		req = ts.withAuth(req)
		rec := httptest.NewRecorder()
		ts.mainRouter().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)

		var response apiModifyKeySuccess
		err := json.Unmarshal(rec.Body.Bytes(), &response)
		assert.NoError(t, err)
		assert.Equal(t, "mcp-with-primitives", response.Key)

		ts.Gw.DoReload()

		api := ts.Gw.getApiSpec("mcp-with-primitives")
		assert.NotNil(t, api)
		assert.True(t, api.IsMCP())
	})

	t.Run("PUT /tyk/mcps/{apiID} updates MCP Proxy", func(t *testing.T) {
		createTykExt := oas.XTykAPIGateway{
			Info: oas.Info{
				Name: "Original MCP",
				ID:   "update-test-api",
				State: oas.State{
					Active: true,
				},
			},
			Upstream: oas.Upstream{
				URL: TestHttpAny,
			},
			Server: oas.Server{
				ListenPath: oas.ListenPath{
					Value: "/original-mcp/",
					Strip: false,
				},
			},
		}

		createOasAPI := openapi3.T{
			OpenAPI: "3.0.3",
			Info: &openapi3.Info{
				Title:   "Original MCP",
				Version: "1",
			},
			Paths: openapi3.NewPaths(),
		}

		createOasAPI.Extensions = map[string]interface{}{
			oas.ExtensionTykAPIGateway: createTykExt,
		}

		req := TestReq(t, "POST", "/tyk/mcps", &createOasAPI)
		req = ts.withAuth(req)
		rec := httptest.NewRecorder()
		ts.mainRouter().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)

		ts.Gw.DoReload()

		updateTykExt := oas.XTykAPIGateway{
			Info: oas.Info{
				Name: "Updated MCP API",
				ID:   "update-test-api",
				State: oas.State{
					Active: true,
				},
			},
			Upstream: oas.Upstream{
				URL: "http://updated-upstream.com",
			},
			Server: oas.Server{
				ListenPath: oas.ListenPath{
					Value: "/updated-mcp/",
					Strip: false,
				},
			},
		}

		updateOasAPI := openapi3.T{
			OpenAPI: "3.0.3",
			Info: &openapi3.Info{
				Title:   "Updated MCP",
				Version: "1",
			},
			Paths: openapi3.NewPaths(),
		}

		updateOasAPI.Extensions = map[string]interface{}{
			oas.ExtensionTykAPIGateway: updateTykExt,
		}

		req = TestReq(t, "PUT", "/tyk/mcps/update-test-api", &updateOasAPI)
		req = ts.withAuth(req)
		rec = httptest.NewRecorder()
		ts.mainRouter().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)

		var response apiModifyKeySuccess
		err := json.Unmarshal(rec.Body.Bytes(), &response)
		assert.NoError(t, err)
		assert.Equal(t, "update-test-api", response.Key)
		assert.Equal(t, "modified", response.Action)

		ts.Gw.DoReload()

		api := ts.Gw.getApiSpec("update-test-api")
		assert.NotNil(t, api)
		assert.True(t, api.IsMCP())
		assert.Equal(t, "Updated MCP API", api.Name)
		assert.Equal(t, "http://updated-upstream.com", api.Proxy.TargetURL)
	})

	t.Run("PUT /tyk/mcps/{apiID} fails with mismatched API ID", func(t *testing.T) {
		createTykExt := oas.XTykAPIGateway{
			Info: oas.Info{
				Name: "Test MCP",
				ID:   "mismatch-test-api",
				State: oas.State{
					Active: true,
				},
			},
			Upstream: oas.Upstream{
				URL: TestHttpAny,
			},
			Server: oas.Server{
				ListenPath: oas.ListenPath{
					Value: "/mismatch-test/",
					Strip: false,
				},
			},
		}

		createOasAPI := openapi3.T{
			OpenAPI: "3.0.3",
			Info: &openapi3.Info{
				Title:   "Test MCP",
				Version: "1",
			},
			Paths: openapi3.NewPaths(),
		}

		createOasAPI.Extensions = map[string]interface{}{
			oas.ExtensionTykAPIGateway: createTykExt,
		}

		req := TestReq(t, "POST", "/tyk/mcps", &createOasAPI)
		req = ts.withAuth(req)
		rec := httptest.NewRecorder()
		ts.mainRouter().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)

		ts.Gw.DoReload()

		updateTykExt := oas.XTykAPIGateway{
			Info: oas.Info{
				Name: "Wrong ID MCP",
				ID:   "wrong-id",
				State: oas.State{
					Active: true,
				},
			},
			Upstream: oas.Upstream{
				URL: TestHttpAny,
			},
			Server: oas.Server{
				ListenPath: oas.ListenPath{
					Value: "/wrong-id/",
					Strip: false,
				},
			},
		}

		updateOasAPI := openapi3.T{
			OpenAPI: "3.0.3",
			Info: &openapi3.Info{
				Title:   "Wrong ID",
				Version: "1",
			},
			Paths: openapi3.NewPaths(),
		}

		updateOasAPI.Extensions = map[string]interface{}{
			oas.ExtensionTykAPIGateway: updateTykExt,
		}

		req = TestReq(t, "PUT", "/tyk/mcps/mismatch-test-api", &updateOasAPI)
		req = ts.withAuth(req)
		rec = httptest.NewRecorder()
		ts.mainRouter().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Contains(t, rec.Body.String(), "does not match")
	})

	t.Run("PUT /tyk/mcps/{apiID} fails for non-MCP Proxy", func(t *testing.T) {
		regularSpec := BuildAPI(func(spec *APISpec) {
			spec.SetDisabledFlags()
			spec.APIID = "regular-for-put-test"
			spec.Name = "Regular API"
			spec.Proxy.ListenPath = "/regular-put-test/"
			spec.IsOAS = true
			spec.OAS = oas.OAS{
				T: openapi3.T{
					OpenAPI: "3.0.3",
					Info: &openapi3.Info{
						Title:   "Regular API",
						Version: "1",
					},
					Paths: openapi3.NewPaths(),
				},
			}
			spec.OAS.Fill(*spec.APIDefinition)
		})[0]

		_, _ = ts.Run(t, test.TestCase{AdminAuth: true, Method: http.MethodPost, Path: "/tyk/apis/oas", Data: &regularSpec.OAS, Code: http.StatusOK})

		ts.Gw.DoReload()

		tykExt := oas.XTykAPIGateway{
			Info: oas.Info{
				Name: "Update Regular API",
				ID:   "regular-for-put-test",
				State: oas.State{
					Active: true,
				},
			},
			Upstream: oas.Upstream{
				URL: TestHttpAny,
			},
			Server: oas.Server{
				ListenPath: oas.ListenPath{
					Value: "/updated-regular/",
					Strip: false,
				},
			},
		}

		oasAPI := openapi3.T{
			OpenAPI: "3.0.3",
			Info: &openapi3.Info{
				Title:   "Update Regular",
				Version: "1",
			},
			Paths: openapi3.NewPaths(),
		}

		oasAPI.Extensions = map[string]interface{}{
			oas.ExtensionTykAPIGateway: tykExt,
		}

		req := TestReq(t, "PUT", "/tyk/mcps/regular-for-put-test", &oasAPI)
		req = ts.withAuth(req)
		rec := httptest.NewRecorder()
		ts.mainRouter().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusNotFound, rec.Code)
		assert.Contains(t, rec.Body.String(), "is not an MCP Proxy")
	})

	t.Run("PUT /tyk/mcps/{apiID} fails for non-existent API", func(t *testing.T) {
		tykExt := oas.XTykAPIGateway{
			Info: oas.Info{
				Name: "Non Existent",
				ID:   "non-existent",
				State: oas.State{
					Active: true,
				},
			},
			Upstream: oas.Upstream{
				URL: TestHttpAny,
			},
			Server: oas.Server{
				ListenPath: oas.ListenPath{
					Value: "/non-existent/",
					Strip: false,
				},
			},
		}

		oasAPI := openapi3.T{
			OpenAPI: "3.0.3",
			Info: &openapi3.Info{
				Title:   "Non Existent",
				Version: "1",
			},
			Paths: openapi3.NewPaths(),
		}

		oasAPI.Extensions = map[string]interface{}{
			oas.ExtensionTykAPIGateway: tykExt,
		}

		req := TestReq(t, "PUT", "/tyk/mcps/non-existent", &oasAPI)
		req = ts.withAuth(req)
		rec := httptest.NewRecorder()
		ts.mainRouter().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusNotFound, rec.Code)
		assert.Contains(t, rec.Body.String(), "API not found")
	})

	t.Run("PUT /tyk/mcps/{apiID} updates primitives", func(t *testing.T) {
		createTykExt := oas.XTykAPIGateway{
			Info: oas.Info{
				Name: "Original Primitives",
				ID:   "primitives-test-api",
				State: oas.State{
					Active: true,
				},
			},
			Upstream: oas.Upstream{
				URL: TestHttpAny,
			},
			Server: oas.Server{
				ListenPath: oas.ListenPath{
					Value: "/primitives-test/",
					Strip: false,
				},
			},
		}

		createOasAPI := openapi3.T{
			OpenAPI: "3.0.3",
			Info: &openapi3.Info{
				Title:   "Original Primitives",
				Version: "1",
			},
			Paths: openapi3.NewPaths(),
		}

		createOasAPI.Extensions = map[string]interface{}{
			oas.ExtensionTykAPIGateway: createTykExt,
		}

		req := TestReq(t, "POST", "/tyk/mcps", &createOasAPI)
		req = ts.withAuth(req)
		rec := httptest.NewRecorder()
		ts.mainRouter().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)

		ts.Gw.DoReload()

		updateTykExt := oas.XTykAPIGateway{
			Info: oas.Info{
				Name: "Updated Primitives",
				ID:   "primitives-test-api",
				State: oas.State{
					Active: true,
				},
			},
			Upstream: oas.Upstream{
				URL: TestHttpAny,
			},
			Server: oas.Server{
				ListenPath: oas.ListenPath{
					Value: "/updated-primitives/",
					Strip: false,
				},
			},
			Middleware: &oas.Middleware{
				McpTools: map[string]*oas.MCPPrimitive{
					"updatedTool": {
						Operation: oas.Operation{
							Allow: &oas.Allowance{
								Enabled: true,
							},
						},
					},
				},
			},
		}

		updateOasAPI := openapi3.T{
			OpenAPI: "3.0.3",
			Info: &openapi3.Info{
				Title:   "Updated Primitives",
				Version: "1",
			},
			Paths: openapi3.NewPaths(),
		}

		updateOasAPI.Extensions = map[string]interface{}{
			oas.ExtensionTykAPIGateway: updateTykExt,
		}

		req = TestReq(t, "PUT", "/tyk/mcps/primitives-test-api", &updateOasAPI)
		req = ts.withAuth(req)
		rec = httptest.NewRecorder()
		ts.mainRouter().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)

		var response apiModifyKeySuccess
		err := json.Unmarshal(rec.Body.Bytes(), &response)
		assert.NoError(t, err)
		assert.Equal(t, "primitives-test-api", response.Key)
		assert.Equal(t, "modified", response.Action)
	})

	t.Run("DELETE /tyk/mcps/{apiID} deletes MCP Proxy and files", func(t *testing.T) {
		tykExt := oas.XTykAPIGateway{
			Info: oas.Info{
				Name: "Delete Test MCP",
				ID:   "delete-test-api",
				State: oas.State{
					Active: true,
				},
			},
			Upstream: oas.Upstream{
				URL: TestHttpAny,
			},
			Server: oas.Server{
				ListenPath: oas.ListenPath{
					Value: "/delete-test/",
					Strip: false,
				},
			},
		}

		oasAPI := openapi3.T{
			OpenAPI: "3.0.3",
			Info: &openapi3.Info{
				Title:   "Delete Test",
				Version: "1",
			},
			Paths: openapi3.NewPaths(),
		}

		oasAPI.Extensions = map[string]interface{}{
			oas.ExtensionTykAPIGateway: tykExt,
		}

		req := TestReq(t, "POST", "/tyk/mcps", &oasAPI)
		req = ts.withAuth(req)
		rec := httptest.NewRecorder()
		ts.mainRouter().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)

		ts.Gw.DoReload()

		api := ts.Gw.getApiSpec("delete-test-api")
		assert.NotNil(t, api)
		assert.True(t, api.IsMCP())

		defFilePath := filepath.Join(ts.Gw.GetConfig().AppPath, "delete-test-api.json")
		defMCPFilePath := filepath.Join(ts.Gw.GetConfig().AppPath, "delete-test-api-mcp.json")

		_, err := os.Stat(defFilePath)
		assert.NoError(t, err, "API definition file should exist")

		_, err = os.Stat(defMCPFilePath)
		assert.NoError(t, err, "MCP file should exist")

		req = TestReq(t, "DELETE", "/tyk/mcps/delete-test-api", nil)
		req = ts.withAuth(req)
		rec = httptest.NewRecorder()
		ts.mainRouter().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)

		var response apiModifyKeySuccess
		err = json.Unmarshal(rec.Body.Bytes(), &response)
		assert.NoError(t, err)
		assert.Equal(t, "delete-test-api", response.Key)
		assert.Equal(t, "deleted", response.Action)

		ts.Gw.DoReload()

		api = ts.Gw.getApiSpec("delete-test-api")
		assert.Nil(t, api)

		_, err = os.Stat(defFilePath)
		assert.Error(t, err, "API definition file should be deleted")

		_, err = os.Stat(defMCPFilePath)
		assert.Error(t, err, "MCP file should be deleted")
	})

	t.Run("DELETE /tyk/mcps/{apiID} fails for non-MCP Proxy", func(t *testing.T) {
		regularSpec := BuildAPI(func(spec *APISpec) {
			spec.SetDisabledFlags()
			spec.APIID = "regular-for-delete-test"
			spec.Name = "Regular API"
			spec.Proxy.ListenPath = "/regular-delete-test/"
			spec.IsOAS = true
			spec.OAS = oas.OAS{
				T: openapi3.T{
					OpenAPI: "3.0.3",
					Info: &openapi3.Info{
						Title:   "Regular API",
						Version: "1",
					},
					Paths: openapi3.NewPaths(),
				},
			}
			spec.OAS.Fill(*spec.APIDefinition)
		})[0]

		_, _ = ts.Run(t, test.TestCase{AdminAuth: true, Method: http.MethodPost, Path: "/tyk/apis/oas", Data: &regularSpec.OAS, Code: http.StatusOK})

		ts.Gw.DoReload()

		req := TestReq(t, "DELETE", "/tyk/mcps/regular-for-delete-test", nil)
		req = ts.withAuth(req)
		rec := httptest.NewRecorder()
		ts.mainRouter().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusNotFound, rec.Code)
		assert.Contains(t, rec.Body.String(), "is not an MCP Proxy")
	})

	t.Run("DELETE /tyk/mcps/{apiID} fails for non-existent API", func(t *testing.T) {
		req := TestReq(t, "DELETE", "/tyk/mcps/non-existent-api", nil)
		req = ts.withAuth(req)
		rec := httptest.NewRecorder()
		ts.mainRouter().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusNotFound, rec.Code)
		assert.Contains(t, rec.Body.String(), "API not found")
	})
}

func TestOASEndpoint_RejectsMCPFields(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	t.Run("POST /tyk/apis/oas with MCP fields creates regular OAS API, not MCP", func(t *testing.T) {
		tykExt := oas.XTykAPIGateway{
			Info: oas.Info{
				Name: "Should Not Be MCP",
				ID:   "oas-with-mcp-fields",
				State: oas.State{
					Active: true,
				},
			},
			Upstream: oas.Upstream{
				URL: TestHttpAny,
			},
			Server: oas.Server{
				ListenPath: oas.ListenPath{
					Value: "/oas-test/",
					Strip: false,
				},
			},
			Middleware: &oas.Middleware{
				McpTools: map[string]*oas.MCPPrimitive{
					"test-tool": {
						Operation: oas.Operation{
							Allow: &oas.Allowance{Enabled: true},
						},
					},
				},
				McpResources: map[string]*oas.MCPPrimitive{
					"test-resource": {
						Operation: oas.Operation{
							Allow: &oas.Allowance{Enabled: true},
						},
					},
				},
				McpPrompts: map[string]*oas.MCPPrimitive{
					"test-prompt": {
						Operation: oas.Operation{
							Allow: &oas.Allowance{Enabled: true},
						},
					},
				},
			},
		}

		oasAPI := openapi3.T{
			OpenAPI: "3.0.3",
			Info: &openapi3.Info{
				Title:   "Should Not Be MCP",
				Version: "1",
			},
			Paths: openapi3.NewPaths(),
		}

		oasAPI.Extensions = map[string]interface{}{
			oas.ExtensionTykAPIGateway: tykExt,
		}

		req := TestReq(t, "POST", "/tyk/apis/oas", &oasAPI)
		req = ts.withAuth(req)
		rec := httptest.NewRecorder()
		ts.mainRouter().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)

		var response apiModifyKeySuccess
		err := json.Unmarshal(rec.Body.Bytes(), &response)
		assert.NoError(t, err)
		assert.Equal(t, "added", response.Action)

		ts.Gw.DoReload()

		api := ts.Gw.getApiSpec(response.Key)
		assert.NotNil(t, api)
		assert.False(t, api.IsMCP(), "API created via OAS endpoint should NOT be marked as MCP")
		assert.True(t, api.IsOAS, "API should be marked as OAS")

		fs := afero.NewOsFs()
		defFilePath := filepath.Join(ts.Gw.GetConfig().AppPath, response.Key+".json")
		oasFilePath := filepath.Join(ts.Gw.GetConfig().AppPath, response.Key+"-oas.json")
		mcpFilePath := filepath.Join(ts.Gw.GetConfig().AppPath, response.Key+"-mcp.json")

		defExists, err := afero.Exists(fs, defFilePath)
		assert.NoError(t, err)
		assert.True(t, defExists, "API definition file should exist")

		oasExists, err := afero.Exists(fs, oasFilePath)
		assert.NoError(t, err)
		assert.True(t, oasExists, "OAS file (-oas.json) should exist")

		mcpExists, err := afero.Exists(fs, mcpFilePath)
		assert.NoError(t, err)
		assert.False(t, mcpExists, "MCP file (-mcp.json) should NOT exist")
	})

	t.Run("GET /tyk/mcps should not return OAS APIs with MCP fields", func(t *testing.T) {
		req := TestReq(t, "GET", "/tyk/mcps", nil)
		req = ts.withAuth(req)
		rec := httptest.NewRecorder()
		ts.mainRouter().ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)

		var mcpList []oas.OAS
		err := json.Unmarshal(rec.Body.Bytes(), &mcpList)
		assert.NoError(t, err)

		for _, mcpAPI := range mcpList {
			apiID := mcpAPI.GetTykExtension().Info.ID
			assert.NotEqual(t, "oas-with-mcp-fields", apiID, "OAS API should not appear in MCP list")
		}
	})
}

func TestHandleDeleteMCPAPI_RemoveVersionAtomically(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	const (
		v1VersionName = "v1-version-name"
		v2VersionName = "v2-version-name"
	)

	baseOAS := oas.OAS{
		T: openapi3.T{
			OpenAPI: "3.0.3",
			Info: &openapi3.Info{
				Title:   "mcp base doc",
				Version: "1",
			},
			Paths: openapi3.NewPaths(),
		},
	}

	v1 := BuildAPI(func(a *APISpec) {
		a.SetDisabledFlags()
		a.Name = "MCP v1"
		a.APIID = "mcp-v1"
		a.VersionDefinition.Location = ""
		a.VersionDefinition.Key = ""
		a.MarkAsMCP()

		a.IsOAS = true
		a.OAS = baseOAS
		a.OAS.SetTykExtension(&oas.XTykAPIGateway{
			Info: oas.Info{
				Name: "MCP v1",
				ID:   "mcp-v1",
				State: oas.State{
					Active: true,
				},
			},
			Upstream: oas.Upstream{
				URL: TestHttpAny,
			},
			Server: oas.Server{
				ListenPath: oas.ListenPath{
					Value: "/mcp-v1/",
					Strip: false,
				},
			},
		})
		a.OAS.Fill(*a.APIDefinition)
	})[0]

	v2 := BuildAPI(func(a *APISpec) {
		a.SetDisabledFlags()
		a.Name = "MCP v2"
		a.APIID = "mcp-v2"
		a.VersionDefinition.Location = ""
		a.VersionDefinition.Key = ""
		a.MarkAsMCP()

		a.IsOAS = true
		a.OAS = baseOAS
		a.OAS.SetTykExtension(&oas.XTykAPIGateway{
			Info: oas.Info{
				Name: "MCP v2",
				ID:   "mcp-v2",
				State: oas.State{
					Active: true,
				},
			},
			Upstream: oas.Upstream{
				URL: TestHttpAny,
			},
			Server: oas.Server{
				ListenPath: oas.ListenPath{
					Value: "/mcp-v2/",
					Strip: false,
				},
			},
		})
		a.OAS.Fill(*a.APIDefinition)
	})[0]

	baseAPI := BuildAPI(func(a *APISpec) {
		a.SetDisabledFlags()
		a.Name = "MCP Base"
		a.APIID = "mcp-base"
		a.VersionDefinition.Versions = map[string]string{
			v1VersionName: v1.APIID,
			v2VersionName: v2.APIID,
		}
		a.VersionDefinition.Default = v1VersionName
		a.VersionDefinition.Name = v2VersionName
		a.VersionDefinition.Location = apidef.HeaderLocation
		a.VersionDefinition.Key = apidef.DefaultAPIVersionKey
		a.MarkAsMCP()

		a.IsOAS = true
		a.OAS = baseOAS
		a.OAS.SetTykExtension(&oas.XTykAPIGateway{
			Info: oas.Info{
				Name: "MCP Base",
				ID:   "mcp-base",
				State: oas.State{
					Active: true,
				},
			},
			Upstream: oas.Upstream{
				URL: TestHttpAny,
			},
			Server: oas.Server{
				ListenPath: oas.ListenPath{
					Value: "/mcp-base/",
					Strip: false,
				},
			},
		})
		a.OAS.Fill(*a.APIDefinition)
	})[0]

	_, _ = ts.Run(t, []test.TestCase{
		{AdminAuth: true, Method: http.MethodPost, Path: "/tyk/mcps", Data: &v1.OAS, Code: http.StatusOK},
		{AdminAuth: true, Method: http.MethodPost, Path: "/tyk/mcps", Data: &v2.OAS, Code: http.StatusOK},
		{AdminAuth: true, Method: http.MethodPost, Path: "/tyk/mcps", Data: &baseAPI.OAS, Code: http.StatusOK},
	}...)

	ts.Gw.DoReload()

	_, _ = ts.Run(t, []test.TestCase{
		{AdminAuth: true, Path: "/tyk/mcps/" + v1.APIID, HeadersMatch: baseAPIHeader(baseAPI.APIID), Code: http.StatusOK},
		{AdminAuth: true, Path: "/tyk/mcps/" + v2.APIID, HeadersMatch: baseAPIHeader(baseAPI.APIID), Code: http.StatusOK},
		{AdminAuth: true, Method: http.MethodDelete, Path: "/tyk/mcps/" + v1.APIID, Code: http.StatusOK},
	}...)

	ts.Gw.DoReload()

	_, _ = ts.Run(t, []test.TestCase{
		{AdminAuth: true, Path: "/tyk/mcps/" + v1.APIID, BodyMatch: "API not found", Code: http.StatusNotFound},
		{AdminAuth: true, Path: "/tyk/mcps/" + v2.APIID, HeadersMatch: baseAPIHeader(baseAPI.APIID), Code: http.StatusOK},
		{AdminAuth: true, Path: "/tyk/mcps/" + baseAPI.APIID, BodyMatchFunc: func(bytes []byte) bool {
			var base oas.OAS
			err := json.Unmarshal(bytes, &base)
			assert.NoError(t, err)

			var baseDef apidef.APIDefinition
			base.ExtractTo(&baseDef)

			expectedVersions := map[string]string{
				v2VersionName: v2.APIID,
			}

			assert.Equal(t, expectedVersions, baseDef.VersionDefinition.Versions)
			assert.Equal(t, v2VersionName, baseDef.VersionDefinition.Default)

			return true
		}, Code: http.StatusOK},
	}...)
}

func TestGetNewCertIDs(t *testing.T) {
	t.Run("Empty original, non-empty new", func(t *testing.T) {
		original := []string{}
		new := []string{"cert1", "cert2", "cert3"}
		result := getNewCertIDs(original, new)
		assert.Equal(t, []string{"cert1", "cert2", "cert3"}, result)
	})

	t.Run("Nil original, non-empty new", func(t *testing.T) {
		var original []string
		new := []string{"cert1", "cert2"}
		result := getNewCertIDs(original, new)
		assert.Equal(t, []string{"cert1", "cert2"}, result)
	})

	t.Run("Some overlap", func(t *testing.T) {
		original := []string{"cert1", "cert2"}
		new := []string{"cert1", "cert2", "cert3", "cert4"}
		result := getNewCertIDs(original, new)
		assert.Equal(t, []string{"cert3", "cert4"}, result)
	})

	t.Run("All existing", func(t *testing.T) {
		original := []string{"cert1", "cert2", "cert3"}
		new := []string{"cert1", "cert2", "cert3"}
		result := getNewCertIDs(original, new)
		assert.Empty(t, result)
	})

	t.Run("No overlap", func(t *testing.T) {
		original := []string{"cert1", "cert2"}
		new := []string{"cert3", "cert4"}
		result := getNewCertIDs(original, new)
		assert.Equal(t, []string{"cert3", "cert4"}, result)
	})

	t.Run("Empty both", func(t *testing.T) {
		original := []string{}
		new := []string{}
		result := getNewCertIDs(original, new)
		assert.Empty(t, result)
	})
}

func TestValidateMtlsStaticCertificateBindings(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	t.Run("Valid single certificate", func(t *testing.T) {
		clientCertPem, _, _, _ := certs.GenCertificate(&x509.Certificate{}, false)
		certID, err := ts.Gw.CertificateManager.Add(clientCertPem, "")
		require.NoError(t, err)
		defer ts.Gw.CertificateManager.Delete(certID, "")

		err = ts.Gw.validateMtlsStaticCertificateBindings([]string{certID}, "")
		assert.NoError(t, err)
	})

	t.Run("Valid multiple certificates", func(t *testing.T) {
		cert1Pem, _, _, _ := certs.GenCertificate(&x509.Certificate{}, false)
		cert1ID, err := ts.Gw.CertificateManager.Add(cert1Pem, "")
		require.NoError(t, err)
		defer ts.Gw.CertificateManager.Delete(cert1ID, "")

		cert2Pem, _, _, _ := certs.GenCertificate(&x509.Certificate{}, false)
		cert2ID, err := ts.Gw.CertificateManager.Add(cert2Pem, "")
		require.NoError(t, err)
		defer ts.Gw.CertificateManager.Delete(cert2ID, "")

		err = ts.Gw.validateMtlsStaticCertificateBindings([]string{cert1ID, cert2ID}, "")
		assert.NoError(t, err)
	})

	t.Run("Valid certificate with orgID prefix", func(t *testing.T) {
		orgID := "test-org-123"
		clientCertPem, _, _, _ := certs.GenCertificate(&x509.Certificate{}, false)
		certID, err := ts.Gw.CertificateManager.Add(clientCertPem, orgID)
		require.NoError(t, err)
		defer ts.Gw.CertificateManager.Delete(certID, orgID)

		err = ts.Gw.validateMtlsStaticCertificateBindings([]string{certID}, orgID)
		assert.NoError(t, err)
	})

	t.Run("Invalid certificate - wrong orgID prefix", func(t *testing.T) {
		orgID := "test-org-123"
		clientCertPem, _, _, _ := certs.GenCertificate(&x509.Certificate{}, false)
		certID, err := ts.Gw.CertificateManager.Add(clientCertPem, orgID)
		require.NoError(t, err)
		defer ts.Gw.CertificateManager.Delete(certID, orgID)

		// Try to validate with wrong orgID
		err = ts.Gw.validateMtlsStaticCertificateBindings([]string{certID}, "wrong-org-456")
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "invalid certificate ID")
	})

	t.Run("Invalid certificate - path traversal attempt", func(t *testing.T) {
		orgID := "test-org-123"
		err := ts.Gw.validateMtlsStaticCertificateBindings([]string{"../../../../etc/passwd"}, orgID)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "invalid certificate ID")
	})

	t.Run("Invalid single certificate", func(t *testing.T) {
		err := ts.Gw.validateMtlsStaticCertificateBindings([]string{"invalid-cert-id"}, "")
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "certificate not found: invalid-cert-id")
	})

	t.Run("Invalid certificate in list", func(t *testing.T) {
		clientCertPem, _, _, _ := certs.GenCertificate(&x509.Certificate{}, false)
		certID, err := ts.Gw.CertificateManager.Add(clientCertPem, "")
		require.NoError(t, err)
		defer ts.Gw.CertificateManager.Delete(certID, "")

		err = ts.Gw.validateMtlsStaticCertificateBindings([]string{certID, "invalid-cert"}, "")
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "certificate not found: invalid-cert")
	})

	t.Run("Empty array", func(t *testing.T) {
		err := ts.Gw.validateMtlsStaticCertificateBindings([]string{}, "")
		assert.NoError(t, err)
	})

	t.Run("Nil array", func(t *testing.T) {
		err := ts.Gw.validateMtlsStaticCertificateBindings(nil, "")
		assert.NoError(t, err)
	})
}

func TestCreateKeyWithMtlsStaticCertificateBindings(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	apiId := "test-api"
	ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
		spec.APIID = apiId
		spec.UseKeylessAccess = false
		spec.OrgID = "default"
	})

	t.Run("Create key with valid bindings", func(t *testing.T) {
		orgID := "default"
		clientCertPem, _, _, _ := certs.GenCertificate(&x509.Certificate{}, false)
		certID, err := ts.Gw.CertificateManager.Add(clientCertPem, orgID)
		require.NoError(t, err)
		defer ts.Gw.CertificateManager.Delete(certID, orgID)

		session := user.SessionState{
			OrgID:                         orgID,
			MtlsStaticCertificateBindings: []string{certID},
			AccessRights: map[string]user.AccessDefinition{
				apiId: {APIID: apiId, Versions: []string{"v1"}},
			},
		}
		sessionData := test.MarshalJSON(t)(session)

		_, _ = ts.Run(t, []test.TestCase{
			{Method: http.MethodPost, Path: "/tyk/keys/create", Data: sessionData, AdminAuth: true, Code: 200},
		}...)
	})

	t.Run("Create key with invalid cert in bindings", func(t *testing.T) {
		session := user.SessionState{
			OrgID:                         "default",
			MtlsStaticCertificateBindings: []string{"nonexistent-cert-id"},
			AccessRights: map[string]user.AccessDefinition{
				apiId: {APIID: apiId, Versions: []string{"v1"}},
			},
		}
		sessionData := test.MarshalJSON(t)(session)

		_, _ = ts.Run(t, []test.TestCase{
			{Method: http.MethodPost, Path: "/tyk/keys/create", Data: sessionData, AdminAuth: true, Code: 400},
		}...)
	})

	t.Run("Create key without the field", func(t *testing.T) {
		session := user.SessionState{
			OrgID: "default",
			AccessRights: map[string]user.AccessDefinition{
				apiId: {APIID: apiId, Versions: []string{"v1"}},
			},
		}
		sessionData := test.MarshalJSON(t)(session)

		_, _ = ts.Run(t, []test.TestCase{
			{Method: http.MethodPost, Path: "/tyk/keys/create", Data: sessionData, AdminAuth: true, Code: 200},
		}...)
	})

	t.Run("Create key with empty array", func(t *testing.T) {
		session := user.SessionState{
			OrgID:                         "default",
			MtlsStaticCertificateBindings: []string{},
			AccessRights: map[string]user.AccessDefinition{
				apiId: {APIID: apiId, Versions: []string{"v1"}},
			},
		}
		sessionData := test.MarshalJSON(t)(session)

		_, _ = ts.Run(t, []test.TestCase{
			{Method: http.MethodPost, Path: "/tyk/keys/create", Data: sessionData, AdminAuth: true, Code: 200},
		}...)
	})
}

func TestUpdateKeyWithMtlsStaticCertificateBindings(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	apiId := "test-api"
	ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
		spec.APIID = apiId
		spec.UseKeylessAccess = false
		spec.OrgID = "default"
	})

	t.Run("POST with valid bindings", func(t *testing.T) {
		clientCertPem, _, _, _ := certs.GenCertificate(&x509.Certificate{}, false)
		certID, err := ts.Gw.CertificateManager.Add(clientCertPem, "default")
		require.NoError(t, err)
		defer ts.Gw.CertificateManager.Delete(certID, "default")

		session := user.SessionState{
			OrgID:                         "default",
			MtlsStaticCertificateBindings: []string{certID},
			AccessRights: map[string]user.AccessDefinition{
				apiId: {APIID: apiId, Versions: []string{"v1"}},
			},
		}
		sessionData := test.MarshalJSON(t)(session)

		_, _ = ts.Run(t, []test.TestCase{
			{Method: http.MethodPost, Path: "/tyk/keys/custom-key-id", Data: sessionData, AdminAuth: true, Code: 200},
		}...)
	})

	t.Run("PUT with valid bindings", func(t *testing.T) {
		clientCertPem, _, _, _ := certs.GenCertificate(&x509.Certificate{}, false)
		certID, err := ts.Gw.CertificateManager.Add(clientCertPem, "default")
		require.NoError(t, err)
		defer ts.Gw.CertificateManager.Delete(certID, "default")

		session, key := ts.CreateSession(func(s *user.SessionState) {
			s.OrgID = "default"
			s.AccessRights = map[string]user.AccessDefinition{
				apiId: {APIID: apiId, Versions: []string{"v1"}},
			}
		})

		session.MtlsStaticCertificateBindings = []string{certID}
		sessionData := test.MarshalJSON(t)(session)

		path := fmt.Sprintf("/tyk/keys/%s", key)
		_, _ = ts.Run(t, []test.TestCase{
			{Method: http.MethodPut, Path: path, Data: sessionData, AdminAuth: true, Code: 200},
		}...)
	})

	t.Run("POST with invalid cert in bindings", func(t *testing.T) {
		session := user.SessionState{
			OrgID:                         "default",
			MtlsStaticCertificateBindings: []string{"invalid-cert"},
			AccessRights: map[string]user.AccessDefinition{
				apiId: {APIID: apiId, Versions: []string{"v1"}},
			},
		}
		sessionData := test.MarshalJSON(t)(session)

		_, _ = ts.Run(t, []test.TestCase{
			{Method: http.MethodPost, Path: "/tyk/keys/custom-key-id-2", Data: sessionData, AdminAuth: true, Code: 400},
		}...)
	})

	t.Run("PUT with invalid cert in bindings", func(t *testing.T) {
		session, key := ts.CreateSession(func(s *user.SessionState) {
			s.OrgID = "default"
			s.AccessRights = map[string]user.AccessDefinition{
				apiId: {APIID: apiId, Versions: []string{"v1"}},
			}
		})

		session.MtlsStaticCertificateBindings = []string{"invalid-cert"}
		sessionData := test.MarshalJSON(t)(session)

		path := fmt.Sprintf("/tyk/keys/%s", key)
		_, _ = ts.Run(t, []test.TestCase{
			{Method: http.MethodPut, Path: path, Data: sessionData, AdminAuth: true, Code: 400},
		}...)
	})

	t.Run("PUT with existing certs + new valid cert", func(t *testing.T) {
		cert1Pem, _, _, _ := certs.GenCertificate(&x509.Certificate{}, false)
		cert1ID, err := ts.Gw.CertificateManager.Add(cert1Pem, "default")
		require.NoError(t, err)
		defer ts.Gw.CertificateManager.Delete(cert1ID, "default")

		cert2Pem, _, _, _ := certs.GenCertificate(&x509.Certificate{}, false)
		cert2ID, err := ts.Gw.CertificateManager.Add(cert2Pem, "default")
		require.NoError(t, err)
		defer ts.Gw.CertificateManager.Delete(cert2ID, "default")

		session, key := ts.CreateSession(func(s *user.SessionState) {
			s.OrgID = "default"
			s.MtlsStaticCertificateBindings = []string{cert1ID}
			s.AccessRights = map[string]user.AccessDefinition{
				apiId: {APIID: apiId, Versions: []string{"v1"}},
			}
		})

		// Add new cert to existing bindings
		session.MtlsStaticCertificateBindings = []string{cert1ID, cert2ID}
		sessionData := test.MarshalJSON(t)(session)

		path := fmt.Sprintf("/tyk/keys/%s", key)
		_, _ = ts.Run(t, []test.TestCase{
			{Method: http.MethodPut, Path: path, Data: sessionData, AdminAuth: true, Code: 200},
		}...)
	})

	t.Run("PUT with existing certs + new invalid cert", func(t *testing.T) {
		clientCertPem, _, _, _ := certs.GenCertificate(&x509.Certificate{}, false)
		certID, err := ts.Gw.CertificateManager.Add(clientCertPem, "default")
		require.NoError(t, err)
		defer ts.Gw.CertificateManager.Delete(certID, "default")

		session, key := ts.CreateSession(func(s *user.SessionState) {
			s.OrgID = "default"
			s.MtlsStaticCertificateBindings = []string{certID}
			s.AccessRights = map[string]user.AccessDefinition{
				apiId: {APIID: apiId, Versions: []string{"v1"}},
			}
		})

		// Add invalid cert to existing bindings
		session.MtlsStaticCertificateBindings = []string{certID, "invalid-new-cert"}
		sessionData := test.MarshalJSON(t)(session)

		path := fmt.Sprintf("/tyk/keys/%s", key)
		_, _ = ts.Run(t, []test.TestCase{
			{Method: http.MethodPut, Path: path, Data: sessionData, AdminAuth: true, Code: 400},
		}...)
	})

	t.Run("PUT with only existing certs (no new certs)", func(t *testing.T) {
		clientCertPem, _, _, _ := certs.GenCertificate(&x509.Certificate{}, false)
		certID, err := ts.Gw.CertificateManager.Add(clientCertPem, "default")
		require.NoError(t, err)
		defer ts.Gw.CertificateManager.Delete(certID, "default")

		session, key := ts.CreateSession(func(s *user.SessionState) {
			s.OrgID = "default"
			s.MtlsStaticCertificateBindings = []string{certID}
			s.AccessRights = map[string]user.AccessDefinition{
				apiId: {APIID: apiId, Versions: []string{"v1"}},
			}
		})

		// No changes to bindings
		session.MtlsStaticCertificateBindings = []string{certID}
		sessionData := test.MarshalJSON(t)(session)

		path := fmt.Sprintf("/tyk/keys/%s", key)
		_, _ = ts.Run(t, []test.TestCase{
			{Method: http.MethodPut, Path: path, Data: sessionData, AdminAuth: true, Code: 200},
		}...)
	})

	t.Run("PUT removing a cert from bindings", func(t *testing.T) {
		cert1Pem, _, _, _ := certs.GenCertificate(&x509.Certificate{}, false)
		cert1ID, err := ts.Gw.CertificateManager.Add(cert1Pem, "default")
		require.NoError(t, err)
		defer ts.Gw.CertificateManager.Delete(cert1ID, "default")

		cert2Pem, _, _, _ := certs.GenCertificate(&x509.Certificate{}, false)
		cert2ID, err := ts.Gw.CertificateManager.Add(cert2Pem, "default")
		require.NoError(t, err)
		defer ts.Gw.CertificateManager.Delete(cert2ID, "default")

		session, key := ts.CreateSession(func(s *user.SessionState) {
			s.OrgID = "default"
			s.MtlsStaticCertificateBindings = []string{cert1ID, cert2ID}
			s.AccessRights = map[string]user.AccessDefinition{
				apiId: {APIID: apiId, Versions: []string{"v1"}},
			}
		})

		// Remove one cert from bindings
		session.MtlsStaticCertificateBindings = []string{cert1ID}
		sessionData := test.MarshalJSON(t)(session)

		path := fmt.Sprintf("/tyk/keys/%s", key)
		_, _ = ts.Run(t, []test.TestCase{
			{Method: http.MethodPut, Path: path, Data: sessionData, AdminAuth: true, Code: 200},
		}...)
	})
}

func TestAPIListFilter_IncludeTypes(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	// Create all APIs using BuildAndLoadAPI
	allAPIs := ts.Gw.BuildAndLoadAPI(
		func(spec *APISpec) {
			spec.Name = "classic-api-1"
			spec.APIID = "classic123"
			spec.Proxy.ListenPath = "/classic1/"
		},
		func(spec *APISpec) {
			spec.Name = "classic-api-2"
			spec.APIID = "classic456"
			spec.Proxy.ListenPath = "/classic2/"
		},
		func(spec *APISpec) {
			spec.Name = "mcp-api"
			spec.APIID = "mcp789"
			spec.Proxy.ListenPath = "/mcp/"
			spec.MarkAsMCP()
		},
	)

	require.Len(t, allAPIs, 3)

	t.Run("default excludes MCP APIs", func(t *testing.T) {
		resp, _ := ts.Run(t, test.TestCase{
			Path:      "/tyk/apis/",
			Method:    http.MethodGet,
			AdminAuth: true,
			Code:      http.StatusOK,
		})

		bodyBytes, err := ioutil.ReadAll(resp.Body)
		require.NoError(t, err)

		var apis []*apidef.APIDefinition
		err = json.Unmarshal(bodyBytes, &apis)
		require.NoError(t, err)

		t.Logf("Without filter: found %d APIs", len(apis))
		for _, api := range apis {
			t.Logf("  - %s (ID: %s, IsOAS: %v, IsMCP: %v)", api.Name, api.APIID, api.IsOAS, api.IsMCP())
		}

		assert.Equal(t, 2, len(apis), "Should return only 2 APIs (MCP excluded by default)")

		// Check MCP is excluded by default
		for _, api := range apis {
			assert.NotEqual(t, "mcp789", api.APIID, "MCP API should be excluded by default")
			assert.False(t, api.IsMCP(), "No MCP APIs should be in response by default")
		}

		// Check other APIs are present
		apiIDs := make(map[string]bool)
		for _, api := range apis {
			apiIDs[api.APIID] = true
		}
		assert.True(t, apiIDs["classic123"], "Should have classic API 1")
		assert.True(t, apiIDs["classic456"], "Should have classic API 2")
	})

	t.Run("include_types=mcp includes MCP Proxies", func(t *testing.T) {
		resp, _ := ts.Run(t, test.TestCase{
			Path:      "/tyk/apis/?include_types=mcp",
			Method:    http.MethodGet,
			AdminAuth: true,
			Code:      http.StatusOK,
		})

		bodyBytes, err := ioutil.ReadAll(resp.Body)
		require.NoError(t, err)

		var apis []*apidef.APIDefinition
		err = json.Unmarshal(bodyBytes, &apis)
		require.NoError(t, err)

		t.Logf("With include_types=mcp: found %d APIs", len(apis))
		for _, api := range apis {
			t.Logf("  - %s (ID: %s, IsOAS: %v, IsMCP: %v)", api.Name, api.APIID, api.IsOAS, api.IsMCP())
		}

		assert.Equal(t, 3, len(apis), "Should return all 3 APIs when include_types=mcp")

		// Check each API is present
		apiIDs := make(map[string]bool)
		for _, api := range apis {
			apiIDs[api.APIID] = true
		}
		assert.True(t, apiIDs["classic123"], "Should have classic API 1")
		assert.True(t, apiIDs["classic456"], "Should have classic API 2")
		assert.True(t, apiIDs["mcp789"], "Should have MCP API")
	})
}

func TestKeyHandler_CreateAndUpdate_Integration(t *testing.T) {
	ts := StartTest(func(c *config.Config) {
		c.AllowMasterKeys = true // Enable master keys for testing
	})
	defer ts.Close()

	ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
		spec.APIID = "test-api"
		spec.UseKeylessAccess = false
		spec.Auth.UseParam = true
	})

	// Add a policy
	ts.Gw.policies.Add(user.Policy{
		Active:           true,
		QuotaMax:         10,
		QuotaRenewalRate: 300,
		AccessRights: map[string]user.AccessDefinition{"test-api": {
			APIID: "test-api", Versions: []string{"Default"},
		}},
		OrgID: "default",
		ID:    "test_policy",
	})

	// 1. createKeyHandler with AccessRights
	t.Run("createKeyHandler with AccessRights", func(t *testing.T) {
		session := CreateStandardSession()
		session.AccessRights = map[string]user.AccessDefinition{"test-api": {
			APIID: "test-api", Versions: []string{"Default"},
		}}
		session.ApplyPolicies = []string{"test_policy"}
		sessionJSON := test.MarshalJSON(t)(session)

		resp, _ := ts.Run(t, test.TestCase{
			Method:    "POST",
			Path:      "/tyk/keys/create",
			Data:      string(sessionJSON),
			AdminAuth: true,
			Code:      200,
		})

		var keyResp map[string]interface{}
		err := json.NewDecoder(resp.Body).Decode(&keyResp)
		assert.NoError(t, err)
		keyID := keyResp["key"].(string)

		// Verify quota is applied
		_, err = ts.Run(t, test.TestCase{
			Method:    "GET",
			Path:      "/tyk/keys/" + keyID + "?api_id=test-api",
			AdminAuth: true,
			Code:      200,
			BodyMatch: `"quota_max":10`,
		})
		assert.NoError(t, err)
	})

	// 2. createKeyHandler with AllowMasterKeys
	t.Run("createKeyHandler with AllowMasterKeys", func(t *testing.T) {
		session := CreateStandardSession()
		// No AccessRights set, should be allowed because AllowMasterKeys = true
		sessionJSON := test.MarshalJSON(t)(session)

		resp, _ := ts.Run(t, test.TestCase{
			Method:    "POST",
			Path:      "/tyk/keys/create",
			Data:      string(sessionJSON),
			AdminAuth: true,
			Code:      200,
		})

		var keyResp map[string]interface{}
		err := json.NewDecoder(resp.Body).Decode(&keyResp)
		assert.NoError(t, err)
		keyID := keyResp["key"].(string)

		// Verify key is created
		_, err = ts.Run(t, test.TestCase{
			Method:    "GET",
			Path:      "/tyk/keys/" + keyID,
			AdminAuth: true,
			Code:      200,
		})
		assert.NoError(t, err)
	})

	// 3. doAddOrUpdate with AccessRights
	t.Run("doAddOrUpdate with AccessRights", func(t *testing.T) {
		keyID := uuid.New()
		session := CreateStandardSession()
		session.AccessRights = map[string]user.AccessDefinition{"test-api": {
			APIID: "test-api", Versions: []string{"Default"},
		}}
		session.ApplyPolicies = []string{"test_policy"}
		sessionJSON := test.MarshalJSON(t)(session)

		// POST to /tyk/keys/{key} uses addOrUpdateKeyHandler which calls doAddOrUpdate
		resp, err := ts.Run(t, test.TestCase{
			Method:    "POST",
			Path:      "/tyk/keys/" + keyID,
			Data:      string(sessionJSON),
			AdminAuth: true,
			Code:      200,
		})
		assert.NoError(t, err)

		var keyResp map[string]interface{}
		err = json.NewDecoder(resp.Body).Decode(&keyResp)
		assert.NoError(t, err)
		actualKeyID := keyResp["key"].(string)

		// Verify quota is applied
		_, err = ts.Run(t, test.TestCase{
			Method:    "GET",
			Path:      "/tyk/keys/" + actualKeyID + "?api_id=test-api",
			AdminAuth: true,
			Code:      200,
			BodyMatch: `"quota_max":10`,
		})
		assert.NoError(t, err)
	})

	// 4. doAddOrUpdate with AllowMasterKeys
	t.Run("doAddOrUpdate with AllowMasterKeys", func(t *testing.T) {
		keyID := uuid.New()
		session := CreateStandardSession()
		// No AccessRights set
		sessionJSON := test.MarshalJSON(t)(session)

		resp, err := ts.Run(t, test.TestCase{
			Method:    "POST",
			Path:      "/tyk/keys/" + keyID,
			Data:      string(sessionJSON),
			AdminAuth: true,
			Code:      200,
		})
		assert.NoError(t, err)

		var keyResp map[string]interface{}
		err = json.NewDecoder(resp.Body).Decode(&keyResp)
		assert.NoError(t, err)
		actualKeyID := keyResp["key"].(string)

		// Verify key is created
		_, err = ts.Run(t, test.TestCase{
			Method:    "GET",
			Path:      "/tyk/keys/" + actualKeyID,
			AdminAuth: true,
			Code:      200,
		})
		assert.NoError(t, err)
	})
}

func (gw *Gateway) removePersistentPolicyById(id string) error {
	root, err := gw.newPolicyPathRoot()

	if err != nil {
		return err
	}

	return root.Remove(id + ".json")
}

func TestHandleApi_CustomApiIdValidation(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	// Passes sanitize.ValidatePathComponent but is not made of the allowed identifier characters.
	const unsafeAPIID = "żuk"

	apiDefRequest := func(t *testing.T, apiID string) *http.Request {
		t.Helper()

		apiDef := apidef.DummyAPI()
		apiDef.APIID = apiID
		body, err := json.Marshal(apiDef)
		require.NoError(t, err)

		req, err := http.NewRequest(http.MethodPost, "http://gateway", bytes.NewBuffer(body))
		require.NoError(t, err)

		return req
	}

	registerSpec := func(t *testing.T, apiID string) {
		t.Helper()

		ts.Gw.apisMu.Lock()
		ts.Gw.apisByID[apiID] = &APISpec{APIDefinition: &apidef.APIDefinition{APIID: apiID}}
		ts.Gw.apisMu.Unlock()

		t.Cleanup(func() {
			ts.Gw.apisMu.Lock()
			delete(ts.Gw.apisByID, apiID)
			ts.Gw.apisMu.Unlock()
		})
	}

	t.Run("AllowUnsafeApiIds=false", func(t *testing.T) {
		ts.setTestScopeConfig(t, func(cnf *config.Config) {
			cnf.AllowUnsafeApiIds = false
		})

		t.Run("rejects create", func(t *testing.T) {
			response, statusCode := ts.Gw.handleAddApi(apiDefRequest(t, unsafeAPIID), afero.NewMemMapFs(), false)

			errorResponse, ok := response.(apiStatusMessage)
			require.True(t, ok)
			assert.Equal(t, identifier.ErrInvalidCustomApiId.Error(), errorResponse.Message)
			assert.Equal(t, http.StatusBadRequest, statusCode)
		})

		t.Run("rejects punctuation-only create", func(t *testing.T) {
			response, statusCode := ts.Gw.handleAddApi(apiDefRequest(t, "."), afero.NewMemMapFs(), false)

			errorResponse, ok := response.(apiStatusMessage)
			require.True(t, ok)
			assert.Equal(t, identifier.ErrInvalidCustomApiId.Error(), errorResponse.Message)
			assert.Equal(t, http.StatusBadRequest, statusCode)
		})

		t.Run("rejects update", func(t *testing.T) {
			registerSpec(t, unsafeAPIID)

			response, statusCode := ts.Gw.handleUpdateApi(unsafeAPIID, apiDefRequest(t, unsafeAPIID), afero.NewMemMapFs(), false)

			errorResponse, ok := response.(apiStatusMessage)
			require.True(t, ok)
			assert.Equal(t, identifier.ErrInvalidCustomApiId.Error(), errorResponse.Message)
			assert.Equal(t, http.StatusBadRequest, statusCode)
		})
	})

	t.Run("AllowUnsafeApiIds=true", func(t *testing.T) {
		ts.setTestScopeConfig(t, func(cnf *config.Config) {
			cnf.AllowUnsafeApiIds = true
		})

		t.Run("accepts create", func(t *testing.T) {
			_, statusCode := ts.Gw.handleAddApi(apiDefRequest(t, unsafeAPIID), afero.NewMemMapFs(), false)
			assert.Equal(t, http.StatusOK, statusCode)
		})

		t.Run("accepts update", func(t *testing.T) {
			registerSpec(t, unsafeAPIID)

			_, statusCode := ts.Gw.handleUpdateApi(unsafeAPIID, apiDefRequest(t, unsafeAPIID), afero.NewMemMapFs(), false)
			assert.Equal(t, http.StatusOK, statusCode)
		})
	})
}
