package gateway

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lonelycode/osin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/TykTechnologies/gorpc"

	certsmock "github.com/TykTechnologies/tyk/certs/mock"
	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/header"
	"github.com/TykTechnologies/tyk/internal/model"
	"github.com/TykTechnologies/tyk/pkg/errpack"
	"github.com/TykTechnologies/tyk/regexp"
	"github.com/TykTechnologies/tyk/rpc"
	"github.com/TykTechnologies/tyk/storage"
	"github.com/TykTechnologies/tyk/test"
	"github.com/TykTechnologies/tyk/user"
)

const (
	RevokeOauthHashedToken        = "RevokeOauthHashedToken"
	RevokeOauthToken              = "RevokeOauthToken"
	RevokeOauthRefreshToken       = "RevokeOauthRefreshToken"
	RevokeOauthRefreshHashedToken = "RevokeOauthRefreshHashedToken" // we do  not support hashed refresh tokens yet

	DefaultOrg = "default-org-id"
)

func buildStringEvent(eventType, token, apiId string) string {
	switch eventType {
	case RevokeOauthHashedToken:
		// string is as= {the-hashed-token}#hashed:{api-id}:oAuthRevokeToken
		token = storage.HashStr(token)
		return fmt.Sprintf("%s#hashed:%s:oAuthRevokeToken", token, apiId)
	case RevokeOauthToken:
		// string is as= {the-token}:{api-id}:oAuthRevokeToken
		return fmt.Sprintf("%s:%s:oAuthRevokeToken", token, apiId)
	case RevokeOauthRefreshToken:
		// string is as= {the-token}:{api-id}:oAuthRevokeToken
		return fmt.Sprintf("%s:%s:oAuthRevokeRefreshToken", token, apiId)
	case RevokeOauthRefreshHashedToken:
		// string is as= {the-token}:{api-id}:oAuthRevokeToken
		return fmt.Sprintf("%s:%s:oAuthRevokeToken", token, apiId)
	}
	return ""
}

func getAccessToken(td tokenData) string {
	return td.AccessToken
}

func getRefreshToken(td tokenData) string {
	return td.RefreshToken
}

type dispatcherOption func() (string, any)

func withFunc(name string, f any) dispatcherOption {
	return func() (string, any) {
		return name, f
	}
}

// newDispatcher creates a minimal RPC dispatcher with required handlers for gateway startup.
// It establishes a set of default handlers that can be overridden by providing
// dispatcherOptions. This ensures the gateway can start cleanly for tests without
// causing delays or failures from RPC retries if emergency mode is initially disabled.
func newDispatcher(opts ...dispatcherOption) *gorpc.Dispatcher {
	dispatcher := gorpc.NewDispatcher()

	funcs := map[string]any{
		"Login": func(_, _ string) bool {
			return true
		},
		"Disconnect": func(_ string, _ *model.GroupLoginRequest) error {
			return nil
		},
		"GetApiDefinitions": func(_ string, _ interface{}) (string, error) {
			return "[]", nil
		},
		"GetPolicies": func(_ string, _ interface{}) (string, error) {
			return "[]", nil
		},
	}

	for _, opt := range opts {
		if opt == nil {
			continue
		}

		name, f := opt()

		if name == "" {
			panic("dispatcher function name cannot be empty")
		}
		if f == nil {
			panic("dispatcher function cannot be nil")
		}

		funcs[name] = f
	}

	for name, f := range funcs {
		dispatcher.AddFunc(name, f)
	}

	return dispatcher
}

var nonAlphanumericRegex = regexp.MustCompile(`[^a-zA-Z0-9 ]+`)

// generateUniqueTestTag creates a sanitized, unique tag from a test name to be used
// for isolating tests that interact with Redis.
func generateUniqueTestTag(testName string) (string, error) {
	const defaultName = "test"

	cleanName := strings.ToLower(testName)
	cleanName = nonAlphanumericRegex.ReplaceAllString(cleanName, "")
	cleanName = strings.ReplaceAll(cleanName, " ", "-")

	if cleanName == "" {
		cleanName = defaultName
	}

	cleanName = strings.Trim(cleanName, "-")
	if cleanName == "" {
		cleanName = defaultName
	}

	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		return "", fmt.Errorf("failed to generate unique test tag: %w", err)
	}

	return fmt.Sprintf("%s-%s", cleanName, hex.EncodeToString(suffix)), nil
}

func TestProcessKeySpaceChangesForOauth(t *testing.T) {
	t.Skip() // DeleteAllKeys interferes with other tests.

	cases := []struct {
		TestName string
		Event    string
		Hashed   bool
		GetToken func(td tokenData) string
	}{
		{
			TestName: RevokeOauthToken,
			Event:    RevokeOauthToken,
			Hashed:   false,
			GetToken: getAccessToken,
		},
		{
			TestName: RevokeOauthHashedToken,
			Event:    RevokeOauthHashedToken,
			Hashed:   true,
			GetToken: getAccessToken,
		},
		{
			TestName: RevokeOauthRefreshToken,
			Event:    RevokeOauthRefreshToken,
			Hashed:   false,
			GetToken: getRefreshToken,
		},
	}

	for _, tc := range cases {
		t.Run(tc.TestName, func(t *testing.T) {
			ts := StartTest(nil)
			defer ts.Close()

			globalConf := ts.Gw.GetConfig()
			globalConf.HashKeys = tc.Hashed
			ts.Gw.SetConfig(globalConf)

			rpcListener := RPCStorageHandler{
				KeyPrefix:        "rpc.listener.",
				SuppressRegister: true,
				HashKeys:         tc.Hashed,
				Gw:               ts.Gw,
			}

			myApi := ts.LoadTestOAuthSpec()
			oauthClient := ts.createTestOAuthClient(myApi, authClientID)
			tokenData := getToken(t, ts)
			token := tc.GetToken(tokenData)

			var getKeyFromStore func(string) (string, error)
			if tc.Event == RevokeOauthRefreshToken {
				//Refresh token are threated in a different way due that they reside in a different level and we cannot access them directly
				client := new(OAuthClient)
				client.MetaData = oauthClient.MetaData
				client.Description = oauthClient.Description
				client.ClientSecret = oauthClient.GetSecret()
				client.PolicyID = oauthClient.PolicyID
				client.ClientRedirectURI = oauthClient.ClientRedirectURI

				storage := myApi.OAuthManager.Storage()
				ret := &osin.AccessData{
					AccessToken:  tokenData.AccessToken,
					RefreshToken: tokenData.RefreshToken,
					Client:       client,
				}
				storage.SaveAccess(ret)

				getKeyFromStore = func(token string) (string, error) {
					accessData, err := storage.LoadRefresh(token)
					var refresh string
					if accessData != nil {
						refresh = accessData.RefreshToken
					}
					return refresh, err
				}
			} else {
				getKeyFromStore = ts.Gw.GlobalSessionManager.Store().GetKey
				ts.Gw.GlobalSessionManager.Store().DeleteAllKeys() // exclusive
				err := ts.Gw.GlobalSessionManager.Store().SetRawKey(token, token, 100)
				assert.NoError(t, err)
				_, err = ts.Gw.GlobalSessionManager.Store().GetRawKey(token)
				assert.NoError(t, err)
			}

			stringEvent := buildStringEvent(tc.Event, token, myApi.APIID)
			rpcListener.ProcessKeySpaceChanges([]string{stringEvent}, myApi.OrgID)
			found, err := getKeyFromStore(token)
			if err == nil {
				t.Error(" key not removed. event:", stringEvent, " found:", found)
			} else {
				assert.Equal(t, err.Error(), "key not found", "expected error msg is 'key not found'")
			}
		})
	}
}

func TestProcessKeySpaceChanges_ResetQuota(t *testing.T) {
	t.Skip() // DeleteAllKeys interferes with other tests.

	g := StartTest(nil)
	defer g.Close()

	rpcListener := RPCStorageHandler{
		KeyPrefix:        "rpc.listener.",
		SuppressRegister: true,
		HashKeys:         false,
		Gw:               g.Gw,
	}

	g.Gw.GlobalSessionManager.Store().DeleteAllKeys()       // exclusive
	defer g.Gw.GlobalSessionManager.Store().DeleteAllKeys() // exclusive

	api := g.Gw.BuildAndLoadAPI(func(spec *APISpec) {
		spec.UseKeylessAccess = false
		spec.Proxy.ListenPath = "/api"
	})[0]

	session, key := g.CreateSession(func(s *user.SessionState) {
		s.AccessRights = map[string]user.AccessDefinition{api.APIID: {
			APIID: api.APIID,
			Limit: user.APILimit{
				QuotaMax: 30,
			},
		}}
	})

	auth := map[string]string{
		header.Authorization: key,
	}

	// Call 3 times
	_, _ = g.Run(t, []test.TestCase{
		{Path: "/api", Headers: auth, Code: http.StatusOK},
		{Path: "/api", Headers: auth, Code: http.StatusOK},
		{Path: "/api", Headers: auth, Code: http.StatusOK},
	}...)

	// AllowanceScope is api id.
	quotaKey := QuotaKeyPrefix + api.APIID + "-" + key
	quotaCounter, err := g.Gw.GlobalSessionManager.Store().GetRawKey(quotaKey)
	assert.NoError(t, err)
	assert.Equal(t, "3", quotaCounter)

	rpcListener.ProcessKeySpaceChanges([]string{key + ":resetQuota", key}, api.OrgID)

	// mock of key reload in mdcb environment
	err = g.Gw.GlobalSessionManager.UpdateSession(key, session, 0, false)
	assert.NoError(t, err)

	// Call 1 time
	_, _ = g.Run(t, test.TestCase{Path: "/api", Headers: auth, Code: http.StatusOK})

	// ProcessKeySpaceChanges should reset the quota counter, it should be 1 instead of 4.
	quotaCounter, err = g.Gw.GlobalSessionManager.Store().GetRawKey(quotaKey)
	assert.NoError(t, err)
	assert.Equal(t, "1", quotaCounter)
}

// TestRPCUpdateKey check that on update key event the key still exist in worker redis
func TestRPCUpdateKey(t *testing.T) {
	t.Skip() // DeleteAllKeys interferes with other tests.

	cases := []struct {
		TestName     string
		Hashed       bool
		EventPostfix string
	}{
		{
			TestName:     "TestRPCUpdateKey unhashed",
			Hashed:       false,
			EventPostfix: "",
		}, {
			TestName:     "TestRPCUpdateKey hashed",
			Hashed:       true,
			EventPostfix: ":hashed",
		},
	}

	for _, tc := range cases {
		t.Run(tc.TestName, func(t *testing.T) {
			g := StartTest(func(globalConf *config.Config) {
				globalConf.HashKeys = tc.Hashed
			})
			defer g.Close()

			rpcListener := RPCStorageHandler{
				KeyPrefix:        "rpc.listener.",
				SuppressRegister: true,
				HashKeys:         tc.Hashed,
				Gw:               g.Gw,
			}

			g.Gw.GlobalSessionManager.Store().DeleteAllKeys()       // exclusive
			defer g.Gw.GlobalSessionManager.Store().DeleteAllKeys() // exclusive

			api := g.Gw.BuildAndLoadAPI(func(spec *APISpec) {
				spec.UseKeylessAccess = false
				spec.Proxy.ListenPath = "/api"
			})[0]

			session, key := g.CreateSession(func(s *user.SessionState) {
				s.AccessRights = map[string]user.AccessDefinition{api.APIID: {
					APIID: api.APIID,
					Limit: user.APILimit{
						QuotaMax: 30,
					},
				}}
			})

			auth := map[string]string{
				header.Authorization: key,
			}

			_, _ = g.Run(t, []test.TestCase{
				{Path: "/api", Headers: auth, Code: http.StatusOK},
			}...)

			tags := []string{"test"}
			session.Tags = tags

			err := g.Gw.GlobalSessionManager.UpdateSession(key, session, 0, tc.Hashed)
			assert.NoError(t, err)

			rpcListener.ProcessKeySpaceChanges([]string{"apikey-" + key + tc.EventPostfix}, api.OrgID)
			myUpdatedSession, newSessFound := g.Gw.GlobalSessionManager.SessionDetail(api.OrgID, key, tc.Hashed)

			assert.True(t, newSessFound, "key should be found")
			assert.Equal(t, tags, myUpdatedSession.Tags)
		})
	}
}

func TestGetGroupLoginCallback(t *testing.T) {
	t.Skip() // DeleteAllKeys interferes with other tests.

	tcs := []struct {
		testName                 string
		syncEnabled              bool
		givenKey                 string
		givenGroup               string
		expectedCallbackResponse model.GroupLoginRequest
	}{
		{
			testName:                 "sync disabled",
			syncEnabled:              false,
			givenKey:                 "key",
			givenGroup:               "group",
			expectedCallbackResponse: model.GroupLoginRequest{UserKey: "key", GroupID: "group"},
		},
		{
			testName:                 "sync enabled",
			syncEnabled:              true,
			givenKey:                 "key",
			givenGroup:               "group",
			expectedCallbackResponse: model.GroupLoginRequest{UserKey: "key", GroupID: "group", ForceSync: true},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.testName, func(t *testing.T) {
			ts := StartTest(func(globalConf *config.Config) {
				globalConf.SlaveOptions.SynchroniserEnabled = tc.syncEnabled
			})
			defer ts.Close()
			defer ts.Gw.GlobalSessionManager.Store().DeleteAllKeys() // exclusive

			rpcListener := RPCStorageHandler{
				KeyPrefix:        "rpc.listener.",
				SuppressRegister: true,
				Gw:               ts.Gw,
			}

			expectedNodeInfo := model.NodeData{
				NodeID:      ts.Gw.GetNodeID(),
				GroupID:     "",
				APIKey:      "",
				TTL:         10,
				Tags:        nil,
				NodeVersion: VERSION,
				Health:      ts.Gw.getHealthCheckInfo(),
				Stats: model.GWStats{
					APIsCount:     0,
					PoliciesCount: 0,
					Certificates:  []model.CertificateUsage{},
				},
				HostDetails: model.HostDetails{
					Hostname: ts.Gw.hostDetails.Hostname,
					PID:      ts.Gw.hostDetails.PID,
					Address:  ts.Gw.hostDetails.Address,
				},
			}

			nodeData, err := json.Marshal(expectedNodeInfo)
			assert.Nil(t, err)

			tc.expectedCallbackResponse.Node = nodeData

			fn := rpcListener.getGroupLoginCallback(tc.syncEnabled)
			groupLogin, ok := fn(tc.givenKey, tc.givenGroup).(model.GroupLoginRequest)
			assert.True(t, ok)
			assert.Equal(t, tc.expectedCallbackResponse, groupLogin)
		})
	}

}

func TestRPCStorageHandler_BuildNodeInfo(t *testing.T) {
	tcs := []struct {
		testName         string
		givenTs          func() *Test
		expectedNodeInfo model.NodeData
	}{
		{
			testName: "base",
			givenTs: func() *Test {
				ts := StartTest(func(globalConf *config.Config) {
				})
				return ts
			},
			expectedNodeInfo: model.NodeData{
				GroupID:     "",
				APIKey:      "",
				TTL:         10,
				Tags:        nil,
				NodeVersion: VERSION,
				Stats: model.GWStats{
					APIsCount:     0,
					PoliciesCount: 0,
					Certificates:  []model.CertificateUsage{},
				},
			},
		},
		{
			testName: "custom conf",
			givenTs: func() *Test {
				ts := StartTest(func(globalConf *config.Config) {
					globalConf.SlaveOptions.GroupID = "group"
					globalConf.DBAppConfOptions.Tags = []string{"tag1"}
					globalConf.LivenessCheck.CheckDuration = 1000000000
					globalConf.SlaveOptions.APIKey = "apikey-test"
				})

				return ts
			},
			expectedNodeInfo: model.NodeData{
				GroupID:     "group",
				APIKey:      "apikey-test",
				TTL:         1,
				Tags:        []string{"tag1"},
				NodeVersion: VERSION,
				Stats: model.GWStats{
					APIsCount:     0,
					PoliciesCount: 0,
					Certificates:  []model.CertificateUsage{},
				},
			},
		},
		{
			testName: "with loaded apis and policies",
			givenTs: func() *Test {
				ts := StartTest(func(globalConf *config.Config) {
					globalConf.SlaveOptions.GroupID = "group"
					globalConf.DBAppConfOptions.Tags = []string{"tag1"}
					globalConf.LivenessCheck.CheckDuration = 1000000000
				})

				ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
					spec.APIID = "test"
					spec.UseKeylessAccess = false
					spec.Auth.UseParam = true
					spec.OrgID = "default"
				})

				ts.CreatePolicy(func(p *user.Policy) {
					p.Partitions.RateLimit = true
					p.Tags = []string{"p1-tag"}
					p.MetaData = map[string]interface{}{
						"p1-meta": "p1-value",
					}
				})
				return ts
			},
			expectedNodeInfo: model.NodeData{
				GroupID:     "group",
				TTL:         1,
				Tags:        []string{"tag1"},
				NodeVersion: VERSION,
				Stats: model.GWStats{
					APIsCount:     1,
					PoliciesCount: 1,
					Certificates:  []model.CertificateUsage{},
				},
			},
		},
		{
			testName: "with node_id",
			givenTs: func() *Test {
				ts := StartTest(func(globalConf *config.Config) {
					globalConf.SlaveOptions.GroupID = "group"
					globalConf.DBAppConfOptions.Tags = []string{"tag1", "tag2"}
					globalConf.LivenessCheck.CheckDuration = 1000000000
				})

				ts.Gw.SetNodeID("test-node-id")
				return ts
			},
			expectedNodeInfo: model.NodeData{
				NodeID:      "test-node-id",
				GroupID:     "group",
				TTL:         1,
				Tags:        []string{"tag1", "tag2"},
				NodeVersion: VERSION,
				Stats: model.GWStats{
					APIsCount:     0,
					PoliciesCount: 0,
					Certificates:  []model.CertificateUsage{},
				},
			},
		},
		{
			testName: "with segmented node",
			givenTs: func() *Test {
				ts := StartTest(func(globalConf *config.Config) {
					globalConf.SlaveOptions.GroupID = "group"
					globalConf.DBAppConfOptions.Tags = []string{"tag1", "tag2"}
					globalConf.LivenessCheck.CheckDuration = 1000000000
					globalConf.DBAppConfOptions.NodeIsSegmented = true
				})

				ts.Gw.SetNodeID("test-node-id")
				return ts
			},
			expectedNodeInfo: model.NodeData{
				NodeID:          "test-node-id",
				GroupID:         "group",
				TTL:             1,
				Tags:            []string{"tag1", "tag2"},
				NodeIsSegmented: true,
				NodeVersion:     VERSION,
				Stats: model.GWStats{
					APIsCount:     0,
					PoliciesCount: 0,
					Certificates:  []model.CertificateUsage{},
				},
			},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.testName, func(t *testing.T) {
			ts := tc.givenTs()
			defer ts.Close()

			r := &RPCStorageHandler{Gw: ts.Gw}

			tc.expectedNodeInfo.Health = ts.Gw.getHealthCheckInfo()

			if tc.expectedNodeInfo.NodeID == "" {
				tc.expectedNodeInfo.NodeID = ts.Gw.GetNodeID()
			}

			if tc.expectedNodeInfo.HostDetails.Hostname == "" {
				tc.expectedNodeInfo.HostDetails = model.HostDetails{
					Hostname: ts.Gw.hostDetails.Hostname,
					PID:      ts.Gw.hostDetails.PID,
					Address:  ts.Gw.hostDetails.Address,
				}
			}

			// Populate LoadedAPIs and LoadedPolicies from actual Gateway state
			// since policy IDs are auto-generated and cannot be predicted
			tc.expectedNodeInfo.Stats.LoadedAPIs = ts.Gw.GetLoadedAPIIDs()
			tc.expectedNodeInfo.Stats.LoadedPolicies = ts.Gw.GetLoadedPolicyIDs()

			expected, err := json.Marshal(tc.expectedNodeInfo)
			assert.Nil(t, err)

			result := r.buildNodeInfo()

			assert.Equal(t, expected, result)
		})
	}
}

func TestRPCStorageHandler_Disconnect(t *testing.T) {
	t.Run("disconnect error", func(t *testing.T) {
		ts := StartTest(nil)
		defer ts.Close()

		r := &RPCStorageHandler{Gw: ts.Gw}

		err := r.Disconnect()
		expectedErr := errors.New("RPCStorageHandler: rpc is either down or was not configured")
		assert.EqualError(t, err, expectedErr.Error())
	})
}

func TestRPCStorageHandler_BuildNodeInfo_LoadedResources(t *testing.T) {
	ts := StartTest(func(globalConf *config.Config) {
		globalConf.SlaveOptions.GroupID = "group"
		globalConf.DBAppConfOptions.Tags = []string{"tag1"}
		globalConf.LivenessCheck.CheckDuration = 1000000000
	})
	defer ts.Close()

	ts.Gw.BuildAndLoadAPI(
		func(spec *APISpec) {
			spec.APIID = "api-001"
			spec.UseKeylessAccess = true
			spec.OrgID = "default"
			spec.Proxy.ListenPath = "/api1/"
		},
		func(spec *APISpec) {
			spec.APIID = "api-002"
			spec.UseKeylessAccess = true
			spec.OrgID = "default"
			spec.Proxy.ListenPath = "/api2/"
		},
	)

	ts.CreatePolicy(func(p *user.Policy) {
		p.ID = "policy-001"
	})

	r := &RPCStorageHandler{Gw: ts.Gw}
	result := r.buildNodeInfo()

	var actualNodeInfo model.NodeData
	err := json.Unmarshal(result, &actualNodeInfo)
	assert.NoError(t, err)

	// Verify counts
	assert.Equal(t, 2, actualNodeInfo.Stats.APIsCount)
	assert.Equal(t, 1, actualNodeInfo.Stats.PoliciesCount)

	// Verify LoadedAPIs
	assert.Len(t, actualNodeInfo.Stats.LoadedAPIs, 2)
	apiIDs := make(map[string]bool)
	for _, api := range actualNodeInfo.Stats.LoadedAPIs {
		apiIDs[api.APIID] = true
	}
	assert.True(t, apiIDs["api-001"], "Expected API ID api-001 not found")
	assert.True(t, apiIDs["api-002"], "Expected API ID api-002 not found")

	// Verify LoadedPolicies
	assert.Len(t, actualNodeInfo.Stats.LoadedPolicies, 1)
	assert.Equal(t, "policy-001", actualNodeInfo.Stats.LoadedPolicies[0].PolicyID)
}

func TestGetRawKey(t *testing.T) {

	t.Run("rpc cache enabled - normal key", func(t *testing.T) {
		ts := StartTest(func(globalConf *config.Config) {
			globalConf.SlaveOptions.EnableRPCCache = true
		})
		defer ts.Close()

		rpcListener := RPCStorageHandler{
			KeyPrefix:        "rpc.listener.",
			SuppressRegister: true,
			Gw:               ts.Gw,
		}

		// first call should fail - key not found
		givenKey := "test-key"
		_, err := rpcListener.GetRawKey(givenKey)
		assert.NotNil(t, err)
		assert.Equal(t, "key not found", err.Error())

		// second call still fail but from cache
		_, err = rpcListener.GetRawKey(givenKey)
		assert.NotNil(t, err)
		assert.Equal(t, "key not found", err.Error())

		// we override the key in the cache
		rpcListener.Gw.RPCGlobalCache.Set(givenKey, "test-value", -1)
		defer rpcListener.Gw.RPCGlobalCache.Delete(givenKey)

		// third call should succeed
		value, err := rpcListener.GetRawKey(givenKey)
		assert.Nil(t, err)
		assert.Equal(t, "test-value", value)
	})
	t.Run("rpc cache enabled - cert key", func(t *testing.T) {
		ts := StartTest(func(globalConf *config.Config) {
			globalConf.SlaveOptions.EnableRPCCache = true
		})
		defer ts.Close()

		rpcListener := RPCStorageHandler{
			KeyPrefix:        "rpc.listener.",
			SuppressRegister: true,
			Gw:               ts.Gw,
		}

		// first call should fail - key not found
		givenKey := "cert-test-key"
		_, err := rpcListener.GetRawKey(givenKey)
		assert.NotNil(t, err)
		assert.Equal(t, "key not found", err.Error())

		// second call still fail but from cache
		_, err = rpcListener.GetRawKey(givenKey)
		assert.NotNil(t, err)
		assert.Equal(t, "key not found", err.Error())

		// we override the key in the cache
		rpcListener.Gw.RPCCertCache.Set(givenKey, "test-value", -1)
		defer rpcListener.Gw.RPCCertCache.Delete(givenKey)

		// third call should succeed
		value, err := rpcListener.GetRawKey(givenKey)
		assert.Nil(t, err)
		assert.Equal(t, "test-value", value)
	})

	t.Run("MDCB down, return mdcb lost connection err", func(t *testing.T) {
		ts := StartTest(func(globalConf *config.Config) {
			globalConf.SlaveOptions.EnableRPCCache = true
		})
		defer ts.Close()
		rpc.SetEmergencyMode(t, true)
		rpcListener := RPCStorageHandler{
			KeyPrefix:        "rpc.listener.",
			SuppressRegister: true,
			Gw:               ts.Gw,
		}

		_, err := rpcListener.GetRawKey("any-key")
		assert.Equal(t, storage.ErrMDCBConnectionLost, err)
	})
}

func TestDeleteUsingTokenID(t *testing.T) {
	ts := StartTest(func(globalConf *config.Config) {
		globalConf.SlaveOptions.EnableRPCCache = true
	})
	defer ts.Close()

	rpcListener := RPCStorageHandler{
		KeyPrefix:        "rpc.listener.",
		SuppressRegister: true,
		Gw:               ts.Gw,
	}

	t.Run("key could not be removed by base64 key ID but exist by custom key ID", func(t *testing.T) {
		// create a custom key
		const customKey = "my-custom-key"
		orgId := "default"
		session := CreateStandardSession()
		session.AccessRights = map[string]user.AccessDefinition{"test": {
			APIID: "test", Versions: []string{"v1"},
		}}
		client := GetTLSClient(nil, nil)

		// creates a key and rename it
		resp, err := ts.Run(t, test.TestCase{AdminAuth: true, Method: http.MethodPost, Path: "/tyk/keys/" + customKey,
			Data: session, Client: client, Code: http.StatusOK})
		assert.Nil(t, err)
		defer func() {
			err = resp.Body.Close()
			assert.Nil(t, err)
		}()
		body, err := io.ReadAll(resp.Body)
		assert.Nil(t, err)
		keyResp := apiModifyKeySuccess{}

		err = json.Unmarshal(body, &keyResp)
		assert.NoError(t, err)

		// trick to change key name from base64 to custom (emulates keys as apikey-mycustomkey)
		val, err := ts.Gw.GlobalSessionManager.Store().GetRawKey("apikey-" + keyResp.Key)
		assert.Nil(t, err)
		err = ts.Gw.GlobalSessionManager.Store().SetKey(customKey, val, -1)
		assert.Nil(t, err)

		removed := ts.Gw.GlobalSessionManager.Store().DeleteRawKey("apikey-" + keyResp.Key)
		assert.True(t, removed)

		status, err := rpcListener.deleteUsingTokenID(keyResp.Key, orgId, false, 404)
		assert.Nil(t, err)
		// it was found
		assert.Equal(t, http.StatusOK, status)
		// it should not exist anymore
		_, err = ts.Gw.GlobalSessionManager.Store().GetKey(customKey)
		assert.ErrorIs(t, storage.ErrKeyNotFound, err)
	})

	t.Run("status not found and TokenID do not exist", func(t *testing.T) {
		status, err := rpcListener.deleteUsingTokenID("custom-key", "orgID", false, 404)
		assert.Nil(t, err)
		assert.Equal(t, 404, status)
	})
}

func TestProcessKeySpaceChanges_UserKeyReset(t *testing.T) {
	oldKey := "old-api-key"
	newKey := "new-api-key"

	dispatcher := newDispatcher(
		withFunc("GetKeySpaceUpdate", func(_, _ string) ([]string, error) {
			return []string{}, nil
		}),
		withFunc("GetGroupKeySpaceUpdate", func(_, _ string) ([]string, error) {
			return []string{}, nil
		}),
	)

	rpcMock, connectionString := startRPCMock(dispatcher)
	defer stopRPCMock(rpcMock)

	uniqueTag, err := generateUniqueTestTag(t.Name())
	require.NoError(t, err)

	g := StartTest(func(globalConf *config.Config) {
		globalConf.SlaveOptions.UseRPC = true
		globalConf.SlaveOptions.RPCKey = "test_org"
		globalConf.SlaveOptions.APIKey = oldKey
		globalConf.SlaveOptions.ConnectionString = connectionString
		globalConf.SlaveOptions.CallTimeout = 1
		globalConf.SlaveOptions.RPCPoolSize = 2
		globalConf.SlaveOptions.DisableKeySpaceSync = true
		globalConf.DBAppConfOptions.Tags = []string{uniqueTag}
	})
	defer g.Close()

	time.Sleep(100 * time.Millisecond)

	rpcListener := RPCStorageHandler{
		KeyPrefix:        "rpc.listener.",
		SuppressRegister: true,
		HashKeys:         false,
		Gw:               g.Gw,
	}

	connected := rpcListener.Connect()
	if !connected {
		t.Fatal("Failed to connect to RPC server")
	}

	testCases := []struct {
		name     string
		keys     []string
		expected string
	}{
		{
			name:     "Valid key reset",
			keys:     []string{fmt.Sprintf("%s.%s:UserKeyReset", oldKey, newKey)},
			expected: newKey,
		},
		{
			name:     "Invalid key format - no action",
			keys:     []string{"invalid-format"},
			expected: oldKey,
		},
		{
			name:     "Invalid key format - wrong separator",
			keys:     []string{"invalid-format:UserKeyReset"},
			expected: oldKey,
		},
		{
			name:     "Multiple keys with reset",
			keys:     []string{fmt.Sprintf("%s.%s:UserKeyReset", oldKey, newKey), "other-key:action"},
			expected: newKey,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Reset config before each test
			config := g.Gw.GetConfig()
			config.SlaveOptions.APIKey = oldKey
			g.Gw.SetConfig(config)

			rpcListener.ProcessKeySpaceChanges(tc.keys, DefaultOrg)
			updatedConfig := g.Gw.GetConfig()
			assert.Equal(t, tc.expected, updatedConfig.SlaveOptions.APIKey)
		})
	}
}

func TestGetApiDefinitions_Fails_With_Timeout(t *testing.T) {
	wait := make(chan struct{})
	defer func() {
		close(wait)
	}()

	dispatcher := newDispatcher(
		withFunc("GetApiDefinitions", func(_ string, _ any) (string, error) {
			<-wait // wait until the defer method is called
			return "[]", nil
		}),
	)

	rpcMock, connectionString := startRPCMock(dispatcher)
	defer stopRPCMock(rpcMock)

	uniqueTag, err := generateUniqueTestTag(t.Name())
	require.NoError(t, err)

	g := StartTest(func(globalConf *config.Config) {
		globalConf.SlaveOptions.UseRPC = true
		globalConf.SlaveOptions.RPCKey = "test_org"
		globalConf.SlaveOptions.APIKey = "key"
		globalConf.SlaveOptions.ConnectionString = connectionString
		globalConf.SlaveOptions.CallTimeout = 1
		globalConf.SlaveOptions.RPCPoolSize = 2
		globalConf.SlaveOptions.DisableKeySpaceSync = true
		globalConf.DBAppConfOptions.Tags = []string{uniqueTag}
	})
	require.NoError(t, g.Gw.afterConfSetup()) // sets SlaveOptions.CallTimeout to GlobalRPCCallTimeout

	defer g.Close()

	time.Sleep(100 * time.Millisecond)

	rpcListener := RPCStorageHandler{
		KeyPrefix:        "rpc.listener.",
		SuppressRegister: true,
		HashKeys:         false,
		Gw:               g.Gw,
	}

	connected := rpcListener.Connect()
	if !connected {
		t.Fatal("Failed to connect to RPC server")
	}
	// GetApiDefinitions calls rpc.FuncClientSingleton with a backoff algorithm.
	// The algorithm tries to call the RPC method 3 times with a 10-millisecond interval.
	// So the "GetApiDefinitions" method will be called 4 times, including the first try.
	// It should return an empty string instead of "[]".
	assert.Equal(t, "", rpcListener.GetApiDefinitions("test_org", nil))
}

func TestGetApiDefinitions(t *testing.T) {
	var GetApiDefinitionsResponse = "[]"

	dispatcher := newDispatcher(
		withFunc("GetApiDefinitions", func(_ string, _ any) (string, error) {
			return GetApiDefinitionsResponse, nil
		}),
	)

	rpcMock, connectionString := startRPCMock(dispatcher)
	defer stopRPCMock(rpcMock)

	uniqueTag, err := generateUniqueTestTag(t.Name())
	require.NoError(t, err)

	g := StartTest(func(globalConf *config.Config) {
		globalConf.SlaveOptions.UseRPC = true
		globalConf.SlaveOptions.RPCKey = "test_org"
		globalConf.SlaveOptions.APIKey = "key"
		globalConf.SlaveOptions.ConnectionString = connectionString
		globalConf.SlaveOptions.CallTimeout = 1
		globalConf.SlaveOptions.RPCPoolSize = 2
		globalConf.SlaveOptions.DisableKeySpaceSync = true
		globalConf.DBAppConfOptions.Tags = []string{uniqueTag}
	})
	require.NoError(t, g.Gw.afterConfSetup()) // sets SlaveOptions.CallTimeout to GlobalRPCCallTimeout

	defer g.Close()

	time.Sleep(100 * time.Millisecond)

	rpcListener := RPCStorageHandler{
		KeyPrefix:        "rpc.listener.",
		SuppressRegister: true,
		HashKeys:         false,
		Gw:               g.Gw,
	}

	connected := rpcListener.Connect()
	if !connected {
		t.Fatal("Failed to connect to RPC server")
	}
	assert.Equal(t, GetApiDefinitionsResponse, rpcListener.GetApiDefinitions("test_org", nil))
}

func TestGetPolicies(t *testing.T) {
	var GetPoliciesResponse = "[]"

	dispatcher := newDispatcher(
		withFunc("GetPolicies", func(_ string, _ any) (string, error) {
			return GetPoliciesResponse, nil
		}),
	)

	rpcMock, connectionString := startRPCMock(dispatcher)
	defer stopRPCMock(rpcMock)

	uniqueTag, err := generateUniqueTestTag(t.Name())
	require.NoError(t, err)

	g := StartTest(func(globalConf *config.Config) {
		globalConf.SlaveOptions.UseRPC = true
		globalConf.SlaveOptions.RPCKey = "test_org"
		globalConf.SlaveOptions.APIKey = "key"
		globalConf.SlaveOptions.ConnectionString = connectionString
		globalConf.SlaveOptions.CallTimeout = 1
		globalConf.SlaveOptions.RPCPoolSize = 2
		globalConf.SlaveOptions.DisableKeySpaceSync = true
		globalConf.DBAppConfOptions.Tags = []string{uniqueTag}
	})
	require.NoError(t, g.Gw.afterConfSetup()) // sets SlaveOptions.CallTimeout to GlobalRPCCallTimeout

	defer g.Close()

	time.Sleep(100 * time.Millisecond)

	rpcListener := RPCStorageHandler{
		KeyPrefix:        "rpc.listener.",
		SuppressRegister: true,
		HashKeys:         false,
		Gw:               g.Gw,
	}

	connected := rpcListener.Connect()
	if !connected {
		t.Fatal("Failed to connect to RPC server")
	}
	assert.Equal(t, GetPoliciesResponse, rpcListener.GetPolicies("test_org"))
}

func TestGetPolicies_Fails_With_Timeout(t *testing.T) {
	wait := make(chan struct{})
	defer func() {
		close(wait)
	}()

	dispatcher := newDispatcher(
		withFunc("GetPolicies", func(_ string, _ any) (string, error) {
			<-wait // wait until the defer method is called
			return "[]", nil
		}),
	)

	rpcMock, connectionString := startRPCMock(dispatcher)
	defer stopRPCMock(rpcMock)

	uniqueTag, err := generateUniqueTestTag(t.Name())
	require.NoError(t, err)

	g := StartTest(func(globalConf *config.Config) {
		globalConf.SlaveOptions.UseRPC = true
		globalConf.SlaveOptions.RPCKey = "test_org"
		globalConf.SlaveOptions.APIKey = "key"
		globalConf.SlaveOptions.ConnectionString = connectionString
		globalConf.SlaveOptions.CallTimeout = 1
		globalConf.SlaveOptions.RPCPoolSize = 2
		globalConf.SlaveOptions.DisableKeySpaceSync = true
		globalConf.DBAppConfOptions.Tags = []string{uniqueTag}
	})
	require.NoError(t, g.Gw.afterConfSetup()) // sets SlaveOptions.CallTimeout to GlobalRPCCallTimeout

	defer g.Close()

	time.Sleep(100 * time.Millisecond)

	rpcListener := RPCStorageHandler{
		KeyPrefix:        "rpc.listener.",
		SuppressRegister: true,
		HashKeys:         false,
		Gw:               g.Gw,
	}

	connected := rpcListener.Connect()
	if !connected {
		t.Fatal("Failed to connect to RPC server")
	}
	// GetPolicies calls rpc.FuncClientSingleton with a backoff algorithm.
	// The algorithm tries to call the RPC method 3 times with a 10-millisecond interval.
	// So the "GetPolicies" method will be called 4 times, including the first try.
	// It should return an empty string instead of "[]".
	assert.Equal(t, "", rpcListener.GetPolicies("test_org"))
}

func TestIsRetriableError(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	rpcHandler := RPCStorageHandler{
		KeyPrefix:        "rpc.listener.",
		SuppressRegister: true,
		Gw:               ts.Gw,
	}

	testCases := []struct {
		name     string
		err      error
		expected bool
	}{
		{
			name:     "Access Denied error is retriable",
			err:      errors.New("Access Denied"),
			expected: true,
		},
		{
			name:     "Timeout error is retriable",
			err:      errors.New("Cannot obtain response during timeout=30s"),
			expected: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := rpcHandler.IsRetriableError(tc.err)
			assert.Equal(t, tc.expected, result, "IsRetriableError(%v) should return %v", tc.err, tc.expected)
		})
	}
}

// TestSelectiveCertificateSync_Config tests the configuration for selective certificate sync
func TestSelectiveCertificateSync_Config(t *testing.T) {
	t.Run("config flag SyncUsedCertsOnly", func(t *testing.T) {
		globalConf := config.Config{}
		globalConf.SlaveOptions.UseRPC = true
		globalConf.SlaveOptions.SyncUsedCertsOnly = true

		assert.True(t, globalConf.SlaveOptions.UseRPC)
		assert.True(t, globalConf.SlaveOptions.SyncUsedCertsOnly)
	})

	t.Run("certUsageTracker initialized in every mode", func(t *testing.T) {
		// Non-RPC mode
		conf1 := config.Config{}
		conf1.SlaveOptions.UseRPC = false
		ctx := context.Background()
		gw1 := NewGateway(conf1, ctx)
		assert.NotNil(t, gw1.certUsageTracker, "certUsageTracker should be initialized in non-RPC mode")

		// RPC mode
		conf2 := config.Config{}
		conf2.SlaveOptions.UseRPC = true
		gw2 := NewGateway(conf2, ctx)
		assert.NotNil(t, gw2.certUsageTracker, "certUsageTracker should be initialized in RPC mode")
	})
}

// TestProcessKeySpaceChanges_CertHandling covers the certificate add/skip/queue logic
// introduced by the SyncUsedCertsOnly feature.
func TestProcessKeySpaceChanges_CertHandling(t *testing.T) {
	// helper: build a CertificateAdded keyspace event string
	certAddedEvent := func(certID string) string {
		return certID + ":" + CertificateAdded
	}

	newRPCListener := func(ts *Test) RPCStorageHandler {
		return RPCStorageHandler{
			KeyPrefix:        "rpc.listener.",
			SuppressRegister: true,
			HashKeys:         false,
			Gw:               ts.Gw,
		}
	}

	t.Run("cert not required by tracker - queued to pendingCerts, not fetched", func(t *testing.T) {
		ts := StartTest(nil)
		defer ts.Close()

		ctrl := gomock.NewController(t)

		cfg := ts.Gw.GetConfig()
		cfg.SlaveOptions.UseRPC = true
		cfg.SlaveOptions.SyncUsedCertsOnly = true
		ts.Gw.SetConfig(cfg)

		ts.Gw.certUsageTracker = newUsageTracker()
		// tracker is empty - certID is not required

		mockCM := certsmock.NewMockCertificateManager(ctrl)
		mockCM.EXPECT().GetRaw(gomock.Any()).Times(0)
		ts.Gw.CertificateManager = mockCM

		listener := newRPCListener(ts)
		listener.ProcessKeySpaceChanges([]string{certAddedEvent("cert-unrequired")}, DefaultOrg)

		_, queued := ts.Gw.pendingCerts.Load("cert-unrequired")
		assert.True(t, queued, "cert should be queued to pendingCerts when not required by tracker")
	})

	t.Run("cert required by tracker - fetched immediately, not queued", func(t *testing.T) {
		ts := StartTest(nil)
		defer ts.Close()

		ctrl := gomock.NewController(t)

		cfg := ts.Gw.GetConfig()
		cfg.SlaveOptions.UseRPC = true
		cfg.SlaveOptions.SyncUsedCertsOnly = true
		ts.Gw.SetConfig(cfg)

		ts.Gw.certUsageTracker = newUsageTracker()
		ts.Gw.certUsageTracker.ReplaceAll(map[string]map[string]struct{}{
			"cert-required": {"api1": {}},
		})

		mockCM := certsmock.NewMockCertificateManager(ctrl)
		mockCM.EXPECT().GetRaw("cert-required").Return("cert-data", nil).Times(1)
		ts.Gw.CertificateManager = mockCM

		listener := newRPCListener(ts)
		listener.ProcessKeySpaceChanges([]string{certAddedEvent("cert-required")}, DefaultOrg)

		_, queued := ts.Gw.pendingCerts.Load("cert-required")
		assert.False(t, queued, "required cert should not be queued to pendingCerts")
	})

	t.Run("SyncUsedCertsOnly disabled - cert fetched directly without tracker check", func(t *testing.T) {
		ts := StartTest(nil)
		defer ts.Close()

		ctrl := gomock.NewController(t)

		cfg := ts.Gw.GetConfig()
		cfg.SlaveOptions.UseRPC = true
		cfg.SlaveOptions.SyncUsedCertsOnly = false
		ts.Gw.SetConfig(cfg)

		mockCM := certsmock.NewMockCertificateManager(ctrl)
		mockCM.EXPECT().GetRaw("cert1").Return("cert-data", nil).Times(1)
		ts.Gw.CertificateManager = mockCM

		listener := newRPCListener(ts)
		listener.ProcessKeySpaceChanges([]string{certAddedEvent("cert1")}, DefaultOrg)

		_, queued := ts.Gw.pendingCerts.Load("cert1")
		assert.False(t, queued, "cert should not be queued when SyncUsedCertsOnly is disabled")
	})

	t.Run("nil tracker with SyncUsedCertsOnly - cert fetched directly", func(t *testing.T) {
		ts := StartTest(nil)
		defer ts.Close()

		ctrl := gomock.NewController(t)

		cfg := ts.Gw.GetConfig()
		cfg.SlaveOptions.UseRPC = true
		cfg.SlaveOptions.SyncUsedCertsOnly = true
		ts.Gw.SetConfig(cfg)

		ts.Gw.certUsageTracker = nil

		mockCM := certsmock.NewMockCertificateManager(ctrl)
		mockCM.EXPECT().GetRaw("cert1").Return("cert-data", nil).Times(1)
		ts.Gw.CertificateManager = mockCM

		listener := newRPCListener(ts)
		listener.ProcessKeySpaceChanges([]string{certAddedEvent("cert1")}, DefaultOrg)

		_, queued := ts.Gw.pendingCerts.Load("cert1")
		assert.False(t, queued, "cert should not be queued when tracker is nil")
	})
}

// TestLoadApps_PendingCertsDrain_Extended covers additional drain-loop edge cases.
func TestLoadApps_PendingCertsDrain_Extended(t *testing.T) {
	t.Run("empty content treated as fetch failure - cert discarded", func(t *testing.T) {
		ts := StartTest(nil)
		defer ts.Close()

		ctrl := gomock.NewController(t)

		cfg := ts.Gw.GetConfig()
		cfg.SlaveOptions.UseRPC = true
		cfg.SlaveOptions.SyncUsedCertsOnly = true
		ts.Gw.SetConfig(cfg)

		ts.Gw.certUsageTracker = newUsageTracker()

		mockCM := certsmock.NewMockCertificateManager(ctrl)
		// GetRaw returns empty content with no error - should still be treated as failure
		mockCM.EXPECT().GetRaw("cert1").Return("", nil).Times(1)
		ts.Gw.CertificateManager = mockCM

		ts.Gw.pendingCerts.Store("cert1", struct{}{})

		spec := BuildAPI(func(spec *APISpec) {
			spec.APIID = "api1"
			spec.Proxy.ListenPath = "/api1/"
			spec.UpstreamCertificates = map[string]string{"*": "cert1"}
		})[0]
		ts.Gw.loadApps([]*APISpec{spec})

		_, stillPending := ts.Gw.pendingCerts.Load("cert1")
		assert.False(t, stillPending, "cert1 should be discarded from pendingCerts even when content is empty with no error")
	})

	t.Run("multiple pending certs - all drained on reload", func(t *testing.T) {
		ts := StartTest(nil)
		defer ts.Close()

		ctrl := gomock.NewController(t)

		cfg := ts.Gw.GetConfig()
		cfg.SlaveOptions.UseRPC = true
		cfg.SlaveOptions.SyncUsedCertsOnly = true
		ts.Gw.SetConfig(cfg)

		ts.Gw.certUsageTracker = newUsageTracker()

		mockCM := certsmock.NewMockCertificateManager(ctrl)
		mockCM.EXPECT().GetRaw("cert1").Return("data1", nil).Times(1)
		mockCM.EXPECT().GetRaw("cert2").Return("data2", nil).Times(1)
		mockCM.EXPECT().GetRaw("cert3").Return("", errors.New("timeout")).Times(1)
		ts.Gw.CertificateManager = mockCM

		ts.Gw.pendingCerts.Store("cert1", struct{}{})
		ts.Gw.pendingCerts.Store("cert2", struct{}{})
		ts.Gw.pendingCerts.Store("cert3", struct{}{})
		// cert4 not required - should be silently discarded without fetch
		ts.Gw.pendingCerts.Store("cert4", struct{}{})

		specs := BuildAPI(
			func(spec *APISpec) {
				spec.APIID = "api1"
				spec.Proxy.ListenPath = "/api1/"
				spec.UpstreamCertificates = map[string]string{"host1": "cert1", "host2": "cert2", "host3": "cert3"}
			},
		)
		ts.Gw.loadApps(specs)

		for _, id := range []string{"cert1", "cert2", "cert3", "cert4"} {
			_, stillPending := ts.Gw.pendingCerts.Load(id)
			assert.False(t, stillPending, "%s should be removed from pendingCerts after drain", id)
		}
	})

	t.Run("pending certs map empty before reload - no fetch calls", func(t *testing.T) {
		ts := StartTest(nil)
		defer ts.Close()

		ctrl := gomock.NewController(t)

		cfg := ts.Gw.GetConfig()
		cfg.SlaveOptions.UseRPC = true
		cfg.SlaveOptions.SyncUsedCertsOnly = true
		ts.Gw.SetConfig(cfg)

		ts.Gw.certUsageTracker = newUsageTracker()

		mockCM := certsmock.NewMockCertificateManager(ctrl)
		mockCM.EXPECT().GetRaw(gomock.Any()).Times(0)
		ts.Gw.CertificateManager = mockCM

		spec := BuildAPI(func(spec *APISpec) {
			spec.APIID = "api1"
			spec.Proxy.ListenPath = "/api1/"
			spec.UpstreamCertificates = map[string]string{"*": "cert1"}
		})[0]
		ts.Gw.loadApps([]*APISpec{spec})
		// no assertion needed beyond mock expectation: GetRaw must not be called
	})
}

func TestRPCStorageHandler_SetKeyEx(t *testing.T) {
	rpcListener := RPCStorageHandler{}
	err := rpcListener.SetKeyEx("test_key", "test_session", 100)
	assert.ErrorIs(t, err, errpack.ErrNotImplemented, "rpc storage handler should not be called")
}

func TestRPCStorageHandler_SetRawKeyEx(t *testing.T) {
	rpcListener := RPCStorageHandler{}
	err := rpcListener.SetRawKeyEx("test_key", "test_session", 100)
	assert.ErrorIs(t, err, errpack.ErrNotImplemented, "rpc storage handler should not be called")
}

// TestRPCStorageHandler_BuildNodeInfo_GoldenWireShape pins the JSON key names
// sent to MDCB. The byte-equal table above marshals the same struct for its
// expectation, so it would not notice a renamed or dropped key.
func TestRPCStorageHandler_BuildNodeInfo_GoldenWireShape(t *testing.T) {
	ts := StartTest(withoutDRLNotifier)
	defer ts.Close()

	var got map[string]any
	require.NoError(t, json.Unmarshal((&RPCStorageHandler{Gw: ts.Gw}).buildNodeInfo(), &got))

	keysOf := func(v any) []string {
		m, ok := v.(map[string]any)
		require.True(t, ok, "expected a JSON object, got %T", v)
		return slices.Collect(maps.Keys(m))
	}
	assert.ElementsMatch(t, []string{
		"node_id", "api_key", "group_id", "node_version", "ttl",
		"node_is_segmented", "tags", "health", "stats", "host_details",
	}, keysOf(got))
	// loaded_apis / loaded_policies are omitempty and the fixture loads none.
	// certificates is always sent, as an empty list when the Gateway uses none.
	assert.ElementsMatch(t, []string{"apis_count", "policies_count", "certificates"}, keysOf(got["stats"]))
	assert.Equal(t, []any{}, got["stats"].(map[string]any)["certificates"])
	assert.ElementsMatch(t, []string{"Hostname", "PID", "Address"}, keysOf(got["host_details"]))
}

// TestRPCStorageHandler_BuildNodeInfo_CertificatesBeforeFirstLoad checks that a Gateway that hasn't
// loaded its APIs yet sends certificates as null, so MDCB and the Dashboard count it as not
// reporting rather than as using no certificates.
func TestRPCStorageHandler_BuildNodeInfo_CertificatesBeforeFirstLoad(t *testing.T) {
	ts := StartTest(withoutDRLNotifier)
	defer ts.Close()

	ts.Gw.certUsageTracker = newUsageTracker()

	var got struct {
		Stats map[string]json.RawMessage `json:"stats"`
	}
	require.NoError(t, json.Unmarshal((&RPCStorageHandler{Gw: ts.Gw}).buildNodeInfo(), &got))
	require.Contains(t, got.Stats, "certificates")
	assert.JSONEq(t, `null`, string(got.Stats["certificates"]))
}

func TestGetRawExp(t *testing.T) {
	t.Run("MDCB down, return mdcb lost connection err", func(t *testing.T) {
		ts := StartTest(nil)
		defer ts.Close()
		rpc.SetEmergencyMode(t, true)
		defer rpc.SetEmergencyMode(t, false)

		rpcListener := RPCStorageHandler{
			KeyPrefix:        "rpc.listener.",
			SuppressRegister: true,
			Gw:               ts.Gw,
		}

		_, err := rpcListener.GetRawExp("apikey-any")
		assert.Equal(t, storage.ErrMDCBConnectionLost, err)
	})

	var (
		mu            sync.Mutex
		requestedKeys []string
	)
	takeRequestedKeys := func() []string {
		mu.Lock()
		defer mu.Unlock()
		keys := requestedKeys
		requestedKeys = nil
		return keys
	}

	dispatcher := newDispatcher(
		// Re-login after a retriable error uses group login.
		withFunc("LoginWithGroup", func(_ string, _ *model.GroupLoginRequest) bool {
			return true
		}),
		withFunc("GetExp", func(_ string, keyName string) (int64, error) {
			mu.Lock()
			requestedKeys = append(requestedKeys, keyName)
			mu.Unlock()
			switch keyName {
			case "apikey-known":
				return 1234, nil
			case "apikey-error":
				return 0, errors.New("storage failure")
			case "apikey-denied":
				return 0, errors.New("Access Denied")
			default:
				return -2, nil
			}
		}),
	)

	// Other tests may leave the global RPC client in emergency mode.
	rpc.ResetEmergencyMode()
	rpcMock, connectionString := startRPCMock(dispatcher)
	defer stopRPCMock(rpcMock)

	g := StartTest(func(globalConf *config.Config) {
		globalConf.SlaveOptions.UseRPC = true
		globalConf.SlaveOptions.RPCKey = "test_org"
		globalConf.SlaveOptions.APIKey = "key"
		globalConf.SlaveOptions.ConnectionString = connectionString
		globalConf.SlaveOptions.CallTimeout = 1
		globalConf.SlaveOptions.RPCPoolSize = 2
		globalConf.SlaveOptions.DisableKeySpaceSync = true
	})
	require.NoError(t, g.Gw.afterConfSetup())
	defer g.Close()

	// Prefix and hashing are set to check that GetRawExp does not apply them.
	rpcListener := RPCStorageHandler{
		KeyPrefix:        "rpc.listener.",
		SuppressRegister: true,
		HashKeys:         true,
		Gw:               g.Gw,
	}
	require.True(t, rpcListener.Connect(), "Failed to connect to RPC server")
	require.Eventually(t, func() bool {
		// A successful login clears emergency mode left by other tests.
		if rpc.IsEmergencyMode() {
			rpc.Login()
		}
		return !rpc.IsEmergencyMode()
	}, 5*time.Second, 50*time.Millisecond, "RPC client did not leave emergency mode")

	t.Run("returns management layer TTL for the raw key name", func(t *testing.T) {
		takeRequestedKeys()
		ttl, err := rpcListener.GetRawExp("apikey-known")
		require.NoError(t, err)
		assert.Equal(t, int64(1234), ttl)
		assert.Equal(t, []string{"apikey-known"}, takeRequestedKeys())
	})

	t.Run("returns -2 for a key missing in the management layer", func(t *testing.T) {
		ttl, err := rpcListener.GetRawExp("apikey-missing")
		require.NoError(t, err)
		assert.Equal(t, int64(-2), ttl)
	})

	t.Run("returns non-retriable RPC error without retrying", func(t *testing.T) {
		takeRequestedKeys()
		_, err := rpcListener.GetRawExp("apikey-error")
		assert.Error(t, err)
		assert.Len(t, takeRequestedKeys(), 1)
	})

	t.Run("retries a retriable RPC error a bounded number of times", func(t *testing.T) {
		takeRequestedKeys()
		_, err := rpcListener.GetRawExp("apikey-denied")
		assert.Error(t, err)
		assert.Len(t, takeRequestedKeys(), getRawExpMaxAttempts)
	})
}

func TestGetSessionAndCreate_UsesManagementLayerTTL(t *testing.T) {
	const (
		orgID     = "test_org"
		keyHash   = "synced-key-hash"
		remoteTTL = int64(4321)
	)

	session := user.SessionState{
		OrgID: orgID,
		AccessRights: map[string]user.AccessDefinition{
			"api-not-loaded": {APIID: "api-not-loaded", Versions: []string{"Default"}},
		},
	}
	sessionJSON, err := json.Marshal(session)
	require.NoError(t, err)

	dispatcher := newDispatcher(
		withFunc("LoginWithGroup", func(_ string, _ *model.GroupLoginRequest) bool {
			return true
		}),
		withFunc("GetKey", func(_ string, keyName string) (string, error) {
			if keyName == "apikey-"+keyHash {
				return string(sessionJSON), nil
			}
			return "", storage.ErrKeyNotFound
		}),
		withFunc("GetExp", func(_ string, keyName string) (int64, error) {
			if keyName == "apikey-"+keyHash {
				return remoteTTL, nil
			}
			return -2, nil
		}),
	)

	// Other tests may leave the global RPC client in emergency mode.
	rpc.ResetEmergencyMode()
	rpcMock, connectionString := startRPCMock(dispatcher)
	defer stopRPCMock(rpcMock)

	g := StartTest(func(globalConf *config.Config) {
		globalConf.SlaveOptions.UseRPC = true
		globalConf.SlaveOptions.RPCKey = orgID
		globalConf.SlaveOptions.APIKey = "key"
		globalConf.SlaveOptions.ConnectionString = connectionString
		globalConf.SlaveOptions.CallTimeout = 1
		globalConf.SlaveOptions.RPCPoolSize = 2
		globalConf.SlaveOptions.DisableKeySpaceSync = true
		globalConf.SlaveOptions.SynchroniserEnabled = true
		globalConf.HashKeys = true
	})
	require.NoError(t, g.Gw.afterConfSetup())
	defer g.Close()

	rpcListener := RPCStorageHandler{
		KeyPrefix:        "rpc.listener.",
		SuppressRegister: true,
		HashKeys:         true,
		Gw:               g.Gw,
	}
	require.True(t, rpcListener.Connect(), "Failed to connect to RPC server")
	require.Eventually(t, func() bool {
		// A successful login clears emergency mode left by other tests.
		if rpc.IsEmergencyMode() {
			rpc.Login()
		}
		return !rpc.IsEmergencyMode()
	}, 5*time.Second, 50*time.Millisecond, "RPC client did not leave emergency mode")

	g.Gw.getSessionAndCreate(keyHash, &rpcListener, true, orgID)

	localStore := &storage.RedisCluster{KeyPrefix: "apikey-", ConnectionHandler: g.Gw.StorageConnectionHandler}
	ttl, err := localStore.GetExp(keyHash)
	require.NoError(t, err)
	assert.InDelta(t, remoteTTL, ttl, 5)
}
