package gateway

import (
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/rpc"
	"github.com/TykTechnologies/tyk/storage"
	"github.com/TykTechnologies/tyk/storage/mock"
	"github.com/TykTechnologies/tyk/user"
)

// A miss must query the API's auth store only when it differs from the global
// session store; when they are the same store the second query repeats the first.
func TestCheckSessionAndIdentityForValidKey_AuthStoreLookups(t *testing.T) {
	for _, tc := range []struct {
		name        string
		sharedStore bool
	}{
		{"auth store is the session store", true},
		{"auth store is a separate store", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			sessionStore := mock.NewMockHandler(ctrl)
			authStore := sessionStore
			if !tc.sharedStore {
				authStore = mock.NewMockHandler(ctrl)
				authStore.EXPECT().GetMultiKey(gomock.Any()).Return(nil, storage.ErrKeyNotFound).Times(1)
			}
			sessionStore.EXPECT().GetMultiKey(gomock.Any()).Return(nil, storage.ErrKeyNotFound).Times(1)

			gw := &Gateway{}
			gw.SetConfig(config.Config{})
			gw.GlobalSessionManager = &DefaultSessionManager{store: sessionStore, Gw: gw}
			spec := &APISpec{
				APIDefinition: &apidef.APIDefinition{APIID: "api", OrgID: "org"},
				AuthManager:   &DefaultSessionManager{store: authStore, Gw: gw},
			}
			spec.GlobalConfig.LocalSessionCache.DisableCacheSessionState = true
			m := &BaseMiddleware{Spec: spec, Gw: gw}

			session, found := m.CheckSessionAndIdentityForValidKey("some-token-kid", httptest.NewRequest("GET", "/", nil))

			assert.False(t, found)
			assert.Equal(t, "some-token-kid", session.KeyID)
		})
	}
}

// With hashed keys and hash function fallbacks both managers build the same
// candidate list from the gateway config, so one query still covers them.
func TestCheckSessionAndIdentityForValidKey_HashedKeysWithFallbacks(t *testing.T) {
	ctrl := gomock.NewController(t)
	store := mock.NewMockHandler(ctrl)
	var queried [][]string
	store.EXPECT().GetMultiKey(gomock.Any()).DoAndReturn(func(keys []string) ([]string, error) {
		queried = append(queried, keys)
		return nil, storage.ErrKeyNotFound
	}).Times(1)

	gw := &Gateway{}
	conf := config.Config{HashKeys: true, HashKeyFunction: "sha256", HashKeyFunctionFallback: []string{"murmur64", "murmur128"}}
	gw.SetConfig(conf)
	gw.GlobalSessionManager = &DefaultSessionManager{store: store, Gw: gw}
	spec := &APISpec{
		APIDefinition: &apidef.APIDefinition{APIID: "api", OrgID: "org"},
		AuthManager:   &DefaultSessionManager{store: store, Gw: gw},
	}
	spec.GlobalConfig = conf
	spec.GlobalConfig.LocalSessionCache.DisableCacheSessionState = true
	m := &BaseMiddleware{Spec: spec, Gw: gw}

	_, found := m.CheckSessionAndIdentityForValidKey("some-token-kid", httptest.NewRequest("GET", "/", nil))

	assert.False(t, found)
	require.Len(t, queried, 1)
	assert.Len(t, queried[0], 4, "custom key, raw key and one candidate per fallback hash")
}

// An RPC-backed auth store is never treated as the session store, so emergency
// mode still skips it as before.
func TestCheckSessionAndIdentityForValidKey_RPCAuthStore(t *testing.T) {
	newMiddleware := func(t *testing.T) *BaseMiddleware {
		t.Helper()
		sessionStore := mock.NewMockHandler(gomock.NewController(t))
		sessionStore.EXPECT().GetMultiKey(gomock.Any()).Return(nil, storage.ErrKeyNotFound).Times(1)

		gw := &Gateway{}
		gw.SetConfig(config.Config{})
		gw.GlobalSessionManager = &DefaultSessionManager{store: sessionStore, Gw: gw}
		spec := &APISpec{
			APIDefinition: &apidef.APIDefinition{APIID: "api", OrgID: "org"},
			AuthManager:   &DefaultSessionManager{store: &RPCStorageHandler{KeyPrefix: "apikey-", Gw: gw}, Gw: gw},
		}
		spec.GlobalConfig.LocalSessionCache.DisableCacheSessionState = true
		return &BaseMiddleware{Spec: spec, Gw: gw}
	}

	t.Run("emergency mode", func(t *testing.T) {
		rpc.SetEmergencyMode(t, true)
		defer rpc.SetEmergencyMode(t, false)

		m := newMiddleware(t)
		assert.False(t, sameSessionLookup(m.Spec.AuthManager, m.Gw.GlobalSessionManager))
		session, found := m.CheckSessionAndIdentityForValidKey("some-token-kid", httptest.NewRequest("GET", "/", nil))
		assert.False(t, found)
		assert.Equal(t, "some-token-kid", session.KeyID)
	})
}

// customSessionHandler stands for an auth manager with its own lookup.
type customSessionHandler struct {
	SessionHandler
	store   storage.Handler
	lookups int
}

func (c *customSessionHandler) Store() storage.Handler { return c.store }

func (c *customSessionHandler) SessionDetail(string, string, bool) (user.SessionState, bool) {
	c.lookups++
	return user.SessionState{}, false
}

// A manager that is not the default one may look keys up differently, so it is
// asked even when it shares the session store.
func TestCheckSessionAndIdentityForValidKey_CustomAuthManager(t *testing.T) {
	store := mock.NewMockHandler(gomock.NewController(t))
	store.EXPECT().GetMultiKey(gomock.Any()).Return(nil, storage.ErrKeyNotFound).Times(1)

	gw := &Gateway{}
	gw.SetConfig(config.Config{})
	gw.GlobalSessionManager = &DefaultSessionManager{store: store, Gw: gw}
	custom := &customSessionHandler{store: store}
	spec := &APISpec{APIDefinition: &apidef.APIDefinition{APIID: "api", OrgID: "org"}, AuthManager: custom}
	spec.GlobalConfig.LocalSessionCache.DisableCacheSessionState = true
	m := &BaseMiddleware{Spec: spec, Gw: gw}

	_, found := m.CheckSessionAndIdentityForValidKey("some-token-kid", httptest.NewRequest("GET", "/", nil))

	assert.False(t, found)
	assert.Equal(t, 1, custom.lookups)
}

func TestSameSessionLookup(t *testing.T) {
	gw, otherGw := &Gateway{}, &Gateway{}
	conn := &storage.ConnectionHandler{}
	store := func() *storage.RedisCluster {
		return &storage.RedisCluster{KeyPrefix: "apikey-", HashKeys: true, ConnectionHandler: conn}
	}
	global := &DefaultSessionManager{store: store(), Gw: gw}

	assert.True(t, sameSessionLookup(&DefaultSessionManager{store: store(), Gw: gw}, global), "store rebuilt on reload")
	assert.False(t, sameSessionLookup(&DefaultSessionManager{store: store(), Gw: otherGw}, global), "another gateway's config")
	assert.False(t, sameSessionLookup(&customSessionHandler{store: global.store}, global), "custom manager")
	assert.False(t, sameSessionLookup(&DefaultSessionManager{store: &RPCStorageHandler{KeyPrefix: "apikey-"}, Gw: gw}, global), "RPC store")
	assert.False(t, sameSessionLookup(&DefaultSessionManager{store: &LDAPStorageHandler{}, Gw: gw}, global), "LDAP store")
	assert.False(t, sameSessionLookup(&DefaultSessionManager{Gw: gw}, global), "no store")
}

func TestSameKeyStore(t *testing.T) {
	conn := &storage.ConnectionHandler{}
	store := func(mod func(*storage.RedisCluster)) *storage.RedisCluster {
		s := &storage.RedisCluster{KeyPrefix: "apikey-", HashKeys: true, ConnectionHandler: conn}
		if mod != nil {
			mod(s)
		}
		return s
	}
	base := store(nil)

	assert.True(t, sameKeyStore(base, base), "same object")
	assert.True(t, sameKeyStore(base, store(nil)), "rebuilt on reload, same keys")
	assert.False(t, sameKeyStore(base, store(func(s *storage.RedisCluster) { s.KeyPrefix = "orgkey." })), "other prefix")
	assert.False(t, sameKeyStore(base, store(func(s *storage.RedisCluster) { s.HashKeys = false })), "other hashing")
	assert.False(t, sameKeyStore(base, store(func(s *storage.RedisCluster) { s.ConnectionHandler = &storage.ConnectionHandler{} })), "other connection")
	assert.False(t, sameKeyStore(base, store(func(s *storage.RedisCluster) { s.RedisController = &storage.RedisController{} })), "other controller")
	assert.False(t, sameKeyStore(base, store(func(s *storage.RedisCluster) { s.IsCache = true })), "cache connection")
	assert.False(t, sameKeyStore(base, (*storage.RedisCluster)(nil)), "nil store")
	assert.False(t, sameKeyStore(base, &RPCStorageHandler{KeyPrefix: "apikey-"}), "RPC-backed auth store")
	assert.False(t, sameKeyStore(base, &LDAPStorageHandler{}), "LDAP-backed auth store")
}
