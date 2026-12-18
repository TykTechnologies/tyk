package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/gorpc"
	temporalmodel "github.com/TykTechnologies/storage/temporal/model"

	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/rpc"
	"github.com/TykTechnologies/tyk/storage"
	"github.com/TykTechnologies/tyk/user"
)

const keyspaceTestOrg = "default"

// spySessionManager counts the key writes and removals of the gateway.
type spySessionManager struct {
	SessionHandler
	updated atomic.Int32
	removed atomic.Int32
}

func (s *spySessionManager) UpdateSession(keyName string, session *user.SessionState, resetTTLTo int64, hashed bool) error {
	s.updated.Add(1)
	return s.SessionHandler.UpdateSession(keyName, session, resetTTLTo, hashed)
}

func (s *spySessionManager) RemoveSession(orgID string, keyName string, hashed bool) bool {
	s.removed.Add(1)
	return s.SessionHandler.RemoveSession(orgID, keyName, hashed)
}

// keyspaceMaster is a mock MDCB serving the control plane keys.
type keyspaceMaster struct {
	mu   sync.Mutex
	keys map[string]string
	gets int
	// slowCalls is the number of next GetKey calls answered after the RPC call timeout
	slowCalls atomic.Int32
}

func (m *keyspaceMaster) set(keyName string, session *user.SessionState) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.keys[keyName] = jsonMarshalString(session)
}

func (m *keyspaceMaster) resetCount() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.gets = 0
}

func (m *keyspaceMaster) getCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.gets
}

func (m *keyspaceMaster) getKey(_ string, keyName string) (string, error) {
	if m.slowCalls.Add(-1) >= 0 {
		time.Sleep(500 * time.Millisecond)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.gets++
	if session, ok := m.keys[keyName]; ok {
		return session, nil
	}
	// what MDCB returns for a key that doesn't exist on the control plane
	return "", errors.New("Key not found")
}

type keyspaceTest struct {
	ts       *Test
	master   *keyspaceMaster
	spy      *spySessionManager
	listener RPCStorageHandler
	hashKeys bool
}

// newKeyspaceTest starts a gateway with the synchroniser and the RPC cache enabled
// and connects its RPC client to a mock MDCB. opts can change that configuration,
// e.g. withSynchroniser(false).
//
// The gateway is started in local mode and the RPC client is connected afterwards:
// the RPC client always starts in emergency mode and leaving it queues a reload,
// which blocks while StartTest is still logging in synchronously because the
// reload loop isn't running yet.
func newKeyspaceTest(t *testing.T, hashKeys bool, opts ...func(*config.Config)) *keyspaceTest {
	t.Helper()

	prevSyncLogin := rpc.UseSyncLoginRPC
	rpc.UseSyncLoginRPC = true

	master := &keyspaceMaster{keys: map[string]string{}}
	dispatcher := gorpc.NewDispatcher()
	dispatcher.AddFunc("Login", func(_, _ string) bool {
		return true
	})
	dispatcher.AddFunc("GetKey", master.getKey)
	dispatcher.AddFunc("GetKeySpaceUpdate", func(_, _ string) ([]string, error) {
		return nil, nil
	})

	rpcMock, connectionString := startRPCMock(dispatcher)

	ts := StartTest(func(globalConf *config.Config) {
		globalConf.SlaveOptions.RPCKey = "test_org"
		globalConf.SlaveOptions.APIKey = "test"
		globalConf.SlaveOptions.CallTimeout = 1
		globalConf.SlaveOptions.RPCPoolSize = 2
		globalConf.SlaveOptions.ConnectionString = connectionString
		globalConf.SlaveOptions.EnableRPCCache = true
		globalConf.SlaveOptions.SynchroniserEnabled = true
		globalConf.HashKeys = hashKeys
		for _, opt := range opts {
			opt(globalConf)
		}
	})

	spy := &spySessionManager{SessionHandler: ts.Gw.GlobalSessionManager}
	ts.Gw.GlobalSessionManager = spy

	t.Cleanup(func() {
		ts.Gw.GlobalSessionManager = spy.SessionHandler
		ts.Close()
		stopRPCMock(rpcMock)
		rpc.ResetEmergencyMode()
		rpc.UseSyncLoginRPC = prevSyncLogin
	})

	listener := RPCStorageHandler{
		KeyPrefix:        "rpc.listener.",
		SuppressRegister: true,
		HashKeys:         hashKeys,
		Gw:               ts.Gw,
	}
	require.True(t, listener.Connect())
	require.Eventually(t, func() bool {
		if rpc.IsEmergencyMode() {
			return false
		}
		_, err := rpc.FuncClientSingleton("GetKey", "keyspace-test-probe")
		return isMasterAnswer(err)
	}, 10*time.Second, 50*time.Millisecond, "mock MDCB must be reachable")
	master.resetCount()

	return &keyspaceTest{
		ts:       ts,
		master:   master,
		spy:      spy,
		listener: listener,
		hashKeys: hashKeys,
	}
}

func withSynchroniser(enabled bool) func(*config.Config) {
	return func(globalConf *config.Config) {
		globalConf.SlaveOptions.SynchroniserEnabled = enabled
	}
}

// newKey returns the keyspace event and the hash of a new key. When local is set,
// the key is stored in the data plane Redis like the synchroniser does.
func (k *keyspaceTest) newKey(t *testing.T, name string, local *user.SessionState) (event, keyHash string) {
	t.Helper()

	key := k.ts.Gw.generateToken(keyspaceTestOrg, name)
	keyHash = storage.HashKey(key, k.hashKeys)

	event = key
	if k.hashKeys {
		event = keyHash + ":hashed"
	}

	if local != nil {
		require.NoError(t, k.spy.SessionHandler.UpdateSession(keyHash, local, 0, k.hashKeys))
	}

	return event, keyHash
}

func (k *keyspaceTest) localSession(t *testing.T, keyHash string) (*user.SessionState, bool) {
	t.Helper()

	store := k.ts.Gw.GlobalSessionManager.Store()
	raw, err := store.GetRawKey(store.GetKeyPrefix() + keyHash)
	if err != nil {
		return nil, false
	}

	session := &user.SessionState{}
	require.NoError(t, json.Unmarshal([]byte(raw), session))

	return session, true
}

func (k *keyspaceTest) process(events ...string) {
	k.listener.ProcessKeySpaceChanges(events, keyspaceTestOrg)
}

func keyspaceSession(tags ...string) *user.SessionState {
	session := CreateStandardSession()
	session.OrgID = keyspaceTestOrg
	session.Tags = tags
	// CreateStandardSession uses the current time, fixed values keep sessions comparable
	session.LastCheck = 1700000000
	session.QuotaRenews = 1700000020
	return session
}

func forEachHashKeys(t *testing.T, fn func(t *testing.T, hashKeys bool)) {
	t.Helper()

	for _, hashKeys := range []bool{true, false} {
		t.Run(fmt.Sprintf("hash_keys=%v", hashKeys), func(t *testing.T) {
			fn(t, hashKeys)
		})
	}
}

// TT-15569: a resynchronisation must not rewrite keys that didn't change.
func TestProcessKeySpaceChanges_UnchangedKeyIsNotRewritten(t *testing.T) {
	forEachHashKeys(t, func(t *testing.T, hashKeys bool) {
		k := newKeyspaceTest(t, hashKeys)

		local := keyspaceSession("a")
		local.LastUpdated = "1"
		event, keyHash := k.newKey(t, "unchanged", local)

		remote := keyspaceSession("a")
		remote.LastUpdated = "2" // ignored in the comparison
		k.master.set("apikey-"+keyHash, remote)

		k.process(event)

		assert.Zero(t, k.spy.removed.Load(), "key must not be removed")
		assert.Zero(t, k.spy.updated.Load(), "unchanged key must not be written")
		assert.Equal(t, 1, k.master.getCount())

		session, found := k.localSession(t, keyHash)
		require.True(t, found)
		assert.Equal(t, "1", session.LastUpdated, "stored key must be untouched")
	})
}

// TT-15569: a changed key is overwritten, never removed first, so it's never missing.
func TestProcessKeySpaceChanges_ChangedKeyIsUpdatedInPlace(t *testing.T) {
	forEachHashKeys(t, func(t *testing.T, hashKeys bool) {
		k := newKeyspaceTest(t, hashKeys)

		event, keyHash := k.newKey(t, "changed", keyspaceSession("old"))
		k.master.set("apikey-"+keyHash, keyspaceSession("new"))

		k.process(event)

		assert.Zero(t, k.spy.removed.Load(), "key must not be removed")
		assert.Equal(t, int32(1), k.spy.updated.Load())

		session, found := k.localSession(t, keyHash)
		require.True(t, found)
		assert.Equal(t, []string{"new"}, session.Tags)
	})
}

func TestProcessKeySpaceChanges_KeyRemovedOnControlPlaneIsDeleted(t *testing.T) {
	forEachHashKeys(t, func(t *testing.T, hashKeys bool) {
		k := newKeyspaceTest(t, hashKeys)

		event, keyHash := k.newKey(t, "removed", keyspaceSession("a"))

		k.process(event)

		assert.NotZero(t, k.spy.removed.Load())
		_, found := k.localSession(t, keyHash)
		assert.False(t, found, "key removed on the control plane must be removed locally")
	})
}

func TestProcessKeySpaceChanges_NewKeyIsCreated(t *testing.T) {
	forEachHashKeys(t, func(t *testing.T, hashKeys bool) {
		k := newKeyspaceTest(t, hashKeys)

		event, keyHash := k.newKey(t, "new", nil)
		k.master.set("apikey-"+keyHash, keyspaceSession("a"))

		k.process(event)

		assert.Zero(t, k.spy.removed.Load())
		session, found := k.localSession(t, keyHash)
		require.True(t, found, "key must be pulled from the control plane")
		assert.Equal(t, []string{"a"}, session.Tags)
	})
}

// A value cached by the RPC layer may predate the change being processed and must
// not be written over a key stored locally. Keys that aren't stored locally go
// through the delete-and-recreate path, whose use of the RPC cache is unchanged.
func TestProcessKeySpaceChanges_StaleRPCCacheIsNotUsed(t *testing.T) {
	forEachHashKeys(t, func(t *testing.T, hashKeys bool) {
		k := newKeyspaceTest(t, hashKeys)

		event, keyHash := k.newKey(t, "cached", keyspaceSession("old"))

		k.ts.Gw.RPCGlobalCache.Set("apikey-"+keyHash, jsonMarshalString(keyspaceSession("stale")), -1)
		t.Cleanup(func() { k.ts.Gw.RPCGlobalCache.Delete("apikey-" + keyHash) })
		k.master.set("apikey-"+keyHash, keyspaceSession("new"))

		k.process(event)

		session, found := k.localSession(t, keyHash)
		require.True(t, found)
		assert.Equal(t, []string{"new"}, session.Tags)
	})
}

// TT-12417: when MDCB can't be reached the key is handled as before (removed, as it
// may have been removed on the control plane) and a group resync is requested, which
// restores the keys still on the control plane.
func TestProcessKeySpaceChanges_MasterUnavailableRequestsResync(t *testing.T) {
	forEachHashKeys(t, func(t *testing.T, hashKeys bool) {
		k := newKeyspaceTest(t, hashKeys)

		forcer := rpc.NewSyncForcer(k.ts.Gw.StorageConnectionHandler, k.listener.buildNodeInfo)
		forcer.SetFirstConnection(false)
		t.Cleanup(func() { forcer.SetFirstConnection(false) })
		// the gateway logged in to its group before: requests made before the first
		// group login are ignored
		forcer.GroupLoginCallback("test", "keyspace-test-group")

		event, keyHash := k.newKey(t, "unavailable", keyspaceSession("a"))
		k.master.set("apikey-"+keyHash, keyspaceSession("a"))

		rpc.SetEmergencyMode(t, true)
		t.Cleanup(func() { rpc.SetEmergencyMode(t, false) })

		k.process(event)

		_, found := k.localSession(t, keyHash)
		assert.False(t, found, "key that can't be checked is removed as before")
		assert.True(t, forcer.IsResyncRequested(), "a group resync must be requested")
	})
}

// slowMaster makes the mock MDCB answer the next calls GetKey calls after the RPC
// call timeout.
func (k *keyspaceTest) slowMaster(t *testing.T, calls int32) {
	t.Helper()

	prevTimeout := rpc.GlobalRPCCallTimeout
	rpc.GlobalRPCCallTimeout = 100 * time.Millisecond
	k.master.slowCalls.Store(calls)
	t.Cleanup(func() {
		k.master.slowCalls.Store(0)
		rpc.GlobalRPCCallTimeout = prevTimeout
	})
}

// A busy MDCB (timeout) must neither remove the key nor request a group resync,
// which would make MDCB busier (possibly in a loop). The key is checked again with
// the next keyspace check.
func TestProcessKeySpaceChanges_TimeoutKeepsKeyAndRetries(t *testing.T) {
	forEachHashKeys(t, func(t *testing.T, hashKeys bool) {
		k := newKeyspaceTest(t, hashKeys)

		forcer := rpc.NewSyncForcer(k.ts.Gw.StorageConnectionHandler, k.listener.buildNodeInfo)
		forcer.SetFirstConnection(false)
		t.Cleanup(func() { forcer.SetFirstConnection(false) })

		event, keyHash := k.newKey(t, "timeout", keyspaceSession("old"))
		k.master.set("apikey-"+keyHash, keyspaceSession("new"))

		k.slowMaster(t, 1)
		k.process(event)

		assert.Zero(t, k.spy.removed.Load(), "key must be kept when MDCB times out")
		assert.Zero(t, k.spy.updated.Load())
		session, found := k.localSession(t, keyHash)
		require.True(t, found)
		assert.Equal(t, []string{"old"}, session.Tags)
		assert.False(t, forcer.IsResyncRequested(), "a timeout must not request a group resync")

		// MDCB recovers: the next keyspace check retries the key
		k.listener.CheckForKeyspaceChanges(keyspaceTestOrg)

		assert.Eventually(t, func() bool {
			session, found := k.localSession(t, keyHash)
			return found && len(session.Tags) == 1 && session.Tags[0] == "new"
		}, 5*time.Second, 50*time.Millisecond, "timed out key must be updated by the retry")
		assert.Zero(t, k.spy.removed.Load())
	})
}

// Timed out keys are retried a bounded number of times, then handled as before.
func TestProcessKeySpaceChanges_TimeoutRetriesAreBounded(t *testing.T) {
	k := newKeyspaceTest(t, true)

	forcer := rpc.NewSyncForcer(k.ts.Gw.StorageConnectionHandler, k.listener.buildNodeInfo)
	forcer.SetFirstConnection(false)
	t.Cleanup(func() { forcer.SetFirstConnection(false) })

	event, keyHash := k.newKey(t, "timeout-bounded", keyspaceSession("old"))
	k.master.set("apikey-"+keyHash, keyspaceSession("new"))
	// every in-place check times out; the delete-and-recreate path after the last
	// retry gets an answer
	k.slowMaster(t, maxKeyRetries+1)

	for i := 0; i < maxKeyRetries; i++ {
		k.process(event)
		session, found := k.localSession(t, keyHash)
		require.True(t, found, "key must be kept while it is retried (attempt %d)", i+1)
		assert.Equal(t, []string{"old"}, session.Tags)
	}
	assert.Zero(t, k.spy.removed.Load(), "no removal while retrying")

	k.process(event)

	assert.NotZero(t, k.spy.removed.Load(), "after the last retry the key goes through the delete-and-recreate path")
	session, found := k.localSession(t, keyHash)
	require.True(t, found)
	assert.Equal(t, []string{"new"}, session.Tags)
	assert.Empty(t, k.ts.Gw.keyspaceRetries.take(), "nothing left to retry")
	assert.False(t, forcer.IsResyncRequested(), "timeouts never request a group resync")
}

// TT-15569: a forced resynchronisation of keys that didn't change causes no writes,
// no removals and no cache flush notification.
func TestProcessKeySpaceChanges_ResyncOfSyncedGroupWritesNothing(t *testing.T) {
	forEachHashKeys(t, func(t *testing.T, hashKeys bool) {
		k := newKeyspaceTest(t, hashKeys)

		events := make([]string, 0, 20)
		for i := 0; i < 20; i++ {
			event, keyHash := k.newKey(t, fmt.Sprintf("resync-%d", i), keyspaceSession("a"))
			k.master.set("apikey-"+keyHash, keyspaceSession("a"))
			events = append(events, event)
		}

		k.process(events...)

		assert.Zero(t, k.spy.removed.Load(), "no key may be removed")
		assert.Zero(t, k.spy.updated.Load(), "no key may be written")
		assert.Equal(t, len(events), k.master.getCount(), "each key is checked once")
	})
}

// The RPC cache entry of a key is dropped only once MDCB has answered for it. When
// MDCB can't be reached or times out, the key goes through the delete-and-recreate
// path, which must still be able to restore it from the RPC cache as before.
//
// fetchKeyFromMaster is called directly: storing a key publishes a cache flush
// notification that the gateway handles asynchronously, which would race with the
// cache entry set by the test.
func TestFetchKeyFromMaster_RPCCache(t *testing.T) {
	const cached = "cached-session"

	setup := func(t *testing.T, name string) (*keyspaceTest, string) {
		t.Helper()
		k := newKeyspaceTest(t, true)
		keyName := "apikey-" + name
		k.ts.Gw.RPCGlobalCache.Set(keyName, cached, -1)
		t.Cleanup(func() { k.ts.Gw.RPCGlobalCache.Delete(keyName) })
		return k, keyName
	}

	cachedValue := func(k *keyspaceTest, keyName string) any {
		value, _ := k.ts.Gw.RPCGlobalCache.Get(keyName)
		return value
	}

	t.Run("emergency mode keeps the cache", func(t *testing.T) {
		k, keyName := setup(t, "emergency")
		rpc.SetEmergencyMode(t, true)
		t.Cleanup(func() { rpc.SetEmergencyMode(t, false) })

		_, state := k.listener.fetchKeyFromMaster(keyName)

		assert.Equal(t, masterKeyUnavailable, state)
		assert.Equal(t, cached, cachedValue(k, keyName))
	})

	t.Run("timeout keeps the cache", func(t *testing.T) {
		k, keyName := setup(t, "timeout")
		k.master.set(keyName, keyspaceSession("new"))
		k.slowMaster(t, 1)

		_, state := k.listener.fetchKeyFromMaster(keyName)

		assert.Equal(t, masterKeyTimeout, state)
		assert.Equal(t, cached, cachedValue(k, keyName))
	})

	t.Run("found drops the cache", func(t *testing.T) {
		k, keyName := setup(t, "found")
		k.master.set(keyName, keyspaceSession("new"))

		_, state := k.listener.fetchKeyFromMaster(keyName)

		assert.Equal(t, masterKeyFound, state)
		assert.Nil(t, cachedValue(k, keyName))
	})

	t.Run("not found drops the cache", func(t *testing.T) {
		k, keyName := setup(t, "not-found")

		_, state := k.listener.fetchKeyFromMaster(keyName)

		assert.Equal(t, masterKeyNotFound, state)
		assert.Nil(t, cachedValue(k, keyName))
	})
}

// Without the synchroniser a key that isn't stored locally is not pulled from the
// control plane, as before.
func TestProcessKeySpaceChanges_SynchroniserDisabled_AbsentKeyIsNotPulled(t *testing.T) {
	forEachHashKeys(t, func(t *testing.T, hashKeys bool) {
		k := newKeyspaceTest(t, hashKeys, withSynchroniser(false))

		event, keyHash := k.newKey(t, "absent", nil)
		k.master.set("apikey-"+keyHash, keyspaceSession("a"))

		k.process(event)

		_, found := k.localSession(t, keyHash)
		assert.False(t, found, "key must not be pulled without the synchroniser")
		assert.Zero(t, k.master.getCount(), "MDCB must not be asked for the key")
		assert.Zero(t, k.spy.updated.Load())
	})
}

// Without the synchroniser a key stored locally is still refreshed, now in place.
func TestProcessKeySpaceChanges_SynchroniserDisabled_ChangedKeyIsUpdatedInPlace(t *testing.T) {
	forEachHashKeys(t, func(t *testing.T, hashKeys bool) {
		k := newKeyspaceTest(t, hashKeys, withSynchroniser(false))

		event, keyHash := k.newKey(t, "changed", keyspaceSession("old"))
		k.master.set("apikey-"+keyHash, keyspaceSession("new"))

		k.process(event)

		assert.Zero(t, k.spy.removed.Load(), "key must not be removed")
		assert.Equal(t, int32(1), k.spy.updated.Load())

		session, found := k.localSession(t, keyHash)
		require.True(t, found)
		assert.Equal(t, []string{"new"}, session.Tags)
	})
}

// A quota reset keeps going through the delete-and-recreate path, even when the key
// didn't change: the session is removed and the quota counter cleared.
func TestProcessKeySpaceChanges_ResetQuotaUsesDeleteAndRecreate(t *testing.T) {
	forEachHashKeys(t, func(t *testing.T, hashKeys bool) {
		k := newKeyspaceTest(t, hashKeys)

		event, keyHash := k.newKey(t, "reset-quota", keyspaceSession("a"))
		k.master.set("apikey-"+keyHash, keyspaceSession("a"))

		store := k.spy.Store()
		quotaKey := QuotaKeyPrefix + keyHash
		require.NoError(t, store.SetRawKey(quotaKey, "3", 0))
		t.Cleanup(func() { store.DeleteRawKey(quotaKey) })

		resetEvent := strings.Split(event, ":")[0] + ":" + ResetQuota
		k.process(resetEvent, event)

		assert.NotZero(t, k.spy.removed.Load(), "quota reset must remove the session")
		_, err := store.GetRawKey(quotaKey)
		assert.Error(t, err, "quota counter must be cleared")

		session, found := k.localSession(t, keyHash)
		require.True(t, found, "key must be recreated from the control plane")
		assert.Equal(t, []string{"a"}, session.Tags)
	})
}

// keyspaceNotifications receives the KeySpaceUpdateNotification payloads published
// on the gateway notification channel.
type keyspaceNotifications struct {
	received chan string
	// failed receives the error that stopped the subscription
	failed chan error
}

func (k *keyspaceTest) captureNotifications(t *testing.T) *keyspaceNotifications {
	t.Helper()

	c := &keyspaceNotifications{received: make(chan string, 100), failed: make(chan error, 1)}

	store := storage.RedisCluster{ConnectionHandler: k.ts.Gw.StorageConnectionHandler}
	store.Connect()

	ctx, cancel := context.WithCancel(k.ts.Gw.ctx)
	subscribed := make(chan struct{})
	done := make(chan struct{})
	var once sync.Once

	go func() {
		defer close(done)
		err := store.StartPubSubHandler(ctx, RedisPubSubChannel, func(v interface{}) {
			msg, ok := v.(temporalmodel.Message)
			if !ok {
				return
			}

			switch msg.Type() {
			case temporalmodel.MessageTypeSubscription:
				once.Do(func() { close(subscribed) })
			case temporalmodel.MessageTypeMessage:
				payload, err := msg.Payload()
				if err != nil {
					return
				}
				n := Notification{}
				if json.Unmarshal([]byte(payload), &n) != nil || n.Command != KeySpaceUpdateNotification {
					return
				}
				c.received <- n.Payload
			}
		})
		// the subscription ends with an error when the test cancels it; any other
		// error is reported to the test
		if err != nil && ctx.Err() == nil {
			c.failed <- err
		}
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	select {
	case <-subscribed:
	case err := <-c.failed:
		t.Fatalf("couldn't subscribe to the notification channel: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("couldn't subscribe to the notification channel")
	}

	return c
}

// published returns the payloads published so far. It publishes a marker and waits
// for it, so a notification that wasn't sent isn't mistaken for a late one.
func (c *keyspaceNotifications) published(t *testing.T, gw *Gateway) []string {
	t.Helper()

	marker := fmt.Sprintf("keyspace-test-marker-%d", time.Now().UnixNano())
	gw.MainNotifier.Notify(Notification{Command: KeySpaceUpdateNotification, Payload: marker, Gw: gw})

	var payloads []string
	timeout := time.After(5 * time.Second)
	for {
		select {
		case payload := <-c.received:
			if payload == marker {
				return payloads
			}
			payloads = append(payloads, payload)
		case err := <-c.failed:
			t.Fatalf("notification subscription stopped: %v", err)
			return nil
		case <-timeout:
			t.Fatal("marker notification not received")
			return nil
		}
	}
}

// notifiedKeys returns the keys named by the notification payloads, without the
// event suffix (e.g. ":hashed").
func notifiedKeys(payloads []string) []string {
	var keys []string
	for _, payload := range payloads {
		for _, event := range strings.Split(payload, ",") {
			keys = append(keys, strings.Split(event, ":")[0])
		}
	}
	return keys
}

// TT-15569: other gateways are told to flush only the keys that changed, not the
// unchanged ones nor the ones kept for a retry.
//
// Notifications are captured after the keys are stored, since storing a key also
// publishes a notification for it. A key written or removed while processing the
// batch is notified on its own too (DefaultSessionManager.clearCacheForKey), as before.
func TestProcessKeySpaceChanges_NotificationPayload(t *testing.T) {
	forEachHashKeys(t, func(t *testing.T, hashKeys bool) {
		t.Run("unchanged batch", func(t *testing.T) {
			k := newKeyspaceTest(t, hashKeys)

			events := make([]string, 0, 3)
			for i := 0; i < 3; i++ {
				event, keyHash := k.newKey(t, fmt.Sprintf("unchanged-%d", i), keyspaceSession("a"))
				k.master.set("apikey-"+keyHash, keyspaceSession("a"))
				events = append(events, event)
			}

			notifications := k.captureNotifications(t)
			k.process(events...)

			assert.Empty(t, notifications.published(t, k.ts.Gw))
		})

		t.Run("timed out key waiting for retry", func(t *testing.T) {
			k := newKeyspaceTest(t, hashKeys)

			event, keyHash := k.newKey(t, "timeout", keyspaceSession("old"))
			k.master.set("apikey-"+keyHash, keyspaceSession("new"))

			notifications := k.captureNotifications(t)
			k.slowMaster(t, 1)
			k.process(event)

			assert.Empty(t, notifications.published(t, k.ts.Gw))
		})

		t.Run("mixed batch", func(t *testing.T) {
			k := newKeyspaceTest(t, hashKeys)

			// processed first, so it gets the slow answer
			timedOut, timedOutHash := k.newKey(t, "mixed-timeout", keyspaceSession("old"))
			k.master.set("apikey-"+timedOutHash, keyspaceSession("new"))

			unchanged, unchangedHash := k.newKey(t, "mixed-unchanged", keyspaceSession("a"))
			k.master.set("apikey-"+unchangedHash, keyspaceSession("a"))

			changed, changedHash := k.newKey(t, "mixed-changed", keyspaceSession("old"))
			k.master.set("apikey-"+changedHash, keyspaceSession("new"))

			removed, _ := k.newKey(t, "mixed-removed", keyspaceSession("a"))

			notifications := k.captureNotifications(t)
			k.slowMaster(t, 1)
			k.process(timedOut, unchanged, changed, removed)

			payloads := notifications.published(t, k.ts.Gw)
			assert.Contains(t, payloads, changed+","+removed, "the batch notification names only the changed keys")
			keys := notifiedKeys(payloads)
			assert.NotContains(t, keys, unchangedHash, "unchanged key must not be notified")
			assert.NotContains(t, keys, timedOutHash, "key waiting for a retry must not be notified")
		})
	})
}

func TestKeyspaceNotificationPayload(t *testing.T) {
	keys := []string{"a:hashed", "b", "cert1:CertificateAdded", "c:hashed"}

	assert.Equal(t, "a:hashed,b,cert1:CertificateAdded,c:hashed", keyspaceNotificationPayload(keys, nil))
	assert.Equal(t, "b,cert1:CertificateAdded", keyspaceNotificationPayload(keys, map[string]bool{"a:hashed": true, "c:hashed": true}))
	assert.Equal(t, "", keyspaceNotificationPayload([]string{"a:hashed"}, map[string]bool{"a:hashed": true}))
}

func TestSessionsEqual(t *testing.T) {
	remote := keyspaceSession("a")
	remote.LastUpdated = "2"

	local := keyspaceSession("a")
	local.LastUpdated = "1"
	assert.True(t, sessionsEqual(jsonMarshalString(local), remote), "LastUpdated must be ignored")

	local.Tags = []string{"b"}
	assert.False(t, sessionsEqual(jsonMarshalString(local), remote))

	assert.False(t, sessionsEqual("not json", remote))
}

// wrappedError wraps an error without calling its Error method (a gorpc.ClientError
// built in a test has no message).
type wrappedError struct{ err error }

func (e wrappedError) Error() string { return "wrapped" }
func (e wrappedError) Unwrap() error { return e.err }

func TestIsMasterAnswer(t *testing.T) {
	assert.True(t, isMasterAnswer(&gorpc.ClientError{Server: true}))
	assert.True(t, isMasterAnswer(wrappedError{&gorpc.ClientError{Server: true}}))
	assert.False(t, isMasterAnswer(&gorpc.ClientError{Timeout: true}))
	assert.False(t, isMasterAnswer(&gorpc.ClientError{Connection: true}))
	assert.False(t, isMasterAnswer(rpc.ErrRPCIsDown))
	assert.False(t, isMasterAnswer(nil))
}
