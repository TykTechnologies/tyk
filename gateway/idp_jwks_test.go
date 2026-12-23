package gateway

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v4"
	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/test"
	"github.com/TykTechnologies/tyk/user"
)

const (
	jwksTestOrg    = "org-1"
	jwksTestIssuer = "https://issuer.example"
)

func loadedAPI(apiID string) *APISpec {
	return &APISpec{APIDefinition: &apidef.APIDefinition{APIID: apiID, OrgID: jwksTestOrg}}
}

func loadedAPIs(apiIDs ...string) map[string]*APISpec {
	apis := make(map[string]*APISpec, len(apiIDs))
	for _, id := range apiIDs {
		apis[id] = loadedAPI(id)
	}
	return apis
}

var testJWKSKey = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
})

func testJWKSBody(t *testing.T, kids ...string) []byte {
	t.Helper()
	set := jose.JSONWebKeySet{}
	for _, kid := range kids {
		set.Keys = append(set.Keys, jose.JSONWebKey{Key: &testJWKSKey().PublicKey, KeyID: kid, Algorithm: "RS256", Use: "sig"})
	}
	body, err := json.Marshal(set)
	require.NoError(t, err)
	return body
}

// jwksTestServer counts fetches and answers with the body and status set when
// the request arrived. While blocked, each request waits for unblock.
type jwksTestServer struct {
	*httptest.Server
	t       *testing.T
	fetches atomic.Int32
	status  atomic.Int32
	body    atomic.Pointer[[]byte]
	started chan struct{}

	mu      sync.Mutex
	release chan struct{}
}

func (s *jwksTestServer) setBody(body []byte) { s.body.Store(&body) }

func (s *jwksTestServer) block() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.release == nil {
		s.release = make(chan struct{})
	}
}

func (s *jwksTestServer) unblock() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.release != nil {
		close(s.release)
		s.release = nil
	}
}

func (s *jwksTestServer) serve(w http.ResponseWriter, r *http.Request) {
	s.fetches.Add(1)
	body, code := *s.body.Load(), s.status.Load()
	s.mu.Lock()
	release := s.release
	s.mu.Unlock()

	select {
	case s.started <- struct{}{}:
	default:
	}
	if release != nil {
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
	}
	if code != 0 {
		w.WriteHeader(int(code))
		return
	}
	if _, err := w.Write(body); err != nil {
		s.t.Errorf("mock write failed: %v", err)
	}
}

func newJWKSTestServer(t *testing.T, body []byte) *jwksTestServer {
	t.Helper()
	s := &jwksTestServer{t: t, started: make(chan struct{}, 64)}
	s.setBody(body)
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.Close)
	t.Cleanup(s.unblock)
	return s
}

// jwksTestClock is the registry's clock in tests; it only moves when told to.
type jwksTestClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *jwksTestClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *jwksTestClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// newTestJWKSRegistry is a registry on a bare gateway with the given APIs
// loaded in jwksTestOrg, running on a clock the test moves.
func newTestJWKSRegistry(apiIDs ...string) (*IdPRegistry, *jwksTestClock) {
	gw := &Gateway{apisByID: loadedAPIs(apiIDs...)}
	gw.SetConfig(config.Config{})
	r := newIdPRegistry(gw)
	gw.idpRegistry = r
	clock := &jwksTestClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	r.jwks.now = clock.Now
	return r, clock
}

func newTestJWKSEntry(url string, ttl time.Duration) (*jwksEntry, *jwksTestClock) {
	r, clock := newTestJWKSRegistry()
	return newJWKSEntry(r.jwks, url, ttl), clock
}

func testJWKSRecord(id, url, timeout string, apiIDs ...string) IdP {
	mappings := make(map[string]ScopeMapping, len(apiIDs))
	for _, apiID := range apiIDs {
		mappings[apiID] = ScopeMapping{}
	}
	return IdP{ID: id, OrgID: jwksTestOrg, Issuer: jwksTestIssuer, JWKSURI: url, JWKSCacheTimeout: timeout, APIMappings: mappings}
}

// seededJWKSEntry is an entry whose key set is cached, so resolving one of kids
// never fetches.
func seededJWKSEntry(url string, kids ...string) *jwksEntry {
	e, _ := newTestJWKSEntry(url, time.Hour)
	seedJWKS(e, kids...)
	return e
}

func seedJWKS(e *jwksEntry, kids ...string) {
	keys := make(map[string]any, len(kids))
	for _, kid := range kids {
		keys[kid] = []byte("secret")
	}
	now := e.f.now()
	e.cached.Store(&cachedJWKS{keys: keys, refreshAt: now.Add(e.ttl - jwksRefreshAhead(e.ttl)), expires: now.Add(e.ttl)})
}

func jwksIsCached(e *jwksEntry) bool { return e.cached.Load() != nil }

// waitJWKSIdle waits for the entry's fetch in flight, such as a background
// refresh, to finish.
func waitJWKSIdle(t *testing.T, e *jwksEntry) {
	t.Helper()
	require.Eventually(t, func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		return e.inflight == nil
	}, 5*time.Second, time.Millisecond)
}

func waitJWKSFetchStarted(t *testing.T, srv *jwksTestServer) {
	t.Helper()
	select {
	case <-srv.started:
	case <-time.After(5 * time.Second):
		t.Fatal("no JWKS fetch started")
	}
}

func TestIdPJWKSTTL(t *testing.T) {
	const gwDefault = 240 * time.Second
	for _, tc := range []struct {
		value     string
		gwDefault time.Duration
		ttl       time.Duration
		err       bool
	}{
		{"", gwDefault, gwDefault, false},
		{"2m30s", gwDefault, 150 * time.Second, false},
		{"10s", gwDefault, 10 * time.Second, false},
		{"5s", gwDefault, jwksMinTTL, false},
		{"500ms", gwDefault, jwksMinTTL, false},
		{"abc", gwDefault, gwDefault, true},
		{"150", gwDefault, gwDefault, true},
		{"-5s", gwDefault, gwDefault, true},
		{"0s", gwDefault, gwDefault, true},
		// Only the record's value is floored, never the gateway default.
		{"", 5 * time.Second, 5 * time.Second, false},
		{"abc", 5 * time.Second, 5 * time.Second, true},
	} {
		t.Run(tc.value+"/"+tc.gwDefault.String(), func(t *testing.T) {
			ttl, err := IdP{JWKSCacheTimeout: tc.value}.jwksTTL(tc.gwDefault)
			assert.Equal(t, tc.ttl, ttl)
			assert.Equal(t, tc.err, err != nil)
		})
	}

	assert.Equal(t, 240*time.Second, jwksDefaultTTL(config.Config{}))
	assert.Equal(t, 5*time.Second, jwksDefaultTTL(config.Config{JWKS: config.JWKSConfig{Cache: config.JWKSCacheConfig{Timeout: 5}}}))

	assert.Equal(t, 2*time.Second, jwksRefreshAhead(10*time.Second))
	assert.Equal(t, 30*time.Second, jwksRefreshAhead(150*time.Second))
	assert.Equal(t, 30*time.Second, jwksRefreshAhead(time.Hour))
}

func TestIdP_JWKSCacheTimeoutOnTheWire(t *testing.T) {
	idps, err := unmarshalIdPs([]byte(`[{"client_idp_id":"a","jwks_cache_timeout":"2m30s"},{"client_idp_id":"b"}]`))
	require.NoError(t, err)
	require.Len(t, idps, 2)
	assert.Equal(t, "2m30s", idps[0].JWKSCacheTimeout)
	assert.Empty(t, idps[1].JWKSCacheTimeout)
}

func TestIdPRegistry_JWKSEntriesAcrossRebuilds(t *testing.T) {
	r, _ := newTestJWKSRegistry("api-a", "api-b")
	rec := testJWKSRecord("idp-1", "https://i1/jwks", "1m", "api-a", "api-b")
	entryOf := func(apiID string) *jwksEntry { return r.BindingsForAPI(apiID)[0].jwks }

	r.rebuild([]IdP{rec})
	first := entryOf("api-a")
	require.NotNil(t, first)
	assert.Same(t, first, entryOf("api-b"), "one entry per record")
	assert.Equal(t, time.Minute, first.ttl)

	r.rebuild([]IdP{rec})
	assert.Same(t, first, entryOf("api-a"), "a registry refresh keeps the entry of an unchanged record")

	r.gw.apisMu.Lock()
	r.gw.apisByID = loadedAPIs("api-a", "api-b", "api-c")
	r.gw.apisMu.Unlock()
	rec.APIMappings["api-c"] = ScopeMapping{}
	rec.Name, rec.ScopeClaimName = "renamed", "scp"
	r.rebuild([]IdP{rec})
	assert.Same(t, first, entryOf("api-a"), "an API reload and other edits keep the entry")
	assert.Same(t, first, entryOf("api-c"))

	rec.JWKSCacheTimeout = "2m"
	r.rebuild([]IdP{rec})
	second := entryOf("api-a")
	assert.NotSame(t, first, second, "a changed timeout replaces the entry")
	assert.Equal(t, 2*time.Minute, second.ttl)

	rec.JWKSURI = "https://i1/other"
	r.rebuild([]IdP{rec})
	third := entryOf("api-a")
	assert.NotSame(t, second, third, "a changed JWKS URI replaces the entry")

	t.Run("gateway default", func(t *testing.T) {
		rec := rec
		rec.JWKSCacheTimeout = ""
		r.rebuild([]IdP{rec})
		byDefault := entryOf("api-a")
		assert.Equal(t, 240*time.Second, byDefault.ttl)

		conf := r.gw.GetConfig()
		conf.JWKS.Cache.Timeout = 5
		r.gw.SetConfig(conf)
		r.rebuild([]IdP{rec})
		assert.NotSame(t, byDefault, entryOf("api-a"), "a changed effective TTL replaces the entry")
		assert.Equal(t, 5*time.Second, entryOf("api-a").ttl, "the gateway default is not floored")

		rec.JWKSCacheTimeout = "1s"
		r.rebuild([]IdP{rec})
		assert.Equal(t, jwksMinTTL, entryOf("api-a").ttl, "the record's value is floored")

		rec.JWKSCacheTimeout = "soon"
		r.rebuild([]IdP{rec})
		assert.Equal(t, 5*time.Second, entryOf("api-a").ttl, "an invalid value falls back to the gateway default")
	})

	rec.JWKSURI = "file:///etc/passwd"
	r.rebuild([]IdP{rec})
	assert.Nil(t, entryOf("api-a"), "a non-HTTP jwks_uri gets no entry")
	assert.Empty(t, r.jwksByIdP)

	rec.JWKSURI = "https://i1/jwks"
	unbound := testJWKSRecord("idp-unbound", "https://i2/jwks", "", "api-not-loaded")
	r.rebuild([]IdP{rec, unbound})
	assert.Len(t, r.jwksByIdP, 1, "a record bound to no loaded API holds no entry")

	r.rebuild(nil)
	assert.Empty(t, r.jwksByIdP, "entries of removed records are dropped")
	assert.False(t, r.bound.Load())
}

// A duplicate of an id within one Organisation is ignored, so it can neither
// replace the first record's entry nor get one of its own.
func TestIdPRegistry_DuplicateRecordHasNoJWKSEntry(t *testing.T) {
	r, _ := newTestJWKSRegistry("api-a", "api-b")
	r.rebuild([]IdP{
		testJWKSRecord("idp-1", "https://first/jwks", "", "api-a"),
		testJWKSRecord("idp-1", "https://second/jwks", "", "api-b"),
	})
	require.Len(t, r.jwksByIdP, 1)
	assert.Equal(t, "https://first/jwks", r.BindingsForAPI("api-a")[0].jwks.url)
	assert.Empty(t, r.BindingsForAPI("api-b"))
}

func TestJWKSEntry_TwoAPIsShareOneFetch(t *testing.T) {
	srv := newJWKSTestServer(t, testJWKSBody(t, "kid-1"))
	r, _ := newTestJWKSRegistry("api-a", "api-b")
	r.rebuild([]IdP{testJWKSRecord("idp-1", srv.URL, "", "api-a", "api-b")})

	for _, apiID := range []string{"api-a", "api-b", "api-a"} {
		assert.NotNil(t, r.BindingsForAPI(apiID)[0].jwks.key(context.Background(), "kid-1"))
	}
	assert.Equal(t, int32(1), srv.fetches.Load())
}

func TestJWKSEntry_ConcurrentColdRequestsShareOneFetch(t *testing.T) {
	srv := newJWKSTestServer(t, testJWKSBody(t, "kid-1"))
	srv.block()
	e, _ := newTestJWKSEntry(srv.URL, time.Minute)

	const waiters = 8
	got := make(chan any, waiters)
	for i := 0; i < waiters; i++ {
		go func() { got <- e.key(context.Background(), "kid-1") }()
	}
	waitJWKSFetchStarted(t, srv)
	srv.unblock()
	for i := 0; i < waiters; i++ {
		assert.NotNil(t, <-got)
	}
	assert.Equal(t, int32(1), srv.fetches.Load())
}

func TestJWKSEntry_ExpiresAfterTTL(t *testing.T) {
	srv := newJWKSTestServer(t, testJWKSBody(t, "kid-1"))
	e, clock := newTestJWKSEntry(srv.URL, time.Minute)
	ctx := context.Background()

	require.NotNil(t, e.key(ctx, "kid-1"))
	clock.advance(time.Minute - jwksRefreshAhead(time.Minute) - time.Second)
	require.NotNil(t, e.key(ctx, "kid-1"))
	assert.Equal(t, int32(1), srv.fetches.Load())

	// Nothing refreshed it meanwhile: no request came in the refresh window.
	clock.advance(jwksRefreshAhead(time.Minute) + time.Second)
	assert.Nil(t, e.cachedKey("kid-1"), "an expired set is not served")
	srv.setBody(testJWKSBody(t, "kid-2"))
	assert.Nil(t, e.key(ctx, "kid-1"))
	assert.NotNil(t, e.key(ctx, "kid-2"))
	assert.Equal(t, int32(2), srv.fetches.Load())
}

// A record edited while a fetch is in flight must not be served the key set
// that fetch returns: the edit replaces the entry, and the late result lands on
// the orphaned one.
func TestJWKSEntry_EditDuringFetchIsNotServed(t *testing.T) {
	srv := newJWKSTestServer(t, testJWKSBody(t, "kid-1"))
	srv.block()
	r, _ := newTestJWKSRegistry("api-a")
	rec := testJWKSRecord("idp-1", srv.URL, "10m", "api-a")
	r.rebuild([]IdP{rec})
	old := r.BindingsForAPI("api-a")[0].jwks

	done := make(chan struct{})
	go func() {
		defer close(done)
		old.key(context.Background(), "kid-1")
	}()
	waitJWKSFetchStarted(t, srv)

	rec.JWKSCacheTimeout = "10s"
	r.rebuild([]IdP{rec})
	srv.unblock()
	<-done

	current := r.BindingsForAPI("api-a")[0].jwks
	require.NotSame(t, old, current)
	assert.False(t, jwksIsCached(current), "the new entry must not hold the in-flight result")
}

// After a flush a request must not join the fetch that was already in flight:
// its keys were read before the flush.
func TestJWKSEntry_FlushDuringFetch(t *testing.T) {
	srv := newJWKSTestServer(t, testJWKSBody(t, "kid-old"))
	srv.block()
	e, _ := newTestJWKSEntry(srv.URL, time.Minute)
	ctx := context.Background()

	before := make(chan any, 1)
	go func() { before <- e.key(ctx, "kid-old") }()
	waitJWKSFetchStarted(t, srv)

	e.flush()
	srv.setBody(testJWKSBody(t, "kid-new"))

	after := make(chan any, 1)
	go func() { after <- e.key(ctx, "kid-new") }()
	waitJWKSFetchStarted(t, srv)
	srv.unblock()

	assert.NotNil(t, <-after, "a request after the flush gets keys fetched after it")
	<-before
	waitJWKSIdle(t, e)
	assert.Equal(t, int32(2), srv.fetches.Load(), "the flush must start a new fetch")
	assert.NotNil(t, e.cachedKey("kid-new"))
	assert.Nil(t, e.cachedKey("kid-old"), "the pre-flush result must not be stored")
}

func TestJWKSEntry_FlushDuringFetchWithoutNewRequestStoresNothing(t *testing.T) {
	srv := newJWKSTestServer(t, testJWKSBody(t, "kid-1"))
	srv.block()
	e, _ := newTestJWKSEntry(srv.URL, time.Minute)

	done := make(chan struct{})
	go func() {
		defer close(done)
		e.key(context.Background(), "kid-1")
	}()
	waitJWKSFetchStarted(t, srv)
	e.flush()
	srv.unblock()
	<-done

	assert.False(t, jwksIsCached(e))
}

func TestJWKSEntry_UnknownKid(t *testing.T) {
	srv := newJWKSTestServer(t, testJWKSBody(t, "kid-1"))
	e, clock := newTestJWKSEntry(srv.URL, time.Hour)
	ctx := context.Background()
	fetches := func() int32 { return srv.fetches.Load() }

	require.NotNil(t, e.key(ctx, "kid-1"))
	assert.Nil(t, e.key(ctx, "kid-2"))
	assert.Equal(t, int32(1), fetches(), "an unknown kid right after a fetch must not fetch")

	srv.setBody(testJWKSBody(t, "kid-1", "kid-2"))
	clock.advance(jwksKidMissCooldown)
	assert.NotNil(t, e.key(ctx, "kid-2"), "after the cooldown an unknown kid re-fetches")
	assert.Equal(t, int32(2), fetches())

	clock.advance(jwksKidMissCooldown - time.Second)
	assert.Nil(t, e.key(ctx, "kid-3"))
	assert.Equal(t, int32(2), fetches(), "one re-fetch per cooldown")

	t.Run("failed re-fetch", func(t *testing.T) {
		srv.status.Store(http.StatusServiceUnavailable)
		clock.advance(time.Second)
		assert.Nil(t, e.key(ctx, "kid-3"))
		assert.Equal(t, int32(3), fetches())
		assert.NotNil(t, e.cachedKey("kid-1"), "a failed re-fetch keeps the valid cached set")
		assert.NotNil(t, e.key(ctx, "kid-2"))

		// Past the failure backoff, still inside the cooldown.
		clock.advance(jwksKidMissCooldown - time.Second)
		assert.Nil(t, e.key(ctx, "kid-3"))
		assert.Equal(t, int32(3), fetches(), "a failed re-fetch uses up the cooldown too")

		srv.status.Store(0)
		srv.setBody(testJWKSBody(t, "kid-1", "kid-2", "kid-3"))
		clock.advance(time.Second)
		assert.NotNil(t, e.key(ctx, "kid-3"))
		assert.Equal(t, int32(4), fetches())
	})

	t.Run("flush ends the cooldown", func(t *testing.T) {
		assert.Nil(t, e.key(ctx, "kid-4"))
		srv.setBody(testJWKSBody(t, "kid-4"))
		e.flush()
		assert.NotNil(t, e.key(ctx, "kid-4"))
	})
}

// Concurrent requests with the same unknown kid wait on one re-fetch.
func TestJWKSEntry_UnknownKidSharesOneFetch(t *testing.T) {
	srv := newJWKSTestServer(t, testJWKSBody(t, "kid-1"))
	e, clock := newTestJWKSEntry(srv.URL, time.Hour)
	require.NotNil(t, e.key(context.Background(), "kid-1"))
	<-srv.started

	clock.advance(jwksKidMissCooldown)
	srv.setBody(testJWKSBody(t, "kid-1", "kid-2"))
	srv.block()
	const waiters = 4
	got := make(chan any, waiters)
	go func() { got <- e.key(context.Background(), "kid-2") }()
	waitJWKSFetchStarted(t, srv)
	for i := 1; i < waiters; i++ {
		go func() { got <- e.key(context.Background(), "kid-2") }()
	}
	time.Sleep(20 * time.Millisecond)
	srv.unblock()
	for i := 0; i < waiters; i++ {
		assert.NotNil(t, <-got, "requests arriving during the re-fetch wait on it")
	}
	assert.Equal(t, int32(2), srv.fetches.Load())
	assert.NotNil(t, e.cachedKey("kid-2"))
}

func TestJWKSEntry_FailureBackoff(t *testing.T) {
	srv := newJWKSTestServer(t, nil)
	srv.status.Store(http.StatusServiceUnavailable)
	e, clock := newTestJWKSEntry(srv.URL, time.Minute)
	ctx := context.Background()
	backoffLeft := func() time.Duration {
		e.mu.Lock()
		defer e.mu.Unlock()
		return e.retryAfter.Sub(clock.Now())
	}

	assert.Nil(t, e.key(ctx, "kid-1"))
	assert.Nil(t, e.key(ctx, "kid-1"))
	assert.Equal(t, int32(1), srv.fetches.Load(), "requests inside the backoff must not fetch")
	first := backoffLeft()
	assert.InDelta(t, jwksBackoffInitial, first, float64(jwksBackoffInitial/2)+1, "first wait is 1 s with jitter")

	clock.advance(first)
	assert.Nil(t, e.key(ctx, "kid-1"))
	assert.Equal(t, int32(2), srv.fetches.Load())

	var longest time.Duration
	for i := 0; i < 20; i++ {
		clock.advance(backoffLeft())
		assert.Nil(t, e.key(ctx, "kid-1"))
		longest = max(longest, backoffLeft())
	}
	assert.Equal(t, int32(22), srv.fetches.Load())
	assert.Greater(t, longest, 10*time.Second, "the wait grows")
	assert.LessOrEqual(t, longest, jwksBackoffMax, "and never exceeds the cap")

	srv.status.Store(0)
	srv.setBody(testJWKSBody(t, "kid-1"))
	clock.advance(backoffLeft())
	assert.NotNil(t, e.key(ctx, "kid-1"))
	assert.LessOrEqual(t, backoffLeft(), time.Duration(0), "success clears the backoff")

	t.Run("flush clears the backoff", func(t *testing.T) {
		e.flush()
		srv.status.Store(http.StatusServiceUnavailable)
		assert.Nil(t, e.key(ctx, "kid-1"))
		before := srv.fetches.Load()
		assert.Nil(t, e.key(ctx, "kid-1"))
		require.Equal(t, before, srv.fetches.Load(), "in backoff")

		srv.status.Store(0)
		e.flush()
		assert.NotNil(t, e.key(ctx, "kid-1"), "a flush lets the next request fetch at once")
		assert.Equal(t, before+1, srv.fetches.Load())
	})
}

func TestJWKSEntry_RefreshAhead(t *testing.T) {
	const ttl = 100 * time.Second // refresh window: the last 20 s
	ctx := context.Background()

	t.Run("serves the cached key and refreshes once in the background", func(t *testing.T) {
		srv := newJWKSTestServer(t, testJWKSBody(t, "kid-1"))
		e, clock := newTestJWKSEntry(srv.URL, ttl)
		require.NotNil(t, e.key(ctx, "kid-1"))
		<-srv.started

		clock.advance(79 * time.Second)
		require.NotNil(t, e.key(ctx, "kid-1"))
		assert.Equal(t, int32(1), srv.fetches.Load(), "no refresh before the window")

		clock.advance(2 * time.Second)
		srv.setBody(testJWKSBody(t, "kid-1", "kid-2"))
		srv.block()
		assert.NotNil(t, e.cachedKey("kid-1"), "served at once while the IdP has not answered")
		waitJWKSFetchStarted(t, srv)
		for i := 0; i < 50; i++ {
			assert.NotNil(t, e.key(ctx, "kid-1"))
			assert.NotNil(t, e.cachedKey("kid-1"))
		}
		assert.Equal(t, int32(2), srv.fetches.Load(), "one background refresh")
		assert.Nil(t, e.cachedKey("kid-2"))

		srv.unblock()
		waitJWKSIdle(t, e)
		assert.NotNil(t, e.cachedKey("kid-2"), "the refreshed set replaces the old one")
		assert.Equal(t, clock.Now().Add(ttl), e.cached.Load().expires, "and expires on a new clock")

		clock.advance(79 * time.Second)
		assert.NotNil(t, e.cachedKey("kid-2"))
		assert.Equal(t, int32(2), srv.fetches.Load())
	})

	t.Run("nothing is refreshed without traffic", func(t *testing.T) {
		srv := newJWKSTestServer(t, testJWKSBody(t, "kid-1"))
		e, clock := newTestJWKSEntry(srv.URL, ttl)
		require.NotNil(t, e.key(ctx, "kid-1"))

		clock.advance(99 * time.Second)
		time.Sleep(20 * time.Millisecond)
		assert.Equal(t, int32(1), srv.fetches.Load())
	})

	t.Run("an unknown kid in the window does not refresh", func(t *testing.T) {
		srv := newJWKSTestServer(t, testJWKSBody(t, "kid-1"))
		e, clock := newTestJWKSEntry(srv.URL, ttl)
		require.NotNil(t, e.key(ctx, "kid-1"))

		clock.advance(85 * time.Second)
		assert.Nil(t, e.cachedKey("kid-unknown"))
		time.Sleep(20 * time.Millisecond)
		assert.Equal(t, int32(1), srv.fetches.Load())
	})

	t.Run("a failed refresh keeps the set until its expiry", func(t *testing.T) {
		srv := newJWKSTestServer(t, testJWKSBody(t, "kid-1"))
		e, clock := newTestJWKSEntry(srv.URL, ttl)
		require.NotNil(t, e.key(ctx, "kid-1"))
		<-srv.started
		expires := e.cached.Load().expires

		srv.status.Store(http.StatusServiceUnavailable)
		clock.advance(81 * time.Second)
		assert.NotNil(t, e.cachedKey("kid-1"))
		waitJWKSFetchStarted(t, srv)
		waitJWKSIdle(t, e)
		require.Equal(t, int32(2), srv.fetches.Load())

		assert.NotNil(t, e.cachedKey("kid-1"), "still served after the failure")
		assert.Equal(t, expires, e.cached.Load().expires, "on its original clock")
		time.Sleep(20 * time.Millisecond)
		assert.Equal(t, int32(2), srv.fetches.Load(), "the retry waits for the backoff")

		clock.advance(2 * time.Second)
		assert.NotNil(t, e.cachedKey("kid-1"))
		require.Eventually(t, func() bool { return srv.fetches.Load() == 3 }, 5*time.Second, time.Millisecond,
			"the refresh is retried after the backoff")
		waitJWKSIdle(t, e)

		clock.advance(17 * time.Second)
		assert.Nil(t, e.cachedKey("kid-1"), "the set is gone at its normal expiry")
	})
}

// The probe that runs before the Tyk key lookup must never fetch.
func TestJWKSEntry_CachedKeyNeverFetchesForAMiss(t *testing.T) {
	srv := newJWKSTestServer(t, testJWKSBody(t, "kid-1"))
	e, clock := newTestJWKSEntry(srv.URL, time.Hour)

	assert.Nil(t, e.cachedKey("kid-1"), "cold")
	assert.Zero(t, srv.fetches.Load())

	require.NotNil(t, e.key(context.Background(), "kid-1"))
	clock.advance(2 * jwksKidMissCooldown)
	assert.Nil(t, e.cachedKey("kid-2"), "unknown kid past the cooldown")
	assert.Equal(t, int32(1), srv.fetches.Load())
	srv.setBody(testJWKSBody(t, "kid-1", "kid-2"))
	assert.NotNil(t, e.key(context.Background(), "kid-2"), "the probe did not use up the unknown-kid re-fetch")

	clock.advance(2 * time.Hour)
	assert.Nil(t, e.cachedKey("kid-1"), "expired")
	time.Sleep(20 * time.Millisecond)
	assert.Equal(t, int32(2), srv.fetches.Load())
}

func TestJWKSEntry_RequestContextDoesNotCancelTheFetch(t *testing.T) {
	srv := newJWKSTestServer(t, testJWKSBody(t, "kid-1"))
	srv.block()
	e, _ := newTestJWKSEntry(srv.URL, time.Minute)

	ctx, cancel := context.WithCancel(context.Background())
	got := make(chan any, 1)
	go func() { got <- e.key(ctx, "kid-1") }()
	waitJWKSFetchStarted(t, srv)
	cancel()

	select {
	case key := <-got:
		assert.Nil(t, key)
	case <-time.After(5 * time.Second):
		t.Fatal("waiter did not leave after its context was cancelled")
	}

	srv.unblock()
	waitJWKSIdle(t, e)
	assert.NotNil(t, e.cachedKey("kid-1"), "the fetch completes and stores for later requests")
	assert.Equal(t, int32(1), srv.fetches.Load())
}

func withExternalServicesClient(c *config.Config) { c.ExternalServices.Global.Enabled = true }

func TestJWKSFetcher_EveryFetchIsBounded(t *testing.T) {
	for name, conf := range map[string]func(*config.Config){
		"plain client":             func(*config.Config) {},
		"external services client": withExternalServicesClient,
	} {
		t.Run(name, func(t *testing.T) {
			srv := newJWKSTestServer(t, testJWKSBody(t, "kid-1"))
			srv.block()
			r, _ := newTestJWKSRegistry()
			c := r.gw.GetConfig()
			conf(&c)
			r.gw.SetConfig(c)
			r.jwks.fetchTimeout = 50 * time.Millisecond
			e := newJWKSEntry(r.jwks, srv.URL, time.Minute)

			got := make(chan any, 1)
			go func() { got <- e.key(context.Background(), "kid-1") }()
			select {
			case key := <-got:
				assert.Nil(t, key)
			case <-time.After(5 * time.Second):
				t.Fatal("the fetch was not bounded by the timeout")
			}
		})
	}
}

// The external-services client is tried first and a plain client second, as for
// the per-API JWKS.
func TestJWKSFetcher_ClientFallback(t *testing.T) {
	srv := newJWKSTestServer(t, testJWKSBody(t, "kid-1"))
	r, _ := newTestJWKSRegistry()

	t.Run("external services client", func(t *testing.T) {
		c := r.gw.GetConfig()
		withExternalServicesClient(&c)
		r.gw.SetConfig(c)
		keys, err := r.jwks.fetch(srv.URL)
		require.NoError(t, err)
		assert.Contains(t, keys, "kid-1")
		assert.Equal(t, int32(1), srv.fetches.Load())
	})

	t.Run("plain client when the external services client cannot be built", func(t *testing.T) {
		c := r.gw.GetConfig()
		c.ExternalServices.OAuth.MTLS.Enabled = true
		c.ExternalServices.OAuth.MTLS.CertFile = "/no/such/cert.pem"
		c.ExternalServices.OAuth.MTLS.KeyFile = "/no/such/key.pem"
		r.gw.SetConfig(c)
		_, err := NewExternalHTTPClientFactory(r.gw).CreateJWKClient()
		require.Error(t, err)

		keys, err := r.jwks.fetch(srv.URL)
		require.NoError(t, err)
		assert.Contains(t, keys, "kid-1")
	})

	t.Run("plain client when the external services client fails", func(t *testing.T) {
		c := r.gw.GetConfig()
		c.ExternalServices.OAuth.MTLS = config.MTLSConfig{}
		c.ExternalServices.Global.Enabled = true
		c.JWTSSLInsecureSkipVerify = true
		r.gw.SetConfig(c)
		body := testJWKSBody(t, "kid-tls")
		tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { mustWriteJSON(t, w, string(body)) }))
		t.Cleanup(tlsSrv.Close)

		keys, err := r.jwks.fetch(tlsSrv.URL)
		require.NoError(t, err, "the external services client rejects the certificate, the plain client honours jwt_ssl_insecure_skip_verify")
		assert.Contains(t, keys, "kid-tls")
	})
}

// Clients are built per fetch, so a changed TLS setting applies to the next one.
func TestJWKSFetcher_ConfigChangeApplies(t *testing.T) {
	body := testJWKSBody(t, "kid-1")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { mustWriteJSON(t, w, string(body)) }))
	t.Cleanup(srv.Close)
	r, _ := newTestJWKSRegistry()
	e := newJWKSEntry(r.jwks, srv.URL, time.Minute)

	assert.Nil(t, e.key(context.Background(), "kid-1"), "untrusted certificate")

	c := r.gw.GetConfig()
	c.JWTSSLInsecureSkipVerify = true
	r.gw.SetConfig(c)
	e.flush()
	assert.NotNil(t, e.key(context.Background(), "kid-1"))
}

func TestJWKSFetcher_Bodies(t *testing.T) {
	r, _ := newTestJWKSRegistry()

	t.Run("legacy x5c", func(t *testing.T) {
		srv := newJWKSTestServer(t, []byte(jwkTestJsonLegacy))
		keys, err := r.jwks.fetch(srv.URL)
		require.NoError(t, err)
		assert.NotNil(t, keys["12345"])
		assert.Equal(t, int32(1), srv.fetches.Load())
	})

	t.Run("too large", func(t *testing.T) {
		srv := newJWKSTestServer(t, []byte(strings.Repeat(" ", jwksMaxBodyBytes+1)))
		_, err := r.jwks.fetch(srv.URL)
		assert.ErrorContains(t, err, "exceeds")
	})

	t.Run("not a JWKS", func(t *testing.T) {
		srv := newJWKSTestServer(t, []byte(`<html>`))
		_, err := r.jwks.fetch(srv.URL)
		assert.Error(t, err)
	})

	t.Run("error status", func(t *testing.T) {
		srv := newJWKSTestServer(t, testJWKSBody(t, "kid-1"))
		srv.status.Store(http.StatusInternalServerError)
		_, err := r.jwks.fetch(srv.URL)
		assert.ErrorContains(t, err, "status 500")
	})

	t.Run("duplicate kid keeps the first key", func(t *testing.T) {
		other, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		body, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &testJWKSKey().PublicKey, KeyID: "kid-1", Algorithm: "RS256"},
			{Key: &other.PublicKey, KeyID: "kid-1", Algorithm: "RS256"},
		}})
		require.NoError(t, err)
		keys, err := jwksKeysByKid(body)
		require.NoError(t, err)
		assert.Equal(t, &testJWKSKey().PublicKey, keys["kid-1"])
	})
}

// jwksTwoOrgs is two Organisations whose records share a client_idp_id and a
// key ID but differ in issuer, JWKS and key.
type jwksTwoOrgs struct {
	r          *IdPRegistry
	srvA, srvB *jwksTestServer
	kA, kB     *JWTMiddleware
	keyB       *rsa.PublicKey
}

func newJWKSTwoOrgs(t *testing.T, conf ...func(*config.Config)) *jwksTwoOrgs {
	t.Helper()
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	bodyB, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &other.PublicKey, KeyID: "kid-1", Algorithm: "RS256"}}})
	require.NoError(t, err)

	env := &jwksTwoOrgs{
		srvA: newJWKSTestServer(t, testJWKSBody(t, "kid-1")),
		srvB: newJWKSTestServer(t, bodyB),
		keyB: &other.PublicKey,
	}
	specA, specB := loadedAPI("api-a"), loadedAPI("api-b")
	specA.OrgID, specB.OrgID = "org-a", "org-b"
	gw := &Gateway{apisByID: map[string]*APISpec{"api-a": specA, "api-b": specB}}
	c := config.Config{}
	for _, fn := range conf {
		fn(&c)
	}
	gw.SetConfig(c)
	gw.idpRegistry = newIdPRegistry(gw)
	env.r = gw.idpRegistry
	env.r.rebuild([]IdP{
		{ID: "shared", OrgID: "org-a", Issuer: "https://issuer-a", JWKSURI: env.srvA.URL, JWKSCacheTimeout: "10m",
			APIMappings: map[string]ScopeMapping{"api-a": {}}},
		{ID: "shared", OrgID: "org-b", Issuer: "https://issuer-b", JWKSURI: env.srvB.URL, JWKSCacheTimeout: "10m",
			APIMappings: map[string]ScopeMapping{"api-b": {}}},
	})
	env.kA = &JWTMiddleware{BaseMiddleware: &BaseMiddleware{Gw: gw, Spec: specA}}
	env.kB = &JWTMiddleware{BaseMiddleware: &BaseMiddleware{Gw: gw, Spec: specB}}
	return env
}

func jwksTestToken(iss any, kid string) *jwt.Token {
	claims := jwt.MapClaims{}
	if iss != nil {
		claims[ISS] = iss
	}
	return &jwt.Token{Header: map[string]any{KID: kid}, Claims: claims}
}

func jwksTestRequest() *http.Request { return httptest.NewRequest(http.MethodGet, "/", nil) }

// Records of two Organisations sharing a client_idp_id never share keys, also
// when the key comes from the cache: the Organisation and issuer checks run on
// every lookup.
func TestIdPRegistry_JWKSCache_SharedIDAcrossOrgs(t *testing.T) {
	env := newJWKSTwoOrgs(t)
	require.NotSame(t, env.r.BindingsForAPI("api-a")[0].jwks, env.r.BindingsForAPI("api-b")[0].jwks)

	tokenA := jwksTestToken("https://issuer-a", "kid-1")
	tokenB := jwksTestToken("https://issuer-b", "kid-1")

	req := jwksTestRequest()
	require.NotNil(t, env.kA.secretFromIdPRegistry(req, tokenA, false), "fill Organisation A's cache")
	require.Equal(t, int32(1), env.srvA.fetches.Load())

	for _, cachedOnly := range []bool{true, false} {
		req = jwksTestRequest()
		assert.Nil(t, env.kB.secretFromIdPRegistry(req, tokenA, cachedOnly),
			"Organisation A's cached key must not verify a token on Organisation B's API")
		assert.Nil(t, ctxGetMatchedBinding(req))
	}
	assert.Zero(t, env.srvB.fetches.Load(), "an issuer mismatch must not even fetch")

	req = jwksTestRequest()
	assert.Nil(t, env.kB.secretFromIdPRegistry(req, tokenB, true), "Organisation B's own cache is still cold")
	key := env.kB.secretFromIdPRegistry(req, tokenB, false)
	assert.Equal(t, env.keyB, key, "Organisation B gets its own key for the shared kid")
	assert.Equal(t, "org-b", ctxGetMatchedBinding(req).OrgID)

	req = jwksTestRequest()
	assert.Equal(t, &testJWKSKey().PublicKey, env.kA.secretFromIdPRegistry(req, tokenA, true))
	assert.Equal(t, "org-a", ctxGetMatchedBinding(req).OrgID)
	assert.Equal(t, int32(1), env.srvA.fetches.Load())
	assert.Equal(t, int32(1), env.srvB.fetches.Load())

	t.Run("an API moved to the other Organisation loses the cached key", func(t *testing.T) {
		spec := loadedAPI("api-a")
		spec.OrgID = "org-b"
		moved := &JWTMiddleware{BaseMiddleware: &BaseMiddleware{Gw: env.r.gw, Spec: spec}}
		for _, cachedOnly := range []bool{true, false} {
			assert.Nil(t, moved.secretFromIdPRegistry(jwksTestRequest(), tokenA, cachedOnly))
		}
	})

	t.Run("flush is per Organisation", func(t *testing.T) {
		env.r.flushJWKS("org-a", "shared")
		assert.False(t, jwksIsCached(env.r.BindingsForAPI("api-a")[0].jwks))
		assert.True(t, jwksIsCached(env.r.BindingsForAPI("api-b")[0].jwks))
	})
}

// The cached-key probe applies the same checks as the normal path and records
// the binding it matched, but leaves tokens without an issuer alone.
func TestSecretFromIdPRegistry_CachedOnly(t *testing.T) {
	t.Run("cold cache", func(t *testing.T) {
		env := newJWKSTwoOrgs(t)
		req := jwksTestRequest()
		assert.Nil(t, env.kA.secretFromIdPRegistry(req, jwksTestToken("https://issuer-a", "kid-1"), true))
		assert.Nil(t, ctxGetMatchedBinding(req))
		assert.Zero(t, env.srvA.fetches.Load(), "the probe must not fetch")
	})

	t.Run("hit records the binding", func(t *testing.T) {
		env := newJWKSTwoOrgs(t)
		token := jwksTestToken("https://issuer-a", "kid-1")
		require.NotNil(t, env.kA.secretFromIdPRegistry(jwksTestRequest(), token, false))

		req := jwksTestRequest()
		assert.NotNil(t, env.kA.secretFromIdPRegistry(req, token, true))
		b := ctxGetMatchedBinding(req)
		require.NotNil(t, b)
		assert.Equal(t, "shared", b.IdPID)
		assert.Equal(t, "org-a", b.OrgID)
		assert.False(t, b.matchedWithoutIssuer)
		assert.Equal(t, int32(1), env.srvA.fetches.Load())

		for name, tok := range map[string]*jwt.Token{
			"other issuer": jwksTestToken("https://issuer-b", "kid-1"),
			"no issuer":    jwksTestToken(nil, "kid-1"),
			"unknown kid":  jwksTestToken("https://issuer-a", "kid-2"),
			"no kid":       {Header: map[string]any{}, Claims: jwt.MapClaims{ISS: "https://issuer-a"}},
		} {
			req := jwksTestRequest()
			assert.Nil(t, env.kA.secretFromIdPRegistry(req, tok, true), name)
			assert.Nil(t, ctxGetMatchedBinding(req), name)
		}
		assert.Equal(t, int32(1), env.srvA.fetches.Load())
	})

	t.Run("a token without an issuer keeps the normal order", func(t *testing.T) {
		env := newJWKSTwoOrgs(t, allowMissingIssuer)
		noIss := jwksTestToken(nil, "kid-1")
		require.NotNil(t, env.kA.secretFromIdPRegistry(jwksTestRequest(), noIss, false))

		req := jwksTestRequest()
		assert.Nil(t, env.kA.secretFromIdPRegistry(req, noIss, true), "matched by kid alone: not before the Tyk key")
		assert.Nil(t, ctxGetMatchedBinding(req))

		assert.NotNil(t, env.kA.secretFromIdPRegistry(req, noIss, false))
		assert.True(t, ctxGetMatchedBinding(req).matchedWithoutIssuer)
	})

	t.Run("no bindings at all", func(t *testing.T) {
		k := newTestJWTMiddleware("api-a")
		assert.Nil(t, k.secretFromIdPRegistry(jwksTestRequest(), jwksTestToken("https://issuer-a", "kid-1"), true))
	})
}

// Lookup order on a registry API: a key the record has cached is used before a
// per-client Tyk key with the same key ID; with a cold cache the Tyk key is
// looked up first, as before.
func TestIdPRegistry_JWT_CachedKeyBeforeTykKey(t *testing.T) {
	env := newIDPIsolationEnv(t)
	env.ts.Gw.idpRegistry.rebuild([]IdP{env.orgTwoIdP("idp-two")})
	token := env.two.token(t)

	sessions := env.ts.Gw.GlobalSessionManager
	addTykKey := func() {
		require.NoError(t, sessions.UpdateSession(env.two.kid, &user.SessionState{
			OrgID:   idpOrgTwo,
			JWTData: user.JWTData{Secret: "not-the-idp-key"},
		}, 60, false))
	}
	removeTykKey := func() {
		sessions.RemoveSession(idpOrgTwo, env.two.kid, false)
		env.ts.Gw.SessionCache.Flush()
	}
	// Redis outlives the test gateway, and other tests use this key ID.
	t.Cleanup(removeTykKey)

	addTykKey()
	env.expect(t, "/org-two/", token, http.StatusForbidden)

	removeTykKey()
	env.expect(t, "/org-two/", token, http.StatusOK)

	addTykKey()
	env.expect(t, "/org-two/", token, http.StatusOK)

	env.ts.Gw.idpRegistry.flushJWKS(idpOrgTwo, "idp-two")
	env.expect(t, "/org-two/", token, http.StatusForbidden)
}

func registryWithTwoSeededRecords() (r *IdPRegistry, a, b *jwksEntry) {
	r, _ = newTestJWKSRegistry("api-a", "api-b")
	r.rebuild([]IdP{
		testJWKSRecord("idp-a", "https://a/jwks", "", "api-a"),
		testJWKSRecord("idp:b,1", "https://b/jwks", "", "api-b"),
	})
	return r, r.BindingsForAPI("api-a")[0].jwks, r.BindingsForAPI("api-b")[0].jwks
}

// The per-API JWKS routes and the client IdP routes act on separate caches.
func TestClientIdPJWKSFlushHandlers(t *testing.T) {
	r, a, b := registryWithTwoSeededRecords()
	gw := r.gw
	flushOne := func(orgID, idpID string) int {
		rec := httptest.NewRecorder()
		router := mux.NewRouter()
		router.HandleFunc("/tyk/clientidps/{orgID}/{idpID}/jwks-cache", gw.invalidateClientIdPJWKSCache).Methods(http.MethodDelete)
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/tyk/clientidps/"+orgID+"/"+idpID+"/jwks-cache", nil))
		return rec.Code
	}

	t.Run("per-API routes leave client IdP entries alone", func(t *testing.T) {
		seedJWKS(a, "kid")
		seedJWKS(b, "kid")
		gw.invalidateJWKSCacheByAPIID("api-a")
		gw.invalidateJWKSCacheForAllAPIs(httptest.NewRecorder(), httptest.NewRequest(http.MethodDelete, "/tyk/cache/jwks", nil))
		assert.True(t, jwksIsCached(a))
		assert.True(t, jwksIsCached(b))
	})

	t.Run("one record", func(t *testing.T) {
		seedJWKS(a, "kid")
		seedJWKS(b, "kid")
		assert.Equal(t, http.StatusOK, flushOne(jwksTestOrg, "idp-a"))
		assert.False(t, jwksIsCached(a))
		assert.True(t, jwksIsCached(b))

		assert.Equal(t, http.StatusOK, flushOne(jwksTestOrg, "idp:b,1"))
		assert.False(t, jwksIsCached(b))
	})

	t.Run("unknown record or other Organisation", func(t *testing.T) {
		seedJWKS(a, "kid")
		assert.Equal(t, http.StatusOK, flushOne(jwksTestOrg, "no-such-idp"), "idempotent, like the per-API route")
		assert.Equal(t, http.StatusOK, flushOne("org-2", "idp-a"))
		assert.True(t, jwksIsCached(a))
	})

	t.Run("all records", func(t *testing.T) {
		seedJWKS(a, "kid")
		seedJWKS(b, "kid")
		rec := httptest.NewRecorder()
		gw.invalidateAllClientIdPJWKSCaches(rec, httptest.NewRequest(http.MethodDelete, "/tyk/clientidps/jwks-cache", nil))
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.False(t, jwksIsCached(a))
		assert.False(t, jwksIsCached(b))
	})

	t.Run("no registry", func(t *testing.T) {
		bare := &Gateway{}
		rec := httptest.NewRecorder()
		bare.invalidateAllClientIdPJWKSCaches(rec, httptest.NewRequest(http.MethodDelete, "/tyk/clientidps/jwks-cache", nil))
		assert.Equal(t, http.StatusOK, rec.Code)
		bare.flushClientIdPJWKS("org", "idp")
	})
}

func TestClientIdPJWKSFlush_ControlAPIAndClusterSignals(t *testing.T) {
	ts := StartTest(nil)
	t.Cleanup(ts.Close)

	ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
		spec.APIID = "idp-flush-api"
		spec.OrgID = jwksTestOrg
		spec.Proxy.ListenPath = "/idp-flush/"
	})
	// client_idp_id is caller-supplied: ':' separates keyspace events and ','
	// joins the keyspace batch passed on to the cluster.
	const idpID = "idp:1,a"
	ts.Gw.idpRegistry.rebuild([]IdP{testJWKSRecord(idpID, "https://a/jwks", "", "idp-flush-api")})
	e := ts.Gw.idpRegistry.BindingsForAPI("idp-flush-api")[0].jwks
	flushed := func() bool { return !jwksIsCached(e) }

	t.Run("control API", func(t *testing.T) {
		one := "/tyk/clientidps/" + jwksTestOrg + "/" + idpID + "/jwks-cache"
		const all = "/tyk/clientidps/jwks-cache"

		seedJWKS(e, "kid")
		_, _ = ts.Run(t, []test.TestCase{
			{Method: http.MethodDelete, Path: one, AdminAuth: false, Code: http.StatusForbidden},
			{Method: http.MethodDelete, Path: all, AdminAuth: false, Code: http.StatusForbidden},
			{Method: http.MethodGet, Path: one, AdminAuth: true, Code: http.StatusMethodNotAllowed},
		}...)
		assert.True(t, jwksIsCached(e))

		_, _ = ts.Run(t, test.TestCase{Method: http.MethodDelete, Path: one, AdminAuth: true, Code: http.StatusOK,
			BodyMatch: `"message":"cache invalidated"`})
		assert.True(t, flushed())

		seedJWKS(e, "kid")
		_, _ = ts.Run(t, test.TestCase{Method: http.MethodDelete, Path: all, AdminAuth: true, Code: http.StatusOK,
			BodyMatch: `"message":"cache invalidated"`})
		assert.True(t, flushed())
	})

	t.Run("redis notification", func(t *testing.T) {
		seedJWKS(e, "kid")
		require.NoError(t, ts.Gw.notifyClientIdPJWKSFlush("other-org", idpID))
		require.NoError(t, ts.Gw.notifyClientIdPJWKSFlush(jwksTestOrg, "other-idp"))
		ts.Gw.MainNotifier.Notify(Notification{Command: NoticeInvalidateJWKSCacheForClientIdP, Payload: `not json`, Gw: ts.Gw})
		ts.Gw.MainNotifier.Notify(Notification{Command: NoticeInvalidateJWKSCacheForClientIdP, Payload: `{"client_idp_id":"` + idpID + `"}`, Gw: ts.Gw})
		time.Sleep(200 * time.Millisecond)
		assert.True(t, jwksIsCached(e), "another record's or a malformed notice must not flush")

		// The payload the Dashboard sends.
		ts.Gw.MainNotifier.Notify(Notification{
			Command: NoticeInvalidateJWKSCacheForClientIdP,
			Payload: `{"org_id":"` + jwksTestOrg + `","client_idp_id":"` + idpID + `"}`,
			Gw:      ts.Gw,
		})
		require.Eventually(t, flushed, 5*time.Second, 20*time.Millisecond)

		seedJWKS(e, "kid")
		require.NoError(t, ts.Gw.notifyClientIdPJWKSFlush(jwksTestOrg, idpID), "what a polling edge gateway passes on")
		require.Eventually(t, flushed, 5*time.Second, 20*time.Millisecond)
	})

	t.Run("RPC keyspace event", func(t *testing.T) {
		rpcStore := RPCStorageHandler{KeyPrefix: "rpc.listener.", SuppressRegister: true, Gw: ts.Gw}
		event := idpID + ":" + NoticeInvalidateJWKSCacheForClientIdP.String()

		seedJWKS(e, "kid")
		rpcStore.ProcessKeySpaceChanges([]string{event}, "other-org")
		time.Sleep(200 * time.Millisecond)
		assert.True(t, jwksIsCached(e), "the event applies to the Organisation the gateway polls for")

		rpcStore.ProcessKeySpaceChanges([]string{event}, jwksTestOrg)
		assert.True(t, flushed(), "flushed on the gateway that polled")
	})
}

// MDCB hands a keyspace event to one gateway of a group. The others, sharing
// its Redis, must flush too.
func TestClientIdPJWKSFlush_KeyspaceEventReachesClusterPeers(t *testing.T) {
	polling := StartTest(nil)
	t.Cleanup(polling.Close)
	peer := StartTest(nil)
	t.Cleanup(peer.Close)

	const idpID = "idp:1,a"
	peer.Gw.BuildAndLoadAPI(func(spec *APISpec) {
		spec.APIID = "idp-flush-api"
		spec.OrgID = jwksTestOrg
		spec.Proxy.ListenPath = "/idp-flush/"
	})
	peer.Gw.idpRegistry.rebuild([]IdP{testJWKSRecord(idpID, "https://a/jwks", "", "idp-flush-api")})
	e := peer.Gw.idpRegistry.BindingsForAPI("idp-flush-api")[0].jwks
	seedJWKS(e, "kid")

	rpcStore := RPCStorageHandler{KeyPrefix: "rpc.listener.", SuppressRegister: true, Gw: polling.Gw}
	rpcStore.ProcessKeySpaceChanges([]string{idpID + ":" + NoticeInvalidateJWKSCacheForClientIdP.String()}, jwksTestOrg)

	require.Eventually(t, func() bool { return !jwksIsCached(e) }, 5*time.Second, 20*time.Millisecond)
}

// Rebuilds, lookups, fetches and flushes running together. The assertions are
// weak on purpose: the test exists to be run with -race.
func TestIdPRegistry_ConcurrentUse(t *testing.T) {
	srv := newJWKSTestServer(t, testJWKSBody(t, "kid-1"))
	r, _ := newTestJWKSRegistry("api-a", "api-b")
	gw := r.gw
	// A clock running 20000 times faster puts expiry, refresh-ahead and the
	// unknown-kid cooldown in play within the test's second.
	start := time.Now()
	r.jwks.now = func() time.Time { return start.Add(time.Since(start) * 20000) }
	records := func(ttl string) []IdP {
		return []IdP{testJWKSRecord("idp-1", srv.URL, ttl, "api-a", "api-b")}
	}
	r.rebuild(records("1m"))
	k := &JWTMiddleware{BaseMiddleware: &BaseMiddleware{Gw: gw, Spec: loadedAPI("api-a")}}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var wg sync.WaitGroup
	loop := func(step func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				step()
			}
		}()
	}

	var n atomic.Int32
	loop(func() {
		ttl := []string{"1m", "2m"}[n.Add(1)%2]
		r.refreshMu.Lock()
		r.rebuild(records(ttl))
		r.refreshMu.Unlock()
		time.Sleep(time.Millisecond)
	})
	for i := 0; i < 4; i++ {
		loop(func() {
			for _, kid := range []string{"kid-1", "kid-unknown"} {
				token := jwksTestToken(jwksTestIssuer, kid)
				k.secretFromIdPRegistry(jwksTestRequest(), token, true)
				k.secretFromIdPRegistry(jwksTestRequest(), token, false)
			}
		})
	}
	loop(func() { r.flushAllJWKS(); time.Sleep(time.Millisecond) })
	loop(func() { r.flushJWKS(jwksTestOrg, "idp-1"); time.Sleep(time.Millisecond) })
	wg.Wait()

	assert.NotNil(t, k.secretFromIdPRegistry(jwksTestRequest(), jwksTestToken(jwksTestIssuer, "kid-1"), false))
}

// The registry lookup of a request whose key is cached: the probe that runs
// before the Tyk key lookup.
func BenchmarkIdPRegistryCachedKey(b *testing.B) {
	r, _ := newTestJWKSRegistry("api-a")
	r.jwks.now = time.Now
	r.rebuild([]IdP{testJWKSRecord("idp-1", "https://i1/jwks", "", "api-a")})
	seedJWKS(r.BindingsForAPI("api-a")[0].jwks, "kid-1")
	k := &JWTMiddleware{BaseMiddleware: &BaseMiddleware{Gw: r.gw, Spec: loadedAPI("api-a")}}
	token := jwksTestToken(jwksTestIssuer, "kid-1")

	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		req := jwksTestRequest()
		for pb.Next() {
			if k.secretFromIdPRegistry(req, token, true) == nil {
				b.Fatal("expected a key")
			}
		}
	})
}
