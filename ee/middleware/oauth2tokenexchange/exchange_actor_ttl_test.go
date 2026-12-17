//go:build ee || dev

package oauth2tokenexchange

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/apidef/oas"
	"github.com/TykTechnologies/tyk/internal/model"
	"github.com/TykTechnologies/tyk/internal/oauth2common"
)

// ttlRecordingCache is an ExchangeCache that records the TTL of each Set and,
// like the Redis cache, does not store an entry whose TTL is not positive.
type ttlRecordingCache struct {
	mu    sync.Mutex
	items map[string]string
	ttls  []time.Duration
}

func (c *ttlRecordingCache) Get(key string) (string, time.Duration, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.items[key]
	return v, time.Minute, !ok
}

func (c *ttlRecordingCache) Set(key, token string, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ttls = append(c.ttls, ttl)
	if ttl > 0 {
		c.items[key] = token
	}
}

func (c *ttlRecordingCache) lastTTL() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ttls[len(c.ttls)-1]
}

// The cached delegated token is keyed by the actor, so its lifetime must also be
// bounded by the actor token's, not only by the subject token's and the IdP's.
func TestFetchExchangedToken_CacheTTLBoundedByActorToken(t *testing.T) {
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"exchanged","expires_in":3600}`))
	}))
	t.Cleanup(idp.Close)

	provider := &oas.OAuth2TokenExchangeProvider{
		Name:          "corp-idp",
		TokenEndpoint: idp.URL,
		ClientAuth:    &oas.OAuth2ClientAuth{Method: oas.OAuth2ClientAuthPost, ClientID: "cid", ClientSecret: "s"},
		Cache:         &oas.OAuth2ExchangeCache{Enabled: true},
	}
	target := &oauth2common.Target{Audience: "api"}

	run := func(t *testing.T, actorToken string) (*ttlRecordingCache, *Middleware, *oauth2common.State) {
		t.Helper()
		rc := &ttlRecordingCache{items: map[string]string{}}
		m := &Middleware{Base: newFakeBase(), Spec: model.MergedAPI{OAS: &oas.OAS{}}}
		m.Cache = newSingleFlightCache(rc)
		st := &oauth2common.State{
			Claims:   jwt.MapClaims{"iss": "https://idp", "sub": "user-1", "exp": float64(time.Now().Add(2 * time.Hour).Unix())},
			RawToken: "inbound",
		}
		_, hit, err := m.fetchExchangedToken(httptest.NewRequest(http.MethodGet, "/", nil), st, provider, target,
			actorToken, oauth2common.HashActorID(actorToken))
		require.NoError(t, err)
		assert.False(t, hit)
		return rc, m, st
	}

	t.Run("JWT actor expiring before the subject and IdP lifetimes caps the TTL", func(t *testing.T) {
		actor := signedJWT(t, jwt.MapClaims{"sub": "agent", "exp": float64(time.Now().Add(60 * time.Second).Unix())})
		rc, _, _ := run(t, actor)
		ttl := rc.lastTTL()
		assert.Greater(t, ttl, time.Duration(0))
		assert.LessOrEqual(t, ttl, 60*time.Second-oauth2common.DefaultSafetyMargin,
			"the entry must expire with the actor token (less the safety margin), not after the IdP's 3600s")
	})

	t.Run("expired JWT actor is not cached, so a replay goes back to the IdP", func(t *testing.T) {
		actor := signedJWT(t, jwt.MapClaims{"sub": "agent", "exp": float64(time.Now().Add(-10 * time.Second).Unix())})
		rc, m, st := run(t, actor)
		assert.LessOrEqual(t, rc.lastTTL(), time.Duration(0))

		_, hit, err := m.fetchExchangedToken(httptest.NewRequest(http.MethodGet, "/", nil), st, provider, target,
			actor, oauth2common.HashActorID(actor))
		require.NoError(t, err)
		assert.False(t, hit, "a request with an expired actor token must not be a cache hit")
	})

	t.Run("opaque actor token leaves the TTL to the subject and IdP lifetimes", func(t *testing.T) {
		rc, _, _ := run(t, "opaque-actor-token")
		assert.Greater(t, rc.lastTTL(), 59*time.Minute-oauth2common.DefaultSafetyMargin,
			"an actor token whose lifetime cannot be read must not shorten the TTL")
	})
}
