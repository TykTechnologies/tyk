//go:build ee || dev

package oauth2tokenexchange

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/apidef/oas"
)

// A client_credentials actor fetch is shared by every caller of the provider,
// so the caller that happened to start it must not be able to cancel it for
// the others.
func TestGetOrAcquireActorTokenViaCC_CancelledLeaderDoesNotFailFollowers(t *testing.T) {
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }

	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&calls, 1)
		<-release
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"actor-tok","expires_in":300}`))
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(unblock) // runs before srv.Close, so a failed test never hangs the server

	m := newTestMiddleware()
	cc := &oas.OAuth2ActorClientCredentials{TokenEndpoint: srv.URL, ClientID: "gw-actor", ClientSecret: "s"}

	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	leaderErr := make(chan error, 1)
	go func() {
		_, err := m.getOrAcquireActorTokenViaCC(leaderCtx, cc, 0, "p")
		leaderErr <- err
	}()
	require.Eventually(t, func() bool { return atomic.LoadInt32(&calls) == 1 }, 2*time.Second, 5*time.Millisecond,
		"the leader's fetch must reach the IdP")

	type result struct {
		tok string
		err error
	}
	follower := make(chan result, 1)
	go func() {
		tok, err := m.getOrAcquireActorTokenViaCC(context.Background(), cc, 0, "p")
		follower <- result{tok, err}
	}()
	time.Sleep(50 * time.Millisecond) // let the follower join the in-flight fetch

	cancelLeader()
	select {
	case err := <-leaderErr:
		assert.ErrorIs(t, err, context.Canceled, "the cancelled caller gets its own context error")
	case <-time.After(2 * time.Second):
		t.Fatal("the cancelled caller must stop waiting instead of blocking on the fetch")
	}

	unblock()
	got := <-follower
	require.NoError(t, got.err, "a caller with a live context must not fail because another caller was cancelled")
	assert.Equal(t, "actor-tok", got.tok)
	assert.Equal(t, int32(1), atomic.LoadInt32(&calls), "the follower shares the leader's single IdP call")
}
