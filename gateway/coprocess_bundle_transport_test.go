package gateway

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Downloading a bundle must not change the transport that http.DefaultClient and
// other clients share: its InsecureSkipVerify and TLS 1.2 cap are for the bundle only.
func TestHTTPBundleGetterKeepsDefaultTransport(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)

	shared, ok := http.DefaultTransport.(*http.Transport)
	require.True(t, ok)
	before := shared.TLSClientConfig

	getter := &HTTPBundleGetter{URL: srv.URL, InsecureSkipVerify: true}
	_, err := getter.Get()
	require.NoError(t, err)

	assert.Same(t, shared, http.DefaultTransport, "http.DefaultTransport must not be replaced")
	assert.Same(t, before, shared.TLSClientConfig, "the shared transport's TLS config must not change")
}

// A bundle download owns its connections: it closes the response body, also on
// an error status, and the idle connections of its transport, so no connection
// to the bundle server is left open after Get returns.
func TestHTTPBundleGetterClosesItsConnections(t *testing.T) {
	tests := []struct {
		name    string
		status  int
		wantErr bool
	}{
		{name: "bundle downloaded", status: http.StatusOK},
		{name: "error status", status: http.StatusNotFound, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var (
				mu     sync.Mutex
				closed int
			)
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				if _, err := w.Write([]byte("bundle")); err != nil {
					t.Errorf("writing the response: %v", err)
				}
			}))
			srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateClosed {
					mu.Lock()
					closed++
					mu.Unlock()
				}
			}
			srv.Start()
			t.Cleanup(srv.Close)

			_, err := (&HTTPBundleGetter{URL: srv.URL}).Get()
			if tc.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}

			assert.Eventually(t, func() bool {
				mu.Lock()
				defer mu.Unlock()
				return closed == 1
			}, 2*time.Second, 10*time.Millisecond, "the connection to the bundle server should be closed")
		})
	}
}

type fakeRoundTripper struct{}

func (fakeRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("fakeRoundTripper must not be used")
}

// When http.DefaultTransport is not an *http.Transport (another library replaced
// it), there is nothing to clone: Get returns an error instead of panicking and
// leaves the replaced transport alone. Not parallel: it swaps a process-wide value.
func TestHTTPBundleGetterRejectsUnknownDefaultTransport(t *testing.T) {
	saved := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = saved })
	replaced := fakeRoundTripper{}
	http.DefaultTransport = replaced

	data, err := (&HTTPBundleGetter{URL: "http://127.0.0.1:1/bundle.zip"}).Get()

	require.Error(t, err)
	assert.Contains(t, err.Error(), "unexpected http.DefaultTransport type")
	assert.Nil(t, data)
	assert.Equal(t, replaced, http.DefaultTransport, "the replaced transport should be left as it is")
}
