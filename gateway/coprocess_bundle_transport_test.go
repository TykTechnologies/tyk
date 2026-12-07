package gateway

import (
	"net/http"
	"net/http/httptest"
	"testing"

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
