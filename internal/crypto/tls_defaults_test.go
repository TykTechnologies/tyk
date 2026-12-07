package crypto

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestServerTLSDefaults(t *testing.T) {
	explicit := []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}

	tests := []struct {
		name       string
		legacy     bool
		in         *tls.Config
		wantMin    uint16
		wantSuites []uint16
	}{
		{name: "legacy on, nothing set", legacy: true, in: &tls.Config{}, wantMin: tls.VersionTLS10, wantSuites: legacyDefaultCipherSuites},
		{name: "legacy on, explicit min version kept", legacy: true, in: &tls.Config{MinVersion: tls.VersionTLS12}, wantMin: tls.VersionTLS12, wantSuites: legacyDefaultCipherSuites},
		{name: "legacy on, explicit suites kept", legacy: true, in: &tls.Config{CipherSuites: explicit}, wantMin: tls.VersionTLS10, wantSuites: explicit},
		{name: "legacy off, nothing set", legacy: false, in: &tls.Config{}, wantMin: 0, wantSuites: nil},
		{name: "legacy off, explicit kept", legacy: false, in: &tls.Config{MinVersion: tls.VersionTLS12, CipherSuites: explicit}, wantMin: tls.VersionTLS12, wantSuites: explicit},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			setLegacyTLSDefaultsForTest(t, tc.legacy)
			got := ServerTLSDefaults(tc.in)
			require.Same(t, tc.in, got)
			assert.Equal(t, tc.wantMin, got.MinVersion)
			assert.Equal(t, tc.wantSuites, got.CipherSuites)
		})
	}

	t.Run("nil", func(t *testing.T) {
		setLegacyTLSDefaultsForTest(t, true)
		assert.Nil(t, ServerTLSDefaults(nil))
	})
}

func TestClientTLSDefaults(t *testing.T) {
	explicit := []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}

	tests := []struct {
		name       string
		legacy     bool
		in         *tls.Config
		wantMin    uint16
		wantSuites []uint16
	}{
		// Go clients required TLS 1.2 before Go 1.27 too, so the minimum version stays unset.
		{name: "legacy on, nothing set", legacy: true, in: &tls.Config{}, wantMin: 0, wantSuites: legacyDefaultCipherSuites},
		{name: "legacy on, explicit min version kept", legacy: true, in: &tls.Config{MinVersion: tls.VersionTLS11}, wantMin: tls.VersionTLS11, wantSuites: legacyDefaultCipherSuites},
		{name: "legacy on, explicit suites kept", legacy: true, in: &tls.Config{CipherSuites: explicit}, wantMin: 0, wantSuites: explicit},
		{name: "legacy off, nothing set", legacy: false, in: &tls.Config{}, wantMin: 0, wantSuites: nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			setLegacyTLSDefaultsForTest(t, tc.legacy)
			got := ClientTLSDefaults(tc.in)
			require.Same(t, tc.in, got)
			assert.Equal(t, tc.wantMin, got.MinVersion)
			assert.Equal(t, tc.wantSuites, got.CipherSuites)
		})
	}

	t.Run("nil", func(t *testing.T) {
		setLegacyTLSDefaultsForTest(t, true)
		assert.Nil(t, ClientTLSDefaults(nil))
	})
}

func TestLegacyCipherSuitesIsACopy(t *testing.T) {
	got := LegacyCipherSuites()
	got[0] = 0
	assert.NotEqual(t, uint16(0), legacyDefaultCipherSuites[0])

	setLegacyTLSDefaultsForTest(t, true)
	a := ClientTLSDefaults(&tls.Config{})
	b := ClientTLSDefaults(&tls.Config{})
	a.CipherSuites[0] = 0
	assert.NotEqual(t, uint16(0), b.CipherSuites[0], "configs must not share the suite slice")
}

func TestTransportTLSDefaults(t *testing.T) {
	dial := func(context.Context, string, string) (net.Conn, error) { return nil, nil }

	t.Run("legacy on, transport without TLS config keeps HTTP/2", func(t *testing.T) {
		setLegacyTLSDefaultsForTest(t, true)
		tr := TransportTLSDefaults(&http.Transport{})
		require.NotNil(t, tr.TLSClientConfig)
		assert.Equal(t, legacyDefaultCipherSuites, tr.TLSClientConfig.CipherSuites)
		assert.True(t, tr.ForceAttemptHTTP2)
	})
	t.Run("legacy on, custom dialer: HTTP/2 was off and stays off", func(t *testing.T) {
		setLegacyTLSDefaultsForTest(t, true)
		tr := TransportTLSDefaults(&http.Transport{DialContext: dial})
		require.NotNil(t, tr.TLSClientConfig)
		assert.False(t, tr.ForceAttemptHTTP2)
	})
	t.Run("legacy on, existing TLS config gets suites", func(t *testing.T) {
		setLegacyTLSDefaultsForTest(t, true)
		cfg := &tls.Config{InsecureSkipVerify: true} //nolint:gosec // test value
		tr := TransportTLSDefaults(&http.Transport{TLSClientConfig: cfg})
		assert.Same(t, cfg, tr.TLSClientConfig)
		assert.Equal(t, legacyDefaultCipherSuites, cfg.CipherSuites)
		assert.False(t, tr.ForceAttemptHTTP2)
	})
	t.Run("legacy off, transport unchanged", func(t *testing.T) {
		setLegacyTLSDefaultsForTest(t, false)
		tr := TransportTLSDefaults(&http.Transport{})
		assert.Nil(t, tr.TLSClientConfig)
		assert.False(t, tr.ForceAttemptHTTP2)
	})
	t.Run("nil", func(t *testing.T) {
		setLegacyTLSDefaultsForTest(t, true)
		assert.Nil(t, TransportTLSDefaults(nil))
	})
}

func TestSetLegacyTLSDefaultsDefaultTransport(t *testing.T) {
	orig := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = orig })

	setLegacyTLSDefaultsForTest(t, false)
	assert.Same(t, orig, http.DefaultTransport)

	SetLegacyTLSDefaults(true)
	tr, ok := http.DefaultTransport.(*http.Transport)
	require.True(t, ok)
	assert.NotSame(t, orig, tr, "the original transport must not be changed in place")
	require.NotNil(t, tr.TLSClientConfig)
	assert.Equal(t, legacyDefaultCipherSuites, tr.TLSClientConfig.CipherSuites)
	assert.True(t, tr.ForceAttemptHTTP2, "the clone keeps HTTP/2")

	SetLegacyTLSDefaults(true)
	assert.Same(t, tr, http.DefaultTransport, "an unchanged setting must not replace the transport")

	SetLegacyTLSDefaults(false)
	assert.Same(t, orig, http.DefaultTransport)

	// A transport installed by someone else is left alone.
	foreign := &http.Transport{}
	http.DefaultTransport = foreign
	SetLegacyTLSDefaults(true)
	assert.Same(t, foreign, http.DefaultTransport)
	SetLegacyTLSDefaults(false)
	assert.Same(t, foreign, http.DefaultTransport)
	http.DefaultTransport = orig
}

// The original transport has usually been used before the setting is applied; net/http
// then has its own TLS config in it for HTTP/2. The legacy suites must still be offered.
func TestSetLegacyTLSDefaultsAfterDefaultTransportWasUsed(t *testing.T) {
	orig := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = orig })
	setLegacyTLSDefaultsForTest(t, false)

	// Connection refused is fine; the request initialises the transport.
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://127.0.0.1:1", nil)
	require.NoError(t, err)
	if res, err := http.DefaultClient.Do(req); err == nil {
		require.NoError(t, res.Body.Close())
	}

	SetLegacyTLSDefaults(true)
	tr, ok := http.DefaultTransport.(*http.Transport)
	require.True(t, ok)
	require.NotNil(t, tr.TLSClientConfig)
	assert.Equal(t, legacyDefaultCipherSuites, tr.TLSClientConfig.CipherSuites)
}

// Concurrent calls must leave the setting and http.DefaultTransport in step.
func TestSetLegacyTLSDefaultsConcurrent(t *testing.T) {
	orig := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = orig })
	setLegacyTLSDefaultsForTest(t, false)

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(on bool) {
			defer wg.Done()
			SetLegacyTLSDefaults(on)
		}(i%2 == 0)
	}
	wg.Wait()

	tr, ok := http.DefaultTransport.(*http.Transport)
	require.True(t, ok)
	if LegacyTLSDefaults() {
		require.NotNil(t, tr.TLSClientConfig)
		assert.Equal(t, legacyDefaultCipherSuites, tr.TLSClientConfig.CipherSuites)
	} else {
		assert.Same(t, orig, http.DefaultTransport)
	}
}

func TestSetLegacyTLSDefaultsReportsChange(t *testing.T) {
	orig := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = orig })
	setLegacyTLSDefaultsForTest(t, false)

	assert.False(t, SetLegacyTLSDefaults(false), "unchanged")
	assert.True(t, SetLegacyTLSDefaults(true), "off -> on")
	assert.False(t, SetLegacyTLSDefaults(true), "unchanged")
	assert.True(t, SetLegacyTLSDefaults(false), "on -> off")
}

// With the setting off, http.DefaultTransport is never written, so nothing can race
// with requests already using it.
func TestSetLegacyTLSDefaultsOffLeavesDefaultTransport(t *testing.T) {
	orig := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = orig })
	setLegacyTLSDefaultsForTest(t, false)

	defaultTransportMu.Lock()
	savedOrig, savedInstalled := originalDefaultTransport, installedDefaultTransport
	defaultTransportMu.Unlock()
	t.Cleanup(func() {
		defaultTransportMu.Lock()
		originalDefaultTransport, installedDefaultTransport = savedOrig, savedInstalled
		defaultTransportMu.Unlock()
		http.DefaultTransport = orig
	})

	marker := &http.Transport{}
	http.DefaultTransport = marker
	defaultTransportMu.Lock()
	originalDefaultTransport, installedDefaultTransport = marker, nil
	defaultTransportMu.Unlock()
	SetLegacyTLSDefaults(false)
	assert.Same(t, marker, http.DefaultTransport)
}
