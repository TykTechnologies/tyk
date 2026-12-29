package httpclient

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/internal/crypto"
)

// External-service clients get the legacy cipher suites through getTLSConfig when the
// setting is on, and keep their HTTP/2 behaviour (not forced) either way.
func TestCreateClientLegacyTLSDefaults(t *testing.T) {
	serviceConfig := &config.ExternalServiceConfig{
		Global: config.GlobalProxyConfig{Enabled: true, HTTPProxy: "http://proxy:8080"},
	}
	for _, on := range []bool{true, false} {
		t.Run(map[bool]string{true: "legacy on", false: "legacy off"}[on], func(t *testing.T) {
			prev := crypto.LegacyTLSDefaults()
			crypto.SetLegacyTLSDefaults(on)
			t.Cleanup(func() { crypto.SetLegacyTLSDefaults(prev) })

			client, err := NewExternalHTTPClientFactory(serviceConfig, nil).CreateClient(config.ServiceTypeOAuth)
			require.NoError(t, err)
			tr, ok := client.Transport.(*http.Transport)
			require.True(t, ok)
			require.NotNil(t, tr.TLSClientConfig)
			if on {
				assert.Equal(t, crypto.LegacyCipherSuites(), tr.TLSClientConfig.CipherSuites)
			} else {
				assert.Nil(t, tr.TLSClientConfig.CipherSuites)
			}
			assert.False(t, tr.ForceAttemptHTTP2, "the setting must not change HTTP/2 negotiation")
		})
	}
}
