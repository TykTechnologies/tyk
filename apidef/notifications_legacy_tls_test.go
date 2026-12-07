package apidef

import (
	"net/http"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/internal/crypto"
)

// The notification client is built on first use, after the configuration is
// loaded, so it gets the legacy TLS defaults when they are on.
func TestNotificationClientLegacyTLSDefaults(t *testing.T) {
	for _, on := range []bool{true, false} {
		t.Run(map[bool]string{true: "legacy on", false: "legacy off"}[on], func(t *testing.T) {
			prev := crypto.LegacyTLSDefaults()
			crypto.SetLegacyTLSDefaults(on)
			httpClientOnce = sync.Once{}
			t.Cleanup(func() {
				crypto.SetLegacyTLSDefaults(prev)
				httpClientOnce = sync.Once{}
			})

			tr, ok := notificationClient().Transport.(*http.Transport)
			require.True(t, ok)
			if on {
				require.NotNil(t, tr.TLSClientConfig)
				assert.Equal(t, crypto.LegacyCipherSuites(), tr.TLSClientConfig.CipherSuites)
			} else {
				assert.Nil(t, tr.TLSClientConfig)
			}
		})
	}
}
