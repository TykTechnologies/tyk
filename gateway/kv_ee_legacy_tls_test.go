//go:build ee || dev

package gateway

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/storage/kv"

	"github.com/TykTechnologies/tyk/internal/crypto"
	"github.com/TykTechnologies/tyk/test/tlshello"
)

// TestEnterpriseKVFactoriesTLSCipherSuites checks that the options reach the
// AWS and Azure providers, whose address can be a custom one.
func TestEnterpriseKVFactoriesTLSCipherSuites(t *testing.T) {
	// legacySuite is in the legacy_tls_defaults list and not in Go's default list.
	const legacySuite = tls.TLS_RSA_WITH_AES_128_GCM_SHA256

	stores := []struct {
		providerType kv.ProviderType
		config       func(url string) map[string]any
	}{
		{
			providerType: kv.AWS,
			config: func(url string) map[string]any {
				return map[string]any{
					"region": "eu-west-1", "endpoint": url, "timeout": "5s",
					"access_key_id": "test-access-key", "secret_access_key": "test-secret-key",
				}
			},
		},
		{
			providerType: kv.Azure,
			config: func(url string) map[string]any {
				return map[string]any{
					"vault_url": url, "credential_type": "client_secret", "timeout": "5s",
					"tenant_id": "00000000-0000-0000-0000-000000000001",
					"client_id": "00000000-0000-0000-0000-000000000002", "client_secret": "test-secret",
				}
			},
		},
	}

	for _, store := range stores {
		for _, legacy := range []bool{false, true} {
			t.Run(string(store.providerType)+"/legacy="+strconv.FormatBool(legacy), func(t *testing.T) {
				t.Setenv("AWS_CONFIG_FILE", "/dev/null")
				t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/dev/null")

				srv := tlshello.NewServer(t)

				var opts []kv.FactoryOption
				if legacy {
					opts = append(opts, kv.WithTLSCipherSuites(crypto.LegacyCipherSuites()))
				}

				raw, err := json.Marshal(store.config("https://" + srv.Addr))
				require.NoError(t, err)

				p, err := enterpriseKVFactories(opts...)[store.providerType](raw)
				require.NoError(t, err)

				if init, ok := kv.AsInitializer(p); ok {
					require.NoError(t, init.Init(context.Background()))
				}

				_, err = p.Get(context.Background(), "app-secret")
				require.Error(t, err, "the test server's certificate is not trusted")

				require.Equal(t, legacy, srv.Offered(t, legacySuite))
			})
		}
	}
}
