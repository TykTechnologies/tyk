package kv

import (
	"crypto/tls"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/internal/crypto"
	"github.com/TykTechnologies/tyk/test/tlshello"
)

// legacySuite is in the legacy_tls_defaults list and not in Go's default list.
const legacySuite = tls.TLS_RSA_WITH_AES_128_GCM_SHA256

func TestKVStoresLegacyTLSDefaults(t *testing.T) {
	stores := []struct {
		name string
		get  func(t *testing.T, addr string) error
	}{
		{
			name: "vault",
			get: func(t *testing.T, addr string) error {
				t.Helper()

				store, err := NewVault(config.VaultConfig{
					Address: "https://" + addr,
					Token:   "test",
					Timeout: 2 * time.Second,
				})
				require.NoError(t, err)

				_, err = store.Get("secret/key.value")
				return err
			},
		},
		{
			name: "consul",
			get: func(t *testing.T, addr string) error {
				t.Helper()

				store, err := NewConsul(config.ConsulConfig{
					Address: addr,
					Scheme:  "https",
				})
				require.NoError(t, err)

				_, err = store.Get("key")
				return err
			},
		},
	}

	for _, store := range stores {
		for _, legacy := range []bool{false, true} {
			t.Run(store.name+"/legacy_tls_defaults="+strconv.FormatBool(legacy), func(t *testing.T) {
				prev := crypto.LegacyTLSDefaults()
				crypto.SetLegacyTLSDefaults(legacy)
				t.Cleanup(func() { crypto.SetLegacyTLSDefaults(prev) })

				srv := tlshello.NewServer(t)

				require.Error(t, store.get(t, srv.Addr), "the test server's certificate is not trusted")
				require.Equal(t, legacy, srv.Offered(t, legacySuite))
			})
		}
	}
}
