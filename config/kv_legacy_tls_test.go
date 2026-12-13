package config

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/storage/kv"

	"github.com/TykTechnologies/tyk/test/tlshello"
)

// legacySuite is in the legacy_tls_defaults list and not in Go's default list.
const legacySuite = tls.TLS_RSA_WITH_AES_128_GCM_SHA256

func TestLoadAndInitKVRegistryLegacyTLSDefaults(t *testing.T) {
	stores := []struct {
		name   string
		config func(addr string) string
	}{
		{
			name: "hashicorp_vault",
			config: func(addr string) string {
				return fmt.Sprintf(`{"address": "https://%s", "token": "test-token", "max_retries": 0}`, addr)
			},
		},
		{
			name: "hashicorp_consul",
			config: func(addr string) string {
				return fmt.Sprintf(`{"address": %q, "scheme": "https"}`, addr)
			},
		},
	}

	for _, store := range stores {
		for _, legacy := range []bool{false, true} {
			t.Run(store.name+"/legacy_tls_defaults="+strconv.FormatBool(legacy), func(t *testing.T) {
				srv := tlshello.NewServer(t)

				path := writeTempConf(t, fmt.Sprintf(`{
					"legacy_tls_defaults": %t,
					"kv": {"stores": {"remote": {"type": %q, "config": %s}}}
				}`, legacy, store.name, store.config(srv.Addr)))

				var conf Config
				reg, err := LoadAndInitKVRegistry(t.Context(), []string{path}, &conf, nil)
				require.NoError(t, err)
				closeRegistry(t, reg)

				remote, err := reg.GetStore("remote")
				require.NoError(t, err)

				_, err = remote.Get(t.Context(), "app/key")
				require.Error(t, err, "the test server's certificate is not trusted")

				require.Equal(t, legacy, srv.Offered(t, legacySuite))
			})
		}
	}
}

func TestKVFactories(t *testing.T) {
	t.Run("nothing to add", func(t *testing.T) {
		require.Nil(t, kvFactories(nil))
	})

	t.Run("options rebuild Vault and Consul", func(t *testing.T) {
		all := kvFactories(nil, kv.WithTLSCipherSuites([]uint16{legacySuite}))
		require.Contains(t, all, kv.Vault)
		require.Contains(t, all, kv.Consul)
	})

	t.Run("extra factories get the options", func(t *testing.T) {
		var got []kv.FactoryOption

		extra := func(opts ...kv.FactoryOption) map[kv.ProviderType]kv.ProviderFactory {
			got = opts

			return map[kv.ProviderType]kv.ProviderFactory{
				"extra": func(json.RawMessage) (kv.Provider, error) { return nil, nil },
			}
		}

		opts := []kv.FactoryOption{kv.WithTLSCipherSuites([]uint16{legacySuite})}
		all := kvFactories(extra, opts...)

		require.Len(t, got, 1)
		require.Contains(t, all, kv.ProviderType("extra"))
	})

	t.Run("without options extra factories are added alone", func(t *testing.T) {
		extra := func(...kv.FactoryOption) map[kv.ProviderType]kv.ProviderFactory {
			return map[kv.ProviderType]kv.ProviderFactory{
				"extra": func(json.RawMessage) (kv.Provider, error) { return nil, nil },
			}
		}

		all := kvFactories(extra)
		require.Len(t, all, 1)
		require.Contains(t, all, kv.ProviderType("extra"))
	})
}

func TestKVFactoryOptions(t *testing.T) {
	on, off := true, false

	require.Empty(t, kvFactoryOptions(&Config{LegacyTLSDefaults: &off}))
	require.Len(t, kvFactoryOptions(&Config{LegacyTLSDefaults: &on}), 1)
	require.Equal(t, DefaultLegacyTLSDefaults, len(kvFactoryOptions(&Config{})) == 1,
		"an unset legacy_tls_defaults uses this release's default")

	o := kv.NewFactoryOptions(kvFactoryOptions(&Config{LegacyTLSDefaults: &on})...)
	require.True(t, slices.Contains(o.TLSCipherSuites, legacySuite))
}
