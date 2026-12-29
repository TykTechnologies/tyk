package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLegacyTLSDefaultsEnabled(t *testing.T) {
	on, off := true, false
	tests := []struct {
		name string
		val  *bool
		want bool
	}{
		{name: "not set: release default", val: nil, want: DefaultLegacyTLSDefaults},
		{name: "set true", val: &on, want: true},
		{name: "set false", val: &off, want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := Config{LegacyTLSDefaults: tc.val}
			assert.Equal(t, tc.want, c.LegacyTLSDefaultsEnabled())
		})
	}
}

func TestLegacyTLSDefaultsLoad(t *testing.T) {
	tests := []struct {
		name string
		file string // config file content; empty means no file
		env  map[string]string
		want bool
	}{
		{name: "file without the key: release default", file: `{}`, want: DefaultLegacyTLSDefaults},
		{name: "file true", file: `{"legacy_tls_defaults": true}`, want: true},
		{name: "file false", file: `{"legacy_tls_defaults": false}`, want: false},
		{name: "env true overrides file false", file: `{"legacy_tls_defaults": false}`, env: map[string]string{"TYK_GW_LEGACYTLSDEFAULTS": "true"}, want: true},
		{name: "env false overrides file true", file: `{"legacy_tls_defaults": true}`, env: map[string]string{"TYK_GW_LEGACYTLSDEFAULTS": "false"}, want: false},
		{name: "omit config file: release default", file: `{"legacy_tls_defaults": true}`, env: map[string]string{"TYK_GW_OMITCONFIGFILE": "true"}, want: DefaultLegacyTLSDefaults},
		{name: "omit config file with env true", file: `{}`, env: map[string]string{"TYK_GW_OMITCONFIGFILE": "true", "TYK_GW_LEGACYTLSDEFAULTS": "true"}, want: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			path := filepath.Join(t.TempDir(), "tyk.conf")
			require.NoError(t, os.WriteFile(path, []byte(tc.file), 0o600))

			var conf Config
			require.NoError(t, Load([]string{path}, &conf))
			assert.Equal(t, tc.want, conf.LegacyTLSDefaultsEnabled())
		})
	}
}
