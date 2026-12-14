package remoteconfig

import (
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/config"
)

// A new top-level config field must be classified before it can merge.
// Classify it as Cold unless it is verifiably read per request or rebuilt
// on reload.
func TestGatewayClassesCoverConfig(t *testing.T) {
	assert.Empty(t, unclassifiedKeys(TopLevelKeys()),
		"classify these config keys in gatewayClasses (internal/remoteconfig/classify.go)")
}

func TestGatewayClassesNestedPathsExist(t *testing.T) {
	var cfg config.Config
	v := reflect.ValueOf(&cfg).Elem()

	for path := range gatewayClasses {
		if !strings.Contains(path, ".") {
			continue
		}
		_, ok := fieldByJSONPath(v, strings.Split(path, "."))
		assert.True(t, ok, "classified nested path %q does not exist in config.Config", path)

		top := strings.SplitN(path, ".", 2)[0]
		assert.Equal(t, Cold, gatewayClasses[top], "nested exceptions only make sense under a cold parent: %q", path)
	}
}

// Hot fields are copied whole from the candidate, so they must not hold
// secrets.
func TestHotFieldsHoldNoSecrets(t *testing.T) {
	for _, p := range ProtectedPaths() {
		assert.Equal(t, Cold, GatewayClass(p), "protected path %q must be cold", p)
	}
}

// Hot fields are copied through JSON. The copy must be exact.
func TestHotFieldsSurviveJSONCopy(t *testing.T) {
	cfg := config.Default
	cfg.EnableJSVM = true
	cfg.ProxySSLCipherSuites = []string{"TLS_AES_128_GCM_SHA256"}
	cfg.ProxyDefaultTimeout = 2.5
	cfg.VersionHeader = "x-version"
	cfg.HttpServerOptions.EnableWebSockets = true
	cfg.HttpServerOptions.EnableStrictRoutes = true

	v := reflect.ValueOf(&cfg).Elem()
	for path, class := range gatewayClasses {
		if class != Hot {
			continue
		}
		field, ok := fieldByJSONPath(v, strings.Split(path, "."))
		if !ok {
			continue // dev-build only key
		}
		fresh := reflect.New(field.Type())
		require.NoError(t, jsonCopy(field.Interface(), fresh.Interface()), path)
		assert.Equal(t, field.Interface(), fresh.Elem().Interface(), "JSON copy of %q is not exact", path)
	}
}

func TestGatewayClass(t *testing.T) {
	assert.Equal(t, Hot, GatewayClass("enable_jsvm"))
	assert.Equal(t, Hot, GatewayClass("error_overrides.500"))
	assert.Equal(t, Cold, GatewayClass("storage.host"))
	assert.Equal(t, Cold, GatewayClass("http_server_options.read_timeout"))
	assert.Equal(t, Hot, GatewayClass("http_server_options.enable_websockets"))
	assert.Equal(t, Cold, GatewayClass("not_a_field"), "unknown paths are cold")

	assert.Equal(t, []string{"storage.host"}, ColdPaths([]string{"enable_jsvm", "storage.host"}))
	assert.Equal(t, "hot", Hot.String())
	assert.Equal(t, "cold", Cold.String())
}

func TestProtectedPaths(t *testing.T) {
	paths := ProtectedPaths()
	for _, want := range []string{
		"secret",
		"node_secret",
		"storage.password",
		"cache_storage.password",
		"slave_options.api_key",
		"security.private_certificate_encoding_secret",
		"policies.policy_connection_string",
		"kv.stores",
		"secrets",
	} {
		assert.Contains(t, paths, want)
	}

	assert.True(t, IsProtected("secret"))
	assert.True(t, IsProtected("kv.stores.vault"))
	assert.False(t, IsProtected("storage.host"))
	assert.False(t, IsProtected("secrets_extra"))
}

func TestTopLevelKeys(t *testing.T) {
	keys := TopLevelKeys()
	assert.Contains(t, keys, "enable_jsvm")
	assert.Contains(t, keys, "kv")
	assert.NotContains(t, keys, "Private", "json:\"-\" fields are not keys")
}
