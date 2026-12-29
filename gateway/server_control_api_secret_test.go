package gateway

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/cli"
	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/header"
)

// unsetEnv removes key for the duration of the test and restores it after.
func unsetEnv(t *testing.T, key string) {
	t.Helper()
	t.Setenv(key, "")
	require.NoError(t, os.Unsetenv(key))
}

// The Gateway must refuse to start when its secret resolves to empty, however
// it got there: no key, an empty value, an empty env override, or an env://
// reference to an unset variable.
func TestInitSystemRefusesEmptySecret(t *testing.T) {
	cases := []struct {
		name           string
		conf           string
		emptyEnvSecret bool
	}{
		{name: "no secret key", conf: `{}`},
		{name: "empty secret", conf: `{"secret": ""}`},
		{name: "whitespace secret", conf: `{"secret": "   "}`},
		{name: "env override to empty", conf: `{"secret": "from-file"}`, emptyEnvSecret: true},
		{name: "env reference to unset variable", conf: `{"secret": "env://gw_secret_not_set_in_test"}`},
	}

	for _, tc := range cases {
		// A successful initSystem sets process-wide state that cannot run twice,
		// so stop at the first failure.
		if !t.Run(tc.name, func(t *testing.T) {
			cli.InitTest(t, nil)

			unsetEnv(t, "TYK_SECRET_GW_SECRET_NOT_SET_IN_TEST")
			if tc.emptyEnvSecret {
				t.Setenv("TYK_GW_SECRET", "")
			} else {
				unsetEnv(t, "TYK_GW_SECRET")
			}
			// Without the check, startup carries on; give it Redis and templates so
			// the first case fails on a missing error rather than exiting the process.
			t.Setenv("TYK_GW_STORAGE_TYPE", "redis")
			t.Setenv("TYK_GW_TEMPLATEPATH", filepath.Join("..", "templates"))

			path := filepath.Join(t.TempDir(), "tyk.conf")
			require.NoError(t, os.WriteFile(path, []byte(tc.conf), 0o600))

			prev := confPaths
			confPaths = []string{path}
			t.Cleanup(func() { confPaths = prev })

			gw := NewGateway(config.Config{}, t.Context())
			err := gw.initSystem()

			require.ErrorIs(t, err, errNoSecret)
			assert.Contains(t, err.Error(), "TYK_GW_SECRET")
		}) {
			return
		}
	}
}

func TestValidateSecret(t *testing.T) {
	assert.ErrorIs(t, validateSecret(config.Config{}), errNoSecret)
	assert.ErrorIs(t, validateSecret(config.Config{Secret: " \t\n"}), errNoSecret)
	assert.ErrorIs(t, validateSecret(config.Config{Secret: config.PublishedDefaultSecret}), errPublishedDefaultSecret)
	assert.NoError(t, validateSecret(config.Config{Secret: "s3cr3t"}))
}

// The secret published in example configurations is as good as none, so the
// Gateway must refuse to start with it, whether it comes from the file or the
// environment.
func TestInitSystemRefusesPublishedDefaultSecret(t *testing.T) {
	cases := []struct {
		name      string
		conf      string
		envSecret string
	}{
		{name: "in tyk.conf", conf: `{"secret": "` + config.PublishedDefaultSecret + `"}`},
		{name: "in TYK_GW_SECRET", conf: `{"secret": "from-file"}`, envSecret: config.PublishedDefaultSecret},
	}

	for _, tc := range cases {
		if !t.Run(tc.name, func(t *testing.T) {
			cli.InitTest(t, nil)

			if tc.envSecret != "" {
				t.Setenv("TYK_GW_SECRET", tc.envSecret)
			} else {
				unsetEnv(t, "TYK_GW_SECRET")
			}
			t.Setenv("TYK_GW_STORAGE_TYPE", "redis")
			t.Setenv("TYK_GW_TEMPLATEPATH", filepath.Join("..", "templates"))

			path := filepath.Join(t.TempDir(), "tyk.conf")
			require.NoError(t, os.WriteFile(path, []byte(tc.conf), 0o600))

			prev := confPaths
			confPaths = []string{path}
			t.Cleanup(func() { confPaths = prev })

			gw := NewGateway(config.Config{}, t.Context())
			err := gw.initSystem()

			require.ErrorIs(t, err, errPublishedDefaultSecret)
			assert.Contains(t, err.Error(), "TYK_GW_SECRET")
		}) {
			return
		}
	}
}

// With no config file, the Gateway writes a default one. It must not contain
// the published secret, so the operator has to set their own.
func TestDefaultConfigHasNoPublishedSecret(t *testing.T) {
	assert.Empty(t, config.Default.Secret)

	unsetEnv(t, "TYK_GW_SECRET")
	path := filepath.Join(t.TempDir(), "tyk.conf")
	var conf config.Config
	require.NoError(t, config.WriteDefault(path, &conf))

	written, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.NotContains(t, string(written), config.PublishedDefaultSecret)
	assert.ErrorIs(t, validateSecret(conf), errNoSecret)
}

// Defence in depth: should an empty secret ever reach the request path, a
// missing or empty X-Tyk-Authorization header must still be refused.
func TestCheckIsAPIOwnerSecret(t *testing.T) {
	cases := []struct {
		name       string
		secret     string
		sendHeader bool
		header     string
		want       int
	}{
		{"empty secret, no header", "", false, "", http.StatusForbidden},
		{"empty secret, empty header", "", true, "", http.StatusForbidden},
		{"empty secret, some header", "", true, "anything", http.StatusForbidden},
		{"whitespace secret, matching header", "   ", true, "   ", http.StatusForbidden},
		{"valid secret, correct header", "s3cr3t", true, "s3cr3t", http.StatusOK},
		{"valid secret, wrong header", "s3cr3t", true, "nope", http.StatusForbidden},
		{"valid secret, no header", "s3cr3t", false, "", http.StatusForbidden},
		{"published default secret, matching header", config.PublishedDefaultSecret, true, config.PublishedDefaultSecret, http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gw := NewGateway(config.Config{Secret: tc.secret}, t.Context())
			next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			})
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/tyk/apis", nil)
			if tc.sendHeader {
				req.Header.Set(header.XTykAuthorization, tc.header)
			}
			gw.checkIsAPIOwner(next).ServeHTTP(rec, req)
			assert.Equal(t, tc.want, rec.Code)
		})
	}
}

// The mounted Control API refuses unauthenticated requests whatever the secret,
// and the liveness and readiness probes stay reachable.
func TestLoadControlAPIEndpointsSecret(t *testing.T) {
	for _, secret := range []string{"", "s3cr3t"} {
		t.Run("secret="+secret, func(t *testing.T) {
			cli.InitTest(t, nil)
			gw := NewGateway(config.Config{
				Secret:                     secret,
				HealthCheckEndpointName:    "hello",
				ReadinessCheckEndpointName: "ready",
			}, t.Context())
			router := mux.NewRouter()
			gw.loadControlAPIEndpoints(router)

			serve := func(path string) int {
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
				return rec.Code
			}

			assert.Equal(t, http.StatusForbidden, serve("/tyk/apis"))
			assert.Equal(t, http.StatusOK, serve("/hello"))
			assert.NotEqual(t, http.StatusNotFound, serve("/ready"))
		})
	}
}
