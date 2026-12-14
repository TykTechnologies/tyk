//go:build remoteconfig

package gateway

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/header"
	"github.com/TykTechnologies/tyk/internal/remoteconfig"
	"github.com/TykTechnologies/tyk/test"
)

const remoteConfigPath = "/tyk/remote_config"

// startRemoteConfigTest starts a gateway with the remote config endpoint
// enabled and one protected API loaded from a dedicated app_path, so that
// reloads triggered by the endpoint keep the API. It returns the test server
// and the overrides file location.
func startRemoteConfigTest(t *testing.T, genConf ...func(*config.Config)) (*Test, string) {
	t.Helper()

	overridesFile := filepath.Join(t.TempDir(), "overrides.json")
	t.Setenv(remoteConfigEnabledEnv, "true")
	t.Setenv(remoteConfigPathEnv, overridesFile)

	appPath := t.TempDir()
	ts := StartTest(func(c *config.Config) {
		c.AppPath = appPath
		c.HideGeneratorHeader = false
		for _, fn := range genConf {
			fn(c)
		}
	})
	t.Cleanup(ts.Close)

	specs := BuildAPI(func(spec *APISpec) {
		spec.APIID = "remote-config-api"
		spec.Proxy.ListenPath = "/rc/"
		spec.UseKeylessAccess = false
		spec.UseStandardAuth = true
	})
	ts.Gw.writeSpecFiles(specs, appPath)
	ts.Gw.DoReload()

	return ts, overridesFile
}

type remoteConfigBody struct {
	Component string           `json:"component"`
	Version   string           `json:"version"`
	Applied   []string         `json:"applied"`
	Overrides map[string]any   `json:"overrides"`
	Effective map[string]any   `json:"effective"`
	Status    string           `json:"status"`
	Code      string           `json:"code"`
	Message   string           `json:"message"`
	Details   []map[string]any `json:"details"`
}

func remoteConfigCall(t *testing.T, ts *Test, method, body string, code int, headers ...map[string]string) remoteConfigBody {
	t.Helper()

	h := map[string]string{header.ContentType: "application/merge-patch+json"}
	for _, extra := range headers {
		for k, v := range extra {
			h[k] = v
		}
	}

	tc := test.TestCase{Method: method, Path: remoteConfigPath, AdminAuth: true, Headers: h, Code: code}
	if body != "" {
		tc.Data = body
	}
	resp, err := ts.Run(t, tc)
	require.NoError(t, err)

	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	var out remoteConfigBody
	require.NoError(t, json.Unmarshal(raw, &out), string(raw))
	return out
}

// protectedAPIRequest hits the API without a key. The 401 error response
// carries X-Generator unless hide_generator_header is set, which the
// middleware reads from APISpec.GlobalConfig: this proves the API was rebuilt
// with the new configuration.
func protectedAPIRequest(t *testing.T, ts *Test, generatorHeader bool) {
	t.Helper()
	tc := test.TestCase{Path: "/rc/", Code: http.StatusUnauthorized}
	if generatorHeader {
		tc.HeadersMatch = map[string]string{header.XGenerator: "tyk.io"}
	} else {
		tc.HeadersNotMatch = map[string]string{header.XGenerator: "tyk.io"}
	}
	_, _ = ts.Run(t, tc)
}

func readOverridesFile(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(data, &doc))
	return doc
}

func TestRemoteConfig_DisabledWithoutEnv(t *testing.T) {
	t.Setenv(remoteConfigEnabledEnv, "false")
	ts := StartTest(nil)
	defer ts.Close()

	_, _ = ts.Run(t, test.TestCase{Method: http.MethodGet, Path: remoteConfigPath, AdminAuth: true, Code: http.StatusNotFound})
}

func TestRemoteConfig_DisabledWithoutSecret(t *testing.T) {
	t.Setenv(remoteConfigEnabledEnv, "true")
	t.Setenv(remoteConfigPathEnv, filepath.Join(t.TempDir(), "overrides.json"))
	ts := StartTest(func(c *config.Config) { c.Secret = "" })
	defer ts.Close()

	_, _ = ts.Run(t, test.TestCase{Method: http.MethodGet, Path: remoteConfigPath, AdminAuth: true, Code: http.StatusNotFound})
}

func TestRemoteConfig_AuthRequired(t *testing.T) {
	ts, _ := startRemoteConfigTest(t)

	_, _ = ts.Run(t,
		test.TestCase{Method: http.MethodGet, Path: remoteConfigPath, Code: http.StatusForbidden},
		test.TestCase{Method: http.MethodGet, Path: remoteConfigPath, Headers: map[string]string{header.XTykAuthorization: "wrong"}, Code: http.StatusForbidden},
		test.TestCase{Method: http.MethodPatch, Path: remoteConfigPath, Data: `{"version_header":"x-v"}`, Code: http.StatusForbidden},
		test.TestCase{Method: http.MethodDelete, Path: remoteConfigPath, Code: http.StatusForbidden},
	)
	assert.Empty(t, ts.Gw.GetConfig().VersionHeader)
}

func TestRemoteConfig_Get(t *testing.T) {
	ts, _ := startRemoteConfigTest(t)

	got := remoteConfigCall(t, ts, http.MethodGet, "", http.StatusOK)
	assert.Equal(t, "gateway", got.Component)
	assert.Equal(t, VERSION, got.Version)
	assert.Empty(t, got.Applied)
	assert.Empty(t, got.Overrides)
	assert.Equal(t, "*REDACTED*", got.Effective["secret"], "secrets are redacted")
	assert.EqualValues(t, ts.Gw.GetConfig().ListenPort, got.Effective["listen_port"])

	_, _ = ts.Run(t, test.TestCase{Method: http.MethodPost, Path: remoteConfigPath, AdminAuth: true, Code: http.StatusMethodNotAllowed})
}

func TestRemoteConfig_PatchHotFieldEndToEnd(t *testing.T) {
	ts, overridesFile := startRemoteConfigTest(t)

	protectedAPIRequest(t, ts, true)

	got := remoteConfigCall(t, ts, http.MethodPatch, `{"hide_generator_header":true,"version_header":"x-api-version"}`, http.StatusOK)
	assert.Equal(t, []string{"hide_generator_header", "version_header"}, got.Applied)
	assert.Equal(t, map[string]any{"hide_generator_header": true, "version_header": "x-api-version"}, got.Overrides)
	assert.Equal(t, true, got.Effective["hide_generator_header"])

	assert.True(t, ts.Gw.GetConfig().HideGeneratorHeader)
	protectedAPIRequest(t, ts, false)
	assert.Equal(t, got.Overrides, readOverridesFile(t, overridesFile), "overrides are persisted")

	// Same patch again: nothing changes, nothing reloads.
	got = remoteConfigCall(t, ts, http.MethodPatch, `{"hide_generator_header":true}`, http.StatusOK)
	assert.Empty(t, got.Applied)

	// null removes one override; the field returns to its baseline value.
	got = remoteConfigCall(t, ts, http.MethodPatch, `{"hide_generator_header":null}`, http.StatusOK)
	assert.Equal(t, []string{"hide_generator_header"}, got.Applied)
	assert.Equal(t, map[string]any{"version_header": "x-api-version"}, got.Overrides)
	protectedAPIRequest(t, ts, true)

	// DELETE clears everything and removes the file.
	got = remoteConfigCall(t, ts, http.MethodDelete, "", http.StatusOK)
	assert.Equal(t, []string{"version_header"}, got.Applied)
	assert.Empty(t, got.Overrides)
	assert.Empty(t, ts.Gw.GetConfig().VersionHeader)
	_, err := os.Stat(overridesFile)
	assert.True(t, os.IsNotExist(err))

	// The API is still served after every reload.
	protectedAPIRequest(t, ts, true)
}

func TestRemoteConfig_NestedHotField(t *testing.T) {
	ts, _ := startRemoteConfigTest(t, func(c *config.Config) {
		c.HttpServerOptions.ReadTimeout = 77
	})

	got := remoteConfigCall(t, ts, http.MethodPatch, `{"http_server_options":{"enable_websockets":true}}`, http.StatusOK)
	assert.Equal(t, []string{"http_server_options.enable_websockets"}, got.Applied)
	assert.True(t, ts.Gw.GetConfig().HttpServerOptions.EnableWebSockets)
	assert.Equal(t, 77, ts.Gw.GetConfig().HttpServerOptions.ReadTimeout)

	got = remoteConfigCall(t, ts, http.MethodPatch, `{"http_server_options":{"read_timeout":5}}`, http.StatusUnprocessableEntity)
	assert.Equal(t, "restart_required", got.Code)
}

func TestRemoteConfig_ErrorOverridesRecompiled(t *testing.T) {
	ts, _ := startRemoteConfigTest(t)

	remoteConfigCall(t, ts, http.MethodPatch, `{"error_overrides":{"401":[{"response":{"status_code":418,"body":"{\"teapot\":true}"}}]}}`, http.StatusOK)
	require.NotNil(t, ts.Gw.GetCompiledErrorOverrides())
	_, _ = ts.Run(t, test.TestCase{Path: "/rc/", Code: 418, BodyMatch: "teapot"})

	remoteConfigCall(t, ts, http.MethodDelete, "", http.StatusOK)
	assert.Nil(t, ts.Gw.GetCompiledErrorOverrides())
	_, _ = ts.Run(t, test.TestCase{Path: "/rc/", Code: http.StatusUnauthorized})
}

func TestRemoteConfig_RequestErrors(t *testing.T) {
	ts, overridesFile := startRemoteConfigTest(t)

	cases := []struct {
		name    string
		body    string
		headers map[string]string
		code    int
		errCode string
	}{
		{"wrong media type", `{"enable_jsvm":true}`, map[string]string{header.ContentType: "text/plain"}, http.StatusUnsupportedMediaType, "unsupported_media_type"},
		{"missing media type", `{"enable_jsvm":true}`, map[string]string{header.ContentType: ""}, http.StatusUnsupportedMediaType, "unsupported_media_type"},
		{"malformed json", `{"enable_jsvm":`, nil, http.StatusBadRequest, "invalid_json"},
		{"array body", `[1,2]`, nil, http.StatusBadRequest, "invalid_json"},
		{"too large", `{"version_header":"` + strings.Repeat("a", remoteConfigMaxBodyBytes) + `"}`, nil, http.StatusRequestEntityTooLarge, "payload_too_large"},
		{"unknown field", `{"no_such_field":1}`, nil, http.StatusBadRequest, "unknown_field"},
		{"unknown nested field", `{"http_server_options":{"no_such_field":1}}`, nil, http.StatusBadRequest, "unknown_field"},
		{"schema violation", `{"enable_jsvm":"yes"}`, nil, http.StatusBadRequest, "schema_violation"},
		{"protected secret", `{"secret":"new"}`, nil, http.StatusUnprocessableEntity, "protected_field"},
		{"protected nested secret", `{"storage":{"password":"x"}}`, nil, http.StatusUnprocessableEntity, "protected_field"},
		{"secret store reference", `{"version_header":"env://HOME"}`, nil, http.StatusUnprocessableEntity, "protected_field"},
		{"cold field", `{"storage":{"host":"elsewhere"}}`, nil, http.StatusUnprocessableEntity, "restart_required"},
		{"cold port", `{"listen_port":1}`, nil, http.StatusUnprocessableEntity, "restart_required"},
	}

	before := ts.Gw.GetConfig()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := remoteConfigCall(t, ts, http.MethodPatch, tc.body, tc.code, tc.headers)
			assert.Equal(t, "error", got.Status)
			assert.Equal(t, tc.errCode, got.Code)
			assert.NotEmpty(t, got.Message)
		})
	}

	after := ts.Gw.GetConfig()
	assert.Equal(t, before.Secret, after.Secret)
	assert.Equal(t, before.Storage, after.Storage)
	assert.Equal(t, before.ListenPort, after.ListenPort)
	assert.Equal(t, before.EnableJSVM, after.EnableJSVM)

	got := remoteConfigCall(t, ts, http.MethodGet, "", http.StatusOK)
	assert.Empty(t, got.Overrides, "failed requests store nothing")
	_, err := os.Stat(overridesFile)
	assert.True(t, os.IsNotExist(err))
}

func TestRemoteConfig_ConcurrentApply(t *testing.T) {
	ts, _ := startRemoteConfigTest(t)

	ts.Gw.remoteConfig.applyMu.Lock()
	got := remoteConfigCall(t, ts, http.MethodPatch, `{"version_header":"x-v"}`, http.StatusConflict)
	ts.Gw.remoteConfig.applyMu.Unlock()

	assert.Equal(t, "apply_in_progress", got.Code)
	assert.Empty(t, ts.Gw.GetConfig().VersionHeader)

	remoteConfigCall(t, ts, http.MethodPatch, `{"version_header":"x-v"}`, http.StatusOK)
	assert.Equal(t, "x-v", ts.Gw.GetConfig().VersionHeader)
}

func TestRemoteConfig_RollbackOnReloadFailure(t *testing.T) {
	ts, overridesFile := startRemoteConfigTest(t)

	failures := 0
	ts.Gw.remoteConfig.reload = func() error {
		if failures == 0 {
			failures++
			return errors.New("simulated reload failure")
		}
		return ts.Gw.DoReloadWithError()
	}

	got := remoteConfigCall(t, ts, http.MethodPatch, `{"hide_generator_header":true}`, http.StatusInternalServerError)
	assert.Equal(t, "apply_failed", got.Code)

	assert.False(t, ts.Gw.GetConfig().HideGeneratorHeader, "config is rolled back")
	protectedAPIRequest(t, ts, true)
	_, err := os.Stat(overridesFile)
	assert.True(t, os.IsNotExist(err), "nothing is persisted")

	got = remoteConfigCall(t, ts, http.MethodGet, "", http.StatusOK)
	assert.Empty(t, got.Overrides)
}

func TestRemoteConfig_RollbackOnPersistFailure(t *testing.T) {
	ts, _ := startRemoteConfigTest(t)

	// Point the store at a directory that does not exist.
	ts.Gw.remoteConfig.mu.Lock()
	ts.Gw.remoteConfig.store = remoteconfig.NewStore(filepath.Join(t.TempDir(), "missing", "overrides.json"))
	ts.Gw.remoteConfig.mu.Unlock()

	got := remoteConfigCall(t, ts, http.MethodPatch, `{"hide_generator_header":true}`, http.StatusInternalServerError)
	assert.Equal(t, "persist_failed", got.Code)
	assert.False(t, ts.Gw.GetConfig().HideGeneratorHeader, "config is rolled back")
	protectedAPIRequest(t, ts, true)
}

func TestRemoteConfig_PreservesUntouchedLiveValues(t *testing.T) {
	ts, _ := startRemoteConfigTest(t)

	// Simulate start-up state that differs from the baseline, such as a
	// resolved secret or a normalised value.
	live := ts.Gw.GetConfig()
	live.ProxySSLMinVersion = 771
	ts.Gw.SetConfig(live)

	remoteConfigCall(t, ts, http.MethodPatch, `{"version_header":"x-v"}`, http.StatusOK)

	after := ts.Gw.GetConfig()
	assert.Equal(t, "x-v", after.VersionHeader)
	assert.Equal(t, uint16(771), after.ProxySSLMinVersion, "fields outside the patch keep their live value")
	assert.Equal(t, live.Secret, after.Secret)
	assert.Equal(t, live.Private, after.Private)
}

func TestRemoteConfig_ProxyTLSVersionsNormalised(t *testing.T) {
	ts, _ := startRemoteConfigTest(t)

	remoteConfigCall(t, ts, http.MethodPatch, `{"proxy_ssl_max_version":771}`, http.StatusOK)
	after := ts.Gw.GetConfig()
	assert.Equal(t, uint16(771), after.ProxySSLMaxVersion)
	assert.NotZero(t, after.ProxySSLMinVersion, "the TLS range is resolved like at start-up")

	got := remoteConfigCall(t, ts, http.MethodPatch, `{"proxy_ssl_min_version":772,"proxy_ssl_max_version":771}`, http.StatusBadRequest)
	assert.Equal(t, "schema_violation", got.Code)
}

func TestRemoteConfigStartup(t *testing.T) {
	writeFile := func(t *testing.T, content string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "overrides.json")
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		return path
	}

	base := config.Config{Secret: "s", ListenPort: 8080}
	base.Storage.Host = "redis"

	t.Run("disabled", func(t *testing.T) {
		t.Setenv(remoteConfigEnabledEnv, "")
		t.Setenv(remoteConfigPathEnv, writeFile(t, `{"enable_jsvm":true}`))
		gw := &Gateway{}
		assert.Equal(t, base, gw.remoteConfigStartup(base))
	})

	t.Run("applies overrides over file and env, cold fields included", func(t *testing.T) {
		t.Setenv(remoteConfigEnabledEnv, "true")
		t.Setenv(remoteConfigPathEnv, writeFile(t, `{"enable_jsvm":true,"storage":{"host":"other"}}`))
		gw := &Gateway{}
		got := gw.remoteConfigStartup(base)
		assert.True(t, got.EnableJSVM)
		assert.Equal(t, "other", got.Storage.Host)
		assert.Equal(t, base, gw.remoteConfig.baseline, "the baseline excludes overrides")
		assert.Len(t, gw.remoteConfig.overrides, 2)
	})

	t.Run("protected fields in the file are ignored", func(t *testing.T) {
		t.Setenv(remoteConfigEnabledEnv, "true")
		t.Setenv(remoteConfigPathEnv, writeFile(t, `{"secret":"stolen","enable_jsvm":true}`))
		gw := &Gateway{}
		got := gw.remoteConfigStartup(base)
		assert.Equal(t, base, got)
		assert.Empty(t, gw.remoteConfig.overrides)
	})

	t.Run("corrupt file is ignored", func(t *testing.T) {
		t.Setenv(remoteConfigEnabledEnv, "true")
		t.Setenv(remoteConfigPathEnv, writeFile(t, `{broken`))
		gw := &Gateway{}
		assert.Equal(t, base, gw.remoteConfigStartup(base))
	})

	t.Run("default path sits next to the config file", func(t *testing.T) {
		t.Setenv(remoteConfigPathEnv, "")
		conf := config.Config{}
		conf.Private.OriginalPath = "/etc/tyk/tyk.conf"
		assert.Equal(t, "/etc/tyk/remote_config.overrides.json", remoteConfigStorePath(conf))
		assert.Equal(t, remoteConfigDefaultFile, remoteConfigStorePath(config.Config{}))
	})
}
