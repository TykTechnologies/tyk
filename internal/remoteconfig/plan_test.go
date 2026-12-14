package remoteconfig

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/config"
)

func baselineConfig() config.Config {
	cfg := config.Default
	cfg.Secret = "baseline-secret"
	cfg.Storage.Host = "redis"
	cfg.Storage.Password = "baseline-redis-password"
	cfg.ProxySSLCipherSuites = []string{"TLS_AES_128_GCM_SHA256"}
	cfg.ErrorOverrides = apidef.ErrorOverridesMap{
		"500": {{Response: apidef.ErrorResponse{StatusCode: 500, Body: "baseline"}}},
	}
	cfg.Private.OriginalPath = "/etc/tyk/tyk.conf"
	cfg.AnalyticsConfig.IgnoredIPs = []string{"10.0.0.1"}
	cfg.LoadIgnoredIPs()
	return cfg
}

func errCode(t *testing.T, err *Error) string {
	t.Helper()
	require.NotNil(t, err)
	return err.Code
}

func TestCheckPatch(t *testing.T) {
	assert.Nil(t, CheckPatch(mustObject(t, `{"enable_jsvm":true}`)))

	err := CheckPatch(mustObject(t, `{"secret":"x","storage":{"password":"y","host":"h"}}`))
	assert.Equal(t, CodeProtectedField, errCode(t, err))
	assert.Equal(t, http.StatusUnprocessableEntity, err.HTTPStatus)
	assert.Equal(t, []Detail{
		{Field: "secret", Reason: "secret fields cannot be changed remotely"},
		{Field: "storage.password", Reason: "secret fields cannot be changed remotely"},
	}, err.Details)

	assert.Nil(t, CheckPatch(mustObject(t, `{"secret":null}`)), "removing a key is always allowed")

	err = CheckPatch(mustObject(t, `{"version_header":"env://HOME","proxy_ssl_ciphers":["vault://x"]}`))
	assert.Equal(t, CodeProtectedField, errCode(t, err))
	assert.Len(t, err.Details, 2)

	assert.Nil(t, CheckPatch(mustObject(t, `{"bundle_base_url":"file:///opt/bundles"}`)), "file:// is a normal URL")
}

func TestValidateSchema(t *testing.T) {
	assert.Nil(t, ValidateSchema(mustObject(t, `{"enable_jsvm":true,"listen_port":8080}`)))
	assert.Nil(t, ValidateSchema(mustObject(t, `{"not_in_schema":1}`)), "unknown keys are left to the strict decode")

	err := ValidateSchema(mustObject(t, `{"enable_jsvm":"yes"}`))
	assert.Equal(t, CodeSchemaViolation, errCode(t, err))
	assert.Equal(t, http.StatusBadRequest, err.HTTPStatus)
	require.NotEmpty(t, err.Details)
	assert.Equal(t, "enable_jsvm", err.Details[0].Field)
}

func TestBuildCandidate(t *testing.T) {
	base := baselineConfig()

	got, err := BuildCandidate(base, mustObject(t, `{"enable_jsvm":true,"proxy_ssl_ciphers":["TLS_AES_256_GCM_SHA384"],"http_server_options":{"enable_websockets":true}}`))
	require.Nil(t, err)
	assert.True(t, got.EnableJSVM)
	assert.Equal(t, []string{"TLS_AES_256_GCM_SHA384"}, got.ProxySSLCipherSuites)
	assert.True(t, got.HttpServerOptions.EnableWebSockets)
	assert.Equal(t, base.HttpServerOptions.ReadTimeout, got.HttpServerOptions.ReadTimeout, "nested objects merge")

	// Baseline is never modified.
	assert.False(t, base.EnableJSVM)
	assert.Equal(t, []string{"TLS_AES_128_GCM_SHA256"}, base.ProxySSLCipherSuites)

	// Fields that are not overridden keep state JSON cannot carry.
	assert.Equal(t, "/etc/tyk/tyk.conf", got.Private.OriginalPath)
	got.EnableAnalytics = true
	assert.False(t, got.StoreAnalytics("10.0.0.1"), "ignored IPs stay compiled")
	assert.True(t, got.StoreAnalytics("10.0.0.2"))
}

func TestBuildCandidate_Errors(t *testing.T) {
	base := baselineConfig()

	_, err := BuildCandidate(base, mustObject(t, `{"no_such_field":1}`))
	assert.Equal(t, CodeUnknownField, errCode(t, err))
	assert.Equal(t, "no_such_field", err.Details[0].Field)

	_, err = BuildCandidate(base, mustObject(t, `{"http_server_options":{"no_such_field":1}}`))
	assert.Equal(t, CodeUnknownField, errCode(t, err))
	assert.Equal(t, "http_server_options.no_such_field", err.Details[0].Field)

	_, err = BuildCandidate(base, mustObject(t, `{"listen_port":"eighty"}`))
	assert.Equal(t, CodeSchemaViolation, errCode(t, err))
	assert.Equal(t, http.StatusBadRequest, err.HTTPStatus)
}

func TestPrepare_HotChange(t *testing.T) {
	base := baselineConfig()
	live := base
	live.Secret = "resolved-live-secret" // e.g. resolved from env:// at start-up
	live.ListenPort = 9999               // e.g. changed by --port

	next := mustObject(t, `{"enable_jsvm":true,"version_header":"x-api-version"}`)
	plan, err := Prepare(live, base, map[string]any{}, next)
	require.Nil(t, err)

	assert.Equal(t, []string{"enable_jsvm", "version_header"}, plan.Applied)
	assert.Equal(t, []string{"enable_jsvm", "version_header"}, plan.Touched)
	assert.True(t, plan.Config.EnableJSVM)
	assert.Equal(t, "x-api-version", plan.Config.VersionHeader)

	// Untouched fields keep their live value, not the baseline value.
	assert.Equal(t, "resolved-live-secret", plan.Config.Secret)
	assert.Equal(t, 9999, plan.Config.ListenPort)
	assert.Equal(t, live.Private, plan.Config.Private)
}

func TestPrepare_ColdChangeRejected(t *testing.T) {
	base := baselineConfig()

	_, err := Prepare(base, base, map[string]any{}, mustObject(t, `{"storage":{"host":"other"},"enable_jsvm":true}`))
	assert.Equal(t, CodeRestartRequired, errCode(t, err))
	assert.Equal(t, http.StatusUnprocessableEntity, err.HTTPStatus)
	assert.Equal(t, []Detail{{Field: "storage.host", Reason: "read only at start-up; a restart is needed to change it"}}, err.Details)
}

func TestPrepare_ColdValueUnchangedIsAccepted(t *testing.T) {
	base := baselineConfig()

	plan, err := Prepare(base, base, map[string]any{}, mustObject(t, `{"storage":{"host":"redis"}}`))
	require.Nil(t, err, "setting a cold field to its current value changes nothing")
	assert.Empty(t, plan.Applied)
}

func TestPrepare_NestedHotUnderColdParent(t *testing.T) {
	base := baselineConfig()
	live := base
	live.HttpServerOptions.MinVersion = 771 // normalised at start-up

	plan, err := Prepare(live, base, map[string]any{}, mustObject(t, `{"http_server_options":{"enable_websockets":true}}`))
	require.Nil(t, err)
	assert.Equal(t, []string{"http_server_options.enable_websockets"}, plan.Applied)
	assert.True(t, plan.Config.HttpServerOptions.EnableWebSockets)
	assert.Equal(t, uint16(771), plan.Config.HttpServerOptions.MinVersion, "other cold sub-fields keep their live value")
}

func TestPrepare_RemovingOverrideRestoresBaseline(t *testing.T) {
	base := baselineConfig()
	current := mustObject(t, `{"enable_jsvm":true,"version_header":"x-v"}`)
	live, err := BuildCandidate(base, current)
	require.Nil(t, err)

	next := MergePatch(current, mustObject(t, `{"enable_jsvm":null}`))
	plan, perr := Prepare(live, base, current, next)
	require.Nil(t, perr)

	assert.Equal(t, []string{"enable_jsvm"}, plan.Applied)
	assert.False(t, plan.Config.EnableJSVM)
	assert.Equal(t, "x-v", plan.Config.VersionHeader)

	// DELETE: everything back to baseline.
	plan, perr = Prepare(live, base, current, map[string]any{})
	require.Nil(t, perr)
	assert.Equal(t, []string{"enable_jsvm", "version_header"}, plan.Applied)
	assert.False(t, plan.Config.EnableJSVM)
	assert.Equal(t, base.VersionHeader, plan.Config.VersionHeader)
}

func TestPrepare_ErrorOverridesMapReplaced(t *testing.T) {
	base := baselineConfig()

	plan, err := Prepare(base, base, map[string]any{}, mustObject(t, `{"error_overrides":{"404":[{"response":{"status_code":404,"body":"gone"}}]}}`))
	require.Nil(t, err)
	assert.Contains(t, plan.Config.ErrorOverrides, "404")
	assert.Contains(t, plan.Config.ErrorOverrides, "500", "maps merge like JSON Merge Patch objects")
	assert.Len(t, base.ErrorOverrides, 1, "baseline map is not modified")
}

func TestPrepare_ValidationErrors(t *testing.T) {
	base := baselineConfig()

	_, err := Prepare(base, base, map[string]any{}, mustObject(t, `{"enable_jsvm":"yes"}`))
	assert.Equal(t, CodeSchemaViolation, errCode(t, err))

	_, err = Prepare(base, base, map[string]any{}, mustObject(t, `{"made_up":true}`))
	assert.Equal(t, CodeUnknownField, errCode(t, err))

	_, err = Prepare(base, base, mustObject(t, `{"made_up":true}`), map[string]any{})
	assert.Equal(t, CodeApplyFailed, errCode(t, err), "invalid stored overrides are a server error")
	assert.Equal(t, http.StatusInternalServerError, err.HTTPStatus)
}

func TestPrepareStartup(t *testing.T) {
	base := baselineConfig()

	got, err := PrepareStartup(base, mustObject(t, `{"storage":{"host":"other"},"enable_jsvm":true}`))
	require.Nil(t, err, "cold fields are fine before start-up")
	assert.Equal(t, "other", got.Storage.Host)
	assert.Equal(t, "baseline-redis-password", got.Storage.Password)
	assert.True(t, got.EnableJSVM)

	_, err = PrepareStartup(base, mustObject(t, `{"secret":"x"}`))
	assert.Equal(t, CodeProtectedField, errCode(t, err))

	_, err = PrepareStartup(base, mustObject(t, `{"enable_jsvm":"yes"}`))
	assert.Equal(t, CodeSchemaViolation, errCode(t, err))
}

func TestRedact(t *testing.T) {
	cfg := baselineConfig()
	cfg.KV.Stores = nil

	doc, err := ToMap(cfg)
	require.NoError(t, err)
	Redact(doc)

	assert.Equal(t, "*REDACTED*", doc["secret"])
	assert.Equal(t, "*REDACTED*", doc["storage"].(map[string]any)["password"])
	assert.Equal(t, "redis", doc["storage"].(map[string]any)["host"])
	assert.Equal(t, "", doc["node_secret"], "empty values are left as they are")
}

func TestErrorMessage(t *testing.T) {
	err := NewError(http.StatusConflict, CodeApplyInProgress, "busy")
	assert.Equal(t, "apply_in_progress: busy", err.Error())
	assert.Equal(t, "error", err.Status)
}
