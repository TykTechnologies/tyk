package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	kvlib "github.com/TykTechnologies/storage/kv"

	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/internal/model"
	"github.com/TykTechnologies/tyk/rpc"
)

// newEnvReferenceLoader returns a loader whose gateway carries the default
// KV stores, so env:// resolves through the default env store.
func newEnvReferenceLoader(t *testing.T) APIDefinitionLoader {
	t.Helper()

	gw := NewGateway(config.Config{}, t.Context())

	return APIDefinitionLoader{Gw: gw}
}

// newLegacyEnvReferenceLoader returns a loader with allow_unsafe_no_env_prefix
// set, so env:// in API definitions reads the raw variable name.
func newLegacyEnvReferenceLoader(t *testing.T) APIDefinitionLoader {
	t.Helper()

	gw := NewGateway(config.Config{AllowUnsafeNoEnvPrefix: true}, t.Context())

	return APIDefinitionLoader{Gw: gw}
}

// withEnvStore replaces the gateway's env store with one built from cfg, the
// same as an operator redefining "env" under kv.stores in tyk.conf.
func withEnvStore(t *testing.T, l APIDefinitionLoader, cfg map[string]any) {
	t.Helper()

	raw, err := json.Marshal(cfg)
	require.NoError(t, err)

	installKVRegistry(t, l.Gw, map[string]kvlib.StoreConfig{
		"env": {Type: kvlib.Env, Config: raw},
	}, nil)
}

func resolveField(t *testing.T, l APIDefinitionLoader, ref string) string {
	t.Helper()

	in, err := json.Marshal(map[string]string{"v": ref})
	require.NoError(t, err)

	var out map[string]string
	require.NoError(t, json.Unmarshal(l.replaceSecrets(in), &out), "output must stay valid JSON")

	return out["v"]
}

func TestEnvReference_DefaultStoreReadsPrefixedVariable(t *testing.T) {
	t.Setenv("TYK_SECRET_DBPASS", "s3cret")
	t.Setenv("TYK_SECRET_GREETING", "Grüße, 你好")

	l := newEnvReferenceLoader(t)

	assert.Equal(t, "s3cret", resolveField(t, l, "env://dbpass"), "lower-case name is upper-cased and prefixed")
	assert.Equal(t, "s3cret", resolveField(t, l, "env://DBPASS"), "upper-case name is prefixed")
	assert.Equal(t, "Grüße, 你好", resolveField(t, l, "env://greeting"), "non-ASCII value is preserved")
}

func TestEnvReference_ChangedVariableIsReadOnNextLoad(t *testing.T) {
	// The same definition loaded twice must pick up a changed value, for
	// example after a secret rotation and an API reload.
	l := newEnvReferenceLoader(t)

	t.Setenv("TYK_SECRET_ROTATED", "first")
	assert.Equal(t, "first", resolveField(t, l, "env://rotated"))

	t.Setenv("TYK_SECRET_ROTATED", "second")
	assert.Equal(t, "second", resolveField(t, l, "env://rotated"))
}

func TestEnvReference_DefaultStoreDoesNotReadUnprefixedVariable(t *testing.T) {
	t.Setenv("AWS_SECRET_ACCESS_KEY", "leak-me-123")

	l := newEnvReferenceLoader(t)

	got := resolveField(t, l, "env://AWS_SECRET_ACCESS_KEY")
	assert.NotContains(t, got, "leak-me-123")
	assert.Equal(t, "env://AWS_SECRET_ACCESS_KEY", got, "an unresolved reference stays as literal text")
}

func TestEnvReference_FullPrefixedNameIsNotDoublePrefixed(t *testing.T) {
	// env://TYK_SECRET_DBPASS reads TYK_SECRET_TYK_SECRET_DBPASS, which is
	// unset, so the reference stays literal. Customers drop the prefix.
	t.Setenv("TYK_SECRET_DBPASS", "s3cret")

	l := newEnvReferenceLoader(t)

	assert.Equal(t, "env://TYK_SECRET_DBPASS", resolveField(t, l, "env://TYK_SECRET_DBPASS"))
}

func TestEnvReference_OperatorPrefix(t *testing.T) {
	t.Setenv("APP_SECRET_DBPASS", "abc")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "leak-me-123")
	t.Setenv("TYK_SECRET_DBPASS", "default-prefix-value")

	l := newEnvReferenceLoader(t)
	withEnvStore(t, l, map[string]any{"prefix": "APP_SECRET_", "uppercase": true})

	assert.Equal(t, "abc", resolveField(t, l, "env://dbpass"))
	assert.Equal(t, "env://AWS_SECRET_ACCESS_KEY", resolveField(t, l, "env://AWS_SECRET_ACCESS_KEY"))
}

func TestEnvReference_LegacyModeReadsRawName(t *testing.T) {
	t.Setenv("MY_token", "tok-789")

	l := newLegacyEnvReferenceLoader(t)

	assert.Equal(t, "tok-789", resolveField(t, l, "env://MY_token"), "legacy mode reads the name exactly as written")
}

func TestEnvReference_LegacyModeChangesOnlyAPIDefinitionEnvReferences(t *testing.T) {
	t.Setenv("TYK_SECRET_DBPASS", "prefixed-value")
	t.Setenv("dbpass", "raw-value")

	l := newLegacyEnvReferenceLoader(t)

	assert.Equal(t, "raw-value", resolveField(t, l, "env://dbpass"), "env:// in an API definition reads the raw name")
	assert.Equal(t, "prefixed-value", resolveField(t, l, "$kv{env:dbpass}"), "$kv{env:} keeps using the env store")

	got, err := l.Gw.kvStore("env://dbpass")
	require.NoError(t, err)
	assert.Equal(t, "prefixed-value", got, "env:// in tyk.conf keeps using the env store")
}

func TestEnvReference_LegacyFlagZeroValueChangesNothing(t *testing.T) {
	t.Setenv("TYK_SECRET_DBPASS", "prefixed-value")
	t.Setenv("dbpass", "raw-value")

	unset := newEnvReferenceLoader(t)
	explicitFalse := APIDefinitionLoader{Gw: NewGateway(config.Config{AllowUnsafeNoEnvPrefix: false}, t.Context())}

	for name, l := range map[string]APIDefinitionLoader{"unset": unset, "false": explicitFalse} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, "prefixed-value", resolveField(t, l, "env://dbpass"))
		})
	}
}

func TestEnvReference_EmptyPrefixWithoutOptInReadsNothing(t *testing.T) {
	t.Setenv("MY_TOKEN", "tok-789")

	l := newEnvReferenceLoader(t)
	withEnvStore(t, l, map[string]any{"prefix": ""})

	assert.Equal(t, "env://MY_TOKEN", resolveField(t, l, "env://MY_TOKEN"))
}

func TestEnvReference_OverlappingNamesResolveIndependently(t *testing.T) {
	t.Setenv("TYK_SECRET_FOO", "foo-value")
	t.Setenv("TYK_SECRET_FOO_BAR", "foobar-value")

	l := newEnvReferenceLoader(t)

	in := []byte(`{"a":"env://FOO","b":"env://FOO_BAR","c":"x-env://FOO_BAR-y"}`)

	var out map[string]string
	require.NoError(t, json.Unmarshal(l.replaceSecrets(in), &out))

	assert.Equal(t, "foo-value", out["a"])
	assert.Equal(t, "foobar-value", out["b"])
	assert.Equal(t, "x-foobar-value-y", out["c"])
}

func TestEnvReference_OverlappingNamesResolveIndependently_InLegacyMode(t *testing.T) {
	// Legacy mode reads both names today, so this isolates the replacement
	// order: replacing env://FOO first must not rewrite env://FOO_BAR.
	t.Setenv("FOO", "foo-value")
	t.Setenv("FOO_BAR", "foobar-value")

	l := newLegacyEnvReferenceLoader(t)

	var out map[string]string
	require.NoError(t, json.Unmarshal(l.replaceSecrets([]byte(`{"a":"env://FOO","b":"env://FOO_BAR"}`)), &out))

	assert.Equal(t, "foo-value", out["a"])
	assert.Equal(t, "foobar-value", out["b"])
}

func TestEnvReference_NameStopsAtFirstNonNameCharacter(t *testing.T) {
	t.Setenv("TYK_SECRET_FOO", "foo-value")

	l := newEnvReferenceLoader(t)

	assert.Equal(t, "foo-value/../BAR", resolveField(t, l, "env://FOO/../BAR"))
	assert.Equal(t, "foo-value?x", resolveField(t, l, "env://FOO?x"))
	assert.Equal(t, "https://foo-value/v1", resolveField(t, l, "https://env://FOO/v1"))
}

func TestEnvReference_NameStopsAtFirstNonNameCharacter_InLegacyMode(t *testing.T) {
	// In legacy mode any name is read, so the name pattern is the only thing
	// stopping a lookup of a variable whose name contains "/" or "?".
	t.Setenv("FOO", "foo-value")
	t.Setenv("FOO/../BAR", "must-not-be-read")

	l := newLegacyEnvReferenceLoader(t)

	got := resolveField(t, l, "env://FOO/../BAR")
	assert.NotContains(t, got, "must-not-be-read")
	assert.Equal(t, "foo-value/../BAR", got)
}

func TestEnvReference_UnresolvedReferenceLogsWarningWithoutValue(t *testing.T) {
	t.Setenv("TYK_SECRET_PRESENT", "present-value")
	t.Setenv("MISSING", "raw-value-must-not-be-logged")

	// Other gateway tests lower the shared logger's level; make sure warnings
	// reach the hook, and put the level back afterwards.
	logger := log.AsLogrus()
	prevLevel := logger.GetLevel()
	logger.SetLevel(logrus.WarnLevel)
	t.Cleanup(func() { logger.SetLevel(prevLevel) })

	hook := logrustest.NewLocal(logger)
	defer hook.Reset()

	l := newEnvReferenceLoader(t)
	hook.Reset()

	out := l.replaceSecrets([]byte(`{"a":"env://MISSING","b":"env://MISSING","c":"env://PRESENT"}`))
	assert.Contains(t, string(out), "env://MISSING")

	var warnings []*logrus.Entry
	for _, e := range hook.AllEntries() {
		if e.Level == logrus.WarnLevel && strings.Contains(e.Message+formatFields(e.Data), "MISSING") {
			warnings = append(warnings, e)
		}
	}

	require.Len(t, warnings, 1, "one warning per unresolved reference name")

	for _, e := range hook.AllEntries() {
		line := e.Message + formatFields(e.Data)
		assert.NotContains(t, line, "raw-value-must-not-be-logged")
		assert.NotContains(t, line, "present-value")
	}
}

func formatFields(f logrus.Fields) string {
	b, _ := json.Marshal(f) //nolint:errcheck // test helper over plain fields

	return string(b)
}

// captureEnvWarnings records the unresolved env:// warnings logged after it is
// called. Other gateway tests lower the shared logger's level, so it sets Warn
// and puts the previous level back afterwards.
func captureEnvWarnings(t *testing.T) func() []*logrus.Entry {
	t.Helper()

	logger := log.AsLogrus()
	prevLevel := logger.GetLevel()
	logger.SetLevel(logrus.WarnLevel)
	t.Cleanup(func() { logger.SetLevel(prevLevel) })

	hook := logrustest.NewLocal(logger)
	t.Cleanup(hook.Reset)

	return func() []*logrus.Entry {
		var out []*logrus.Entry
		for _, e := range hook.AllEntries() {
			if e.Level == logrus.WarnLevel && strings.Contains(e.Message, "env:// reference") {
				out = append(out, e)
			}
		}

		return out
	}
}

// warningsByAPI maps each warned API ID to the references logged for it.
func warningsByAPI(entries []*logrus.Entry) map[string][]string {
	out := map[string][]string{}
	for _, e := range entries {
		apiID, _ := e.Data["api_id"].(string)
		ref, _ := e.Data["reference"].(string)
		out[apiID] = append(out[apiID], ref)
	}

	return out
}

// envReferenceAPIs returns three APIs: api-a and api-b use the unset
// env://MISSING (api-a twice), and api-c uses only a resolvable reference.
func envReferenceAPIs() []model.MergedAPI {
	def := func(id, target, header string) model.MergedAPI {
		d := &apidef.APIDefinition{APIID: id, Name: id, OrgID: "org", Active: true}
		d.Proxy.ListenPath = "/" + id + "/"
		d.Proxy.TargetURL = target
		d.GlobalRateLimit.Rate = 0
		d.VersionData.NotVersioned = true
		d.VersionData.Versions = map[string]apidef.VersionInfo{
			"Default": {Name: "Default", GlobalHeaders: map[string]string{"X-Secret": header}},
		}

		return model.MergedAPI{APIDefinition: d}
	}

	return []model.MergedAPI{
		def("api-a", "http://env://MISSING", "env://MISSING"),
		def("api-b", "http://upstream.example.com", "env://MISSING"),
		def("api-c", "http://upstream.example.com", "env://PRESENT"),
	}
}

func assertEnvWarningsNameAPIs(t *testing.T, entries []*logrus.Entry) {
	t.Helper()

	assert.Equal(t, map[string][]string{
		"api-a": {"env://MISSING"},
		"api-b": {"env://MISSING"},
	}, warningsByAPI(entries), "one warning per API and reference, naming the API ID")
}

func TestEnvReference_DashboardWarningNamesAPI(t *testing.T) {
	t.Setenv("TYK_SECRET_PRESENT", "present-value")

	list := model.NewMergedAPIList(envReferenceAPIs()...)
	list.Nonce = "nonce"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(list) //nolint:errcheck // test server
	}))
	defer srv.Close()

	ts := StartTest(func(c *config.Config) { c.DisableDashboardZeroConf = true })
	defer ts.Close()

	warnings := captureEnvWarnings(t)

	_, err := APIDefinitionLoader{Gw: ts.Gw}.FromDashboardService(srv.URL + "/system/apis")
	require.NoError(t, err)

	assertEnvWarningsNameAPIs(t, warnings())
}

// envReferenceRPCLoader serves a fixed API definition collection over RPC.
type envReferenceRPCLoader struct{ payload string }

func (f envReferenceRPCLoader) Connect() bool                             { return true }
func (f envReferenceRPCLoader) GetApiDefinitions(string, []string) string { return f.payload }
func (f envReferenceRPCLoader) GetPolicies(string) string                 { return "" }
func (f envReferenceRPCLoader) GetClientIdPs(string, []string) string     { return "" }

func TestEnvReference_RPCWarningNamesAPI(t *testing.T) {
	t.Setenv("TYK_SECRET_PRESENT", "present-value")

	rpc.SetEmergencyMode(t, false)
	rpc.SetLoadCounts(t, 0)

	payload, err := json.Marshal(envReferenceAPIs())
	require.NoError(t, err)

	ts := StartTest(nil)
	defer ts.Close()

	warnings := captureEnvWarnings(t)

	_, err = APIDefinitionLoader{Gw: ts.Gw}.FromRPC(envReferenceRPCLoader{payload: string(payload)}, "org", ts.Gw)
	require.NoError(t, err)

	assertEnvWarningsNameAPIs(t, warnings())
}

func TestEnvReference_FileWarningNamesAPI(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	dir := t.TempDir()
	path := filepath.Join(dir, "api-a.json")

	data, err := json.Marshal(envReferenceAPIs()[0].APIDefinition)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, data, 0o600))

	warnings := captureEnvWarnings(t)

	_, err = APIDefinitionLoader{Gw: ts.Gw}.loadDefFromFilePath(path)
	require.NoError(t, err)

	assert.Equal(t, map[string][]string{"api-a": {"env://MISSING"}}, warningsByAPI(warnings()))
}

func TestEnvReference_FileWarningNamesAPIForOASFile(t *testing.T) {
	ts := StartTest(nil)
	defer ts.Close()

	dir := t.TempDir()

	classic := &apidef.APIDefinition{APIID: "oas-api", Name: "oas-api", IsOAS: true}
	classic.Proxy.ListenPath = "/oas-api/"
	classic.Proxy.TargetURL = "http://upstream.example.com"

	data, err := json.Marshal(classic)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "oas-api.json"), data, 0o600))

	// Only the separate OAS document uses the unset reference.
	oasDoc := `{"openapi":"3.0.3","info":{"title":"oas-api","version":"1"},"paths":{},` +
		`"components":{"schemas":{"S":{"type":"string","default":"env://MISSING_IN_OAS"}}}}`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "oas-api-oas.json"), []byte(oasDoc), 0o600))

	warnings := captureEnvWarnings(t)

	_, err = APIDefinitionLoader{Gw: ts.Gw}.loadDefFromFilePath(filepath.Join(dir, "oas-api.json"))
	require.NoError(t, err)

	assert.Equal(t, map[string][]string{"oas-api": {"env://MISSING_IN_OAS"}}, warningsByAPI(warnings()))
}
