//go:build remoteconfig

package gateway

import (
	"errors"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/gorilla/mux"

	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/internal/remoteconfig"
)

// The remote config endpoint is a test-only feature. It exists only in
// binaries built with the remoteconfig tag and is switched on at runtime
// with an environment variable, never through tyk.conf.
const (
	remoteConfigEnabledEnv   = "TYK_GW_REMOTECONFIG_ENABLED"
	remoteConfigPathEnv      = "TYK_GW_REMOTECONFIG_OVERRIDESPATH"
	remoteConfigDefaultFile  = "remote_config.overrides.json"
	remoteConfigMaxBodyBytes = 1 << 20
	remoteConfigComponent    = "gateway"
)

// remoteConfigState holds the baseline configuration (file + env, before any
// override), the current overrides and where they are persisted.
type remoteConfigState struct {
	mu          sync.RWMutex
	initialised bool
	baseline    config.Config
	overrides   map[string]any
	store       *remoteconfig.Store

	// applyMu serialises writes; a second concurrent write gets 409.
	applyMu sync.Mutex

	// reload replaces the reload step in tests, to simulate a failure.
	reload func() error
}

// remoteConfigReload reloads APIs and policies after a config change.
func (gw *Gateway) remoteConfigReload() error {
	if gw.remoteConfig.reload != nil {
		return gw.remoteConfig.reload()
	}
	return gw.DoReloadWithError()
}

func remoteConfigEnabled() bool {
	enabled, _ := strconv.ParseBool(os.Getenv(remoteConfigEnabledEnv))
	return enabled
}

func remoteConfigStorePath(conf config.Config) string {
	if p := os.Getenv(remoteConfigPathEnv); p != "" {
		return p
	}
	if conf.Private.OriginalPath != "" {
		return filepath.Join(filepath.Dir(conf.Private.OriginalPath), remoteConfigDefaultFile)
	}
	return remoteConfigDefaultFile
}

// remoteConfigStartup runs right after the configuration is loaded from file
// and environment. It records that configuration as the baseline and applies
// persisted overrides on top of it, so overrides win over environment
// variables. An invalid overrides file is logged and ignored.
func (gw *Gateway) remoteConfigStartup(conf config.Config) config.Config {
	if !remoteConfigEnabled() {
		return conf
	}

	mainLog.Warn("Remote config endpoint enabled. This build is for testing only and must not run in production.")

	s := &gw.remoteConfig
	s.mu.Lock()
	defer s.mu.Unlock()

	s.initialised = true
	s.baseline = conf
	s.overrides = map[string]any{}
	s.store = remoteconfig.NewStore(remoteConfigStorePath(conf))

	overrides, err := s.store.Load()
	if err != nil {
		mainLog.WithError(err).Error("Remote config: ignoring unreadable overrides file")
		return conf
	}
	if len(overrides) == 0 {
		return conf
	}

	candidate, perr := remoteconfig.PrepareStartup(conf, overrides)
	if perr != nil {
		mainLog.WithField("details", perr.Details).Errorf("Remote config: ignoring invalid overrides file %s: %s", s.store.Path(), perr.Message)
		return conf
	}

	s.overrides = overrides
	mainLog.Warnf("Remote config: applied overrides from %s: %s", s.store.Path(), strings.Join(remoteconfig.LeafPaths(overrides), ", "))
	return candidate
}

// ensureRemoteConfigState initialises the state when start-up did not, for
// example under the test harness, which does not load a config file.
func (gw *Gateway) ensureRemoteConfigState() {
	s := &gw.remoteConfig
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.initialised {
		return
	}
	conf := gw.GetConfig()
	s.initialised = true
	s.baseline = conf
	s.overrides = map[string]any{}
	s.store = remoteconfig.NewStore(remoteConfigStorePath(conf))
}

// loadRemoteConfigEndpoints mounts /remote_config on the control API router.
// The router is already wrapped by the control API secret check and mTLS.
func (gw *Gateway) loadRemoteConfigEndpoints(r *mux.Router) {
	if !remoteConfigEnabled() {
		return
	}
	if gw.GetConfig().Secret == "" {
		mainLog.Error("Cannot enable the remote config endpoint: secret not set")
		return
	}

	gw.ensureRemoteConfigState()

	r.HandleFunc("/remote_config", gw.remoteConfigGetHandler).Methods(http.MethodGet)
	r.HandleFunc("/remote_config", gw.remoteConfigPatchHandler).Methods(http.MethodPatch)
	r.HandleFunc("/remote_config", gw.remoteConfigDeleteHandler).Methods(http.MethodDelete)
}

type remoteConfigResponse struct {
	Component string         `json:"component"`
	Version   string         `json:"version"`
	Applied   []string       `json:"applied"`
	Overrides map[string]any `json:"overrides"`
	Effective map[string]any `json:"effective"`
}

func (gw *Gateway) writeRemoteConfig(w http.ResponseWriter, applied []string) {
	effective, err := remoteconfig.ToMap(gw.GetConfig())
	if err != nil {
		writeRemoteConfigError(w, remoteconfig.NewError(http.StatusInternalServerError, remoteconfig.CodeApplyFailed, err.Error()))
		return
	}

	s := &gw.remoteConfig
	s.mu.RLock()
	overrides := s.overrides
	s.mu.RUnlock()

	if applied == nil {
		applied = []string{}
	}
	doJSONWrite(w, http.StatusOK, remoteConfigResponse{
		Component: remoteConfigComponent,
		Version:   VERSION,
		Applied:   applied,
		Overrides: overrides,
		Effective: remoteconfig.Redact(effective),
	})
}

func writeRemoteConfigError(w http.ResponseWriter, err *remoteconfig.Error) {
	doJSONWrite(w, err.HTTPStatus, err)
}

func (gw *Gateway) remoteConfigGetHandler(w http.ResponseWriter, _ *http.Request) {
	gw.writeRemoteConfig(w, nil)
}

func (gw *Gateway) remoteConfigPatchHandler(w http.ResponseWriter, r *http.Request) {
	patch, rerr := readRemoteConfigPatch(w, r)
	if rerr != nil {
		writeRemoteConfigError(w, rerr)
		return
	}
	if rerr := remoteconfig.CheckPatch(patch); rerr != nil {
		writeRemoteConfigError(w, rerr)
		return
	}

	gw.applyRemoteConfig(w, func(current map[string]any) map[string]any {
		return remoteconfig.MergePatch(current, patch)
	})
}

func (gw *Gateway) remoteConfigDeleteHandler(w http.ResponseWriter, _ *http.Request) {
	gw.applyRemoteConfig(w, func(map[string]any) map[string]any {
		return map[string]any{}
	})
}

func readRemoteConfigPatch(w http.ResponseWriter, r *http.Request) (map[string]any, *remoteconfig.Error) {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || (mediaType != "application/json" && mediaType != "application/merge-patch+json") {
		return nil, remoteconfig.NewError(http.StatusUnsupportedMediaType, remoteconfig.CodeUnsupportedMediaType,
			"Content-Type must be application/json or application/merge-patch+json")
	}

	body := http.MaxBytesReader(w, r.Body, remoteConfigMaxBodyBytes)
	patch, err := remoteconfig.DecodeObject(body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return nil, remoteconfig.NewError(http.StatusRequestEntityTooLarge, remoteconfig.CodePayloadTooLarge,
				"the body must be at most 1 MiB")
		}
		return nil, remoteconfig.NewError(http.StatusBadRequest, remoteconfig.CodeInvalidJSON,
			"the body must be a JSON object: "+err.Error())
	}
	return patch, nil
}

// applyRemoteConfig validates the move from the current overrides to the
// ones returned by next, applies it with an in-process reload, persists it,
// and rolls back if the reload or the write fails.
func (gw *Gateway) applyRemoteConfig(w http.ResponseWriter, next func(current map[string]any) map[string]any) {
	s := &gw.remoteConfig
	if !s.applyMu.TryLock() {
		writeRemoteConfigError(w, remoteconfig.NewError(http.StatusConflict, remoteconfig.CodeApplyInProgress,
			"another remote config change is being applied"))
		return
	}
	defer s.applyMu.Unlock()

	s.mu.RLock()
	current, baseline, store := s.overrides, s.baseline, s.store
	s.mu.RUnlock()

	nextOverrides := next(current)
	live := gw.GetConfig()

	plan, perr := remoteconfig.Prepare(live, baseline, current, nextOverrides)
	if perr != nil {
		writeRemoteConfigError(w, perr)
		return
	}

	final := plan.Config
	if containsString(plan.Touched, "proxy_ssl_min_version") || containsString(plan.Touched, "proxy_ssl_max_version") {
		tMin, tMax, err := resolveTLSVersions(final.ProxySSLMinVersion, final.ProxySSLMaxVersion)
		if err != nil {
			writeRemoteConfigError(w, remoteconfig.NewError(http.StatusBadRequest, remoteconfig.CodeSchemaViolation, err.Error(),
				remoteconfig.Detail{Field: "proxy_ssl_min_version", Reason: err.Error()}))
			return
		}
		final.ProxySSLMinVersion, final.ProxySSLMaxVersion = tMin, tMax
	}

	applied := len(plan.Applied) > 0
	prevCompiled := gw.GetCompiledErrorOverrides()

	if applied {
		if err := gw.applyConfigInPlace(final, plan.Touched); err != nil {
			mainLog.WithError(err).Error("Remote config: reload failed, rolling back")
			gw.rollbackConfig(live, prevCompiled)
			writeRemoteConfigError(w, remoteconfig.NewError(http.StatusInternalServerError, remoteconfig.CodeApplyFailed,
				"reload failed and was rolled back: "+err.Error()))
			return
		}
	}

	var err error
	if len(nextOverrides) == 0 {
		err = store.Clear()
	} else {
		err = store.Save(nextOverrides)
	}
	if err != nil {
		mainLog.WithError(err).Error("Remote config: saving overrides failed, rolling back")
		if applied {
			gw.rollbackConfig(live, prevCompiled)
		}
		writeRemoteConfigError(w, remoteconfig.NewError(http.StatusInternalServerError, remoteconfig.CodePersistFailed,
			"saving the overrides failed and the change was rolled back: "+err.Error()))
		return
	}

	s.mu.Lock()
	s.overrides = nextOverrides
	s.mu.Unlock()

	if applied {
		mainLog.Infof("Remote config: applied %s", strings.Join(plan.Applied, ", "))
	}
	gw.writeRemoteConfig(w, plan.Applied)
}

// applyConfigInPlace makes conf live and reloads every API so that the new
// values reach the middleware chains built from APISpec.GlobalConfig.
func (gw *Gateway) applyConfigInPlace(conf config.Config, touched []string) error {
	if containsString(touched, "error_overrides") {
		gw.SetCompiledErrorOverrides(CompileErrorOverrides(conf.ErrorOverrides))
	}
	gw.SetConfig(conf)
	gw.invalidateAPIChecksums()
	return gw.remoteConfigReload()
}

func (gw *Gateway) rollbackConfig(conf config.Config, compiled *CompiledErrorOverrides) {
	gw.SetCompiledErrorOverrides(compiled)
	gw.SetConfig(conf)
	gw.invalidateAPIChecksums()
	if err := gw.remoteConfigReload(); err != nil {
		mainLog.WithError(err).Error("Remote config: reload after rollback failed")
	}
}

// invalidateAPIChecksums makes the next reload rebuild every API. Without it
// a reload keeps unchanged APIs, and with them the configuration captured in
// APISpec.GlobalConfig when they were built.
func (gw *Gateway) invalidateAPIChecksums() {
	gw.reloadMu.Lock()
	defer gw.reloadMu.Unlock()
	gw.apisMu.Lock()
	defer gw.apisMu.Unlock()

	for _, spec := range gw.apisByID {
		spec.Checksum = ""
	}
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
