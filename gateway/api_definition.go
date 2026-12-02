package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	texttemplate "text/template"
	"time"

	"github.com/Masterminds/sprig/v3"
	"github.com/cenk/backoff"
	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/routers/gorillamux"
	"github.com/sirupsen/logrus"

	circuit "github.com/TykTechnologies/circuitbreaker"
	"github.com/TykTechnologies/storage/kv"

	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/apidef/oas"
	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/ee/middleware/streams"
	"github.com/TykTechnologies/tyk/header"
	"github.com/TykTechnologies/tyk/internal/httpctx"
	"github.com/TykTechnologies/tyk/internal/httputil"
	"github.com/TykTechnologies/tyk/internal/mcp"
	"github.com/TykTechnologies/tyk/internal/model"
	"github.com/TykTechnologies/tyk/internal/oasutil"
	"github.com/TykTechnologies/tyk/internal/pathnormalizer"
	"github.com/TykTechnologies/tyk/internal/result"
	"github.com/TykTechnologies/tyk/internal/service/gojsonschema"
	"github.com/TykTechnologies/tyk/pkg/schema"
	"github.com/TykTechnologies/tyk/regexp"
	"github.com/TykTechnologies/tyk/rpc"
	"github.com/TykTechnologies/tyk/storage"
)

// const used by cache middleware
const SAFE_METHODS = "SAFE_METHODS"

const (
	LDAPStorageEngine apidef.StorageEngineCode = "ldap"
	RPCStorageEngine  apidef.StorageEngineCode = "rpc"
)

// URLStatus is a custom enum type to avoid collisions
type URLStatus int

// Enums representing the various statuses for a VersionInfo Path match during a
// proxy request
const (
	_ URLStatus = iota
	Ignored
	WhiteList
	BlackList
	MockResponse
	Cached
	Transformed
	TransformedJQ
	HeaderInjected
	HeaderInjectedResponse
	TransformedResponse
	TransformedJQResponse
	HardTimeout
	CircuitBreaker
	URLRewrite
	VirtualPath
	RequestSizeLimit
	MethodTransformed
	RequestTracked
	RequestNotTracked
	ValidateJSONRequest
	OASValidateRequest
	Internal
	GoPlugin
	PersistGraphQL
	RateLimit
	OASMockResponse
)

// RequestStatus is a custom type to avoid collisions
type RequestStatus string

// Statuses of the request, all are false-y except StatusOk and StatusOkAndIgnore
const (
	VersionNotFound                       RequestStatus = "Version information not found"
	VersionDoesNotExist                   RequestStatus = "This API version does not seem to exist"
	VersionWhiteListStatusNotFound        RequestStatus = "WhiteListStatus for path not found"
	VersionExpired                        RequestStatus = "Api Version has expired, please check documentation or contact administrator"
	VersionDefaultForNotVersionedNotFound RequestStatus = "No default API version for this non-versioned API found"
	VersionAmbiguousDefault               RequestStatus = "Ambiguous default API version for this non-versioned API"
	APIExpired                            RequestStatus = "API has expired, please check documentation or contact administrator"
	EndPointNotAllowed                    RequestStatus = "Requested endpoint is forbidden"
	StatusOkAndIgnore                     RequestStatus = "Everything OK, passing and not filtering"
	StatusOk                              RequestStatus = "Everything OK, passing"
	StatusCached                          RequestStatus = "Cached path"
	StatusTransform                       RequestStatus = "Transformed path"
	StatusTransformResponse               RequestStatus = "Transformed response"
	StatusTransformJQ                     RequestStatus = "Transformed path with JQ"
	StatusTransformJQResponse             RequestStatus = "Transformed response with JQ"
	StatusHeaderInjected                  RequestStatus = "Header injected"
	StatusMethodTransformed               RequestStatus = "Method Transformed"
	StatusHeaderInjectedResponse          RequestStatus = "Header injected on response"
	StatusRedirectFlowByReply             RequestStatus = "Exceptional action requested, redirecting flow!"
	StatusHardTimeout                     RequestStatus = "Hard Timeout enforced on path"
	StatusCircuitBreaker                  RequestStatus = "Circuit breaker enforced"
	StatusURLRewrite                      RequestStatus = "URL Rewritten"
	StatusVirtualPath                     RequestStatus = "Virtual Endpoint"
	StatusRequestSizeControlled           RequestStatus = "Request Size Limited"
	StatusRequestTracked                  RequestStatus = "Request Tracked"
	StatusRequestNotTracked               RequestStatus = "Request Not Tracked"
	StatusValidateJSON                    RequestStatus = "Validate JSON"
	StatusValidateRequest                 RequestStatus = "Validate Request"
	StatusOASValidateRequest              RequestStatus = "OAS Validate Request"
	StatusOASMockResponse                 RequestStatus = "OAS Mock Response"
	StatusInternal                        RequestStatus = "Internal path"
	StatusGoPlugin                        RequestStatus = "Go plugin"
	StatusPersistGraphQL                  RequestStatus = "Persist GraphQL"
	StatusRateLimit                       RequestStatus = "Rate Limited"
	// MCPPrimitiveNotFound is returned when a primitive VEM is accessed directly (not via JSON-RPC routing).
	// It intentionally maps to HTTP 404 to avoid exposing internal-only endpoints.
	MCPPrimitiveNotFound RequestStatus = "MCP Primitive Not Found"
)

type EndPointCacheMeta struct {
	Method                 string
	CacheKeyRegex          string
	CacheOnlyResponseCodes []int
	Timeout                int64
}

type TransformSpec struct {
	apidef.TemplateMeta
	Template result.Result[*texttemplate.Template]
}

type ExtendedCircuitBreakerMeta struct {
	apidef.CircuitBreakerMeta
	CB *circuit.Breaker `json:"-"`
}

type OAuthManagerInterface interface {
	Storage() ExtendedOsinStorageInterface
}

// GetSessionLifetimeRespectsKeyExpiration returns a boolean to tell whether session lifetime should respect to key expiration or not.
// The global config takes the precedence. If the global one is `true`, value of the one in api level doesn't matter.
func (a *APISpec) GetSessionLifetimeRespectsKeyExpiration() bool {
	if a.GlobalConfig.SessionLifetimeRespectsKeyExpiration {
		return true
	}

	return a.SessionLifetimeRespectsKeyExpiration
}

// AddUnloadHook adds a function to be called when the API spec is unloaded
func (s *APISpec) AddUnloadHook(hook func()) {
	s.unloadHooks = append(s.unloadHooks, hook)
}

// Release releases all resources associated with API spec
func (s *APISpec) Unload() {
	s.Lock()
	defer s.Unlock()

	// release circuit breaker resources
	for _, path := range s.RxPaths {
		for _, urlSpec := range path {
			if urlSpec.CircuitBreaker.CB != nil {
				// this will force CB-event reading Go-routine and subscriber Go-routine to exit
				urlSpec.CircuitBreaker.CB.Stop()
			}
		}
	}

	// cancel execution contexts
	if s.GraphEngine != nil {
		s.GraphEngine.Cancel()
	}

	// release all other resources associated with spec

	// JSVM object is a circular dependecy hell, but we can check if it initialized like this
	if s.JSVM.VM != nil {
		s.JSVM.DeInit()
	}
	if s.GojaJSVM.Initialized() {
		s.GojaJSVM.DeInit()
	}

	if s.HTTPTransport != nil {
		s.HTTPTransport.Retire()
		s.HTTPTransport = nil
	}

	for _, hook := range s.unloadHooks {
		hook()
	}
	s.unloadHooks = nil

	// stop upstream certificate monitoring goroutine (after all hooks to ensure middleware cleanup completes first)
	s.UnloadUpstreamCertMonitoring()

	// Clear MCP primitives map
	s.MCPPrimitives = nil
}

// Validate returns nil if s is a valid spec and an error stating why the spec is not valid.
func (s *APISpec) Validate(oasConfig config.OASConfig) error {
	if s.IsOAS {
		var err error
		if s.IsMCPManaged() {
			// MCP-aware path: empty-mode + no-resource PRM config
			// resolves to mirror, so users can enable mirror by just
			// marking the API as MCP without any static fields.
			err = s.OAS.ValidateForMCP(context.Background(), oas.GetValidationOptionsFromConfig(oasConfig)...)
		} else {
			err = s.OAS.Validate(context.Background(), oas.GetValidationOptionsFromConfig(oasConfig)...)
		}
		if err != nil {
			return err
		}
	}
	if s.MCP != nil {
		if !s.IsMCPManaged() {
			if len(s.MCP.TrustedOrigins) > 0 || hasMCPOAuthBrokerConfiguration(s.MCP.OAuthBroker) {
				return errors.New("mcp configuration is valid only for MCP APIs")
			}
		} else {
			if err := s.MCP.Validate(); err != nil {
				return err
			}
			if s.MCP.OAuthBroker != nil {
				if err := s.MCP.OAuthBroker.Validate(s.Proxy.ListenPath); err != nil {
					return err
				}
				if s.MCP.OAuthBroker.Enabled && s.UpstreamAuth.IsEnabled() {
					return errors.New("MCP OAuth broker cannot be combined with generic upstream authentication")
				}
			}
		}
	}

	// A rewrite_to that starts with a request value lets the API client choose
	// the upstream host, so the API is not loaded.
	if s.APIDefinition != nil {
		rewrites := apidef.Validate(s.APIDefinition, apidef.ValidationRuleSet{&apidef.RuleURLRewriteTarget{}})
		if !rewrites.IsValid {
			return errors.Join(rewrites.Errors...)
		}
	}

	// For tcp services we need to make sure we can bind to the port.
	switch s.Protocol {
	case "tcp", "tls":
		return s.validateTCP()
	default:
		return s.validateHTTP()
	}
}

func hasMCPOAuthBrokerConfiguration(config *apidef.MCPOAuthBrokerConfig) bool {
	return config != nil && (config.Enabled ||
		config.PublicOrigin != "" ||
		config.PublicResource != "" ||
		config.UpstreamResource != "" ||
		len(config.TrustedEndpointOrigins) > 0 ||
		config.AllowInsecureLoopback)
}

func (s *APISpec) validateTCP() error {
	if s.ListenPort == 0 {
		return errors.New("missing listening port")
	}
	return nil
}

func (s *APISpec) validateHTTP() error {
	// NOOP
	return nil
}

func (s *APISpec) isStreamingAPI() bool {
	if s.OAS.T.Extensions == nil {
		return false
	}

	_, ok := s.OAS.T.Extensions[streams.ExtensionTykStreaming]
	return ok
}

// APIDefinitionLoader will load an Api definition from a storage
// system.
type APIDefinitionLoader struct {
	Gw *Gateway `json:"-"`
}

// MakeSpec will generate a flattened URLSpec from and APIDefinitions' VersionInfo data. paths are
// keyed to the Api version name, which is determined during routing to speed up lookups
func (a APIDefinitionLoader) MakeSpec(def *model.MergedAPI, logger *logrus.Entry) (*APISpec, error) {
	if logger == nil {
		logger = log.WithFields(logrus.Fields{
			"api_id": def.APIID,
			"org_id": def.OrgID,
			"name":   def.Name,
		})
	}

	spec := &APISpec{}
	apiString, err := json.Marshal(def)
	if err != nil {
		logger.WithError(err).Error("Failed to JSON marshal API definition")
		return nil, err
	}

	sha256hash := sha256.Sum256(apiString)
	// Unique API content ID, to check if we already have if it changed from previous sync
	spec.Checksum = base64.URLEncoding.EncodeToString(sha256hash[:])

	spec.APIDefinition = def.APIDefinition
	spec.Proxy.ListenPath = spec.ValidListenPath()

	if currSpec := a.Gw.getApiSpec(def.APIID); !shouldReloadSpec(currSpec, spec) {
		return currSpec, nil
	}

	// new expiration feature
	if def.Expiration != "" {
		if t, err := time.Parse(apidef.ExpirationTimeFormat, def.Expiration); err != nil {
			logger.WithError(err).WithField("Expiration", def.Expiration).Error("Could not parse expiration date for API")
		} else {
			def.ExpirationTs = t
		}
	}

	// Deprecated
	// parse version expiration time stamps
	for key, ver := range def.VersionData.Versions {
		if ver.Expires == "" || ver.Expires == "-1" {
			continue
		}
		// calculate the time
		if t, err := time.Parse(apidef.ExpirationTimeFormat, ver.Expires); err != nil {
			logger.WithError(err).WithField("expires", ver.Expires).Error("Could not parse expiry date for API")
		} else {
			ver.ExpiresTs = t
			def.VersionData.Versions[key] = ver
		}
	}

	// We'll push the default HealthChecker:
	spec.Health = &DefaultHealthChecker{
		Gw:    a.Gw,
		APIID: spec.APIID,
	}

	// Add any new session managers or auth handlers here
	spec.AuthManager = &DefaultSessionManager{Gw: a.Gw}
	spec.OrgSessionManager = &DefaultSessionManager{
		orgID: spec.OrgID,
		Gw:    a.Gw,
	}

	spec.GlobalConfig = a.Gw.GetConfig()

	if err = a.Gw.loadBundle(spec); err != nil {
		logger.WithError(err).Error("Couldn't load bundle")
		return nil, err
	}

	if a.Gw.GetConfig().EnableJSVM {
		if spec.CustomMiddleware.Driver == apidef.JavaScriptDriver {
			logger.Debug("Initializing GojaJSVM")
			spec.GojaJSVM.Init(spec, logger, a.Gw)
		} else if spec.hasVirtualEndpoint() || spec.CustomMiddleware.Driver == apidef.OttoDriver {
			logger.Debug("Initializing JSVM")
			spec.JSVM.Init(spec, logger, a.Gw)
		}
	}

	// Set up Event Handlers
	if len(def.EventHandlers.Events) > 0 {
		logger.Debug("Initializing event handlers")
	}
	spec.EventPaths = make(map[apidef.TykEvent][]config.TykEventHandler)
	for eventName, eventHandlerConfs := range def.EventHandlers.Events {
		logger.Debug("FOUND EVENTS TO INIT")
		for _, handlerConf := range eventHandlerConfs {
			logger.Debug("CREATING EVENT HANDLERS")
			eventHandlerInstance, err := a.Gw.EventHandlerByName(handlerConf, spec)

			if err != nil {
				logger.Error("Failed to init event handler: ", err)
			} else {
				logger.Debug("Init Event Handler: ", eventName)
				spec.EventPaths[eventName] = append(spec.EventPaths[eventName], eventHandlerInstance)
			}
		}
	}

	// Initialize OAS before compiling path specs, as OAS middleware compilation
	// needs access to the initialized OAS structure
	if spec.IsOAS && def.OAS != nil {
		loader := openapi3.NewLoader()
		if err := loader.ResolveRefsIn(&def.OAS.T, nil); err != nil {
			logger.WithError(err).Errorf("Dashboard loaded API's OAS reference resolve failed: %s", def.APIID)
		}

		spec.OAS = *def.OAS

		// Eagerly initialize all OAS security schemes and extensions to prevent
		// race conditions caused by lazy-initialization during request processing.
		// See: https://github.com/TykTechnologies/tyk/issues/7573
		spec.OAS.Initialize()

		if spec.IsMCP() {
			a.extractMCPPrimitivesToPaths(spec, def)
			a.initMCPConfiguration(spec)
		}
	}

	spec.RxPaths = make(map[string][]URLSpec, len(def.VersionData.Versions))
	spec.WhiteListEnabled = make(map[string]bool, len(def.VersionData.Versions))
	for _, v := range def.VersionData.Versions {
		var pathSpecs []URLSpec
		var whiteListSpecs bool

		// If we have transitioned to extended path specifications, we should use these now
		if v.UseExtendedPaths {
			pathSpecs, whiteListSpecs = a.getExtendedPathSpecs(v, spec, a.Gw.GetConfig())
		} else {
			pathSpecs, whiteListSpecs = a.getPathSpecs(v, a.Gw.GetConfig())
		}
		spec.RxPaths[v.Name] = pathSpecs
		spec.WhiteListEnabled[v.Name] = whiteListSpecs
	}

	if err := httputil.ValidatePath(spec.Proxy.ListenPath); err != nil {
		logger.WithError(err).Error("Invalid listen path when creating router")
		return nil, err
	}

	oasSpec := spec.OAS.T
	oasSpec.Servers = openapi3.Servers{
		{URL: spec.Proxy.ListenPath},
	}

	spec.oasRouter, err = gorillamux.NewRouter(&oasSpec)
	if err != nil {
		logger.WithError(err).Error("Could not create OAS router")
	}

	return spec, nil
}

// FromDashboardService will connect and download ApiDefintions from a Tyk Dashboard instance.
func (a APIDefinitionLoader) FromDashboardService(endpoint string) ([]*APISpec, error) {
	// Get the definitions
	log.Debug("Calling: ", endpoint)

	// Build request function for recovery helper
	buildReq := func() (*http.Request, error) {
		newRequest, err := http.NewRequest("GET", endpoint, nil)
		if err != nil {
			log.Error("Failed to create request: ", err)
			return nil, err
		}

		gwConfig := a.Gw.GetConfig()
		newRequest.Header.Set("authorization", gwConfig.NodeSecret)
		log.Debug("Using: NodeID: ", a.Gw.GetNodeID())
		newRequest.Header.Set(header.XTykNodeID, a.Gw.GetNodeID())

		a.Gw.ServiceNonceMutex.RLock()
		newRequest.Header.Set(header.XTykNonce, a.Gw.ServiceNonce)
		a.Gw.ServiceNonceMutex.RUnlock()

		newRequest.Header.Set(header.XTykSessionID, a.Gw.SessionID)

		return newRequest, nil
	}

	// Execute request with automatic recovery
	resp, err := a.Gw.executeDashboardRequestWithRecovery(buildReq, "API definitions fetch")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	// Handle 403 responses (auth errors already logged by helper)
	if resp.StatusCode == http.StatusForbidden {
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			body = []byte("failed to read response body")
		}
		return nil, fmt.Errorf("login failure, Response was: %v", string(body))
	}

	if resp.StatusCode != http.StatusOK {
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			body = []byte("failed to read response body")
		}
		return nil, fmt.Errorf("dashboard API error, response was: %v", string(body))
	}

	// Extract tagged APIs#
	list := model.NewMergedAPIList()
	inBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		log.Error("Couldn't read api definition list")
		// Check if this is a recoverable read error and retry if needed
		if a.Gw.HandleDashboardResponseReadError(err, "API definitions read") {
			return a.FromDashboardService(endpoint)
		}
		return nil, err
	}

	inBytes, unresolved := a.resolveSecrets(inBytes)

	err = json.Unmarshal(inBytes, &list)
	if err != nil {
		log.Error("Couldn't unmarshal api definition list")
		// JSON unmarshal errors are not network errors, so don't retry
		return nil, err
	}

	warnUnresolvedEnvReferences(unresolved, list.Message)

	// Extract tagged entries only
	gwConfig := a.Gw.GetConfig()
	apiDefs := list.Filter(gwConfig.DBAppConfOptions.NodeIsSegmented, gwConfig.DBAppConfOptions.Tags...)

	// Process
	specs := a.prepareSpecs(apiDefs, gwConfig, false)

	// Set the nonce
	a.Gw.ServiceNonceMutex.Lock()
	a.Gw.ServiceNonce = list.Nonce
	a.Gw.ServiceNonceMutex.Unlock()
	log.Debug("Loading APIS Finished: Nonce Set: ", list.Nonce)

	return specs, nil
}

// envRegex matches an env:// reference. The name ends at the first character
// that cannot be part of an environment variable name, so a reference such as
// env://FOO/../BAR only ever looks up FOO.
var envRegex = regexp.MustCompile(`env://([A-Za-z_][A-Za-z0-9_]*)`)
var fileRegex = regexp.MustCompile(`file://([^"]+)`)

const (
	prefixEnv      = "env://"
	prefixSecrets  = "secrets://"
	prefixConsul   = "consul://"
	prefixVault    = "vault://"
	prefixFile     = "file://"
	prefixKeys     = "tyk-apis"
	prefixKV       = "kv://"
	prefixKVInline = "$kv{"

	// vaultSecretPath is the LOGICAL vault path of the fixed bulk secret.
	// The vault provider applies the KV v1/v2 transform (inserting "data/" for
	// v2) itself, so we must pass the logical path.
	vaultSecretPath = "secret/" + prefixKeys
)

// replaceSecrets resolves secret references in in. It logs each env://
// reference that doesn't resolve, by name only; loaders that know which API a
// reference belongs to call resolveSecrets and warnUnresolvedEnvReferences.
func (a APIDefinitionLoader) replaceSecrets(in []byte) []byte {
	out, unresolved := a.resolveSecrets(in)
	warnUnresolvedEnvReferences(unresolved, nil)

	return out
}

// resolveSecrets resolves secret references in in and returns the env://
// references that didn't resolve, without logging them.
func (a APIDefinitionLoader) resolveSecrets(in []byte) ([]byte, []string) {
	input := string(in)

	var unresolved []string
	if strings.Contains(input, prefixEnv) {
		input, unresolved = a.replaceEnvReferences(input)
	}

	if strings.Contains(input, prefixSecrets) {
		for k, v := range a.Gw.GetConfig().Secrets {
			escaped := jsonEscapeString(v)
			input = strings.ReplaceAll(input, prefixSecrets+k, escaped)
		}
	}

	if strings.Contains(input, prefixConsul) {
		if err := a.replaceConsulSecrets(&input); err != nil {
			log.WithError(err).Error("Couldn't replace consul secrets")
		}
	}

	if strings.Contains(input, prefixVault) {
		if err := a.replaceVaultSecrets(&input); err != nil {
			log.WithError(err).Error("Couldn't replace vault secrets")
		}
	}

	if strings.Contains(input, prefixFile) {
		if err := a.replaceFileSecrets(&input); err != nil {
			log.WithError(err).Error("Couldn't replace file secrets")
		}
	}

	if strings.Contains(input, prefixKV) || strings.Contains(input, prefixKVInline) {
		if err := a.replaceKVReferences(&input); err != nil {
			log.WithError(err).Error("Couldn't replace KV references")
		}
	}

	return []byte(input), unresolved
}

// replaceEnvReferences resolves env:// references with kvStoreCtx, the lookup
// that env:// in tyk.conf uses, so both follow the "env" KV store's prefix
// rules: by default only TYK_SECRET_ variables are readable. With
// allow_unsafe_no_env_prefix set, it reads the raw variable name instead; that
// setting affects only API definitions. Each match is replaced in place, so one
// reference can never rewrite another. A reference that does not resolve stays
// as literal text and is returned once in unresolved, with the lookup error
// logged at debug level.
func (a APIDefinitionLoader) replaceEnvReferences(input string) (output string, unresolved []string) {
	ctx := a.Gw.ctx
	if ctx == nil {
		ctx = context.Background()
	}

	lookup := func(ref string) (string, error) {
		return a.Gw.kvStoreCtx(ctx, ref)
	}

	if a.Gw.GetConfig().AllowUnsafeNoEnvPrefix {
		lookup = func(ref string) (string, error) {
			return os.Getenv(strings.TrimPrefix(ref, prefixEnv)), nil
		}
	}

	resolved := map[string]string{}

	// Call the standard library directly: the tyk/regexp wrapper caches
	// ReplaceAllStringFunc results by input and ignores the callback, which
	// would keep serving an old value after the variable changes.
	output = envRegex.Regexp.ReplaceAllStringFunc(input, func(ref string) string {
		if v, ok := resolved[ref]; ok {
			return v
		}

		val, err := lookup(ref)
		if err != nil || val == "" {
			if err != nil {
				log.WithField("reference", ref).WithError(err).Debug("env:// reference lookup failed")
			}

			resolved[ref] = ref
			unresolved = append(unresolved, ref)

			return ref
		}

		resolved[ref] = jsonEscapeString(val)

		return resolved[ref]
	})

	return output, unresolved
}

// warnUnresolvedEnvReferences logs one warning for each API in defs that uses
// a reference in unresolved, with the API ID, so operators can find the API to
// fix. A reference that no API in defs uses is logged once without an API ID.
// It marshals the definitions only when there is something to report.
func warnUnresolvedEnvReferences(unresolved []string, defs []model.MergedAPI) {
	if len(unresolved) == 0 {
		return
	}

	pending := make(map[string]bool, len(unresolved))
	for _, ref := range unresolved {
		pending[ref] = true
	}

	attributed := map[string]bool{}

	for _, def := range defs {
		if def.APIDefinition == nil {
			continue
		}

		raw, err := json.Marshal(def)
		if err != nil {
			continue
		}

		warned := map[string]bool{}
		for _, ref := range envRegex.Regexp.FindAllString(string(raw), -1) {
			if !pending[ref] || warned[ref] {
				continue
			}

			warned[ref] = true
			attributed[ref] = true

			log.WithField("api_id", def.APIID).
				WithField("reference", ref).
				Warn(unresolvedEnvReferenceMessage)
		}
	}

	for _, ref := range unresolved {
		if !attributed[ref] {
			attributed[ref] = true

			log.WithField("reference", ref).Warn(unresolvedEnvReferenceMessage)
		}
	}
}

// warnUnresolvedEnvReferencesForAPI logs each reference in unresolved once,
// against apiID. Use it when every reference comes from the same API.
func warnUnresolvedEnvReferencesForAPI(apiID string, unresolved []string) {
	warned := map[string]bool{}

	for _, ref := range unresolved {
		if warned[ref] {
			continue
		}

		warned[ref] = true

		log.WithField("api_id", apiID).
			WithField("reference", ref).
			Warn(unresolvedEnvReferenceMessage)
	}
}

const unresolvedEnvReferenceMessage = "Couldn't resolve env:// reference in API definition; leaving it unchanged"

func (a APIDefinitionLoader) replaceConsulSecrets(input *string) error {
	store, err := a.Gw.kvRegistry.GetStore("consul")
	if err != nil {
		return fmt.Errorf("retrieve store: %w", err)
	}

	l, ok := kv.AsLister(store)
	if !ok {
		return errors.New("assign store to lister interface")
	}

	pairs, err := l.List(a.Gw.ctx, prefixKeys)
	if err != nil {
		return fmt.Errorf("list kv pairs: %w", err)
	}

	for k, v := range pairs {
		key := strings.TrimPrefix(k, prefixKeys+"/")
		escaped := jsonEscapeString(string(v))
		*input = strings.ReplaceAll(*input, prefixConsul+key, escaped)
	}

	return nil
}

func (a APIDefinitionLoader) replaceVaultSecrets(input *string) error {
	store, err := a.Gw.kvRegistry.GetStore("vault")
	if err != nil {
		return fmt.Errorf("retrieve store: %w", err)
	}

	pairsJson, err := store.Get(a.Gw.ctx, vaultSecretPath)
	if err != nil {
		var (
			unavailableErr *kv.StoreUnavailableError
			notFoundErr    *kv.KeyNotFoundError
		)

		switch {
		case errors.As(err, &unavailableErr):
			return fmt.Errorf("vault path unavailable: %s; vault references in API definitions will not be resolved", vaultSecretPath)
		case errors.As(err, &notFoundErr):
			return fmt.Errorf("vault path contains no data: %s; vault references in API definitions will not be resolved", vaultSecretPath)
		}
	}

	var pairs map[string]any

	err = json.Unmarshal([]byte(pairsJson), &pairs)
	if err != nil {
		return errors.New("data is not in the map format")
	}

	for k, v := range pairs {
		escaped := jsonEscapeString(fmt.Sprintf("%v", v))
		*input = strings.ReplaceAll(*input, prefixVault+k, escaped)
	}

	return nil
}

func (a APIDefinitionLoader) replaceFileSecrets(input *string) error {
	store, err := a.Gw.kvRegistry.GetStore("file")
	if err != nil {
		return err
	}

	matches := fileRegex.FindAllStringSubmatch(*input, -1)
	seen := map[string]bool{}

	var firstErr error

	for _, m := range matches {
		if seen[m[0]] {
			continue
		}

		seen[m[0]] = true

		val, err := store.Get(a.Gw.ctx, m[1])
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}

		// JSON-escape the value before injecting it into the raw JSON document.
		// Without this, multi-line content (e.g. PEM certificates) produces
		// literal newlines inside a JSON string, which is invalid JSON.
		jsonBytes, err := json.Marshal(val)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}

			continue
		}

		// Strip the surrounding quotes since the replacement sits
		// inside an existing JSON string already.
		escaped := string(jsonBytes[1 : len(jsonBytes)-1])
		*input = strings.ReplaceAll(*input, m[0], escaped)
	}

	return firstErr
}

// replaceKVReferences resolves new-syntax kv:// and $kv{} references via the
// shared resolver. Unlike the legacy bulk ops, ResolveAll re-serializes the
// document, so resolved values are JSON-escaped automatically — no manual
// escaping here would be correct.
func (a APIDefinitionLoader) replaceKVReferences(input *string) error {
	resolved, err := a.Gw.kvResolver.ResolveAll(a.Gw.ctx, []byte(*input))
	if err != nil {
		return err
	}

	*input = string(resolved)

	return nil
}

// FromCloud will connect and download ApiDefintions from a Mongo DB instance.
func (a APIDefinitionLoader) FromRPC(store RPCDataLoader, orgId string, gw *Gateway) ([]*APISpec, error) {
	if rpc.IsEmergencyMode() {
		return gw.LoadDefinitionsFromRPCBackup()
	}

	if !store.Connect() {
		return nil, errors.New("Can't connect RPC layer")
	}

	// enable segments
	var tags []string
	if gw.GetConfig().DBAppConfOptions.NodeIsSegmented {
		log.Info("Segmented node, loading: ", gw.GetConfig().DBAppConfOptions.Tags)
		tags = gw.GetConfig().DBAppConfOptions.Tags
	}

	apiCollection := store.GetApiDefinitions(orgId, tags)
	resolvedCollection, unresolved := a.resolveSecrets([]byte(apiCollection))
	apiCollection = string(resolvedCollection)

	//store.Disconnect()

	if rpc.LoadCount() > 0 {
		if err := gw.saveRPCDefinitionsBackup(apiCollection); err != nil {
			log.Error(err)
		}
	}

	return a.processRPCDefinitions(apiCollection, gw, unresolved...)
}

// processRPCDefinitions builds specs from an RPC collection. unresolved lists
// env:// references that resolving the collection left unchanged; each is
// logged against the APIs that use it.
func (a APIDefinitionLoader) processRPCDefinitions(apiCollection string, _ *Gateway, unresolved ...string) ([]*APISpec, error) {
	var payload []model.MergedAPI
	if err := json.Unmarshal([]byte(apiCollection), &payload); err != nil {
		return nil, err
	}

	warnUnresolvedEnvReferences(unresolved, payload)

	list := model.NewMergedAPIList(payload...)

	gwConfig := a.Gw.GetConfig()

	// Extract tagged entries only
	apiDefs := list.Filter(gwConfig.DBAppConfOptions.NodeIsSegmented, gwConfig.DBAppConfOptions.Tags...)

	specs := a.prepareSpecs(apiDefs, gwConfig, true)

	return specs, nil
}

func (a APIDefinitionLoader) prepareSpecs(apiDefs []model.MergedAPI, gwConfig config.Config, fromRPC bool) []*APISpec {
	var specs []*APISpec

	for _, def := range apiDefs {
		if fromRPC {
			def.DecodeFromDB()

			if gwConfig.SlaveOptions.BindToSlugsInsteadOfListenPaths {
				newListenPath := "/" + def.Slug //+ "/"
				log.Warning("Binding to ",
					newListenPath,
					" instead of ",
					def.Proxy.ListenPath)

				def.Proxy.ListenPath = newListenPath
			}
		}

		spec, err := a.MakeSpec(&def, nil)
		if err != nil {
			continue
		}

		specs = append(specs, spec)
	}

	return specs
}

func (a APIDefinitionLoader) ParseDefinition(r io.Reader) (api apidef.APIDefinition) {
	if err := json.NewDecoder(r).Decode(&api); err != nil {
		log.Error("Couldn't unmarshal api configuration: ", err)
	}

	return
}

func (a APIDefinitionLoader) ParseOAS(r io.Reader) (oas oas.OAS) {
	if err := json.NewDecoder(r).Decode(&oas); err != nil {
		log.Error("Couldn't unmarshal oas configuration: ", err)
	}

	return
}

func (a APIDefinitionLoader) GetOASFilepath(path string) string {
	return strings.TrimSuffix(path, ".json") + "-oas.json"
}

func (a APIDefinitionLoader) GetMCPFilepath(path string) string {
	return strings.TrimSuffix(path, ".json") + "-mcp.json"
}

func (a APIDefinitionLoader) isOASCompanionFile(path string) bool {
	var apiDefPath string
	switch {
	case strings.HasSuffix(path, "-oas.json"):
		apiDefPath = strings.TrimSuffix(path, "-oas.json") + ".json"
	case strings.HasSuffix(path, "-mcp.json"):
		apiDefPath = strings.TrimSuffix(path, "-mcp.json") + ".json"
	default:
		return false
	}

	if _, err := os.Stat(apiDefPath); err != nil {
		return false
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}

	var marker struct {
		OpenAPI string `json:"openapi"`
		Swagger string `json:"swagger"`
	}
	if err := json.Unmarshal(data, &marker); err != nil {
		return false
	}
	return marker.OpenAPI != "" || marker.Swagger != ""
}

// FromDir will load APIDefinitions from a directory on the filesystem. Definitions need
// to be the JSON representation of APIDefinition object
func (a APIDefinitionLoader) FromDir(dir string) []*APISpec {
	var specs []*APISpec
	// Grab json files from directory
	paths, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	for _, path := range paths {
		// Skip companion files (loaded separately)
		if a.isOASCompanionFile(path) {
			continue
		}

		spec, err := a.loadDefFromFilePath(path)

		if err != nil {
			continue
		}

		specs = append(specs, spec)
	}
	return specs
}
func (a APIDefinitionLoader) loadDefFromFilePath(filePath string) (*APISpec, error) {
	log.Info("Loading API Specification from ", filePath)

	data, err := os.ReadFile(filePath)
	if err != nil {
		log.Error("Couldn't read api configuration file: ", err)
		return nil, err
	}

	data, unresolved := a.resolveSecrets(data)

	var def apidef.APIDefinition
	err = json.Unmarshal(data, &def)
	if err != nil {
		log.Error("Couldn't unmarshal read file: ", err)
		return nil, err
	}

	nestDef := model.MergedAPI{APIDefinition: &def}
	// A file holds one API, and its OAS document may add references, so log
	// them all against this API once every file is read.
	defer func() { warnUnresolvedEnvReferencesForAPI(def.APIID, unresolved) }()
	if def.IsOAS {
		loader := openapi3.NewLoader()
		// Apply replaceSecrets to OAS bytes before parsing so secret prefixes
		// (vault://, env://, etc.) in the x-tyk-api-gateway extension are resolved.
		// Scoped to local-file reads only — resolving remote $ref content would be
		// an injection vector for operator-untrusted bytes.
		loader.ReadFromURIFunc = func(l *openapi3.Loader, uri *url.URL) ([]byte, error) {
			b, err := openapi3.ReadFromFile(l, uri)
			if err != nil {
				return nil, err
			}
			if uri == nil || uri.Scheme == "" || uri.Scheme == "file" {
				resolved, refs := a.resolveSecrets(b)
				unresolved = append(unresolved, refs...)

				return resolved, nil
			}
			return b, nil
		}

		var oasFilepath string
		if def.IsMCPManaged() {
			oasFilepath = a.GetMCPFilepath(filePath)
		} else {
			oasFilepath = a.GetOASFilepath(filePath)
		}

		oasDoc, err := loader.LoadFromFile(oasFilepath)
		if err == nil {
			oasObj := &oas.OAS{T: *oasDoc}

			visitor := schema.NewVisitor()
			visitor.AddSchemaManipulation(schema.TransformUnicodeEscapesToRE2Manipulation)
			visitor.ProcessOAS(oasObj)

			nestDef.OAS = oasObj
		}
	}

	return a.MakeSpec(&nestDef, nil)
}

func (a APIDefinitionLoader) getPathSpecs(apiVersionDef apidef.VersionInfo, conf config.Config) ([]URLSpec, bool) {
	ignoredPaths := a.compilePathSpec(apiVersionDef.Paths.Ignored, Ignored, conf)
	blackListPaths := a.compilePathSpec(apiVersionDef.Paths.BlackList, BlackList, conf)
	whiteListPaths := a.compilePathSpec(apiVersionDef.Paths.WhiteList, WhiteList, conf)

	combinedPath := []URLSpec{}
	combinedPath = append(combinedPath, ignoredPaths...)
	combinedPath = append(combinedPath, blackListPaths...)
	combinedPath = append(combinedPath, whiteListPaths...)

	return combinedPath, len(whiteListPaths) > 0
}

func (a APIDefinitionLoader) generateRegex(stringSpec string, newSpec *URLSpec, specType URLStatus, conf config.Config) {
	var (
		pattern string
		err     error
	)
	// Hook per-api settings here via newSpec *URLSpec
	isPrefixMatch := conf.HttpServerOptions.EnablePathPrefixMatching
	isSuffixMatch := conf.HttpServerOptions.EnablePathSuffixMatching
	isIgnoreCase := newSpec.IgnoreCase || conf.IgnoreEndpointCase

	pattern = httputil.PreparePathRegexp(stringSpec, isPrefixMatch, isSuffixMatch)

	// Case insensitive match
	if isIgnoreCase {
		pattern = "(?i)" + pattern
	}

	asRegex, err := regexp.Compile(pattern)
	log.WithError(err).Debugf("URLSpec: %s => %s type=%d", stringSpec, pattern, specType)

	newSpec.Status = specType
	newSpec.spec = asRegex
}

func (a APIDefinitionLoader) compilePathSpec(paths []string, specType URLStatus, conf config.Config) []URLSpec {
	// transform a configuration URL into an array of URLSpecs
	// This way we can iterate the whole array once, on match we break with status
	urlSpec := []URLSpec{}

	for _, stringSpec := range paths {
		newSpec := URLSpec{}
		a.generateRegex(stringSpec, &newSpec, specType, conf)
		urlSpec = append(urlSpec, newSpec)
	}

	return urlSpec
}

func (a APIDefinitionLoader) compileExtendedPathSpec(ignoreEndpointCase bool, paths []apidef.EndPointMeta, specType URLStatus, conf config.Config) []URLSpec {
	// transform an extended configuration URL into an array of URLSpecs
	// This way we can iterate the whole array once, on match we break with status
	urlSpec := []URLSpec{}

	for _, stringSpec := range paths {
		if stringSpec.Disabled {
			continue
		}

		newSpec := URLSpec{IgnoreCase: stringSpec.IgnoreCase || ignoreEndpointCase}
		a.generateRegex(stringSpec.Path, &newSpec, specType, conf)

		switch specType {
		case WhiteList:
			newSpec.Whitelist = stringSpec
		case BlackList:
			newSpec.Blacklist = stringSpec
		case Ignored:
			newSpec.Ignored = stringSpec
		}

		// Extend with method actions
		newSpec.MethodActions = stringSpec.MethodActions

		urlSpec = append(urlSpec, newSpec)
	}

	return urlSpec
}

func (a APIDefinitionLoader) compileMockResponsePathSpec(ignoreEndpointCase bool, paths []apidef.MockResponseMeta, specType URLStatus, conf config.Config) []URLSpec {
	var urlSpec []URLSpec

	for _, stringSpec := range paths {
		if stringSpec.Disabled {
			continue
		}

		newSpec := URLSpec{IgnoreCase: stringSpec.IgnoreCase || ignoreEndpointCase}
		a.generateRegex(stringSpec.Path, &newSpec, specType, conf)

		newSpec.MockResponse = stringSpec
		urlSpec = append(urlSpec, newSpec)
	}

	return urlSpec
}

func (a APIDefinitionLoader) compileCachedPathSpec(oldpaths []string, newpaths []apidef.CacheMeta, conf config.Config) []URLSpec {
	// transform an extended configuration URL into an array of URLSpecs
	// This way we can iterate the whole array once, on match we break with status
	urlSpec := []URLSpec{}

	for _, stringSpec := range oldpaths {
		newSpec := URLSpec{}
		a.generateRegex(stringSpec, &newSpec, Cached, conf)
		newSpec.CacheConfig.Method = SAFE_METHODS
		newSpec.CacheConfig.CacheKeyRegex = ""
		// Extend with method actions
		urlSpec = append(urlSpec, newSpec)
	}

	for _, spec := range newpaths {
		if spec.Disabled {
			continue
		}

		newSpec := URLSpec{}
		a.generateRegex(spec.Path, &newSpec, Cached, conf)
		newSpec.CacheConfig.Method = spec.Method
		newSpec.CacheConfig.CacheKeyRegex = spec.CacheKeyRegex
		newSpec.CacheConfig.CacheOnlyResponseCodes = spec.CacheOnlyResponseCodes
		newSpec.CacheConfig.Timeout = spec.Timeout
		// Extend with method actions
		urlSpec = append(urlSpec, newSpec)
	}

	return urlSpec
}

func (a APIDefinitionLoader) filterSprigFuncs() texttemplate.FuncMap {
	tmp := sprig.GenericFuncMap()
	delete(tmp, "env")
	delete(tmp, "expandenv")

	return texttemplate.FuncMap(tmp)
}

// errUnsafeTemplatePath marks a body transform template path rejected by resolveTemplatePath.
var errUnsafeTemplatePath = errors.New("unsafe template path")

// resolveTemplatePath returns the body transform template path the gateway will read.
// By default the path is confined to the configured TemplatePath root via the
// gateway's osutil.Root, which also resolves symlinks and relative segments. A
// relative path is tried against the root first, then against the working directory;
// either way the result must lie inside the root. When
// AllowUnsafeBodyTransformTemplatePaths is set the path is returned verbatim, without
// any validation.
func (a APIDefinitionLoader) resolveTemplatePath(path string) (string, error) {
	if a.Gw == nil {
		return "", errors.New("gateway is not initialized")
	}

	if a.Gw.GetConfig().AllowUnsafeBodyTransformTemplatePaths {
		return path, nil
	}

	if a.Gw.OSRoot == nil {
		return "", errors.New("OSRoot is not initialized")
	}

	resolved, err := a.Gw.OSRoot.Ensure(path)
	if filepath.IsAbs(path) {
		return resolved, err
	}

	if err == nil && fileExists(resolved) {
		return resolved, nil
	}

	// Before paths were confined, relative paths resolved against the working
	// directory, which is how the docs write them (templates/x.tmpl). Keep that
	// working, but only when the file exists and lies inside the root.
	if legacy, absErr := filepath.Abs(path); absErr == nil && fileExists(legacy) {
		return a.Gw.OSRoot.Ensure(legacy)
	}

	return resolved, err
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func (a APIDefinitionLoader) loadFileTemplate(path string) (*texttemplate.Template, error) {
	log.Debug("-- Loading template: ", path)

	templatePath, err := a.resolveTemplatePath(path)
	if err != nil {
		log.WithError(err).Warning("Path escape detected or invalid template path")
		return nil, fmt.Errorf("%w: %w", errUnsafeTemplatePath, err)
	}

	tmpName := filepath.Base(templatePath)
	return apidef.Template.New(tmpName).Funcs(a.filterSprigFuncs()).ParseFiles(templatePath)
}

func (a APIDefinitionLoader) loadBlobTemplate(blob string) (*texttemplate.Template, error) {
	log.Debug("-- Loading blob")
	uDec, err := base64.StdEncoding.DecodeString(blob)
	if err != nil {
		return nil, err
	}
	return apidef.Template.New("").Funcs(a.filterSprigFuncs()).Parse(string(uDec))
}

func (a APIDefinitionLoader) compileTransformPathSpec(paths []apidef.TemplateMeta, stat URLStatus, conf config.Config) []URLSpec {
	// transform an extended configuration URL into an array of URLSpecs
	// This way we can iterate the whole array once, on match we break with status
	urlSpec := []URLSpec{}

	log.Debug("Checking for transform paths...")
	for _, stringSpec := range paths {
		if stringSpec.Disabled {
			continue
		}

		log.Debug("-- Generating path")
		newSpec := URLSpec{}
		a.generateRegex(stringSpec.Path, &newSpec, stat, conf)
		// Extend with template actions

		newTransformSpec := TransformSpec{TemplateMeta: stringSpec}

		switch stringSpec.TemplateData.Mode {
		case apidef.UseFile:
			log.Debug("-- Using File mode")
			newTransformSpec.Template = result.New(a.loadFileTemplate(stringSpec.TemplateData.TemplateSource))
		case apidef.UseBlob:
			log.Debug("-- Blob mode")
			newTransformSpec.Template = result.New(a.loadBlobTemplate(stringSpec.TemplateData.TemplateSource))
		default:
			log.Warning("[Transform Templates] No template mode defined! Found: ", stringSpec.TemplateData.Mode)
			newTransformSpec.Template = result.Err[*texttemplate.Template](
				errors.New("no valid template mode defined, must be either 'file' or 'blob'"),
			)
		}

		if stat == Transformed {
			newSpec.TransformAction = newTransformSpec
		} else {
			newSpec.TransformResponseAction = newTransformSpec
		}

		urlSpec = append(urlSpec, newSpec)
	}

	return urlSpec
}

func (a APIDefinitionLoader) compileInjectedHeaderSpec(paths []apidef.HeaderInjectionMeta, stat URLStatus, conf config.Config) []URLSpec {
	// transform an extended configuration URL into an array of URLSpecs
	// This way we can iterate the whole array once, on match we break with status
	urlSpec := []URLSpec{}

	for _, stringSpec := range paths {
		if stringSpec.Disabled {
			continue
		}

		newSpec := URLSpec{}
		a.generateRegex(stringSpec.Path, &newSpec, stat, conf)
		// Extend with method actions
		if stat == HeaderInjected {
			newSpec.InjectHeaders = stringSpec
		} else {
			newSpec.InjectHeadersResponse = stringSpec
		}

		urlSpec = append(urlSpec, newSpec)
	}

	return urlSpec
}

func (a APIDefinitionLoader) compileMethodTransformSpec(paths []apidef.MethodTransformMeta, stat URLStatus, conf config.Config) []URLSpec {
	// transform an extended configuration URL into an array of URLSpecs
	// This way we can iterate the whole array once, on match we break with status
	urlSpec := []URLSpec{}

	for _, stringSpec := range paths {
		if stringSpec.Disabled {
			continue
		}

		newSpec := URLSpec{}
		a.generateRegex(stringSpec.Path, &newSpec, stat, conf)
		newSpec.MethodTransform = stringSpec

		urlSpec = append(urlSpec, newSpec)
	}

	return urlSpec
}

func (a APIDefinitionLoader) compileTimeoutPathSpec(paths []apidef.HardTimeoutMeta, stat URLStatus, conf config.Config) []URLSpec {
	// transform an extended configuration URL into an array of URLSpecs
	// This way we can iterate the whole array once, on match we break with status
	urlSpec := []URLSpec{}

	for _, stringSpec := range paths {
		if stringSpec.Disabled {
			continue
		}

		newSpec := URLSpec{}
		a.generateRegex(stringSpec.Path, &newSpec, stat, conf)
		// Extend with method actions
		newSpec.HardTimeout = stringSpec

		urlSpec = append(urlSpec, newSpec)
	}

	return urlSpec
}

func (a APIDefinitionLoader) compileRequestSizePathSpec(paths []apidef.RequestSizeMeta, stat URLStatus, conf config.Config) []URLSpec {
	// transform an extended configuration URL into an array of URLSpecs
	// This way we can iterate the whole array once, on match we break with status
	urlSpec := []URLSpec{}

	for _, stringSpec := range paths {
		if stringSpec.Disabled {
			continue
		}

		newSpec := URLSpec{}
		a.generateRegex(stringSpec.Path, &newSpec, stat, conf)
		// Extend with method actions
		newSpec.RequestSize = stringSpec

		urlSpec = append(urlSpec, newSpec)
	}

	return urlSpec
}

func (a APIDefinitionLoader) compileCircuitBreakerPathSpec(paths []apidef.CircuitBreakerMeta, stat URLStatus, apiSpec *APISpec, conf config.Config) []URLSpec {
	// transform an extended configuration URL into an array of URLSpecs
	// This way we can iterate the whole array once, on match we break with status
	urlSpec := []URLSpec{}

	for _, stringSpec := range paths {
		if stringSpec.Disabled {
			continue
		}

		newSpec := URLSpec{}
		a.generateRegex(stringSpec.Path, &newSpec, stat, conf)
		// Extend with method actions
		newSpec.CircuitBreaker = ExtendedCircuitBreakerMeta{CircuitBreakerMeta: stringSpec}
		log.Debug("Initialising circuit breaker for: ", stringSpec.Path)
		newSpec.CircuitBreaker.CB = circuit.NewRateBreaker(stringSpec.ThresholdPercent, stringSpec.Samples)

		// override backoff algorithm when is not desired to recheck the upstream before the ReturnToServiceAfter happens
		if stringSpec.DisableHalfOpenState {
			newSpec.CircuitBreaker.CB.BackOff = &backoff.StopBackOff{}
		}

		events := newSpec.CircuitBreaker.CB.Subscribe()
		go func(path string, spec *APISpec, breakerPtr *circuit.Breaker) {
			for e := range events {
				switch e {
				case circuit.BreakerTripped:
					log.Warning("[PROXY] [CIRCUIT BREAKER] Breaker tripped for path: ", path)
					log.Debug("Breaker tripped: ", e)

					go func(timeout int, breaker *circuit.Breaker) {
						log.Debug("-- Sleeping for (s): ", timeout)
						time.Sleep(time.Duration(timeout) * time.Second)
						log.Debug("-- Resetting breaker")
						breaker.Reset()
					}(newSpec.CircuitBreaker.ReturnToServiceAfter, breakerPtr)

					if spec.Proxy.ServiceDiscovery.UseDiscoveryService {
						log.Warning("[PROXY] [CIRCUIT BREAKER] Refreshing host list")
						a.Gw.ServiceCache.Delete(spec.APIID)
					}

					spec.FireEvent(EventBreakerTriggered, EventCurcuitBreakerMeta{
						EventMetaDefault: EventMetaDefault{Message: "Breaker Tripped"},
						CircuitEvent:     e,
						Path:             path,
						APIID:            spec.APIID,
					})

					spec.FireEvent(EventBreakerTripped, EventCurcuitBreakerMeta{
						EventMetaDefault: EventMetaDefault{Message: "Breaker Tripped"},
						CircuitEvent:     e,
						Path:             path,
						APIID:            spec.APIID,
					})

				case circuit.BreakerReset:
					spec.FireEvent(EventBreakerTriggered, EventCurcuitBreakerMeta{
						EventMetaDefault: EventMetaDefault{Message: "Breaker Reset"},
						CircuitEvent:     e,
						Path:             path,
						APIID:            spec.APIID,
					})

					spec.FireEvent(EventBreakerReset, EventCurcuitBreakerMeta{
						EventMetaDefault: EventMetaDefault{Message: "Breaker Reset"},
						CircuitEvent:     e,
						Path:             path,
						APIID:            spec.APIID,
					})

				case circuit.BreakerStop:
					// time to stop this Go-routine
					return
				}
			}
		}(stringSpec.Path, apiSpec, newSpec.CircuitBreaker.CB)

		urlSpec = append(urlSpec, newSpec)
	}

	return urlSpec
}

func (a APIDefinitionLoader) compileURLRewritesPathSpec(paths []apidef.URLRewriteMeta, stat URLStatus, conf config.Config) []URLSpec {
	// transform an extended configuration URL into an array of URLSpecs
	// This way we can iterate the whole array once, on match we break with status
	urlSpec := []URLSpec{}

	for _, stringSpec := range paths {
		if stringSpec.Disabled {
			continue
		}

		curStringSpec := stringSpec
		newSpec := URLSpec{}
		a.generateRegex(curStringSpec.Path, &newSpec, stat, conf)
		// Extend with method actions
		newSpec.URLRewrite = &curStringSpec

		urlSpec = append(urlSpec, newSpec)
	}

	return urlSpec
}

func (a APIDefinitionLoader) compileVirtualPathsSpec(paths []apidef.VirtualMeta, stat URLStatus, apiSpec *APISpec, conf config.Config) []URLSpec {
	if !conf.EnableJSVM {
		return nil
	}

	// transform an extended configuration URL into an array of URLSpecs
	// This way we can iterate the whole array once, on match we break with status
	urlSpec := []URLSpec{}
	for _, stringSpec := range paths {
		if stringSpec.Disabled {
			continue
		}

		newSpec := URLSpec{}
		a.generateRegex(stringSpec.Path, &newSpec, stat, conf)
		// Extend with method actions
		newSpec.VirtualPathSpec = stringSpec

		if apiSpec.CustomMiddleware.Driver == apidef.JavaScriptDriver {
			a.Gw.preLoadVirtualMetaCodeGoja(&newSpec.VirtualPathSpec, &apiSpec.GojaJSVM)
		} else {
			a.Gw.preLoadVirtualMetaCode(&newSpec.VirtualPathSpec, &apiSpec.JSVM)
		}

		urlSpec = append(urlSpec, newSpec)
	}

	return urlSpec
}

func (a APIDefinitionLoader) compileGopluginPathsSpec(paths []apidef.GoPluginMeta, stat URLStatus, _ *APISpec, conf config.Config) []URLSpec {

	// transform an extended configuration URL into an array of URLSpecs
	// This way we can iterate the whole array once, on match we break with status
	var urlSpec []URLSpec

	for _, stringSpec := range paths {
		if stringSpec.Disabled {
			continue
		}

		newSpec := URLSpec{}
		a.generateRegex(stringSpec.Path, &newSpec, stat, conf)
		// Extend with method actions
		newSpec.GoPluginMeta.Path = stringSpec.PluginPath
		newSpec.GoPluginMeta.SymbolName = stringSpec.SymbolName
		newSpec.GoPluginMeta.Meta.Method = stringSpec.Method
		newSpec.GoPluginMeta.Meta.Path = stringSpec.Path

		newSpec.GoPluginMeta.loadPlugin()

		urlSpec = append(urlSpec, newSpec)
	}

	return urlSpec
}

func (a APIDefinitionLoader) compilePersistGraphQLPathSpec(paths []apidef.PersistGraphQLMeta, stat URLStatus, apiSpec *APISpec, conf config.Config) []URLSpec {
	// transform an extended configuration URL into an array of URLSpecs
	// This way we can iterate the whole array once, on match we break with status
	urlSpec := []URLSpec{}

	for _, stringSpec := range paths {
		newSpec := URLSpec{}
		a.generateRegex(stringSpec.Path, &newSpec, stat, conf)
		// Extend with method actions
		newSpec.PersistGraphQL.Path = stringSpec.Path
		newSpec.PersistGraphQL.Method = stringSpec.Method
		newSpec.PersistGraphQL.Operation = stringSpec.Operation
		newSpec.PersistGraphQL.Variables = stringSpec.Variables

		urlSpec = append(urlSpec, newSpec)
	}

	return urlSpec
}

func (a APIDefinitionLoader) compileTrackedEndpointPathsSpec(paths []apidef.TrackEndpointMeta, stat URLStatus, conf config.Config) []URLSpec {

	urlSpec := []URLSpec{}

	for _, stringSpec := range paths {
		if stringSpec.Disabled {
			continue
		}

		newSpec := URLSpec{}
		a.generateRegex(stringSpec.Path, &newSpec, stat, conf)

		// set Path if it wasn't set
		if stringSpec.Path == "" {
			// even if it is empty (and regex matches everything) some middlewares expect to be value here
			stringSpec.Path = "/"
		}

		// Extend with method actions
		newSpec.TrackEndpoint = stringSpec
		urlSpec = append(urlSpec, newSpec)
	}

	return urlSpec
}

func (a APIDefinitionLoader) compileValidateJSONPathsSpec(paths []apidef.ValidatePathMeta, stat URLStatus, conf config.Config) []URLSpec {
	var urlSpec []URLSpec

	for _, stringSpec := range paths {
		if stringSpec.Disabled {
			continue
		}

		newSpec := URLSpec{}
		a.generateRegex(stringSpec.Path, &newSpec, stat, conf)
		// Extend with method actions

		stringSpec.SchemaCache = gojsonschema.NewGoLoader(stringSpec.Schema)
		newSpec.ValidatePathMeta = stringSpec
		urlSpec = append(urlSpec, newSpec)
	}

	return urlSpec
}

func (a APIDefinitionLoader) compileUnTrackedEndpointPathsSpec(paths []apidef.TrackEndpointMeta, stat URLStatus, conf config.Config) []URLSpec {
	urlSpec := []URLSpec{}

	for _, stringSpec := range paths {
		if stringSpec.Disabled {
			continue
		}

		newSpec := URLSpec{}
		a.generateRegex(stringSpec.Path, &newSpec, stat, conf)
		// Extend with method actions
		newSpec.DoNotTrackEndpoint = stringSpec
		urlSpec = append(urlSpec, newSpec)
	}

	return urlSpec
}

func (a APIDefinitionLoader) compileInternalPathsSpec(paths []apidef.InternalMeta, stat URLStatus, conf config.Config) []URLSpec {
	urlSpec := []URLSpec{}

	for _, stringSpec := range paths {
		if stringSpec.Disabled {
			continue
		}

		newSpec := URLSpec{}
		a.generateRegex(stringSpec.Path, &newSpec, stat, conf)
		// Extend with method actions
		newSpec.Internal = stringSpec
		urlSpec = append(urlSpec, newSpec)
	}

	return urlSpec
}

func (a APIDefinitionLoader) compileRateLimitPathsSpec(paths []apidef.RateLimitMeta, stat URLStatus, conf config.Config) []URLSpec {
	urlSpec := []URLSpec{}

	for _, stringSpec := range paths {
		if stringSpec.Disabled {
			continue
		}

		newSpec := URLSpec{}
		a.generateRegex(stringSpec.Path, &newSpec, stat, conf)
		// Extend with method actions
		newSpec.RateLimit = stringSpec
		urlSpec = append(urlSpec, newSpec)
	}

	return urlSpec
}

// compileOASValidateRequestPathSpec extracts ValidateRequest operations from OAS middleware
// and converts them to URLSpec entries that use the standard regex-based path matching algorithm.
// This ensures OAS validateRequest middleware respects gateway configurations like
// EnablePathPrefixMatching, EnablePathSuffixMatching, and IgnoreEndpointCase.
func (a APIDefinitionLoader) compileOASValidateRequestPathSpec(apiSpec *APISpec, conf config.Config) []URLSpec {
	if !apiSpec.IsOAS {
		return nil
	}

	middleware := apiSpec.OAS.GetTykMiddleware()
	if middleware == nil || len(middleware.Operations) == 0 {
		return nil
	}

	urlSpec := []URLSpec{}

	// Iterate through all OAS operations and find those with ValidateRequest enabled
	for operationID, operation := range middleware.Operations {
		if operation.ValidateRequest == nil || !operation.ValidateRequest.Enabled {
			continue
		}

		path, method := a.findPathAndMethodForOperation(apiSpec, operationID)
		if path == "" || method == "" {
			continue
		}

		newSpec := URLSpec{
			OASValidateRequestMeta: operation.ValidateRequest,
			OASMethod:              strings.ToUpper(method),
			OASPath:                path,
		}

		a.generateRegex(path, &newSpec, OASValidateRequest, conf)

		if classicPath := classicPathOf(apiSpec.OAS.Paths, path); classicPath != path {
			var classic URLSpec
			a.generateRegex(classicPath, &classic, OASValidateRequest, conf)
			newSpec.classicMatcher = classic.spec
		}

		urlSpec = append(urlSpec, newSpec)
	}

	urlSpec = groupCollapsedValidateRequestSpecs(urlSpec, apiSpec.OAS.Paths)

	urlSpec = a.addStaticPathShields(apiSpec, conf, urlSpec, OASValidateRequest, func(path, method string) URLSpec {
		return URLSpec{
			OASValidateRequestMeta: &oas.ValidateRequest{Enabled: false},
			OASMethod:              method,
			OASPath:                path,
		}
	})

	sortURLSpecsByPathPriority(urlSpec)

	return urlSpec
}

// groupCollapsedValidateRequestSpecs detects URLSpec entries that compile to the same
// regex+method pair and groups them as candidates on a single representative URLSpec.
// Candidates are sorted so that more restrictive path parameter schemas are tried first.
func groupCollapsedValidateRequestSpecs(specs []URLSpec, oasPaths *openapi3.Paths) []URLSpec {
	return groupCollapsedSpecs(specs, oasPaths, OASValidateRequest, func(indices []int, specs []URLSpec, toRemove map[int]bool) {
		mergeGroupIntoPrimary(indices, specs, toRemove)
	})
}

// groupCollapsedMockResponseSpecs is the mock response equivalent of
// groupCollapsedValidateRequestSpecs.
func groupCollapsedMockResponseSpecs(specs []URLSpec, oasPaths *openapi3.Paths) []URLSpec {
	return groupCollapsedSpecs(specs, oasPaths, OASMockResponse, func(indices []int, specs []URLSpec, toRemove map[int]bool) {
		mergeMockGroupIntoPrimary(indices, specs, toRemove)
	})
}

// groupCollapsedSpecs is the shared grouping logic for both validate request and mock
// response. It finds URLSpec entries with the same compiled regex+method, sorts them
// by restrictiveness, and calls the provided merge function to build candidates.
func groupCollapsedSpecs(
	specs []URLSpec,
	oasPaths *openapi3.Paths,
	status URLStatus,
	merge func(indices []int, specs []URLSpec, toRemove map[int]bool),
) []URLSpec {
	type key struct {
		regex  string
		method string
	}

	groups := make(map[key][]int)
	var order []key
	for i, s := range specs {
		if s.Status != status || s.spec == nil {
			continue
		}
		k := key{regex: s.spec.String(), method: s.OASMethod}
		if _, exists := groups[k]; !exists {
			order = append(order, k)
		}
		groups[k] = append(groups[k], i)
	}

	toRemove := make(map[int]bool)
	for _, k := range order {
		indices := groups[k]
		if len(indices) < 2 {
			continue
		}
		sortByRestrictiveness(indices, specs, oasPaths)
		merge(indices, specs, toRemove)
	}

	return removeIndices(specs, toRemove)
}

// mergeMockGroupIntoPrimary builds MockResponseCandidates from the sorted indices
// and assigns them to the primary (first) spec.
func mergeMockGroupIntoPrimary(indices []int, specs []URLSpec, toRemove map[int]bool) {
	primary := indices[0]
	candidates := make([]MockResponseCandidate, len(indices))
	for ci, idx := range indices {
		candidates[ci] = MockResponseCandidate{
			OASMockResponseMeta: specs[idx].OASMockResponseMeta,
			OASMethod:           specs[idx].OASMethod,
			OASPath:             specs[idx].OASPath,
		}
		if idx != primary {
			toRemove[idx] = true
		}
	}

	specs[primary].OASMockResponseMeta = candidates[0].OASMockResponseMeta
	specs[primary].OASMethod = candidates[0].OASMethod
	specs[primary].OASPath = candidates[0].OASPath
	specs[primary].OASMockResponseCandidates = candidates
}

// sortByRestrictiveness sorts spec indices so that more restrictive path parameter
// schemas come first. Ties in restrictiveness score are broken by total pattern length
// (longer patterns are more specific, e.g., ^\d+$ before .*), then alphabetically.
func sortByRestrictiveness(indices []int, specs []URLSpec, oasPaths *openapi3.Paths) {
	sort.Slice(indices, func(a, b int) bool {
		scoreA := pathParamRestrictiveness(specs[indices[a]].OASPath, specs[indices[a]].OASMethod, oasPaths)
		scoreB := pathParamRestrictiveness(specs[indices[b]].OASPath, specs[indices[b]].OASMethod, oasPaths)
		if scoreA != scoreB {
			return scoreA > scoreB
		}
		lenA := pathParamPatternLength(specs[indices[a]].OASPath, specs[indices[a]].OASMethod, oasPaths)
		lenB := pathParamPatternLength(specs[indices[b]].OASPath, specs[indices[b]].OASMethod, oasPaths)
		if lenA != lenB {
			return lenA > lenB
		}
		return specs[indices[a]].OASPath < specs[indices[b]].OASPath
	})
}

// mergeGroupIntoPrimary takes a sorted list of spec indices that share the same
// regex+method, builds ValidateRequestCandidates from them, and assigns them to
// the primary (first) spec. Non-primary indices are marked for removal.
func mergeGroupIntoPrimary(indices []int, specs []URLSpec, toRemove map[int]bool) {
	primary := indices[0]
	candidates := make([]ValidateRequestCandidate, len(indices))
	for ci, idx := range indices {
		candidates[ci] = ValidateRequestCandidate{
			OASValidateRequestMeta: specs[idx].OASValidateRequestMeta,
			OASMethod:              specs[idx].OASMethod,
			OASPath:                specs[idx].OASPath,
			classicMatcher:         specs[idx].classicMatcher,
		}
		if idx != primary {
			toRemove[idx] = true
		}
	}

	specs[primary].OASValidateRequestMeta = candidates[0].OASValidateRequestMeta
	specs[primary].OASMethod = candidates[0].OASMethod
	specs[primary].OASPath = candidates[0].OASPath
	specs[primary].OASValidateRequestCandidates = candidates
}

// removeIndices returns a new slice with entries at the given indices removed.
func removeIndices(specs []URLSpec, toRemove map[int]bool) []URLSpec {
	if len(toRemove) == 0 {
		return specs
	}
	result := make([]URLSpec, 0, len(specs)-len(toRemove))
	for i, s := range specs {
		if !toRemove[i] {
			result = append(result, s)
		}
	}
	return result
}

// pathParamRestrictiveness returns a score indicating how restrictive the path parameter
// schemas are for a given OAS path+method. Higher scores mean more restrictive. A plain
// type:string with no constraints scores 0 (catch-all), while type:number, type:integer,
// type:boolean, or any parameter with a pattern/enum/format scores higher.
func pathParamRestrictiveness(oasPath, method string, oasPaths *openapi3.Paths) int {
	if oasPaths == nil {
		return 0
	}
	pathItem := oasPaths.Value(oasPath)
	if pathItem == nil {
		return 0
	}
	op := pathItem.GetOperation(method)
	if op == nil {
		return 0
	}

	score := 0
	for _, paramRef := range candidatePathParameters(pathItem, op) {
		if paramRef == nil || paramRef.Value == nil || paramRef.Value.In != "path" {
			continue
		}
		param := paramRef.Value
		if param.Schema == nil || param.Schema.Value == nil {
			continue
		}
		score += schemaRestrictiveness(param.Schema.Value)
	}
	return score
}

// schemaRestrictiveness returns a score for how restrictive a single path parameter
// schema is. The hierarchy from most to least restrictive:
//
//	integer (7) > number (6) > boolean (5) > array (4) > object (3)
//	> string with constraints (2) > unconstrained string (0)
//
// This ensures that integer parameters are tried before number (since every integer
// is a valid number but not vice versa), and all typed parameters are tried before
// string which accepts everything.
func schemaRestrictiveness(s *openapi3.Schema) int {
	if s.Type != nil {
		switch {
		case s.Type.Is("integer"):
			return 7
		case s.Type.Is("number"):
			return 6
		case s.Type.Is("boolean"):
			return 5
		case s.Type.Is("array"):
			return 4
		case s.Type.Is("object"):
			return 3
		}
	}

	// type:string or untyped — check for constraints.
	hasPattern := s.Pattern != ""
	hasEnum := len(s.Enum) > 0
	hasFormat := s.Format != ""
	hasMinLen := s.MinLength != 0
	hasMaxLen := s.MaxLength != nil

	if hasPattern || hasEnum || hasFormat || hasMinLen || hasMaxLen {
		return 2
	}

	// Unconstrained string — matches everything.
	return 0
}

// pathParamPatternLength returns the total length of all path parameter pattern strings
// for a given OAS path+method. Used as a tie-breaker when restrictiveness scores are
// equal — longer patterns tend to be more specific (e.g., ^\d+$ vs .*).
func pathParamPatternLength(oasPath, method string, oasPaths *openapi3.Paths) int {
	if oasPaths == nil {
		return 0
	}
	pathItem := oasPaths.Value(oasPath)
	if pathItem == nil {
		return 0
	}
	op := pathItem.GetOperation(method)
	if op == nil {
		return 0
	}

	total := 0
	for _, paramRef := range candidatePathParameters(pathItem, op) {
		if paramRef == nil || paramRef.Value == nil || paramRef.Value.In != "path" {
			continue
		}
		if paramRef.Value.Schema != nil && paramRef.Value.Schema.Value != nil {
			total += len(paramRef.Value.Schema.Value.Pattern)
		}
	}
	return total
}

// candidatePathParameters returns the operation's parameters plus the path item's,
// leaving out any path-item parameter the operation redeclares.
func candidatePathParameters(pathItem *openapi3.PathItem, op *openapi3.Operation) openapi3.Parameters {
	if len(pathItem.Parameters) == 0 {
		return op.Parameters
	}

	if len(op.Parameters) == 0 {
		return pathItem.Parameters
	}

	params := make(openapi3.Parameters, 0, len(op.Parameters)+len(pathItem.Parameters))
	params = append(params, op.Parameters...)

	for _, ref := range pathItem.Parameters {
		if ref == nil || ref.Value == nil {
			continue
		}

		redeclared := slices.ContainsFunc(op.Parameters, func(own *openapi3.ParameterRef) bool {
			return own != nil && own.Value != nil && own.Value.In == ref.Value.In && own.Value.Name == ref.Value.Name
		})
		if !redeclared {
			params = append(params, ref)
		}
	}

	return params
}

// compileOASMockResponsePathSpec extracts MockResponse operations from OAS middleware
// and converts them to URLSpec entries that use the standard regex-based path matching algorithm.
// This ensures OAS mockResponse middleware respects gateway configurations like
// EnablePathPrefixMatching, EnablePathSuffixMatching, and IgnoreEndpointCase.
func (a APIDefinitionLoader) compileOASMockResponsePathSpec(apiSpec *APISpec, conf config.Config) []URLSpec {
	if !apiSpec.IsOAS {
		return nil
	}

	middleware := apiSpec.OAS.GetTykMiddleware()
	if middleware == nil || len(middleware.Operations) == 0 {
		return nil
	}

	urlSpec := []URLSpec{}

	// Iterate through all OAS operations and find those with MockResponse enabled
	for operationID, operation := range middleware.Operations {
		if operation.MockResponse == nil || !operation.MockResponse.Enabled {
			continue
		}

		path, method := a.findPathAndMethodForOperation(apiSpec, operationID)
		if path == "" || method == "" {
			continue
		}

		newSpec := URLSpec{
			OASMockResponseMeta: operation.MockResponse,
			OASMethod:           strings.ToUpper(method),
			OASPath:             path,
		}

		a.generateRegex(classicPathOf(apiSpec.OAS.Paths, path), &newSpec, OASMockResponse, conf)
		urlSpec = append(urlSpec, newSpec)
	}

	urlSpec = groupCollapsedMockResponseSpecs(urlSpec, apiSpec.OAS.Paths)

	urlSpec = a.addStaticPathShields(apiSpec, conf, urlSpec, OASMockResponse, func(path, method string) URLSpec {
		return URLSpec{
			OASMockResponseMeta: &oas.MockResponse{Enabled: false},
			OASMethod:           method,
			OASPath:             path,
		}
	})

	sortURLSpecsByPathPriority(urlSpec)

	return urlSpec
}

// addStaticPathShields adds synthetic disabled URLSpec entries for static OAS paths
// that don't already have an entry in urlSpec. These entries act as shields: when the
// middleware scans the path list, a static shield entry matches before any parameterised
// regex, and the middleware sees Enabled=false and skips it. This prevents parameterised
// paths (e.g. /employees/{id}) from incorrectly matching static paths (e.g. /employees/static).
//
// Shield entries are only added when urlSpec contains at least one parameterised path,
// since without parameterised paths there is no cross-matching risk.
func (a APIDefinitionLoader) addStaticPathShields(
	apiSpec *APISpec,
	conf config.Config,
	urlSpec []URLSpec,
	status URLStatus,
	newDisabledSpec func(path, method string) URLSpec,
) []URLSpec {
	if apiSpec.OAS.Paths == nil {
		return urlSpec
	}

	existing, hasParameterised := indexURLSpecs(urlSpec)
	if !hasParameterised {
		return urlSpec
	}

	for path, pathItem := range apiSpec.OAS.Paths.Map() {
		if httputil.IsMuxTemplate(path) {
			continue
		}
		for method := range pathItem.Operations() {
			method = strings.ToUpper(method)
			if _, exists := existing[path+":"+method]; exists {
				continue
			}
			newSpec := newDisabledSpec(path, method)
			a.generateRegex(path, &newSpec, status, conf)
			urlSpec = append(urlSpec, newSpec)
		}
	}

	return urlSpec
}

// indexURLSpecs builds a set of "path:METHOD" keys from the given specs and reports
// whether any spec uses a parameterised (mux-template) path.
func indexURLSpecs(specs []URLSpec) (existing map[string]struct{}, hasParameterised bool) {
	existing = make(map[string]struct{}, len(specs))
	for _, spec := range specs {
		existing[spec.OASPath+":"+spec.OASMethod] = struct{}{}
		if httputil.IsMuxTemplate(spec.OASPath) {
			hasParameterised = true
		}
	}
	return
}

// findPathAndMethodForOperation finds the path and method for a given operation ID
// by searching through the OAS paths.
func (a APIDefinitionLoader) findPathAndMethodForOperation(apiSpec *APISpec, operationID string) (string, string) {
	if apiSpec.OAS.Paths == nil {
		return "", ""
	}

	for path, pathItem := range apiSpec.OAS.Paths.Map() {
		for method, operation := range pathItem.Operations() {
			if operation.OperationID == operationID {
				return path, method
			}
		}
	}

	return "", ""
}

// classicPathOf takes an OAS path and converts it to the Tyk Classic path it was migrated from.
//
//	/users/{customRegex1}, customRegex1 has pattern [a-z]+  ->  /users/[a-z]+
//	/users/{id}, id has pattern [0-9]+                      ->  /users/{id}
//	/users/{id}                                             ->  /users/{id}
//	/users                                                  ->  /users
//
// Only the customRegexN placeholders migration generates are converted.
func classicPathOf(paths *openapi3.Paths, oasPath string) string {
	pathItem := paths.Value(oasPath)
	if pathItem == nil {
		return oasPath
	}

	return pathnormalizer.Denormalize(oasPath, pathItem.Parameters)
}

// sortURLSpecsByPathPriority sorts URLSpec entries using the same path priority
// rules as oasutil.SortByPathLength, ensuring consistent ordering across the gateway.
func sortURLSpecsByPathPriority(specs []URLSpec) {
	sort.Slice(specs, func(i, j int) bool {
		return oasutil.PathLess(specs[i].OASPath, specs[j].OASPath)
	})
}

// extractMCPPrimitivesToPaths extracts MCP primitives (tools, resources, prompts) from the OAS
// definition and populates them into the ExtendedPaths structure for each API version.
// It also adds built-in MCP operation paths (tools/call, resources/read, prompts/get) to
// the Internal middleware configuration.
func (a APIDefinitionLoader) extractMCPPrimitivesToPaths(spec *APISpec, def *model.MergedAPI) {
	middleware := spec.OAS.GetTykMiddleware()
	if middleware == nil {
		return
	}

	for versionName := range def.VersionData.Versions {
		versionInfo := def.VersionData.Versions[versionName]

		// Extract MCP primitives to extended paths
		middleware.ExtractPrimitivesToExtendedPaths(&versionInfo.ExtendedPaths)

		// Add built-in MCP operation paths to Internal middleware
		a.addInternalMWtoMCPOperations(spec, &versionInfo.ExtendedPaths)

		def.VersionData.Versions[versionName] = versionInfo
	}
}

// addInternalMWtoMCPOperations adds built-in MCP operation paths (tools/call, resources/read,
// prompts/get) to the Internal middleware configuration if they exist in the OAS definition.
func (a APIDefinitionLoader) addInternalMWtoMCPOperations(spec *APISpec, extendedPaths *apidef.ExtendedPathsSet) {
	builtInOperationPaths := []string{
		"/" + mcp.MethodToolsCall,
		"/" + mcp.MethodResourcesRead,
		"/" + mcp.MethodPromptsGet,
	}

	for _, path := range builtInOperationPaths {
		if spec.OAS.Paths != nil && spec.OAS.Paths.Find(path) != nil {
			extendedPaths.Internal = append(extendedPaths.Internal, apidef.InternalMeta{
				Path:     path,
				Method:   http.MethodPost,
				Disabled: false,
			})
		}
	}
}

// initMCPConfiguration initializes MCP-specific configuration for the API spec.
// This includes registering VEM prefixes, populating the primitives map,
// calculating allow-list flags, and setting up the JSON-RPC router if needed.
func (a APIDefinitionLoader) initMCPConfiguration(spec *APISpec) {
	mcp.RegisterVEMPrefixes()
	a.populateMCPPrimitivesMap(spec)
	a.calculateMCPAllowlistFlags(spec)

	if spec.JsonRpcVersion == apidef.JsonRPC20 {
		spec.JSONRPCRouter = mcp.NewRouter()
	}
}

func (a APIDefinitionLoader) getExtendedPathSpecs(apiVersionDef apidef.VersionInfo, apiSpec *APISpec, conf config.Config) ([]URLSpec, bool) {
	// TODO: New compiler here, needs to put data into a different structure

	mockResponsePaths := a.compileMockResponsePathSpec(apiVersionDef.IgnoreEndpointCase, apiVersionDef.ExtendedPaths.MockResponse, MockResponse, conf)
	ignoredPaths := a.compileExtendedPathSpec(apiVersionDef.IgnoreEndpointCase, apiVersionDef.ExtendedPaths.Ignored, Ignored, conf)
	blackListPaths := a.compileExtendedPathSpec(apiVersionDef.IgnoreEndpointCase, apiVersionDef.ExtendedPaths.BlackList, BlackList, conf)
	whiteListPaths := a.compileExtendedPathSpec(apiVersionDef.IgnoreEndpointCase, apiVersionDef.ExtendedPaths.WhiteList, WhiteList, conf)
	cachedPaths := a.compileCachedPathSpec(apiVersionDef.ExtendedPaths.Cached, apiVersionDef.ExtendedPaths.AdvanceCacheConfig, conf)
	transformPaths := a.compileTransformPathSpec(apiVersionDef.ExtendedPaths.Transform, Transformed, conf)
	transformResponsePaths := a.compileTransformPathSpec(apiVersionDef.ExtendedPaths.TransformResponse, TransformedResponse, conf)
	transformJQPaths := a.compileTransformJQPathSpec(apiVersionDef.ExtendedPaths.TransformJQ, TransformedJQ)
	transformJQResponsePaths := a.compileTransformJQPathSpec(apiVersionDef.ExtendedPaths.TransformJQResponse, TransformedJQResponse)
	headerTransformPaths := a.compileInjectedHeaderSpec(apiVersionDef.ExtendedPaths.TransformHeader, HeaderInjected, conf)
	headerTransformPathsOnResponse := a.compileInjectedHeaderSpec(apiVersionDef.ExtendedPaths.TransformResponseHeader, HeaderInjectedResponse, conf)
	hardTimeouts := a.compileTimeoutPathSpec(apiVersionDef.ExtendedPaths.HardTimeouts, HardTimeout, conf)
	circuitBreakers := a.compileCircuitBreakerPathSpec(apiVersionDef.ExtendedPaths.CircuitBreaker, CircuitBreaker, apiSpec, conf)
	urlRewrites := a.compileURLRewritesPathSpec(apiVersionDef.ExtendedPaths.URLRewrite, URLRewrite, conf)
	virtualPaths := a.compileVirtualPathsSpec(apiVersionDef.ExtendedPaths.Virtual, VirtualPath, apiSpec, conf)
	requestSizes := a.compileRequestSizePathSpec(apiVersionDef.ExtendedPaths.SizeLimit, RequestSizeLimit, conf)
	methodTransforms := a.compileMethodTransformSpec(apiVersionDef.ExtendedPaths.MethodTransforms, MethodTransformed, conf)
	trackedPaths := a.compileTrackedEndpointPathsSpec(apiVersionDef.ExtendedPaths.TrackEndpoints, RequestTracked, conf)
	unTrackedPaths := a.compileUnTrackedEndpointPathsSpec(apiVersionDef.ExtendedPaths.DoNotTrackEndpoints, RequestNotTracked, conf)
	validateJSON := a.compileValidateJSONPathsSpec(apiVersionDef.ExtendedPaths.ValidateJSON, ValidateJSONRequest, conf)
	internalPaths := a.compileInternalPathsSpec(apiVersionDef.ExtendedPaths.Internal, Internal, conf)
	goPlugins := a.compileGopluginPathsSpec(apiVersionDef.ExtendedPaths.GoPlugin, GoPlugin, apiSpec, conf)
	persistGraphQL := a.compilePersistGraphQLPathSpec(apiVersionDef.ExtendedPaths.PersistGraphQL, PersistGraphQL, apiSpec, conf)
	rateLimitPaths := a.compileRateLimitPathsSpec(apiVersionDef.ExtendedPaths.RateLimit, RateLimit, conf)

	// OAS-specific middleware paths - compiled alongside Classic middleware
	// The compile functions handle nil/empty OAS gracefully by returning empty slices
	oasValidateRequestPaths := a.compileOASValidateRequestPathSpec(apiSpec, conf)
	oasMockResponsePaths := a.compileOASMockResponsePathSpec(apiSpec, conf)

	combinedPath := []URLSpec{}
	combinedPath = append(combinedPath, mockResponsePaths...)
	combinedPath = append(combinedPath, ignoredPaths...)
	combinedPath = append(combinedPath, blackListPaths...)
	combinedPath = append(combinedPath, whiteListPaths...)
	combinedPath = append(combinedPath, cachedPaths...)
	combinedPath = append(combinedPath, transformPaths...)
	combinedPath = append(combinedPath, transformResponsePaths...)
	combinedPath = append(combinedPath, transformJQPaths...)
	combinedPath = append(combinedPath, transformJQResponsePaths...)
	combinedPath = append(combinedPath, headerTransformPaths...)
	combinedPath = append(combinedPath, headerTransformPathsOnResponse...)
	combinedPath = append(combinedPath, hardTimeouts...)
	combinedPath = append(combinedPath, circuitBreakers...)
	combinedPath = append(combinedPath, urlRewrites...)
	combinedPath = append(combinedPath, requestSizes...)
	combinedPath = append(combinedPath, goPlugins...)
	combinedPath = append(combinedPath, persistGraphQL...)
	combinedPath = append(combinedPath, virtualPaths...)
	combinedPath = append(combinedPath, methodTransforms...)
	combinedPath = append(combinedPath, trackedPaths...)
	combinedPath = append(combinedPath, unTrackedPaths...)
	combinedPath = append(combinedPath, validateJSON...)
	combinedPath = append(combinedPath, internalPaths...)
	combinedPath = append(combinedPath, rateLimitPaths...)
	combinedPath = append(combinedPath, oasValidateRequestPaths...)
	combinedPath = append(combinedPath, oasMockResponsePaths...)

	// Enable whitelist mode if there are whitelist paths or operation-level allows.
	// For MCP APIs, we disable global whitelist mode here (whiteListEnabled = false), but this
	// does NOT mean whitelisting is disabled for MCP APIs. Instead, MCP APIs use a more complex
	// whitelist enforcement strategy that happens in the VersionCheck middleware:
	// 1. Setting whiteListEnabled=false prevents blocking the main listen path before JSON-RPC
	//    routing can parse the request and determine the target primitive/operation.
	// 2. After JSON-RPC routing, allowlist enforcement happens at the VEM level during sequential
	//    routing in VersionCheck middleware (see handleMCPPrimitiveNotFound and VEM WhiteList checks).
	// 3. VEM WhiteList entries are checked in both URLAllowedAndIgnored and VersionCheck.ProcessRequest
	//    to enforce access control on individual primitives (tools/resources/prompts) and operations.
	//
	// This two-phase approach ensures:
	// - Initial JSON-RPC requests reach the middleware for parsing
	// - Subsequent internal VEM requests are properly whitelisted/blacklisted
	// - Allow-list configuration works correctly at the primitive/operation level
	whiteListEnabled := len(whiteListPaths) > 0 || apiSpec.OperationsAllowListEnabled
	if apiSpec.IsMCP() {
		whiteListEnabled = false
	}

	return combinedPath, whiteListEnabled
}

func (a *APISpec) Init(authStore, healthStore, orgStore storage.Handler) {
	a.AuthManager.Init(authStore)
	a.Health.Init(healthStore)
	a.OrgSessionManager.Init(orgStore)
}

func (a *APISpec) UnloadUpstreamCertMonitoring() {
	if a.upstreamCertExpiryCancelFunc != nil {
		log.
			WithField("api_id", a.APIID).
			WithField("api_name", a.Name).
			Debug("Stopping upstream certificate expiry check batcher")

		a.upstreamCertExpiryCancelFunc()
	}
}

func (a *APISpec) StopSessionManagerPool() {
	a.OrgSessionManager.Stop()
}

func (a *APISpec) getURLStatus(stat URLStatus) RequestStatus {
	switch stat {
	case Ignored:
		return StatusOkAndIgnore
	case BlackList:
		return EndPointNotAllowed
	case WhiteList:
		return StatusOk
	case Cached:
		return StatusCached
	case Transformed:
		return StatusTransform
	case TransformedJQ:
		return StatusTransformJQ
	case HeaderInjected:
		return StatusHeaderInjected
	case HeaderInjectedResponse:
		return StatusHeaderInjectedResponse
	case TransformedResponse:
		return StatusTransformResponse
	case TransformedJQResponse:
		return StatusTransformJQResponse
	case HardTimeout:
		return StatusHardTimeout
	case CircuitBreaker:
		return StatusCircuitBreaker
	case URLRewrite:
		return StatusURLRewrite
	case VirtualPath:
		return StatusVirtualPath
	case RequestSizeLimit:
		return StatusRequestSizeControlled
	case MethodTransformed:
		return StatusMethodTransformed
	case RequestTracked:
		return StatusRequestTracked
	case RequestNotTracked:
		return StatusRequestNotTracked
	case ValidateJSONRequest:
		return StatusValidateJSON
	case OASValidateRequest:
		return StatusOASValidateRequest
	case OASMockResponse:
		return StatusOASMockResponse
	case Internal:
		return StatusInternal
	case GoPlugin:
		return StatusGoPlugin
	case PersistGraphQL:
		return StatusPersistGraphQL
	case RateLimit:
		return StatusRateLimit
	default:
		log.Error("URL Status was not one of Ignored, Blacklist or WhiteList! Blocking.")
		return EndPointNotAllowed
	}
}

// URLAllowedAndIgnored checks if a url is allowed and ignored.
func (a *APISpec) URLAllowedAndIgnored(r *http.Request, rxPaths []URLSpec, whiteListStatus bool) (RequestStatus, interface{}) {
	// Skip Whitelist and Blocklist for CORS preflight requests when CORS is enabled and passthrough is disabled.
	// Let CORS middleware process this request.
	if a.CORS.Enable && !a.CORS.OptionsPassthrough && httputil.IsCORSPreflightRequest(r) {
		return StatusOkAndIgnore, nil
	}

	for i := range rxPaths {
		if !rxPaths[i].matchesPath(r.URL.Path, a) {
			continue
		}

		if r.Method == rxPaths[i].Internal.Method && rxPaths[i].Status == Internal {
			// MCP primitive VEMs return 404 to avoid exposing internal-only endpoints.
			// They can only be accessed via JSON-RPC routing (MCP, A2A, etc.), not via generic looping.
			if a.IsMCP() && mcp.IsPrimitiveVEMPath(rxPaths[i].Internal.Path) {
				if !httpctx.IsJsonRPCRouting(r) {
					return MCPPrimitiveNotFound, nil
				}
			} else if !ctxLoopingEnabled(r) {
				// Regular internal endpoints require looping to be enabled.
				return EndPointNotAllowed, nil
			}
		}
	}

	// Check if ignored
	for i := range rxPaths {
		if !rxPaths[i].matchesPath(r.URL.Path, a) {
			continue
		}

		if rxPaths[i].MethodActions == nil {
			switch rxPaths[i].Status {
			case WhiteList:
				if rxPaths[i].Whitelist.Method != "" {
					if rxPaths[i].Whitelist.Method != r.Method {
						continue
					}

					return a.getURLStatus(rxPaths[i].Status), nil
				}
			case BlackList:
				if rxPaths[i].Blacklist.Method != "" {
					if rxPaths[i].Blacklist.Method != r.Method {
						continue
					}

					return a.getURLStatus(rxPaths[i].Status), nil
				}
			case Ignored:
				if rxPaths[i].Ignored.Method != "" {
					if rxPaths[i].Ignored.Method != r.Method {
						continue
					}
				}

				return a.getURLStatus(rxPaths[i].Status), nil
			case MockResponse:
				if rxPaths[i].MockResponse.Method != r.Method {
					continue
				}

				return StatusRedirectFlowByReply, rxPaths[i].MockResponse
			}
		} else { // Deprecated
			// We are using an extended path set, check for the method
			methodMeta, matchMethodOk := rxPaths[i].MethodActions[r.Method]
			if !matchMethodOk {
				continue
			}

			// Matched the method, check what status it is
			// TODO: Extend here for additional reply options
			switch methodMeta.Action {
			case apidef.NoAction:
				// NoAction status means we're not treating this request in any special or exceptional way
				return a.getURLStatus(rxPaths[i].Status), nil
			case apidef.Reply:
				return StatusRedirectFlowByReply, &methodMeta
			default:
				log.Error("URL Method Action was not set to NoAction, blocking.")
				return EndPointNotAllowed, nil
			}
		}

		// MCP primitive VEMs: continue checking for BlackList even outside whitelist mode.
		// This allows explicit BlackList entries to block primitives without Allow.
		if a.IsMCP() && rxPaths[i].Status == Internal && r.Method == rxPaths[i].Internal.Method {
			if mcp.IsPrimitiveVEMPath(rxPaths[i].Internal.Path) {
				if httpctx.IsJsonRPCRouting(r) {
					continue // Keep looking for WhiteList/BlackList
				}
			}
		}

		if whiteListStatus {
			// We have a whitelist, nothing gets through unless specifically defined
			switch rxPaths[i].Status {
			case WhiteList, BlackList, Ignored:
				// These are handled in the switch above, continue to process them
			case Internal:
				if r.Method == rxPaths[i].Internal.Method {
					if ctxLoopingEnabled(r) {
						// Regular internal endpoints use generic looping check.
						return a.getURLStatus(rxPaths[i].Status), nil
					}
				}
				return EndPointNotAllowed, nil
			default:
				return EndPointNotAllowed, nil
			}
		}

		if rxPaths[i].Status == Transformed {
			return a.getURLStatus(rxPaths[i].Status), &rxPaths[i].TransformAction
		}

		if rxPaths[i].TransformJQAction.Filter != "" {
			return a.getURLStatus(rxPaths[i].Status), &rxPaths[i].TransformJQAction
		}

		// TODO: Fix, Not a great detection method
		if len(rxPaths[i].InjectHeaders.Path) > 0 {
			return a.getURLStatus(rxPaths[i].Status), &rxPaths[i].InjectHeaders
		}

		// Using a legacy path, handle it raw.
		return a.getURLStatus(rxPaths[i].Status), nil
	}

	// Nothing matched - should we still let it through?
	if whiteListStatus {
		// We have a whitelist, nothing gets through unless specifically defined
		return EndPointNotAllowed, nil
	}

	// No whitelist, but also not in any of the other lists, let it through and filter
	return StatusOk, nil
}

func (a *APISpec) getVersionFromRequest(r *http.Request) string {
	if vName := ctxGetVersionName(r); vName != nil {
		return *vName
	}

	if a.VersionData.NotVersioned && !a.VersionDefinition.Enabled {
		return ""
	}

	var vName string
	defer ctxSetVersionName(r, &vName)

	switch a.VersionDefinition.Location {
	case apidef.HeaderLocation:
		vName = r.Header.Get(a.VersionDefinition.Key)
		if a.VersionDefinition.StripVersioningData {
			log.Debug("Stripping version from header: ", vName)
			defer r.Header.Del(a.VersionDefinition.Key)
		}

		return vName
	case apidef.URLParamLocation:
		vName = r.URL.Query().Get(a.VersionDefinition.Key)
		if a.VersionDefinition.StripVersioningData {
			log.Debug("Stripping version from query: ", vName)
			q := r.URL.Query()
			q.Del(a.VersionDefinition.Key)
			r.URL.RawQuery = q.Encode()
		}

		return vName
	case apidef.URLLocation:
		uPath := a.StripListenPath(r.URL.Path)
		uPath = strings.TrimPrefix(uPath, "/"+a.Slug)

		// First non-empty part of the path is the version ID
		for _, part := range strings.Split(uPath, "/") {
			if part != "" {
				matchesUrlVersioningPattern := true
				if a.VersionDefinition.UrlVersioningPattern != "" {
					re, err := regexp.Compile(a.VersionDefinition.UrlVersioningPattern)
					if err != nil {
						log.Error("Error compiling versioning pattern: ", err)
					} else {
						matchesUrlVersioningPattern = re.Match([]byte(part))
					}
				}

				if (a.VersionDefinition.StripVersioningData || a.VersionDefinition.StripPath) && matchesUrlVersioningPattern {
					log.Debug("Stripping version from url: ", part)

					r.URL.Path = strings.Replace(r.URL.Path, part+"/", "", 1)
					r.URL.RawPath = strings.Replace(r.URL.RawPath, part+"/", "", 1)
				}

				//never delete this line as there's an easy to miss defer statement above
				vName = part

				return part
			}
		}
	}

	return ""
}

// RequestValid will check if an incoming request has valid version
// data and return a RequestStatus that describes the status of the
// request
func (a *APISpec) RequestValid(r *http.Request) (bool, RequestStatus) {
	versionInfo, status := a.Version(r)

	// Screwed up version info - fail and pass through
	if status != StatusOk {
		return false, status
	}

	// Load path data and whitelist data for version
	versionPaths, ok := a.RxPaths[versionInfo.Name]
	if !ok {
		log.Error("no RX Paths found for version ", versionInfo.Name)
		return false, VersionDoesNotExist
	}

	whiteListStatus, ok := a.WhiteListEnabled[versionInfo.Name]
	if !ok {
		log.Error("no whitelist data found")
		return false, VersionWhiteListStatusNotFound
	}

	if a.VersionData.NotVersioned && a.Expired() {
		return false, APIExpired
	} else if !a.VersionData.NotVersioned && versionInfo.Expired() { // Deprecated
		return false, VersionExpired
	}

	// not expired, let's check path info
	status, _ = a.URLAllowedAndIgnored(r, versionPaths, whiteListStatus)
	switch status {
	case EndPointNotAllowed:
		return false, status
	case MCPPrimitiveNotFound:
		return false, status
	case StatusRedirectFlowByReply:
		return true, status
	case StatusOkAndIgnore, StatusCached, StatusTransform,
		StatusHeaderInjected, StatusMethodTransformed:
		return true, status
	default:
		return true, StatusOk
	}
}

func (a *APISpec) Expired() bool {
	// Never expires
	if a.Expiration == "" || a.Expiration == "-1" {
		return false
	}

	// otherwise use parsed timestamp
	if a.ExpirationTs.IsZero() {
		log.Error("Could not parse expiration date, disallow")
		return true
	}

	return time.Since(a.ExpirationTs) >= 0
}

// Version attempts to extract the version data from a request, depending on where it is stored in the
// request (currently only "header" is supported)
func (a *APISpec) Version(r *http.Request) (*apidef.VersionInfo, RequestStatus) {
	var version apidef.VersionInfo

	// try the context first
	if v := ctxGetVersionInfo(r); v != nil {
		version = *v
	} else {
		// Are we versioned?
		if a.VersionData.NotVersioned {
			ambiguous := a.CheckForAmbiguousDefaultVersions()
			if ambiguous {
				return nil, VersionAmbiguousDefault
			}

			ok := false
			version, ok = a.GetSingleOrDefaultVersion()
			if !ok {
				return nil, VersionDefaultForNotVersionedNotFound
			}
		} else {
			// Extract Version Info
			// First checking for if default version is set
			vName := a.getVersionFromRequest(r)
			if vName == "" {
				if a.VersionData.DefaultVersion == "" {
					return &version, VersionNotFound
				}
				vName = a.VersionData.DefaultVersion
				ctxSetDefaultVersion(r)
			}
			// Load Version Data - General
			var ok bool
			if version, ok = a.VersionData.Versions[vName]; !ok {
				if a.VersionDefinition.FallbackToDefault {
					log.Debugf("fallback to default version: %s", a.VersionData.DefaultVersion)
					if version, ok = a.VersionData.Versions[a.VersionData.DefaultVersion]; ok {
						return &version, StatusOk
					}
				}

				return &version, VersionDoesNotExist
			}
		}

		// cache for the future
		ctxSetVersionInfo(r, &version)
	}

	return &version, StatusOk
}

// GetSingleOrDefaultVersion determines and returns a single version or the default version if only one or a default exists.
// Returns versionInfo and a boolean indicating success or failure.
func (a *APISpec) GetSingleOrDefaultVersion() (versionInfo apidef.VersionInfo, ok bool) {
	// If only one version exists, we can safely return this one
	if len(a.VersionData.Versions) == 1 {
		for _, v := range a.VersionData.Versions {
			return v, true
		}
	}

	// Now we check if a default version is defined and will look for it, when NotVersioned is set to false.
	// Otherwise, we skip this check.
	if !a.VersionData.NotVersioned && a.VersionData.DefaultVersion != "" {
		versionInfo, ok = a.VersionData.Versions[a.VersionData.DefaultVersion]
		return versionInfo, ok
	}

	// If no default version is defined, we try to find one named "Default", "default" or ""
	if versionInfo, ok = a.VersionData.Versions["Default"]; ok {
		return versionInfo, ok
	}

	if versionInfo, ok = a.VersionData.Versions["default"]; ok {
		return versionInfo, ok
	}

	if versionInfo, ok = a.VersionData.Versions[""]; ok {
		return versionInfo, ok
	}

	// If we reach this point, we tried everything to find a default version and failed
	return apidef.VersionInfo{}, false
}

// CheckForAmbiguousDefaultVersions checks if there are multiple ambiguous default versions in the version data.
func (a *APISpec) CheckForAmbiguousDefaultVersions() bool {
	foundDefaultVersions := 0
	for key := range a.VersionData.Versions {
		switch key {
		case "Default":
			fallthrough
		case "default":
			fallthrough
		case "":
			foundDefaultVersions++
		}
	}

	return foundDefaultVersions > 1
}

// StripListenPath will strip the listen path from the URL, keeping version in tact.
func (a *APISpec) StripListenPath(reqPath string) string {
	return httputil.StripListenPath(a.Proxy.ListenPath, reqPath)
}

// StripVersionPath will strip the version from the URL. The input URL
// should already have listen path stripped.
func (a *APISpec) StripVersionPath(reqPath string) string {
	// First part of the url is the version fragment
	part := strings.Split(strings.Trim(reqPath, "/"), "/")[0]

	matchesUrlVersioningPattern := true
	if a.VersionDefinition.UrlVersioningPattern != "" {
		re, err := regexp.Compile(a.VersionDefinition.UrlVersioningPattern)
		if err != nil {
			log.Error("Error compiling versioning pattern: ", err)
		} else {
			matchesUrlVersioningPattern = re.Match([]byte(part))
		}
	}

	if (a.VersionDefinition.StripVersioningData || a.VersionDefinition.StripPath) && matchesUrlVersioningPattern {
		return strings.Replace(reqPath, "/"+part+"/", "/", 1)
	}

	return reqPath
}

func (a *APISpec) SanitizeProxyPaths(r *http.Request) {
	if !a.Proxy.StripListenPath {
		return
	}

	// Do not strip an already-final path selected by a rewrite-like middleware.
	if !a.GlobalConfig.ApplyStripListenPathToURLRewrite && ctxGetUrlRewritePath(r) != "" {
		return
	}

	log.Debug("Stripping proxy listen path: ", a.Proxy.ListenPath)

	r.URL.Path = a.StripListenPath(r.URL.Path)
	if r.URL.RawPath != "" {
		r.URL.RawPath = a.StripListenPath(r.URL.RawPath)
	}

	log.Debug("Upstream path is: ", r.URL.Path)
}

func (a *APISpec) PrepareRequestToLog(r *http.Request) *http.Request {
	dup := r.Clone(r.Context())
	a.PrepareRequestToLogInPlace(dup)
	return dup
}

func (a *APISpec) PrepareRequestToLogShallowClone(r *http.Request) *http.Request {
	dup := *r

	if r.URL != nil {
		dup.URL = new(*r.URL)
	}

	a.PrepareRequestToLogInPlace(&dup)
	return &dup
}

func (a *APISpec) PrepareRequestToLogInPlace(r *http.Request) {
	a.SanitizeProxyPaths(r)

	// appends path if upstream ha path e.g. http://httpbin.org/anything
	if a.target != nil && a.target.Path != "" {
		r.URL.Path = singleJoiningSlash(a.target.Path, r.URL.Path, a.Proxy.DisableStripSlash)
		if r.URL.RawPath != "" {
			r.URL.RawPath = singleJoiningSlash(a.target.Path, r.URL.RawPath, a.Proxy.DisableStripSlash)
		}
	}
}

func (a *APISpec) getRedirectTargetUrl(inputUrl *url.URL) (*url.URL, error) {
	if inputUrl == nil {
		return nil, errors.New("input url is nil")
	}

	cloneUrl := *inputUrl
	newPath, err := url.JoinPath("/", a.target.Host, a.StripListenPath(cloneUrl.Path))

	if err != nil {
		return nil, err
	}

	cloneUrl.Path = newPath
	cloneUrl.RawPath = newPath
	return &cloneUrl, nil
}

// hasActiveMock checks if specification has at least one active mock.
func (a *APISpec) hasActiveMock() bool {
	if !a.IsOAS {
		return false
	}

	middleware := a.OAS.GetTykMiddleware()
	if middleware == nil {
		return false
	}

	for _, operation := range middleware.Operations {
		if operation.MockResponse != nil && operation.MockResponse.Enabled {
			return true
		}
	}

	// Check MCP primitives (tools, resources, prompts)
	return middleware.HasMCPPrimitivesMocks()
}

func (a *APISpec) hasVirtualEndpoint() bool {
	for _, version := range a.VersionData.Versions {
		for _, virtual := range version.ExtendedPaths.Virtual {
			if !virtual.Disabled {
				return true
			}
		}
	}

	return false
}

// isListeningOnPort checks whether the API listens on the given port.
func (a *APISpec) isListeningOnPort(port int, gwConfig *config.Config) bool {
	if a.ListenPort == 0 {
		return gwConfig.ListenPort == port
	}

	return a.ListenPort == port
}

type RoundRobin struct {
	pos uint32
}

func (r *RoundRobin) WithLen(len int) int {
	if len < 1 {
		return 0
	}
	// -1 to start at 0, not 1
	cur := atomic.AddUint32(&r.pos, 1) - 1
	return int(cur) % len
}

func (a APIDefinitionLoader) populateMCPPrimitivesMap(spec *APISpec) {
	if !spec.IsMCP() {
		return
	}

	middleware := spec.OAS.GetTykMiddleware()
	if middleware == nil {
		return
	}

	spec.MCPPrimitives = make(map[string]string)

	for name := range middleware.McpTools {
		spec.MCPPrimitives["tool:"+name] = mcp.ToolPrefix + name
	}

	for name := range middleware.McpResources {
		spec.MCPPrimitives["resource:"+name] = mcp.ResourcePrefix + name
	}

	for name := range middleware.McpPrompts {
		spec.MCPPrimitives["prompt:"+name] = mcp.PromptPrefix + name
	}

	builtInOperations := map[string]string{
		mcp.MethodToolsCall:     "/" + mcp.MethodToolsCall,
		mcp.MethodResourcesRead: "/" + mcp.MethodResourcesRead,
		mcp.MethodPromptsGet:    "/" + mcp.MethodPromptsGet,
	}

	for method, path := range builtInOperations {
		if spec.OAS.Paths != nil && spec.OAS.Paths.Find(path) != nil {
			spec.MCPPrimitives["operation:"+method] = path
		}
	}
}

func (a APIDefinitionLoader) calculateMCPAllowlistFlags(spec *APISpec) {
	middleware := spec.OAS.GetTykMiddleware()
	if middleware == nil {
		return
	}

	operations := oas.Operations{}
	if middleware.Operations != nil {
		operations = middleware.Operations
	}

	spec.OperationsAllowListEnabled = hasOperationAllowEnabled(operations)
	spec.ToolsAllowListEnabled = hasPrimitiveAllowEnabled(middleware.McpTools)
	spec.ResourcesAllowListEnabled = hasPrimitiveAllowEnabled(middleware.McpResources)
	spec.PromptsAllowListEnabled = hasPrimitiveAllowEnabled(middleware.McpPrompts)

	spec.MCPAllowListEnabled = spec.ToolsAllowListEnabled ||
		spec.ResourcesAllowListEnabled ||
		spec.PromptsAllowListEnabled
}
