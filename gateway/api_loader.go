package gateway

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io/ioutil"
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	texttemplate "text/template"

	"github.com/TykTechnologies/tyk/common/option"

	"github.com/gorilla/mux"
	"github.com/justinas/alice"
	"github.com/sirupsen/logrus"

	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/apidef/oas"
	"github.com/TykTechnologies/tyk/coprocess"
	"github.com/TykTechnologies/tyk/header"
	"github.com/TykTechnologies/tyk/rpc"
	"github.com/TykTechnologies/tyk/storage"
	"github.com/TykTechnologies/tyk/trace"

	"github.com/TykTechnologies/tyk/internal/httpctx"
	"github.com/TykTechnologies/tyk/internal/httputil"
	"github.com/TykTechnologies/tyk/internal/mcp/pairing"
	"github.com/TykTechnologies/tyk/internal/middleware"
	"github.com/TykTechnologies/tyk/internal/otel"
	"github.com/TykTechnologies/tyk/internal/service/newrelic"
)

const (
	rateLimitEndpoint = "/tyk/rate-limits/"
)

// isJSDriver returns true for drivers that use in-process JS execution
// (otto or goja) as opposed to coprocess (python, lua, grpc) or go plugins.
func isJSDriver(d apidef.MiddlewareDriver) bool {
	return d == apidef.OttoDriver || d == apidef.JavaScriptDriver
}

type ChainObject struct {
	ThisHandler    http.Handler
	RateLimitChain http.Handler
	Open           bool
	Skip           bool
}

// ProcessSpecOptions represents options for processSpec method
type ProcessSpecOptions struct {
	quotaKey string

	// skipUpstreamDNSDiscovery leaves the scheduler untouched; subscriptions are keyed on APIID.
	skipUpstreamDNSDiscovery bool
}

func (gw *Gateway) prepareStorage() generalStores {
	var gs generalStores

	gs.redisStore = &storage.RedisCluster{KeyPrefix: "apikey-", HashKeys: gw.GetConfig().HashKeys, ConnectionHandler: gw.StorageConnectionHandler}
	gs.redisStore.Connect()

	gs.redisOrgStore = &storage.RedisCluster{KeyPrefix: "orgkey.", ConnectionHandler: gw.StorageConnectionHandler}
	gs.redisOrgStore.Connect()

	gs.healthStore = &storage.RedisCluster{KeyPrefix: "apihealth.", ConnectionHandler: gw.StorageConnectionHandler}
	gs.healthStore.Connect()

	gs.rpcAuthStore = &RPCStorageHandler{KeyPrefix: "apikey-", HashKeys: gw.GetConfig().HashKeys, Gw: gw}
	gs.rpcOrgStore = gw.getGlobalMDCBStorageHandler("orgkey.", false)

	gw.GlobalSessionManager.Init(gs.redisStore)
	return gs
}

func (gw *Gateway) skipSpecBecauseInvalid(spec *APISpec, logger *logrus.Entry) bool {
	switch spec.Protocol {
	case "", "http", "https":
		if spec.Proxy.ListenPath == "" {
			logger.Error("Listen path is empty")
			return true
		}
		if strings.Contains(spec.Proxy.ListenPath, " ") {
			logger.Error("Listen path contains spaces, is invalid")
			return true
		}
	}
	if val, err := gw.kvStore(spec.Proxy.TargetURL); err == nil {
		spec.Proxy.TargetURL = val
	}

	_, err := url.Parse(spec.Proxy.TargetURL)
	if err != nil {
		logger.Error("couldn't parse target URL: ", err)
		return true
	}

	return false
}

func generateDomainPath(hostname, listenPath string) string {
	return hostname + listenPath
}

func countApisByListenHash(specs []*APISpec) map[string]int {
	count := make(map[string]int, len(specs))
	// We must track the hostname no matter what
	for _, spec := range specs {
		domain := spec.GetAPIDomain()
		domainHash := generateDomainPath(domain, spec.Proxy.ListenPath)
		if count[domainHash] == 0 {
			if domain == "" {
				domain = "(no host)"
			}
			mainLog.WithFields(logrus.Fields{
				"api_name": spec.Name,
				"domain":   domain,
			}).Info("Tracking hostname")
		}
		count[domainHash]++
	}
	return count
}

func fixFuncPath(pathPrefix string, funcs []apidef.MiddlewareDefinition) {
	for index := range funcs {
		funcs[index].Path = filepath.Join(pathPrefix, funcs[index].Path)
	}
}

func (gw *Gateway) generateSubRoutes(spec *APISpec, router *mux.Router) {
	if spec.GraphQL.GraphQLPlayground.Enabled {
		gw.loadGraphQLPlayground(spec, router)
	}

	if spec.EnableBatchRequestSupport && !spec.IsMCP() {
		gw.addBatchEndpoint(spec, router)
	}

	if spec.UseOauth2 {
		oauthManager := gw.addOAuthHandlers(spec, router)
		spec.OAuthManager = oauthManager
	}

}

func (gw *Gateway) processSpec(
	spec *APISpec,
	apisByListen map[string]int,
	gs *generalStores,
	logger *logrus.Entry,
	opts ...option.Option[ProcessSpecOptions],
) *ChainObject {

	var options = option.New(opts).Build(ProcessSpecOptions{
		quotaKey: "",
	})

	var chainDef ChainObject

	logger = logger.WithFields(logrus.Fields{
		"org_id":   spec.OrgID,
		"api_id":   spec.APIID,
		"api_name": spec.Name,
		"type":     traceLogRequest.String(),
	})

	var coprocessLog = logger.WithFields(logrus.Fields{
		"prefix": "coprocess",
	})

	if spec.Proxy.Transport.SSLMaxVersion > 0 {
		spec.Proxy.Transport.SSLMaxVersion = tls.VersionTLS12
	}

	if spec.Proxy.Transport.SSLMinVersion > spec.Proxy.Transport.SSLMaxVersion {
		spec.Proxy.Transport.SSLMaxVersion = spec.Proxy.Transport.SSLMinVersion
	}

	if len(spec.TagHeaders) > 0 {
		// Ensure all headers marked for tagging are lowercase
		lowerCaseHeaders := make([]string, len(spec.TagHeaders))
		for i, k := range spec.TagHeaders {
			lowerCaseHeaders[i] = strings.ToLower(k)

		}
		spec.TagHeaders = lowerCaseHeaders
	}

	if gw.skipSpecBecauseInvalid(spec, logger) {
		logger.Warning("Spec not valid, skipped!")
		chainDef.Skip = true
		return &chainDef
	}

	gw.loadRemoteMCPToolView(spec, logger)

	// Expose API only to looping
	if spec.Internal {
		chainDef.Skip = true
	}

	pathModified := false
	for {
		domain := spec.GetAPIDomain()
		hash := generateDomainPath(domain, spec.Proxy.ListenPath)

		if apisByListen[hash] < 2 {
			// not a duplicate
			break
		}
		if !pathModified {
			prev := gw.getApiSpec(spec.APIID)
			if prev != nil && prev.Proxy.ListenPath == spec.Proxy.ListenPath {
				// if this APIID was already loaded and
				// had this listen path, let it keep it.
				break
			}
			spec.Proxy.ListenPath += "-" + spec.APIID
			pathModified = true
		} else {
			// keep adding '_' chars
			spec.Proxy.ListenPath += "_"
		}
	}
	if pathModified {
		logger.Error("Listen path collision, changed to ", spec.Proxy.ListenPath)
	}

	// Set up LB targets:
	if spec.Proxy.EnableLoadBalancing {
		sl := apidef.NewHostListFromList(spec.Proxy.Targets)
		spec.Proxy.StructuredTargetList = sl
	}

	if !options.skipUpstreamDNSDiscovery {
		gw.setupUpstreamDNSDiscovery(spec, logger)
	}

	// Initialise the auth and session managers (use Redis for now)
	authStore, orgStore, _ := gw.configureAuthAndOrgStores(gs, spec)

	// Health checkers are initialised per spec so that each API handler has it's own connection and redis storage pool
	spec.Init(authStore, gs.healthStore, orgStore)

	if !spec.ErrorOverridesDisabled && len(spec.ErrorOverrides) > 0 {
		if compiled := CompileErrorOverrides(spec.ErrorOverrides); compiled != nil {
			spec.SetCompiledErrorOverrides(compiled)
		}
	}

	// Set up all the JSVM middleware
	var mwAuthCheckFunc apidef.MiddlewareDefinition
	mwPreFuncs := []apidef.MiddlewareDefinition{}
	mwPostFuncs := []apidef.MiddlewareDefinition{}
	mwPostAuthCheckFuncs := []apidef.MiddlewareDefinition{}
	mwResponseFuncs := []apidef.MiddlewareDefinition{}

	var mwDriver apidef.MiddlewareDriver

	var prefix string
	if !spec.CustomMiddlewareBundleDisabled && spec.CustomMiddlewareBundle != "" {
		prefix = gw.getBundleDestPath(spec)
	}

	logger.Debug("Initializing API")
	var mwPaths []string

	mwPaths, mwAuthCheckFunc, mwPreFuncs, mwPostFuncs, mwPostAuthCheckFuncs, mwResponseFuncs, mwDriver = gw.loadCustomMiddleware(spec)
	if gw.GetConfig().EnableJSVM && (spec.hasVirtualEndpoint() || isJSDriver(mwDriver)) {
		logger.Debug("Loading JS Paths")
		if mwDriver == apidef.JavaScriptDriver {
			// File-mount and bundle modes: load each middleware file with
			// per-(file, name) handler-name isolation. The IIFE wrap inside
			// LoadMiddlewareFile keeps each plugin's `var handler = ...`
			// local and exposes only the per-alias global, so multi-file
			// bundles (and multi-bundle composition) don't collide on the
			// same JS-side identifier.
			fileMiddlewares := []*apidef.MiddlewareDefinition{&mwAuthCheckFunc}
			for i := range mwPreFuncs {
				fileMiddlewares = append(fileMiddlewares, &mwPreFuncs[i])
			}
			for i := range mwPostFuncs {
				fileMiddlewares = append(fileMiddlewares, &mwPostFuncs[i])
			}
			for i := range mwPostAuthCheckFuncs {
				fileMiddlewares = append(fileMiddlewares, &mwPostAuthCheckFuncs[i])
			}
			for i := range mwResponseFuncs {
				fileMiddlewares = append(fileMiddlewares, &mwResponseFuncs[i])
			}

			// Track which absolute paths we've already loaded so we don't
			// double-compile when multiple manifest entries share a file.
			loaded := make(map[string]struct{}, len(fileMiddlewares))
			pathNames := make(map[string][]string)

			for _, md := range fileMiddlewares {
				if md.Name == "" || md.Path == "" || md.Code != "" {
					continue
				}
				absPath := md.Path
				if prefix != "" {
					absPath = filepath.Join(prefix, absPath)
				}
				pathNames[absPath] = append(pathNames[absPath], md.Name)
				md.RuntimeHandlerName = spec.GojaJSVM.AliasFor(absPath, md.Name)
			}

			for absPath, names := range pathNames {
				if _, done := loaded[absPath]; done {
					continue
				}
				loaded[absPath] = struct{}{}
				if err := spec.GojaJSVM.LoadMiddlewareFile(absPath, names); err != nil {
					logger.WithError(err).Errorf("Failed to load middleware file %q", absPath)
				}
			}
			// Virtual endpoints are pre-loaded separately via
			// preLoadVirtualMetaCodeGoja (see api_definition.go); their JS
			// declares its own ResponseFunctionName which the dispatcher
			// invokes by name — distinct from custom_middleware globals.

			// Load inline code from MiddlewareDefinition.Code fields (goja only).
			// Each inline middleware gets a unique synthetic path so its handler
			// global is rebranded distinctly even if multiple inline entries
			// happen to share the same Name (e.g. all use "handler").
			inlineCounter := 0
			loadInline := func(md *apidef.MiddlewareDefinition) {
				if md.Code == "" {
					return
				}
				gw.loadInlineGojaMiddleware(spec, md, &inlineCounter, logger)
			}
			loadInline(&mwAuthCheckFunc)
			for i := range mwPreFuncs {
				loadInline(&mwPreFuncs[i])
			}
			for i := range mwPostFuncs {
				loadInline(&mwPostFuncs[i])
			}
			for i := range mwPostAuthCheckFuncs {
				loadInline(&mwPostAuthCheckFuncs[i])
			}
			for i := range mwResponseFuncs {
				loadInline(&mwResponseFuncs[i])
			}
		} else {
			spec.JSVM.LoadJSPaths(mwPaths, prefix)
		}
	}

	//  if bundle was used - fix paths for goplugin-type custom middle-wares
	if mwDriver == apidef.GoPluginDriver && prefix != "" {
		mwAuthCheckFunc.Path = filepath.Join(prefix, mwAuthCheckFunc.Path)
		fixFuncPath(prefix, mwPreFuncs)
		fixFuncPath(prefix, mwPostFuncs)
		fixFuncPath(prefix, mwPostAuthCheckFuncs)
		fixFuncPath(prefix, mwResponseFuncs)

		if spec.AnalyticsPlugin.Enabled && spec.AnalyticsPlugin.PluginPath != "" && !filepath.IsAbs(spec.AnalyticsPlugin.PluginPath) {
			spec.AnalyticsPlugin.PluginPath = filepath.Join(prefix, spec.AnalyticsPlugin.PluginPath)
		}
	}

	enableVersionOverrides := false
	for _, versionData := range spec.VersionData.Versions {
		if versionData.OverrideTarget != "" && !spec.VersionData.NotVersioned {
			enableVersionOverrides = true
			break
		}
	}

	// Already vetted
	spec.target, _ = url.Parse(spec.Proxy.TargetURL)

	var proxy ReturningHttpHandler
	if enableVersionOverrides {
		logger.Info("Multi target enabled")
		proxy = gw.NewMultiTargetProxy(spec, logger)
	} else {
		proxy = gw.TykNewSingleHostReverseProxy(spec.target, spec, logger)
	}

	// Create the response processors, pass all the loaded custom middleware response functions:
	spec.ResponseChain = gw.createResponseMiddlewareChain(spec, mwResponseFuncs, logger)

	baseMid := NewBaseMiddleware(gw, spec, proxy, logger)

	keyPrefix := "cache-" + spec.APIID
	cacheStore := storage.RedisCluster{KeyPrefix: keyPrefix, IsCache: true, ConnectionHandler: gw.StorageConnectionHandler}
	cacheStore.Connect()

	var chain http.Handler
	var chainArray []alice.Constructor
	var authArray []alice.Constructor

	if spec.UseKeylessAccess {
		chainDef.Open = true
		logger.Info("Checking security policy: Open")
	}

	// Origin validation must run before body parsing, authentication, policy,
	// and quota side effects for MCP traffic.
	gw.mwAppendEnabled(&chainArray, &MCPOriginValidationMiddleware{BaseMiddleware: baseMid.Copy()})

	// For MCP/JSON-RPC APIs, add RequestSizeLimitMiddleware early to prevent DoS attacks.
	// JSONRPCMiddleware reads the entire request body, so size must be validated first.
	if spec.IsMCP() {
		gw.mwAppendEnabled(&chainArray, &RequestSizeLimitMiddleware{baseMid.Copy()})
	}

	// JSONRPCMiddleware must run before VersionCheck for JSON-RPC APIs.
	// It parses JSON-RPC payloads, rewrites URL paths to VEM paths, and sets
	// the routing context that VersionCheck uses for whitelist/blacklist validation.
	gw.mwAppendEnabled(&chainArray, &JSONRPCMiddleware{BaseMiddleware: baseMid.Copy()})
	gw.mwAppendEnabled(&chainArray, &VersionCheck{BaseMiddleware: baseMid.Copy()})
	gw.mwAppendEnabled(&chainArray, &CORSMiddleware{BaseMiddleware: baseMid.Copy()})

	for _, obj := range mwPreFuncs {
		if mwDriver == apidef.GoPluginDriver {
			gw.mwAppendEnabled(
				&chainArray,
				&GoPluginMiddleware{
					BaseMiddleware: baseMid.Copy(),
					Path:           obj.Path,
					SymbolName:     obj.Name,
					APILevel:       true,
				},
			)
		} else if !isJSDriver(mwDriver) {
			coprocessLog.Debug("Registering coprocess middleware, hook name: ", obj.Name, "hook type: Pre", ", driver: ", mwDriver)
			gw.mwAppendEnabled(&chainArray, &CoProcessMiddleware{baseMid.Copy(), coprocess.HookType_Pre, obj.Name, mwDriver, obj.RawBodyOnly, nil})
		} else {
			chainArray = append(chainArray, gw.createDynamicMiddleware(pickMiddlewareClassName(obj), true, obj.RequireSession, baseMid.Copy()))
		}
	}

	gw.mwAppendEnabled(&chainArray, &RateCheckMW{BaseMiddleware: baseMid.Copy()})
	gw.mwAppendEnabled(&chainArray, &IPWhiteListMiddleware{BaseMiddleware: baseMid.Copy()})
	gw.mwAppendEnabled(&chainArray, &IPBlackListMiddleware{BaseMiddleware: baseMid.Copy()})
	gw.mwAppendEnabled(&chainArray, &CertificateCheckMW{BaseMiddleware: baseMid.Copy()})
	gw.mwAppendEnabled(&chainArray, &OrganizationMonitor{BaseMiddleware: baseMid.Copy(), mon: Monitor{Gw: gw}})

	// For non-MCP APIs, add RequestSizeLimitMiddleware in its original position.
	// For MCP APIs, it's already added earlier (before JSONRPCMiddleware) to prevent DoS.
	if !spec.IsMCP() {
		gw.mwAppendEnabled(&chainArray, &RequestSizeLimitMiddleware{baseMid.Copy()})
	}

	gw.mwAppendEnabled(&chainArray, &MiddlewareContextVars{BaseMiddleware: baseMid.Copy()})
	gw.mwAppendEnabled(&chainArray, &TrackEndpointMiddleware{baseMid.Copy()})
	gw.mwAppendEnabled(&chainArray, &PRMMiddleware{BaseMiddleware: baseMid.Copy()})
	gw.mwAppendEnabledForRequest(
		&chainArray,
		&MCPLoopAuthBypassMiddleware{BaseMiddleware: baseMid.Copy()},
		isMCPAdapterLoopRequest,
	)
	gw.mwAppendEnabledForRequest(
		&chainArray,
		&MCPAggregatorLoopAuthBypassMiddleware{BaseMiddleware: baseMid.Copy()},
		isMCPAggregatorLoopRequest,
	)

	// Track auth middlewares for OR wrapper
	var authMiddlewares []TykMiddleware

	if !spec.UseKeylessAccess {
		// Select the keying method to use for setting session states
		oauth2MW := &Oauth2KeyExists{baseMid.Copy()}
		oauth2MW.Spec = spec
		oauth2MW.Gw = gw
		oauth2MW.Init()
		if gw.mwAppendEnabled(&authArray, oauth2MW) {
			logger.Info("Checking security policy: OAuth")
			authMiddlewares = append(authMiddlewares, oauth2MW)
		}

		extOAuthMW := &ExternalOAuthMiddleware{baseMid.Copy()}
		extOAuthMW.Spec = spec
		extOAuthMW.Gw = gw
		extOAuthMW.Init()
		if gw.mwAppendEnabled(&authArray, extOAuthMW) {
			logger.Info("Checking security policy: External OAuth")
			authMiddlewares = append(authMiddlewares, extOAuthMW)
		}

		basicAuthMW := &BasicAuthKeyIsValid{baseMid.Copy(), nil, nil}
		basicAuthMW.Spec = spec
		basicAuthMW.Gw = gw
		basicAuthMW.Init()
		if gw.mwAppendEnabled(&authArray, basicAuthMW) {
			logger.Info("Checking security policy: Basic")
			authMiddlewares = append(authMiddlewares, basicAuthMW)
		}

		hmacMW := &HTTPSignatureValidationMiddleware{BaseMiddleware: baseMid.Copy()}
		hmacMW.Spec = spec
		hmacMW.Gw = gw
		hmacMW.Init()
		if gw.mwAppendEnabled(&authArray, hmacMW) {
			logger.Info("Checking security policy: HMAC")
			authMiddlewares = append(authMiddlewares, hmacMW)
		}

		jwtMW := &JWTMiddleware{BaseMiddleware: baseMid.Copy()}
		jwtMW.Spec = spec
		jwtMW.Gw = gw
		jwtMW.Init()
		if gw.mwAppendEnabled(&authArray, jwtMW) {
			logger.Info("Checking security policy: JWT")
			authMiddlewares = append(authMiddlewares, jwtMW)
		}

		openIDMW := &OpenIDMW{BaseMiddleware: baseMid.Copy()}
		openIDMW.Spec = spec
		openIDMW.Gw = gw
		openIDMW.Init()
		if gw.mwAppendEnabled(&authArray, openIDMW) {
			logger.Info("Checking security policy: OpenID")
			authMiddlewares = append(authMiddlewares, openIDMW)
		}

		customPluginAuthEnabled := spec.CustomPluginAuthEnabled || spec.UseGoPluginAuth || spec.EnableCoProcessAuth

		if customPluginAuthEnabled && !mwAuthCheckFunc.Disabled {
			switch spec.CustomMiddleware.Driver {
			case apidef.OttoDriver, apidef.JavaScriptDriver:
				logger.Info("----> Checking security policy: JS Plugin")
				dynamicMW := &DynamicMiddleware{
					BaseMiddleware:      baseMid.Copy(),
					MiddlewareClassName: pickMiddlewareClassName(mwAuthCheckFunc),
					Pre:                 true,
					Auth:                true,
				}
				authArray = append(authArray, gw.createMiddleware(dynamicMW))
				authMiddlewares = append(authMiddlewares, dynamicMW)
			case apidef.GoPluginDriver:
				goPluginMW := &GoPluginMiddleware{
					BaseMiddleware: baseMid.Copy(),
					Path:           mwAuthCheckFunc.Path,
					SymbolName:     mwAuthCheckFunc.Name,
					APILevel:       true,
				}
				if gw.mwAppendEnabled(&authArray, goPluginMW) {
					authMiddlewares = append(authMiddlewares, goPluginMW)
				}
			default:
				coprocessLog.Debug("Registering coprocess middleware, hook name: ", mwAuthCheckFunc.Name, "hook type: CustomKeyCheck", ", driver: ", mwDriver)

				newExtractor(spec, baseMid.Copy())
				coProcessMW := &CoProcessMiddleware{baseMid.Copy(), coprocess.HookType_CustomKeyCheck, mwAuthCheckFunc.Name, mwDriver, mwAuthCheckFunc.RawBodyOnly, nil}
				if gw.mwAppendEnabled(&authArray, coProcessMW) {
					authMiddlewares = append(authMiddlewares, coProcessMW)
				}
			}
		}

		if spec.UseStandardAuth || len(authArray) == 0 {
			logger.Info("Checking security policy: Token")
			authKeyMW := &AuthKey{baseMid.Copy()}
			authArray = append(authArray, gw.createMiddleware(authKeyMW))
			authMiddlewares = append(authMiddlewares, authKeyMW)
		}

		processingMode := oas.SecurityProcessingModeLegacy
		if spec.IsOAS && spec.OAS.GetTykExtension() != nil {
			if auth := spec.OAS.GetTykExtension().Server.Authentication; auth != nil && auth.SecurityProcessingMode != "" {
				processingMode = auth.SecurityProcessingMode
			}
		}

		// In compliant mode with multiple requirements, use OR wrapper
		// Note: Vendor extension security is already included in spec.SecurityRequirements after extraction
		if processingMode == oas.SecurityProcessingModeCompliant && len(spec.SecurityRequirements) > 1 && len(authMiddlewares) > 0 {
			logger.WithFields(logrus.Fields{
				"totalRequirements": len(spec.SecurityRequirements),
			}).Info("Compliant mode: Multiple security requirements detected - using OR authentication logic")

			orWrapper := &AuthORWrapper{
				BaseMiddleware:  *baseMid.Copy(),
				authMiddlewares: authMiddlewares,
			}

			chainArray = append(chainArray, gw.createMiddleware(orWrapper))
		} else {
			// Legacy mode or single requirement - use standard auth chain
			if processingMode == oas.SecurityProcessingModeLegacy && len(spec.SecurityRequirements) > 1 {
				logger.Info("Legacy mode: Processing first security requirement only, ignoring others")
			}
			chainArray = append(chainArray, authArray...)
		}

		// if gw is edge, then prefetch any existent org session expiry
		if gw.GetConfig().SlaveOptions.UseRPC {
			// if not in emergency so load from backup is not blocked
			if !rpc.IsEmergencyMode() {
				baseMid.OrgSessionExpiry(spec.OrgID)
			}
		}

		for _, obj := range mwPostAuthCheckFuncs {
			if mwDriver == apidef.GoPluginDriver {
				gw.mwAppendEnabled(
					&chainArray,
					&GoPluginMiddleware{
						BaseMiddleware: baseMid.Copy(),
						Path:           obj.Path,
						SymbolName:     obj.Name,
						APILevel:       true,
					},
				)
			} else if isJSDriver(mwDriver) {
				chainArray = append(chainArray, gw.createDynamicMiddleware(pickMiddlewareClassName(obj), false, obj.RequireSession, baseMid.Copy()))
			} else {
				coprocessLog.Debug("Registering coprocess middleware, hook name: ", obj.Name, "hook type: Pre", ", driver: ", mwDriver)
				gw.mwAppendEnabled(&chainArray, &CoProcessMiddleware{baseMid.Copy(), coprocess.HookType_PostKeyAuth, obj.Name, mwDriver, obj.RawBodyOnly, nil})
			}
		}

		gw.mwAppendEnabled(&chainArray, &StripAuth{baseMid.Copy()})
		gw.mwAppendEnabled(&chainArray, &KeyExpired{baseMid.Copy()})
		gw.mwAppendEnabled(&chainArray, &AccessRightsCheck{baseMid.Copy()})
		gw.mwAppendEnabled(&chainArray, &GranularAccessMiddleware{baseMid.Copy()})
		gw.mwAppendEnabled(&chainArray, &RateLimitAndQuotaCheck{baseMid.Copy()})
	}

	if spec.IsMCP() {
		gw.mwAppendEnabled(&chainArray, &JSONRPCAccessControlMiddleware{baseMid.Copy()})
		gw.mwAppendEnabled(&chainArray, &MCPAccessControlMiddleware{baseMid.Copy()})
	}

	gw.mwAppendEnabled(&chainArray, &OAuth2Middleware{BaseMiddleware: baseMid.Copy()})
	gw.mwAppendEnabled(&chainArray, getOAuth2ExchangeMw(baseMid.Copy()))
	gw.mwAppendEnabledForRequest(
		&chainArray,
		&MCPLoopAuthRestoreMiddleware{BaseMiddleware: baseMid.Copy()},
		isMCPAdapterLoopRequest,
	)
	gw.mwAppendEnabledForRequest(
		&chainArray,
		&MCPAggregatorLoopAuthRestoreMiddleware{BaseMiddleware: baseMid.Copy()},
		ctxMCPAggregatorLoopAuthBypassed,
	)

	gw.mwAppendEnabled(&chainArray, &RateLimitForAPI{BaseMiddleware: baseMid.Copy(), quotaKey: options.quotaKey})
	gw.mwAppendEnabled(&chainArray, &GraphQLMiddleware{BaseMiddleware: baseMid.Copy()})

	if streamMw := getStreamingMiddleware(baseMid); streamMw != nil {
		gw.mwAppendEnabled(&chainArray, streamMw)
	}
	gw.mwAppendEnabled(&chainArray, &MCPOAuthBrokerTokenMiddleware{BaseMiddleware: baseMid.Copy()})

	if !spec.UseKeylessAccess {
		gw.mwAppendEnabled(&chainArray, &GraphQLComplexityMiddleware{BaseMiddleware: baseMid.Copy()})
		gw.mwAppendEnabled(&chainArray, &GraphQLGranularAccessMiddleware{BaseMiddleware: baseMid.Copy()})
	}

	if shouldLoadGenericUpstreamAuth(spec) {
		if upstreamBasicAuthMw := getUpstreamBasicAuthMw(baseMid); upstreamBasicAuthMw != nil {
			gw.mwAppendEnabled(&chainArray, upstreamBasicAuthMw)
		}

		if upstreamOAuthMw := getUpstreamOAuthMw(baseMid); upstreamOAuthMw != nil {
			gw.mwAppendEnabled(&chainArray, upstreamOAuthMw)
		}
	}

	gw.mwAppendEnabled(&chainArray, &ValidateJSON{BaseMiddleware: baseMid.Copy()})
	gw.mwAppendEnabled(&chainArray, &ValidateRequest{BaseMiddleware: baseMid.Copy()})
	gw.mwAppendEnabled(&chainArray, &PersistGraphQLOperationMiddleware{BaseMiddleware: baseMid.Copy()})
	gw.mwAppendEnabled(&chainArray, &TransformMiddleware{baseMid.Copy()})
	gw.mwAppendEnabled(&chainArray, &TransformJQMiddleware{baseMid.Copy()})
	gw.mwAppendEnabled(&chainArray, &TransformHeaders{BaseMiddleware: baseMid.Copy()})
	gw.mwAppendEnabled(&chainArray, &URLRewriteMiddleware{BaseMiddleware: baseMid.Copy()})
	gw.mwAppendEnabled(&chainArray, &TransformMethod{BaseMiddleware: baseMid.Copy()})

	// Earliest we can respond with cache get 200 ok
	gw.mwAppendEnabled(&chainArray, newMockResponseMiddleware(baseMid.Copy()))
	gw.mwAppendEnabled(&chainArray, &RedisCacheMiddleware{BaseMiddleware: baseMid.Copy(), store: &cacheStore})
	gw.mwAppendEnabled(&chainArray, &VirtualEndpoint{BaseMiddleware: baseMid.Copy()})
	gw.mwAppendEnabled(&chainArray, &RequestSigning{BaseMiddleware: baseMid.Copy()})
	gw.mwAppendEnabled(&chainArray, &GoPluginMiddleware{BaseMiddleware: baseMid.Copy()})

	for _, obj := range mwPostFuncs {
		if mwDriver == apidef.GoPluginDriver {
			gw.mwAppendEnabled(
				&chainArray,
				&GoPluginMiddleware{
					BaseMiddleware: baseMid.Copy(),
					Path:           obj.Path,
					SymbolName:     obj.Name,
					APILevel:       true,
				},
			)
		} else if !isJSDriver(mwDriver) {
			coprocessLog.Debug("Registering coprocess middleware, hook name: ", obj.Name, "hook type: Post", ", driver: ", mwDriver)
			gw.mwAppendEnabled(&chainArray, &CoProcessMiddleware{baseMid.Copy(), coprocess.HookType_Post, obj.Name, mwDriver, obj.RawBodyOnly, nil})
		} else {
			chainArray = append(chainArray, gw.createDynamicMiddleware(pickMiddlewareClassName(obj), false, obj.RequireSession, baseMid.Copy()))
		}
	}

	// MCPVEMContinuationMiddleware must be the last middleware in the chain.
	// After all VEM-specific middleware has been applied, it checks the routing state
	// and either continues to the next VEM or allows the request to proceed to upstream.
	gw.mwAppendEnabled(&chainArray, &MCPVEMContinuationMiddleware{BaseMiddleware: baseMid.Copy()})
	gw.mwAppendEnabled(&chainArray, &MCPAggregatorMiddleware{BaseMiddleware: baseMid.Copy()})

	chain = alice.New(chainArray...).Then(&DummyProxyHandler{SH: SuccessHandler{baseMid.Copy()}, Gw: gw})

	if !spec.UseKeylessAccess {
		var simpleArray []alice.Constructor
		gw.mwAppendEnabled(&simpleArray, &IPWhiteListMiddleware{baseMid.Copy()})
		gw.mwAppendEnabled(&simpleArray, &IPBlackListMiddleware{BaseMiddleware: baseMid.Copy()})
		gw.mwAppendEnabled(&simpleArray, &OrganizationMonitor{BaseMiddleware: baseMid.Copy(), mon: Monitor{Gw: gw}})
		gw.mwAppendEnabled(&simpleArray, &VersionCheck{BaseMiddleware: baseMid.Copy()})
		simpleArray = append(simpleArray, authArray...)
		gw.mwAppendEnabled(&simpleArray, &KeyExpired{baseMid.Copy()})
		gw.mwAppendEnabled(&simpleArray, &AccessRightsCheck{baseMid.Copy()})

		rateLimitPath := path.Join(spec.Proxy.ListenPath, rateLimitEndpoint)
		logger.Debug("Rate limit endpoint is: ", rateLimitPath)

		chainDef.RateLimitChain = alice.New(simpleArray...).
			Then(http.HandlerFunc(userRatesCheck))
	}

	logger.Debug("Setting Listen Path: ", spec.Proxy.ListenPath)

	if trace.IsEnabled() { // trace.IsEnabled = check if opentracing is enabled
		chainDef.ThisHandler = trace.Handle(spec.Name, chain)
	} else if gw.GetConfig().OpenTelemetry.TracesEnabled() { // check if opentelemetry is enabled
		spanAttrs := []otel.SpanAttribute{}
		spanAttrs = append(spanAttrs, otel.ApidefSpanAttributes(spec.APIDefinition)...)
		chainDef.ThisHandler = otel.HTTPHandler(spec.Name, withOriginalPathSpanAttribute(chain), gw.TracerProvider, spanAttrs...)
	} else {
		chainDef.ThisHandler = chain
	}

	if spec.APIDefinition.AnalyticsPlugin.Enabled {
		ap := &GoAnalyticsPlugin{
			Path:     spec.AnalyticsPlugin.PluginPath,
			FuncName: spec.AnalyticsPlugin.FuncName,
		}

		if ap.loadAnalyticsPlugin() {
			spec.AnalyticsPluginConfig = ap
			logger.Debug("Loaded analytics plugin")
		}
	}

	logger.WithFields(logrus.Fields{
		"prefix":      "gateway",
		"user_ip":     "--",
		"server_name": "--",
		"user_id":     "--",
	}).Info("API Loaded")

	return &chainDef
}

func shouldLoadGenericUpstreamAuth(spec *APISpec) bool {
	return spec == nil || spec.MCP == nil || spec.MCP.OAuthBroker == nil || !spec.MCP.OAuthBroker.Enabled
}

func (gw *Gateway) configureAuthAndOrgStores(gs *generalStores, spec *APISpec) (storage.Handler, storage.Handler, storage.Handler) {
	authStore := gs.redisStore
	orgStore := gs.redisOrgStore

	switch spec.AuthProvider.StorageEngine {
	case LDAPStorageEngine:
		storageEngine := LDAPStorageHandler{}
		storageEngine.LoadConfFromMeta(spec.AuthProvider.Meta)
		authStore = &storageEngine
	case RPCStorageEngine:
		authStore = gs.rpcAuthStore
		orgStore = gs.rpcOrgStore
		// Only enforce org data age if org quotas are enabled
		gw.enforceOrgDataAgeIfQuotasEnabled(spec)
	}

	sessionStore := gs.redisStore
	switch spec.SessionProvider.StorageEngine {
	case RPCStorageEngine:
		sessionStore = gs.rpcAuthStore
	}

	return authStore, orgStore, sessionStore
}

// Check for recursion
const defaultLoopLevelLimit = 5

func isLoop(r *http.Request) (bool, error) {
	if r.URL.Scheme != "tyk" {
		return false, nil
	}

	limit := ctxLoopLevelLimit(r)
	if limit == 0 {
		limit = defaultLoopLevelLimit
	}

	if ctxLoopLevel(r) > limit {
		return true, fmt.Errorf("Loop level too deep. Found more than %d loops in single request", limit)
	}

	return true, nil
}

type DummyProxyHandler struct {
	SH SuccessHandler
	Gw *Gateway `json:"-"`
}

func (d *DummyProxyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if newURL := ctxGetURLRewriteTarget(r); newURL != nil {
		r.URL = newURL
		ctxSetURLRewriteTarget(r, nil)
	}
	if newMethod := ctxGetTransformRequestMethod(r); newMethod != "" {
		r.Method = newMethod
		ctxSetTransformRequestMethod(r, "")
	}
	if found, err := isLoop(r); found {
		if err != nil {
			handler := ErrorHandler{d.SH.Base()}
			handler.HandleError(w, r, err.Error(), http.StatusInternalServerError, true)
			return
		}

		r.URL.Scheme = "http"
		ctxClearMCPToolCallKeepsListenPath(r)
		if methodOverride := r.URL.Query().Get("method"); methodOverride != "" {
			r.Method = methodOverride
		}

		var handler http.Handler
		if r.URL.Hostname() == "self" {
			httpctx.SetSelfLooping(r, true)
			if h, found := d.Gw.apisHandlesByID.Load(d.SH.Spec.APIID); found {
				if chain, ok := h.(*ChainObject); ok {
					handler = chain.ThisHandler
				} else {
					log.WithFields(logrus.Fields{"api_id": d.SH.Spec.APIID}).Debug("failed to cast stored api handles to *ChainObject")
				}
			}
		} else {
			ctxSetVersionInfo(r, nil)
			endMCPAggregatorLoopSession(r)

			if targetAPI := d.Gw.fuzzyFindAPI(r.URL.Hostname()); targetAPI != nil {
				if h, found := d.Gw.apisHandlesByID.Load(targetAPI.APIID); found {
					if chain, ok := h.(*ChainObject); ok {
						handler = chain.ThisHandler
					} else {
						log.WithFields(logrus.Fields{"api_id": d.SH.Spec.APIID}).Debug("failed to cast stored api handles to *ChainObject")
					}
				}
			} else {
				handler := ErrorHandler{d.SH.Base()}
				handler.HandleError(w, r, "Can't detect loop target", http.StatusInternalServerError, true)
				return
			}
		}

		// No need to handle errors, in all error cases limit will be set to 0
		loopLevelLimit, _ := strconv.Atoi(r.URL.Query().Get("loop_limit"))
		ctxSetCheckLoopLimits(r, r.URL.Query().Get("check_limits") == "true")

		// Strip control query parameters from the rewritten URL,
		// keeping any non-control query parameters from the rewrite target.
		rewrittenQuery := r.URL.Query()
		rewrittenQuery.Del("method")
		rewrittenQuery.Del("loop_limit")
		rewrittenQuery.Del("check_limits")
		r.URL.RawQuery = rewrittenQuery.Encode()

		if origURL := ctxGetOrigRequestURL(r); origURL != nil {
			r.URL.Host = origURL.Host
			ctxSetOrigRequestURL(r, nil)
		}

		ctxIncLoopLevel(r, loopLevelLimit)
		handler.ServeHTTP(w, r)
		return
	}

	if d.SH.Spec.target.Scheme == "tyk" {
		// Paired proxies hand their session to the synthetic adapter, which
		// derives the MCP session owner from it. The aggregator's loop trust
		// ends at the member: only the session is handed over.
		if d.SH.Spec.IsPairedMCPAdapterProxy() {
			ctxSetMCPAggregatorLoopTrust(r, nil)
		} else {
			endMCPAggregatorLoopSession(r)
		}
		handler, targetSpec, found := d.Gw.findInternalHTTPHandlerForLoop(d.SH.Spec.target.Host, d.SH.Spec, r)

		if !found {
			handler := ErrorHandler{d.SH.Base()}
			handler.HandleError(w, r, "Couldn't detect target", http.StatusInternalServerError, true)
			return
		}

		targetUrl, err := d.SH.Spec.getRedirectTargetUrl(r, ctxGetInternalRedirectTarget(r))

		if err != nil {
			log.Errorf("failed to create internal redirect url: %s", err)
			handler := ErrorHandler{d.SH.Base()}
			handler.HandleError(w, r, "Failed to perform internal redirect", http.StatusInternalServerError, true)
			return
		}

		if d.SH.Spec.IsPairedMCPAdapterProxy() && targetSpec != nil && targetSpec.IsSyntheticMCPAdapter() {
			owner, observedWriter := newMCPCompletionAnalyticsOwner(&d.SH, r, w)
			defer owner.Complete(r)
			w = observedWriter
		}

		d.SH.Spec.SanitizeProxyPaths(r)
		// Defensive: the mark only applies to the source API and its child
		// versions, so it matters only if this upstream loops back into them.
		ctxClearMCPToolCallKeepsListenPath(r)
		ctxSetInternalRedirectTarget(r, targetUrl)
		ctxSetVersionInfo(r, nil)
		handler.ServeHTTP(w, r)
		return
	}

	d.SH.ServeHTTP(w, r)
}

func (gw *Gateway) findInternalHttpHandlerByNameOrID(apiNameOrID string) (handler http.Handler, targetAPI *APISpec, ok bool) {
	targetAPI = gw.fuzzyFindAPI(apiNameOrID)
	if targetAPI == nil {
		return
	}

	h, found := gw.apisHandlesByID.Load(targetAPI.APIID)
	if !found {
		return nil, nil, false
	}

	return h.(*ChainObject).ThisHandler, targetAPI, true
}

func (gw *Gateway) loadGlobalApps() {
	// we need to make a full copy of the slice, as loadApps will
	// use in-place to sort the apis.
	gw.apisMu.RLock()
	specs := make([]*APISpec, len(gw.apiSpecs))
	copy(specs, gw.apiSpecs)
	gw.apisMu.RUnlock()
	gw.loadApps(specs)
}

func trimCategories(name string) string {
	if i := strings.Index(name, "#"); i != -1 {
		return name[:i-1]
	}

	return name
}

func APILoopingName(name string) string {
	return replaceNonAlphaNumeric(trimCategories(name))
}

func (gw *Gateway) fuzzyFindAPI(search string) *APISpec {
	if search == "" {
		return nil
	}

	gw.apisMu.RLock()
	defer gw.apisMu.RUnlock()

	for _, api := range gw.apisByID {
		if api.APIID == search ||
			api.Id.Hex() == search ||
			strings.EqualFold(APILoopingName(api.Name), search) {

			return api
		}
	}

	return nil
}

type explicitRouteHandler struct {
	prefix  string
	handler http.Handler
}

func (h *explicitRouteHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == h.prefix || strings.HasPrefix(r.URL.Path, h.prefix+"/") {
		h.handler.ServeHTTP(w, r)
		return
	}

	w.WriteHeader(http.StatusNotFound)
	_, _ = fmt.Fprint(w, http.StatusText(http.StatusNotFound))
}

func explicitRouteSubpaths(prefix string, handler http.Handler, enabled bool) http.Handler {
	// feature is enabled via config option
	if !enabled {
		return handler
	}

	// keep trailing slash paths as-is
	if strings.HasSuffix(prefix, "/") {
		return handler
	}
	// keep paths with params as-is
	if strings.Contains(prefix, "{") && strings.Contains(prefix, "}") {
		return handler
	}

	return &explicitRouteHandler{
		prefix:  prefix,
		handler: handler,
	}
}

// loadHTTPService has two responsibilities:
//
// - register gorilla/mux routing handless with proxyMux directly (wrapped),
// - return a raw http.Handler for tyk://ID urls.
func (gw *Gateway) loadHTTPService(spec *APISpec, apisByListen map[string]int, gs *generalStores, muxer *proxyMux) (*ChainObject, error) {
	// MakeSpec validates listenpath, but we can't be sure that it's in all the invocation paths.
	// Since the check is relatively inexpensive, do it here to prevent issues in uncovered paths.
	if err := httputil.ValidatePath(spec.Proxy.ListenPath); err != nil {
		return nil, fmt.Errorf("invalid listen path while loading api: %w", err)
	}

	gwConfig := gw.GetConfig()
	port := gwConfig.ListenPort
	if spec.ListenPort != 0 {
		port = spec.ListenPort
	}
	router := muxer.router(port, spec.Protocol, gwConfig)
	if router == nil {
		router = mux.NewRouter()
		muxer.setRouter(port, spec.Protocol, router, gwConfig)
	}

	if muxer.checkAndMarkInstrumented(router) {
		newrelic.Mount(router, gw.NewRelicApplication)
	}

	hostname := gwConfig.HostName
	if gwConfig.EnableCustomDomains && spec.Domain != "" {
		hostname = spec.GetAPIDomain()
	}

	if hostname != "" {
		mainLog.Info("API hostname set: ", hostname)
		router = router.Host(hostname).Subrouter()
	}

	var chainObj *ChainObject
	if curSpec := gw.getApiSpec(spec.APIID); !shouldReloadSpec(curSpec, spec) {
		if chain, found := gw.apisHandlesByID.Load(spec.APIID); found {
			chainObj = chain.(*ChainObject)
		}
	} else {
		chainObj = gw.processSpec(spec, apisByListen, gs, log.NewEntry())
	}

	if chainObj.Skip {
		return chainObj, nil
	}

	// Prefixes are multiple paths that the API endpoints are listening on.
	prefixes := []string{
		// API definition UUID
		"/" + spec.APIID + "/",
		// User defined listen path
		spec.Proxy.ListenPath,
	}

	// Mirror-mode PRM clients (mcp-remote, Claude Desktop) probe the
	// path-suffix variant of /.well-known/oauth-protected-resource at the
	// gateway root, not under the API's listen path. Auto-register a
	// sibling handler so users don't have to wire up a second API. Register
	// these exact routes before the API catch-all so a root listen path cannot
	// shadow the per-API authorization-server routes.
	gw.registerMCPPRMSuffixRoutes(spec, router)

	// Register routes for each prefix
	gw.generateRoutesForPrefixes(spec, prefixes, gwConfig.HttpServerOptions.EnableStrictRoutes, router, chainObj)

	return chainObj, nil
}

// registerMCPPRMSuffixRoutes wires up the host-root well-known URL
// (`<root>/.well-known/oauth-protected-resource<listen-path>`) that
// RFC 9728 §3.1 says clients probe. Only attaches when the API is MCP-managed
// and has PRM enabled — for all other APIs this is a no-op.
//
// mcp-remote strips the trailing slash off the listen path before building
// the probe URL, so we register both with and without the trailing slash.
func (gw *Gateway) registerMCPPRMSuffixRoutes(spec *APISpec, router *mux.Router) {
	if spec == nil || !spec.IsMCPManaged() {
		return
	}
	if !spec.IsPRMEnabled() {
		return
	}
	// The oauth2 scheme's block wins over the deprecated top-level one,
	// matching PRMMiddleware.
	var mirror bool
	if _, oauth2PRM := spec.GetOAuth2PRMConfig(); oauth2PRM != nil {
		mirror = oauth2PRM.IsMirrorMode(spec.IsMCPManaged())
	} else {
		mirror = spec.GetPRMConfig().IsMirrorMode(spec.IsMCPManaged())
	}
	brokerEnabled := spec.MCP != nil && spec.MCP.OAuthBroker != nil && spec.MCP.OAuthBroker.Enabled
	if brokerEnabled && mirror {
		gw.registerMCPASBrokerRoutes(spec, router)
	}

	listen := strings.TrimRight(spec.Proxy.ListenPath, "/")
	if listen == "" {
		// Listen path is `/` — host-root well-known would collide with
		// the standard PRM path; nothing extra to register.
		return
	}
	noSlash := "/.well-known/oauth-protected-resource" + listen
	withSlash := noSlash + "/"

	handler := gw.mcpPRMSuffixHandler(spec)
	router.HandleFunc(noSlash, handler).Methods(http.MethodGet)
	router.HandleFunc(withSlash, handler).Methods(http.MethodGet)
	mainLog.WithField("api_id", spec.APIID).Debugf("registered MCP PRM suffix route at %s", noSlash)

	// Mirror mode also fronts the upstream's OAuth authorization server
	// so we can rewrite the RFC 8707 `resource` parameter on the wire.
	// Without this, strict ASes (Notion) reject the client's authorize
	// request with `invalid_target` because mcp-remote sends the
	// gateway URL as the resource (per the mirrored PRM doc) but the
	// upstream AS only knows the upstream URL.
	if mirror && !brokerEnabled {
		gw.registerMCPASProxyRoutes(spec, router)
	}
}

// registerMCPASBrokerRoutes wires the fixed public issuer endpoints for an
// explicitly enabled MCP OAuth broker. It is called before the root-listen-path
// shortcut so root MCP APIs still publish their per-API authorization server.
func (gw *Gateway) registerMCPASBrokerRoutes(spec *APISpec, router *mux.Router) {
	broker := newMCPOAuthBroker(gw, spec)
	issuerPath := mcpASProxyPathPrefix + spec.APIID
	suffixMetadataPath := "/.well-known/oauth-authorization-server" + issuerPath
	prefixMetadataPath := issuerPath + "/.well-known/oauth-authorization-server"

	router.HandleFunc(suffixMetadataPath, broker.metadataHandler).Methods(http.MethodGet)
	router.HandleFunc(prefixMetadataPath, broker.metadataHandler).Methods(http.MethodGet)
	router.HandleFunc(issuerPath+"/register", broker.registrationHandler).Methods(http.MethodPost)
	router.HandleFunc(issuerPath+"/register/{client_id}", broker.registrationDeleteHandler).Methods(http.MethodDelete)
	router.HandleFunc(issuerPath+"/register/{client_id}", broker.registrationUpdateHandler).Methods(http.MethodPut)
	router.HandleFunc(issuerPath+"/authorize", broker.authorizeHandler).Methods(http.MethodGet)
	router.HandleFunc(issuerPath+"/callback", broker.callbackHandler).Methods(http.MethodGet)
	router.HandleFunc(issuerPath+"/token", broker.tokenHandler).Methods(http.MethodPost)
	mainLog.WithField("api_id", spec.APIID).Debugf("registered MCP OAuth broker routes under %s", issuerPath)
}

// registerMCPASProxyRoutes wires the per-API OAuth Authorization Server
// proxy endpoints used by mirror-mode PRM. Three routes are registered
// at gateway root so they're reachable independently of the API's
// listen path:
//
//	GET  /.well-known/oauth-authorization-server/__tyk-as/<api-id>
//	GET  /__tyk-as/<api-id>/authorize
//	POST /__tyk-as/<api-id>/token
//
// The `.well-known` path-suffix variant is what mcp-remote computes from
// the AS URL we advertise in the mirrored PRM doc.
func (gw *Gateway) registerMCPASProxyRoutes(spec *APISpec, router *mux.Router) {
	asMetadataPath := "/.well-known/oauth-authorization-server" + mcpASProxyPathPrefix + spec.APIID
	authorizePath := mcpASProxyPathPrefix + spec.APIID + "/authorize"
	tokenPath := mcpASProxyPathPrefix + spec.APIID + "/token"

	router.HandleFunc(asMetadataPath, gw.serveASProxyMetadata(spec)).Methods(http.MethodGet)
	router.HandleFunc(authorizePath, gw.authorizeProxyHandler(spec)).Methods(http.MethodGet)
	router.HandleFunc(tokenPath, gw.tokenProxyHandler(spec)).Methods(http.MethodPost)
	mainLog.WithField("api_id", spec.APIID).Debugf("registered MCP AS proxy routes under %s%s", mcpASProxyPathPrefix, spec.APIID)
}

// mcpPRMSuffixHandler returns the http.HandlerFunc that serves the PRM
// document at the gateway-root well-known URL. It dispatches into the
// PRMMiddleware logic so static and mirror modes share a code path.
func (gw *Gateway) mcpPRMSuffixHandler(spec *APISpec) http.HandlerFunc {
	mw := &PRMMiddleware{BaseMiddleware: &BaseMiddleware{Spec: spec, Gw: gw}}
	prm := spec.GetPRMConfig()
	name, oauth2PRM := spec.GetOAuth2PRMConfig()
	return func(w http.ResponseWriter, r *http.Request) {
		// The oauth2 scheme's block wins over the deprecated one, as in
		// PRMMiddleware.ProcessRequest.
		if oauth2PRM != nil {
			if _, code := mw.serveOAuth2PRM(w, r, name, oauth2PRM); code != middleware.StatusRespond {
				http.Error(w, "upstream PRM unavailable", http.StatusBadGateway)
			}
			return
		}
		// Reuse the mirror serving path directly. For static-mode APIs we
		// fall back to assembling from the configured fields.
		if prm == nil {
			http.NotFound(w, r)
			return
		}
		if prm.IsMirrorMode(spec.IsMCPManaged()) {
			if err := mw.serveMirroredPRM(w, r); err != nil {
				log.WithError(err).Warn("PRM mirror failed at suffix route")
				http.Error(w, "upstream PRM unavailable", http.StatusBadGateway)
			}
			return
		}
		// Static mode at the suffix route: assemble inline. (We don't go
		// through PRMMiddleware.ProcessRequest because it gates on
		// r.URL.Path == prmWellKnownPath which uses the in-listen-path
		// URL, not the suffix one.)
		resource := prm.Resource
		if resource != "" {
			resource = gw.ReplaceTykVariables(r, resource, false)
		}
		doc := prmResponseDocument{
			Resource:             resource,
			AuthorizationServers: prm.AuthorizationServers,
			ScopesSupported:      prm.ScopesSupported,
		}
		w.Header().Set(header.ContentType, "application/json")
		if err := json.NewEncoder(w).Encode(doc); err != nil {
			log.WithError(err).Warn("PRM suffix-route handler: failed to encode response")
		}
	}
}

func (gw *Gateway) generateRoutesForPrefixes(spec *APISpec, prefixes []string, enabledStrictRoutes bool, router *mux.Router, chainObj *ChainObject) {
	for _, prefix := range prefixes {
		subrouter := router.PathPrefix(prefix).Subrouter()

		gw.generateSubRoutes(spec, subrouter)

		if !chainObj.Open {
			subrouter.Handle(rateLimitEndpoint, chainObj.RateLimitChain)
		}

		httpHandler := explicitRouteSubpaths(prefix, chainObj.ThisHandler, enabledStrictRoutes)

		// Attach handlers
		subrouter.NewRoute().Handler(httpHandler)
	}
}

func (gw *Gateway) loadTCPService(spec *APISpec, gs *generalStores, muxer *proxyMux) {
	// Initialise the auth and session managers (use Redis for now)
	authStore := gs.redisStore
	orgStore := gs.redisOrgStore
	switch spec.AuthProvider.StorageEngine {
	case LDAPStorageEngine:
		storageEngine := LDAPStorageHandler{}
		storageEngine.LoadConfFromMeta(spec.AuthProvider.Meta)
		authStore = &storageEngine
	case RPCStorageEngine:
		authStore = gs.rpcAuthStore
		orgStore = gs.rpcOrgStore
		// Only enforce org data age if org quotas are enabled
		gw.enforceOrgDataAgeIfQuotasEnabled(spec)
	}

	// Health checkers are initialised per spec so that each API handler has it's own connection and redis storage pool
	spec.Init(authStore, gs.healthStore, orgStore)

	muxer.addTCPService(spec, nil, gw)
}

type generalStores struct {
	redisStore, redisOrgStore, healthStore, rpcAuthStore, rpcOrgStore storage.Handler
}

var playgroundTemplate *texttemplate.Template

func (gw *Gateway) readGraphqlPlaygroundTemplate() {
	playgroundPath := filepath.Join(gw.GetConfig().TemplatePath, "playground")
	files, err := ioutil.ReadDir(playgroundPath)
	if err != nil {
		log.WithFields(logrus.Fields{
			"prefix": "playground",
		}).Error("Could not load the default playground templates: ", err)
	}

	var paths []string
	for _, file := range files {
		paths = append(paths, filepath.Join(playgroundPath, file.Name()))
	}

	playgroundTemplate, err = texttemplate.ParseFiles(paths...)
	if err != nil {
		log.WithFields(logrus.Fields{
			"prefix": "playground",
		}).Error("Could not parse the default playground templates: ", err)
	}
}

const (
	playgroundJSTemplateName   = "playground.js"
	playgroundHTMLTemplateName = "index.html"
)

func (gw *Gateway) loadGraphQLPlayground(spec *APISpec, subrouter *mux.Router) {
	// endpoint is a graphql server url to which a playground makes the request.

	endpoint := spec.Proxy.ListenPath
	playgroundPath := path.Join("/", spec.GraphQL.GraphQLPlayground.Path)

	// If tyk-cloud is enabled, listen path will be api id and slug is mapped to listen path in nginx config.
	// So, requests should be sent to slug endpoint, nginx will route them to internal gateway's listen path.
	if gw.GetConfig().Cloud {
		endpoint = fmt.Sprintf("/%s/", spec.Slug)
	}

	subrouter.Methods(http.MethodGet).Path(path.Join(playgroundPath, playgroundJSTemplateName)).HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		if playgroundTemplate == nil {
			rw.WriteHeader(http.StatusInternalServerError)
			return
		}

		rw.Header().Set("Content-Type", "application/javascript")
		if err := playgroundTemplate.ExecuteTemplate(rw, playgroundJSTemplateName, nil); err != nil {
			rw.WriteHeader(http.StatusInternalServerError)
		}
	})

	subrouter.Methods(http.MethodGet).Path(playgroundPath).HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		if playgroundTemplate == nil {
			rw.WriteHeader(http.StatusInternalServerError)
			return
		}

		err := playgroundTemplate.ExecuteTemplate(rw, playgroundHTMLTemplateName, struct {
			Url, PathPrefix string
		}{endpoint, path.Join(endpoint, playgroundPath)})

		if err != nil {
			rw.WriteHeader(http.StatusInternalServerError)
		}
	})
}

func sortSpecsByListenPath(specs []*APISpec, enabledCustomDomain bool) {
	// sort by listen path from longer to shorter, so that /foo
	// doesn't break /foo-bar
	sort.Slice(specs, func(i, j int) bool {
		// when custom domains are disabled in config we sort by the following rules:
		// - decreasing order of listen path length

		// when custom domains are enabled in config we sort by the following rules:
		// - decreasing order of listen path length
		// - if a domain is empty it should be at the end
		if enabledCustomDomain && (specs[i].Domain == "") != (specs[j].Domain == "") {
			return specs[i].Domain != ""
		}

		return listenPathLength(specs[i].Proxy.ListenPath) > listenPathLength(specs[j].Proxy.ListenPath)
	})
}

func listenPathLength(listenPath string) int {
	// If the path doesn't contain '{', compute the length directly
	if !strings.Contains(listenPath, "{") {
		return len(listenPath)
	}

	// Split the path into segments and calculate the total length
	length := strings.Count(listenPath, "/")

	for _, segment := range strings.Split(listenPath, "/") {
		// Skip segments enclosed by {} with non-empty content
		if len(segment) > 2 && segment[0] == '{' && segment[len(segment)-1] == '}' {
			continue
		}
		length += len(segment)
	}

	return length
}

// Create the individual API (app) specs based on live configurations and assign middleware
func (gw *Gateway) loadApps(specs []*APISpec) {
	mainLog.Info("Loading API configurations.")

	synthesizedSpecs, mcpPairingSnapshot, err := synthesizeMCPAdapterSpecs(specs, gw.currentSyntheticMCPAdapterSpecs())
	if err != nil {
		mainLog.WithError(err).Error("failed to synthesize REST-as-MCP adapters")
		gw.mcpPairingIndex.Set(pairing.Snapshot{})
	} else {
		specs = synthesizedSpecs
		gw.mcpPairingIndex.Set(mcpPairingSnapshot)
	}
	gw.mcpAggregatorIndex.Set(computeMCPAggregation(specs))
	gw.mcpAggregatorWrites.loaded()

	if gw.certUsageTracker != nil {
		// Build the certificate usage offline (no locks held during construction), then atomically
		// replace the old usage, so no partial state is visible to concurrent readers.
		gw.updateCertUsage(specs)

		// Log when feature is enabled
		if gw.GetConfig().SlaveOptions.SyncUsedCertsOnly {
			mainLog.WithFields(logrus.Fields{
				"cert_count": gw.certUsageTracker.Len(),
				"api_count":  len(specs),
			}).Info("sync used certs only enabled")

			// Drain pending certs that were skipped before this reload.
			// Now that the tracker is up to date, fetch any that are required.
			sem := make(chan struct{}, runtime.GOMAXPROCS(0))
			var wg sync.WaitGroup
			gw.pendingCerts.Range(func(k, _ any) bool {
				certID, ok := k.(string)
				if !ok {
					return true
				}
				gw.pendingCerts.Delete(certID)
				if !gw.certUsageTracker.Required(certID) {
					return true
				}
				wg.Add(1)
				go func(id string) {
					defer wg.Done()
					sem <- struct{}{}
					defer func() { <-sem }()
					content, err := gw.CertificateManager.GetRaw(id)
					if err != nil || content == "" {
						mainLog.WithField("cert_id", id).Warn("failed to fetch pending cert after reload")
						return
					}
					mainLog.WithField("cert_id", id).Info("synced pending certificate after reload")
				}(certID)
				return true
			})
			wg.Wait()
		}
	}

	tmpSpecRegister := make(map[string]*APISpec)
	tmpSpecHandles := new(sync.Map)

	sortSpecsByListenPath(specs, gw.GetConfig().EnableCustomDomains)

	// Create a new handler for each API spec
	apisByListen := countApisByListenHash(specs)

	gwConf := gw.GetConfig()
	port := gwConf.ListenPort

	if gwConf.ControlAPIPort != 0 {
		port = gwConf.ControlAPIPort
	}

	muxer := &proxyMux{
		track404Logs: gwConf.Track404Logs,
	}
	router := mux.NewRouter()
	gw.loadControlAPIEndpoints(router)

	muxer.setRouter(port, "", router, gw.GetConfig())
	gs := gw.prepareStorage()
	shouldTrace := trace.IsEnabled()

	for _, spec := range specs {
		func() {
			defer func() {
				// recover from panic if one occurred. Set err to nil otherwise.
				if err := recover(); err != nil {
					if err := recoverFromLoadApiPanic(spec, err); err != nil {
						log.Error(err)
					}
				}
			}()

			if spec.ListenPort != spec.GlobalConfig.ListenPort {
				mainLog.Info("API bind on custom port:", spec.ListenPort)
			}

			if converted, err := gw.kvStore(spec.Proxy.ListenPath); err == nil {
				spec.Proxy.ListenPath = converted
			}

			if currSpec := gw.getApiSpec(spec.APIID); !shouldReloadSpec(currSpec, spec) {
				tmpSpecRegister[spec.APIID] = currSpec
			} else {
				tmpSpecRegister[spec.APIID] = spec
			}

			switch {
			case httpProtocol(spec.Protocol):
				if shouldTrace {
					// opentracing works only with http services.
					err := trace.AddTracer("", spec.Name)
					if err != nil {
						mainLog.Errorf("Failed to initialize tracer for %q error:%v", spec.Name, err)
					} else {
						mainLog.Infof("Intialized tracer  api_name=%q", spec.Name)
					}
				}
				tmpSpecHandle, err := gw.loadHTTPService(spec, apisByListen, &gs, muxer)
				if err != nil {
					log.WithError(err).Errorf("error loading API")
					return
				}
				tmpSpecHandles.Store(spec.APIID, tmpSpecHandle)
			case spec.Protocol == "tcp" || spec.Protocol == "tls":
				gw.loadTCPService(spec, &gs, muxer)
			}

			// Set versions free to update links below
			spec.VersionDefinition.BaseID = ""
		}()
	}

	gw.warmUpstreamDNS()

	gw.DefaultProxyMux.swap(muxer, gw)

	var specsToUnload []*APISpec

	gw.apisMu.Lock()

	for _, spec := range specs {
		curSpec, ok := gw.apisByID[spec.APIID]
		if ok && curSpec != nil && shouldReloadSpec(curSpec, spec) {
			mainLog.Debugf("Spec %s has changed and needs to be reloaded", curSpec.APIID)
			if !httpProtocol(spec.Protocol) {
				gw.releaseUpstreamDNSDiscovery(curSpec)
			}
			specsToUnload = append(specsToUnload, curSpec)
		}

		// Bind versions to base APIs again
		for _, vID := range spec.VersionDefinition.Versions {
			if versionAPI, ok := tmpSpecRegister[vID]; ok {
				versionAPI.VersionDefinition.BaseID = spec.APIID
			}
		}
	}

	// Find the removed specs to unload them
	for apiID, curSpec := range gw.apisByID {
		if _, ok := tmpSpecRegister[apiID]; !ok {
			gw.releaseUpstreamDNSDiscovery(curSpec)
			specsToUnload = append(specsToUnload, curSpec)
		}
	}

	gw.apisByID = tmpSpecRegister
	gw.apisHandlesByID = tmpSpecHandles

	gw.apisMu.Unlock()

	for _, spec := range specsToUnload {
		mainLog.Debugf("Unloading spec %s", spec.APIID)
		spec.Unload()
	}

	mainLog.Debug("Checker host list")

	// Kick off our host checkers
	if !gw.GetConfig().UptimeTests.Disable {
		gw.SetCheckerHostList()
	}

	mainLog.Debug("Checker host Done")

	mainLog.Info("Initialised API Definitions")

	gwListenPort := gw.GetConfig().ListenPort
	controlApiIsConfigured := (gw.GetConfig().ControlAPIPort != 0 && gw.GetConfig().ControlAPIPort != gwListenPort) || gw.GetConfig().ControlAPIHostname != ""

	if !gw.isRunningTests() && gw.allApisAreMTLS() && !gw.GetConfig().Security.ControlAPIUseMutualTLS && !controlApiIsConfigured {
		mainLog.Warning("All APIs are protected with mTLS, except for the control API. " +
			"We recommend configuring the control API port or control hostname to ensure consistent security measures")
	}
}

func recoverFromLoadApiPanic(spec *APISpec, err any) error {
	if spec.APIDefinition.IsOAS && spec.OAS.GetTykExtension() == nil {
		return fmt.Errorf("trying to import invalid OAS api %s, skipping", spec.APIID)
	}
	return fmt.Errorf("Panic while loading an API: %v, panic: %v, stacktrace: %v", spec.APIDefinition, err, string(debug.Stack()))
}

func (gw *Gateway) allApisAreMTLS() bool {
	gw.apisMu.RLock()
	defer gw.apisMu.RUnlock()
	for _, api := range gw.apisByID {
		if !api.UseMutualTLSAuth && api.Active {
			return false
		}
	}

	return true
}

// enforceOrgDataAgeIfQuotasEnabled updates the configuration to enforce organization data age if quotas are enabled.
func (gw *Gateway) enforceOrgDataAgeIfQuotasEnabled(spec *APISpec) {
	globalConf := gw.GetConfig()
	if !globalConf.EnforceOrgQuotas {
		return
	}

	spec.GlobalConfig.EnforceOrgDataAge = true
	globalConf.EnforceOrgDataAge = true
	gw.SetConfig(globalConf)
}

// loadInlineGojaMiddleware decodes the base64 inline JS for a goja-driven
// middleware definition, compiles it under a unique synthetic path so its
// handler global is rebranded distinctly, and stamps the resulting alias
// onto md.RuntimeHandlerName for dispatch translation.
//
// counter is a per-API monotonically increasing counter that ensures distinct
// synthetic paths even when several inline middleware in the same API def
// happen to share the same Name.
func (gw *Gateway) loadInlineGojaMiddleware(spec *APISpec, md *apidef.MiddlewareDefinition, counter *int, logger *logrus.Entry) {
	decoded, err := base64.StdEncoding.DecodeString(md.Code)
	if err != nil {
		logger.WithError(err).Errorf("Failed to decode inline code for middleware %q", md.Name)
		return
	}
	syntheticPath := fmt.Sprintf("__tyk_inline__/%s/%d/%s", spec.APIID, *counter, md.Name)
	*counter++
	if err := spec.GojaJSVM.LoadInlineMiddleware(syntheticPath, string(decoded), []string{md.Name}); err != nil {
		logger.WithError(err).Errorf("Failed to compile inline code for middleware %q", md.Name)
		return
	}
	md.RuntimeHandlerName = spec.GojaJSVM.AliasFor(syntheticPath, md.Name)
}

// pickMiddlewareClassName returns the JS-side identifier that dispatch should
// use for a middleware definition. For goja-loaded middleware, it returns the
// per-(file, name) alias stamped onto RuntimeHandlerName at API-load time.
// For otto and any other case, it falls back to the original Name.
func pickMiddlewareClassName(md apidef.MiddlewareDefinition) string {
	if md.RuntimeHandlerName != "" {
		return md.RuntimeHandlerName
	}
	return md.Name
}

// collectAllMiddleware gathers MiddlewareDefinition entries from the auth check hook
// and all hook slices (pre, post, post-key-auth, response) into a single flat slice.
func collectAllMiddleware(authCheck apidef.MiddlewareDefinition, slices ...[]apidef.MiddlewareDefinition) []apidef.MiddlewareDefinition {
	total := 1
	for _, s := range slices {
		total += len(s)
	}
	all := make([]apidef.MiddlewareDefinition, 0, total)
	all = append(all, authCheck)
	for _, s := range slices {
		all = append(all, s...)
	}
	return all
}

// WithQuotaKey overrides quota key manually
func WithQuotaKey(key string) option.Option[ProcessSpecOptions] {
	return func(p *ProcessSpecOptions) {
		p.quotaKey = key
	}
}

// WithoutUpstreamDNSDiscovery is for callers assembling a throwaway spec with a live APIID.
func WithoutUpstreamDNSDiscovery() option.Option[ProcessSpecOptions] {
	return func(p *ProcessSpecOptions) {
		p.skipUpstreamDNSDiscovery = true
	}
}

func httpProtocol(protocol string) bool {
	switch protocol {
	case "", "http", "https", "h2c":
		return true
	default:
		return false
	}
}
