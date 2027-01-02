package gateway

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	htmltemplate "html/template"
	"io/ioutil"
	"net"
	"net/http"
	pprofhttp "net/http/pprof"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	texttemplate "text/template"
	"time"

	logstashhook "github.com/bshuster-repo/logrus-logstash-hook"
	"github.com/cenkalti/backoff/v4"
	logrussentry "github.com/evalphobia/logrus_sentry"
	grayloghook "github.com/gemnasium/logrus-graylog-hook"
	"github.com/gorilla/mux"
	"github.com/lonelycode/osin"
	"github.com/rs/cors"
	"github.com/samber/lo"
	"github.com/sirupsen/logrus"

	"github.com/TykTechnologies/again"
	"github.com/TykTechnologies/drl"
	"github.com/TykTechnologies/gorpc"
	"github.com/TykTechnologies/goverify"
	"github.com/TykTechnologies/storage/kv/registry"
	"github.com/TykTechnologies/storage/kv/resolver"
	persistentmodel "github.com/TykTechnologies/storage/persistent/model"

	"github.com/TykTechnologies/tyk-pump/serializer"
	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/certs"
	"github.com/TykTechnologies/tyk/checkup"
	"github.com/TykTechnologies/tyk/cli"
	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/dnscache"
	"github.com/TykTechnologies/tyk/header"
	"github.com/TykTechnologies/tyk/internal/cache"
	"github.com/TykTechnologies/tyk/internal/compression"
	"github.com/TykTechnologies/tyk/internal/crypto"
	"github.com/TykTechnologies/tyk/internal/dnsdiscovery"
	"github.com/TykTechnologies/tyk/internal/httputil"
	"github.com/TykTechnologies/tyk/internal/loghook"
	"github.com/TykTechnologies/tyk/internal/mcp"
	mcpaggregator "github.com/TykTechnologies/tyk/internal/mcp/aggregator"
	"github.com/TykTechnologies/tyk/internal/mcp/pairing"
	"github.com/TykTechnologies/tyk/internal/model"
	"github.com/TykTechnologies/tyk/internal/netutil"
	"github.com/TykTechnologies/tyk/internal/otel"
	"github.com/TykTechnologies/tyk/internal/rate"
	"github.com/TykTechnologies/tyk/internal/scheduler"
	"github.com/TykTechnologies/tyk/internal/service/newrelic"
	"github.com/TykTechnologies/tyk/internal/uuid"
	tyklog "github.com/TykTechnologies/tyk/log"
	"github.com/TykTechnologies/tyk/pkg/osutil"
	"github.com/TykTechnologies/tyk/pkg/validator"
	"github.com/TykTechnologies/tyk/regexp"
	"github.com/TykTechnologies/tyk/request"
	"github.com/TykTechnologies/tyk/rpc"
	"github.com/TykTechnologies/tyk/storage"
	"github.com/TykTechnologies/tyk/tcp"
	"github.com/TykTechnologies/tyk/test"
	"github.com/TykTechnologies/tyk/trace"
	"github.com/TykTechnologies/tyk/user"
)

var (
	globalMu sync.Mutex

	log = tyklog.Get()

	mainLog   = log.WithField("prefix", "main")
	pubSubLog = log.WithField("prefix", "pub-sub")

	memProfFile *os.File

	// confPaths is the series of paths to try to use as config files. The
	// first one to exist will be used. If none exists, a default config
	// will be written to the first path in the list.
	//
	// When --conf=foo is used, this will be replaced by []string{"foo"}.
	confPaths = []string{
		"tyk.conf",
		// TODO: add ~/.config/tyk/tyk.conf here?
		"/etc/tyk/tyk.conf",
	}

	ErrSyncResourceNotKnown = errors.New("unknown resource to sync")
)

const (
	appName = "tyk-gateway"

	// externalOAuthJWKCacheExpiration
	externalOAuthJWKCacheExpiration = 240

	// externalOAuthJWKCacheCleanupInterval
	externalOAuthJWKCacheCleanupInterval = 30
)

type Gateway struct {
	DefaultProxyMux   *proxyMux
	config            atomic.Value
	configMu          sync.Mutex
	configViewerCache *configViewerCache

	kvResolvers []func() error

	// logFormat is the format initLogger resolved; the syslog hook formats with it.
	logFormat tyklog.Format

	ctx context.Context

	nodeIDMu sync.Mutex
	nodeID   string

	drlOnce    sync.Once
	DRLManager *drl.DRL
	reloadMu   sync.Mutex

	// Keyed by hostname, so query volume scales with upstreams, not APIs.
	upstreamDNS   dnsdiscovery.Scheduler
	upstreamConns upstreamConnRegistries

	Analytics            RedisAnalyticsHandler
	GlobalEventsJSVM     JSVM
	MainNotifier         RedisNotifier
	DefaultOrgStore      DefaultSessionManager
	DefaultQuotaStore    DefaultSessionManager
	GlobalSessionManager SessionHandler
	MonitoringHandler    config.TykEventHandler
	RPCListener          RPCStorageHandler
	DashService          DashboardServiceSender
	CertificateManager   certs.CertificateManager
	GlobalHostChecker    *HostCheckerManager
	ConnectionWatcher    *httputil.ConnectionWatcher
	HostCheckTicker      chan struct{}
	HostCheckerClient    *http.Client
	TracerProvider       otel.TracerProvider
	MetricInstruments    *otel.MetricInstruments
	NewRelicApplication  *newrelic.Application

	keyGen DefaultKeyGenerator

	SessionLimiter SessionLimiter
	SessionMonitor Monitor

	// RPCGlobalCache stores keys
	RPCGlobalCache cache.Repository
	// RPCCertCache stores certificates
	RPCCertCache cache.Repository
	// key session memory cache
	SessionCache cache.Repository
	// OrgSessionCache holds organisation quota sessions apart from SessionCache,
	// so an organisation ID presented as a token can never match one.
	OrgSessionCache cache.Repository
	// org session memory cache
	ExpiryCache cache.Repository
	// memory cache to store arbitrary items
	UtilCache cache.Repository
	// ServiceCache is the service discovery cache
	ServiceCache cache.Repository

	// Nonce to use when interacting with the dashboard service
	ServiceNonce      string
	ServiceNonceMutex sync.RWMutex

	apisMu          sync.RWMutex
	apiSpecs        []*APISpec
	apisByID        map[string]*APISpec
	apisHandlesByID *sync.Map
	mcpPairingIndex pairing.Index

	mcpAggregatorIndex mcpaggregator.Index
	// mcpAggregatorWrites holds the MCP proxy definitions the Gateway API has
	// written since the last reload, which mcpAggregatorIndex does not show yet.
	mcpAggregatorWrites mcpAggregatorWrites
	// apiDefinitionsReadAt is when the last reload started reading API
	// definitions from the app path, in Unix nanoseconds; zero until then.
	apiDefinitionsReadAt atomic.Int64
	// mcpAggregatorWarnings throttles the aggregator warnings every
	// tools/list would otherwise repeat.
	mcpAggregatorWarnings mcpAggregatorWarningThrottle

	// prmCache memoises upstream Protected Resource Metadata (RFC 9728) docs
	// for MCP APIs running in mirror mode. Lazily initialised on first use.
	prmCacheOnce sync.Once
	prmCache     *mcp.PRMCache

	policies *model.Policies

	certUsageTracker *certUsageTracker
	pendingCerts     sync.Map // certID -> struct{}, certs skipped due to tracker miss

	dnsCacheManager dnscache.IDnsCacheManager

	// signatureVerifier is used to verify signatures with config.PublicKeyPath.
	signatureVerifier atomic.Pointer[goverify.Verifier]

	RedisPurgeOnce sync.Once
	RpcPurgeOnce   sync.Once

	// OnConnect this is a callback which is called whenever we transition redis Disconnected to connected
	OnConnect func()

	// shuttingDown tracks whether the gateway has received a termination signal and is initiating its graceful shutdown sequence.
	shuttingDown atomic.Bool

	// SessionID is the unique session id which is used while connecting to dashboard to prevent multiple node allocation.
	SessionID string

	runningTestsMu sync.RWMutex
	testMode       bool

	// reloadQueue is used by reloadURLStructure to queue a reload. It's not
	// buffered, as reloadQueueLoop should pick these up immediately.
	reloadQueue chan func()
	// performedSuccessfulReload is used to know whether a successful reload happened
	performedSuccessfulReload bool

	// reloadRetryBackoff optionally returns a custom backoff strategy for
	// DoReloadWithRetry. Production code leaves this nil (default exponential
	// backoff is used). Tests set it to return a fast constant backoff.
	reloadRetryBackoff func() backoff.BackOff

	requeueLock sync.Mutex

	// This is a list of callbacks to execute on the next reload. It is protected by
	// requeueLock for concurrent use.
	requeue []func()

	// ReloadTestCase use this when in any test for gateway reloads
	ReloadTestCase *ReloadMachinery

	// map[bundleName]map[fileName]fileContent used for tests
	TestBundles  map[string]map[string]string
	TestBundleMu sync.Mutex

	templates    *htmltemplate.Template
	templatesRaw *texttemplate.Template

	// RedisController keeps track of redis connection and singleton
	StorageConnectionHandler *storage.ConnectionHandler
	hostDetails              model.HostDetails

	healthCheckInfo atomic.Value

	dialCtxFn test.DialContext

	// jwkCache cache
	jwkCache cache.Repository

	// apiJWKCaches cache per api entity
	apiJWKCaches sync.Map

	// idpRegistry is the in-memory client-IdP registry, a sibling dataset of the
	// API definitions consulted only as a last fallback in the JWT path.
	idpRegistry *IdPRegistry

	limitHeaderFactory rate.HeaderSenderFactory

	BundleChecksumVerifier bundleChecksumVerifyFunction

	validator validator.Validator

	// compiledErrorOverrides holds the indexed error override rules for O(1) lookup.
	// Built from apidef.ErrorOverrides during gateway startup.
	compiledErrorOverrides atomic.Pointer[CompiledErrorOverrides]

	// kvRegistry holds the initialized KV provider stores (env, inline, file,
	// and — outside test mode — vault/consul and any enterprise providers) that
	// back secret resolution. In a real startup it is the registry returned by
	// config.LoadAndInitKVRegistry and owned by the gateway, which closes it on
	// shutdown. In test mode, where LoadAndInitKVRegistry never runs,
	// NewGateway installs a minimal local-only registry instead. It is
	// guaranteed non-nil after construction.
	kvRegistry *registry.Registry

	// kvResolver resolves kv:// and $kv{} references against kvRegistry. It is
	// the single entry point the resolution contexts use, so legacy-syntax
	// shims and new-syntax references share one code path. Guaranteed non-nil
	// after construction, alongside kvRegistry.
	kvResolver resolver.Resolver

	// manage safe file paths
	OSRoot *osutil.Root
}

func NewGateway(config config.Config, ctx context.Context) *Gateway {
	gw := &Gateway{
		DefaultProxyMux: &proxyMux{
			again:        again.New(),
			track404Logs: config.Track404Logs,
		},
		ctx: ctx,
	}
	gw.SetConfig(config)

	gw.Analytics = RedisAnalyticsHandler{Gw: gw}
	sessionManager := DefaultSessionManager{Gw: gw}
	gw.GlobalSessionManager = SessionHandler(&sessionManager)
	gw.DefaultOrgStore = DefaultSessionManager{Gw: gw}
	gw.DefaultQuotaStore = DefaultSessionManager{Gw: gw}
	gw.SessionMonitor = Monitor{Gw: gw}
	gw.HostCheckTicker = make(chan struct{})
	gw.HostCheckerClient = &http.Client{
		Timeout: 500 * time.Millisecond,
	}
	gw.ConnectionWatcher = httputil.NewConnectionWatcher()

	gw.cacheCreate()

	gw.apisByID = map[string]*APISpec{}
	gw.apisHandlesByID = new(sync.Map)

	gw.policies = model.NewPolicies(
		model.WithInternalCollision(func(customId string, ids []persistentmodel.ObjectID) {
			log.Warnf(
				"Policies should not share the same ID. %q is used for multiple policies: %q.",
				customId,
				ids,
			)
		}),
	)

	// reload
	gw.reloadQueue = make(chan func())
	// only for tests
	gw.ReloadTestCase = NewReloadMachinery()
	gw.TestBundles = map[string]map[string]string{}

	gw.StorageConnectionHandler = storage.NewConnectionHandler(ctx)

	gw.SetNodeID("solo-" + uuid.New())
	gw.SessionID = uuid.New()
	gw.limitHeaderFactory = rate.NewSenderFactory(config.RateLimitResponseHeaders)

	gw.certUsageTracker = newUsageTracker()

	gw.jwkCache = buildJWKSCache(config)
	gw.idpRegistry = newIdPRegistry(gw)
	gw.BundleChecksumVerifier = defaultBundleVerifyFunction

	// Establish the "kvRegistry and kvResolver are never nil" invariant at
	// construction. Every resolution context (kvStore, ReplaceTykVariables,
	// replaceSecrets) dereferences these without a nil check, so a nil here
	// would turn the first secret lookup into a panic deep in request or
	// startup paths rather than a clear failure. We Fatal instead of returning
	// the error because NewGateway has no error return and a gateway that
	// cannot even build its local stores is unusable.
	if err := gw.ensureKVRegistry(config); err != nil {
		log.WithError(err).Fatal("could not initialize KV registry")
	}

	// Initialize the OSRoot with your desired base path
	if root, err := osutil.NewRoot(config.TemplatePath); err == nil {
		gw.OSRoot = root
	} else {
		log.WithError(err).Error("Failed to initialize Gateway OSRoot")
	}

	return gw
}

// cacheCreate will create the caches in *Gateway.
// PRMCache returns the gateway-wide Protected Resource Metadata cache used
// by MCP mirror-mode PRM serving. Constructed lazily on first call.
func (gw *Gateway) PRMCache() *mcp.PRMCache {
	gw.prmCacheOnce.Do(func() {
		gw.prmCache = mcp.NewPRMCache(0)
	})
	return gw.prmCache
}

func (gw *Gateway) cacheCreate() {
	conf := gw.GetConfig()

	gw.SessionCache = cache.New(10, 5)
	gw.OrgSessionCache = cache.New(10, 5)
	gw.ExpiryCache = cache.New(600, 10*60)
	gw.UtilCache = cache.New(3600, 10*60)

	var timeout = int64(conf.ServiceDiscovery.DefaultCacheTimeout)
	if timeout <= 0 {
		timeout = 120 // 2 minutes
	}
	gw.ServiceCache = cache.New(timeout, 15)

	gw.RPCGlobalCache = cache.New(int64(conf.SlaveOptions.RPCGlobalCacheExpiration), 15)
	gw.RPCCertCache = cache.New(int64(conf.SlaveOptions.RPCCertCacheExpiration), 15)
}

// cacheClose will close the caches in *Gateway, cleaning up the goroutines.
func (gw *Gateway) cacheClose() {
	gw.SessionCache.Close()
	gw.OrgSessionCache.Close()
	gw.ServiceCache.Close()
	gw.ExpiryCache.Close()
	gw.UtilCache.Close()
	gw.RPCGlobalCache.Close()
	gw.RPCCertCache.Close()
}

func (gw *Gateway) saveApi(spec *APISpec) {
	gw.apisMu.Lock()
	defer gw.apisMu.Unlock()

	if gw.apisByID == nil {
		gw.apisByID = map[string]*APISpec{}
	}

	gw.apisByID[spec.APIID] = spec
	gw.apiSpecs = append(gw.apiSpecs, spec)
}

func (gw *Gateway) deleteApi(spec *APISpec) {
	gw.apisMu.Lock()
	defer gw.apisMu.Unlock()

	if gw.apisByID == nil {
		gw.apisByID = map[string]*APISpec{}
	}

	delete(gw.apisByID, spec.APIID)
	gw.apiSpecs = lo.Filter(gw.apiSpecs, func(item *APISpec, _ int) bool {
		return item.APIID != spec.APIID
	})
}

// SetupNewRelic creates new newrelic.Application instance.
func (gw *Gateway) SetupNewRelic() (app *newrelic.Application) {
	var (
		err      error
		gwConfig = gw.GetConfig()
	)

	log := log.WithFields(logrus.Fields{"prefix": "newrelic"})

	cfg := []newrelic.ConfigOption{
		newrelic.ConfigAppName(gwConfig.NewRelic.AppName),
		newrelic.ConfigLicense(gwConfig.NewRelic.LicenseKey),
		newrelic.ConfigEnabled(gwConfig.NewRelic.AppName != ""),
		newrelic.ConfigDistributedTracerEnabled(gwConfig.NewRelic.EnableDistributedTracing),
		newrelic.ConfigLogger(newrelic.NewLogger(log)),
	}

	if app, err = newrelic.NewApplication(cfg...); err != nil {
		log.Warn("Error initializing NewRelic, skipping... ", err)
		return
	}

	instrument.AddSink(newrelic.NewSink(app))

	return
}

// InitOpenTelemetryInstruments initializes the OpenTelemetry tracer provider
// and metric instruments from the current gateway configuration.
func (gw *Gateway) InitOpenTelemetryInstruments() {
	cfg := gw.GetConfig()
	gw.TracerProvider = otel.InitOpenTelemetry(gw.ctx, mainLog.Logger, &cfg.OpenTelemetry,
		gw.GetNodeID(),
		VERSION,
		cfg.SlaveOptions.UseRPC,
		cfg.SlaveOptions.GroupID,
		cfg.DBAppConfOptions.NodeIsSegmented,
		cfg.DBAppConfOptions.Tags)

	gw.MetricInstruments = otel.InitOpenTelemetryMetrics(gw.ctx, mainLog.Logger, &cfg.OpenTelemetry,
		gw.GetNodeID(),
		VERSION,
		cfg.SlaveOptions.UseRPC,
		cfg.SlaveOptions.GroupID,
		cfg.DBAppConfOptions.NodeIsSegmented,
		cfg.DBAppConfOptions.Tags)
}

func (gw *Gateway) UnmarshalJSON(data []byte) error {
	return nil
}
func (gw *Gateway) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct{}{})
}

// SetNodeID writes NodeID safely.
func (gw *Gateway) SetNodeID(nodeID string) {
	gw.nodeIDMu.Lock()
	gw.nodeID = nodeID
	gw.nodeIDMu.Unlock()
}

// GetNodeID reads NodeID safely.
func (gw *Gateway) GetNodeID() string {
	gw.nodeIDMu.Lock()
	defer gw.nodeIDMu.Unlock()
	return gw.nodeID
}

func (gw *Gateway) isRunningTests() bool {
	gw.runningTestsMu.RLock()
	v := gw.testMode
	gw.runningTestsMu.RUnlock()
	return v
}

func (gw *Gateway) setTestMode(v bool) {
	gw.runningTestsMu.Lock()
	gw.testMode = v
	gw.runningTestsMu.Unlock()
}

func (gw *Gateway) getApiSpec(apiID string) *APISpec {
	gw.apisMu.RLock()
	spec := gw.apisByID[apiID]
	gw.apisMu.RUnlock()
	return spec
}

func (gw *Gateway) getAPIDefinition(apiID string) (*apidef.APIDefinition, error) {
	apiSpec := gw.getApiSpec(apiID)
	if apiSpec == nil {
		return nil, errors.New("API not found")
	}

	return apiSpec.APIDefinition, nil
}

func (gw *Gateway) apisByIDLen() int {
	gw.apisMu.RLock()
	defer gw.apisMu.RUnlock()
	return len(gw.apisByID)
}

// Create all globals and init connection handlers
func (gw *Gateway) setupGlobals() {
	defaultTykErrors()

	gwConfig := gw.GetConfig()
	checkup.Run(&gwConfig)

	gw.SetConfig(gwConfig)

	// Initialize the Global function in the request package to access the gateway config
	request.Global = gw.GetConfig

	if gwConfig.Storage.MaxDecompressedSize > 0 {
		compression.SetMaxDecompressedSize(uint64(gwConfig.Storage.MaxDecompressedSize))
	}

	gw.dnsCacheManager = dnscache.NewDnsCacheManager(gwConfig.DnsCache.MultipleIPsHandleStrategy)

	if gwConfig.DnsCache.Enabled {
		gw.dnsCacheManager.InitDNSCaching(
			time.Duration(gwConfig.DnsCache.TTL)*time.Second,
			time.Duration(gwConfig.DnsCache.CheckInterval)*time.Second)
	}

	if gwConfig.EnableAnalytics && gwConfig.Storage.Type != "redis" {
		mainLog.Fatal("Analytics requires Redis Storage backend, please enable Redis in the tyk.conf file.")
	}

	// Initialise HostCheckerManager only if uptime tests are enabled.
	if !gwConfig.UptimeTests.Disable {
		if gwConfig.ManagementNode {
			mainLog.Warn("Running Uptime checks in a management node.")
		}

		healthCheckStore := &storage.RedisCluster{KeyPrefix: "host-checker:", IsAnalytics: true, ConnectionHandler: gw.StorageConnectionHandler}
		healthCheckStore.Connect()

		gw.InitHostCheckManager(gw.ctx, healthCheckStore)
	}

	gw.initHealthCheck(gw.ctx)

	redisStore := &storage.RedisCluster{KeyPrefix: "apikey-", HashKeys: gwConfig.HashKeys, ConnectionHandler: gw.StorageConnectionHandler}
	redisStore.Connect()

	gw.GlobalSessionManager.Init(redisStore)

	versionStore := &storage.RedisCluster{KeyPrefix: "version-check-", ConnectionHandler: gw.StorageConnectionHandler}
	versionStore.Connect()

	err := versionStore.SetKey("gateway", VERSION, 0)

	if err != nil {
		mainLog.WithError(err).Error("Could not set version in versionStore")
	}

	if gwConfig.EnableAnalytics && gw.Analytics.Store == nil {
		Conf := gwConfig
		Conf.LoadIgnoredIPs()
		gw.SetConfig(Conf)
		mainLog.Debug("Setting up analytics DB connection")

		analyticsStore := &storage.RedisCluster{KeyPrefix: "analytics-", IsAnalytics: true, ConnectionHandler: gw.StorageConnectionHandler}
		analyticsStore.Connect()

		gw.Analytics.Store = analyticsStore
		gw.Analytics.Init()

		store := &storage.RedisCluster{KeyPrefix: "analytics-", IsAnalytics: true, ConnectionHandler: gw.StorageConnectionHandler}
		store.Connect()

		redisPurger := RedisPurger{Store: store, Gw: gw}
		go redisPurger.PurgeLoop(gw.ctx)

		if gw.GetConfig().AnalyticsConfig.Type == "rpc" {
			if gw.GetConfig().AnalyticsConfig.SerializerType == serializer.PROTOBUF_SERIALIZER {
				mainLog.Error("Protobuf analytics serialization is not supported with rpc analytics.")
			} else {
				mainLog.Debug("Using RPC cache purge")

				store := &storage.RedisCluster{KeyPrefix: "analytics-", IsAnalytics: true, ConnectionHandler: gw.StorageConnectionHandler}
				store.Connect()

				purger := rpc.Purger{
					Store: store,
				}
				purger.Connect()

				go purger.PurgeLoop(gw.ctx, time.Duration(gw.GetConfig().AnalyticsConfig.PurgeInterval))
			}

		}
		go gw.flushNetworkAnalytics(gw.ctx)
	}

	// Load all the files that have the "error" prefix.
	templatesDir := filepath.Join(gwConfig.TemplatePath, "error*")
	gw.templates = htmltemplate.Must(htmltemplate.ParseGlob(templatesDir))
	gw.templatesRaw = texttemplate.Must(texttemplate.ParseGlob(templatesDir))
	gw.CoProcessInit()

	// Get the notifier ready
	mainLog.Debug("Notifier will not work in hybrid mode")

	mainNotifierStore := &storage.RedisCluster{ConnectionHandler: gw.StorageConnectionHandler}
	mainNotifierStore.Connect()

	gw.MainNotifier = RedisNotifier{mainNotifierStore, RedisPubSubChannel, gw}

	if gwConfig.Monitor.EnableTriggerMonitors {
		h := &WebHookHandler{Gw: gw}
		if err := h.Init(gwConfig.Monitor.Config); err != nil {
			mainLog.Error("Failed to initialise monitor! ", err)
		} else {
			gw.MonitoringHandler = h
		}
	}

	if conf := gw.GetConfig(); conf.AnalyticsConfig.NormaliseUrls.Enabled {
		mainLog.Info("Setting up analytics normaliser")
		conf.AnalyticsConfig.NormaliseUrls.CompiledPatternSet = gw.initNormalisationPatterns()
		gw.SetConfig(conf)
	}

	certificateSecret := gw.GetConfig().Secret
	if gw.GetConfig().Security.PrivateCertificateEncodingSecret != "" {
		certificateSecret = gw.GetConfig().Security.PrivateCertificateEncodingSecret
	}

	storeCert := &storage.RedisCluster{KeyPrefix: "cert-", HashKeys: false, ConnectionHandler: gw.StorageConnectionHandler}
	storeCert.Connect()

	conf := gw.GetConfig()

	// Safely dereference pointer config fields with defaults
	retryEnabled := certs.DefaultRPCCertFetchRetryEnabled
	if conf.SlaveOptions.RPCCertFetchRetryEnabled != nil {
		retryEnabled = *conf.SlaveOptions.RPCCertFetchRetryEnabled
	}

	maxRetries := certs.DefaultRPCCertFetchMaxRetries
	if conf.SlaveOptions.RPCCertFetchMaxRetries != nil {
		maxRetries = *conf.SlaveOptions.RPCCertFetchMaxRetries
	}

	gw.CertificateManager = certs.NewCertificateManager(
		storeCert,
		certificateSecret,
		log,
		!conf.Cloud,
		certs.WithRetryEnabled(retryEnabled),
		certs.WithMaxRetries(maxRetries),
		certs.WithBackoffIntervals(
			time.Duration(conf.SlaveOptions.RPCCertFetchMaxElapsedTime)*time.Second,
			time.Duration(conf.SlaveOptions.RPCCertFetchInitialInterval)*time.Second,
			time.Duration(conf.SlaveOptions.RPCCertFetchMaxInterval)*time.Second,
		),
	)

	if gw.GetConfig().SlaveOptions.UseRPC {
		rpcStore := &RPCStorageHandler{
			KeyPrefix: "cert-",
			HashKeys:  false,
			Gw:        gw,
		}
		slaveCM := certs.NewSlaveCertManager(
			storeCert,
			rpcStore,
			certificateSecret,
			log,
			!gw.GetConfig().Cloud,
			certs.WithRetryEnabled(retryEnabled),
			certs.WithMaxRetries(maxRetries),
			certs.WithBackoffIntervals(
				time.Duration(conf.SlaveOptions.RPCCertFetchMaxElapsedTime)*time.Second,
				time.Duration(conf.SlaveOptions.RPCCertFetchInitialInterval)*time.Second,
				time.Duration(conf.SlaveOptions.RPCCertFetchMaxInterval)*time.Second,
			),
		)

		gw.CertificateManager = slaveCM
	}

	if gw.GetConfig().NewRelic.AppName != "" {
		gw.NewRelicApplication = gw.SetupNewRelic()
	}

	gw.readGraphqlPlaygroundTemplate()
}

func (gw *Gateway) buildDashboardConnStr(resource string) string {
	if gw.GetConfig().DBAppConfOptions.ConnectionString == "" && gw.GetConfig().DisableDashboardZeroConf {
		mainLog.Fatal("Connection string is empty, failing.")
	}

	if !gw.GetConfig().DisableDashboardZeroConf && gw.GetConfig().DBAppConfOptions.ConnectionString == "" {
		mainLog.Info("Waiting for zeroconf signal...")
		for gw.GetConfig().DBAppConfOptions.ConnectionString == "" {
			time.Sleep(1 * time.Second)
		}
	}

	return gw.GetConfig().DBAppConfOptions.ConnectionString + resource
}

func (gw *Gateway) syncAPISpecs() (int, error) {
	loader := APIDefinitionLoader{Gw: gw}
	gw.mcpAggregatorWrites.definitionsRead()

	var s []*APISpec
	if gw.GetConfig().UseDBAppConfigs {
		connStr := gw.buildDashboardConnStr("/system/apis")
		tmpSpecs, err := loader.FromDashboardService(connStr)
		if err != nil {
			log.Error("failed to load API specs: ", err)
			return 0, err
		}

		s = tmpSpecs

		mainLog.Debug("Downloading API Configurations from Dashboard Service")
	} else if gw.GetConfig().SlaveOptions.UseRPC {
		mainLog.Debug("Using RPC Configuration")

		dataLoader := &RPCStorageHandler{
			Gw:       gw,
			DoReload: gw.DoReload,
		}
		var err error
		s, err = loader.FromRPC(dataLoader, gw.GetConfig().SlaveOptions.RPCKey, gw)
		if err != nil {
			return 0, err
		}
	} else {
		gw.apiDefinitionsReadAt.Store(time.Now().UnixNano())
		s = loader.FromDir(gw.GetConfig().AppPath)
	}

	mainLog.Printf("Detected %v APIs", len(s))

	if gw.GetConfig().AuthOverride.ForceAuthProvider {
		for i := range s {
			s[i].AuthProvider = gw.GetConfig().AuthOverride.AuthProvider
		}
	}

	if gw.GetConfig().AuthOverride.ForceSessionProvider {
		for i := range s {
			s[i].SessionProvider = gw.GetConfig().AuthOverride.SessionProvider
		}
	}
	var filter []*APISpec
	for _, v := range s {
		if err := v.Validate(gw.GetConfig().OAS); err != nil {
			mainLog.WithError(err).WithField("spec", v.Name).WithField("api_id", v.APIID).Error("Skipping loading spec because it failed validation")
			continue
		}
		filter = append(filter, v)
	}

	gw.apisMu.Lock()
	gw.apiSpecs = filter
	apiLen := len(gw.apiSpecs)
	tlsConfigCache.Flush()
	gw.apisMu.Unlock()

	return apiLen, nil
}

func (gw *Gateway) syncPolicies() (count int, err error) {
	var pols []user.Policy

	mainLog.Info("Loading policies")

	switch gw.GetConfig().Policies.PolicySource {
	case config.PolicySourceService:
		if gw.GetConfig().Policies.PolicyConnectionString == "" {
			mainLog.Fatal("No connection string or node ID present. Failing.")
		}
		connStr := gw.GetConfig().Policies.PolicyConnectionString
		connStr = connStr + "/system/policies"

		mainLog.Info("Using Policies from Dashboard Service")

		pols, err = gw.LoadPoliciesFromDashboard(connStr, gw.GetConfig().NodeSecret)
	case config.PolicySourceRpc:
		mainLog.Debug("Using Policies from RPC")
		dataLoader := &RPCStorageHandler{
			Gw:       gw,
			DoReload: gw.DoReload,
		}
		pols, err = gw.LoadPoliciesFromRPC(dataLoader, gw.GetConfig().SlaveOptions.RPCKey)
	default:
		//if policy path defined we want to allow use of the REST API
		if gw.GetConfig().Policies.PolicyPath != "" {
			pols, err = LoadPoliciesFromDir(gw.GetConfig().Policies.PolicyPath)
		} else if gw.GetConfig().Policies.PolicyRecordName == "" {
			// old way of doing things before REST Api added
			// this is the only case now where we need a policy record name
			mainLog.Debug("No policy record name defined, skipping...")
			return 0, nil
		} else {
			pols, err = LoadPoliciesFromFile(gw.GetConfig().Policies.PolicyRecordName)
		}
	}
	mainLog.Infof("Policies found (%d total):", len(pols))
	for _, pol := range pols {
		mainLog.Debugf(" - %s", pol.ID)
	}

	if err != nil {
		return len(pols), err
	}

	gw.policies.Reload(pols...)

	return len(pols), nil
}

// stripSlashes removes any trailing slashes from the request's URL
// path.
func stripSlashes(next http.Handler) http.Handler {
	fn := func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if trim := strings.TrimRight(path, "/"); trim != path {
			r2 := *r
			r2.URL.Path = trim
			r = &r2
		}
		next.ServeHTTP(w, r)
	}
	return http.HandlerFunc(fn)
}

func (gw *Gateway) controlAPICheckClientCertificate(certLevel string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if gw.GetConfig().Security.ControlAPIUseMutualTLS {
			gwCerts := gw.CertificateManager.List(gw.GetConfig().Security.Certificates.ControlAPI, certs.CertificatePublic)
			if err := crypto.ValidateRequestCerts(r, gwCerts); err != nil {
				doJSONWrite(w, http.StatusForbidden, apiError(err.Error()))
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

// loadConfigInspectionEndpoints registers the /config and /env endpoints for troubleshooting.
// These endpoints are only enabled when EnableConfigInspection is true and Secret is set.
func (gw *Gateway) loadConfigInspectionEndpoints(muxer *mux.Router) {
	if !gw.GetConfig().EnableConfigInspection {
		return
	}
	if gw.GetConfig().Secret == "" {
		mainLog.Error("Cannot enable config inspection: secret not set")
		return
	}
	muxer.Handle("/config", gw.checkIsAPIOwner(http.HandlerFunc(gw.configHandler)))
	muxer.Handle("/env", gw.checkIsAPIOwner(http.HandlerFunc(gw.envHandler)))
	mainLog.Info("Config inspection endpoints enabled: /config, /env")
}

// loadControlAPIEndpoints loads the endpoints used for controlling the Gateway.
func (gw *Gateway) loadControlAPIEndpoints(muxer *mux.Router) {
	hostname := gw.GetConfig().HostName
	if gw.GetConfig().ControlAPIHostname != "" {
		hostname = gw.GetConfig().ControlAPIHostname
	}

	if muxer == nil {
		cp := gw.GetConfig().ControlAPIPort
		muxer = gw.DefaultProxyMux.router(cp, "", gw.GetConfig())
		if muxer == nil {
			if cp != 0 {
				log.Error("Can't find control API router")
			}
			return
		}
	}

	muxer.HandleFunc("/"+gw.GetConfig().HealthCheckEndpointName, gw.liveCheckHandler)
	muxer.HandleFunc("/"+gw.GetConfig().ReadinessCheckEndpointName, gw.readinessHandler)

	r := mux.NewRouter()
	muxer.PathPrefix("/tyk/").Handler(http.StripPrefix("/tyk",
		stripSlashes(gw.checkIsAPIOwner(gw.controlAPICheckClientCertificate("/gateway/client", InstrumentationMW(r)))),
	))

	if hostname != "" {
		muxer = muxer.Host(hostname).Subrouter()
		mainLog.Info("Control API hostname set: ", hostname)
	}

	if *cli.HTTPProfile || gw.GetConfig().HTTPProfile {
		muxer.HandleFunc("/debug/pprof/profile", pprofhttp.Profile)
		muxer.HandleFunc("/debug/pprof/{_:.*}", pprofhttp.Index)
	}

	gw.loadConfigInspectionEndpoints(muxer)

	r.MethodNotAllowedHandler = MethodNotAllowedHandler{}

	mainLog.Info("Initialising Tyk REST API Endpoints")

	// set up main API handlers
	r.HandleFunc("/reload/group", gw.groupResetHandler).Methods("GET")
	r.HandleFunc("/reload", gw.resetHandler(nil)).Methods("GET")

	if !gw.isRPCMode() {
		versionsHandler := NewVersionHandler(gw.getAPIDefinition)
		r.HandleFunc("/org/keys", gw.orgHandler).Methods("GET")
		r.HandleFunc("/org/keys/{keyName:[^/]*}", gw.orgHandler).Methods("POST", "PUT", "GET", "DELETE")
		r.HandleFunc("/keys/policy/{keyName}", gw.policyUpdateHandler).Methods("POST")
		r.HandleFunc("/keys/create", gw.createKeyHandler).Methods("POST")
		r.HandleFunc("/apis", gw.apiHandler).Methods(http.MethodGet)
		r.HandleFunc("/apis", gw.blockInDashboardMode(gw.apiHandler)).Methods(http.MethodPost)
		r.HandleFunc("/apis/oas", gw.apiOASGetHandler).Methods(http.MethodGet)
		r.HandleFunc("/apis/oas", gw.blockInDashboardMode(gw.validateOAS(gw.apiOASPostHandler))).Methods(http.MethodPost)
		r.HandleFunc("/apis/{apiID}", gw.apiHandler).Methods(http.MethodGet)
		r.HandleFunc("/apis/{apiID}", gw.blockInDashboardMode(gw.apiHandler)).Methods(http.MethodPost)
		r.HandleFunc("/apis/{apiID}", gw.blockInDashboardMode(gw.apiHandler)).Methods(http.MethodPut)
		r.HandleFunc("/apis/{apiID}", gw.apiHandler).Methods(http.MethodDelete)
		r.HandleFunc("/apis/{apiID}/versions", versionsHandler.ServeHTTP).Methods(http.MethodGet)
		r.HandleFunc("/apis/oas/export", gw.apiOASExportHandler).Methods("GET")
		r.HandleFunc("/apis/oas/import", gw.blockInDashboardMode(gw.validateOAS(gw.makeImportedOASTykAPI(gw.apiOASPostHandler)))).Methods(http.MethodPost)
		r.HandleFunc("/apis/oas/{apiID}", gw.apiOASGetHandler).Methods(http.MethodGet)
		r.HandleFunc("/apis/oas/{apiID}", gw.blockInDashboardMode(gw.validateOAS(gw.apiOASPutHandler))).Methods(http.MethodPut)
		r.HandleFunc("/apis/oas/{apiID}", gw.blockInDashboardMode(gw.validateOAS(gw.apiOASPatchHandler))).Methods(http.MethodPatch)
		r.HandleFunc("/apis/oas/{apiID}", gw.blockInDashboardMode(gw.apiHandler)).Methods(http.MethodDelete)
		r.HandleFunc("/apis/oas/{apiID}/versions", versionsHandler.ServeHTTP).Methods(http.MethodGet)
		r.HandleFunc("/apis/oas/{apiID}/export", gw.apiOASExportHandler).Methods("GET")

		// MCP Proxy routes
		r.HandleFunc("/mcps", gw.mcpListHandler).Methods(http.MethodGet)
		r.HandleFunc("/mcps", gw.validateMCP(gw.mcpCreateHandler)).Methods(http.MethodPost)
		r.HandleFunc("/mcps/{apiID}", gw.mcpGetHandler).Methods(http.MethodGet)
		r.HandleFunc("/mcps/{apiID}", gw.validateMCP(gw.mcpUpdateHandler)).Methods(http.MethodPut)
		r.HandleFunc("/mcps/{apiID}", gw.mcpDeleteHandler).Methods(http.MethodDelete)
		r.HandleFunc("/health", gw.healthCheckhandler).Methods("GET")
		r.HandleFunc("/policies", gw.polHandler).Methods("GET", "POST", "PUT", "DELETE")
		r.HandleFunc("/policies/{polID}", gw.polHandler).Methods("GET", "POST", "PUT", "DELETE")
		r.HandleFunc("/oauth/clients/create", gw.createOauthClient).Methods("POST")
		r.HandleFunc("/oauth/clients/{apiID}/{keyName:[^/]*}", gw.oAuthClientHandler).Methods("PUT")
		r.HandleFunc("/oauth/clients/{apiID}/{keyName:[^/]*}/rotate", gw.rotateOauthClientHandler).Methods("PUT")
		r.HandleFunc("/oauth/clients/apis/{appID}", gw.getApisForOauthApp).Queries("orgID", "{[0-9]*?}").Methods("GET")
		r.HandleFunc("/oauth/refresh/{keyName}", gw.invalidateOauthRefresh).Methods("DELETE")
		r.HandleFunc("/oauth/revoke", gw.RevokeTokenHandler).Methods("POST")
		r.HandleFunc("/oauth/revoke_all", gw.RevokeAllTokensHandler).Methods("POST")

	} else {
		mainLog.Info("Node is slaved, REST API minimised")
	}

	r.HandleFunc("/debug", gw.traceHandler).Methods("POST")
	r.HandleFunc("/plugins/test", gw.pluginTestHandler).Methods("POST")
	r.HandleFunc("/cache/jwks/{apiID}", gw.invalidateJWKSCacheForAPIID).Methods("DELETE")
	r.HandleFunc("/cache/jwks", gw.invalidateJWKSCacheForAllAPIs).Methods("DELETE")
	r.HandleFunc("/clientidps/jwks-cache", gw.invalidateAllClientIdPJWKSCaches).Methods("DELETE")
	r.HandleFunc("/clientidps/{orgID}/{idpID}/jwks-cache", gw.invalidateClientIdPJWKSCache).Methods("DELETE")
	r.HandleFunc("/cache/{apiID}", gw.invalidateCacheHandler).Methods("DELETE")
	r.HandleFunc("/keys", gw.keyHandler).Methods("POST", "PUT", "GET", "DELETE")
	r.HandleFunc("/keys/preview", gw.previewKeyHandler).Methods("POST")
	r.HandleFunc("/keys/{keyName:[^/]*}", gw.keyHandler).Methods("POST", "PUT", "GET", "DELETE")
	r.HandleFunc("/certs", gw.certHandler).Methods("POST", "GET")
	r.HandleFunc("/certs/{certID:[^/]*}", gw.certHandler).Methods("POST", "GET", "DELETE")
	r.HandleFunc("/oauth/clients/{apiID}", gw.oAuthClientHandler).Methods("GET", "DELETE")
	r.HandleFunc("/oauth/clients/{apiID}/{keyName:[^/]*}", gw.oAuthClientHandler).Methods("GET", "DELETE")
	r.HandleFunc("/oauth/clients/{apiID}/{keyName}/tokens", gw.oAuthClientTokensHandler).Methods("GET")
	r.HandleFunc("/oauth/tokens", gw.oAuthTokensHandler).Methods(http.MethodDelete)

	r.HandleFunc("/schema", gw.schemaHandler).Methods(http.MethodGet)

	mainLog.Debug("Loaded API Endpoints")
}

// checkIsAPIOwner will ensure that the accessor of the tyk API has the
// correct security credentials - this is a shared secret between the
// client and the owner and is set in the tyk.conf file. This should
// never be made public!
func (gw *Gateway) checkIsAPIOwner(next http.Handler) http.Handler {
	secret := gw.GetConfig().Secret
	// A secret that fails validateSecret must never authorise a request: an
	// empty one would match a missing header, and the published default is
	// known to anyone. Startup already refuses both; this is defence in depth
	// for paths that skip that check, such as tests and embedders.
	secretUsable := validateSecret(config.Config{Secret: secret}) == nil
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tykAuthKey := r.Header.Get(header.XTykAuthorization)
		if !secretUsable || subtle.ConstantTimeCompare([]byte(tykAuthKey), []byte(secret)) != 1 {
			// Error
			mainLog.Warning("Attempted administrative access with invalid or missing key!")

			doJSONWrite(w, http.StatusForbidden, apiError("Attempted administrative access with invalid or missing key!"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func generateOAuthPrefix(apiID string) string {
	return "oauth-data." + apiID + "."
}

// Create API-specific OAuth handlers and respective auth servers
func (gw *Gateway) addOAuthHandlers(spec *APISpec, muxer *mux.Router) *OAuthManager {

	apiAuthorizePath := "/tyk/oauth/authorize-client{_:/?}"
	clientAuthPath := "/oauth/authorize{_:/?}"
	clientAccessPath := "/oauth/token{_:/?}"
	revokeToken := "/oauth/revoke"
	revokeAllTokens := "/oauth/revoke_all"

	serverConfig := osin.NewServerConfig()

	gwConfig := gw.GetConfig()
	if gwConfig.OauthErrorStatusCode != 0 {
		serverConfig.ErrorStatusCode = gwConfig.OauthErrorStatusCode
	} else {
		serverConfig.ErrorStatusCode = http.StatusForbidden
	}

	serverConfig.AllowedAccessTypes = spec.Oauth2Meta.AllowedAccessTypes
	serverConfig.AllowedAuthorizeTypes = spec.Oauth2Meta.AllowedAuthorizeTypes
	serverConfig.RedirectUriSeparator = gwConfig.OauthRedirectUriSeparator

	prefix := generateOAuthPrefix(spec.APIID)
	storageManager := gw.getGlobalMDCBStorageHandler(prefix, false)
	storageManager.Connect()

	storageDriver := &storage.RedisCluster{KeyPrefix: prefix, HashKeys: false, ConnectionHandler: gw.StorageConnectionHandler}
	storageDriver.Connect()

	osinStorage := &RedisOsinStorageInterface{
		storageManager,
		gw.GlobalSessionManager,
		storageDriver,
		spec.OrgID,
		gw,
	}

	osinServer := gw.TykOsinNewServer(serverConfig, osinStorage)

	oauthManager := OAuthManager{spec, osinServer, gw}
	oauthHandlers := OAuthHandlers{oauthManager}

	wrapWithCORS := createCORSWrapper(spec)

	muxer.Handle(apiAuthorizePath, gw.checkIsAPIOwner(allowMethods(oauthHandlers.HandleGenerateAuthCodeData, "POST")))
	muxer.HandleFunc(clientAuthPath, wrapWithCORS(allowMethods(oauthHandlers.HandleAuthorizePassthrough, "GET", "POST")))
	muxer.HandleFunc(clientAccessPath, wrapWithCORS(addSecureAndCacheHeaders(allowMethods(oauthHandlers.HandleAccessRequest, "GET", "POST"))))
	muxer.HandleFunc(revokeToken, wrapWithCORS(oauthHandlers.HandleRevokeToken))
	muxer.HandleFunc(revokeAllTokens, wrapWithCORS(oauthHandlers.HandleRevokeAllTokens))
	return &oauthManager
}

func (gw *Gateway) addBatchEndpoint(spec *APISpec, subrouter *mux.Router) {
	mainLog.Debug("Batch requests enabled for API")
	batchHandler := BatchRequestHandler{API: spec, Gw: gw}
	subrouter.HandleFunc("/tyk/batch/", batchHandler.HandleBatchRequest)
}

func (gw *Gateway) loadCustomMiddleware(spec *APISpec) ([]string, apidef.MiddlewareDefinition, []apidef.MiddlewareDefinition, []apidef.MiddlewareDefinition, []apidef.MiddlewareDefinition, []apidef.MiddlewareDefinition, apidef.MiddlewareDriver) {
	mwPaths := []string{}
	var mwAuthCheckFunc apidef.MiddlewareDefinition
	mwPreFuncs := []apidef.MiddlewareDefinition{}
	mwPostFuncs := []apidef.MiddlewareDefinition{}
	mwPostKeyAuthFuncs := []apidef.MiddlewareDefinition{}
	mwResponseFuncs := []apidef.MiddlewareDefinition{}
	mwDriver := apidef.MiddlewareDriver("")

	// Set AuthCheck hook
	if !spec.CustomMiddleware.AuthCheck.Disabled && spec.CustomMiddleware.AuthCheck.Name != "" {
		mwAuthCheckFunc = spec.CustomMiddleware.AuthCheck
		if spec.CustomMiddleware.AuthCheck.Code == "" && spec.CustomMiddleware.AuthCheck.Path != "" {
			// Feed a JS file to Otto
			mwPaths = append(mwPaths, spec.CustomMiddleware.AuthCheck.Path)
		}
	}

	// Load from the configuration
	for _, mwObj := range spec.CustomMiddleware.Pre {
		if mwObj.Disabled {
			continue
		}

		if mwObj.Code == "" {
			mwPaths = append(mwPaths, mwObj.Path)
		}
		mwPreFuncs = append(mwPreFuncs, mwObj)
		mainLog.Debug("Loading custom PRE-PROCESSOR middleware: ", mwObj.Name)
	}
	for _, mwObj := range spec.CustomMiddleware.Post {
		if mwObj.Disabled {
			continue
		}

		if mwObj.Code == "" {
			mwPaths = append(mwPaths, mwObj.Path)
		}
		mwPostFuncs = append(mwPostFuncs, mwObj)
		mainLog.Debug("Loading custom POST-PROCESSOR middleware: ", mwObj.Name)
	}

	// Load from folders
	for _, folder := range [...]struct {
		name   string
		single *apidef.MiddlewareDefinition
		slice  *[]apidef.MiddlewareDefinition
	}{
		{name: "pre", slice: &mwPreFuncs},
		{name: "auth", single: &mwAuthCheckFunc},
		{name: "post_auth", slice: &mwPostKeyAuthFuncs},
		{name: "post", slice: &mwPostFuncs},
	} {
		globPath := filepath.Join(gw.GetConfig().MiddlewarePath, spec.APIID, folder.name, "*.js")
		paths, _ := filepath.Glob(globPath)
		for _, path := range paths {
			mainLog.Debug("Loading file middleware from ", path)

			mwDef := apidef.MiddlewareDefinition{
				Name: strings.Split(filepath.Base(path), ".")[0],
				Path: path,
			}
			mainLog.Debug("-- Middleware name ", mwDef.Name)
			mwDef.RequireSession = strings.HasSuffix(mwDef.Name, "_with_session")
			if mwDef.RequireSession {
				switch folder.name {
				case "post_auth", "post":
					mainLog.Debug("-- Middleware requires session")
				default:
					mainLog.Warning("Middleware requires session, but isn't post-auth: ", mwDef.Name)
				}
			}
			mwPaths = append(mwPaths, path)
			if folder.single != nil {
				*folder.single = mwDef
			} else {
				*folder.slice = append(*folder.slice, mwDef)
			}
		}
	}

	// Set middleware driver, defaults to OttoDriver
	if spec.CustomMiddleware.Driver != "" {
		mwDriver = spec.CustomMiddleware.Driver
	}

	// Load PostAuthCheck hooks
	for _, mwObj := range spec.CustomMiddleware.PostKeyAuth {
		if mwObj.Disabled {
			continue
		}

		if mwObj.Path != "" {
			// Otto files are specified here
			mwPaths = append(mwPaths, mwObj.Path)
		}
		mwPostKeyAuthFuncs = append(mwPostKeyAuthFuncs, mwObj)
	}

	// Load response hooks
	for _, mw := range spec.CustomMiddleware.Response {
		if mw.Disabled {
			continue
		}

		if mw.Path != "" {
			mwPaths = append(mwPaths, mw.Path)
		}
		mwResponseFuncs = append(mwResponseFuncs, mw)
	}

	return mwPaths, mwAuthCheckFunc, mwPreFuncs, mwPostFuncs, mwPostKeyAuthFuncs, mwResponseFuncs, mwDriver

}

// Create the response processor chain
func (gw *Gateway) createResponseMiddlewareChain(
	spec *APISpec,
	middlewares []apidef.MiddlewareDefinition,
	log *logrus.Entry,
) []TykResponseHandler {

	var (
		responseMWChain []TykResponseHandler
		baseHandler     = BaseTykResponseHandler{Spec: spec, Gw: gw, log: log}
	)
	decorate := makeDefaultDecorator(log)

	gw.responseMWAppendEnabled(&responseMWChain, decorate(&MCPListFilterResponseHandler{BaseTykResponseHandler: baseHandler}))
	gw.responseMWAppendEnabled(&responseMWChain, decorate(&ResponseTransformMiddleware{BaseTykResponseHandler: baseHandler}))
	headerInjector := decorate(&HeaderInjector{BaseTykResponseHandler: baseHandler})
	headerInjectorAdded := gw.responseMWAppendEnabled(&responseMWChain, headerInjector)

	for _, processorDetail := range spec.ResponseProcessors {
		// This if statement will be removed in 5.4 as header_injector response processor will be removed
		if processorDetail.Name == "header_injector" {
			if !headerInjectorAdded {
				responseMWChain = append(responseMWChain, headerInjector)
			}

			if err := headerInjector.Init(processorDetail.Options, spec); err != nil {
				log.Debug("Failed to init header injector processor: ", err)
			}

			continue
		}

		processor := gw.responseProcessorByName(processorDetail.Name, baseHandler)
		if processor == nil {
			log.Error("No such processor: ", processorDetail.Name)
			continue
		}

		processor = decorate(processor)

		if err := processor.Init(processorDetail.Options, spec); err != nil {
			log.Debug("Failed to init processor: ", err)
		}
		log.Debug("Loading Response processor: ", processorDetail.Name)

		responseMWChain = append(responseMWChain, processor)
	}

	for _, mw := range middlewares {
		var processor TykResponseHandler
		//is it goplugin or other middleware
		if strings.HasSuffix(mw.Path, ".so") {
			processor = gw.responseProcessorByName("goplugin_res_hook", baseHandler)
		} else if isJSDriver(spec.CustomMiddleware.Driver) {
			processor = gw.responseProcessorByName("custom_mw_js_res_hook", baseHandler)
		} else {
			processor = gw.responseProcessorByName("custom_mw_res_hook", baseHandler)
		}

		// TODO: perhaps error when plugin support is disabled?
		if processor == nil {
			log.Errorf("Couldn't find custom middleware processor: %#v", mw)
			continue
		}

		processor = decorate(processor)

		if err := processor.Init(mw, spec); err != nil {
			log.WithError(err).Debug("Failed to init processor")
		}
		responseMWChain = append(responseMWChain, processor)
	}

	// Add error override handler (before cache) - intercepts upstream 4xx/5xx
	gw.responseMWAppendEnabled(&responseMWChain,
		decorate(&ResponseErrorOverrideMiddleware{BaseTykResponseHandler: baseHandler}))

	keyPrefix := "cache-" + spec.APIID
	cacheStore := &storage.RedisCluster{KeyPrefix: keyPrefix, IsCache: true, ConnectionHandler: gw.StorageConnectionHandler}
	cacheStore.Connect()

	// Add cache writer as the final step of the response middleware chain
	processor := decorate(&ResponseCacheMiddleware{BaseTykResponseHandler: baseHandler, store: cacheStore})
	if err := processor.Init(nil, spec); err != nil {
		log.WithError(err).Debug("Failed to init processor")
	}

	return append(responseMWChain, processor)
}

func (gw *Gateway) isRPCMode() bool {
	return gw.GetConfig().AuthOverride.ForceAuthProvider &&
		gw.GetConfig().AuthOverride.AuthProvider.StorageEngine == RPCStorageEngine
}

func (gw *Gateway) rpcReloadLoop(rpcKey string) {
	for {
		if ok := gw.RPCListener.CheckForReload(rpcKey); !ok {
			return
		}
	}
}

// idpReloadLoop long-polls the dedicated CheckIdPReload RPC. It runs parallel to
// rpcReloadLoop so a client-IdP change refreshes ONLY the registry (one
// GetClientIdPs RPC) without a full API/policy resync. Exits on shutdown.
func (gw *Gateway) idpReloadLoop(rpcKey string) {
	for {
		if !gw.RPCListener.CheckForIdPReload(rpcKey) {
			return
		}
	}
}

// DoReloadWithError performs a full reload of APIs and policies, returning any
// sync error that prevented a successful reload. The reloadMu mutex is acquired
// for the duration of the reload, so each call is safe to make concurrently.
func (gw *Gateway) DoReloadWithError() error {
	gw.reloadMu.Lock()
	defer gw.reloadMu.Unlock()

	start := time.Now()

	// Always record the current config state (loaded API and policy counts)
	// even if the reload fails partway through. This ensures gauges report 0
	// rather than emitting no data when e.g. MDCB is unreachable.
	defer func() {
		gw.MetricInstruments.RecordConfigState(gw.ctx, gw.apisByIDLen(), gw.policies.PolicyCount())
	}()

	for _, resolve := range gw.kvResolvers {
		if err := resolve(); err != nil {
			mainLog.WithError(err).Error("Failed to re-resolve KV value on reload")
		}
	}

	// Initialize/reset the JSVM
	if gw.GetConfig().EnableJSVM {
		gw.GlobalEventsJSVM.DeInit()
		gw.GlobalEventsJSVM.Init(nil, log.NewEntry(), gw)
	}

	// Re-initialize global event handlers to ensure they persist across reloads
	gw.initGenericEventHandlers()

	// Load the API Policies
	if _, err := syncResourcesWithReload("policies", gw.GetConfig(), gw.syncPolicies); err != nil {
		mainLog.Error("Error during syncing policies")
		return err
	}

	// load the specs
	if count, err := syncResourcesWithReload("apis", gw.GetConfig(), gw.syncAPISpecs); err != nil {
		mainLog.Error("Error during syncing apis")
		return err
	} else {
		// skip re-loading only if dashboard service reported 0 APIs
		// and current registry had 0 APIs
		if count == 0 && gw.apisByIDLen() == 0 {
			mainLog.Warning("No API Definitions found, not reloading")
			// The Gateway configuration can still use certificates.
			gw.updateCertUsage(nil)
			gw.reportCertificatesToDashboard()
			gw.performedSuccessfulReload = true
			return nil
		}
	}

	gw.loadGlobalApps()

	// Refresh the client-IdP registry AFTER loadGlobalApps populates apisByID.
	// The segment-aware backstop indexes only bindings whose api_id is present
	// in apisByID — sequencing this before loadGlobalApps would drop every
	// binding and 401 registry-only APIs from boot. Every DoReload (startup,
	// reloadLoop drain, /tyk/reload, RPC NoticeGroupReload) refreshes the
	// registry as a side effect, giving operators IdP refresh "for free".
	if gw.idpRegistry != nil {
		if err := gw.idpRegistry.doRefresh(); err != nil {
			mainLog.WithError(err).Warn("IdP registry refresh failed during reload — keeping previous snapshot")
		}
	}

	gw.MetricInstruments.RecordReload(gw.ctx, time.Since(start))

	gw.reportCertificatesToDashboard()

	gw.performedSuccessfulReload = true
	mainLog.Info("API reload complete")
	return nil
}

// DoReload preserves the func() signature required by RPCStorageHandler,
// rpc.Connect, reloadLoop, gracefulShutdown, and all test callers.
// Changing DoReload to return an error would break the stored func() field
// in RPCStorageHandler and the emergencyModeLoadedFunc func() parameter in
// rpc.Connect without a much wider refactor.
func (gw *Gateway) DoReload() {
	if err := gw.DoReloadWithError(); err != nil {
		mainLog.Errorf("Reload failed: %v", err)
	}
}

// Backoff parameters for DoReloadWithRetry.
const (
	reloadRetryInitialInterval = 5 * time.Second
	reloadRetryMaxInterval     = 60 * time.Second
	reloadRetryMultiplier      = 2.0
)

// DoReloadWithRetry calls DoReloadWithError in an exponential-backoff retry
// loop (5s → 10s → 20s → 40s → 60s cap). It is used during startServer where
// a failed initial reload means the gateway has zero APIs and policies and must
// keep retrying until the upstream recovers.
//
// The loop is intentionally NOT used in reloadLoop (the runtime hot-reload
// path) because that goroutine must remain unblocked so that subsequent
// pub/sub-triggered reloads can be processed without delay.
func (gw *Gateway) DoReloadWithRetry(ctx context.Context) {
	var b backoff.BackOff
	if gw.reloadRetryBackoff != nil {
		b = gw.reloadRetryBackoff()
	} else {
		eb := backoff.NewExponentialBackOff()
		eb.InitialInterval = reloadRetryInitialInterval
		eb.MaxInterval = reloadRetryMaxInterval
		eb.MaxElapsedTime = 0 // never stop on elapsed time; only ctx or success stops it
		eb.Multiplier = reloadRetryMultiplier
		eb.Reset()
		b = eb
	}

	err := backoff.Retry(func() error {
		if err := gw.DoReloadWithError(); err != nil {
			mainLog.Errorf("Reload failed, will retry: %v", err)
			return err
		}
		return nil
	}, backoff.WithContext(b, ctx))

	if err != nil && ctx.Err() != nil {
		mainLog.Warning("Reload retry abandoned: gateway shutting down")
	}
}

func createCORSWrapper(spec *APISpec) func(handler http.HandlerFunc) http.HandlerFunc {
	var corsHandler func(http.Handler) http.Handler

	if spec.CORS.Enable {
		corsHandler = cors.New(cors.Options{
			AllowedOrigins:     spec.CORS.AllowedOrigins,
			AllowedMethods:     spec.CORS.AllowedMethods,
			AllowedHeaders:     spec.CORS.AllowedHeaders,
			ExposedHeaders:     spec.CORS.ExposedHeaders,
			AllowCredentials:   spec.CORS.AllowCredentials,
			MaxAge:             spec.CORS.MaxAge,
			OptionsPassthrough: spec.CORS.OptionsPassthrough,
			Debug:              spec.CORS.Debug,
		}).Handler
	}

	return func(handler http.HandlerFunc) http.HandlerFunc {
		if corsHandler == nil {
			return handler
		}

		return func(w http.ResponseWriter, r *http.Request) {
			corsHandler(handler).ServeHTTP(w, r)
		}
	}
}

func syncResourcesWithReload(resource string, conf config.Config, syncFunc func() (int, error)) (int, error) {
	var (
		err   error
		count int
	)

	if resource != "apis" && resource != "policies" {
		return 0, ErrSyncResourceNotKnown
	}

	for i := 1; i <= conf.ResourceSync.RetryAttempts+1; i++ {
		count, err = syncFunc()
		if err == nil {
			return count, nil
		}

		mainLog.Errorf("Error during syncing %s: %s, attempt count %d", resource, err.Error(), i)

		// Check if this is the last attempt
		if i == conf.ResourceSync.RetryAttempts+1 {
			// For RPC-based resources, trigger emergency mode if all retries failed
			if conf.SlaveOptions.UseRPC {
				mainLog.Warningf("All %s sync attempts failed, triggering emergency mode", resource)
				rpc.EnableEmergencyMode(true)

				// Try one more time with emergency mode enabled
				count, err = syncFunc()
				if err == nil {
					mainLog.Infof("Successfully loaded %s from backup after enabling emergency mode", resource)
					return count, nil
				}
			}
			break
		}

		time.Sleep(time.Duration(conf.ResourceSync.Interval) * time.Second)
	}

	return 0, fmt.Errorf("syncing %s failed %w", resource, err)
}

// shouldReload returns true if we should perform any reload. Reloads happens if
// we have reload callback queued.
func (gw *Gateway) shouldReload() ([]func(), bool) {
	gw.requeueLock.Lock()
	defer gw.requeueLock.Unlock()
	if len(gw.requeue) == 0 {
		return nil, false
	}
	n := gw.requeue
	gw.requeue = []func(){}
	return n, true
}

func (gw *Gateway) reloadLoop(tick <-chan time.Time, complete ...func()) {
	for {
		select {
		case <-gw.ctx.Done():
			return
		// We don't check for reload right away as the gateway peroms this on the
		// startup sequence. We expect to start checking on the first tick after the
		// gateway is up and running.
		case <-tick:
			cb, ok := gw.shouldReload()
			if !ok {
				continue
			}
			start := time.Now()
			mainLog.Info("reload: initiating")
			gw.DoReload()
			mainLog.Info("reload: complete")
			mainLog.Info("Initiating coprocess reload")
			DoCoprocessReload()
			mainLog.Info("coprocess reload complete")
			for _, c := range cb {
				// most of the callbacks are nil, we don't want to execute nil functions to
				// avoid panics.
				if c != nil {
					c()
				}
			}
			if len(complete) != 0 {
				complete[0]()
			}

			mainLog.Infof("reload: cycle completed in %v", time.Since(start))
		}
	}
}

func (gw *Gateway) reloadQueueLoop(cb ...func()) {
	for {
		select {
		case <-gw.ctx.Done():
			return
		case fn := <-gw.reloadQueue:
			gw.requeueLock.Lock()
			gw.requeue = append(gw.requeue, fn)
			gw.requeueLock.Unlock()
			mainLog.Info("Reload queued")
			if len(cb) != 0 {
				cb[0]()
			}
		}
	}
}

// reloadURLStructure will queue an API reload. The reload will
// eventually create a new muxer, reload all the app configs for an
// instance and then replace the DefaultServeMux with the new one. This
// enables a reconfiguration to take place without stopping any requests
// from being handled.
//
// done will be called when the reload is finished. Note that if a
// reload is already queued, another won't be queued, but done will
// still be called when said queued reload is finished.
func (gw *Gateway) reloadURLStructure(done func()) {
	gw.reloadQueue <- done
}

// extractLogLevel returns the configured level. An invalid value comes back as raw with ok false and level info.
func extractLogLevel(cfg *config.Config) (level logrus.Level, raw tyklog.Level, ok bool) {
	raw = tyklog.CoalesceEnvOr(cfg.LogLevel, tyklog.EnvTykLoglevel, tyklog.EnvTykGwLoglevel)
	if raw == "" {
		return logrus.InfoLevel, raw, true
	}

	if level, ok = raw.LogrusLevel(); !ok {
		return logrus.InfoLevel, raw, false
	}

	return level, raw, true
}

// resolveLogFormat picks the log format to use.
// Precedence: TYK_LOGFORMAT > TYK_GW_LOGFORMAT > config.LogFormat.
// An environment variable may hold a format name or a JSON array of sinks; an unknown name is skipped.
func resolveLogFormat(cfg *config.Config) (config.LogFormat, error) {
	for _, envName := range []string{tyklog.EnvTykLogformat, tyklog.EnvTykGwLogformat} {
		raw := os.Getenv(envName)
		if raw == "" {
			continue
		}

		envFormat, err := config.ParseLogFormatEnv(raw)
		if err != nil {
			return config.LogFormat{}, fmt.Errorf("%s: %w", envName, err)
		}

		if format, ok := envFormat.Format(); !envFormat.Defined() || (ok && !format.Valid()) {
			continue
		}

		if cfg.LogFormat.Defined() {
			log.Warnf("%s environment variable is set. Ignoring 'log_format' configuration in tyk.conf.", envName)
		}

		return envFormat, nil
	}

	return cfg.LogFormat, nil
}

// buildSinks returns the configured sinks, or a single stderr sink in the configured format.
// The returned format is empty when sinks are configured.
func buildSinks(cfg *config.Config) ([]*tyklog.Sink, tyklog.Format, error) {
	logFormat, err := resolveLogFormat(cfg)
	if err != nil {
		return nil, "", err
	}

	if sinkConfigs, ok := logFormat.Sinks(); ok {
		log.Debugf("Building logger from provided sinks=%#v", sinkConfigs)
		sinks, err := tyklog.NewSinksFromConfig(sinkConfigs)
		return sinks, "", err
	}

	format, _ := logFormat.Format()
	if !format.Valid() {
		format = tyklog.FormatText
	}

	log.Debugf("Building logger format=%q", format)
	return []*tyklog.Sink{newStderrSink(format)}, format, nil
}

func newStderrSink(format tyklog.Format) *tyklog.Sink {
	return tyklog.NewSink(os.Stderr, tyklog.NewFormatter(format), tyklog.AcceptorAllowAll)
}

// warnUncoveredLevels reports generated levels that no sink accepts. The warning goes through
// the logger, and straight to stderr when no sink would show it.
func warnUncoveredLevels(level logrus.Level, sinks []*tyklog.Sink) {
	acceptors := make([]tyklog.Acceptor, 0, len(sinks))
	for _, sink := range sinks {
		acceptors = append(acceptors, sink)
	}

	uncovered := tyklog.UncoveredLevels(level, acceptors...)
	if len(uncovered) == 0 {
		return
	}

	names := lo.Map(uncovered, func(l logrus.Level, _ int) string { return l.String() })
	msg := fmt.Sprintf("No log sink accepts %s entries; they will be discarded", strings.Join(names, ", "))
	mainLog.Warn(msg)

	warnEntry := &logrus.Entry{Level: logrus.WarnLevel}
	if lo.SomeBy(acceptors, func(a tyklog.Acceptor) bool { return a.Accept(warnEntry) }) {
		return
	}

	newStderrSink(tyklog.FormatText).Sink(&logrus.Entry{
		Level:   logrus.WarnLevel,
		Message: msg,
		Time:    time.Now(),
		Data:    logrus.Fields{"prefix": "main"},
	})
}

// logSettings is what the logger needs from the configuration, resolved before it is set up.
type logSettings struct {
	level   logrus.Level
	sinks   []*tyklog.Sink
	hooks   []logrus.Hook
	format  tyklog.Format
	discard bool
}

// initLogger sets up l from the loaded configuration, before initSystem, so entries go out
// in the configured format from then on. A level or sinks it cannot use are fatal through l.
func (gw *Gateway) initLogger(l *tyklog.Logger) {
	gw.logFormat = initLoggerFrom(l, gw.GetConfig(), gw.isRunningTests() && os.Getenv(tyklog.EnvTykLoglevel) == "")
}

// initEnvLogger sets up l from the environment only, for CLI subcommands and for a start-up
// that fails before any configuration is loaded.
func initEnvLogger(l *tyklog.Logger) {
	initLoggerFrom(l, config.Config{}, false)
}

// initLoggerFrom returns the single format it resolved, empty when log_format lists sinks.
func initLoggerFrom(l *tyklog.Logger, gwConfig config.Config, discard bool) tyklog.Format {
	level, rawLevel, levelOK := extractLogLevel(&gwConfig)
	sinks, format, sinksErr := buildSinks(&gwConfig)
	if sinksErr != nil {
		sinks, format = []*tyklog.Sink{newStderrSink(tyklog.FormatText)}, tyklog.FormatText
	}

	settings := logSettings{level: level, sinks: sinks, hooks: logHooks(&gwConfig), format: format, discard: discard}
	l.Setup(func(builder *tyklog.Builder) {
		setupLogger(builder, settings)
	})

	if !levelOK {
		l.WithField("prefix", "main").Fatalf("Invalid log level %q specified in config, must be error, warn, debug or info. ", rawLevel)
	}
	if sinksErr != nil {
		l.Fatalf("Failed to build log sinks: %v", sinksErr)
	}

	return format
}

func setupLogger(builder *tyklog.Builder, settings logSettings) {
	builder.RedirectStdlib(logrus.WarnLevel)
	builder.WithPropagate()

	level := settings.level
	discardOutput := settings.discard

	if discardOutput {
		// `go test` without TYK_LOGLEVEL set defaults to no log
		// output
		level = logrus.ErrorLevel
		builder.WithDiscardOutput()
		gorpc.SetErrorLogger(func(string, ...any) {})
	} else if *cli.DebugMode {
		level = logrus.DebugLevel
		mainLog.Debug("Enabling debug-level output")
	}

	builder.WithLevel(level)
	builder.SetLogformat(settings.format)
	for _, sink := range settings.sinks {
		builder.AddSinker(sink)
	}
	for _, hook := range settings.hooks {
		builder.AddHook(hook)
	}

	if !discardOutput {
		warnUncoveredLevels(level, settings.sinks)
	}
}

// attachConnectfulLogHooks adds the hooks that send to a remote receiver. Syslog and Logstash connect
// in the background and queue their entries. Graylog and Redis can still wait when built or when
// written to, so this runs in initSystem after the first start-up lines are written, as in 5.16.3:
// a kill during the wait then still leaves them in the log.
func (gw *Gateway) attachConnectfulLogHooks(l *tyklog.Logger) {
	gw.attachSyslogSink(l)
	for _, hook := range gw.connectfulLogHooks(l) {
		l.AttachHook(hook)
	}
}

func (gw *Gateway) attachSyslogSink(l *tyklog.Logger) {
	gwConfig := gw.GetConfig()
	if !gwConfig.UseSyslog {
		return
	}

	mainLog.Debug("Enabling Syslog support")
	sink, err := tyklog.NewSyslogSinkWithOptions(gwConfig.SyslogTransport, gwConfig.SyslogNetworkAddr,
		tyklog.NewFormatter(gw.logFormat), tyklog.SyslogSinkOptions{
			OnSendError: logSendError(l, "syslog"),
			OnDrop:      warnDroppedLogLines(l, "syslog"),
		})
	if err != nil {
		l.Errorf("Error making connection for syslog: %v", err)
	} else {
		l.AttachSinker(sink)
	}
	mainLog.Debug("Syslog hook active")
}

// outputReport returns the entry for a report about a background log output. Every other output
// gets the report; the output it is about does not, or a report about a receiver that is down would
// be dropped and cause the next report.
func outputReport(l *tyklog.Logger, destination string) *logrus.Entry {
	return l.WithContext(loghook.SkipDestination(context.Background(), destination)).WithField("prefix", "main")
}

// logSendError returns what a background log output calls when a line could not be sent.
// The output calls it at most once per report interval.
func logSendError(l *tyklog.Logger, destination string) func(error) {
	return func(err error) {
		var dialErr *loghook.DialError
		if errors.As(err, &dialErr) {
			outputReport(l, destination).Errorf("Error making connection for %s: %v", destination, err)
			return
		}
		outputReport(l, destination).Errorf("Error sending to %s: %v", destination, err)
	}
}

// warnDroppedLogLines returns what a background log output calls after it dropped entries.
// The output calls it at most once per report interval, with the total since the Gateway started.
func warnDroppedLogLines(l *tyklog.Logger, destination string) func(uint64) {
	return func(total uint64) {
		outputReport(l, destination).Warnf(
			"dropped log lines: the %s receiver is not keeping up or cannot be reached, "+
				"at least %d lines were not sent since start-up", destination, total)
	}
}

// logHooks returns the hooks that open no connection when built, so Setup replays the held entries through them.
func logHooks(gwConfig *config.Config) []logrus.Hook {
	var hooks []logrus.Hook

	if gwConfig.UseSentry {
		mainLog.Debug("Enabling Sentry support")

		logLevel := []logrus.Level{}

		if gwConfig.SentryLogLevel == "" {
			logLevel = []logrus.Level{
				logrus.PanicLevel,
				logrus.FatalLevel,
				logrus.ErrorLevel,
			}
		} else if gwConfig.SentryLogLevel == "panic" {
			logLevel = []logrus.Level{
				logrus.PanicLevel,
				logrus.FatalLevel,
			}
		}

		hook, err := logrussentry.NewSentryHook(gwConfig.SentryCode, logLevel)

		if err == nil {
			hook.Timeout = 0
			hooks = append(hooks, hook)
		}
		mainLog.Debug("Sentry hook active")
	}

	return hooks
}

func (gw *Gateway) connectfulLogHooks(l *tyklog.Logger) []logrus.Hook {
	gwConfig := gw.GetConfig()
	var hooks []logrus.Hook

	if gwConfig.UseGraylog {
		mainLog.Debug("Enabling Graylog support")
		hook := grayloghook.NewGraylogHook(gwConfig.GraylogNetworkAddr,
			map[string]interface{}{"tyk-module": "gateway"})

		hooks = append(hooks, hook)

		mainLog.Debug("Graylog hook active")
	}

	if gwConfig.UseLogstash {
		mainLog.Debug("Enabling Logstash support")
		mainLog.Debugf("Connecting to Logstash with %s", gwConfig.LogstashTransport)

		switch gwConfig.LogstashTransport {
		case "tcp", "tcp4", "tcp6", "udp", "udp4", "udp6":
			formatter := logstashhook.DefaultFormatter(logrus.Fields{
				"type": appName,
			})
			dial := func(ctx context.Context) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, gwConfig.LogstashTransport, gwConfig.LogstashNetworkAddr)
			}
			hooks = append(hooks, loghook.New("logstash", formatter.Format, loghook.NewConnSender(dial),
				loghook.WithErrorHandler(logSendError(l, "logstash")),
				loghook.WithDropHandler(warnDroppedLogLines(l, "logstash"))))
			mainLog.Debug("Logstash hook active")
		default:
			// such a transport could never connect, so the hook would only retry and report forever
			l.Errorf("Error making connection for logstash: unsupported logstash transport %q", gwConfig.LogstashTransport)
		}
	}

	if gwConfig.UseRedisLog {
		hooks = append(hooks, gw.newRedisHook())
		mainLog.Debug("Redis log hook active")
	}

	return hooks
}

func (gw *Gateway) initSystem() error {
	globalMu.Lock()
	defer globalMu.Unlock()
	defer log.Flush()

	gwConfig := gw.GetConfig()
	if err := gwConfig.HttpServerOptions.ValidateTrustedProxyCIDRs(); err != nil {
		return fmt.Errorf("invalid http_server_options.trusted_proxy_cidrs: %w", err)
	}

	if *cli.Conf != "" {
		mainLog.Debugf("Using %s for configuration", *cli.Conf)
		confPaths = []string{*cli.Conf}
	} else {
		mainLog.Debug("No configuration file defined, will try to use default (tyk.conf)")
	}

	mainLog.Infof("Tyk API Gateway %s", VERSION)

	if !gw.isRunningTests() {
		gwConfig := config.Config{}

		reg, err := config.LoadAndInitKVRegistry(
			gw.ctx,
			confPaths,
			&gwConfig,
			enterpriseKVFactories,
		)
		if err != nil {
			return err
		}

		mainLog.Debug("Replacing bootstrap KV registry")
		gw.closeKVRegistry(gw.ctx)

		gw.kvRegistry = reg
		gw.kvResolver = resolver.NewResolver(gw.kvRegistry)

		// Compile error override regex patterns and build indexed lookup
		// Compilation failures are logged as warnings and those rules are skipped
		compiled := CompileErrorOverrides(gwConfig.ErrorOverrides)
		if compiled != nil {
			gw.SetCompiledErrorOverrides(compiled)
		}

		gw.SetConfig(gwConfig)
		if err := gw.afterConfSetup(); err != nil {
			log.WithError(err).Fatal("Could not complete configuration setup.")
		}

		// Checked after afterConfSetup so env:// and other KV references are resolved.
		if err := validateSecret(gw.GetConfig()); err != nil {
			return err
		}
	}

	overrideTykErrors(gw)

	gwConfig = gw.GetConfig()
	if gwConfig.Storage.Type != "redis" {
		mainLog.Fatal("Redis connection details not set, please ensure that the storage type is set to Redis and that the connection parameters are correct.")
	}

	go gw.StorageConnectionHandler.Connect(gw.ctx, func() {
		gw.reloadURLStructure(func() {})
	}, &gwConfig)

	timeout, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	connected := gw.StorageConnectionHandler.WaitConnect(timeout)
	if !connected {
		mainLog.Error("storage: timeout connecting")
	} else {
		mainLog.Info("storage: connected to " + gwConfig.Storage.Type)
	}

	// suply rpc client globals to join it main loging and instrumentation sub systems
	rpc.Instrument = instrument

	gw.setupGlobals()

	gwConfig = gw.GetConfig()
	if *cli.Port != "" {
		portNum, err := strconv.Atoi(*cli.Port)
		if err != nil {
			mainLog.Error("Port specified in flags must be a number: ", err)
		} else {
			gwConfig.ListenPort = portNum
			gw.SetConfig(gwConfig)
		}
	}

	gw.attachConnectfulLogHooks(log)

	mainLog.Info("PIDFile location set to: ", gwConfig.PIDFileLocation)

	if err := writePIDFile(gw.GetConfig().PIDFileLocation); err != nil {
		mainLog.Warn("Failed to write PIDFile: ", err)
	}

	if gw.GetConfig().UseDBAppConfigs && gw.GetConfig().Policies.PolicySource != config.DefaultDashPolicySource {
		gwConfig.Policies.PolicySource = config.DefaultDashPolicySource
		gwConfig.Policies.PolicyConnectionString = gwConfig.DBAppConfOptions.ConnectionString
		if gw.GetConfig().Policies.PolicyRecordName == "" {
			gwConfig.Policies.PolicyRecordName = config.DefaultDashPolicyRecordName
		}
	}

	if tMin, tMax, err := resolveTLSVersions(gwConfig.ProxySSLMinVersion, gwConfig.ProxySSLMaxVersion); err != nil {
		return fmt.Errorf("failed to resolve `proxy_ssl_min_version` and `proxy_ssl_max_version`: %w", err)
	} else {
		log.
			WithField("proxy_ssl_min_version", tls.VersionName(tMin)).
			WithField("proxy_ssl_max_version", tls.VersionName(tMax)).
			Info("Proxy TLS protocol range resolved and applied")

		gwConfig.ProxySSLMinVersion = tMin
		gwConfig.ProxySSLMaxVersion = tMax
	}

	if tMin, tMax, err := resolveTLSVersions(gwConfig.HttpServerOptions.MinVersion, gwConfig.HttpServerOptions.MaxVersion); err != nil {
		return fmt.Errorf("failed to resolve `http_server_options.min_version` and `http_server_options.max_version`: %w", err)
	} else {
		log.
			WithField("http_server_options.min_version", tls.VersionName(tMin)).
			WithField("http_server_options.max_version", tls.VersionName(tMax)).
			Info("HttpServerOptions TLS protocol range resolved and applied")

		gwConfig.HttpServerOptions.MinVersion = tMin
		gwConfig.HttpServerOptions.MaxVersion = tMax
	}

	if gwConfig.UseDBAppConfigs && gwConfig.Policies.PolicySource != config.DefaultDashPolicySource {
		gwConfig.Policies.PolicySource = config.DefaultDashPolicySource
		gwConfig.Policies.PolicyConnectionString = gwConfig.DBAppConfOptions.ConnectionString
		if gwConfig.Policies.PolicyRecordName == "" {
			gwConfig.Policies.PolicyRecordName = config.DefaultDashPolicyRecordName
		}
	}

	if gwConfig.LivenessCheck.CheckDuration == 0 {
		gwConfig.LivenessCheck.CheckDuration = 10 * time.Second
	}

	gw.SetConfig(gwConfig)
	config.Global = gw.GetConfig
	gw.getHostDetails()
	gw.setupInstrumentation()

	// cleanIdleMemConnProviders checks memconn.Provider (a part of internal API handling)
	// instances periodically and deletes idle items, closes net.Listener instances to
	// free resources.
	go cleanIdleMemConnProviders(gw.ctx)

	gw.limitHeaderFactory = rate.NewSenderFactory(gwConfig.RateLimitResponseHeaders)
	gw.jwkCache = buildJWKSCache(gwConfig)

	gw.initMembers(gwConfig)

	return nil
}

func (gw *Gateway) initMembers(cfg config.Config) {
	gw.validator = validator.New(
		validator.WithAllowUnsafePolicyIds(cfg.AllowUnsafePolicyIds),
		validator.WithAllowUnsafeApiIds(cfg.AllowUnsafeApiIds),
	)
}

// SignatureVerifier returns a verifier to use for validating signatures.
// It is configured with the PublicKeyPath value in gateway config.
func (gw *Gateway) SignatureVerifier() (goverify.Verifier, error) {
	gwConfig := gw.GetConfig()
	if gwConfig.PublicKeyPath == "" {
		return nil, nil
	}

	cached := gw.signatureVerifier.Load()
	if cached != nil {
		return *cached, nil
	}

	log.Warnf("Creating new NotificationVerifier with pubkey: %q", gwConfig.PublicKeyPath)

	verifier, err := goverify.LoadPublicKeyFromFile(gwConfig.PublicKeyPath)
	if err != nil {
		mainLog.WithError(err).Errorf("Failed loading public key from path: %s", err)
		return nil, err
	}

	gw.signatureVerifier.Store(&verifier)
	return verifier, nil
}

func getPID() string {
	return strconv.Itoa(os.Getpid())
}

func writePIDFile(file string) error {
	if err := os.MkdirAll(filepath.Dir(file), 0755); err != nil {
		return err
	}
	pid := getPID()
	return ioutil.WriteFile(file, []byte(pid), 0600)
}

// errNoSecret stops startup when no Gateway secret is configured. The secret is
// the only credential for the Control API, so without one it cannot be secured.
var errNoSecret = errors.New("the Gateway secret is empty: set TYK_GW_SECRET (or \"secret\" in tyk.conf, " +
	"and check that any env:// or other reference it uses resolves) to a strong value, and the same value in the " +
	"Dashboard's tyk_api_config.secret if a Dashboard manages this Gateway. " +
	"The Gateway will not start without it, because the Control API (/tyk/*) cannot authenticate callers")

// errPublishedDefaultSecret stops startup when the Gateway secret is the one published in example
// configurations, which gives anyone who can reach the Control API full access.
var errPublishedDefaultSecret = errors.New("the Gateway secret is the published default value: set TYK_GW_SECRET " +
	"(or \"secret\" in tyk.conf) to your own strong value, and the same value in the Dashboard's " +
	"tyk_api_config.secret if a Dashboard manages this Gateway. The Gateway will not start with the published " +
	"default, because anyone can use it to call the Control API (/tyk/*). Changing the secret also affects data " +
	"encrypted with it: if security.private_certificate_encoding_secret is not set, first set it to the old value on " +
	"the Gateway (and on the Dashboard, if its tyk_api_config.secret was the old value), or stored certificates can " +
	"no longer be read. MCP OAuth broker grants and Data Plane RPC backups made with the old secret are not kept")

// validateSecret returns errNoSecret when the resolved Gateway secret is empty or only
// whitespace, which anyone could guess, and errPublishedDefaultSecret when it is the published default.
func validateSecret(conf config.Config) error {
	if strings.TrimSpace(conf.Secret) == "" {
		return errNoSecret
	}
	if conf.Secret == config.PublishedDefaultSecret {
		return errPublishedDefaultSecret
	}
	return nil
}

// afterConfSetup takes care of non-sensical config values (such as zero
// timeouts) and sets up a few globals that depend on the config.
func (gw *Gateway) afterConfSetup() error {
	conf := gw.GetConfig()

	if conf.SlaveOptions.UseRPC {
		if conf.SlaveOptions.GroupID == "" {
			conf.SlaveOptions.GroupID = "ungrouped"
		}

		if conf.SlaveOptions.CallTimeout == 0 {
			conf.SlaveOptions.CallTimeout = 30
		}

		if conf.SlaveOptions.PingTimeout == 0 {
			conf.SlaveOptions.PingTimeout = 60
		}

		if conf.SlaveOptions.KeySpaceSyncInterval == 0 {
			conf.SlaveOptions.KeySpaceSyncInterval = 10
		}

		if conf.SlaveOptions.RPCCertCacheExpiration == 0 {
			// defaults to 1 hr
			conf.SlaveOptions.RPCCertCacheExpiration = 3600
		}

		if conf.SlaveOptions.RPCGlobalCacheExpiration == 0 {
			conf.SlaveOptions.RPCGlobalCacheExpiration = 30
		}

		if conf.SlaveOptions.RPCCertFetchMaxElapsedTime <= 0 {
			conf.SlaveOptions.RPCCertFetchMaxElapsedTime = float32(certs.DefaultRPCCertFetchMaxElapsedTime.Seconds())
		}

		if conf.SlaveOptions.RPCCertFetchInitialInterval <= 0 {
			conf.SlaveOptions.RPCCertFetchInitialInterval = float32(certs.DefaultRPCCertFetchInitialInterval.Seconds())
		}

		if conf.SlaveOptions.RPCCertFetchMaxInterval <= 0 {
			conf.SlaveOptions.RPCCertFetchMaxInterval = float32(certs.DefaultRPCCertFetchMaxInterval.Seconds())
		}

		// Default RPCCertFetchRetryEnabled if not explicitly set
		if conf.SlaveOptions.RPCCertFetchRetryEnabled == nil {
			enabled := certs.DefaultRPCCertFetchRetryEnabled
			conf.SlaveOptions.RPCCertFetchRetryEnabled = &enabled
		}

		// Default RPCCertFetchMaxRetries if not explicitly set (0 = unlimited, negative values default to constant)
		if conf.SlaveOptions.RPCCertFetchMaxRetries == nil {
			maxRetries := certs.DefaultRPCCertFetchMaxRetries
			conf.SlaveOptions.RPCCertFetchMaxRetries = &maxRetries
		} else if *conf.SlaveOptions.RPCCertFetchMaxRetries < 0 {
			maxRetries := certs.DefaultRPCCertFetchMaxRetries
			conf.SlaveOptions.RPCCertFetchMaxRetries = &maxRetries
		}
	}

	if conf.AnalyticsConfig.PurgeInterval == 0 {
		// as default 10 seconds
		conf.AnalyticsConfig.PurgeInterval = 10
	}

	rpc.GlobalRPCPingTimeout = time.Second * time.Duration(conf.SlaveOptions.PingTimeout)
	rpc.GlobalRPCCallTimeout = time.Second * time.Duration(conf.SlaveOptions.CallTimeout)
	gw.initGenericEventHandlers()
	configureAutoMaxProcs(conf.DisableAutoMaxProcs)

	maxEntries := conf.RegexpCacheMaxEntries
	if maxEntries < 0 {
		mainLog.Warnf("regex cache: RegexpCacheMaxEntries=%d is invalid; "+
			"use disable_regexp_cache_bound=true to opt out of size eviction. Treating as default.", maxEntries)
		maxEntries = 0
	}
	if conf.DisableRegexpCacheBound {
		mainLog.Warnf("regex cache: size eviction disabled. Risk: user-driven pattern cardinality can OOM the gateway.")
	}
	cacheOpts := cache.LRUOptions{
		TTL:        time.Second * time.Duration(conf.RegexpCacheExpire),
		MaxEntries: maxEntries,
		Unbounded:  conf.DisableRegexpCacheBound,
		Enabled:    !conf.DisableRegexpCache,
		Log:        mainLog.Warnf,
	}
	regexp.Configure(cacheOpts)
	httputil.ConfigurePathRegexpCache(maxEntries, conf.DisableRegexpCacheBound, mainLog.Warnf)

	if conf.AllowUnsafeApiIds {
		mainLog.Warn("allow_unsafe_api_ids is enabled: API IDs with non-standard characters will be accepted. " +
			"This can cause unpredictable behavior and is not recommended.")
	}

	if conf.AllowUnsafeBodyTransformTemplatePaths {
		mainLog.Warn("allow_unsafe_body_transform_template_paths is enabled: body transform template paths are not confined to template_path. " +
			"Risk: API definitions can read arbitrary files from the gateway filesystem.")
	}

	if conf.AllowUnsafeWebSocketOrigin {
		mainLog.Warn("allow_unsafe_websocket_origin is enabled: WebSocket handshakes for GraphQL and Streams APIs are accepted from any origin. " +
			"Risk: any website can open a WebSocket to these APIs through a visitor's browser and read the responses.")
	}

	if conf.HealthCheckEndpointName == "" {
		conf.HealthCheckEndpointName = "hello"
	}

	if conf.ReadinessCheckEndpointName == "" {
		conf.ReadinessCheckEndpointName = "ready"
	}

	var err error

	conf.Secret, err = gw.kvStore(conf.Secret)
	if err != nil {
		return fmt.Errorf("could not retrieve the secret key: %w", err)
	}

	conf.NodeSecret, err = gw.kvStore(conf.NodeSecret)
	if err != nil {
		return fmt.Errorf("could not retrieve the node secret key: %w", err)
	}

	conf.Storage.Password, err = gw.kvStore(conf.Storage.Password)
	if err != nil {
		return fmt.Errorf("could not retrieve redis password: %w", err)
	}

	conf.CacheStorage.Password, err = gw.kvStore(conf.CacheStorage.Password)
	if err != nil {
		return fmt.Errorf("could not retrieve cache storage password: %w", err)
	}

	conf.Security.PrivateCertificateEncodingSecret, err = gw.kvStore(conf.Security.PrivateCertificateEncodingSecret)
	if err != nil {
		return fmt.Errorf("could not retrieve the private certificate encoding secret: %w", err)
	}

	if conf.UseDBAppConfigs {
		conf.DBAppConfOptions.ConnectionString, err = gw.kvStore(conf.DBAppConfOptions.ConnectionString)
		if err != nil {
			return fmt.Errorf("could not fetch dashboard connection string: %w", err)
		}
	}

	if conf.Policies.PolicySource == "service" {
		conf.Policies.PolicyConnectionString, err = gw.kvStore(conf.Policies.PolicyConnectionString)
		if err != nil {
			return fmt.Errorf("could not fetch policy connection string: %w", err)
		}
	}

	if conf.SlaveOptions.APIKey != "" {
		conf.Private.EdgeOriginalAPIKeyPath = conf.SlaveOptions.APIKey
		conf.SlaveOptions.APIKey, err = gw.kvStore(conf.SlaveOptions.APIKey)
		if err != nil {
			return fmt.Errorf("could not retrieve API key from KV store: %w", err)
		}
	}

	// Retrieve OAuth mTLS certificate paths from KV store
	if conf.ExternalServices.OAuth.MTLS.Enabled {
		conf.ExternalServices.OAuth.MTLS.CertFile, err = gw.resolveKV(conf.ExternalServices.OAuth.MTLS.CertFile, func(c *config.Config, v string) {
			c.ExternalServices.OAuth.MTLS.CertFile = v
		}, true)
		if err != nil {
			return fmt.Errorf("could not retrieve OAuth mTLS cert file path from KV store: %w", err)
		}
		conf.ExternalServices.OAuth.MTLS.KeyFile, err = gw.resolveKV(conf.ExternalServices.OAuth.MTLS.KeyFile, func(c *config.Config, v string) {
			c.ExternalServices.OAuth.MTLS.KeyFile = v
		}, true)
		if err != nil {
			return fmt.Errorf("could not retrieve OAuth mTLS key file path from KV store: %w", err)
		}
		conf.ExternalServices.OAuth.MTLS.CAFile, err = gw.resolveKV(conf.ExternalServices.OAuth.MTLS.CAFile, func(c *config.Config, v string) {
			c.ExternalServices.OAuth.MTLS.CAFile = v
		}, true)
		if err != nil {
			return fmt.Errorf("could not retrieve OAuth mTLS CA file path from KV store: %w", err)
		}
	}

	if conf.OpenTelemetry.TracesEnabled() || (conf.OpenTelemetry.Metrics.Enabled != nil && *conf.OpenTelemetry.Metrics.Enabled) {
		if traceConfig := conf.OpenTelemetry.EffectiveTraceConfig(); traceConfig.ResourceName == "" {
			traceConfig.ResourceName = config.DefaultOTelResourceName
		}
		conf.OpenTelemetry.SetDefaults()
	}

	gw.SetConfig(conf)
	return nil
}

var getIpAddress = netutil.GetIpAddress

func (gw *Gateway) getHostDetails() {
	var err error
	gw.hostDetails.PID = os.Getpid()
	if gw.hostDetails.Hostname, err = os.Hostname(); err != nil {
		mainLog.Error("Failed to get hostname: ", err)
	}

	gw.hostDetails.Address = gw.GetConfig().ListenAddress
	if gw.hostDetails.Address == "" {
		ips, err := getIpAddress()
		if err != nil {
			mainLog.Error("Failed to get node address: ", err)
		}
		if len(ips) > 0 {
			gw.hostDetails.Address = ips[0]
		}
	}
}

func (gw *Gateway) getGlobalMDCBStorageHandler(keyPrefix string, hashKeys bool) storage.Handler {
	localStorage := &storage.RedisCluster{KeyPrefix: keyPrefix, HashKeys: hashKeys, ConnectionHandler: gw.StorageConnectionHandler}
	localStorage.Connect()

	logger := tyklog.Get().WithFields(logrus.Fields{"prefix": "mdcb-storage-handler"})

	if gw.GetConfig().SlaveOptions.UseRPC {
		return storage.NewMdcbStorage(
			localStorage,
			&RPCStorageHandler{
				KeyPrefix: keyPrefix,
				HashKeys:  hashKeys,
				Gw:        gw,
			},
			logger,
			nil,
		)
	}
	return localStorage
}

func (gw *Gateway) getGlobalStorageHandler(keyPrefix string, hashKeys bool) storage.Handler {
	if gw.GetConfig().SlaveOptions.UseRPC {
		return &RPCStorageHandler{
			KeyPrefix: keyPrefix,
			HashKeys:  hashKeys,
			Gw:        gw,
		}
	}
	handler := &storage.RedisCluster{KeyPrefix: keyPrefix, HashKeys: hashKeys, ConnectionHandler: gw.StorageConnectionHandler}
	handler.Connect()
	return handler
}

func Start() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Set up signal handling for graceful shutdown
	sigChan := make(chan os.Signal, 1)
	// Only listen for SIGTERM which is what Kubernetes sends
	signal.Notify(sigChan, syscall.SIGTERM, syscall.SIGQUIT, syscall.SIGINT)

	// Initialize everything else as normal
	cli.Init(confPaths, log, initEnvLogger)
	cli.Parse()
	// Stop gateway process if not running in "start" mode:
	if !cli.DefaultMode {
		os.Exit(0)
	}

	gw, gwConfig, err := initGateway(ctx, log)
	if err != nil {
		mainLog.Fatalf("Error initialising system: %v", err)
	}

	shutdownComplete := make(chan struct{})
	go func() {
		sig := <-sigChan
		mainLog.Infof("Shutdown signal received: %v. Initiating graceful shutdown...", sig)

		gw.shuttingDown.Store(true)
		if gwConfig.GracefulShutdownDelaySeconds > 0 {
			mainLog.Infof("Delaying graceful shutdown for %d seconds", gwConfig.GracefulShutdownDelaySeconds)

			select {
			case <-time.After(time.Duration(gwConfig.GracefulShutdownDelaySeconds) * time.Second):
			}
		}

		cancel()

		// we need to set default cfg value here as the ctx is created before the afterconf is executed
		if gwConfig.GracefulShutdownTimeoutDuration == 0 {
			gwConfig.GracefulShutdownTimeoutDuration = config.GracefulShutdownDefaultDuration
		}

		shutdownCtx, shutdownCancel := context.WithTimeout(
			context.Background(), time.Duration(gwConfig.GracefulShutdownTimeoutDuration)*time.Second)
		defer shutdownCancel()
		if err := gw.gracefulShutdown(shutdownCtx); err != nil {
			mainLog.Errorf("Graceful shutdown error: %v", err)
		}
		close(shutdownComplete)
	}()

	if !gw.isRunningTests() && gwConfig.ControlAPIPort == 0 {
		mainLog.Warn("The control_api_port should be changed for production")
	}

	gw.setupPortsWhitelist()
	gw.keyGen = DefaultKeyGenerator{Gw: gw}

	onFork := func() {
		mainLog.Warning("PREPARING TO FORK")

		// if controlListener != nil {
		// 	if err := controlListener.Close(); err != nil {
		// 		mainLog.Error("Control listen handler exit: ", err)
		// 	}
		// 	mainLog.Info("Control listen closed")
		// }

		if gwConfig.UseDBAppConfigs {
			mainLog.Info("Stopping heartbeat")
			gw.DashService.StopBeating()
			mainLog.Info("Waiting to de-register")
			time.Sleep(10 * time.Second)

			os.Setenv("TYK_SERVICE_NONCE", gw.ServiceNonce)
			os.Setenv("TYK_SERVICE_NODEID", gw.GetNodeID())
		}
	}
	err = again.ListenFrom(&gw.DefaultProxyMux.again, onFork)
	if err != nil {
		mainLog.Errorf("Initializing again %s", err)
	}

	if tr := gwConfig.Tracer; tr.Enabled {
		mainLog.Warn("OpenTracing is deprecated, use OpenTelemetry instead.")
		trace.SetupTracing(tr.Name, tr.Options)
		trace.SetLogger(mainLog)
		defer trace.Close()
	}

	gw.InitOpenTelemetryInstruments()

	gw.start()

	unix := time.Now().Unix()

	var (
		memprofile = fmt.Sprintf("tyk.%d.mprof", unix)
		cpuprofile = fmt.Sprintf("tyk.%d.prof", unix)
	)

	if *cli.MemProfile {
		mainLog.Debug("Memory profiling active")
		var err error
		if memProfFile, err = os.Create(memprofile); err != nil {
			panic(err)
		}
		defer func() {
			pprof.WriteHeapProfile(memProfFile)
			memProfFile.Close()
		}()
	}
	if *cli.CPUProfile {
		mainLog.Info("Cpu profiling active")
		cpuProfFile, err := os.Create(cpuprofile)
		if err != nil {
			panic(err)
		}
		pprof.StartCPUProfile(cpuProfFile)
		defer pprof.StopCPUProfile()
	}
	if *cli.BlockProfile {
		mainLog.Info("Block profiling active")
		runtime.SetBlockProfileRate(1)
	}
	if *cli.MutexProfile {
		mainLog.Info("Mutex profiling active")
		runtime.SetMutexProfileFraction(1)
	}

	// set var as global so we can export TykTriggerEvent(CEventName, CPayload *C.char)
	GatewayFireSystemEvent = gw.FireSystemEvent
	// TODO: replace goagain with something that support multiple listeners
	// Example: https://gravitational.com/blog/golang-ssh-bastion-graceful-restarts/
	gw.startServer()

	if again.Child() {
		// This is a child process, we need to murder the parent now
		if err := again.Kill(); err != nil {
			mainLog.Fatal(err)
		}
	}
	_, err = again.Wait(&gw.DefaultProxyMux.again)
	if err != nil {
		mainLog.WithError(err).Error("waiting")
	}
	time.Sleep(time.Second)
	<-shutdownComplete
	os.Exit(0)
}

// initGateway loads the configuration, sets up l from it and only then initialises the Gateway,
// so start-up entries go out in the configured format while initSystem runs. It also returns
// the configuration as it was before initSystem, which Start keeps using.
func initGateway(ctx context.Context, l *tyklog.Logger) (*Gateway, config.Config, error) {
	// Check for --conf flag BEFORE loading the config
	if *cli.Conf != "" {
		mainLog.Debugf("Using %s for configuration", *cli.Conf)
		confPaths = []string{*cli.Conf}
	} else {
		mainLog.Debug("No configuration file defined, will try to use default (tyk.conf)")
	}

	gwConfig := config.Config{}
	if err := config.Load(confPaths, &gwConfig); err != nil {
		mainLog.Errorf("Error loading config, using defaults: %v", err)

		defaultConfig, err := config.NewDefaultWithEnv()
		if err != nil {
			initEnvLogger(l)
			mainLog.Fatalf("Error falling back to default config with env: %v", err)
		}
		gwConfig = *defaultConfig
	}

	gw := NewGateway(gwConfig, ctx)
	gwConfig = gw.GetConfig()
	gw.initLogger(l)

	return gw, gwConfig, gw.initSystem()
}

func writeProfiles() {
	if cli.BlockProfile != nil && *cli.BlockProfile {
		f, err := os.Create("tyk.blockprof")
		if err != nil {
			panic(err)
		}
		if err = pprof.Lookup("block").WriteTo(f, 0); err != nil {
			panic(err)
		}
		f.Close()
	}
	if cli.MutexProfile != nil && *cli.MutexProfile {
		f, err := os.Create("tyk.mutexprof")
		if err != nil {
			panic(err)
		}
		if err = pprof.Lookup("mutex").WriteTo(f, 0); err != nil {
			panic(err)
		}
		f.Close()
	}
}

func (gw *Gateway) start() {
	conf := gw.GetConfig()

	// Set up a default org manager so we can traverse non-live paths
	if !conf.SupressDefaultOrgStore {
		mainLog.Debug("Initialising default org store")
		gw.DefaultOrgStore.Init(gw.getGlobalStorageHandler("orgkey.", false))
		//DefaultQuotaStore.Init(getGlobalStorageHandler(CloudHandler, "orgkey.", false))
		gw.DefaultQuotaStore.Init(gw.getGlobalStorageHandler("orgkey.", false))
	}

	// Start listening for reload messages
	if !conf.SuppressRedisSignalReload {
		go gw.startPubSubLoop()
	}

	purgeInterval := conf.Private.GetOAuthTokensPurgeInterval()
	purgeJob := scheduler.NewJob("purge-oauth-tokens", gw.purgeLapsedOAuthTokens, purgeInterval)

	oauthTokensPurger := scheduler.NewScheduler(log)
	go oauthTokensPurger.Start(gw.ctx, purgeJob)

	if slaveOptions := conf.SlaveOptions; slaveOptions.UseRPC {
		mainLog.Debug("Starting RPC reload listener")
		gw.RPCListener = RPCStorageHandler{
			KeyPrefix:        "rpc.listener.",
			SuppressRegister: true,
			Gw:               gw,
		}

		gw.RPCListener.Connect()
		go gw.rpcReloadLoop(slaveOptions.RPCKey)
		go gw.idpReloadLoop(slaveOptions.RPCKey)
		go gw.RPCListener.StartRPCKeepaliveWatcher()
		go gw.RPCListener.StartRPCLoopCheck(slaveOptions.RPCKey)
	}

	reloadInterval := time.Second
	if conf.ReloadInterval > 0 {
		reloadInterval = time.Duration(conf.ReloadInterval) * time.Second
	}

	// 1s is the minimum amount of time between hot reloads. The
	// interval counts from the start of one reload to the next.
	go gw.reloadLoop(time.Tick(reloadInterval))
	go gw.reloadQueueLoop()
}

func dashboardServiceInit(gw *Gateway) {
	if gw.DashService == nil {
		gw.DashService = &HTTPDashboardHandler{Gw: gw}
		err := gw.DashService.Init()
		if err != nil {
			mainLog.WithError(err).Error("Initiating dashboard service")
		}
	}
}

func handleDashboardRegistration(gw *Gateway) {
	if !gw.GetConfig().UseDBAppConfigs {
		return
	}

	dashboardServiceInit(gw)

	// connStr := buildDashboardConnStr("/register/node")
	if err := gw.DashService.Register(gw.ctx); err != nil {
		dashLog.Error("Registration failed: ", err)
	}

	go func() {
		beatErr := gw.DashService.StartBeating(gw.ctx)
		if beatErr != nil {
			dashLog.Error("Could not start beating. ", beatErr.Error())
		}
	}()
}

func (gw *Gateway) startDRL() {
	gwConfig := gw.GetConfig()

	gw.drlOnce.Do(func() {
		drlManager := &drl.DRL{}
		gw.SessionLimiter = NewSessionLimiter(gw.ctx, &gwConfig, drlManager, &gwConfig.ExternalServices)

		gw.DRLManager = drlManager

		if gw.isDRLDisabled() {
			return
		}

		mainLog.Info("Initialising distributed rate limiter")

		nodeID := gw.GetNodeID() + "|" + gw.hostDetails.Hostname

		drlManager.ThisServerID = nodeID
		drlManager.Init(gw.ctx)

		log.Debug("DRL: Setting node ID: ", nodeID)

		gw.startRateLimitNotifications()
	})
}

func (gw *Gateway) isDRLDisabled() bool {
	gwConfig := gw.GetConfig()

	return gwConfig.ManagementNode || gwConfig.EnableSentinelRateLimiter || gwConfig.EnableRedisRollingLimiter || gwConfig.EnableFixedWindowRateLimiter
}

func (gw *Gateway) setupPortsWhitelist() {
	// setup listen and control ports as whitelisted
	gwConf := gw.GetConfig()
	w := gwConf.PortWhiteList
	if w == nil {
		w = make(map[string]config.PortWhiteList)
	}
	protocol := "http"
	if gwConf.HttpServerOptions.UseSSL {
		protocol = "https"
	}
	ls := config.PortWhiteList{}
	if v, ok := w[protocol]; ok {
		ls = v
	}
	ls.Ports = append(ls.Ports, gwConf.ListenPort)
	if gwConf.ControlAPIPort != 0 {
		ls.Ports = append(ls.Ports, gwConf.ControlAPIPort)
	}
	w[protocol] = ls
	gwConf.PortWhiteList = w
	gw.SetConfig(gwConf)
}

func (gw *Gateway) startServer() {
	// Ensure that Control listener and default http listener running on first start
	muxer := &proxyMux{
		track404Logs: gw.GetConfig().Track404Logs,
	}

	router := mux.NewRouter()
	gw.loadControlAPIEndpoints(router)

	muxer.setRouter(gw.GetConfig().ControlAPIPort, "", router, gw.GetConfig())

	if muxer.router(gw.GetConfig().ListenPort, "", gw.GetConfig()) == nil {
		muxer.setRouter(gw.GetConfig().ListenPort, "", mux.NewRouter(), gw.GetConfig())
	}
	gw.DefaultProxyMux.swap(muxer, gw)
	// handle dashboard registration and nonces if available
	handleDashboardRegistration(gw)

	// at this point NodeID is ready to use by DRL
	gw.startDRL()

	mainLog.Infof("Tyk Gateway started (%s)", VERSION)
	address := gw.GetConfig().ListenAddress
	if gw.GetConfig().ListenAddress == "" {
		address = "(open interface)"
	}

	mainLog.Info("--> Listening on address: ", address)
	mainLog.Info("--> Listening on port: ", gw.GetConfig().ListenPort)
	mainLog.Info("--> PID: ", gw.hostDetails.PID)

	if gw.GetConfig().UseDBAppConfigs {
		gw.DoReloadWithRetry(gw.ctx)
	} else {
		gw.DoReload()
	}
}

func (gw *Gateway) GetConfig() config.Config {
	return gw.config.Load().(config.Config)
}

func (gw *Gateway) GetCertificateManager() certs.CertificateManager {
	return gw.CertificateManager
}

// GetCompiledErrorOverrides returns the compiled error overrides for O(1) lookup.
func (gw *Gateway) GetCompiledErrorOverrides() *CompiledErrorOverrides {
	return gw.compiledErrorOverrides.Load()
}

// SetCompiledErrorOverrides stores the compiled error overrides.
func (gw *Gateway) SetCompiledErrorOverrides(compiled *CompiledErrorOverrides) {
	gw.compiledErrorOverrides.Store(compiled)
}

func (gw *Gateway) SetConfig(conf config.Config, skipReload ...bool) {
	gw.configMu.Lock()
	gw.config.Store(conf)
	gw.configMu.Unlock()

	if crypto.SetLegacyTLSDefaults(conf.LegacyTLSDefaultsEnabled()) && conf.LegacyTLSDefaultsEnabled() {
		mainLog.Warn(crypto.LegacyTLSDefaultsWarning)
	}

	// Invalidate cached config viewer so the next request rebuilds it
	// with the updated configuration.
	if gw.configViewerCache != nil {
		gw.configViewerCache.invalidate()
	}
}

// shutdownHTTPServer gracefully shuts down an HTTP server
func (gw *Gateway) shutdownHTTPServer(ctx context.Context, server *http.Server, port int, wg *sync.WaitGroup, errChan chan<- error) {
	if server == nil {
		return
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		mainLog.Infof("Shutting down HTTP server on %s", server.Addr)

		// Server.Shutdown gracefully shuts down the server without
		// interrupting any active connections
		if err := server.Shutdown(ctx); err != nil {
			mainLog.Errorf("Error shutting down HTTP server on port %d: %v", port, err)
			select {
			case errChan <- err:
			default:
				// Channel closed, ignore
			}
		}
	}()
}

// shutdownTCPProxy gracefully shuts down a TCP proxy
func (gw *Gateway) shutdownTCPProxy(ctx context.Context, listener net.Listener, port int, protocol string, proxy *tcp.Proxy, wg *sync.WaitGroup, errChan chan<- error) {
	if proxy == nil || listener == nil {
		return
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		mainLog.Infof("Shutting down TCP proxy on port %d (%s)", port, protocol)

		// Set the shutdown context to signal existing connections to terminate gracefully
		proxy.SetShutdownContext(ctx)

		// Close the listener to stop accepting new connections
		// Note: This will cause Serve() to exit, but existing connections continue
		if err := listener.Close(); err != nil {
			mainLog.Errorf("Error shutting down TCP proxy listener on port %d: %v", port, err)
			select {
			case errChan <- err:
			default:
				// Channel closed, ignore
			}
		}

		// Wait for all active connections to finish or timeout
		if err := proxy.Shutdown(ctx); err != nil {
			mainLog.Warnf("TCP proxy shutdown timeout on port %d: %v", port, err)
		} else {
			mainLog.Debugf("TCP proxy gracefully shut down on port %d", port)
		}
	}()
}

// logFlushTimeout is how long a shutdown waits for the queued log lines of syslog and Logstash.
// It is short, so a receiver that stopped reading cannot hold the exit.
var logFlushTimeout = 5 * time.Second

// flushLogQueues gives the background log outputs a short time to send what they queued.
// The hooks stay open, because other goroutines can still log.
func flushLogQueues(l *tyklog.Logger) {
	ctx, cancel := context.WithTimeout(context.Background(), logFlushTimeout)
	defer cancel()

	for _, destination := range loghook.Flush(ctx) {
		outputReport(l, destination).Warnf(
			"queued log lines for %s were not delivered before shutdown: the receiver is not keeping up "+
				"or cannot be reached", destination)
	}
}

// gracefulShutdown performs a graceful shutdown of all services
func (gw *Gateway) gracefulShutdown(ctx context.Context) error {
	// deferred, so it runs after the last line below and also when the shutdown returns an error
	defer flushLogQueues(log)

	mainLog.Info("Stop signal received.")
	mainLog.Info("Gracefully shutting down services...")
	mainLog.Info("Waiting for in-flight requests to complete...")
	var wg sync.WaitGroup
	errChan := make(chan error, 10) // Buffer for potential errors

	// Shutdown all HTTP servers and TCP proxies in the proxy mux
	gw.DefaultProxyMux.Lock()
	for _, p := range gw.DefaultProxyMux.proxies {
		if p.httpServer != nil {
			gw.shutdownHTTPServer(ctx, p.httpServer, p.port, &wg, errChan)
		}
		if p.tcpProxy != nil && p.listener != nil {
			gw.shutdownTCPProxy(ctx, p.listener, p.port, p.protocol, p.tcpProxy, &wg, errChan)
		}
	}
	gw.DefaultProxyMux.Unlock()

	// Wait for all servers to shut down or timeout
	serverShutdownDone := make(chan struct{})
	go func() {
		wg.Wait()
		close(serverShutdownDone)
	}()

	select {
	case <-serverShutdownDone:
		mainLog.Info("All HTTP servers and TCP proxies gracefully shut down")
	case <-ctx.Done():
		mainLog.Warning("Shutdown timeout reached, some connections may have been terminated")
		// Wait for goroutines to finish even after timeout to prevent panic
		<-serverShutdownDone
	}

	// Flush and shut down OTel metrics provider
	if gw.MetricInstruments != nil {
		if err := gw.MetricInstruments.Shutdown(ctx); err != nil {
			mainLog.Warnf("Error shutting down OTel metrics: %v", err)
		}
	}

	// Close all cache stores and other resources
	mainLog.Info("Closing cache stores and other resources...")

	gw.cacheClose()

	mainLog.Info("Closing KV registry provider connections")
	gw.closeKVRegistry(ctx)

	// Check if there were any errors during shutdown
	close(errChan)
	var shutdownErrors []error
	for err := range errChan {
		if err != nil {
			mainLog.Errorf("Error during shutdown: %v", err)
			shutdownErrors = append(shutdownErrors, err)
		}
	}

	if len(shutdownErrors) > 0 {
		mainLog.Errorf("Encountered %d errors during shutdown", len(shutdownErrors))
		return fmt.Errorf("encountered %d errors during shutdown", len(shutdownErrors))
	}

	mainLog.Info("All services gracefully shut down")
	if err := gw.DefaultProxyMux.again.Close(); err != nil {
		mainLog.Error("Closing listeners: ", err)
	}
	if gw.GetConfig().EnableAnalytics && gw.Analytics.Store == nil {
		gw.Analytics.Stop()
	}
	writeProfiles()

	if gw.GetConfig().UseDBAppConfigs {
		mainLog.Info("Stopping heartbeat...")
		gw.DashService.StopBeating()
		time.Sleep(2 * time.Second)
		err := gw.DashService.DeRegister()
		if err != nil {
			mainLog.WithError(err).Error("deregistering in dashboard")
		}
	}

	if gw.GetConfig().SlaveOptions.UseRPC {
		store := RPCStorageHandler{
			DoReload: gw.DoReload,
			Gw:       gw,
		}
		if err := store.Disconnect(); err != nil {
			mainLog.WithError(err).Error("deregistering in MDCB")
		}
	}
	mainLog.Info("Terminating.")
	return nil
}

func buildJWKSCache(cfg config.Config) *cache.MemRepository {
	var jwkCacheExpiration int64 = externalOAuthJWKCacheExpiration

	if cfg.JWKS.Cache.Timeout > 0 {
		jwkCacheExpiration = cfg.JWKS.Cache.Timeout
	}

	return cache.New(
		jwkCacheExpiration,
		externalOAuthJWKCacheCleanupInterval,
	)
}
