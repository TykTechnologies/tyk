package rpc

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cenkalti/backoff/v4"
	"github.com/gocraft/health"
	"github.com/sirupsen/logrus"
	"golang.org/x/sync/singleflight"

	"github.com/TykTechnologies/gorpc"

	"github.com/TykTechnologies/tyk-pump/serializer"
	"github.com/TykTechnologies/tyk/internal/crypto"
	"github.com/TykTechnologies/tyk/internal/uuid"
	tyklog "github.com/TykTechnologies/tyk/log"
)

var (
	GlobalRPCCallTimeout = 30 * time.Second
	GlobalRPCPingTimeout = 60 * time.Second
	Log                  = &logrus.Logger{}
	logReducer           = newLogReducer()
	Instrument           *health.Stream

	clientSingleton     *gorpc.Client
	reconnectSingleton  *reconnectBackOff
	clientSingletonMu   sync.Mutex
	funcClientSingleton *gorpc.DispatcherClient

	dispatcher = gorpc.NewDispatcher()
	addedFuncs = make(map[string]bool)

	getGroupLoginCallback       func(string, string) interface{}
	emergencyModeCallback       func()
	emergencyModeLoadedCallback func()

	killChan = make(chan int)
	killed   bool
	id       string

	rpcLoginMu sync.Mutex

	rpcConnectMu sync.Mutex

	// UseSyncLoginRPC for tests where we dont need to execute as a goroutine
	UseSyncLoginRPC bool

	AnalyticsSerializers []serializer.AnalyticsSerializer
)

// ErrRPCIsDown this is returned when we can't reach rpc server.
var ErrRPCIsDown = errors.New("RPCStorageHandler: rpc is either down or was not configured")

// rpc.Login is called may places we only need one in flight at a time.
var loginFlight singleflight.Group

var values rpcOpts

type rpcOpts struct {
	// This tracks how many times have successfully logged. If this is 0 then we
	// are in cold start.
	loadCounts          atomic.Value
	emergencyMode       atomic.Value
	emergencyModeLoaded atomic.Value
	config              atomic.Value
	clientIsConnected   atomic.Value

	// dnsCheckedAfterError tracks whether DNS has been checked after a connection error.
	// This ensures DNS is only checked once per disconnection event, rather than
	// on every failed RPC call. It's reset to false when a successful connection is made.
	dnsCheckedAfterError atomic.Value
}

func (r *rpcOpts) SetDNSCheckedAfterError(checked bool) {
	r.dnsCheckedAfterError.Store(checked)
}

func (r *rpcOpts) GetDNSCheckedAfterError() bool {
	if v := r.dnsCheckedAfterError.Load(); v != nil {
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return false
}

func (r *rpcOpts) ClientIsConnected() bool {
	if v := r.clientIsConnected.Load(); v != nil {
		return v.(bool)
	}

	return false
}

func (r *rpcOpts) Config() Config {
	if v := r.config.Load(); v != nil {
		return v.(Config)
	}
	return Config{}
}

func (r *rpcOpts) Reset() {
	r.loadCounts.Store(0)
	r.emergencyMode.Store(false)
	r.emergencyModeLoaded.Store(false)
	r.clientIsConnected.Store(false)
	r.dnsCheckedAfterError.Store(false)
}

func (r *rpcOpts) SetLoadCounts(n int) {
	r.loadCounts.Store(n)
}

func (r *rpcOpts) IncrLoadCounts(n int) {
	if v := r.loadCounts.Load(); v != nil {
		r.loadCounts.Store(v.(int) + n)
	} else {
		r.loadCounts.Store(n)
	}
}

func (r *rpcOpts) GetLoadCounts() int {
	if v := r.loadCounts.Load(); v != nil {
		return v.(int)
	}
	return 0
}

func (r *rpcOpts) SetEmergencyMode(n bool) {
	r.emergencyMode.Store(n)
}

func (r *rpcOpts) GetEmergencyMode() bool {
	if v := r.emergencyMode.Load(); v != nil {
		return v.(bool)
	}
	return false
}

func (r *rpcOpts) SetEmergencyModeLoaded(n bool) {
	r.emergencyModeLoaded.Store(n)
}

func (r *rpcOpts) GetEmergencyModeLoaded() bool {
	if v := r.emergencyModeLoaded.Load(); v != nil {
		return v.(bool)
	}
	return false
}

const (
	ClientSingletonCall     = "gorpcClientCall"
	FuncClientSingletonCall = "gorpcDispatcherClientCall"
)

type Config struct {
	UseSSL                bool   `json:"use_ssl"`
	SSLInsecureSkipVerify bool   `json:"ssl_insecure_skip_verify"`
	SSLMinVersion         uint16 `json:"ssl_min_version"`
	SSLMaxVersion         uint16 `json:"ssl_max_version"`
	ConnectionString      string `json:"connection_string"`
	RPCKey                string `json:"rpc_key"`
	APIKey                string `json:"api_key"`
	GroupID               string `json:"group_id"`
	CallTimeout           int    `json:"call_timeout"`
	PingTimeout           int    `json:"ping_timeout"`
	RPCPoolSize           int    `json:"rpc_pool_size"`
	DNSMonitorEnabled     bool   `json:"dns_monitor_enabled"`
	DNSMonitorInterval    int    `json:"dns_monitor_interval"`
}

func IsEmergencyMode() bool {
	return values.GetEmergencyMode()
}

func LoadCount() int {
	return values.GetLoadCounts()
}

func Reset() {
	StopDNSMonitor()
	reconnectSingleton.stop()
	clientSingleton.Stop()
	clientSingleton = nil
	funcClientSingleton = nil
	values.Reset()
}

func ResetEmergencyMode() {
	values.SetEmergencyMode(false)
	values.SetEmergencyModeLoaded(false)
}

func EmitErrorEvent(jobName string, funcName string, err error) {
	if Instrument == nil {
		return
	}

	job := Instrument.NewJob(jobName)
	if emitErr := job.EventErr(funcName, err); emitErr != nil {
		Log.WithError(emitErr).WithFields(logrus.Fields{
			"jobName":  jobName,
			"funcName": funcName,
		})
	}
}

func EmitErrorEventKv(jobName string, funcName string, err error, kv map[string]string) {
	if Instrument == nil {
		return
	}

	job := Instrument.NewJob(jobName)
	if emitErr := job.EventErrKv(funcName, err, kv); emitErr != nil {
		Log.WithError(emitErr).WithFields(logrus.Fields{
			"jobName":  jobName,
			"funcName": funcName,
			"kv":       kv,
		})
	}
}

// Connect will establish a connection to the RPC server specified in connection options
func Connect(
	connConfig Config,
	suppressRegister bool,
	dispatcherFuncs map[string]interface{},
	getGroupLoginFunc func(string, string) interface{},
	emergencyModeFunc func(),
	emergencyModeLoadedFunc func(),
) bool {
	rpcConnectMu.Lock()
	defer rpcConnectMu.Unlock()

	setupConnectionConfig(connConfig, getGroupLoginFunc, emergencyModeFunc, emergencyModeLoadedFunc)
	if values.ClientIsConnected() {
		Log.Debug("Using RPC singleton for connection")
		return true
	}

	if clientSingleton != nil {
		return !values.GetEmergencyMode()
	}

	Log.Info("Setting new RPC connection!")
	initializeClient()
	loadDispatcher(dispatcherFuncs)

	if funcClientSingleton == nil {
		funcClientSingleton = dispatcher.NewFuncClient(clientSingleton)
	}

	handleLogin()
	if !suppressRegister {
		register()
		go checkDisconnect()
	}

	// Initial DNS resolution and get first ip
	host, _, err := net.SplitHostPort(connConfig.ConnectionString)
	if err == nil {
		updateResolvedIPs(context.Background(), host, dnsResolver)
	}

	// Start background DNS monitor if enabled
	if !suppressRegister && connConfig.DNSMonitorEnabled {
		StartDNSMonitor(connConfig.DNSMonitorEnabled, connConfig.DNSMonitorInterval, connConfig.ConnectionString)
	}

	return true
}

func setupConnectionConfig(
	connConfig Config,
	loginFunc func(string, string) interface{},
	emergencyModeFunc func(),
	emergencyModeLoadedFunc func(),
) {
	values.config.Store(connConfig)
	getGroupLoginCallback = loginFunc
	emergencyModeCallback = emergencyModeFunc
	emergencyModeLoadedCallback = emergencyModeLoadedFunc
}

func initializeClient() {
	//by default start in emergency until the rpc connection is stablished
	values.SetEmergencyMode(true)

	connID := uuid.New()

	// Length should fit into 1 byte. Protection if we decide change uuid in future.
	if len(connID) > 255 {
		panic("connID is too long")
	}

	if values.Config().UseSSL {
		clientCfg := crypto.ClientTLSDefaults(&tls.Config{
			InsecureSkipVerify: values.Config().SSLInsecureSkipVerify,
			MinVersion:         values.Config().SSLMinVersion,
			MaxVersion:         values.Config().SSLMaxVersion,
		})
		clientSingleton = gorpc.NewTLSClient(values.Config().ConnectionString, clientCfg)
	} else {
		clientSingleton = gorpc.NewTCPClient(values.Config().ConnectionString)
	}

	clientSingleton.LogError = gorpcErrorLogger()

	clientSingleton.OnConnect = onConnectFunc

	clientSingleton.Conns = values.Config().RPCPoolSize
	if clientSingleton.Conns <= 0 {
		clientSingleton.Conns = 5
	}

	reconnectSingleton = newReconnectBackOff()
	setupDialFunction(connID, reconnectSingleton)
	clientSingleton.Start()
}

func setupDialFunction(connID string, reconnect *reconnectBackOff) {
	clientSingleton.Dial = func(addr string) (conn net.Conn, err error) {
		slot, err := reconnect.acquire()
		if err != nil {
			return nil, err
		}

		dialer := &net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}

		useSSL := values.Config().UseSSL

		if useSSL {
			cfg := crypto.ClientTLSDefaults(&tls.Config{
				InsecureSkipVerify: values.Config().SSLInsecureSkipVerify,
				MinVersion:         values.Config().SSLMinVersion,
				MaxVersion:         values.Config().SSLMaxVersion,
			})

			conn, err = tls.DialWithDialer(dialer, "tcp", addr, cfg)
		} else {
			conn, err = dialer.Dial("tcp", addr)
		}

		if err != nil {
			reconnect.release(slot)
			EmitErrorEventKv(
				ClientSingletonCall,
				"dial",
				err,
				map[string]string{
					"addr":   addr,
					"useSSL": strconv.FormatBool(useSSL),
				},
			)
			return
		}

		conn.Write([]byte("proto2"))
		conn.Write([]byte{byte(len(connID))})
		conn.Write([]byte(connID))

		if reconnect.isStopped() {
			conn.Close()
			reconnect.release(slot)
			return nil, errReconnectStopped
		}

		return reconnect.track(conn, slot), nil
	}
}

func handleLogin() {
	if UseSyncLoginRPC == true {
		Login()
		return
	}
	go Login()
}

// Login tries to login to the rpc sever. Returns true if it succeeds and false
// if it fails.
func Login() bool {
	// I know this is extreme but rpc.Login() appears about 17 times and the
	// methods appears to be sometimes called in goroutines.
	//
	// Unless someone audits to ensure all of where this appears the parent calls
	// are not concurrent, this is a much safer solution.
	v, _, _ := loginFlight.Do("Login", func() (interface{}, error) {
		return loginBase(), nil
	})
	return v.(bool)
}

func loginBase() bool {
	if !doLoginWithRetries(login, groupLogin, hasAPIKey, isGroup) {
		rpcLoginMu.Lock()
		if values.GetLoadCounts() == 0 && !values.GetEmergencyModeLoaded() {
			Log.Warning("[RPC Store] --> Detected cold start, attempting to load from cache")
			Log.Warning("[RPC Store] ----> Found APIs... beginning emergency load")
			values.SetEmergencyModeLoaded(true)
			if emergencyModeLoadedCallback != nil {
				go emergencyModeLoadedCallback()
			}
		}
		rpcLoginMu.Unlock()
		return false
	}

	// Login was successful, reset the DNS check flag
	values.SetDNSCheckedAfterError(false)
	Log.Debug("Reset DNS check flag after successful login")

	return true
}

func GroupLogin() bool {
	return doGroupLogin(groupLogin)
}

func doGroupLogin(login func() error) bool {
	if getGroupLoginCallback == nil {
		Log.Error("GroupLogin call back is not set")
		return false
	}
	b := backoff.WithMaxRetries(backoff.NewExponentialBackOff(), 3)
	return backoff.Retry(recoverOp(login), b) == nil
}

func groupLogin() error {
	groupLoginData := getGroupLoginCallback(values.Config().APIKey, values.Config().GroupID)
	ok, err := FuncClientSingleton("LoginWithGroup", groupLoginData)
	if err != nil {
		Log.WithError(err).Error("RPC Login failed")
		EmitErrorEventKv(
			FuncClientSingletonCall,
			"LoginWithGroup",
			err,
			map[string]string{
				"GroupID": values.Config().GroupID,
			},
		)
		return err
	}
	if ok == false {
		Log.Error("RPC Login incorrect")
		return errLogFailed
	}
	Log.Debug("[RPC Store] Group Login complete")
	values.IncrLoadCounts(1)
	return nil
}

var errLogFailed = errors.New("Login incorrect")

func login() error {
	k, err := FuncClientSingleton("Login", values.Config().APIKey)
	if err != nil {
		Log.WithError(err).Error("RPC Login failed")
		EmitErrorEvent(FuncClientSingletonCall, "Login", err)
		return err
	}
	ok := k.(bool)
	if !ok {
		Log.Error("RPC Login incorrect")
		return errLogFailed
	}
	Log.Debug("[RPC Store] Login complete")
	values.IncrLoadCounts(1)
	return nil
}

func hasAPIKey() bool {
	return len(values.Config().APIKey) != 0
}

func isGroup() bool {
	return values.Config().GroupID != ""
}

// doLoginWithRetries uses login as a login function by calling it with retries
// until it succeeds or ultimately fail.
//
// hasAPIKey is called to check whether config.APIKey is set if this function
// returns false we exit the process.
//
// isGroup returns true if the config.GroupID is set. If this returns true then
// we perform group login.
func doLoginWithRetries(login, group func() error, hasAPIKey, isGroup func() bool) bool {
	Log.Debug("[RPC Store] Login initiated")

	if !hasAPIKey() {
		Log.Fatal("No API Key set!")
	}
	// If we have a group ID, lets login as a group
	if isGroup() {
		return doGroupLogin(group)
	}
	b := backoff.WithMaxRetries(backoff.NewExponentialBackOff(), 3)
	return backoff.Retry(recoverOp(login), b) == nil
}

func recoverOp(fn func() error) func() error {
	n := 0
	return func() error {
		err := fn()
		if err != nil {
			if n == 0 {
				// we failed at our first call so we are in emergency mode now
				values.SetEmergencyMode(true)
			}
			n++
			return err
		}
		if values.GetEmergencyMode() {
			values.SetEmergencyMode(false)
			values.SetEmergencyModeLoaded(false)
			if emergencyModeCallback != nil {
				emergencyModeCallback()
			}
		}
		return nil
	}
}

// FuncClientSingleton performs RPC call. This might be called before we have
// established RPC connection, in that case we perform a retry with exponential
// backoff ensuring indeed we can't connect to the rpc, this will eventually
// fall into emergency mode( That is handled outside of this function call)
func FuncClientSingleton(funcName string, request interface{}) (result interface{}, err error) {
	be := backoff.Retry(func() error {
		if !values.ClientIsConnected() {
			return ErrRPCIsDown
		}
		result, err = funcClientSingleton.CallTimeout(funcName, request, GlobalRPCCallTimeout)

		// If there's an error, handle it with our dedicated error handler
		if err != nil {
			if handleRPCError(err, values.Config().ConnectionString) {
				// DNS changed, reconnected - return error to trigger retry
				return err
			}
			// DNS unchanged or not a network error - use backoff.Permanent to prevent retries
			return backoff.Permanent(err)
		}

		return nil
	}, backoff.WithMaxRetries(
		backoff.NewConstantBackOff(10*time.Millisecond), 3,
	))
	if be != nil {
		err = be
	}
	return
}

// handleRPCError processes RPC errors and determines if a retry should be attempted
// Returns true if the error was handled and a retry should be attempted
func handleRPCError(err error, connectionString string) bool {
	if err == nil {
		return false
	}

	Log.WithError(err).Debug("[RPC Store] --> Call failed")

	// Check if it's a DNS-related error that might be resolved by a DNS check
	if isDNSError(err) {
		Log.Debug("[RPC Store] DNS error detected, checking DNS...")
		dnsChanged, shouldRetry := checkAndHandleDNSChange(connectionString, false)
		return dnsChanged && shouldRetry
	}

	Log.Debug("[RPC Store] Non-DNS error, skipping DNS check")
	return false
}

func gorpcErrorLogger() gorpc.LoggerFunc {
	if Log.GetLevel() != logrus.DebugLevel {
		return gorpc.NilErrorLogger
	}
	return logGorpcError
}

func newLogReducer() *tyklog.Reducer {
	return tyklog.NewReducerFunc(func() logrus.FieldLogger { return Log })
}

// logGorpcError logs like gorpc's default log.Printf redirected to the stdlib entry, reduced per formatted message.
func logGorpcError(format string, args ...interface{}) {
	logReducer.WithField("prefix", "stdlib").Warn(strings.TrimRight(fmt.Sprintf(format, args...), "\n"))
}

func onConnectFunc(conn net.Conn) (net.Conn, string, error) {
	values.clientIsConnected.Store(true)
	remoteAddr := conn.RemoteAddr().String()
	logReducer.WithField("remoteAddr", remoteAddr).Debug("connected to RPC server")
	return conn, remoteAddr, nil
}

// Deprecated: CloseConnections is a no-op, connections are owned and closed by the gorpc client.
func CloseConnections() {
	// Intentionally empty: kept for API compatibility.
}

func Disconnect() bool {
	values.clientIsConnected.Store(false)
	return true
}

func register() {
	id = uuid.New()
	Log.Debug("RPC Client registered")
}

func checkDisconnect() {
	res := <-killChan
	Log.WithField("res", res).Info("RPC Client disconnecting")
	killed = true
	Disconnect()
}

func loadDispatcher(dispatcherFuncs map[string]interface{}) {
	for funcName, funcBody := range dispatcherFuncs {
		if addedFuncs[funcName] {
			continue
		}
		dispatcher.AddFunc(funcName, funcBody)
		addedFuncs[funcName] = true
	}
}

// ForceConnected only intended to be used in tests
// do not use it for any other thing
func ForceConnected(t *testing.T) {
	values.clientIsConnected.Store(true)
}

// SetEmergencyMode used in tests to force emergency mode
func SetEmergencyMode(t *testing.T, value bool) {
	t.Helper()
	values.SetEmergencyMode(value)
}

func SetLoadCounts(t *testing.T, value int) {
	t.Helper()
	values.SetLoadCounts(value)
}

// EnableEmergencyMode sets the emergency mode state for production use
func EnableEmergencyMode(enabled bool) {
	values.SetEmergencyMode(enabled)
}
