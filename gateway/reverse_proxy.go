// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Fork of Go's net/http/httputil/reverseproxy.go with multiple changes,
// including:
//
// * caching
// * load balancing
// * service discovery

package gateway

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"io/ioutil"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/akutz/memconn"
	"github.com/gorilla/websocket"
	"github.com/opentracing/opentracing-go"
	"github.com/opentracing/opentracing-go/ext"
	"github.com/sirupsen/logrus"
	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/http2"

	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/ctx"
	"github.com/TykTechnologies/tyk/header"
	"github.com/TykTechnologies/tyk/internal/certcheck"
	"github.com/TykTechnologies/tyk/internal/crypto"
	tykerrors "github.com/TykTechnologies/tyk/internal/errors"
	"github.com/TykTechnologies/tyk/internal/graphengine"
	"github.com/TykTechnologies/tyk/internal/httputil"
	"github.com/TykTechnologies/tyk/internal/mcp"
	"github.com/TykTechnologies/tyk/internal/otel"
	"github.com/TykTechnologies/tyk/internal/roundtrippers"
	"github.com/TykTechnologies/tyk/internal/service/core"
	"github.com/TykTechnologies/tyk/regexp"
	"github.com/TykTechnologies/tyk/storage"
	"github.com/TykTechnologies/tyk/trace"
	"github.com/TykTechnologies/tyk/user"
)

var defaultUserAgent = "Tyk/" + VERSION

var corsHeaders = []string{
	"Access-Control-Allow-Origin",
	"Access-Control-Expose-Headers",
	"Access-Control-Max-Age",
	"Access-Control-Allow-Credentials",
	"Access-Control-Allow-Methods",
	"Access-Control-Allow-Headers"}

var sdMu sync.RWMutex

func urlFromService(spec *APISpec, gw *Gateway) (*apidef.HostList, error) {

	doCacheRefresh := func() (*apidef.HostList, error) {
		log.Debug("--> Refreshing")
		spec.ServiceRefreshInProgress = true
		defer func() { spec.ServiceRefreshInProgress = false }()
		sd := ServiceDiscovery{}
		sd.Init(&spec.Proxy.ServiceDiscovery, gw)
		data, err := sd.Target(spec.Proxy.ServiceDiscovery.QueryEndpoint)
		if err != nil {
			return nil, err
		}
		sdMu.Lock()
		spec.HasRun = true
		sdMu.Unlock()
		// Set the cached value
		if data.Len() == 0 {
			log.Warning("[PROXY][SD] Service Discovery returned empty host list! Returning last good set.")

			if spec.LastGoodHostList == nil {
				log.Warning("[PROXY][SD] Last good host list is nil, returning empty set.")
				spec.LastGoodHostList = apidef.NewHostList()
			}

			return spec.LastGoodHostList, nil
		}

		ttl, cacheEnabled := spec.Proxy.ServiceDiscovery.CacheOptions()
		if !cacheEnabled {
			ttl = 0 // use gateway default cache time to live.
		}
		gw.ServiceCache.Set(spec.APIID, data, ttl)

		// Stash it too
		spec.LastGoodHostList = data
		return data, nil
	}
	sdMu.RLock()
	hasRun := spec.HasRun
	sdMu.RUnlock()
	// First time? Refresh the cache and return that
	if !hasRun {
		log.Debug("First run! Setting cache")
		return doCacheRefresh()
	}

	// Not first run - check the cache
	cachedServiceData, found := gw.ServiceCache.Get(spec.APIID)
	if !found {
		if spec.ServiceRefreshInProgress {
			// Are we already refreshing the cache? skip and return last good conf
			log.Debug("Cache expired! But service refresh in progress")
			return spec.LastGoodHostList, nil
		}
		// Refresh the spec
		log.Debug("Cache expired! Refreshing...")
		return doCacheRefresh()
	}

	log.Debug("Returning from cache.")
	return cachedServiceData.(*apidef.HostList), nil
}

// httpScheme matches http://* and https://*, case insensitive
var httpScheme = regexp.MustCompile(`^(?i)https?://`)

// EnsureTransport sanitizes host/protocol pairs and returns a valid URL.
func EnsureTransport(host, protocol string) string {
	host = strings.TrimSpace(host)
	protocol = strings.TrimSpace(protocol)

	// sanitize protocol
	if protocol == "" {
		protocol = "http"
	}

	// Only an inherited h2c is coalesced to http; an explicit h2c:// target survives.
	if !strings.Contains(host, "://") {
		host = protocol + "://" + host
		host = strings.Replace(host, "h2c://", "http://", 1)
	}

	u, err := url.Parse(host)
	if err != nil {
		return host
	}
	return u.String()
}

func isH2CTarget(target string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(target)), "h2c://")
}

func upstreamSchemes(spec *APISpec) (hasH2C, hasOther bool) {
	if spec == nil {
		return false, false
	}

	classify := func(target string) {
		switch {
		case target == "":
		case isH2CTarget(target):
			hasH2C = true
		default:
			hasOther = true
		}
	}

	classify(spec.Proxy.TargetURL)
	if spec.Proxy.EnableLoadBalancing {
		for _, target := range spec.Proxy.Targets {
			classify(target)
		}
	}

	return hasH2C, hasOther
}

func (gw *Gateway) nextTarget(targetData *apidef.HostList, spec *APISpec) (string, error) {
	if spec.Proxy.EnableLoadBalancing {
		log.Debug("[PROXY] [LOAD BALANCING] Load balancer enabled, getting upstream target")
		// Use a HostList
		startPos := spec.RoundRobin.WithLen(targetData.Len())
		pos := startPos
		for {
			gotHost, err := targetData.GetIndex(pos)
			if err != nil {
				return "", err
			}

			host := EnsureTransport(gotHost, spec.Protocol)
			if !spec.Proxy.CheckHostAgainstUptimeTests {
				return host, nil // we don't care if it's up
			}

			// GlobalHostCheck has not been initialized, return the host picked
			// by round-robin algorithm.
			if gw.GlobalHostChecker == nil {
				return host, nil // we don't care if it's up
			}
			// As checked by HostCheckerManager.AmIPolling
			if !gw.GlobalHostChecker.HostDown(host) {
				return host, nil // we do care and it's up
			}
			// if the host is down, keep trying all the rest
			// in order from where we started.
			if pos = (pos + 1) % targetData.Len(); pos == startPos {
				return "", fmt.Errorf("all hosts are down, uptime tests are failing")
			}
		}

	}
	// Use standard target - might still be service data
	log.Debug("TARGET DATA:", targetData)

	gotHost, err := targetData.GetIndex(0)
	if err != nil {
		return "", err
	}
	return EnsureTransport(gotHost, spec.Protocol), nil
}

type upstreamRoute struct {
	target        *url.URL
	query         string
	authorityHost string
	discovered    bool
	selection     upstreamSelection
}

func (gw *Gateway) upstreamTargetList(spec *APISpec, logger *logrus.Entry) (*apidef.HostList, upstreamSelection) {
	switch {
	case spec.Proxy.ServiceDiscovery.UseDiscoveryService:
		list, err := urlFromService(spec, gw)
		if err != nil {
			logger.Error("[PROXY] [SERVICE DISCOVERY] Failed target lookup: ", err)
			return nil, upstreamSelection{}
		}
		if list == nil {
			logger.Warning("[PROXY] [SERVICE DISCOVERY] No host list yet, refusing rather than using target_url")
			return apidef.NewHostList(), upstreamSelection{}
		}
		return list, upstreamSelection{}

	case upstreamDNSDiscoveryEnabled(spec):
		return gw.urlFromDNS(spec)

	default:
		list := spec.Proxy.StructuredTargetList
		if spec.Proxy.DNSDiscovery.Enabled && (list == nil || list.Len() == 0) {
			return nil, upstreamSelection{}
		}
		return list, upstreamSelection{}
	}
}

func (gw *Gateway) resolveUpstreamTarget(req *http.Request, spec *APISpec, logger *logrus.Entry, target *url.URL, targetQuery string) upstreamRoute {
	route := upstreamRoute{target: target, query: targetQuery}

	hostList, sel := gw.upstreamTargetList(spec, logger)
	if hostList == nil || (!spec.Proxy.EnableLoadBalancing && !spec.Proxy.ServiceDiscovery.UseDiscoveryService) {
		return route
	}

	var host string
	var err error
	if hostList.Len() == 0 {
		logger.Debug("[PROXY] [LOAD BALANCING] No targets to choose from")
		host = allHostsDownURL
		ctx.SetErrorClassification(req, tykerrors.ClassifyNoHealthyUpstreamsError(target.Host))
	} else if host, err = gw.nextTarget(hostList, spec); err != nil {
		logger.Error("[PROXY] [LOAD BALANCING] ", err)
		host = allHostsDownURL
		ctx.SetErrorClassification(req, tykerrors.ClassifyNoHealthyUpstreamsError(target.Host))
	}

	lbRemote, err := url.Parse(host)
	if err != nil {
		logger.Error("[PROXY] [LOAD BALANCING] Couldn't parse target URL:", err)
		return route
	}

	route.target = lbRemote
	route.query = lbRemote.RawQuery
	if plan := spec.dnsDiscovery.Load(); plan != nil && host != allHostsDownURL {
		route.authorityHost = plan.target.Host
		route.discovered = true
		route.selection = sel
	}
	return route
}

var (
	onceStartAllHostsDown sync.Once

	allHostsDownURL string
)

// TykNewSingleHostReverseProxy returns a new ReverseProxy that rewrites
// URLs to the scheme, host, and base path provided in target. If the
// target's path is "/base" and the incoming request was for "/dir",
// the target request will be for /base/dir. This version modifies the
// stdlib version by also setting the host to the target, this allows
// us to work with heroku and other such providers
func (gw *Gateway) TykNewSingleHostReverseProxy(target *url.URL, spec *APISpec, logger *logrus.Entry) *ReverseProxy {
	onceStartAllHostsDown.Do(func() {
		handler := func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "all hosts are down", http.StatusServiceUnavailable)
		}
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			panic(err)
		}
		server := &http.Server{
			Handler:        http.HandlerFunc(handler),
			ReadTimeout:    1 * time.Second,
			WriteTimeout:   1 * time.Second,
			MaxHeaderBytes: 1 << 20,
		}
		allHostsDownURL = "http://" + listener.Addr().String()
		go func() {
			panic(server.Serve(listener))
		}()
	})

	if logger == nil {
		logger = log.NewEntry()
	}

	logger = logger.WithField("mw", "ReverseProxy")

	targetQuery := target.RawQuery
	director := func(req *http.Request) {
		logger := logger
		spec := spec
		target := target
		gw := gw

		route := gw.resolveUpstreamTarget(req, spec, logger, target, targetQuery)
		target, targetQuery, authorityHost := route.target, route.query, route.authorityHost

		targetToUse := target

		if spec.URLRewriteEnabled && req.Context().Value(ctx.RetainHost) == true {
			logger.Debug("Detected host rewrite, overriding target")
			tmpTarget, err := url.Parse(req.URL.String())
			if err != nil {
				logger.Error("Failed to parse URL! Err: ", err)
			} else {
				// Specifically override with a URL rewrite
				targetToUse = tmpTarget
			}
		}

		// No override, and no load balancing? Use the existing target

		// if this is false, there was an url rewrite, thus we
		// don't want to do anything to the path - req.URL is
		// already final.
		if targetToUse == target {
			req.URL.Scheme = targetToUse.Scheme
			req.URL.Host = targetToUse.Host

			// MCP/OAuth discovery probes (RFC 9728, RFC 8414) live at the
			// upstream host root, never under the resource path. When the
			// configured upstream URL embeds a path (e.g. https://x/v1/mcp),
			// joining it with /.well-known/... would route discovery to the
			// wrong location and break the OAuth dance for remote MCP
			// upstreams. For MCP APIs only, route those probes to the host
			// root.
			joinPath := targetToUse.Path
			if spec.IsMCP() && joinPath != "" && joinPath != "/" && mcp.IsHostRootDiscoveryPath(req.URL.Path) {
				logger.Debug("MCP discovery path detected; routing to upstream host root")
				joinPath = ""
			}

			req.URL.Path = singleJoiningSlash(joinPath, req.URL.Path, spec.Proxy.DisableStripSlash)
			if req.URL.RawPath != "" {
				req.URL.RawPath = singleJoiningSlash(joinPath, req.URL.RawPath, spec.Proxy.DisableStripSlash)
			}
		}

		if route.discovered {
			markUpstream(req, upstreamMark{
				h2c:        strings.EqualFold(req.URL.Scheme, "h2c"),
				discovered: targetToUse == target,
				selection:  route.selection,
			})
		}

		if !spec.Proxy.PreserveHostHeader {
			req.Host = targetToUse.Host

			if authorityHost != "" && targetToUse == target {
				req.Host = authorityHost
			}
		}

		if targetQuery == "" || req.URL.RawQuery == "" {
			req.URL.RawQuery = targetQuery + req.URL.RawQuery
		} else {
			req.URL.RawQuery = targetQuery + "&" + req.URL.RawQuery
		}
		if _, ok := req.Header[header.UserAgent]; !ok {
			// Set Tyk's own default user agent. Without
			// this line, we would get the net/http default.
			req.Header.Set(header.UserAgent, defaultUserAgent)
		}

		if spec.GlobalConfig.HttpServerOptions.SkipTargetPathEscaping {
			// force RequestURI to skip escaping if API's proxy is set for this
			// if we set opaque here it will force URL.RequestURI to skip escaping
			if req.URL.RawPath != "" {
				req.URL.Opaque = req.URL.RawPath
			}
		} else if req.URL.RawPath == req.URL.Path {
			// this should force URL to do escaping
			req.URL.RawPath = ""
		}

		switch req.URL.Scheme {
		case "ws":
			req.URL.Scheme = "http"
		case "wss":
			req.URL.Scheme = "https"
		}
	}

	proxy := &ReverseProxy{
		Director:      director,
		TykAPISpec:    spec,
		FlushInterval: time.Duration(spec.GlobalConfig.HttpServerOptions.FlushInterval) * time.Millisecond,
		logger:        logger,
		// CheckOrigin is set for each handshake in handleGraphQL, because it
		// must check the inbound request, not the request rewritten for the
		// upstream.
		wsUpgrader: websocket.Upgrader{},
		sp: sync.Pool{
			New: func() interface{} {
				buffer := make([]byte, 32*1024)
				return &buffer
			},
		},
		Gw: gw,
	}
	proxy.ErrorHandler.BaseMiddleware = &BaseMiddleware{Spec: spec, Proxy: proxy, Gw: gw}
	return proxy
}

// ReverseProxy is an HTTP Handler that takes an incoming request and
// sends it to another server, proxying the response back to the
// client.
type ReverseProxy struct {
	// Director must be a function which modifies
	// the request into a new request to be sent
	// using Transport. Its response is then copied
	// back to the original client unmodified.
	Director func(*http.Request)

	// The transport used to perform proxy requests.
	// If nil, http.DefaultTransport is used.
	Transport http.RoundTripper

	// FlushInterval specifies the flush interval
	// to flush to the client while copying the
	// response body.
	// If zero, no periodic flushing is done.
	FlushInterval time.Duration

	// TLSClientConfig specifies the TLS configuration to use for 'wss'.
	// If nil, the default configuration is used.
	TLSClientConfig *tls.Config

	// wsUpgrader takes care of upgrading the incoming connection
	// to a websocket connection.
	wsUpgrader websocket.Upgrader

	TykAPISpec   *APISpec
	ErrorHandler ErrorHandler

	logger *logrus.Entry
	sp     sync.Pool
	Gw     *Gateway `json:"-"`
}

var idleConnTimeout = 90

func (p *ReverseProxy) defaultTransport(dialTimeout float64) *http.Transport {
	if dialTimeout == 0 {
		dialTimeout = 30.0
	}

	log.Debug("Setting timeout for outbound request to: ", dialTimeout)

	dialer := &net.Dialer{
		Timeout:   time.Duration(dialTimeout * float64(time.Second)),
		KeepAlive: 30 * time.Second,
		DualStack: true,
	}
	dialContextFunc := dialer.DialContext
	if p.Gw.dnsCacheManager.IsCacheEnabled() {
		dialContextFunc = p.Gw.dnsCacheManager.WrapDialer(dialer)
	}

	if p.Gw.dialCtxFn != nil {
		dialContextFunc = p.Gw.dialCtxFn
	}

	transport := &http.Transport{
		DialContext:         dialContextFunc,
		MaxIdleConns:        p.Gw.GetConfig().MaxIdleConns,
		MaxIdleConnsPerHost: p.Gw.GetConfig().MaxIdleConnsPerHost, // default is 100
		IdleConnTimeout:     time.Duration(idleConnTimeout) * time.Second,

		// ResponseHeaderTimeout logic moved to roundtrippers.HeadersTimeout decorator.
		// It was colliding with the enforced (endpoint-level/api-level) timeout.
		// @see https://tyktech.atlassian.net/browse/TT-17873
		ResponseHeaderTimeout: time.Duration(0),
		TLSHandshakeTimeout:   10 * time.Second,
	}

	return transport
}

// augmentMCPWWWAuthenticate rewrites the upstream's `WWW-Authenticate`
// header so its `resource_metadata=` parameter points at the gateway-
// served PRM URL instead of the upstream's. MCP clients (mcp-remote,
// Claude Desktop) follow that URL to learn which authorization server
// protects the resource — and validate the doc's `resource` field
// against the URL the client actually connected to (RFC 9728 §3.3).
// Pointing them at the upstream's PRM (the default for spec-compliant
// upstreams like Notion) makes that origin check fail, so we substitute
// the gateway URL whenever PRM mirror mode is active for the API.
//
// If the upstream's challenge has no `resource_metadata=` at all (e.g.
// Atlassian Rovo as of 2026-Q2), we append one. Either way the client
// ends up pointed at our PRM endpoint.
//
// `inboundReq` must be the original inbound request (pre-director), so we
// can build the metadata URL from the gateway's scheme/host — not the
// upstream's, which is what `res.Request` carries after the proxy
// director rewrites the URL.
//
// No-op for non-MCP-managed APIs, non-401 responses, or APIs without PRM
// configured.
func augmentMCPWWWAuthenticate(res *http.Response, inboundReq *http.Request, spec *APISpec) {
	if res == nil || res.StatusCode != http.StatusUnauthorized {
		return
	}
	if spec == nil || !spec.IsMCPManaged() {
		return
	}
	prm := spec.GetPRMConfig()
	if prm == nil {
		return
	}
	existing := res.Header.Get(header.WWWAuthenticate)
	if existing == "" {
		return
	}
	if inboundReq == nil {
		return
	}

	var origin string
	if inboundReq.Host != "" {
		origin = advertisedOriginForSpec(inboundReq, spec)
	} else if inboundReq.URL != nil {
		origin = httputil.ForwardedScheme(inboundReq) + "://" + inboundReq.URL.Host
	}
	listen := strings.TrimRight(spec.Proxy.ListenPath, "/")
	prmURL := origin + "/.well-known/oauth-protected-resource" + listen

	res.Header.Set(header.WWWAuthenticate, replaceOrAppendResourceMetadata(existing, prmURL))
}

// replaceOrAppendResourceMetadata returns a `WWW-Authenticate` value with
// its `resource_metadata="…"` parameter set to `prmURL`. If the parameter
// is already present (regardless of value), it's substituted in place;
// otherwise the parameter is appended.
func replaceOrAppendResourceMetadata(headerValue, prmURL string) string {
	rxResourceMetadata := regexp.MustCompile(`(?i)resource_metadata="[^"]*"`)
	replacement := fmt.Sprintf(`resource_metadata="%s"`, prmURL)
	if rxResourceMetadata.MatchString(headerValue) {
		return rxResourceMetadata.ReplaceAllString(headerValue, replacement)
	}
	return headerValue + ", " + replacement
}

func singleJoiningSlash(targetPath, subPath string, disableStripSlash bool) string {
	if disableStripSlash && (len(subPath) == 0 || subPath == "/") {
		return targetPath
	}

	targetPath = strings.TrimRight(targetPath, "/")
	subPath = strings.TrimLeft(subPath, "/")

	if len(subPath) > 0 {
		return targetPath + "/" + subPath
	}
	return targetPath
}

func removeDuplicateCORSHeader(dst, src http.Header) {
	for _, v := range corsHeaders {
		keyName := http.CanonicalHeaderKey(v)
		if val := dst.Get(keyName); val != "" {
			src.Del(keyName)
		}
	}
}

func copyHeader(dst, src http.Header, ignoreCanonical bool) {

	removeDuplicateCORSHeader(dst, src)

	for k, vv := range src {
		if ignoreCanonical {
			dst[k] = append(dst[k], vv...)
			continue
		}
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

func addCustomHeader(h http.Header, key string, value []string, ignoreCanonical bool) {
	if ignoreCanonical {
		h[key] = append(h[key], value...)
	} else {
		for _, v := range value {
			h.Add(key, v)
		}
	}

}

func setCustomHeader(h http.Header, key string, value string, ignoreCanonical bool) {
	if ignoreCanonical {
		h[key] = []string{value}
	} else {
		h.Set(key, value)
	}
}

// setCustomHeaderMultipleValues accepts multiple values for a key header and append it
func setCustomHeaderMultipleValues(h http.Header, key string, values []string, ignoreCanonical bool) {
	for _, value := range values {
		if ignoreCanonical {
			h[key] = append(h[key], value)
		} else {
			h.Add(key, value)
		}
	}
}

func cloneHeader(h http.Header) http.Header {
	h2 := make(http.Header, len(h))
	for k, vv := range h {
		vv2 := make([]string, len(vv))
		copy(vv2, vv)
		h2[k] = vv2
	}
	return h2
}

// Hop-by-hop headers. These are removed when sent to the backend.
// http://www.w3.org/Protocols/rfc2616/rfc2616-sec13.html
var hopHeaders = []string{
	"Connection",
	"Proxy-Connection", // non-standard but still sent by libcurl and rejected by e.g. google
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",      // canonicalized version of "TE"
	"Trailer", // not Trailers per URL above; http://www.rfc-editor.org/errata_search.php?eid=4522
	"Transfer-Encoding",
	"Upgrade",
}

func (p *ReverseProxy) ServeHTTP(rw http.ResponseWriter, req *http.Request) ProxyResponse {
	startTime := time.Now()
	p.logger.WithField("ts", startTime.UnixNano()).Debug("Started")

	resp := p.WrappedServeHTTP(rw, req, recordDetail(req, p.TykAPISpec))

	finishTime := time.Since(startTime)
	p.logger.WithField("ns", finishTime.Nanoseconds()).Debug("Finished")

	// make response body to be nopCloser and re-readable before serve it through chain of middlewares
	nopCloseResponseBody(resp.Response)

	return resp
}

func (p *ReverseProxy) ServeHTTPForCache(rw http.ResponseWriter, req *http.Request) ProxyResponse {
	startTime := time.Now()
	p.logger.WithField("ts", startTime.UnixNano()).Debug("Started")

	resp := p.WrappedServeHTTP(rw, req, true)
	nopCloseResponseBody(resp.Response)
	finishTime := time.Since(startTime)
	p.logger.WithField("ns", finishTime.Nanoseconds()).Debug("Finished")

	return resp
}

func proxyTimeout(spec *APISpec) float64 {
	const defaultProxyTimeout float64 = 30
	if spec.GlobalConfig.ProxyDefaultTimeout > 0 {
		return spec.GlobalConfig.ProxyDefaultTimeout
	}
	return defaultProxyTimeout
}

// GetEnforcedTimeoutSettings returns the enforced timeout for the current request by checking
// timeouts in priority order: endpoint-level timeout first, then API-level timeout, returning
// 0 and false if neither is configured or enabled.
func (p *ReverseProxy) GetEnforcedTimeoutSettings(spec *APISpec, req *http.Request) (time.Duration, bool) {
	if !spec.EnforcedTimeoutEnabled {
		return 0, false
	}

	vInfo, _ := spec.Version(req)
	versionPaths := spec.RxPaths[vInfo.Name]
	urlSpec, found := spec.FindSpecMatchesStatus(req, versionPaths, HardTimeout)
	if found {
		if urlSpec.HardTimeout.TimeoutDuration > 0 {
			return time.Duration(urlSpec.HardTimeout.TimeoutDuration), true
		} else if urlSpec.HardTimeout.TimeOut > 0 {
			return time.Duration(urlSpec.HardTimeout.TimeOut) * time.Second, true
		}
	}

	if !vInfo.GlobalEnforceTimeoutDisabled && vInfo.GlobalEnforceTimeout != 0 {
		return time.Duration(vInfo.GlobalEnforceTimeout), true
	}

	return 0, false
}

func (p *ReverseProxy) CheckHeaderInRemoveList(hdr string, spec *APISpec, req *http.Request) bool {
	vInfo, _ := spec.Version(req)
	versionPaths := spec.RxPaths[vInfo.Name]
	for _, gdKey := range vInfo.GlobalHeadersRemove {
		if strings.ToLower(gdKey) == strings.ToLower(hdr) {
			return true
		}
	}

	// Check path config
	if found, meta := spec.CheckSpecMatchesStatus(req, versionPaths, HeaderInjected); found {
		hmeta := meta.(*apidef.HeaderInjectionMeta)
		for _, gdKey := range hmeta.DeleteHeaders {
			if strings.ToLower(gdKey) == strings.ToLower(hdr) {
				return true
			}
		}
	}

	return false
}

func (p *ReverseProxy) CheckCircuitBreakerEnforced(spec *APISpec, req *http.Request) (bool, *ExtendedCircuitBreakerMeta) {
	if !spec.CircuitBreakerEnabled {
		return false, nil
	}

	versionInfo, _ := spec.Version(req)
	versionPaths := spec.RxPaths[versionInfo.Name]
	found, meta := spec.CheckSpecMatchesStatus(req, versionPaths, CircuitBreaker)
	if found {
		exMeta := meta.(*ExtendedCircuitBreakerMeta)
		p.logger.Debug("CB Enforced for path: ", *exMeta)
		return true, exMeta
	}

	return false, nil
}

func proxyFromAPI(api *APISpec) func(*http.Request) (*url.URL, error) {
	return func(req *http.Request) (*url.URL, error) {
		if api != nil && api.Proxy.Transport.ProxyURL != "" {
			return url.Parse(api.Proxy.Transport.ProxyURL)
		}
		return http.ProxyFromEnvironment(req)
	}
}

func tlsClientConfig(s *APISpec, gw *Gateway) *tls.Config {
	// Explicit cipher settings below overwrite the legacy defaults.
	config := crypto.ClientTLSDefaults(&tls.Config{})

	if s.Protocol == "tls" || s.Protocol == "tcp" {
		targetURL, err := url.Parse(s.Proxy.TargetURL)
		if err != nil {
			targetURL, err = url.Parse("tcp://" + s.Proxy.TargetURL)
			if err != nil {
				mainLog.WithError(err).Error("Error parsing target URL")
			}
		}

		if targetURL != nil {
			var tlsCertificates []tls.Certificate
			if cert := gw.getUpstreamCertificate(targetURL.Host, s); cert != nil {
				mainLog.Debug("Found upstream mutual TLS certificate")
				tlsCertificates = []tls.Certificate{*cert}
			}

			config.Certificates = tlsCertificates
		}
	}

	if s.GlobalConfig.ProxySSLInsecureSkipVerify {
		config.InsecureSkipVerify = true
	}

	if s.Proxy.Transport.SSLInsecureSkipVerify {
		config.InsecureSkipVerify = true
	}

	if s.GlobalConfig.ProxySSLMinVersion > 0 {
		config.MinVersion = s.GlobalConfig.ProxySSLMinVersion
	}

	if s.Proxy.Transport.SSLMinVersion > 0 {
		config.MinVersion = s.Proxy.Transport.SSLMinVersion
	}

	if s.GlobalConfig.ProxySSLMaxVersion > 0 {
		config.MaxVersion = s.GlobalConfig.ProxySSLMaxVersion
	}

	if s.Proxy.Transport.SSLMaxVersion > 0 {
		config.MaxVersion = s.Proxy.Transport.SSLMaxVersion
	}

	if len(s.GlobalConfig.ProxySSLCipherSuites) > 0 {
		config.CipherSuites = getCipherAliases(s.GlobalConfig.ProxySSLCipherSuites)
	}

	if len(s.Proxy.Transport.SSLCipherSuites) > 0 {
		config.CipherSuites = getCipherAliases(s.Proxy.Transport.SSLCipherSuites)
	}

	if !s.GlobalConfig.ProxySSLDisableRenegotiation {
		config.Renegotiation = tls.RenegotiateFreelyAsClient
	}

	return config
}

func (p *ReverseProxy) httpTransport(dialTimeout float64, req *http.Request, outReq *http.Request) *TykRoundTripper {
	p.logger.Debug("Creating new transport")
	transport := p.defaultTransport(dialTimeout) // modifies a newly created transport
	// Explicit cipher settings below overwrite the legacy defaults.
	transport.TLSClientConfig = crypto.ClientTLSDefaults(&tls.Config{})
	transport.Proxy = proxyFromAPI(p.TykAPISpec)

	if p.Gw.GetConfig().ProxySSLInsecureSkipVerify {
		transport.TLSClientConfig.InsecureSkipVerify = true
	}

	if p.TykAPISpec.Proxy.Transport.SSLInsecureSkipVerify {
		transport.TLSClientConfig.InsecureSkipVerify = true
	}

	// When request routed through the proxy `DialTLS` is not used, and only VerifyPeerCertificate is supported
	// The reason behind two separate checks is that `DialTLS` supports specifying public keys per hostname, and `VerifyPeerCertificate` only global ones, e.g. `*`
	if proxyURL, _ := transport.Proxy(req); proxyURL != nil {
		p.logger.Debug("Detected proxy: " + proxyURL.String())
		transport.TLSClientConfig.VerifyPeerCertificate = p.Gw.verifyPeerCertificatePinnedCheck(p.TykAPISpec, transport.TLSClientConfig)

		if transport.TLSClientConfig.VerifyPeerCertificate != nil {
			p.logger.Debug("Certificate pinning check is enabled")
		}
	} else {
		transport.DialTLS = p.Gw.customDialTLSCheck(p.TykAPISpec, transport.TLSClientConfig)
	}

	if p.TykAPISpec.GlobalConfig.ProxySSLMinVersion > 0 {
		transport.TLSClientConfig.MinVersion = p.TykAPISpec.GlobalConfig.ProxySSLMinVersion
	}

	if p.TykAPISpec.Proxy.Transport.SSLMinVersion > 0 {
		transport.TLSClientConfig.MinVersion = p.TykAPISpec.Proxy.Transport.SSLMinVersion
	}

	if p.TykAPISpec.GlobalConfig.ProxySSLMaxVersion > 0 {
		transport.TLSClientConfig.MaxVersion = p.TykAPISpec.GlobalConfig.ProxySSLMaxVersion
	}

	if p.TykAPISpec.Proxy.Transport.SSLMaxVersion > 0 {
		transport.TLSClientConfig.MaxVersion = p.TykAPISpec.Proxy.Transport.SSLMaxVersion
	}

	if len(p.TykAPISpec.GlobalConfig.ProxySSLCipherSuites) > 0 {
		transport.TLSClientConfig.CipherSuites = getCipherAliases(p.TykAPISpec.GlobalConfig.ProxySSLCipherSuites)
	}

	if len(p.TykAPISpec.Proxy.Transport.SSLCipherSuites) > 0 {
		transport.TLSClientConfig.CipherSuites = getCipherAliases(p.TykAPISpec.Proxy.Transport.SSLCipherSuites)
	}

	if !p.Gw.GetConfig().ProxySSLDisableRenegotiation {
		transport.TLSClientConfig.Renegotiation = tls.RenegotiateFreelyAsClient
	}

	transport.DisableKeepAlives = p.TykAPISpec.GlobalConfig.ProxyCloseConnections

	if p.Gw.GetConfig().ProxyEnableHttp2 {
		http2.ConfigureTransport(transport)
	}

	p.logger.Debug("Out request url: ", outReq.URL.String())

	if rt := p.h2cRoundTripper(outReq, transport); rt != nil {
		return rt
	}

	return &TykRoundTripper{transport: transport}
}

func (p *ReverseProxy) h2cRoundTripper(outReq *http.Request, transport *http.Transport) *TykRoundTripper {
	hasH2C, hasOther := upstreamSchemes(p.TykAPISpec)
	if outReq.URL.Scheme != "h2c" && !hasH2C {
		return nil
	}

	if hasH2C && hasOther {
		p.logger.Warning("[PROXY] Target list mixes h2c:// with another scheme; each target keeps the protocol it was declared with")
	}

	p.logger.Info("Enabling h2c mode")
	var dialer net.Dialer
	rt := newH2CRoundTripper(p.TykAPISpec, transport, dialer.DialContext)
	rt.h2cOnly = hasH2C && !hasOther
	return rt
}

func (p *ReverseProxy) setCommonNameVerifyPeerCertificate(tlsConfig *tls.Config, hostName string) {
	tlsConfig.InsecureSkipVerify = true

	// if verifyPeerCertificate was set previously, make sure it is also executed
	prevFunc := tlsConfig.VerifyPeerCertificate
	tlsConfig.VerifyPeerCertificate = func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
		if prevFunc != nil {
			err := prevFunc(rawCerts, verifiedChains)
			if err != nil {
				p.logger.Error("Failed to verify server certificate: " + err.Error())
				return err
			}
		}

		// followed https://github.com/golang/go/issues/21971#issuecomment-332693931
		certs := make([]*x509.Certificate, len(rawCerts))
		for i, asn1Data := range rawCerts {
			cert, err := x509.ParseCertificate(asn1Data)
			if err != nil {
				return errors.New("failed to parse certificate from server: " + err.Error())
			}
			certs[i] = cert
		}

		if !p.TykAPISpec.Proxy.Transport.SSLInsecureSkipVerify && !p.Gw.GetConfig().ProxySSLInsecureSkipVerify {
			opts := x509.VerifyOptions{
				Roots:         tlsConfig.RootCAs,
				CurrentTime:   time.Now(),
				DNSName:       "", // <- skip hostname verification
				Intermediates: x509.NewCertPool(),
			}

			for i, cert := range certs {
				if i == 0 {
					continue
				}
				opts.Intermediates.AddCert(cert)
			}
			_, err := certs[0].Verify(opts)
			if err != nil {
				p.logger.Error("Failed to verify server certificate: " + err.Error())
				return err
			}
		}

		return validateCommonName(hostName, certs[0])
	}
}

func isInternalLoop(r *http.Request) bool {
	if r.URL == nil {
		return false
	}

	hasInternalHeader := r.Header.Get(apidef.TykInternalApiHeader) != ""

	return r.URL.Scheme == "tyk" || r.URL.Scheme == "tyk-internal" || hasInternalHeader
}

func internalLoopRoundTripperMiddleware(gw *Gateway, logger *logrus.Entry) roundtrippers.Middleware {
	return func(next roundtrippers.RoundTripper) roundtrippers.RoundTripper {
		return roundtrippers.RoundTripperFn(func(r *http.Request) (*http.Response, error) {
			if !isInternalLoop(r) {
				return next.RoundTrip(r)
			}

			r.Header.Del(apidef.TykInternalApiHeader)

			handler, _, found := gw.findInternalHTTPHandlerForLoop(r.Host, nil, r)

			if !found {
				logger.WithField("looping_url", "tyk://"+r.Host).Error("Couldn't detect target")
				return nil, errors.New("handler could")
			}

			logger.WithField("looping_url", "tyk://"+r.Host).Debug("Executing request on internal route")

			return handleInMemoryLoop(handler, r)
		})
	}
}

type TykRoundTripper struct {
	transport    *http.Transport
	h2ctransport *http2.Transport
	h2cUnowned   *http2.Transport
	h2cOnly      bool
}

const defaultH2CIdleConnTimeout = 90 * time.Second

func newH2CRoundTripper(spec *APISpec, transport *http.Transport, dial func(dialCtx context.Context, network, addr string) (net.Conn, error)) *TykRoundTripper {
	rt := &TykRoundTripper{transport: transport}

	rt.h2ctransport = newH2CTransport(func(dialCtx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
		conn, err := dial(dialCtx, network, addr)
		if err != nil {
			return nil, err
		}
		mark, _ := upstreamMarkFrom(dialCtx)
		return upstreamDrainRegistry(spec).track(addr, conn, mark.selection)
	})
	rt.h2cUnowned = newH2CTransport(func(dialCtx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
		return dial(dialCtx, network, addr)
	})

	return rt
}

func newH2CTransport(dial func(context.Context, string, string, *tls.Config) (net.Conn, error)) *http2.Transport {
	return &http2.Transport{
		DialTLSContext:  dial,
		AllowHTTP:       true,
		IdleConnTimeout: defaultH2CIdleConnTimeout,
	}
}

func (rt *TykRoundTripper) h2cFor(mark upstreamMark, marked bool) *http2.Transport {
	if marked && !mark.discovered && rt.h2cUnowned != nil {
		return rt.h2cUnowned
	}
	return rt.h2ctransport
}

func (rt *TykRoundTripper) Retire() {
	if rt == nil {
		return
	}

	if rt.transport != nil {
		rt.transport.DisableKeepAlives = true
		rt.transport.CloseIdleConnections()
	}
	if rt.h2ctransport != nil {
		rt.h2ctransport.CloseIdleConnections()
	}
	if rt.h2cUnowned != nil {
		rt.h2cUnowned.CloseIdleConnections()
	}
}

type upstreamMarkKey struct{}

type upstreamMark struct {
	h2c        bool
	discovered bool
	selection  upstreamSelection
}

func markUpstream(r *http.Request, mark upstreamMark) {
	core.SetContext(r, context.WithValue(r.Context(), upstreamMarkKey{}, mark))
}

func markFinalScheme(r *http.Request) {
	h2c := strings.EqualFold(r.URL.Scheme, "h2c")
	mark, marked := upstreamMarkOf(r)
	if marked && mark.h2c == h2c {
		return
	}
	mark.h2c = h2c
	markUpstream(r, mark)
}

func upstreamMarkOf(r *http.Request) (upstreamMark, bool) {
	return upstreamMarkFrom(r.Context())
}

func upstreamMarkFrom(reqCtx context.Context) (upstreamMark, bool) {
	mark, marked := reqCtx.Value(upstreamMarkKey{}).(upstreamMark)
	return mark, marked
}

func (rt *TykRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	if rt.h2ctransport == nil {
		return rt.transport.RoundTrip(r)
	}

	mark, marked := upstreamMarkOf(r)
	if mark.h2c || (!marked && rt.h2cOnly) {
		return rt.h2cFor(mark, marked).RoundTrip(r)
	}

	return rt.transport.RoundTrip(r)
}

const (
	checkIdleMemConnInterval = 5 * time.Minute
	maxIdleMemConnDuration   = time.Minute
	inMemNetworkName         = "in-mem-network"
	inMemNetworkType         = "memu"
)

type memConnProvider struct {
	listener net.Listener
	provider *memconn.Provider
	expireAt time.Time
}

var memConnProviders = &struct {
	mtx sync.RWMutex
	m   map[string]*memConnProvider
}{
	m: make(map[string]*memConnProvider),
}

// cleanIdleMemConnProvidersEagerly deletes idle memconn.Provider instances and
// closes the underlying listener to free resources.
func cleanIdleMemConnProvidersEagerly(pointInTime time.Time) {
	memConnProviders.mtx.Lock()
	defer memConnProviders.mtx.Unlock()

	for host, mp := range memConnProviders.m {
		if mp.expireAt.Before(pointInTime) {
			delete(memConnProviders.m, host)
			// on listener.Close http.Serve will return with error and stop goroutine
			_ = mp.listener.Close()
		}
	}
}

// cleanIdleMemConnProviders checks memconn.Provider instances periodically and
// deletes idle ones.
func cleanIdleMemConnProviders(ctx context.Context) {
	ticker := time.NewTicker(checkIdleMemConnInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cleanIdleMemConnProvidersEagerly(time.Now())
		}
	}
}

// getMemConnProvider return the cached memconn.Provider, if it's available in the cache.
func getMemConnProvider(addr string) (*memconn.Provider, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}

	memConnProviders.mtx.RLock()
	defer memConnProviders.mtx.RUnlock()

	p, ok := memConnProviders.m[host]
	if !ok {
		return nil, fmt.Errorf("no provider found for: %s", addr)
	}

	return p.provider, nil
}

// createMemConnProviderIfNeeded creates a new memconn.Provider and net.Listener
// for the given host.
func createMemConnProviderIfNeeded(handler http.Handler, r *http.Request) error {
	memConnProviders.mtx.Lock()
	defer memConnProviders.mtx.Unlock()

	p, ok := memConnProviders.m[r.Host]
	if ok {
		// Clean the providers and close its listener, if it is idle for a while.
		p.expireAt = time.Now().Add(maxIdleMemConnDuration)
		return nil
	}

	provider := &memconn.Provider{}
	// start in mem listener
	lis, err := provider.Listen(inMemNetworkType, inMemNetworkName)
	if err != nil {
		return err
	}

	// start http server with in mem listener
	// Note: do not try to use http.Server it is working only with mux
	mux := http.NewServeMux()
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, wrappingHandlerReq *http.Request) {
		reqWithPropagatedContext := wrappingHandlerReq.WithContext(r.Context())
		handler.ServeHTTP(w, reqWithPropagatedContext)
	}))

	go func() { _ = http.Serve(lis, mux) }()

	memConnProviders.m[r.Host] = &memConnProvider{
		listener: lis,
		provider: provider,
		expireAt: time.Now().Add(maxIdleMemConnDuration),
	}
	return nil
}

// memConnClient is used to make request to internal APIs.
var memConnClient = &http.Client{
	Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			provider, err := getMemConnProvider(addr)
			if err != nil {
				return nil, err
			}
			return provider.DialContext(ctx, inMemNetworkType, inMemNetworkName)
		},
	},
}

func handleInMemoryLoop(handler http.Handler, r *http.Request) (resp *http.Response, err error) {
	err = createMemConnProviderIfNeeded(handler, r)
	if err != nil {
		return nil, err
	}

	r.URL.Scheme = "http"
	return memConnClient.Do(r)
}

func (p *ReverseProxy) handleOutboundRequest(
	roundTripper http.RoundTripper,
	inreq, outreq *http.Request,
	w http.ResponseWriter,
) (res *http.Response, hijacked bool, latency time.Duration, err error) {

	begin := time.Now()
	defer func() {
		latency = time.Since(begin)
	}()

	if p.TykAPISpec.GraphQL.Enabled {
		res, hijacked, err = p.handleGraphQL(roundTripper, inreq, outreq, w)
		return
	}

	res, err = p.sendRequestToUpstream(roundTripper, outreq)
	return
}

func isCORSPreflight(r *http.Request) bool {
	return r.Method == http.MethodOptions
}

// handleGraphQL serves a GraphQL request. inreq is the request as the Gateway
// received it, and outreq is the same request rewritten for the upstream.
func (p *ReverseProxy) handleGraphQL(roundTripper http.RoundTripper, inreq, outreq *http.Request, w http.ResponseWriter) (res *http.Response, hijacked bool, err error) {
	isWebSocketUpgrade := ctxGetGraphQLIsWebSocketUpgrade(outreq)
	needsEngine := needsGraphQLExecutionEngine(p.TykAPISpec)

	requestHeadersRewrite := make(map[string]apidef.RequestHeadersRewriteConfig)
	for key, value := range p.TykAPISpec.GraphQL.Proxy.RequestHeadersRewrite {
		// Resolved here, once, because these are the only header values the graph engine
		// adds that no header modifier sees: the transport applies them itself, after the
		// engine has already finalised the fetch headers.
		//
		// Nothing else on this path resolves variables any more. Upstream headers of the
		// engine, global and per data source alike, are resolved by the header modifier
		// while the fetch input is built, which is what the subscription connection key is
		// computed from (TT-17921). A round tripper that walked the outgoing headers
		// instead used to sit here, and it ran too late for that key, collapsed multi
		// value headers and expanded variables inside header values the caller had sent.
		value.Value = p.Gw.ReplaceTykVariables(outreq, value.Value, false)
		// Use the canonical format of the MIME header key.
		requestHeadersRewrite[textproto.CanonicalMIMEHeaderKey(key)] = value
	}
	wsUpgrader := &p.wsUpgrader
	if isWebSocketUpgrade {
		// Browsers don't apply CORS to WebSocket handshakes, so Tyk's CORS
		// middleware doesn't protect them. Check the inbound request's Origin:
		// the outbound request carries the upstream's Host.
		upgrader := p.wsUpgrader
		upgrader.CheckOrigin = func(*http.Request) bool {
			return p.TykAPISpec.webSocketOriginAllowed(inreq)
		}
		wsUpgrader = &upgrader
	}

	res, hijacked, err = p.TykAPISpec.GraphEngine.HandleReverseProxy(graphengine.ReverseProxyParams{
		RoundTripper:       roundTripper,
		ResponseWriter:     w,
		OutRequest:         outreq,
		WebSocketUpgrader:  wsUpgrader,
		NeedsEngine:        needsEngine,
		IsCORSPreflight:    isCORSPreflight(outreq),
		IsWebSocketUpgrade: isWebSocketUpgrade,
		HeadersConfig: graphengine.ReverseProxyHeadersConfig{
			ProxyOnly: graphengine.ProxyOnlyHeadersConfig{
				UseImmutableHeaders:   p.TykAPISpec.GraphQL.Proxy.Features.UseImmutableHeaders,
				RequestHeadersRewrite: requestHeadersRewrite,
			},
		},
	})
	if err != nil {
		return nil, hijacked, err
	}

	// If the response is nil, then we are dealing with the legacy v1 engine, so we will do a regular proxy.
	// This should only apply when the connection was not hijacked (= upgraded to websocket).
	if res == nil && !hijacked {
		res, err = p.sendRequestToUpstream(roundTripper, outreq)
		return
	}

	return res, hijacked, err
}

func (p *ReverseProxy) sendRequestToUpstream(roundTripper http.RoundTripper, outreq *http.Request) (res *http.Response, err error) {
	return roundTripper.RoundTrip(outreq)
}

func (p *ReverseProxy) WrappedServeHTTP(rw http.ResponseWriter, req *http.Request, withCache bool) ProxyResponse {
	if trace.IsEnabled() {
		span, ctx := trace.Span(req.Context(), req.URL.Path)
		defer span.Finish()
		ext.SpanKindRPCClient.Set(span)
		req = req.WithContext(ctx)
	}
	var roundTripper *TykRoundTripper

	reqCtx := req.Context()
	if cn, ok := rw.(http.CloseNotifier); ok {
		var cancel context.CancelFunc
		reqCtx, cancel = context.WithCancel(reqCtx)
		defer cancel()
		notifyChan := cn.CloseNotify()
		go func() {
			select {
			case <-notifyChan:
				cancel()
			case <-reqCtx.Done():
			}
		}()
	}

	// Do this before we make a shallow copy
	session := ctxGetSession(req)

	outreq := new(http.Request)
	logreq := new(http.Request)

	*outreq = *req // includes shallow copies of maps, but okay
	*logreq = *req

	deepCopyErr := deepCopyBody(req, outreq)
	if deepCopyErr != nil {
		p.logger.Debug("Unable to create deep copy of request, err: ", deepCopyErr)
		p.ErrorHandler.HandleError(rw, logreq, "There was a problem with reading Body of the Request.",
			http.StatusInternalServerError, true)
		return ProxyResponse{}
	}

	// remove context data from the copies
	setContext(outreq, context.Background())
	setContext(logreq, context.Background())

	p.logger.Debug("Upstream request URL: ", req.URL)

	// We need to double set the context for the outbound request to reprocess the target
	if p.TykAPISpec.URLRewriteEnabled && req.Context().Value(ctx.RetainHost) == true {
		p.logger.Debug("Detected host rewrite, notifying director")
		setCtxValue(outreq, ctx.RetainHost, true)
	}

	if req.ContentLength == 0 {
		outreq.Body = nil // Issue 16036: nil Body for http.Transport retries
	}
	outreq = outreq.WithContext(reqCtx)
	setContext(logreq, outreq.Context())

	outreq.Header = cloneHeader(req.Header)
	if trace.IsEnabled() {
		span := opentracing.SpanFromContext(req.Context())
		trace.Inject(p.TykAPISpec.Name, span, outreq.Header)
	}
	p.Director(outreq)
	outreq.Close = false

	p.logger.Debug("Outbound request URL: ", outreq.URL.String())

	reqUpType, outReqUpgrade := p.IsUpgrade(req)

	// See RFC 2616, section 14.10.
	if c := outreq.Header.Get("Connection"); c != "" {
		for _, f := range strings.Split(c, ",") {
			if f = strings.TrimSpace(f); f != "" {
				outreq.Header.Del(f)
			}
		}
	}
	// Remove other hop-by-hop headers to the backend. Especially
	// important is "Connection" because we want a persistent
	// connection, regardless of what the client sent to us.
	for _, h := range hopHeaders {
		hv := outreq.Header.Get(h)
		if hv == "" {
			continue
		}
		if h == "Te" && hv == "trailers" {
			continue
		}
		outreq.Header.Del(h)
		logreq.Header.Del(h)
	}

	if outReqUpgrade {
		outreq.Header.Set("Connection", "Upgrade")
		logreq.Header.Set("Connection", "Upgrade")
		outreq.Header.Set("Upgrade", reqUpType)
		logreq.Header.Set("Upgrade", reqUpType)
	}

	addrs := requestIPHops(req)
	if !p.CheckHeaderInRemoveList(header.XForwardFor, p.TykAPISpec, req) {
		outreq.Header.Set(header.XForwardFor, addrs)
	}

	// Circuit breaker
	breakerEnforced, breakerConf := p.CheckCircuitBreakerEnforced(p.TykAPISpec, req)

	// set up TLS certificates for upstream if needed
	cert := p.Gw.getUpstreamCertificate(outreq.URL.Host, p.TykAPISpec)
	if cert != nil {
		p.logger.Debug("Found upstream mutual TLS certificate")
		// Check upstream certificate expiry
		p.checkUpstreamCertificateExpiry(cert)
	}

	p.TykAPISpec.Lock()
	dialOrHeadersTimeout := proxyTimeout(p.TykAPISpec)
	fallbackHeadersTimeout := time.Duration(dialOrHeadersTimeout) * time.Second

	requestTimeout, isRequestTimeoutEnforced := p.GetEnforcedTimeoutSettings(p.TykAPISpec, outreq)

	// create HTTP transport
	createTransport := p.TykAPISpec.HTTPTransport == nil

	// Check if timeouts are set for this endpoint
	if !createTransport && p.Gw.GetConfig().MaxConnTime != 0 {
		createTransport = time.Since(p.TykAPISpec.HTTPTransportCreated) > time.Duration(p.Gw.GetConfig().MaxConnTime)*time.Second
	}

	if createTransport {
		var oldTransport *TykRoundTripper

		if p.TykAPISpec.HTTPTransport != nil {
			oldTransport = p.TykAPISpec.HTTPTransport
		}

		p.TykAPISpec.HTTPTransport = p.httpTransport(dialOrHeadersTimeout, req, outreq)
		p.TykAPISpec.HTTPTransportCreated = time.Now()

		oldTransport.Retire()
	}

	roundTripper = p.TykAPISpec.HTTPTransport

	if roundTripper.transport != nil && cert != nil {
		roundTripper.transport.TLSClientConfig.Certificates = []tls.Certificate{*cert}
		roundTripper.transport.TLSClientConfig.GetClientCertificate = func(_ *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return cert, nil
		}
	}
	p.TykAPISpec.Unlock()

	if roundTripper.h2ctransport != nil {
		markFinalScheme(outreq)
	}
	if outreq.URL.Scheme == "h2c" {
		outreq.URL.Scheme = "http"
	}

	if p.TykAPISpec.Proxy.Transport.SSLForceCommonNameCheck || p.Gw.GetConfig().SSLForceCommonNameCheck {
		// if proxy is enabled, add CommonName verification in verifyPeerCertificate
		// DialTLS is not executed if proxy is used
		httpTransport := roundTripper.transport

		p.logger.Debug("Using forced SSL CN check")

		if proxyURL, _ := httpTransport.Proxy(req); proxyURL != nil {
			p.logger.Debug("Detected proxy: " + proxyURL.String())
			tlsConfig := httpTransport.TLSClientConfig
			host, _, _ := net.SplitHostPort(outreq.Host)
			p.setCommonNameVerifyPeerCertificate(tlsConfig, host)
		}

	}

	if p.TykAPISpec.IsMCP() && mcpResponseMayBeEdited(req) {
		restrictMCPAcceptEncoding(outreq.Header)
	}

	p.addAuthInfo(outreq, req)

	// do request round trip
	var (
		res             *http.Response
		isHijacked      bool
		upstreamLatency time.Duration
		err             error
	)

	var decoratedRoundTripper = roundtrippers.Combine(
		roundTripper,
		internalLoopRoundTripperMiddleware(p.Gw, p.logger),
		roundtrippers.SkipIf(otel.HTTPRoundTripper, !p.Gw.GetConfig().OpenTelemetry.TracesEnabled()),
		roundtrippers.Timeout(requestTimeout),
		roundtrippers.SkipIf(
			roundtrippers.HeadersTimeout(fallbackHeadersTimeout),
			isRequestTimeoutEnforced,
		),
	)

	if breakerEnforced {
		if !breakerConf.CB.Ready() {
			p.logger.Debug("ON REQUEST: Circuit Breaker is in OPEN state")
			errClass := tykerrors.ClassifyCircuitBreakerError(outreq.URL.Host+outreq.URL.Path, "OPEN")
			ctx.SetErrorClassification(logreq, errClass)
			p.ErrorHandler.HandleError(rw, logreq, "Service temporarily unavailable.", 503, true)
			return ProxyResponse{}
		}
		p.logger.Debug("ON REQUEST: Circuit Breaker is in CLOSED or HALF-OPEN state")

		res, isHijacked, upstreamLatency, err = p.handleOutboundRequest(decoratedRoundTripper, req, outreq, rw)
		if err != nil || res.StatusCode/100 == 5 {
			breakerConf.CB.Fail()
		} else {
			breakerConf.CB.Success()
		}
	} else {
		res, isHijacked, upstreamLatency, err = p.handleOutboundRequest(decoratedRoundTripper, req, outreq, rw)
	}

	if err != nil {
		// Classify the upstream error for structured access logs
		errClass := tykerrors.ClassifyUpstreamError(err, outreq.URL.Host+outreq.URL.Path)
		ctx.SetErrorClassification(logreq, errClass)

		token := ctxGetAuthToken(req)

		var alias string
		if session != nil {
			alias = session.Alias
		}

		p.logger.WithFields(logrus.Fields{
			"prefix":      "proxy",
			"user_ip":     addrs,
			"server_name": outreq.Host,
			"user_id":     p.Gw.obfuscateKey(token),
			"user_name":   alias,
			"org_id":      p.TykAPISpec.OrgID,
			"api_id":      p.TykAPISpec.APIID,
		}).Error("http: proxy error: ", err)

		if strings.HasPrefix(err.Error(), "mock:") {
			p.ErrorHandler.HandleError(rw, logreq, err.Error(), res.StatusCode, true)
			return ProxyResponse{UpstreamLatency: upstreamLatency}
		}

		if strings.Contains(err.Error(), "timeout awaiting response headers") || strings.Contains(err.Error(), "context deadline exceeded") {
			p.ErrorHandler.HandleError(rw, logreq, "Upstream service reached hard timeout.", http.StatusGatewayTimeout, true)

			if p.TykAPISpec.Proxy.ServiceDiscovery.UseDiscoveryService {
				p.logger.Debug("[PROXY] [SERVICE DISCOVERY] Upstream host failed, refreshing host list")
				p.Gw.ServiceCache.Delete(p.TykAPISpec.APIID)
			}
			return ProxyResponse{UpstreamLatency: upstreamLatency}
		}

		if strings.Contains(err.Error(), "context canceled") {
			p.ErrorHandler.HandleError(rw, logreq, "Client closed request", 499, true)
			return ProxyResponse{UpstreamLatency: upstreamLatency}
		}

		if strings.Contains(err.Error(), "no such host") {
			p.ErrorHandler.HandleError(rw, logreq, "Upstream host lookup failed", http.StatusInternalServerError, true)
			return ProxyResponse{UpstreamLatency: upstreamLatency}
		}
		p.ErrorHandler.HandleError(rw, logreq, "There was a problem proxying the request", http.StatusInternalServerError, true)
		return ProxyResponse{UpstreamLatency: upstreamLatency}

	}

	// Note: 5XX classification is handled in SuccessHandler.ServeHTTP() where it
	// has access to the original request context. Setting classification here
	// on logreq would be ineffective since access logs read from the original request.

	if isHijacked {
		return ProxyResponse{UpstreamLatency: upstreamLatency}
	}

	_, upgrade := p.IsUpgrade(req)
	// Deal with 101 Switching Protocols responses: (WebSocket, h2c, etc)
	if upgrade && res.StatusCode == 101 {
		if err := p.handleUpgradeResponse(rw, outreq, res); err != nil {
			p.ErrorHandler.HandleError(rw, logreq, err.Error(), http.StatusInternalServerError, true)
			return ProxyResponse{UpstreamLatency: upstreamLatency}
		}
	}

	ses := new(user.SessionState)
	if session != nil {
		ses = session
	}

	// Middleware chain handling here - very simple, but should do
	// the trick. Chain can be empty, in which case this is a no-op.
	// abortRequest is set to true when a response hook fails
	// For reference see "HandleError" in coprocess.go
	abortRequest, err := handleResponseChain(p.TykAPISpec.ResponseChain, rw, res, req, ses)
	if abortRequest {
		return ProxyResponse{UpstreamLatency: upstreamLatency}
	}

	if err != nil {
		p.logger.Error("Response chain failed! ", err)
	}

	inres := new(http.Response)

	if httputil.IsStreamingRequest(req) || httputil.IsStreamingResponse(res) {
		withCache = false
	}

	// Wrap the response body with an SSE tap for MCP Proxies so that hooks
	// can inspect and filter individual SSE events before they reach the
	// client. The tap is transparent to CopyResponse/copyBuffer.
	if httputil.IsStreamingResponse(res) && p.TykAPISpec.IsMCP() {
		var hooks []SSEHook
		if p.logger.Logger.IsLevelEnabled(logrus.DebugLevel) {
			hooks = append(hooks, NewLoggingSSEHook(p.logger))
		}
		if filterHook := NewMCPListFilterSSEHook(p.TykAPISpec, ses, req); filterHook != nil {
			hooks = append(hooks, filterHook)
			// The filter edits events, so a compressed stream is decoded
			// first. The debug logging hook alone never changes the stream.
			decodeMCPEventStream(p.TykAPISpec, res, p.logger)
		}
		res.Body = NewSSETap(res.Body, hooks...)
		// Hooks may modify event data, changing the body length. Remove
		// Content-Length so the client doesn't expect the original size.
		if len(hooks) > 0 {
			res.Header.Del("Content-Length")
			res.ContentLength = -1
		}
	}

	if withCache {
		*inres = *res // includes shallow copies of maps, but okay

		if !upgrade {
			defer res.Body.Close()

			// Buffer body data
			var bodyBuffer bytes.Buffer
			bodyBuffer2 := new(bytes.Buffer)

			_ = p.CopyResponse(&bodyBuffer, res.Body, p.flushInterval(res))
			*bodyBuffer2 = bodyBuffer

			// Create new ReadClosers so we can split output
			res.Body = ioutil.NopCloser(&bodyBuffer)
			inres.Body = ioutil.NopCloser(bodyBuffer2)
		}
	}

	// We should at least copy the status code in
	inres.StatusCode = res.StatusCode
	inres.ContentLength = res.ContentLength

	// Augment the upstream's WWW-Authenticate (RFC 9728 hint for MCP
	// clients) using the inbound request so we build the gateway URL,
	// not the rewritten upstream one. Must run before HandleResponse,
	// which copies res.Header into rw.Header.
	augmentMCPWWWAuthenticate(res, logreq, p.TykAPISpec)

	// Only snapshot the headers sent to the client when the response is going
	// to be recorded in detail (withCache is false for streaming responses,
	// which are never recorded in detail).
	snapshotSentHeader := withCache && recordDetail(req, p.TykAPISpec)
	sentHeader := p.handleResponse(rw, res, ses, snapshotSentHeader)

	return ProxyResponse{UpstreamLatency: upstreamLatency, Response: inres, sentHeader: sentHeader}
}

func (p *ReverseProxy) HandleResponse(rw http.ResponseWriter, res *http.Response, ses *user.SessionState) error {
	p.handleResponse(rw, res, ses, false)
	return nil
}

// handleResponse writes res to rw. When snapshotSentHeader is true, it returns a
// snapshot of rw.Header() taken right before the headers are written to the
// client, i.e. the upstream headers merged with the headers set on rw by
// request-phase middleware. The snapshot is used for analytics (TT-18239).
func (p *ReverseProxy) handleResponse(rw http.ResponseWriter, res *http.Response, ses *user.SessionState, snapshotSentHeader bool) http.Header {
	removeResponseHopByHopHeaders(res.Header)
	defer res.Body.Close()

	// Close connections
	if p.Gw.GetConfig().CloseConnections {
		res.Header.Set(header.Connection, "close")
	}

	p.Gw.limitHeaderFactory(res.Header).SendQuotas(ses, p.TykAPISpec.APIID)

	copyHeader(rw.Header(), res.Header, p.Gw.GetConfig().IgnoreCanonicalMIMEHeaderKey)

	announcedTrailers := announceTrailers(rw.Header(), res.Trailer)

	var sentHeader http.Header
	if snapshotSentHeader {
		sentHeader = rw.Header().Clone()
	}

	// do not write on a hijacked connection
	if res.StatusCode != http.StatusSwitchingProtocols {
		rw.WriteHeader(res.StatusCode)
	}

	if len(res.Trailer) > 0 {
		// Force chunking if we saw a response trailer.
		// This prevents net/http from calculating the length for short
		// bodies and adding a Content-Length.
		if fl, ok := rw.(http.Flusher); ok {
			fl.Flush()
		}
	}

	isStreaming := httputil.IsStreamingResponse(res)
	copyDst := io.Writer(rw)
	if isStreaming {
		if w, cleanup := p.prepareSSEStreaming(rw, res.Body); w != nil {
			copyDst = w
			defer cleanup()
		}
	}
	if err := p.CopyResponse(copyDst, res.Body, p.flushInterval(res)); err != nil {
		p.handleCopyError(rw, err, isStreaming)
	}

	p.copyResponseTrailers(rw.Header(), res.Trailer, announcedTrailers)

	return sentHeader
}

// removeResponseHopByHopHeaders removes the hop-by-hop headers from the
// response headers h, including the ones listed in its "Connection" header.
func removeResponseHopByHopHeaders(h http.Header) {
	// Remove hop-by-hop headers listed in the
	// "Connection" header of the response.
	if c := h.Get(header.Connection); c != "" {
		for _, f := range strings.Split(c, ",") {
			if f = strings.TrimSpace(f); f != "" {
				h.Del(f)
			}
		}
	}

	for _, hh := range hopHeaders {
		h.Del(hh)
	}
}

// announceTrailers announces the keys of trailer in the "Trailer" header of h
// and returns the number of announced trailers.
func announceTrailers(h http.Header, trailer http.Header) int {
	if len(trailer) == 0 {
		return 0
	}

	trailerKeys := make([]string, 0, len(trailer))
	for k := range trailer {
		trailerKeys = append(trailerKeys, k)
	}
	h.Add("Trailer", strings.Join(trailerKeys, ", "))

	return len(trailer)
}

// copyResponseTrailers copies the response trailers to h once the body was
// written. Trailers not announced before the body are sent with the
// http.TrailerPrefix.
func (p *ReverseProxy) copyResponseTrailers(h http.Header, trailer http.Header, announcedTrailers int) {
	if len(trailer) == announcedTrailers {
		copyHeader(h, trailer, p.Gw.GetConfig().IgnoreCanonicalMIMEHeaderKey)
		return
	}

	for k, vv := range trailer {
		k = http.TrailerPrefix + k
		for _, v := range vv {
			h.Add(k, v)
		}
	}
}

// flushInterval returns the p.FlushInterval value, conditionally
// overriding its value for a specific request/response.
func (p *ReverseProxy) flushInterval(res *http.Response) time.Duration {
	resCT := res.Header.Get("Content-Type")

	// For Server-Sent Events responses, flush immediately.
	// The MIME type is defined in https://www.w3.org/TR/eventsource/#text-event-stream
	if httputil.IsSSEContentType(resCT) {
		return -1 // negative means immediately
	}

	// We might have the case of streaming for which Content-Length might be unset.
	if res.ContentLength == -1 {
		return -1
	}

	return p.FlushInterval
}

func (p *ReverseProxy) CopyResponse(dst io.Writer, src io.Reader, flushInterval time.Duration) error {

	if flushInterval != 0 {
		if wf, ok := dst.(writeFlusher); ok {
			mlw := &maxLatencyWriter{
				dst:     wf,
				latency: flushInterval,
			}
			defer mlw.stop()

			// set up initial timer so headers get flushed even if body writes are delayed
			mlw.flushPending = true
			mlw.t = time.AfterFunc(flushInterval, mlw.delayedFlush)

			dst = mlw
		}
	}

	_, err := p.copyBuffer(dst, src)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return err
}

func (p *ReverseProxy) copyBuffer(dst io.Writer, src io.Reader) (int64, error) {

	buf := p.sp.Get().(*[]byte)
	defer p.sp.Put(buf)

	var written int64
	for {
		nr, rerr := src.Read(*buf)
		if rerr != nil && !errors.Is(rerr, io.EOF) && !errors.Is(rerr, context.Canceled) {
			p.logger.WithFields(logrus.Fields{
				"prefix": "proxy",
				"org_id": p.TykAPISpec.OrgID,
				"api_id": p.TykAPISpec.APIID,
			}).Error("http: proxy error during body copy: ", rerr)
		}
		if nr > 0 {
			nw, werr := dst.Write((*buf)[:nr])
			if nw > 0 {
				written += int64(nw)
			}
			if werr != nil {
				return written, werr
			}
			if nr != nw {
				return written, io.ErrShortWrite
			}
		}
		if rerr != nil {
			return written, rerr
		}
	}
}

func upgradeType(h http.Header) string {
	if !httpguts.HeaderValuesContainsToken(h["Connection"], "Upgrade") {
		return ""
	}
	return strings.ToLower(h.Get("Upgrade"))
}

func (p *ReverseProxy) handleUpgradeResponse(rw http.ResponseWriter, req *http.Request, res *http.Response) error {
	copyHeader(res.Header, rw.Header(), p.Gw.GetConfig().IgnoreCanonicalMIMEHeaderKey)

	hj, ok := rw.(http.Hijacker)
	if !ok {
		return fmt.Errorf("can't switch protocols using non-Hijacker ResponseWriter type %T", rw)
	}
	backConn, ok := res.Body.(io.ReadWriteCloser)
	if !ok {
		return fmt.Errorf("internal error: 101 switching protocols response with non-writable body")
	}
	backConnCloseCh := make(chan bool)
	go func() {
		// Ensure that the cancelation of a request closes the backend.
		// See issue https://golang.org/issue/35559.
		select {
		case <-req.Context().Done():
		case <-backConnCloseCh:
		}
		backConn.Close()
	}()

	defer close(backConnCloseCh)
	conn, brw, err := hj.Hijack()
	if err != nil {
		return fmt.Errorf("hijack failed on protocol switch: %w", err)
	}
	defer conn.Close()
	res.Body = nil // so res.Write only writes the headers; we have res.Body in backConn above
	if err := res.Write(brw); err != nil {
		return fmt.Errorf("response write: %w", err)
	}
	if err := brw.Flush(); err != nil {
		return fmt.Errorf("response flush: %w", err)
	}
	errc := make(chan error, 1)
	spc := switchProtocolCopier{user: conn, backend: backConn}
	go spc.copyToBackend(errc)
	go spc.copyFromBackend(errc)
	<-errc

	res.Body = ioutil.NopCloser(strings.NewReader(""))

	return nil
}

// switchProtocolCopier exists so goroutines proxying data back and
// forth have nice names in stacks.
type switchProtocolCopier struct {
	user, backend io.ReadWriter
}

func (c switchProtocolCopier) copyFromBackend(errc chan<- error) {
	_, err := io.Copy(c.user, c.backend)
	errc <- err
}

func (c switchProtocolCopier) copyToBackend(errc chan<- error) {
	_, err := io.Copy(c.backend, c.user)
	errc <- err
}

type writeFlusher interface {
	io.Writer
	http.Flusher
}

type maxLatencyWriter struct {
	dst     writeFlusher
	latency time.Duration // non-zero; negative means to flush immediately

	mu           sync.Mutex // protects t, flushPending, and dst.Flush
	t            *time.Timer
	flushPending bool
}

func (m *maxLatencyWriter) Write(p []byte) (n int, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n, err = m.dst.Write(p)
	if m.latency < 0 {
		m.dst.Flush()
		return
	}
	if m.flushPending {
		return
	}
	if m.t == nil {
		m.t = time.AfterFunc(m.latency, m.delayedFlush)
	} else {
		m.t.Reset(m.latency)
	}
	m.flushPending = true
	return
}

func (m *maxLatencyWriter) delayedFlush() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.flushPending { // if stop was called but AfterFunc already started this goroutine
		return
	}
	m.dst.Flush()
	m.flushPending = false
}

func (m *maxLatencyWriter) stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.flushPending = false
	if m.t != nil {
		m.t.Stop()
	}
}

func requestIPHops(r *http.Request) string {
	clientIP, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return ""
	}
	// If we aren't the first proxy retain prior
	// X-Forwarded-For information as a comma+space
	// separated list and fold multiple headers into one.
	if prior, ok := r.Header["X-Forwarded-For"]; ok {
		clientIP = strings.Join(prior, ", ") + ", " + clientIP
	}
	return clientIP
}

// nopCloser is just like ioutil's, but here to let us re-read the same
// buffer inside by moving position to the start every time we done with reading
type nopCloser struct {
	io.ReadSeeker
}

// Read just a wrapper around real Read which also moves position to the start if we get EOF
// to have it ready for next read-cycle
func (n nopCloser) Read(p []byte) (int, error) {
	num, err := n.ReadSeeker.Read(p)
	if errors.Is(err, io.EOF) { // move to start to have it ready for next read cycle
		_, seekErr := n.Seek(0, io.SeekStart)
		if seekErr != nil {
			log.WithError(seekErr).Error("can't rewind nopCloser")
		}
	}
	return num, err
}

// nopCloserBuffer is like nopCloser above but uses pointer receiver for seeking
// within an internal bytes.Buffer reference.
type nopCloserBuffer struct {
	reader   io.ReadCloser
	once     sync.Once
	buf      bytes.Buffer
	position int64
}

// newNopCloserBuffer creates a new instance of a *nopCloserBuffer.
func newNopCloserBuffer(buf io.ReadCloser) (*nopCloserBuffer, error) {
	return &nopCloserBuffer{
		reader: buf,
	}, nil
}

// copy creates a copy of the io.Reader when we read from it (lazy).
func (n *nopCloserBuffer) copy() (err error) {
	n.once.Do(func() {
		_, err = io.Copy(&n.buf, n.reader)
		if err == nil {
			if closeErr := n.reader.Close(); closeErr != nil {
				log.WithError(closeErr).Warn("nopCloserBuffer: error closing original reader")
			}
			n.reader = nil
		}
	})
	return
}

// Read just a wrapper around real Read which also moves position to the start if we get EOF
// to have it ready for next read-cycle
func (n *nopCloserBuffer) Read(p []byte) (int, error) {
	if err := n.copy(); err != nil {
		return 0, err
	}

	idx := n.position
	num, err := bytes.NewBuffer(n.buf.Bytes()[idx:]).Read(p)

	if err == nil {
		cnt := int64(n.buf.Len())
		if idx+int64(len(p)) < cnt {
			n.position += int64(len(p))
		} else {
			n.position = cnt
		}
	}

	// move to start to have it ready for next read cycle
	if errors.Is(err, io.EOF) {
		_, seekErr := n.Seek(0, io.SeekStart)
		if seekErr != nil {
			log.WithError(seekErr).Error("can't rewind nopCloserBuffer")
		}
	}

	return num, err
}

// Seek seeks within the buffer
func (n *nopCloserBuffer) Seek(offset int64, whence int) (int64, error) {
	if whence != io.SeekStart {
		return 0, errors.New("invalid seek method, only supporting SeekStart")
	}

	if offset == 0 && n.position == 0 {
		return 0, nil
	}

	if err := n.copy(); err != nil {
		return 0, err
	}

	cnt := int64(n.buf.Len())

	if offset >= cnt || offset < 0 {
		return 0, errors.New("invalid seek offset")
	}

	n.position = offset

	return offset, nil
}

// Close is a no-op Close
func (n nopCloser) Close() error {
	return nil
}

// Close is a no-op Close
func (n *nopCloserBuffer) Close() error {
	return nil
}

func copyBody(body io.ReadCloser, greedy bool) (io.ReadCloser, error) {
	// check if body was already read and converted into our nopCloser
	if nc, ok := body.(*nopCloserBuffer); ok {
		// seek to the beginning to have it ready for next read
		nc.Seek(0, io.SeekStart)
		return body, nil
	}

	// body is http's io.ReadCloser - read it up
	rwc, err := newNopCloserBuffer(body)
	if err != nil {
		log.WithError(err).Error("error creating buffered request body")
		return body, nil
	}

	// Consume reader if it's from a http client response.
	//
	// Server would automatically call Close(), we only do it for
	// the *http.Response struct, but not *http.Request.
	if greedy {
		if err := rwc.copy(); err != nil {
			log.WithError(err).Error("error reading request body")
			return body, err
		}
	}

	// use seek-able reader for further body usage
	return rwc, nil
}

func copyRequest(r *http.Request) (*http.Request, error) {
	var err error
	if r.ContentLength == -1 {
		return r, nil
	}

	if r.Body != nil {
		r.Body, err = copyBody(r.Body, false)
	}

	return r, err
}

func copyResponse(r *http.Response) (*http.Response, error) {
	var err error
	// If the response is 101 Switching Protocols then the body will contain a
	// `*http.readWriteCloserBody` which cannot be copied (see stdlib documentation).
	// In this case we want to return immediately to avoid a silent crash.
	if r.StatusCode == http.StatusSwitchingProtocols {
		return r, nil
	}

	if r.Body != nil {
		r.Body, err = copyBody(r.Body, true)
	}

	return r, err
}

func nopCloseRequestBodyErr(r *http.Request) (err error) {
	if r == nil {
		return nil
	}

	if r.Body != nil {
		r.Body, err = copyBody(r.Body, true)
	}

	return err
}

func nopCloseRequestBody(r *http.Request) {
	if r == nil {
		return
	}

	copyRequest(r)
}

func nopCloseResponseBody(r *http.Response) {
	if r == nil {
		return
	}

	copyResponse(r)
}

// Creates a deep copy of source request.Body and replaces target request.Body with it.
func deepCopyBody(source *http.Request, target *http.Request) error {
	if source == nil || target == nil || source.Body == nil || httputil.IsStreamingRequest(source) {
		return nil
	}

	bodyBytes, err := io.ReadAll(source.Body)
	defer func() {
		source.Body.Close()
		source.Body = io.NopCloser(bytes.NewBuffer(bodyBytes))
		nopCloseRequestBody(source)
	}()
	if err != nil {
		return err
	}

	target.Body = io.NopCloser(bytes.NewBuffer(bodyBytes))
	nopCloseRequestBody(target)

	return nil
}

// IsUpgrade will return the upgrade header value and true if present for the request.
// It requires EnableWebSockets to be enabled in the gateway HTTP server config.
func (p *ReverseProxy) IsUpgrade(req *http.Request) (string, bool) {
	if !p.Gw.GetConfig().HttpServerOptions.EnableWebSockets {
		return "", false
	}

	return httputil.IsUpgrade(req)
}

func (p *ReverseProxy) addAuthInfo(outReq, req *http.Request) {
	brokerEnabled := p.TykAPISpec.MCP != nil && p.TykAPISpec.MCP.OAuthBroker != nil && p.TykAPISpec.MCP.OAuthBroker.Enabled
	if !p.TykAPISpec.UpstreamAuth.IsEnabled() && !brokerEnabled {
		return
	}

	if authProvider := core.GetUpstreamAuth(req); authProvider != nil {
		authProvider.Fill(outReq)
	}
}

// initUpstreamCertBatcher initializes the upstream certificate expiry batcher (called lazily via sync.Once)
func (p *ReverseProxy) initUpstreamCertBatcher() {
	// Skip if upstream certificates are disabled
	if p.TykAPISpec.UpstreamCertificatesDisabled {
		return
	}

	// Check if there are any upstream certificates configured
	hasUpstreamCerts := len(p.TykAPISpec.UpstreamCertificates) > 0 ||
		len(p.TykAPISpec.GlobalConfig.Security.Certificates.Upstream) > 0
	if !hasUpstreamCerts {
		return
	}

	p.logger.
		WithField("api_id", p.TykAPISpec.APIID).
		WithField("api_name", p.TykAPISpec.Name).
		Debug("Initializing upstream certificate expiry check batcher")

	// Initialize Redis store for cooldowns
	store := &storage.RedisCluster{
		KeyPrefix:         certcheck.CertCooldownKeyPrefix,
		ConnectionHandler: p.Gw.StorageConnectionHandler,
	}
	store.Connect()

	apiData := certcheck.APIMetaData{
		APIID:   p.TykAPISpec.APIID,
		APIName: p.TykAPISpec.Name,
	}

	var err error
	cfg := p.Gw.GetConfig()
	p.TykAPISpec.UpstreamCertExpiryBatcher, err = certcheck.NewCertificateExpiryCheckBatcherWithRole(
		p.logger,
		apiData,
		cfg.Security.CertificateExpiryMonitor,
		store,
		p.TykAPISpec.FireEvent,
		certcheck.CertRoleUpstream,
		nil, // Upstream certs don't use selective sync
		nil,
	)

	if err != nil {
		p.logger.
			WithField("api_id", p.TykAPISpec.APIID).
			WithField("api_name", p.TykAPISpec.Name).
			Error("Failed to initialize upstream certificate expiry check batcher")
		return
	}

	p.TykAPISpec.upstreamCertExpiryCheckContext, p.TykAPISpec.upstreamCertExpiryCancelFunc = context.WithCancel(context.Background())
	go p.TykAPISpec.UpstreamCertExpiryBatcher.RunInBackground(p.TykAPISpec.upstreamCertExpiryCheckContext)
}

// checkUpstreamCertificateExpiry checks the expiry of an upstream certificate using the APISpec's batcher
func (p *ReverseProxy) checkUpstreamCertificateExpiry(cert *tls.Certificate) {
	// Lazy initialization - only create batcher when first certificate is used
	p.TykAPISpec.upstreamCertExpiryInitOnce.Do(p.initUpstreamCertBatcher)

	if p.TykAPISpec.UpstreamCertExpiryBatcher == nil {
		return
	}

	// Check if the API is being unloaded - if context is cancelled, don't add new certificates
	if p.TykAPISpec.upstreamCertExpiryCheckContext != nil && p.TykAPISpec.upstreamCertExpiryCheckContext.Err() != nil {
		return
	}

	if cert == nil || cert.Leaf == nil {
		p.logger.Warning("Skipping upstream certificate expiry check: invalid certificate")
		return
	}

	certID := crypto.HexSHA256(cert.Leaf.Raw)
	if certID == "" {
		p.logger.Warning("Skipping upstream certificate expiry check: empty certificate ID")
		return
	}

	certInfo := certcheck.CertInfo{
		ID:          certID,
		CommonName:  cert.Leaf.Subject.CommonName,
		NotAfter:    cert.Leaf.NotAfter,
		UntilExpiry: time.Until(cert.Leaf.NotAfter),
	}

	if err := p.TykAPISpec.UpstreamCertExpiryBatcher.Add(certInfo); err != nil {
		p.logger.
			WithError(err).
			Warning("Failed to add upstream certificate to expiry check batch")
	}
}
