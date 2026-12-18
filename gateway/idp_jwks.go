package gateway

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cenkalti/backoff/v4"
	"github.com/gorilla/mux"

	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/internal/crypto"
)

const (
	// jwksMinTTL floors a record's jwks_cache_timeout. The gateway default is
	// never floored.
	jwksMinTTL = 10 * time.Second
	// jwksKidMissCooldown spaces the re-fetches an unknown key ID may cause.
	jwksKidMissCooldown = 30 * time.Second
	// jwksRefreshAheadMax caps the refresh window before a key set expires.
	jwksRefreshAheadMax = 30 * time.Second
	// jwksFetchTimeout bounds one HTTP attempt; a fetch makes at most two.
	jwksFetchTimeout    = 10 * time.Second
	jwksBackoffInitial  = time.Second
	jwksBackoffMax      = 30 * time.Second
	jwksMaxBodyBytes    = 1 << 20
	jwksLogPrefix       = "idp-registry"
	jwksFlushedResponse = "cache invalidated"
)

func jwksDefaultTTL(cfg config.Config) time.Duration {
	if cfg.JWKS.Cache.Timeout > 0 {
		return time.Duration(cfg.JWKS.Cache.Timeout) * time.Second
	}
	return externalOAuthJWKCacheExpiration * time.Second
}

// jwksTTL is the TTL of the record's cached key set: its jwks_cache_timeout,
// floored at jwksMinTTL, or gwDefault as it is when the field is empty. A value
// that is not a positive duration yields gwDefault and an error.
func (i IdP) jwksTTL(gwDefault time.Duration) (time.Duration, error) {
	if i.JWKSCacheTimeout == "" {
		return gwDefault, nil
	}
	d, err := time.ParseDuration(i.JWKSCacheTimeout)
	if err != nil || d <= 0 {
		return gwDefault, fmt.Errorf("invalid jwks_cache_timeout %q, using the gateway default", i.JWKSCacheTimeout)
	}
	return max(d, jwksMinTTL), nil
}

// jwksRefreshAhead is how long before expiry a request starts a background
// refresh: the last fifth of the TTL, capped.
func jwksRefreshAhead(ttl time.Duration) time.Duration {
	return min(ttl/5, jwksRefreshAheadMax)
}

// jwksEntry is the cached key set of one registry record, shared by every API
// bound to it. A hit reads one atomic pointer and takes no lock.
type jwksEntry struct {
	f   *jwksFetcher
	url string
	ttl time.Duration

	cached atomic.Pointer[cachedJWKS]
	// Unix-nanosecond gates read on the request path without taking mu.
	kidMissNotBefore atomic.Int64
	refreshNotBefore atomic.Int64

	mu sync.Mutex
	// gen changes on flush; a fetch started before it stores nothing.
	gen        uint64
	inflight   *jwksFetch
	retryAfter time.Time
	backoff    *backoff.ExponentialBackOff
}

type cachedJWKS struct {
	keys      map[string]any
	refreshAt time.Time
	expires   time.Time
}

// jwksFetch is one fetch shared by the requests waiting on it.
type jwksFetch struct {
	done chan struct{}
	keys map[string]any
	err  error
	// kidMiss marks the re-fetch an unknown key ID started.
	kidMiss bool
}

type jwksFetchReason int

const (
	jwksFetchCold jwksFetchReason = iota
	jwksFetchKidMiss
	jwksFetchRefreshAhead
)

func newJWKSEntry(f *jwksFetcher, url string, ttl time.Duration) *jwksEntry {
	return &jwksEntry{f: f, url: url, ttl: ttl, backoff: backoff.NewExponentialBackOff(
		backoff.WithInitialInterval(jwksBackoffInitial),
		backoff.WithMaxInterval(jwksBackoffMax),
		backoff.WithMaxElapsedTime(0), // keep retrying while requests arrive
	)}
}

// cachedKey returns the key for kid from the cached set, or nil. It never
// waits and never fetches for a miss; a hit close to expiry starts the
// background refresh.
func (e *jwksEntry) cachedKey(kid string) any {
	now := e.f.now()
	c := e.cached.Load()
	if c == nil || !now.Before(c.expires) {
		return nil
	}
	key, ok := c.keys[kid]
	if !ok {
		return nil
	}
	if !now.Before(c.refreshAt) {
		e.refreshAhead(c, now)
	}
	return key
}

// key returns the key for kid, fetching the set when it is missing or expired,
// or when it lacks kid and the unknown-kid cooldown has passed: the cooldown
// starts when a fetch ends, so one unknown kid re-fetches per cooldown and the
// requests arriving meanwhile wait on that fetch. The fetch is shared and
// outlives ctx; a request whose ctx ends only stops waiting.
func (e *jwksEntry) key(ctx context.Context, kid string) any {
	if key := e.cachedKey(kid); key != nil {
		return key
	}

	now := e.f.now()
	reason := jwksFetchCold
	if c := e.cached.Load(); c != nil && now.Before(c.expires) {
		if now.UnixNano() < e.kidMissNotBefore.Load() {
			return nil
		}
		reason = jwksFetchKidMiss
	}

	fl := e.start(now, reason, nil)
	if fl == nil {
		return nil
	}
	select {
	case <-fl.done:
		if fl.err != nil {
			return nil
		}
		return fl.keys[kid]
	case <-ctx.Done():
		return nil
	}
}

// refreshAhead starts at most one background refresh of the set c. The gate is
// claimed without a lock so requests in the refresh window do not contend.
func (e *jwksEntry) refreshAhead(c *cachedJWKS, now time.Time) {
	notBefore := e.refreshNotBefore.Load()
	if now.UnixNano() < notBefore {
		return
	}
	if !e.refreshNotBefore.CompareAndSwap(notBefore, c.expires.UnixNano()) {
		return
	}
	e.start(now, jwksFetchRefreshAhead, c)
}

// start returns the fetch a request should wait on, starting one when none is
// in flight, or nil when no fetch may run now: the IdP is in failure backoff,
// the unknown-kid cooldown applies, or the set to refresh was replaced.
func (e *jwksEntry) start(now time.Time, reason jwksFetchReason, refreshOf *cachedJWKS) *jwksFetch {
	e.mu.Lock()
	defer e.mu.Unlock()

	if reason == jwksFetchRefreshAhead && e.cached.Load() != refreshOf {
		e.refreshNotBefore.Store(0)
		return nil
	}
	if e.inflight != nil {
		return e.inflight
	}
	if now.Before(e.retryAfter) {
		e.refreshNotBefore.Store(e.retryAfter.UnixNano())
		return nil
	}
	if reason == jwksFetchKidMiss && now.UnixNano() < e.kidMissNotBefore.Load() {
		return nil
	}

	fl := &jwksFetch{done: make(chan struct{}), kidMiss: reason == jwksFetchKidMiss}
	e.inflight = fl
	go e.run(fl, e.gen)
	return fl
}

// run fetches and publishes the result to the waiters. A failure leaves the
// cached set in place until its own expiry.
func (e *jwksEntry) run(fl *jwksFetch, gen uint64) {
	keys, err := e.f.fetch(e.url)
	now := e.f.now()

	e.mu.Lock()
	switch {
	case e.gen != gen:
		// Flushed meanwhile: the waiters of this fetch get its result, the
		// entry does not.
	case err != nil:
		e.retryAfter = now.Add(min(e.backoff.NextBackOff(), jwksBackoffMax))
		e.refreshNotBefore.Store(e.retryAfter.UnixNano())
		if fl.kidMiss {
			// A failed re-fetch uses up the cooldown like a successful one.
			e.kidMissNotBefore.Store(now.Add(e.f.kidMissCooldown).UnixNano())
		}
	default:
		e.cached.Store(&cachedJWKS{
			keys:      keys,
			refreshAt: now.Add(e.ttl - jwksRefreshAhead(e.ttl)),
			expires:   now.Add(e.ttl),
		})
		e.kidMissNotBefore.Store(now.Add(e.f.kidMissCooldown).UnixNano())
		e.refreshNotBefore.Store(0)
		e.retryAfter = time.Time{}
		e.backoff.Reset()
	}
	if e.inflight == fl {
		e.inflight = nil
	}
	e.mu.Unlock()

	fl.keys, fl.err = keys, err
	close(fl.done)
}

// flush drops the cached set and everything that would delay the next fetch:
// the failure backoff and the unknown-kid cooldown. A fetch in flight is
// detached, so a request arriving after the flush starts a new one instead of
// receiving keys fetched before it.
func (e *jwksEntry) flush() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.gen++
	e.inflight = nil
	e.cached.Store(nil)
	e.kidMissNotBefore.Store(0)
	e.refreshNotBefore.Store(0)
	e.retryAfter = time.Time{}
	e.backoff.Reset()
}

// jwksFetcher downloads key sets for the registry's entries and holds what
// tests replace: the clock and the durations.
type jwksFetcher struct {
	gw              *Gateway
	now             func() time.Time
	kidMissCooldown time.Duration
	fetchTimeout    time.Duration
}

func newJWKSFetcher(gw *Gateway) *jwksFetcher {
	return &jwksFetcher{
		gw:              gw,
		now:             time.Now,
		kidMissCooldown: jwksKidMissCooldown,
		fetchTimeout:    jwksFetchTimeout,
	}
}

// fetch runs on its own goroutine, so a panic while handling the IdP's response
// is turned into a failed fetch instead of taking the gateway down.
func (f *jwksFetcher) fetch(url string) (keys map[string]any, err error) {
	defer func() {
		if rec := recover(); rec != nil {
			keys, err = nil, fmt.Errorf("jwks fetch: panic: %v", rec)
			log.WithField("prefix", jwksLogPrefix).WithError(err).Error("JWKS fetch failed")
		}
	}()

	body, err := f.download(url)
	if err != nil {
		f.gw.logJWKError(log.WithField("prefix", jwksLogPrefix), url, err)
		return nil, err
	}
	keys, err = jwksKeysByKid(body)
	if err != nil {
		f.gw.logJWKError(log.WithField("prefix", jwksLogPrefix), url, err)
	}
	return keys, err
}

// download uses the external-services client (proxy, mTLS) when it is
// configured, then a plain client, as the per-API JWKS fetches do. Clients are
// built per fetch so a changed configuration applies to the next one.
func (f *jwksFetcher) download(url string) ([]byte, error) {
	if client, err := NewExternalHTTPClientFactory(f.gw).CreateJWKClient(); err == nil {
		body, err := f.get(client, url)
		client.CloseIdleConnections()
		if err == nil {
			return body, nil
		}
		log.WithField("prefix", jwksLogPrefix).WithError(err).
			Debug("JWKS fetch with the external services client failed, trying a plain client")
	}

	client := &http.Client{
		Transport: crypto.TransportTLSDefaults(&http.Transport{
			//nolint:gosec // jwt_ssl_insecure_skip_verify is the operator's choice, as in getJWK
			TLSClientConfig: &tls.Config{InsecureSkipVerify: f.gw.GetConfig().JWTSSLInsecureSkipVerify},
		}),
	}
	defer client.CloseIdleConnections()
	return f.get(client, url)
}

// get bounds the attempt with fetchTimeout whatever the client's own timeout
// is. The context is the gateway's, never a request's.
func (f *jwksFetcher) get(client *http.Client, url string) ([]byte, error) {
	parent := f.gw.ctx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, f.fetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("jwks fetch: status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, jwksMaxBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > jwksMaxBodyBytes {
		return nil, fmt.Errorf("jwks fetch: body exceeds %d bytes", jwksMaxBodyBytes)
	}
	return body, nil
}

// jwksKeysByKid indexes a JWKS by key ID, the first key winning a duplicate.
// A set go-jose cannot parse is read for its x5c certificates instead.
func jwksKeysByKid(body []byte) (map[string]any, error) {
	set, err := parseJWK(body)
	if err != nil {
		if keys := legacyKeysFromJWKS(body); len(keys) > 0 {
			return keys, nil
		}
		return nil, err
	}
	keys := make(map[string]any, len(set.Keys))
	for _, k := range set.Keys {
		if _, dup := keys[k.KeyID]; !dup {
			keys[k.KeyID] = k.Key
		}
	}
	return keys, nil
}

func legacyKeysFromJWKS(body []byte) map[string]any {
	var set JWKs
	if json.Unmarshal(body, &set) != nil {
		return nil
	}
	keys := map[string]any{}
	for _, k := range set.Keys {
		if _, dup := keys[k.KID]; dup {
			continue
		}
		if key, err := legacyKeyFromJWK(k); err == nil {
			keys[k.KID] = key
		}
	}
	return keys
}

// jwksEntryFor returns the record's key set entry: prev while the JWKS URI and
// the effective TTL are unchanged, so registry refreshes and API reloads keep
// the cached keys, and a new, empty one otherwise. Returns nil for a record
// without an HTTP(S) jwks_uri: other schemes (file://, gopher://) are refused,
// while private hosts stay allowed because an internal IdP is normal.
func (r *IdPRegistry) jwksEntryFor(idp IdP, prev *jwksEntry, gwDefault time.Duration) *jwksEntry {
	if !httpScheme.MatchString(idp.JWKSURI) {
		idpSkipLog(idp, "").Warn("Client IdP has no HTTP(S) jwks_uri; its tokens cannot be verified")
		return nil
	}
	ttl, err := idp.jwksTTL(gwDefault)
	if prev != nil && prev.url == idp.JWKSURI && prev.ttl == ttl {
		return prev
	}
	if err != nil {
		idpSkipLog(idp, "").Warn(err.Error())
	}
	idpSkipLog(idp, "").WithField("ttl", ttl.String()).Debug("Client IdP JWKS cache entry created")
	return newJWKSEntry(r.jwks, idp.JWKSURI, ttl)
}

// flushJWKS drops the cached keys of one record; an unknown record is a no-op.
func (r *IdPRegistry) flushJWKS(orgID, idpID string) {
	r.mu.RLock()
	e := r.jwksByIdP[idpKey{orgID: orgID, id: idpID}]
	r.mu.RUnlock()
	if e == nil {
		return
	}
	e.flush()
	idpSkipLog(IdP{ID: idpID, OrgID: orgID}, "").Debug("Client IdP JWKS cache invalidated")
}

func (r *IdPRegistry) flushAllJWKS() {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, e := range r.jwksByIdP {
		e.flush()
	}
}

// clientIdPNotice is the {"org_id","client_idp_id"} payload of the client IdP
// notifications.
type clientIdPNotice struct {
	OrgID       string `json:"org_id"`
	ClientIdPID string `json:"client_idp_id"`
}

func (gw *Gateway) flushClientIdPJWKS(orgID, idpID string) {
	if gw.idpRegistry != nil {
		gw.idpRegistry.flushJWKS(orgID, idpID)
	}
}

func (gw *Gateway) handleClientIdPJWKSFlushNotice(payload string) {
	var n clientIdPNotice
	if err := json.Unmarshal([]byte(payload), &n); err != nil || n.OrgID == "" || n.ClientIdPID == "" {
		log.WithField("prefix", jwksLogPrefix).Warn("Ignoring malformed client IdP JWKS cache invalidation")
		return
	}
	gw.flushClientIdPJWKS(n.OrgID, n.ClientIdPID)
}

// notifyClientIdPJWKSFlush tells the gateways sharing this one's Redis to drop
// the record's cached keys. MDCB hands a keyspace event to the first gateway of
// a group that polls, so that gateway passes it on.
func (gw *Gateway) notifyClientIdPJWKSFlush(orgID, idpID string) error {
	payload, err := json.Marshal(clientIdPNotice{OrgID: orgID, ClientIdPID: idpID})
	if err != nil {
		return err
	}
	if !gw.MainNotifier.Notify(Notification{
		Command: NoticeInvalidateJWKSCacheForClientIdP,
		Payload: string(payload),
		Gw:      gw,
	}) {
		return errors.New("notification not sent")
	}
	return nil
}

// invalidateClientIdPJWKSCache answers 200 whether or not the record is known,
// like the per-API JWKS routes: afterwards the keys are not cached.
func (gw *Gateway) invalidateClientIdPJWKSCache(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	gw.flushClientIdPJWKS(vars["orgID"], vars["idpID"])
	doJSONWrite(w, http.StatusOK, apiOk(jwksFlushedResponse))
}

func (gw *Gateway) invalidateAllClientIdPJWKSCaches(w http.ResponseWriter, _ *http.Request) {
	if gw.idpRegistry != nil {
		gw.idpRegistry.flushAllJWKS()
	}
	doJSONWrite(w, http.StatusOK, apiOk(jwksFlushedResponse))
}
