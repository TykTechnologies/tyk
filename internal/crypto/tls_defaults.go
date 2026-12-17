package crypto

import (
	"crypto/tls"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
)

// legacyTLSDefaults holds the `legacy_tls_defaults` setting of the running process.
// It is process-wide because TLS configs are built in many packages (gateway, rpc,
// internal/httpclient, ...) that do not share a config value.
var legacyTLSDefaults atomic.Bool

// legacyDefaultCipherSuites are the cipher suites Go enabled by default before Go 1.22
// (RSA key exchange) and Go 1.23 (3DES), which the Gateway kept with the go.mod
// settings tlsrsakex=1 and tls3des=1 until Go 1.27 removed them. The list is checked
// against a recording of Go 1.26 with those settings (testdata/legacy_tls_defaults.json).
var legacyDefaultCipherSuites = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
	tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
	tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
	tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_RSA_WITH_AES_128_CBC_SHA,
	tls.TLS_RSA_WITH_AES_256_CBC_SHA,
	tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
	tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
}

// SetLegacyTLSDefaults turns the legacy TLS defaults on or off for the process and
// updates http.DefaultTransport, which http.Get, http.DefaultClient and clients
// without their own transport use.
// The transport is only touched when the setting changes. The setting comes from the
// config file and environment, so in practice that happens once, at start-up; setting
// the config again with the same value (as config reloads do) returns early.
// Calls are serialised, so the setting and the transport cannot get out of step.
// It reports whether the setting changed (the first call always counts as a change),
// so the caller can log it once.
func SetLegacyTLSDefaults(on bool) (changed bool) {
	defaultTransportMu.Lock()
	defer defaultTransportMu.Unlock()

	prev := legacyTLSDefaults.Swap(on)
	first := !legacyTLSDefaultsSet.Swap(true)
	if prev == on && !first {
		return false
	}
	applyDefaultTransportLocked(on)
	return true
}

// LegacyTLSDefaultsWarning is the message to log when the legacy TLS defaults are on.
const LegacyTLSDefaultsWarning = "legacy_tls_defaults is enabled: where TLS settings leave them unset, " +
	"the 3DES and RSA key exchange cipher suites (and TLS 1.0/1.1 on listeners without a minimum version) are accepted and offered. " +
	"These are weak; set legacy_tls_defaults to false once old clients and servers are upgraded."

// legacyTLSDefaultsSet is true once SetLegacyTLSDefaults has run.
var legacyTLSDefaultsSet atomic.Bool

// LegacyTLSDefaults reports whether the legacy TLS defaults are on.
func LegacyTLSDefaults() bool {
	return legacyTLSDefaults.Load()
}

// LegacyCipherSuites returns a copy of the legacy default cipher suites.
func LegacyCipherSuites() []uint16 {
	return slices.Clone(legacyDefaultCipherSuites)
}

// ServerTLSDefaults fills what a server config leaves unset with the legacy defaults
// (minimum TLS 1.0 and the legacy cipher suites) when they are on. Explicit settings
// are kept. It returns cfg so it can wrap a literal.
func ServerTLSDefaults(cfg *tls.Config) *tls.Config {
	if cfg == nil || !LegacyTLSDefaults() {
		return cfg
	}
	if cfg.MinVersion == 0 {
		cfg.MinVersion = tls.VersionTLS10
	}
	if cfg.CipherSuites == nil {
		cfg.CipherSuites = LegacyCipherSuites()
	}
	return cfg
}

// ClientTLSDefaults fills the cipher suites of a client config with the legacy
// defaults when they are on and the config sets none. The minimum version is left
// alone: Go clients already required TLS 1.2 before Go 1.27, with or without the
// legacy settings. It returns cfg so it can wrap a literal.
func ClientTLSDefaults(cfg *tls.Config) *tls.Config {
	if cfg == nil || !LegacyTLSDefaults() {
		return cfg
	}
	if cfg.CipherSuites == nil {
		cfg.CipherSuites = LegacyCipherSuites()
	}
	return cfg
}

// TransportTLSDefaults applies ClientTLSDefaults to the TLS config of tr, creating
// one when the transport has none and the legacy defaults are on. A transport
// without a TLS config or custom dialers gets HTTP/2 automatically; adding a TLS
// config would turn that off, so ForceAttemptHTTP2 keeps it in that case.
// It returns tr so it can wrap a literal.
func TransportTLSDefaults(tr *http.Transport) *http.Transport {
	if tr == nil || !LegacyTLSDefaults() {
		return tr
	}
	if tr.TLSClientConfig == nil {
		simple := tr.Dial == nil && tr.DialContext == nil && tr.DialTLS == nil && tr.DialTLSContext == nil //nolint:staticcheck // Dial and DialTLS are deprecated but still decide HTTP/2
		tr.TLSClientConfig = &tls.Config{}
		if simple {
			tr.ForceAttemptHTTP2 = true
		}
	}
	ClientTLSDefaults(tr.TLSClientConfig)
	return tr
}

var (
	// defaultTransportMu serialises SetLegacyTLSDefaults.
	defaultTransportMu sync.Mutex
	// originalDefaultTransport is http.DefaultTransport as it was before this package
	// replaced it; installedDefaultTransport is the replacement.
	originalDefaultTransport  http.RoundTripper
	installedDefaultTransport http.RoundTripper
)

// applyDefaultTransportLocked replaces http.DefaultTransport with a clone that offers the
// legacy cipher suites, or puts the original back. defaultTransportMu must be held. The transport is replaced instead
// of changed in place: net/http fills in its TLS config for HTTP/2 on first use, and
// a config in use must not be modified. A transport that someone else installed is
// left alone.
func applyDefaultTransportLocked(on bool) {
	current := http.DefaultTransport
	if originalDefaultTransport == nil {
		originalDefaultTransport = current
	}
	if current != originalDefaultTransport && current != installedDefaultTransport {
		return
	}
	if !on {
		// Write only when something was installed: with the setting off (the default on
		// master) http.DefaultTransport is never written.
		if current != originalDefaultTransport {
			http.DefaultTransport = originalDefaultTransport
		}
		installedDefaultTransport = nil
		return
	}
	base, ok := originalDefaultTransport.(*http.Transport)
	if !ok {
		return
	}
	clone := base.Clone()
	if clone.TLSClientConfig == nil {
		clone.TLSClientConfig = &tls.Config{}
	}
	ClientTLSDefaults(clone.TLSClientConfig)
	installedDefaultTransport = clone
	http.DefaultTransport = clone
}
