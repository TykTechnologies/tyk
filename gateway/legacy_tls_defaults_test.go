package gateway

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/certs"
	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/internal/crypto"
	"github.com/TykTechnologies/tyk/test"
)

// legacyTLSPeers are TLS settings that only the legacy TLS defaults allow.
var legacyTLSPeers = []struct {
	name   string
	config func() *tls.Config
	// server-only: Go clients required TLS 1.2 before Go 1.27 as well.
	serverOnly bool
}{
	{name: "RSA key exchange", config: func() *tls.Config {
		return &tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}}
	}},
	{name: "3DES", config: func() *tls.Config {
		return &tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA}}
	}},
	{name: "TLS 1.0", serverOnly: true, config: func() *tls.Config {
		return &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10}
	}},
}

// goDefaultsAreLegacy reports whether Go's own defaults still allow RSA key exchange,
// which is the case before Go 1.27 because of the godebug lines in go.mod. Then the
// "legacy defaults off" cases cannot fail a handshake and are skipped.
func goDefaultsAreLegacy(t *testing.T) bool {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = legacyTLSPeers[0].config()
	srv.StartTLS()
	defer srv.Close()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // test server
	res, err := client.Get(srv.URL)
	if err == nil {
		res.Body.Close()
	}
	return err == nil
}

// legacyTLSUpstream starts an HTTPS server that only accepts the given TLS settings.
func legacyTLSUpstream(t *testing.T, cfg *tls.Config, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := io.WriteString(w, body); err != nil {
			t.Error(err)
		}
	}))
	srv.TLS = cfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func setLegacyTLSDefaults(t *testing.T, on bool) {
	t.Helper()
	prev := crypto.LegacyTLSDefaults()
	crypto.SetLegacyTLSDefaults(on)
	t.Cleanup(func() { crypto.SetLegacyTLSDefaults(prev) })
}

// TestLegacyTLSDefaultsOutgoing checks connections the Gateway opens to servers that
// only support RSA key exchange or 3DES: they work with the legacy defaults and fail
// without them (from Go 1.27 on), unless the configuration sets cipher suites.
func TestLegacyTLSDefaultsOutgoing(t *testing.T) {
	legacyGo := goDefaultsAreLegacy(t)

	type connect func(t *testing.T, url string) error
	connections := []struct {
		name string
		do   connect
		// usesDefaultTransport: the connection goes through http.DefaultTransport, which
		// verifies certificates, so it must trust the test server's certificate.
		usesDefaultTransport bool
	}{
		{name: "upstream transport (tlsClientConfig)", do: func(t *testing.T, url string) error {
			t.Helper()
			spec := &APISpec{APIDefinition: &apidef.APIDefinition{}}
			cfg := tlsClientConfig(spec, nil)
			cfg.InsecureSkipVerify = true
			return get(&http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}, url)
		}},
		{name: "JWKS (getJWK)", do: func(t *testing.T, url string) error {
			t.Helper()
			_, err := getJWK(url, true)
			return err
		}},
		{name: "Go default client (webhooks, OAuth introspection, service discovery)", usesDefaultTransport: true, do: func(t *testing.T, url string) error {
			t.Helper()
			// http.DefaultTransport verifies certificates; trust the test server instead
			// of skipping verification, so only the cipher suites decide.
			return get(http.DefaultClient, url)
		}},
	}

	for _, peer := range legacyTLSPeers {
		if peer.serverOnly {
			continue
		}
		for _, c := range connections {
			for _, on := range []bool{true, false} {
				name := peer.name + "/" + c.name + "/legacy " + map[bool]string{true: "on", false: "off"}[on]
				t.Run(name, func(t *testing.T) {
					if !on && legacyGo {
						t.Skip("Go defaults still include the legacy settings before Go 1.27")
					}
					setLegacyTLSDefaults(t, on)
					srv := legacyTLSUpstream(t, peer.config(), `{"keys":[]}`)
					if c.usesDefaultTransport {
						trustTestServer(t, srv)
					}
					err := c.do(t, srv.URL)
					if on {
						assert.NoError(t, err)
					} else {
						assert.Error(t, err)
					}
				})
			}
		}
	}

	t.Run("explicit proxy_ssl_ciphers win over the legacy defaults", func(t *testing.T) {
		setLegacyTLSDefaults(t, true)
		srv := legacyTLSUpstream(t, legacyTLSPeers[0].config(), "ok")
		spec := &APISpec{APIDefinition: &apidef.APIDefinition{}}
		spec.Proxy.Transport.SSLCipherSuites = []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}
		cfg := tlsClientConfig(spec, nil)
		require.Equal(t, []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}, cfg.CipherSuites)
		cfg.InsecureSkipVerify = true
		assert.Error(t, get(&http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}, srv.URL))
	})
}

// trustTestServer makes http.DefaultTransport trust the test server's certificate
// for the duration of the test, keeping the cipher suites the legacy setting chose.
func trustTestServer(t *testing.T, srv *httptest.Server) {
	t.Helper()
	tr := http.DefaultTransport.(*http.Transport)
	prev := tr.TLSClientConfig
	cfg := &tls.Config{}
	if prev != nil {
		cfg = prev.Clone()
	}
	cfg.RootCAs = srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	tr.TLSClientConfig = cfg
	t.Cleanup(func() { tr.TLSClientConfig = prev })
}

func get(client *http.Client, url string) error {
	res, err := client.Get(url)
	if err != nil {
		return err
	}
	return res.Body.Close()
}

// TestLegacyTLSDefaultsListener checks clients connecting to the Gateway's TLS
// listener with TLS 1.0, RSA key exchange or 3DES.
func TestLegacyTLSDefaultsListener(t *testing.T) {
	legacyGo := goDefaultsAreLegacy(t)
	_, _, combinedPEM, _ := crypto.GenServerCertificate()
	serverCertID, _, err := certs.GetCertIDAndChainPEM(combinedPEM, "")
	require.NoError(t, err)

	for _, on := range []bool{true, false} {
		t.Run(map[bool]string{true: "legacy on", false: "legacy off"}[on], func(t *testing.T) {
			if !on && legacyGo {
				t.Skip("Go defaults still include the legacy settings before Go 1.27")
			}
			ts := StartTest(func(c *config.Config) {
				c.LegacyTLSDefaults = &on
				c.HttpServerOptions.UseSSL = true
				c.HttpServerOptions.SSLCertificates = []string{serverCertID}
			})
			t.Cleanup(ts.Close)
			id, err := ts.Gw.CertificateManager.Add(combinedPEM, "")
			require.NoError(t, err)
			t.Cleanup(func() { ts.Gw.CertificateManager.Delete(id, "") })
			ts.ReloadGatewayProxy()
			ts.Gw.BuildAndLoadAPI(func(spec *APISpec) { spec.Proxy.ListenPath = "/" })

			for _, peer := range legacyTLSPeers {
				t.Run(peer.name, func(t *testing.T) {
					cfg := peer.config()
					cfg.InsecureSkipVerify = true //nolint:gosec // test server
					client := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
					// The Gateway sets TLS 1.2 as its own minimum when http_server_options.min_version
					// is not set (resolveTLSVersions), so TLS 1.0 is refused with or without the
					// legacy defaults; they only bring back the cipher suites.
					if on && !peer.serverOnly {
						_, _ = ts.Run(t, test.TestCase{Client: client, Path: "/", Code: http.StatusOK})
					} else {
						_, _ = ts.Run(t, test.TestCase{Client: client, Path: "/", ErrorMatch: "tls:"})
					}
				})
			}
		})
	}

	for _, on := range []bool{true, false} {
		t.Run("explicit min_version TLS 1.0 is honoured, legacy "+map[bool]string{true: "on", false: "off"}[on], func(t *testing.T) {
			ts := StartTest(func(c *config.Config) {
				c.LegacyTLSDefaults = &on
				c.HttpServerOptions.UseSSL = true
				c.HttpServerOptions.MinVersion = tls.VersionTLS10
				c.HttpServerOptions.SSLCertificates = []string{serverCertID}
			})
			t.Cleanup(ts.Close)
			id, err := ts.Gw.CertificateManager.Add(combinedPEM, "")
			require.NoError(t, err)
			t.Cleanup(func() { ts.Gw.CertificateManager.Delete(id, "") })
			ts.ReloadGatewayProxy()
			ts.Gw.BuildAndLoadAPI(func(spec *APISpec) { spec.Proxy.ListenPath = "/" })

			cfg := legacyTLSPeers[2].config() // TLS 1.0
			cfg.InsecureSkipVerify = true     //nolint:gosec // test server
			_, _ = ts.Run(t, test.TestCase{Client: &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}, Path: "/", Code: http.StatusOK})
		})
	}
}
