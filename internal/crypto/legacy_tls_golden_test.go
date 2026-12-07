package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// tlsProbeResult lists the TLS versions and cipher suites that completed a handshake.
type tlsProbeResult struct {
	// ServerAccepts: a server built from the base config, against a client that offers
	// exactly one version and one cipher suite.
	ServerAccepts []string `json:"server_accepts"`
	// ClientConnects: a client built from the base config, against a server that accepts
	// exactly one version and one cipher suite.
	ClientConnects []string `json:"client_connects"`
}

var probeVersions = []struct {
	v    uint16
	name string
}{
	{tls.VersionTLS10, "1.0"}, {tls.VersionTLS11, "1.1"}, {tls.VersionTLS12, "1.2"}, {tls.VersionTLS13, "1.3"},
}

func probeCerts(t *testing.T) []tls.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var certs []tls.Certificate
	for _, key := range []any{rsaKey, ecKey} {
		var pub any
		switch k := key.(type) {
		case *rsa.PrivateKey:
			pub = &k.PublicKey
		case *ecdsa.PrivateKey:
			pub = &k.PublicKey
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
		if err != nil {
			t.Fatal(err)
		}
		certs = append(certs, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key})
	}
	return certs
}

func handshake(server, client *tls.Config) bool {
	sc, cc := net.Pipe()
	defer sc.Close()
	defer cc.Close()
	deadline := time.Now().Add(5 * time.Second)
	if sc.SetDeadline(deadline) != nil || cc.SetDeadline(deadline) != nil {
		return false
	}
	srv := tls.Server(sc, server)
	errc := make(chan error, 1)
	go func() { errc <- srv.Handshake() }()
	cli := tls.Client(cc, client)
	cerr := cli.Handshake()
	if cerr != nil {
		cc.Close()
	}
	serr := <-errc
	return cerr == nil && serr == nil
}

// probeTLS measures which versions and suites complete a handshake when one side
// uses the config returned by base and the other side allows exactly one version
// and one suite.
func probeTLS(t *testing.T, base func() *tls.Config) tlsProbeResult {
	t.Helper()
	certs := probeCerts(t)
	suites := append(tls.CipherSuites(), tls.InsecureCipherSuites()...)
	var res tlsProbeResult
	for _, ver := range probeVersions {
		type pair struct {
			name string
			ids  []uint16
		}
		var pairs []pair
		if ver.v == tls.VersionTLS13 {
			pairs = []pair{{name: "TLS 1.3 suites", ids: nil}} // not configurable in Go
		} else {
			for _, s := range suites {
				for _, sv := range s.SupportedVersions {
					if sv == ver.v {
						pairs = append(pairs, pair{name: s.Name, ids: []uint16{s.ID}})
					}
				}
			}
		}
		for _, p := range pairs {
			label := ver.name + " " + p.name

			srv := base()
			srv.Certificates = certs
			cli := &tls.Config{InsecureSkipVerify: true, MinVersion: ver.v, MaxVersion: ver.v, CipherSuites: p.ids} //nolint:gosec // test probe
			if handshake(srv, cli) {
				res.ServerAccepts = append(res.ServerAccepts, label)
			}

			cli = base()
			cli.InsecureSkipVerify = true //nolint:gosec // test probe
			srv = &tls.Config{Certificates: certs, MinVersion: ver.v, MaxVersion: ver.v, CipherSuites: p.ids}
			if handshake(srv, cli) {
				res.ClientConnects = append(res.ClientConnects, label)
			}
		}
	}
	sort.Strings(res.ServerAccepts)
	sort.Strings(res.ClientConnects)
	return res
}

const legacyTLSGoldenFile = "testdata/legacy_tls_defaults.json"

// TestLegacyTLSDefaultsGolden records (TYK_UPDATE_TLS_GOLDEN=1) or checks what a
// default tls.Config accepts and connects to. The file was recorded on release-5.13
// with Go 1.26 and the godebug lines of go.mod (tls10server=1, tls3des=1, tlsrsakex=1),
// which is the TLS behaviour customers have before the Go 1.27 upgrade.
func TestLegacyTLSDefaultsGolden(t *testing.T) {
	got := probeTLS(t, func() *tls.Config { return &tls.Config{} })

	if os.Getenv("TYK_UPDATE_TLS_GOLDEN") == "1" {
		b, err := json.MarshalIndent(got, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(legacyTLSGoldenFile), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(legacyTLSGoldenFile, append(b, '\n'), 0o644); err != nil { //nolint:gosec // test data
			t.Fatal(err)
		}
		t.Logf("wrote %s: %d server, %d client entries", legacyTLSGoldenFile, len(got.ServerAccepts), len(got.ClientConnects))
		return
	}
	want := readLegacyTLSGolden(t)

	// The legacy defaults must reproduce the recording on any Go version: on Go 1.26
	// with the godebug lines and on Go 1.27, which no longer has them.
	setLegacyTLSDefaultsForTest(t, true)
	server := probeTLS(t, func() *tls.Config { return ServerTLSDefaults(&tls.Config{}) })
	client := probeTLS(t, func() *tls.Config { return ClientTLSDefaults(&tls.Config{}) })
	assert.Equal(t, want.ServerAccepts, server.ServerAccepts, "server with legacy defaults")
	assert.Equal(t, want.ClientConnects, client.ClientConnects, "client with legacy defaults")
}

func readLegacyTLSGolden(t *testing.T) tlsProbeResult {
	t.Helper()
	b, err := os.ReadFile(legacyTLSGoldenFile)
	require.NoError(t, err)
	var want tlsProbeResult
	require.NoError(t, json.Unmarshal(b, &want))
	require.NotEmpty(t, want.ServerAccepts)
	require.NotEmpty(t, want.ClientConnects)
	return want
}

// setLegacyTLSDefaultsForTest sets the process-wide setting and restores it after the test.
func setLegacyTLSDefaultsForTest(t *testing.T, on bool) {
	t.Helper()
	prev := LegacyTLSDefaults()
	SetLegacyTLSDefaults(on)
	t.Cleanup(func() { SetLegacyTLSDefaults(prev) })
}
