package gateway

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/certs"
	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/internal/crypto"
	"github.com/TykTechnologies/tyk/test"
)

// allowListTestCerts holds the certificates the allow-list tests present and allow.
type allowListTestCerts struct {
	caPEM         []byte
	clientPEM     []byte
	client        tls.Certificate // client authentication certificate signed by the CA
	clientWithCA  tls.Certificate // the same certificate, followed by the CA
	serverOnly    tls.Certificate // server authentication only certificate signed by the CA
	attackerAlone tls.Certificate // self-signed certificate
	attackerCopy  tls.Certificate // self-signed certificate, followed by a copy of the client certificate
	attackerCA    tls.Certificate // self-signed certificate, followed by a copy of the CA
}

func newAllowListTestCerts(t *testing.T) allowListTestCerts {
	t.Helper()

	caPEM, caKeyPEM, err := crypto.GenerateRootCertAndKey(t)
	require.NoError(t, err)
	caDER := pemToDER(t, caPEM)

	clientPEM, clientKeyPEM, err := crypto.GenerateClientCertAndKeyPEM(t, caPEM, caKeyPEM)
	require.NoError(t, err)
	client, err := tls.X509KeyPair(clientPEM.Bytes(), clientKeyPEM.Bytes())
	require.NoError(t, err)

	serverPEM, serverKeyPEM, err := crypto.GenerateServerCertAndKeyPEM(t, caPEM, caKeyPEM)
	require.NoError(t, err)
	serverOnly, err := tls.X509KeyPair(serverPEM.Bytes(), serverKeyPEM.Bytes())
	require.NoError(t, err)

	_, _, _, attacker := crypto.GenCertificate(&x509.Certificate{}, false)

	return allowListTestCerts{
		caPEM:         caPEM,
		clientPEM:     clientPEM.Bytes(),
		client:        client,
		clientWithCA:  presentedChain(client, caDER),
		serverOnly:    serverOnly,
		attackerAlone: attacker,
		attackerCopy:  presentedChain(attacker, client.Certificate[0]),
		attackerCA:    presentedChain(attacker, caDER),
	}
}

func pemToDER(t *testing.T, data []byte) []byte {
	t.Helper()

	block, _ := pem.Decode(data)
	require.NotNil(t, block)

	return block.Bytes
}

// presentedChain returns cert, signed with its own key, followed by the extra certificates.
func presentedChain(cert tls.Certificate, extra ...[]byte) tls.Certificate {
	chain := cert
	chain.Certificate = append(append([][]byte{}, cert.Certificate...), extra...)
	chain.Leaf = nil

	return chain
}

// presentingClient returns a client that always sends cert in the TLS handshake,
// whatever certificate authorities the Gateway names as acceptable.
func presentingClient(cert tls.Certificate) *http.Client {
	tlsConfig := &tls.Config{
		InsecureSkipVerify: true,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &cert, nil
		},
	}

	return &http.Client{Transport: &http.Transport{TLSClientConfig: tlsConfig}}
}

func startAllowListTestGateway(t *testing.T, extraConf func(*config.Config)) *Test {
	t.Helper()

	_, _, serverPEM, _ := crypto.GenServerCertificate()
	serverCertID, _, err := certs.GetCertIDAndChainPEM(serverPEM, "")
	require.NoError(t, err)

	ts := StartTest(func(globalConf *config.Config) {
		globalConf.HttpServerOptions.UseSSL = true
		globalConf.HttpServerOptions.SSLCertificates = []string{serverCertID}
		globalConf.SuppressRedisSignalReload = true
		extraConf(globalConf)
	})
	t.Cleanup(func() {
		ts.Close()
		tlsConfigCache.Flush()
	})

	_, err = ts.Gw.CertificateManager.Add(serverPEM, "")
	require.NoError(t, err)
	ts.ReloadGatewayProxy()

	return ts
}

func TestMutualTLSAPIAllowListChecksPresentedCertificate(t *testing.T) {
	c := newAllowListTestCerts(t)

	setup := func(t *testing.T, allowedPEM []byte) *Test {
		t.Helper()

		ts := startAllowListTestGateway(t, func(globalConf *config.Config) {
			globalConf.Security.ControlAPIUseMutualTLS = false
		})

		allowedID, err := ts.Gw.CertificateManager.Add(allowedPEM, "")
		require.NoError(t, err)

		ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
			spec.APIID = "mtls-allow-list"
			spec.UseMutualTLSAuth = true
			spec.Proxy.ListenPath = "/mtls-allow-list"
			spec.ClientCertificates = []string{allowedID}
		})

		return ts
	}

	request := func(cert tls.Certificate, code int) test.TestCase {
		return test.TestCase{Domain: "localhost", Path: "/mtls-allow-list", Client: presentingClient(cert), Code: code}
	}

	t.Run("pinned client certificate", func(t *testing.T) {
		ts := setup(t, c.clientPEM)

		_, _ = ts.Run(t, []test.TestCase{
			request(c.client, http.StatusOK),
			request(c.attackerAlone, http.StatusForbidden),
			request(c.attackerCopy, http.StatusForbidden),
			{Domain: "localhost", Path: "/mtls-allow-list", Client: GetTLSClient(nil, nil), Code: http.StatusForbidden},
		}...)
	})

	t.Run("allowed CA", func(t *testing.T) {
		ts := setup(t, c.caPEM)

		_, _ = ts.Run(t, []test.TestCase{
			request(c.client, http.StatusOK),
			request(c.clientWithCA, http.StatusOK),
			request(c.attackerCA, http.StatusForbidden),
			request(c.serverOnly, http.StatusForbidden),
		}...)
	})
}

// The control API with mutual TLS verifies the client certificate against the allowed certificates in the TLS
// handshake, so a self-signed certificate never reaches the allow-list check there. This test shows that the
// handshake still rejects those chains, and that the allow-list check accepts a client authentication
// certificate signed by the allowed CA, whether the client sends the CA or not.
func TestControlAPIMutualTLSAllowListChecksPresentedCertificate(t *testing.T) {
	c := newAllowListTestCerts(t)

	ts := startAllowListTestGateway(t, func(globalConf *config.Config) {
		globalConf.Security.ControlAPIUseMutualTLS = true
		globalConf.ControlAPIHostname = "localhost"
	})

	caID, err := ts.Gw.CertificateManager.Add(c.caPEM, "")
	require.NoError(t, err)

	globalConf := ts.Gw.GetConfig()
	globalConf.Security.Certificates.ControlAPI = []string{caID}
	ts.Gw.SetConfig(globalConf)
	ts.ReloadGatewayProxy()

	request := func(cert tls.Certificate, code int) test.TestCase {
		return test.TestCase{
			Path: "/tyk/certs", ControlRequest: true, AdminAuth: true, Client: presentingClient(cert), Code: code,
		}
	}

	handshakeRejected := func(cert tls.Certificate) test.TestCase {
		return test.TestCase{
			Path: "/tyk/certs", ControlRequest: true, AdminAuth: true, Client: presentingClient(cert), ErrorMatch: "tls: ",
		}
	}

	_, _ = ts.Run(t, []test.TestCase{
		request(c.client, http.StatusOK),
		request(c.clientWithCA, http.StatusOK),
		handshakeRejected(c.attackerCA),
		handshakeRejected(c.serverOnly),
	}...)

}

// issueChainCert creates a certificate from tmpl, signed by parent and parentKey, or self-signed when parent is nil.
func issueChainCert(t *testing.T, tmpl *x509.Certificate, parent *x509.Certificate, parentKey *rsa.PrivateKey) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	require.NoError(t, err)

	tmpl.SerialNumber = serial
	tmpl.BasicConstraintsValid = true
	tmpl.NotBefore = time.Now().Add(-time.Hour)
	tmpl.NotAfter = time.Now().Add(24 * time.Hour)

	if parent == nil {
		parent, parentKey = tmpl, key
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return cert, key
}

func TestClientValidatorUsesPresentedIntermediates(t *testing.T) {
	caTmpl := func(name string) *x509.Certificate {
		return &x509.Certificate{Subject: pkix.Name{CommonName: name}, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	}
	leafTmpl := func(name string) *x509.Certificate {
		return &x509.Certificate{
			Subject:     pkix.Name{CommonName: name},
			KeyUsage:    x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
	}

	root, rootKey := issueChainCert(t, caTmpl("Root CA"), nil, nil)
	intermediate, intermediateKey := issueChainCert(t, caTmpl("Intermediate CA"), root, rootKey)
	client, _ := issueChainCert(t, leafTmpl("client"), intermediate, intermediateKey)
	attacker, _ := issueChainCert(t, leafTmpl("attacker"), nil, nil)

	roots := x509.NewCertPool()
	roots.AddCert(root)
	validate := getClientValidator(nil, roots)

	assert.NoError(t, validate([][]byte{client.Raw, intermediate.Raw}, nil), "client certificate sent with its intermediate")
	assert.Error(t, validate([][]byte{client.Raw}, nil), "client certificate sent without its intermediate")
	assert.Error(t, validate([][]byte{attacker.Raw, intermediate.Raw, root.Raw}, nil), "self-signed certificate followed by copies of the CAs")
	assert.Error(t, validate(nil, nil), "no certificate")
}

func TestMutualTLSAPIRejectsCertificateWithoutItsKey(t *testing.T) {
	c := newAllowListTestCerts(t)

	ts := startAllowListTestGateway(t, func(globalConf *config.Config) {
		globalConf.Security.ControlAPIUseMutualTLS = false
	})

	allowedID, err := ts.Gw.CertificateManager.Add(c.clientPEM, "")
	require.NoError(t, err)

	ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
		spec.APIID = "mtls-possession"
		spec.UseMutualTLSAuth = true
		spec.Proxy.ListenPath = "/mtls-possession"
		spec.ClientCertificates = []string{allowedID}
	})

	// The client sends the pinned certificate but signs the handshake with another key.
	withoutKey := tls.Certificate{Certificate: c.client.Certificate, PrivateKey: c.attackerAlone.PrivateKey}

	_, _ = ts.Run(t, []test.TestCase{
		{Domain: "localhost", Path: "/mtls-possession", Client: presentingClient(c.client), Code: http.StatusOK},
		{Domain: "localhost", Path: "/mtls-possession", Client: presentingClient(withoutKey), ErrorMatch: "tls: "},
	}...)
}

// The TLS handshake verifies the client certificate for an API using mutual TLS when the API is alone on its
// domain and the Tyk Gateway API does not share its port, or when skip_client_ca_announcement is on. Otherwise
// it only requests the certificate, and the allow-list check is the only protection.
func TestMutualTLSAPIAllowListAcrossListenerSetups(t *testing.T) {
	setups := []struct {
		name             string
		conf             func(*config.Config)
		keylessAPI       bool
		handshakeRejects bool
	}{
		{
			name:             "separate control API port",
			conf:             func(globalConf *config.Config) { globalConf.ControlAPIPort = 1212 },
			handshakeRejects: true,
		},
		{
			name: "client CA announcement skipped",
			conf: func(globalConf *config.Config) {
				globalConf.HttpServerOptions.SkipClientCAAnnouncement = true
			},
			handshakeRejects: true,
		},
		{
			name: "separate control API port and client CA announcement skipped",
			conf: func(globalConf *config.Config) {
				globalConf.ControlAPIPort = 1212
				globalConf.HttpServerOptions.SkipClientCAAnnouncement = true
			},
			handshakeRejects: true,
		},
		{
			name:       "separate control API port and a keyless API on the same domain",
			conf:       func(globalConf *config.Config) { globalConf.ControlAPIPort = 1212 },
			keylessAPI: true,
		},
	}

	for _, setup := range setups {
		t.Run(setup.name, func(t *testing.T) {
			c := newAllowListTestCerts(t)

			ts := startAllowListTestGateway(t, func(globalConf *config.Config) {
				globalConf.Security.ControlAPIUseMutualTLS = false
				setup.conf(globalConf)
			})

			allowedID, err := ts.Gw.CertificateManager.Add(c.clientPEM, "")
			require.NoError(t, err)

			specs := []func(*APISpec){func(spec *APISpec) {
				spec.APIID = "mtls-setup"
				spec.UseMutualTLSAuth = true
				spec.Proxy.ListenPath = "/mtls-setup"
				spec.ClientCertificates = []string{allowedID}
			}}
			if setup.keylessAPI {
				specs = append(specs, func(spec *APISpec) {
					spec.APIID = "keyless-setup"
					spec.UseKeylessAccess = true
					spec.Proxy.ListenPath = "/keyless-setup"
				})
			}
			ts.Gw.BuildAndLoadAPI(specs...)

			attack := test.TestCase{Domain: "localhost", Path: "/mtls-setup", Client: presentingClient(c.attackerCopy), Code: http.StatusForbidden}
			if setup.handshakeRejects {
				attack = test.TestCase{Domain: "localhost", Path: "/mtls-setup", Client: presentingClient(c.attackerCopy), ErrorMatch: "tls: "}
			}

			_, _ = ts.Run(t, []test.TestCase{
				{Domain: "localhost", Path: "/mtls-setup", Client: presentingClient(c.client), Code: http.StatusOK},
				attack,
			}...)
		})
	}
}
