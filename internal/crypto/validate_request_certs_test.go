package crypto

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testCert is a certificate with the private key that signs certificates it issues.
type testCert struct {
	cert *x509.Certificate
	key  *rsa.PrivateKey
}

// issueTestCert creates a certificate from tmpl, signed by issuer, or self-signed when issuer is nil.
func issueTestCert(t *testing.T, tmpl *x509.Certificate, issuer *testCert) *testCert {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	require.NoError(t, err)

	tmpl.SerialNumber = serial
	tmpl.BasicConstraintsValid = true
	if tmpl.NotBefore.IsZero() {
		tmpl.NotBefore = time.Now().Add(-time.Hour)
	}
	if tmpl.NotAfter.IsZero() {
		tmpl.NotAfter = time.Now().Add(24 * time.Hour)
	}

	parent, signer := tmpl, key
	if issuer != nil {
		parent, signer = issuer.cert, issuer.key
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return &testCert{cert: cert, key: key}
}

func caTemplate(name string, extKeyUsage ...x509.ExtKeyUsage) *x509.Certificate {
	return &x509.Certificate{
		Subject:     pkix.Name{CommonName: name},
		IsCA:        true,
		KeyUsage:    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage: extKeyUsage,
	}
}

func leafTemplate(name string, extKeyUsage ...x509.ExtKeyUsage) *x509.Certificate {
	return &x509.Certificate{
		Subject:     pkix.Name{CommonName: name},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: extKeyUsage,
	}
}

// allowListEntry returns c the way the certificate store lists it: parsed, with its fingerprint cached
// in the first extension.
func allowListEntry(t *testing.T, c *testCert) *tls.Certificate {
	t.Helper()

	leaf, err := x509.ParseCertificate(c.cert.Raw)
	require.NoError(t, err)

	leaf.Extensions = append([]pkix.Extension{{Value: []byte(HexSHA256(leaf.Raw))}}, leaf.Extensions...)

	return &tls.Certificate{Certificate: [][]byte{leaf.Raw}, Leaf: leaf}
}

// allowListChainEntry returns chain the way the certificate store lists a stored certificate chain: one entry
// whose leaf is the first certificate and whose cached fingerprint is the last certificate's.
func allowListChainEntry(t *testing.T, chain ...*testCert) *tls.Certificate {
	t.Helper()

	entry := allowListEntry(t, chain[0])
	entry.Leaf.Extensions[0].Value = []byte(HexSHA256(chain[len(chain)-1].cert.Raw))

	for _, c := range chain[1:] {
		entry.Certificate = append(entry.Certificate, c.cert.Raw)
	}

	return entry
}

func requestPresenting(chain ...*testCert) *http.Request {
	peers := make([]*x509.Certificate, 0, len(chain))
	for _, c := range chain {
		peers = append(peers, c.cert)
	}

	r := &http.Request{TLS: &tls.ConnectionState{PeerCertificates: peers}}

	return r
}

func TestValidateRequestCerts(t *testing.T) {
	clientAuth := x509.ExtKeyUsageClientAuth
	serverAuth := x509.ExtKeyUsageServerAuth

	ca := issueTestCert(t, caTemplate("Company CA"), nil)
	alice := issueTestCert(t, leafTemplate("alice", clientAuth), ca)
	bob := issueTestCert(t, leafTemplate("bob", clientAuth), ca)
	attacker := issueTestCert(t, leafTemplate("attacker", clientAuth), nil)
	serverOnly := issueTestCert(t, leafTemplate("server only", serverAuth), ca)
	noExtKeyUsage := issueTestCert(t, leafTemplate("no extended key usage"), ca)

	intermediate := issueTestCert(t, caTemplate("Intermediate CA"), ca)
	viaIntermediate := issueTestCert(t, leafTemplate("via intermediate", clientAuth), intermediate)

	serverOnlyIntermediate := issueTestCert(t, caTemplate("Server-only intermediate", serverAuth), ca)
	viaServerOnlyIntermediate := issueTestCert(t, leafTemplate("via server-only intermediate", clientAuth), serverOnlyIntermediate)

	notACA := issueTestCert(t, leafTemplate("Issuer X"), nil)
	issuedByNotACA := issueTestCert(t, leafTemplate("issued by Issuer X", clientAuth), notACA)

	expiredTemplate := leafTemplate("expired", clientAuth)
	expiredTemplate.NotBefore = time.Now().AddDate(0, -1, 0)
	expiredTemplate.NotAfter = time.Now().AddDate(0, 0, -5)
	expired := issueTestCert(t, expiredTemplate, ca)

	expiredSelfSignedTemplate := leafTemplate("expired self-signed", clientAuth)
	expiredSelfSignedTemplate.NotBefore = time.Now().AddDate(0, -1, 0)
	expiredSelfSignedTemplate.NotAfter = time.Now().AddDate(0, 0, -5)
	expiredSelfSigned := issueTestCert(t, expiredSelfSignedTemplate, nil)

	tests := []struct {
		name    string
		allowed []*testCert
		chain   []*testCert
		wantErr error // checked with ErrorIs when set
		allow   bool
	}{
		{
			name:    "self-signed certificate followed by a copy of a pinned certificate is rejected",
			allowed: []*testCert{alice},
			chain:   []*testCert{attacker, alice},
		},
		{
			name:    "self-signed certificate followed by a copy of an allowed CA is rejected",
			allowed: []*testCert{ca},
			chain:   []*testCert{attacker, ca},
		},
		{
			name:    "pinned certificate is allowed",
			allowed: []*testCert{alice},
			chain:   []*testCert{alice},
			allow:   true,
		},
		{
			name:    "pinned certificate sent with its CA is allowed",
			allowed: []*testCert{alice},
			chain:   []*testCert{alice, ca},
			allow:   true,
		},
		{
			name:    "certificate from the same CA as a pinned certificate is rejected",
			allowed: []*testCert{alice},
			chain:   []*testCert{bob},
		},
		{
			name:    "certificate from the same CA as a pinned certificate is rejected when sent with the CA",
			allowed: []*testCert{alice},
			chain:   []*testCert{bob, ca},
		},
		{
			name:    "client authentication certificate signed by an allowed CA is allowed alone",
			allowed: []*testCert{ca},
			chain:   []*testCert{alice},
			allow:   true,
		},
		{
			name:    "client authentication certificate signed by an allowed CA is allowed with the CA",
			allowed: []*testCert{ca},
			chain:   []*testCert{alice, ca},
			allow:   true,
		},
		{
			name:    "certificate with no extended key usage signed by an allowed CA is allowed",
			allowed: []*testCert{ca},
			chain:   []*testCert{noExtKeyUsage},
			allow:   true,
		},
		{
			name:    "certificate signed by an intermediate is allowed when it sends the intermediate and the root is allowed",
			allowed: []*testCert{ca},
			chain:   []*testCert{viaIntermediate, intermediate},
			allow:   true,
		},
		{
			name:    "certificate signed by an intermediate is rejected when it does not send the intermediate and only the root is allowed",
			allowed: []*testCert{ca},
			chain:   []*testCert{viaIntermediate},
		},
		{
			name:    "certificate signed by an allowed intermediate is allowed",
			allowed: []*testCert{intermediate},
			chain:   []*testCert{viaIntermediate, intermediate},
			allow:   true,
		},
		{
			name:    "server authentication only certificate signed by an allowed CA is rejected",
			allowed: []*testCert{ca},
			chain:   []*testCert{serverOnly},
		},
		{
			name:    "server authentication only certificate signed by an allowed CA is rejected when sent with the CA",
			allowed: []*testCert{ca},
			chain:   []*testCert{serverOnly, ca},
		},
		{
			name:    "certificate is rejected when its intermediate is limited to server authentication",
			allowed: []*testCert{ca},
			chain:   []*testCert{viaServerOnlyIntermediate, serverOnlyIntermediate},
		},
		{
			name:    "certificate is rejected when its allowed issuer is not a CA",
			allowed: []*testCert{notACA},
			chain:   []*testCert{issuedByNotACA, notACA},
		},
		{
			name:    "expired pinned certificate is rejected as expired",
			allowed: []*testCert{expiredSelfSigned},
			chain:   []*testCert{expiredSelfSigned},
			wantErr: ErrCertExpired,
		},
		{
			name:    "expired certificate signed by an allowed CA is rejected",
			allowed: []*testCert{ca},
			chain:   []*testCert{expired, ca},
		},
		{
			name:    "no certificate is rejected",
			allowed: []*testCert{alice, ca},
			wantErr: ErrTlsRequired,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			allowList := make([]*tls.Certificate, 0, len(tc.allowed))
			for _, c := range tc.allowed {
				allowList = append(allowList, allowListEntry(t, c))
			}

			err := ValidateRequestCerts(requestPresenting(tc.chain...), allowList)

			switch {
			case tc.allow:
				assert.NoError(t, err)
			case tc.wantErr != nil:
				assert.ErrorIs(t, err, tc.wantErr)
			default:
				assert.Error(t, err)
			}
		})
	}

	t.Run("stored chain of a client certificate and its CA", func(t *testing.T) {
		allowList := []*tls.Certificate{allowListChainEntry(t, alice, ca)}

		assert.NoError(t, ValidateRequestCerts(requestPresenting(alice, ca), allowList), "client certificate with its CA")
		assert.NoError(t, ValidateRequestCerts(requestPresenting(alice), allowList), "client certificate alone")
		assert.Error(t, ValidateRequestCerts(requestPresenting(attacker, ca), allowList), "self-signed certificate followed by a copy of the CA")
		assert.Error(t, ValidateRequestCerts(requestPresenting(attacker, alice), allowList), "self-signed certificate followed by a copy of the client certificate")
		assert.Error(t, ValidateRequestCerts(requestPresenting(bob), allowList), "another certificate from the same CA")
		assert.Error(t, ValidateRequestCerts(requestPresenting(bob, ca), allowList), "another certificate from the same CA, sent with the CA")
	})

	t.Run("stored chain pins its first certificate whatever its key usage", func(t *testing.T) {
		allowList := []*tls.Certificate{allowListChainEntry(t, serverOnly, ca)}

		assert.NoError(t, ValidateRequestCerts(requestPresenting(serverOnly, ca), allowList))
	})

	t.Run("stored bundle of an intermediate CA and its root trusts both CAs", func(t *testing.T) {
		allowList := []*tls.Certificate{allowListChainEntry(t, intermediate, ca)}

		assert.NoError(t, ValidateRequestCerts(requestPresenting(alice, ca), allowList), "certificate issued by the root, with the root")
		assert.NoError(t, ValidateRequestCerts(requestPresenting(alice), allowList), "certificate issued by the root, alone")
		assert.NoError(t, ValidateRequestCerts(requestPresenting(viaIntermediate), allowList), "certificate issued by the intermediate, alone")
		assert.Error(t, ValidateRequestCerts(requestPresenting(attacker, ca), allowList), "self-signed certificate followed by a copy of the root")
		assert.Error(t, ValidateRequestCerts(requestPresenting(attacker, intermediate), allowList), "self-signed certificate followed by a copy of the intermediate")
	})

	t.Run("stored chain whose second certificate is not a CA grants nothing through it", func(t *testing.T) {
		allowList := []*tls.Certificate{allowListChainEntry(t, attacker, notACA)}

		assert.Error(t, ValidateRequestCerts(requestPresenting(issuedByNotACA, notACA), allowList))
	})

	t.Run("entries that could not be parsed are skipped", func(t *testing.T) {
		err := ValidateRequestCerts(requestPresenting(alice), []*tls.Certificate{nil, allowListEntry(t, ca)})
		assert.NoError(t, err)
	})

	t.Run("request without TLS is rejected", func(t *testing.T) {
		err := ValidateRequestCerts(&http.Request{}, []*tls.Certificate{allowListEntry(t, ca)})
		assert.Error(t, err)
	})
}
