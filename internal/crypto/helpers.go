package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"

	"github.com/TykTechnologies/tyk/pkg/errpack"
)

var (
	ErrCertExpired = errors.New("Certificate has expired")
	ErrTlsRequired = errpack.New(
		"Client TLS certificate is required",
		errpack.WithLogLevel(logrus.InfoLevel),
		errpack.WithType(errpack.TypeDomain),
	)
)

// HexSHA256 calculates the SHA256 hash of the provided certificate bytes
// and returns the result as a hexadecimal string.
func HexSHA256(cert []byte) string {
	certSHA := sha256.Sum256(cert)
	return hex.EncodeToString(certSHA[:])
}

// GenCertificate generates a self-signed X.509 certificate based on the provided template.
// It returns the certificate, private key, combined PEM bytes, and a tls.Certificate.
//
// The function generates a private key, sets the certificate fields if not already set,
// and creates the certificate in PEM format. Use NotBefore and NotAfter in template to control
// the certificate expiry.
// If the NotBefore field of the template is zero-valued, it is set to the current time.
// If the NotAfter field is zero-valued, it is set to one hour after the NotBefore time.
// The generated certificate is then encoded to PEM format along with the private key.
//
// A tls.Certificate is created using the PEM-encoded certificate and private key.
// If setLeaf is true, the certificate's Leaf field is set to the template.
func GenCertificate(template *x509.Certificate, setLeaf bool) ([]byte, []byte, []byte, tls.Certificate) {
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)

	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, _ := rand.Int(rand.Reader, serialNumberLimit)
	template.SerialNumber = serialNumber
	template.BasicConstraintsValid = true
	if template.NotBefore.IsZero() {
		template.NotBefore = time.Now()
	}

	if template.NotAfter.IsZero() {
		template.NotAfter = template.NotBefore.Add(time.Hour)
	}

	derBytes, _ := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)

	var certPem, keyPem bytes.Buffer
	pem.Encode(&certPem, &pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	pem.Encode(&keyPem, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})

	clientCert, _ := tls.X509KeyPair(certPem.Bytes(), keyPem.Bytes())
	if setLeaf {
		clientCert.Leaf = template
	}
	combinedPEM := bytes.Join([][]byte{certPem.Bytes(), keyPem.Bytes()}, []byte("\n"))

	return certPem.Bytes(), keyPem.Bytes(), combinedPEM, clientCert
}

// GenServerCertificate generates a self-signed server certificate for "localhost"
// with DNS names "localhost" and IP addresses 127.0.0.1 and ::.
// It returns the certificate, private key, combined PEM bytes, and a tls.Certificate.
func GenServerCertificate() ([]byte, []byte, []byte, tls.Certificate) {
	certPem, privPem, combinedPEM, cert := GenCertificate(&x509.Certificate{
		DNSNames:    []string{"localhost"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::")},
	}, false)

	return certPem, privPem, combinedPEM, cert
}

// ValidateRequestCerts validates the client TLS certificate against a list of allowed certificates configured in API definition.
// Only the first certificate the client presents is checked, because it is the only one the client proved it owns
// in the TLS handshake. It is allowed when it is pinned in certs, or when it chains to a CA in certs for client
// authentication; the other presented certificates are used only as intermediates for that chain.
// It returns an error if TLS is not enabled, the client certificate is missing, or if it is not allowed or expired.
func ValidateRequestCerts(r *http.Request, certs []*tls.Certificate) error {
	if r.TLS == nil {
		return errors.New("TLS not enabled")
	}

	if len(r.TLS.PeerCertificates) == 0 {
		return ErrTlsRequired
	}

	clientCert := r.TLS.PeerCertificates[0]
	certID := HexSHA256(clientCert.Raw)

	var allowedCAs []*x509.Certificate

	for _, cert := range certs {
		// In case a cert can't be parsed or is invalid,
		// it will be present in the cert list as 'nil'
		if cert == nil {
			continue
		}

		// Extensions[0] contains cache of certificate SHA256. For a stored certificate chain it holds the
		// last certificate's fingerprint, so the chain's first certificate is also compared directly.
		pinned := string(cert.Leaf.Extensions[0].Value) == certID ||
			(len(cert.Certificate) > 1 && bytes.Equal(cert.Certificate[0], clientCert.Raw))

		if pinned {
			if time.Now().After(cert.Leaf.NotAfter) {
				return ErrCertExpired
			}
			// Happy flow, we matched a certificate
			return nil
		}

		if cert.Leaf.IsCA {
			allowedCAs = append(allowedCAs, cert.Leaf)
			// An entry that starts with a CA is a CA bundle, so every CA in it is allowed. An entry that starts
			// with a client certificate pins that certificate only, and the CA stored after it is not trusted.
			allowedCAs = appendCACertificates(allowedCAs, cert.Certificate[1:])
		}
	}

	if len(allowedCAs) > 0 && verifyClientCertChain(clientCert, r.TLS.PeerCertificates[1:], allowedCAs) == nil {
		return nil
	}

	return errors.New("Certificate with SHA256 " + certID + " not allowed")
}

// appendCACertificates appends the CA certificates in rawCerts to cas. Certificates that are not CAs,
// or that cannot be parsed, are skipped.
func appendCACertificates(cas []*x509.Certificate, rawCerts [][]byte) []*x509.Certificate {
	for _, raw := range rawCerts {
		cert, err := x509.ParseCertificate(raw)
		if err == nil && cert.IsCA {
			cas = append(cas, cert)
		}
	}

	return cas
}

// verifyClientCertChain verifies that clientCert chains to one of allowedCAs for client authentication.
// The presented certificates are used only to build the chain; those that are already allowed CAs are left out,
// so that the chain is not verified twice.
func verifyClientCertChain(clientCert *x509.Certificate, presented []*x509.Certificate, allowedCAs []*x509.Certificate) error {
	roots := x509.NewCertPool()
	for _, ca := range allowedCAs {
		roots.AddCert(ca)
	}

	intermediates := x509.NewCertPool()
	for _, cert := range presented {
		if !slices.ContainsFunc(allowedCAs, cert.Equal) {
			intermediates.AddCert(cert)
		}
	}

	_, err := clientCert.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})

	return err
}

// IsPublicKey verifies if given certificate is a public key only.
func IsPublicKey(cert *tls.Certificate) bool {
	return cert.Leaf != nil && strings.HasPrefix(cert.Leaf.Subject.CommonName, "Public Key: ")
}

// AddCACertificatesFromChainToPool traverses a certificate chain and adds only CA certificates to the provided pool.
// This is necessary when certificate chains include intermediate CA certificates that need to be added
// to the client CA pool for mTLS authentication.
//
// The function handles two scenarios:
// 1. Single certificate (len=1): If the certificate has IsCA=true, it is added as a trust anchor
// 2. Certificate chain (len>1): Skips the leaf certificate (index 0) and adds only CA certificates from the chain
//
// In both cases, only certificates with IsCA=true are added to the pool.
// Parsing errors are logged but do not stop processing of remaining certificates in the chain.
func AddCACertificatesFromChainToPool(pool *x509.CertPool, cert *tls.Certificate) {
	if pool == nil || cert == nil {
		return
	}

	// Handle single certificate case (e.g., self-signed CA certificate or pinned certificate)
	// For backward compatibility and certificate pinning use cases, we add single certificates
	// to the pool regardless of IsCA flag.
	if len(cert.Certificate) == 1 {
		var certToAdd *x509.Certificate
		if cert.Leaf != nil {
			certToAdd = cert.Leaf
		} else {
			// Only re-parse if Leaf is not set
			parsedCert, err := x509.ParseCertificate(cert.Certificate[0])
			if err != nil {
				logrus.WithFields(logrus.Fields{
					"index": 0,
					"error": err,
				}).Error("Failed to parse certificate")
				return
			}
			certToAdd = parsedCert
		}

		pool.AddCert(certToAdd)
		logrus.WithFields(logrus.Fields{
			"subject": certToAdd.Subject.CommonName,
			"isCA":    certToAdd.IsCA,
		}).Debug("Added certificate to pool")
		return
	}

	// Handle certificate chain: skip index 0 (the leaf certificate), process CA certificates
	for i := 1; i < len(cert.Certificate); i++ {
		parsedCert, err := x509.ParseCertificate(cert.Certificate[i])
		if err != nil {
			logrus.WithFields(logrus.Fields{
				"index": i,
				"error": err,
			}).Error("Failed to parse certificate in chain")
			continue
		}

		// Only add if it's a CA certificate
		if parsedCert.IsCA {
			pool.AddCert(parsedCert)
			logrus.WithFields(logrus.Fields{
				"subject": parsedCert.Subject.CommonName,
				"index":   i,
			}).Debug("Added CA certificate from chain to pool")
		}
	}
}

// PrefixPublicKeyCommonName returns x509.Certificate with prefixed CommonName.
// This is used in UI/response to hint the type certificate during listing.
func PrefixPublicKeyCommonName(blockBytes []byte) *x509.Certificate {
	return &x509.Certificate{
		Subject: pkix.Name{
			CommonName: "Public Key: " + HexSHA256(blockBytes),
		},
	}
}

// GenerateRSAPublicKey generates an RSA public key.
func GenerateRSAPublicKey(tb testing.TB) []byte {
	tb.Helper()
	// Generate a private key.
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	assert.NoError(tb, err)

	// Derive the public key from the private key.
	publicKey := &priv.PublicKey

	// Save the public key in PEM format.
	publicKeyBytes, err := x509.MarshalPKIXPublicKey(publicKey)
	assert.NoError(tb, err)

	publicKeyBlock := &pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: publicKeyBytes,
	}

	publicKeyPEM := pem.EncodeToMemory(publicKeyBlock)
	return publicKeyPEM
}

func GetPaddedString(str string) []byte {
	return []byte(RightPad2Len(str, "=", 32))
}

// encrypt string to base64 crypto using AES
func Encrypt(key []byte, str string) string {
	plaintext := []byte(str)

	block, err := aes.NewCipher(key)
	if err != nil {
		logrus.Error(err)
		return ""
	}

	// The IV needs to be unique, but not secure. Therefore, it's common to
	// include it at the beginning of the ciphertext.
	ciphertext := make([]byte, aes.BlockSize+len(plaintext))
	iv := ciphertext[:aes.BlockSize]
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		logrus.Error(err)
		return ""
	}

	stream := cipher.NewCFBEncrypter(block, iv)
	stream.XORKeyStream(ciphertext[aes.BlockSize:], plaintext)

	// convert to base64
	return base64.URLEncoding.EncodeToString(ciphertext)
}

// Decrypt from base64 to decrypted string
func Decrypt(key []byte, cryptoText string) string {
	ciphertext, err := base64.URLEncoding.DecodeString(cryptoText)
	if err != nil {
		logrus.Error(err)
		return ""
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		logrus.Error(err)
		return ""
	}

	// The IV needs to be unique, but not secure. Therefore it's common to
	// include it at the beginning of the ciphertext.
	if len(ciphertext) < aes.BlockSize {
		logrus.Error("ciphertext too short")
		return ""
	}
	iv := ciphertext[:aes.BlockSize]
	ciphertext = ciphertext[aes.BlockSize:]

	stream := cipher.NewCFBDecrypter(block, iv)

	// XORKeyStream can work in-place if the two arguments are the same.
	stream.XORKeyStream(ciphertext, ciphertext)

	return string(ciphertext)
}

func RightPad2Len(s, padStr string, overallLen int) string {
	padCountInt := 1 + (overallLen-len(padStr))/len(padStr)
	retStr := s + strings.Repeat(padStr, padCountInt)
	return retStr[:overallLen]
}
