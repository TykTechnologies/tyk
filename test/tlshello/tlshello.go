// Package tlshello records the cipher suites TLS clients offer, for tests that
// check which suites a connection offers.
package tlshello

import (
	"context"
	"crypto/tls"
	"net"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
)

// Server is a TLS listener that records the cipher suites of every ClientHello.
// Its certificate is not trusted by the clients under test, so the handshakes fail
// after the ClientHello; only the hello matters.
type Server struct {
	// Addr is the host:port the server listens on.
	Addr string

	mu     sync.Mutex
	hellos [][]uint16
}

// NewServer starts a Server that is closed when the test ends.
func NewServer(t *testing.T) *Server {
	t.Helper()

	certSrv := httptest.NewTLSServer(nil)
	t.Cleanup(certSrv.Close)

	s := &Server{}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: certSrv.TLS.Certificates,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			s.mu.Lock()
			s.hellos = append(s.hellos, slices.Clone(hello.CipherSuites))
			s.mu.Unlock()

			return nil, nil
		},
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	t.Cleanup(func() {
		if err := ln.Close(); err != nil {
			t.Logf("close listener: %v", err)
		}
	})

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}

			go handshake(conn)
		}
	}()

	s.Addr = ln.Addr().String()

	return s
}

func handshake(conn net.Conn) {
	defer func() {
		if err := conn.Close(); err != nil {
			return
		}
	}()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return
	}

	// The handshake fails on purpose, so its error is not used.
	if err := tlsConn.HandshakeContext(context.Background()); err != nil {
		return
	}
}

// Offered reports whether every ClientHello received so far offers suite. It
// fails the test when no ClientHello was received.
func (s *Server) Offered(t *testing.T, suite uint16) bool {
	t.Helper()

	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.hellos) == 0 {
		t.Fatal("the server received no ClientHello")
	}

	for _, suites := range s.hellos {
		if !slices.Contains(suites, suite) {
			return false
		}
	}

	return true
}
