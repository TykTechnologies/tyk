package storage

import (
	"context"
	"crypto/tls"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/internal/crypto"
	"github.com/TykTechnologies/tyk/test/tlshello"
)

// legacySuite is in the legacy_tls_defaults list and not in Go's default list.
const legacySuite = tls.TLS_RSA_WITH_AES_128_GCM_SHA256

func TestNewConnectorLegacyTLSDefaults(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run("legacy_tls_defaults="+strconv.FormatBool(legacy), func(t *testing.T) {
			crypto.SetLegacyTLSDefaults(legacy)
			t.Cleanup(func() { crypto.SetLegacyTLSDefaults(false) })

			srv := tlshello.NewServer(t)

			host, portStr, err := net.SplitHostPort(srv.Addr)
			require.NoError(t, err)

			port, err := strconv.Atoi(portStr)
			require.NoError(t, err)

			var conf config.Config
			conf.Storage.Host = host
			conf.Storage.Port = port
			conf.Storage.UseSSL = true
			conf.Storage.Timeout = 2

			conn, err := NewConnector(DefaultConn, conf)
			require.NoError(t, err)

			t.Cleanup(func() {
				if err := conn.Disconnect(context.Background()); err != nil {
					t.Logf("Disconnect() error = %v", err)
				}
			})

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			require.Error(t, conn.Ping(ctx), "the test server's certificate is not trusted")
			require.Equal(t, legacy, srv.Offered(t, legacySuite))
		})
	}
}
