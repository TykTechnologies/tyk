//go:build go1.27

package crypto

import (
	"crypto/tls"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// With the legacy defaults off, Go 1.27's own defaults apply. Before Go 1.27 the
// godebug lines of go.mod kept the legacy behaviour regardless of the setting, so
// this test only runs from Go 1.27 on.
func TestNewTLSDefaultsGo127(t *testing.T) {
	want := readLegacyTLSGolden(t)
	setLegacyTLSDefaultsForTest(t, false)

	server := probeTLS(t, func() *tls.Config { return ServerTLSDefaults(&tls.Config{}) })
	client := probeTLS(t, func() *tls.Config { return ClientTLSDefaults(&tls.Config{}) })

	legacyOnly := func(entry string) bool {
		return strings.HasPrefix(entry, "1.0 ") || strings.HasPrefix(entry, "1.1 ") ||
			strings.Contains(entry, "3DES") || strings.HasPrefix(entry, "1.2 TLS_RSA_")
	}
	for _, e := range server.ServerAccepts {
		assert.False(t, legacyOnly(e), "server accepts %s with the legacy defaults off", e)
	}
	for _, e := range client.ClientConnects {
		assert.False(t, legacyOnly(e), "client connects with %s with the legacy defaults off", e)
	}

	// Everything else that worked before still works.
	for _, e := range want.ServerAccepts {
		if !legacyOnly(e) {
			assert.Contains(t, server.ServerAccepts, e)
		}
	}
	for _, e := range want.ClientConnects {
		if !legacyOnly(e) {
			assert.Contains(t, client.ClientConnects, e)
		}
	}
}
