//go:build !windows && !plan9

package log

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewSyslogSink(t *testing.T) {
	t.Run("sends the formatted entry at the priority of its level", func(t *testing.T) {
		conn, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { assert.NoError(t, conn.Close()) })
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))

		sink, err := NewSyslogSink("udp", conn.LocalAddr().String(), &mockFormatter{})
		require.NoError(t, err)

		testCases := []struct {
			level    logrus.Level
			priority string
		}{
			{logrus.ErrorLevel, "<3>"},
			{logrus.WarnLevel, "<4>"},
			{logrus.InfoLevel, "<6>"},
			{logrus.DebugLevel, "<7>"},
		}

		buf := make([]byte, 64*1024)
		for _, tc := range testCases {
			sink.Sink(&logrus.Entry{Level: tc.level, Message: "msg-" + tc.level.String(), Data: logrus.Fields{}})

			n, _, err := conn.ReadFrom(buf)
			require.NoError(t, err)
			packet := string(buf[:n])
			assert.True(t, strings.HasPrefix(packet, tc.priority), "level %s: %q", tc.level, packet)
			assert.Contains(t, packet, "msg-"+tc.level.String())
		}
	})

	t.Run("returns the dial error", func(t *testing.T) {
		ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
		require.NoError(t, err)
		addr := ln.Addr().String()
		require.NoError(t, ln.Close())

		_, err = NewSyslogSink("tcp", addr, &mockFormatter{})
		assert.Error(t, err)
	})
}
