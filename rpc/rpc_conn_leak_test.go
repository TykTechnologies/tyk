package rpc

import (
	"net"
	"runtime"
	"testing"
	"time"
	"weak"

	"github.com/stretchr/testify/require"
)

type leakProbeConn struct{ net.Conn }

func TestOnConnectFuncDoesNotRetainConnections(t *testing.T) {
	wasConnected := values.ClientIsConnected()
	t.Cleanup(func() { values.clientIsConnected.Store(wasConnected) })

	client, server := net.Pipe()
	t.Cleanup(func() { _ = server.Close() })

	probe := weak.Make(trackLeakProbe(t, client))

	require.Eventually(t, func() bool {
		runtime.GC()
		return probe.Value() == nil
	}, 5*time.Second, 10*time.Millisecond, "the connection is still referenced after it was closed")
}

func trackLeakProbe(t *testing.T, client net.Conn) *leakProbeConn {
	t.Helper()

	conn := &leakProbeConn{Conn: client}
	_, _, err := onConnectFunc(conn)
	require.NoError(t, err)
	require.NoError(t, conn.Close())

	return conn
}
