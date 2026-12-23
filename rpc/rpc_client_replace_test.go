package rpc

import (
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/gorpc"
)

// prefaceListener consumes the connection preface the RPC client writes before gorpc traffic.
type prefaceListener struct {
	net.Listener
}

func (l *prefaceListener) Init(addr string) (err error) {
	l.Listener, err = (&net.ListenConfig{}).Listen(context.Background(), "tcp", addr)
	return err
}

func (l *prefaceListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}

	head := make([]byte, len("proto2")+1)
	if _, err := io.ReadFull(conn, head); err != nil {
		return nil, errors.Join(err, conn.Close())
	}
	if _, err := io.CopyN(io.Discard, conn, int64(head[len(head)-1])); err != nil {
		return nil, errors.Join(err, conn.Close())
	}

	return conn, nil
}

func countGoroutines(frame string) int {
	buf := make([]byte, 1<<22)
	buf = buf[:runtime.Stack(buf, true)]

	n := 0
	for _, stack := range strings.Split(string(buf), "\n\n") {
		if strings.Contains(stack, frame) {
			n++
		}
	}
	return n
}

// Connect racing a DNS reconnect must not leave a started client without a reference.
func TestConnectAndReconnect_NoOrphanedClient(t *testing.T) {
	const (
		handlerFrame = "gorpc.clientHandler("
		loginFrame   = "rpc.loginBase("
		iterations   = 300
	)

	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())

	require.Zero(t, countGoroutines(handlerFrame))

	cfg := Config{ConnectionString: addr, APIKey: "test", RPCPoolSize: 1}
	funcs := map[string]interface{}{
		"Login": func(_, _ string) bool { return false },
	}

	values.Reset()
	t.Cleanup(values.Reset)
	require.True(t, Connect(cfg, true, funcs, nil, nil, nil) || IsEmergencyMode())

	for range iterations {
		var wg sync.WaitGroup
		start := make(chan struct{})

		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			defaultSafeReconnectRPCClient(true)
		}()
		go func() {
			defer wg.Done()
			<-start
			Connect(cfg, true, funcs, nil, nil, nil)
		}()

		close(start)
		wg.Wait()
	}

	require.Eventually(t, func() bool {
		return countGoroutines(loginFrame) == 0
	}, 30*time.Second, 50*time.Millisecond)

	Reset()

	assert.Zero(t, countGoroutines(handlerFrame), "clients left running after the only referenced one was stopped")
}

// A sequential reconnect replaces both the RPC client and the function client.
func TestDefaultSafeReconnectRPCClient_ReplacesClient(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())

	cfg := Config{ConnectionString: addr, APIKey: "test", RPCPoolSize: 1}
	funcs := map[string]interface{}{
		"Login": func(_, _ string) bool { return false },
	}

	// Earlier tests in the same process may leave client goroutines behind.
	handlers := countGoroutines("gorpc.clientHandler(")

	values.Reset()
	t.Cleanup(values.Reset)
	require.True(t, Connect(cfg, true, funcs, nil, nil, nil))

	oldClient, oldFuncClient := clientSingleton, funcClientSingleton

	defaultSafeReconnectRPCClient(true)

	require.NotNil(t, clientSingleton)
	assert.NotSame(t, oldClient, clientSingleton)
	assert.NotSame(t, oldFuncClient, funcClientSingleton)
	assert.True(t, IsEmergencyMode())

	require.Eventually(t, func() bool {
		return countGoroutines("rpc.loginBase(") == 0
	}, 30*time.Second, 50*time.Millisecond)

	Reset()

	assert.LessOrEqual(t, countGoroutines("gorpc.clientHandler("), handlers)
}

// A synchronous relogin must run outside rpcConnectMu: the emergency mode callback can wait on Connect.
func TestDefaultSafeReconnectRPCClient_LoginOutsideConnectLock(t *testing.T) {
	d := gorpc.NewDispatcher()
	d.AddFunc("Login", func(_, _ string) bool { return true })

	ln := &prefaceListener{}
	server := gorpc.NewTCPServer("127.0.0.1:0", d.NewHandlerFunc())
	server.Listener = ln
	server.LogError = gorpc.NilErrorLogger
	require.NoError(t, server.Start())
	t.Cleanup(server.Stop)

	cfg := Config{ConnectionString: ln.Addr().String(), APIKey: "test", RPCPoolSize: 1}
	funcs := map[string]interface{}{
		"Login": func(_, _ string) bool { return false },
	}

	values.Reset()
	t.Cleanup(values.Reset)
	require.True(t, Connect(cfg, true, funcs, nil, nil, nil))
	t.Cleanup(Reset)
	require.Eventually(t, func() bool { return !IsEmergencyMode() }, 10*time.Second, 10*time.Millisecond)

	syncLogin := UseSyncLoginRPC
	UseSyncLoginRPC = true
	t.Cleanup(func() { UseSyncLoginRPC = syncLogin })

	reloaded := make(chan struct{}, 1)
	var onRecovery func()
	onRecovery = func() {
		done := make(chan struct{})
		go func() {
			defer close(done)
			Connect(cfg, true, funcs, nil, onRecovery, nil)
		}()
		<-done
		reloaded <- struct{}{}
	}
	setupConnectionConfig(cfg, nil, onRecovery, nil)
	t.Cleanup(func() { setupConnectionConfig(cfg, nil, nil, nil) })

	reconnected := make(chan struct{})
	go func() {
		defer close(reconnected)
		defaultSafeReconnectRPCClient(true)
	}()

	select {
	case <-reconnected:
	case <-time.After(10 * time.Second):
		t.Fatal("reconnect did not finish: the login callback is blocked on rpcConnectMu")
	}

	select {
	case <-reloaded:
	default:
		t.Fatal("the emergency mode callback was not reached")
	}
	assert.False(t, IsEmergencyMode())
}
