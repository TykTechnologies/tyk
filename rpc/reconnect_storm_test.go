package rpc

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cenkalti/backoff/v4"
	"github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/gorpc"
)

const (
	stormConns              = 5
	stormWindow             = time.Second
	stormInitialInterval    = 10 * time.Millisecond
	stormMaxInterval        = 100 * time.Millisecond
	stormEarlyDropThreshold = 200 * time.Millisecond
	stormStepsToMaxInterval = 4 // 10, 20, 40, 80 ms, then 100 ms
	stormGrowWindow         = 5 * stormMaxInterval

	stormRecoveryMargin = 400 * time.Millisecond
	stormFirstDialBound = stormInitialInterval + 100*time.Millisecond
	stormResetBound     = stormInitialInterval + 50*time.Millisecond
	stormQuietWindow    = 3 * stormMaxInterval
)

func stormMaxAccepted(elapsed time.Duration) int64 {
	return int64(stormConns * (1 + stormStepsToMaxInterval + int(elapsed/stormMaxInterval) + 1))
}

var stormDispatcher = newStormDispatcher()

func newStormDispatcher() *gorpc.Dispatcher {
	d := gorpc.NewDispatcher()
	d.AddFunc("Ping", func() bool { return true })
	d.AddFunc("Login", func(string) bool { return true })
	return d
}

func stormPing(timeout time.Duration) error {
	_, err := stormDispatcher.NewFuncClient(clientSingleton).CallTimeout("Ping", nil, timeout)
	return err
}

type stormListener struct {
	ln       net.Listener
	accepted atomic.Int64
	dropping atomic.Bool
	oneByte  atomic.Bool

	mu   sync.Mutex
	kept []net.Conn
}

func (l *stormListener) dropAll() {
	l.dropping.Store(true)

	l.mu.Lock()
	defer l.mu.Unlock()
	for _, conn := range l.kept {
		_ = conn.Close()
	}
	l.kept = nil
}

func (l *stormListener) waitForAccept(after int64, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if l.accepted.Load() > after {
			return true
		}
		time.Sleep(time.Millisecond)
	}
	return false
}

func (l *stormListener) Init(addr string) (err error) {
	l.ln, err = (&net.ListenConfig{}).Listen(context.Background(), "tcp", addr)
	return err
}

func (l *stormListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.ln.Accept()
		if err != nil {
			return nil, err
		}
		l.accepted.Add(1)
		if !l.dropping.Load() {
			l.mu.Lock()
			l.kept = append(l.kept, conn)
			l.mu.Unlock()
			return conn, nil
		}
		if l.oneByte.Load() {
			if _, err := conn.Write([]byte{1}); err != nil {
				_ = conn.Close()
				continue
			}
		}
		_ = conn.Close()
	}
}

func (l *stormListener) Close() error {
	return l.ln.Close()
}

func readProto2Header(conn net.Conn) (net.Conn, string, error) {
	header := make([]byte, len("proto2")+1)
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, "", err
	}
	if string(header[:len("proto2")]) != "proto2" {
		return nil, "", errors.New("missing proto2 header")
	}
	if _, err := io.ReadFull(conn, make([]byte, header[len("proto2")])); err != nil {
		return nil, "", err
	}
	return conn, conn.RemoteAddr().String(), nil
}

func startStormServer(t *testing.T, dropping bool) *stormListener {
	t.Helper()

	ln := &stormListener{}
	ln.dropping.Store(dropping)

	srv := &gorpc.Server{
		Addr:      "127.0.0.1:0",
		Listener:  ln,
		OnConnect: readProto2Header,
		LogError:  gorpc.NilErrorLogger,
		Handler:   stormDispatcher.NewHandlerFunc(),
	}
	require.NoError(t, srv.Start())
	t.Cleanup(srv.Stop)

	return ln
}

func useStormBackOff(t *testing.T) *atomic.Int64 {
	t.Helper()

	var created atomic.Int64
	SetReconnectBackOff(func() backoff.BackOff {
		created.Add(1)
		return backoff.NewExponentialBackOff(
			backoff.WithInitialInterval(stormInitialInterval),
			backoff.WithMultiplier(2),
			backoff.WithRandomizationFactor(0),
			backoff.WithMaxInterval(stormMaxInterval),
			backoff.WithMaxElapsedTime(0),
		)
	})
	oldThreshold := useStormThreshold(stormEarlyDropThreshold)
	t.Cleanup(func() {
		SetReconnectBackOff(newDefaultReconnectBackOff)
		useStormThreshold(oldThreshold)
	})

	return &created
}

func useStormThreshold(threshold time.Duration) (old time.Duration) {
	reconnectBackOffMu.Lock()
	defer reconnectBackOffMu.Unlock()

	old, earlyDropThreshold = earlyDropThreshold, threshold
	return old
}

func stormOneByteAccepted(t *testing.T) (accepted, bound int64) {
	t.Helper()

	server := startStormServer(t, true)
	server.oneByte.Store(true)

	start := time.Now()
	startStormClient(t, server.ln.Addr().String(), logrus.InfoLevel)
	time.Sleep(stormWindow)

	return server.accepted.Load(), stormMaxAccepted(time.Since(start))
}

func startStormClient(t *testing.T, addr string, level logrus.Level) (hook *logrustest.Hook, stop func()) {
	t.Helper()

	hook = setupLogReducerTest(t, level)

	oldConfig := values.Config()
	oldEmergency := values.GetEmergencyMode()
	oldConnected := values.ClientIsConnected()
	oldClient, oldReconnect := clientSingleton, reconnectSingleton

	values.config.Store(Config{ConnectionString: addr, RPCPoolSize: stormConns})
	initializeClient()

	client, reconnect := clientSingleton, reconnectSingleton
	var once sync.Once
	stop = func() {
		once.Do(func() {
			if reconnect.isStopped() {
				return
			}
			reconnect.stop()
			client.Stop()
		})
	}

	t.Cleanup(func() {
		stop()
		clientSingleton, reconnectSingleton = oldClient, oldReconnect
		values.config.Store(oldConfig)
		values.SetEmergencyMode(oldEmergency)
		values.clientIsConnected.Store(oldConnected)
	})

	return hook, stop
}

func callUntil(deadline time.Time) error {
	err := errors.New("deadline passed before the first call")
	for time.Now().Before(deadline) {
		if err = stormPing(time.Until(deadline)); err == nil {
			return nil
		}
		time.Sleep(5 * time.Millisecond)
	}
	return err
}

func TestReconnectStorm(t *testing.T) {
	t.Run("a server that drops every connection right after accept sees a bounded number of connection attempts", func(t *testing.T) {
		created := useStormBackOff(t)
		server := startStormServer(t, true)

		start := time.Now()
		hook, _ := startStormClient(t, server.ln.Addr().String(), logrus.InfoLevel)
		time.Sleep(stormWindow)
		accepted := server.accepted.Load()
		bound := stormMaxAccepted(time.Since(start))

		t.Logf("accepted %d connections in %s, bound %d", accepted, time.Since(start), bound)
		assert.Positive(t, accepted)
		assert.LessOrEqual(t, accepted, bound)
		assert.LessOrEqual(t, created.Load(), int64(stormConns))

		warns := entriesWithMessage(hook, earlyDropMessage)
		assert.Subset(t, occurrences(warns), []interface{}{uint64(1), uint64(10)})
		assert.Less(t, int64(len(warns)), accepted)
	})

	t.Run("a healthy server is reached on the first dial without waiting", func(t *testing.T) {
		useStormBackOff(t)
		server := startStormServer(t, false)

		start := time.Now()
		hook, _ := startStormClient(t, server.ln.Addr().String(), logrus.InfoLevel)
		require.NoError(t, stormPing(time.Second))

		assert.Less(t, time.Since(start), stormFirstDialBound)
		assert.Empty(t, entriesWithMessage(hook, earlyDropMessage))
	})

	t.Run("a connection open past the threshold resets the backoff", func(t *testing.T) {
		useStormBackOff(t)
		server := startStormServer(t, true)
		startStormClient(t, server.ln.Addr().String(), logrus.InfoLevel)

		time.Sleep(stormGrowWindow)
		server.dropping.Store(false)
		require.NoError(t, callUntil(time.Now().Add(stormMaxInterval+stormRecoveryMargin)))
		time.Sleep(stormMaxInterval + stormEarlyDropThreshold)

		before := server.accepted.Load()
		start := time.Now()
		server.dropAll()

		require.True(t, server.waitForAccept(before, stormMaxInterval+stormRecoveryMargin))
		elapsed := time.Since(start)
		t.Logf("next reconnect after %s, bound %s", elapsed, stormResetBound)
		assert.Less(t, elapsed, stormResetBound)
	})

	t.Run("after a storm, a recovered server is reached within the strategy's max interval", func(t *testing.T) {
		useStormBackOff(t)
		server := startStormServer(t, true)
		startStormClient(t, server.ln.Addr().String(), logrus.InfoLevel)

		time.Sleep(3 * stormMaxInterval)
		require.Positive(t, server.accepted.Load())

		server.dropping.Store(false)
		require.NoError(t, callUntil(time.Now().Add(stormMaxInterval+stormRecoveryMargin)))
	})

	t.Run("stopping the client during a storm leaves no dial behind", func(t *testing.T) {
		useStormBackOff(t)
		server := startStormServer(t, true)
		_, stop := startStormClient(t, server.ln.Addr().String(), logrus.InfoLevel)

		time.Sleep(3 * stormMaxInterval)
		stop()
		time.Sleep(50 * time.Millisecond)
		afterStop := server.accepted.Load()

		time.Sleep(stormQuietWindow)
		assert.Equal(t, afterStop, server.accepted.Load())
	})

	t.Run("a peer that writes one byte and closes sees a bounded number of connection attempts", func(t *testing.T) {
		useStormBackOff(t)

		accepted, bound := stormOneByteAccepted(t)

		t.Logf("accepted %d connections, bound %d", accepted, bound)
		assert.Positive(t, accepted)
		assert.LessOrEqual(t, accepted, bound)
	})

	t.Run("Reset during a storm leaves no dial behind", func(t *testing.T) {
		useStormBackOff(t)
		server := startStormServer(t, true)
		startStormClient(t, server.ln.Addr().String(), logrus.InfoLevel)

		time.Sleep(3 * stormMaxInterval)
		Reset()
		time.Sleep(50 * time.Millisecond)
		afterReset := server.accepted.Load()

		time.Sleep(stormQuietWindow)
		assert.Equal(t, afterReset, server.accepted.Load())
	})

	t.Run("reconnecting after a DNS change stops the replaced client's backoff", func(t *testing.T) {
		useStormBackOff(t)
		server := startStormServer(t, true)
		startStormClient(t, server.ln.Addr().String(), logrus.InfoLevel)
		replaced := reconnectSingleton

		oldDispatcher, oldFuncClient := dispatcher, funcClientSingleton
		oldSync, oldLoads, oldCallback := UseSyncLoginRPC, values.GetLoadCounts(), emergencyModeCallback
		dispatcher, UseSyncLoginRPC, emergencyModeCallback = stormDispatcher, true, nil
		config := values.Config()
		config.APIKey = "storm-key"
		values.config.Store(config)
		t.Cleanup(func() {
			reconnectSingleton.stop()
			clientSingleton.Stop()
			dispatcher, funcClientSingleton = oldDispatcher, oldFuncClient
			UseSyncLoginRPC, emergencyModeCallback = oldSync, oldCallback
			values.SetLoadCounts(oldLoads)
		})
		server.dropping.Store(false)
		defaultSafeReconnectRPCClient(true)

		assert.True(t, replaced.isStopped())
		assert.NotSame(t, replaced, reconnectSingleton)
	})
}
