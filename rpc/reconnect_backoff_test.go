package rpc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/cenkalti/backoff/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/gorpc"
)

type fakeBackOff struct {
	next     []time.Duration
	nextHits int
	resets   int
}

func (f *fakeBackOff) NextBackOff() time.Duration {
	d := f.next[min(f.nextHits, len(f.next)-1)]
	f.nextHits++
	return d
}

func (f *fakeBackOff) Reset() {
	f.resets++
}

var testAddr = &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9091}

type fakeClock struct{ t time.Time }

func (c *fakeClock) Now() time.Time { return c.t }

type testReconnect struct {
	*reconnectBackOff
	clock      *fakeClock
	waited     []time.Duration
	strategies int
}

func newTestReconnect(newStrategy func() backoff.BackOff) *testReconnect {
	tr := &testReconnect{clock: &fakeClock{t: time.Unix(1_700_000_000, 0)}}
	tr.reconnectBackOff = newReconnectBackOff()
	tr.newStrategy = func() backoff.BackOff {
		tr.strategies++
		return newStrategy()
	}
	tr.now = tr.clock.Now
	tr.newPolicy = newDefaultHealthPolicy
	tr.after = func(d time.Duration) <-chan time.Time {
		tr.waited = append(tr.waited, d)
		ch := make(chan time.Time, 1)
		ch <- time.Time{}
		return ch
	}
	return tr
}

func fixedStrategy(b backoff.BackOff) func() backoff.BackOff {
	return func() backoff.BackOff { return b }
}

func (tr *testReconnect) acquireConn(t *testing.T) (*reconnectSlot, net.Conn, net.Conn) {
	t.Helper()
	slot, err := tr.acquire()
	require.NoError(t, err)

	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	return slot, tr.track(client, slot), server
}

func readOneByte(t *testing.T, conn, server net.Conn) {
	t.Helper()
	go func() {
		_, err := server.Write([]byte{1})
		assert.NoError(t, err)
	}()
	buf := make([]byte, 1)
	n, err := conn.Read(buf)
	assert.NoError(t, err)
	assert.Equal(t, 1, n)
}

func assertJitteredInitialInterval(t *testing.T, d time.Duration) {
	t.Helper()
	assert.GreaterOrEqual(t, d, time.Duration(float64(reconnectInitialInterval)*(1-reconnectRandomizationFactor)))
	assert.LessOrEqual(t, d, time.Duration(float64(reconnectInitialInterval)*(1+reconnectRandomizationFactor)))
}

func TestDefaultReconnectBackOff(t *testing.T) {
	b, ok := newDefaultReconnectBackOff().(*backoff.ExponentialBackOff)
	require.True(t, ok)
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	b.Clock = clock
	b.Reset()

	interval := reconnectInitialInterval
	for i := 0; i < 50; i++ {
		d := b.NextBackOff()
		assert.NotEqual(t, backoff.Stop, d, "attempt %d", i)
		assert.GreaterOrEqual(t, d, time.Duration(float64(interval)*(1-reconnectRandomizationFactor)), "attempt %d", i)
		assert.LessOrEqual(t, d, time.Duration(float64(interval)*(1+reconnectRandomizationFactor)), "attempt %d", i)

		interval = min(interval*reconnectMultiplier, reconnectMaxInterval)
		clock.t = clock.t.Add(time.Hour)
	}
}

func TestSetReconnectBackOff(t *testing.T) {
	t.Cleanup(func() { SetReconnectBackOff(newDefaultReconnectBackOff) })

	SetReconnectBackOff(func() backoff.BackOff { return backoff.NewConstantBackOff(42 * time.Millisecond) })

	r := newReconnectBackOff()
	slot, err := r.acquire()
	require.NoError(t, err)
	r.onEarlyDrop(slot, testAddr)
	assert.Equal(t, 42*time.Millisecond, slot.delay)
}

func TestReconnectBackOff_StopNeverStopsDialling(t *testing.T) {
	t.Run("stop first uses max interval", func(t *testing.T) {
		tr := newTestReconnect(fixedStrategy(&backoff.StopBackOff{}))
		slot, err := tr.acquire()
		require.NoError(t, err)

		tr.onEarlyDrop(slot, testAddr)
		assert.Equal(t, reconnectMaxInterval, slot.delay)
	})

	t.Run("stop later keeps last delay", func(t *testing.T) {
		tr := newTestReconnect(fixedStrategy(&fakeBackOff{next: []time.Duration{time.Second, backoff.Stop}}))
		slot, err := tr.acquire()
		require.NoError(t, err)

		tr.onEarlyDrop(slot, testAddr)
		slot, err = tr.acquire()
		require.NoError(t, err)
		tr.onEarlyDrop(slot, testAddr)
		assert.Equal(t, time.Second, slot.delay)
	})
}

func TestReconnectBackOff_Acquire(t *testing.T) {
	t.Run("first dial does not wait, redial after early drop waits", func(t *testing.T) {
		tr := newTestReconnect(fixedStrategy(&fakeBackOff{next: []time.Duration{30 * time.Millisecond}}))

		_, conn, _ := tr.acquireConn(t)
		assert.Empty(t, tr.waited)

		_ = conn.Close()
		_, err := tr.acquire()
		require.NoError(t, err)
		assert.Equal(t, []time.Duration{30 * time.Millisecond}, tr.waited)
	})

	t.Run("each slot backs off on its own", func(t *testing.T) {
		tr := newTestReconnect(newDefaultReconnectBackOff)
		first, firstConn, _ := tr.acquireConn(t)
		second, secondConn, _ := tr.acquireConn(t)
		require.NotSame(t, first, second)

		_ = firstConn.Close()
		_ = secondConn.Close()

		assertJitteredInitialInterval(t, first.delay)
		assertJitteredInitialInterval(t, second.delay)

		_, err := tr.acquire()
		require.NoError(t, err)
		_, err = tr.acquire()
		require.NoError(t, err)
		require.Len(t, tr.waited, 2)
		assertJitteredInitialInterval(t, tr.waited[0])
		assertJitteredInitialInterval(t, tr.waited[1])
	})

	t.Run("slot states are reused and bounded", func(t *testing.T) {
		tr := newTestReconnect(newDefaultReconnectBackOff)

		for i := 0; i < 100; i++ {
			_, a, _ := tr.acquireConn(t)
			_, b, _ := tr.acquireConn(t)
			tr.clock.t = tr.clock.t.Add(earlyDropThreshold)
			_ = a.Close()
			_ = b.Close()
		}

		assert.Equal(t, 2, tr.strategies)
		assert.Len(t, tr.free, 2)
	})

	t.Run("dial error returns slot unchanged", func(t *testing.T) {
		ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		require.NoError(t, err)
		closedAddr := ln.Addr().String()
		require.NoError(t, ln.Close())

		oldClient := clientSingleton
		t.Cleanup(func() { clientSingleton = oldClient })
		clientSingleton = &gorpc.Client{}

		strategy := &fakeBackOff{next: []time.Duration{time.Second}}
		tr := newTestReconnect(fixedStrategy(strategy))
		setupDialFunction("conn-id", tr.reconnectBackOff)

		conn, err := clientSingleton.Dial(closedAddr)

		require.Error(t, err)
		assert.Nil(t, conn)
		assert.Len(t, tr.free, 1)
		assert.Zero(t, strategy.nextHits)
		assert.Zero(t, strategy.resets)
	})
}

func TestReconnectBackOff_Stop(t *testing.T) {
	t.Run("stop aborts the wait", func(t *testing.T) {
		tr := newTestReconnect(fixedStrategy(&fakeBackOff{next: []time.Duration{time.Hour}}))
		_, conn, _ := tr.acquireConn(t)
		_ = conn.Close()
		tr.after = func(time.Duration) <-chan time.Time { return nil }

		done := make(chan error, 1)
		go func() {
			_, err := tr.acquire()
			done <- err
		}()
		tr.stop()

		select {
		case err := <-done:
			assert.ErrorIs(t, err, errReconnectStopped)
		case <-time.After(time.Second):
			t.Fatal("acquire did not return after stop")
		}
		assert.Len(t, tr.free, 1)
	})

	t.Run("stop during the dial closes the new connection", func(t *testing.T) {
		tlsCfg := selfSignedTLSConfig(t)
		ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = ln.Close() })

		oldClient, oldConfig := clientSingleton, values.Config()
		t.Cleanup(func() {
			clientSingleton = oldClient
			values.config.Store(oldConfig)
		})
		clientSingleton = &gorpc.Client{}
		values.config.Store(Config{UseSSL: true, SSLInsecureSkipVerify: true})

		tr := newTestReconnect(newDefaultReconnectBackOff)
		setupDialFunction("conn-id", tr.reconnectBackOff)

		accepted := make(chan net.Conn, 1)
		go func() {
			if raw, err := ln.Accept(); err == nil {
				accepted <- raw
			}
		}()
		type dialResult struct {
			conn net.Conn
			err  error
		}
		result := make(chan dialResult, 1)
		go func() {
			conn, err := clientSingleton.Dial(ln.Addr().String())
			result <- dialResult{conn, err}
		}()

		raw := <-accepted
		tr.stop()
		server := tls.Server(raw, tlsCfg)
		t.Cleanup(func() { _ = server.Close() })
		handshake := make(chan error, 1)
		go func() { handshake <- server.HandshakeContext(context.Background()) }()

		select {
		case res := <-result:
			assert.ErrorIs(t, res.err, errReconnectStopped)
			assert.Nil(t, res.conn)
		case <-time.After(5 * time.Second):
			t.Fatal("Dial did not return")
		}
		require.NoError(t, server.SetReadDeadline(time.Now().Add(time.Second)))
		_, err = io.Copy(io.Discard, server)
		assert.NoError(t, err, "the client must close the connection")
		assert.Len(t, tr.free, 1)
	})

	t.Run("stopped client does not dial", func(t *testing.T) {
		ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = ln.Close() })

		oldClient := clientSingleton
		t.Cleanup(func() { clientSingleton = oldClient })
		clientSingleton = &gorpc.Client{}

		tr := newTestReconnect(newDefaultReconnectBackOff)
		setupDialFunction("conn-id", tr.reconnectBackOff)
		tr.stop()

		conn, err := clientSingleton.Dial(ln.Addr().String())
		assert.ErrorIs(t, err, errReconnectStopped)
		assert.Nil(t, conn)

		require.NoError(t, ln.(*net.TCPListener).SetDeadline(time.Now().Add(50*time.Millisecond)))
		accepted, err := ln.Accept()
		if accepted != nil {
			_ = accepted.Close()
		}
		assert.Error(t, err, "no connection must reach the server")
	})
}

func TestTrackedConn(t *testing.T) {
	t.Run("close without read is an early drop", func(t *testing.T) {
		strategy := &fakeBackOff{next: []time.Duration{time.Second}}
		tr := newTestReconnect(fixedStrategy(strategy))
		slot, conn, _ := tr.acquireConn(t)

		assert.NoError(t, conn.Close())

		assert.Equal(t, 1, strategy.nextHits)
		assert.Equal(t, time.Second, slot.delay)
		assert.Equal(t, []*reconnectSlot{slot}, tr.free)
	})

	t.Run("double close is counted once", func(t *testing.T) {
		strategy := &fakeBackOff{next: []time.Duration{time.Second, 2 * time.Second}}
		tr := newTestReconnect(fixedStrategy(strategy))
		slot, conn, _ := tr.acquireConn(t)

		_ = conn.Close()
		_ = conn.Close()

		assert.Equal(t, 1, strategy.nextHits)
		assert.Equal(t, time.Second, slot.delay)
		assert.Len(t, tr.free, 1)
	})

	t.Run("close after read resets the backoff under the any-byte policy", func(t *testing.T) {
		strategy := &fakeBackOff{next: []time.Duration{time.Second}}
		tr := newTestReconnect(fixedStrategy(strategy))
		tr.newPolicy = func() healthPolicy { return newAnyBytePolicy(earlyDropThreshold) }
		slot, conn, _ := tr.acquireConn(t)
		_ = conn.Close()

		slot2, conn, server := tr.acquireConn(t)
		require.Same(t, slot, slot2)
		readOneByte(t, conn, server)
		readOneByte(t, conn, server)
		_ = conn.Close()

		assert.Equal(t, 1, strategy.nextHits)
		assert.Equal(t, 1, strategy.resets)
		assert.Zero(t, slot.delay)
	})

	t.Run("close after read is still an early drop under the default policy", func(t *testing.T) {
		strategy := &fakeBackOff{next: []time.Duration{time.Second}}
		tr := newTestReconnect(fixedStrategy(strategy))
		slot, conn, server := tr.acquireConn(t)
		readOneByte(t, conn, server)

		_ = conn.Close()

		assert.Equal(t, 1, strategy.nextHits)
		assert.Zero(t, strategy.resets)
		assert.Equal(t, time.Second, slot.delay)
	})

	t.Run("long-lived close resets the backoff", func(t *testing.T) {
		strategy := &fakeBackOff{next: []time.Duration{time.Second}}
		tr := newTestReconnect(fixedStrategy(strategy))
		slot, conn, _ := tr.acquireConn(t)

		tr.clock.t = tr.clock.t.Add(earlyDropThreshold)
		_ = conn.Close()

		assert.Zero(t, strategy.nextHits)
		assert.Equal(t, 1, strategy.resets)
		assert.Zero(t, slot.delay)
	})
}

func selfSignedTLSConfig(t *testing.T) *tls.Config {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)

	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}
