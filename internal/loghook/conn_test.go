package loghook

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// failingConn fails every write.
type failingConn struct {
	net.Conn
	closed bool
}

func (c *failingConn) Write([]byte) (int, error)        { return 0, errors.New("write failed") }
func (c *failingConn) SetWriteDeadline(time.Time) error { return nil }
func (c *failingConn) Close() error {
	c.closed = true
	return nil
}

func TestConnSenderSecondFailureGivesUpTheLine(t *testing.T) {
	SetLimitsForTest(t, Limits{MinBackoff: time.Millisecond, MaxBackoff: time.Millisecond})
	receiver := listenReceiver(t, "127.0.0.1:0", func(int) bool { return true })

	var broken []*failingConn
	dials := 0
	sender := NewConnSender(func(ctx context.Context) (net.Conn, error) {
		dials++
		if dials <= 2 {
			conn := &failingConn{}
			broken = append(broken, conn)
			return conn, nil
		}
		return tcpDialer(receiver.Addr().String())(ctx)
	})
	t.Cleanup(func() { assert.NoError(t, sender.Close()) })

	require.Error(t, sender.Send([]byte("lost\n")))
	assert.Equal(t, 2, dials, "the line was not tried on a second connection")
	for _, conn := range broken {
		assert.True(t, conn.closed, "a connection was kept after a failed write")
	}

	require.NoError(t, sender.Send([]byte("kept\n")))
	receiver.await(t, "kept")
}

func TestConnSenderBackoff(t *testing.T) {
	SetLimitsForTest(t, Limits{MinBackoff: time.Second, MaxBackoff: 60 * time.Second})
	sender := NewConnSender(nil)

	want := []time.Duration{0, 0, time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second,
		32 * time.Second, 60 * time.Second, 60 * time.Second}
	for failures, wait := range want {
		sender.failures = failures
		assert.Equal(t, wait, sender.backoff(), "after %d failures", failures)
	}
	sender.failures = 1000
	assert.Equal(t, 60*time.Second, sender.backoff())
}

func TestConnSenderClosed(t *testing.T) {
	SetLimitsForTest(t, Limits{MinBackoff: time.Hour, MaxBackoff: time.Hour})
	sender := NewConnSender(func(context.Context) (net.Conn, error) { return nil, errors.New("refused") })
	require.Error(t, sender.Send([]byte("line\n")))

	// the next attempt waits an hour; Close ends the wait
	go func() {
		time.Sleep(20 * time.Millisecond)
		assert.NoError(t, sender.Close())
	}()
	returnsBefore(t, 5*time.Second, func() {
		assert.ErrorIs(t, sender.Send([]byte("line\n")), ErrClosed)
	})
}

// A receiver that stops reading makes a write reach its time limit. The sender then leaves that
// connection, and the next one gets whole lines only.
func TestConnSenderStalledReceiver(t *testing.T) {
	SetLimitsForTest(t, Limits{WriteTimeout: 200 * time.Millisecond, MinBackoff: time.Millisecond, MaxBackoff: time.Millisecond})
	receiver := listenReceiver(t, "127.0.0.1:0", func(n int) bool { return n > 1 })
	h := New("test", messageLine, NewConnSender(tcpDialer(receiver.Addr().String())))
	t.Cleanup(h.Close)
	h.errOut = &strings.Builder{}

	// about 64 MiB, far more than the socket buffers of the first connection hold
	const lines, lineSize = 1000, 64 * 1024
	pad := strings.Repeat("x", lineSize)
	for i := range lines {
		require.NoError(t, h.Fire(entryAt(logrus.InfoLevel, fmt.Sprintf("%04d-%s", i, pad))))
		time.Sleep(time.Millisecond)
	}
	// the queue may be full here, so wait for room before the line the test looks for
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	require.True(t, h.Flush(ctx))
	require.NoError(t, h.Fire(entryAt(logrus.InfoLevel, "after the stall")))

	timeout := time.After(20 * time.Second)
	got := 0
	for {
		select {
		case line := <-receiver.lines:
			if line == "after the stall" {
				assert.Positive(t, got, "no line written during the stall arrived")
				return
			}
			got++
			require.Len(t, line, 5+lineSize, "the second connection got a cut line")
			require.Equal(t, pad, line[5:], "the second connection got a line that does not start at a line boundary")
		case <-timeout:
			t.Fatal("no line arrived on the second connection")
		}
	}
}

// A receiver that never answers the connection attempt costs the connect time limit, not more.
func TestConnSenderConnectTimeout(t *testing.T) {
	SetLimitsForTest(t, Limits{ConnectTimeout: 50 * time.Millisecond, MinBackoff: time.Millisecond, MaxBackoff: time.Millisecond})
	sender := NewConnSender(func(ctx context.Context) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	t.Cleanup(func() { assert.NoError(t, sender.Close()) })

	start := time.Now()
	var dialErr *DialError
	returnsBefore(t, 5*time.Second, func() {
		assert.ErrorAs(t, sender.Send([]byte("line\n")), &dialErr)
	})
	assert.GreaterOrEqual(t, time.Since(start), 100*time.Millisecond, "the line was not tried twice")
}

func TestConnSenderReceiverStartsLater(t *testing.T) {
	SetLimitsForTest(t, Limits{MinBackoff: 10 * time.Millisecond, MaxBackoff: 50 * time.Millisecond})
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())

	var dials atomic.Int32
	h := New("test", messageLine, NewConnSender(func(ctx context.Context) (net.Conn, error) {
		dials.Add(1)
		return tcpDialer(addr)(ctx)
	}))
	t.Cleanup(h.Close)
	h.errOut = &strings.Builder{}
	time.Sleep(20 * time.Millisecond)
	require.Zero(t, dials.Load(), "the hook connected when built")

	returnsBefore(t, time.Second, func() {
		assert.NoError(t, h.Fire(entryAt(logrus.InfoLevel, "while the receiver is down")))
	})
	time.Sleep(100 * time.Millisecond)

	receiver := listenReceiver(t, addr, func(int) bool { return true })
	// lines logged while the receiver was down may be given up; one logged after it is up must arrive
	deadline := time.Now().Add(10 * time.Second)
	for i := 0; time.Now().Before(deadline); i++ {
		require.NoError(t, h.Fire(entryAt(logrus.InfoLevel, "receiver is up")))
		select {
		case line := <-receiver.lines:
			assert.Contains(t, []string{"receiver is up", "while the receiver is down"}, line)
			return
		case <-time.After(50 * time.Millisecond):
		}
	}
	t.Fatal("no line arrived after the receiver started")
}
