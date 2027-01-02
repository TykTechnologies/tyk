package loghook

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"syscall"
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

// A receiver that closes the connection in the middle of a line, as one that restarts does, gets
// whole lines on the next connection.
func TestConnSenderReceiverClosesMidLine(t *testing.T) {
	SetLimitsForTest(t, Limits{MinBackoff: time.Millisecond, MaxBackoff: time.Millisecond})
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, ln.Close()) })

	const closingConnections, lineSize = 2, 100
	lines := make(chan string, 1<<16)
	var accepted atomic.Int32
	go func() {
		for n := 1; ; n++ {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Store(int32(n))
			if n <= closingConnections {
				// 950 bytes end inside the tenth line
				_, _ = io.CopyN(io.Discard, conn, 950) //nolint:errcheck // a short read closes the connection as well
				_ = conn.Close()
				continue
			}
			go func() {
				defer conn.Close()
				scanner := bufio.NewScanner(conn)
				for scanner.Scan() {
					lines <- scanner.Text()
				}
			}()
		}
	}()

	h := New("test", messageLine, NewConnSender(tcpDialer(ln.Addr().String())))
	t.Cleanup(h.Close)
	h.errOut = io.Discard

	// a write to a connection the receiver just closed can still succeed, so lines are logged at
	// a steady pace until the sender has noticed both closes and is on a connection that is read
	pad := strings.Repeat("x", lineSize-len("0000-\n"))
	for i := 0; accepted.Load() <= closingConnections; i++ {
		require.Less(t, i, 9999, "the sender did not reconnect")
		require.NoError(t, h.Fire(entryAt(logrus.InfoLevel, fmt.Sprintf("%04d-%s", i, pad))))
		time.Sleep(time.Millisecond)
	}
	flushed(t, h)
	require.NoError(t, h.Fire(entryAt(logrus.InfoLevel, "last line")))

	timeout := time.After(10 * time.Second)
	previous := ""
	for {
		select {
		case line := <-lines:
			if line == "last line" {
				return
			}
			if strings.HasPrefix(line, "dropped log lines") {
				continue
			}
			require.Len(t, line, lineSize-1, "a cut line arrived")
			require.Equal(t, pad, line[5:], "a line does not start at a line boundary")
			// a line may arrive twice after a retry, never out of order
			require.GreaterOrEqual(t, line, previous)
			previous = line
		case <-timeout:
			t.Fatalf("the last line did not arrive; last line seen %.10q, dropped %d", previous, h.Dropped())
		}
	}
}

// A line too long for a datagram is given up without a retry, a new connection or a wait, so the
// lines behind it are not held up.
func TestConnSenderOversizedDatagram(t *testing.T) {
	receiver, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, receiver.Close()) })

	dials := 0
	sender := NewConnSender(func(ctx context.Context) (net.Conn, error) {
		dials++
		return (&net.Dialer{}).DialContext(ctx, "udp", receiver.LocalAddr().String())
	})
	t.Cleanup(func() { assert.NoError(t, sender.Close()) })

	for range 3 {
		require.ErrorIs(t, sender.Send(make([]byte, 70000)), syscall.EMSGSIZE)
	}
	returnsBefore(t, time.Second, func() { assert.NoError(t, sender.Send([]byte("small\n"))) })

	assert.Equal(t, 1, dials)
	require.NoError(t, receiver.SetReadDeadline(time.Now().Add(5*time.Second)))
	buf := make([]byte, 64)
	n, _, err := receiver.ReadFrom(buf)
	require.NoError(t, err)
	assert.Equal(t, "small\n", string(buf[:n]))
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
