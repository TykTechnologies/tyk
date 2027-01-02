package loghook

import (
	"bufio"
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func entryAt(level logrus.Level, msg string) *logrus.Entry {
	return &logrus.Entry{Level: level, Message: msg, Data: logrus.Fields{}}
}

func messageLine(entry *logrus.Entry) ([]byte, error) {
	return []byte(entry.Message + "\n"), nil
}

// blockedSender holds every Send until release is closed.
type blockedSender struct {
	release chan struct{}
	started chan struct{}
	once    sync.Once
}

func newBlockedSender() *blockedSender {
	return &blockedSender{release: make(chan struct{}), started: make(chan struct{})}
}

func (s *blockedSender) Send([]byte) error {
	s.once.Do(func() { close(s.started) })
	<-s.release
	return nil
}

// recordingSender keeps the lines it was given and can fail chosen ones.
type recordingSender struct {
	mu    sync.Mutex
	lines []string
	delay time.Duration
	// gate, when set, holds every Send until it is closed
	gate chan struct{}
	fail func(line string) error
}

func (s *recordingSender) Send(line []byte) error {
	if s.gate != nil {
		<-s.gate
	}
	time.Sleep(s.delay)
	if s.fail != nil {
		if err := s.fail(string(line)); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lines = append(s.lines, string(line))
	return nil
}

func (s *recordingSender) sent() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.lines)
}

// logged returns the lines that were sent, without the reports of dropped lines.
func (s *recordingSender) logged() []string {
	return slices.DeleteFunc(s.sent(), func(line string) bool { return strings.HasPrefix(line, "dropped log lines") })
}

func newTestHook(t *testing.T, sender Sender, opts ...Option) *AsyncHook {
	t.Helper()
	h := New("test", messageLine, sender, opts...)
	t.Cleanup(h.Close)
	return h
}

func flushed(t *testing.T, h *AsyncHook) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.True(t, h.Flush(ctx), "queue not flushed in time")
}

// testReceiver is a TCP log receiver that reads the connections chosen by read and only holds the rest.
type testReceiver struct {
	net.Listener
	lines chan string
	// closed gets a value each time a connection that is read ends
	closed chan struct{}

	mu    sync.Mutex
	conns []net.Conn
}

// listenReceiver listens on addr ("127.0.0.1:0" for a free port). read says, by the connection's
// number from 1, whether its lines are read.
func listenReceiver(t *testing.T, addr string, read func(n int) bool) *testReceiver {
	t.Helper()
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var sockErr error
		err := c.Control(func(fd uintptr) {
			// a small buffer makes a writer block soon after the receiver stops reading
			sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4096)
		})
		return errors.Join(err, sockErr)
	}}
	ln, err := lc.Listen(t.Context(), "tcp", addr)
	require.NoError(t, err)

	r := &testReceiver{Listener: ln, lines: make(chan string, 1<<16), closed: make(chan struct{}, 16)}
	go func() {
		for n := 1; ; n++ {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			r.mu.Lock()
			r.conns = append(r.conns, conn)
			r.mu.Unlock()
			if read(n) {
				go r.readLines(conn)
			}
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		r.mu.Lock()
		defer r.mu.Unlock()
		for _, conn := range r.conns {
			_ = conn.Close()
		}
	})
	return r
}

func (r *testReceiver) readLines(conn net.Conn) {
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 1<<20), 1<<20)
	for scanner.Scan() {
		r.lines <- scanner.Text()
	}
	select {
	case r.closed <- struct{}{}:
	default:
	}
}

func (r *testReceiver) await(t *testing.T, want string) {
	t.Helper()
	timeout := time.After(10 * time.Second)
	for {
		select {
		case line := <-r.lines:
			if line == want {
				return
			}
		case <-timeout:
			t.Fatalf("receiver did not get %q", want)
		}
	}
}

func tcpDialer(addr string) DialFunc {
	return func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}
}

// returnsBefore fails the test when fn is still running after limit.
func returnsBefore(t *testing.T, limit time.Duration, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
	case <-time.After(limit):
		assert.FailNow(t, "blocked", "did not return within %s", limit)
	}
}
