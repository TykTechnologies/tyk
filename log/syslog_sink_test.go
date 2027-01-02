//go:build !windows && !plan9

package log

import (
	"bufio"
	"log/syslog"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/internal/loghook"
)

func newTestSyslogSink(t *testing.T, network, addr string) *Sink {
	t.Helper()
	sink, err := NewSyslogSink(network, addr, &mockFormatter{})
	require.NoError(t, err)
	t.Cleanup(loghook.CloseAll)
	return sink
}

func sinkEntry(level logrus.Level, msg string) *logrus.Entry {
	return &logrus.Entry{Level: level, Message: msg, Data: logrus.Fields{}}
}

// lineReceiver gives the lines or datagrams a syslog receiver got.
type lineReceiver struct {
	network, addr string
	lines         chan string
}

func (r *lineReceiver) next(t *testing.T) string {
	t.Helper()
	select {
	case line := <-r.lines:
		return line
	case <-time.After(5 * time.Second):
		t.Fatal("the receiver got no line")
		return ""
	}
}

func listenPackets(t *testing.T, network, addr string) *lineReceiver {
	t.Helper()
	conn, err := (&net.ListenConfig{}).ListenPacket(t.Context(), network, addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	r := &lineReceiver{network: network, addr: conn.LocalAddr().String(), lines: make(chan string, 1024)}
	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, _, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			r.lines <- string(buf[:n])
		}
	}()
	return r
}

func listenStream(t *testing.T, addr string) *lineReceiver {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	r := &lineReceiver{network: "tcp", addr: ln.Addr().String(), lines: make(chan string, 1024)}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				reader := bufio.NewReader(conn)
				for {
					line, err := reader.ReadString('\n')
					if err != nil {
						return
					}
					r.lines <- line
				}
			}()
		}
	}()
	return r
}

// socketPath returns a short path: a unix socket path has a small length limit.
func socketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "sl")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, os.RemoveAll(dir)) })
	return filepath.Join(dir, "log")
}

var syslogTime = regexp.MustCompile(`^(<\d+>)(\d{4}-\d{2}-\d{2}T\S+|[A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2})`)

func withoutTime(line string) string {
	return syslogTime.ReplaceAllString(line, "${1}TIME")
}

func TestNewSyslogSink(t *testing.T) {
	t.Run("sends the formatted entry at the priority of its level", func(t *testing.T) {
		receiver := listenPackets(t, "udp", "127.0.0.1:0")
		sink := newTestSyslogSink(t, "udp", receiver.addr)

		testCases := []struct {
			level    logrus.Level
			priority string
		}{
			{logrus.ErrorLevel, "<3>"},
			{logrus.WarnLevel, "<4>"},
			{logrus.InfoLevel, "<6>"},
			{logrus.DebugLevel, "<7>"},
		}

		for _, tc := range testCases {
			sink.Sink(sinkEntry(tc.level, "msg-"+tc.level.String()))

			packet := receiver.next(t)
			assert.True(t, strings.HasPrefix(packet, tc.priority), "level %s: %q", tc.level, packet)
			assert.Contains(t, packet, "msg-"+tc.level.String())
		}
	})

	t.Run("returns an error for a transport it does not support", func(t *testing.T) {
		_, err := NewSyslogSink("carrier-pigeon", "127.0.0.1:514", &mockFormatter{})
		assert.ErrorContains(t, err, `unsupported syslog transport "carrier-pigeon"`)
	})

	t.Run("returns no error when nothing listens", func(t *testing.T) {
		ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
		require.NoError(t, err)
		addr := ln.Addr().String()
		require.NoError(t, ln.Close())

		_, err = NewSyslogSink("tcp", addr, &mockFormatter{})
		t.Cleanup(loghook.CloseAll)
		assert.NoError(t, err)
	})

	t.Run("reports a failed send to the callback", func(t *testing.T) {
		ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
		require.NoError(t, err)
		addr := ln.Addr().String()
		require.NoError(t, ln.Close())

		reported := make(chan error, 1)
		sink, err := NewSyslogSinkWithOptions("tcp", addr, &mockFormatter{}, SyslogSinkOptions{
			OnSendError: func(err error) { reported <- err },
		})
		require.NoError(t, err)
		t.Cleanup(loghook.CloseAll)

		sink.Sink(sinkEntry(logrus.InfoLevel, "nobody listens"))

		select {
		case err := <-reported:
			var dialErr *loghook.DialError
			assert.ErrorAs(t, err, &dialErr)
		case <-time.After(5 * time.Second):
			t.Fatal("the failed send was not reported")
		}
	})
}

// The sink replaces Go's log/syslog, so a receiver must get the same bytes from both.
func TestSyslogSinkWireFormat(t *testing.T) {
	levels := []struct {
		level logrus.Level
		write func(w *syslog.Writer, m string) error
	}{
		{logrus.PanicLevel, (*syslog.Writer).Crit},
		{logrus.FatalLevel, (*syslog.Writer).Crit},
		{logrus.ErrorLevel, (*syslog.Writer).Err},
		{logrus.WarnLevel, (*syslog.Writer).Warning},
		{logrus.InfoLevel, (*syslog.Writer).Info},
		{logrus.DebugLevel, (*syslog.Writer).Debug},
		{logrus.TraceLevel, (*syslog.Writer).Debug},
	}

	receivers := map[string]func(t *testing.T) *lineReceiver{
		"tcp":          func(t *testing.T) *lineReceiver { return listenStream(t, "127.0.0.1:0") },
		"udp":          func(t *testing.T) *lineReceiver { return listenPackets(t, "udp", "127.0.0.1:0") },
		"unixgram":     func(t *testing.T) *lineReceiver { return listenPackets(t, "unixgram", socketPath(t)) },
		"local socket": func(t *testing.T) *lineReceiver { return listenPackets(t, "unixgram", socketPath(t)) },
	}

	for name, listen := range receivers {
		t.Run(name, func(t *testing.T) {
			receiver := listen(t)
			sinkNetwork := receiver.network
			if name == "local socket" {
				// an empty transport looks for the local daemon's socket
				sinkNetwork = ""
				previous := syslogLocalPaths
				syslogLocalPaths = []string{filepath.Join(t.TempDir(), "missing"), receiver.addr}
				t.Cleanup(func() { syslogLocalPaths = previous })
			}

			reference, err := syslog.Dial(receiver.network, receiver.addr, syslog.LOG_INFO, "")
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, reference.Close()) })
			sink := newTestSyslogSink(t, sinkNetwork, receiver.addr)

			for _, tc := range levels {
				for _, msg := range []string{"plain message", "ends with a line end\n"} {
					// the mock formatter writes the message as it is
					require.NoError(t, tc.write(reference, msg))
					want := receiver.next(t)

					entry := sinkEntry(tc.level, msg)
					if tc.level == logrus.PanicLevel {
						assert.Panics(t, func() { sink.Sink(entry) })
					} else {
						sink.Sink(entry)
					}
					got := receiver.next(t)

					assert.Equal(t, withoutTime(want), withoutTime(got), "level %s", tc.level)
					assert.NotEqual(t, want, withoutTime(want), "the time was not found in %q", want)
				}
			}
		})
	}
}
