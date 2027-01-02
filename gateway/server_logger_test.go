package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	stdlog "log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	logstashhook "github.com/bshuster-repo/logrus-logstash-hook"
	"github.com/samber/lo"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/again"

	"github.com/TykTechnologies/tyk/cli"
	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/internal/loghook"
	tyklog "github.com/TykTechnologies/tyk/log"
	"github.com/TykTechnologies/tyk/test"
)

// captureStream swaps *stream for a pipe until the returned func is called.
func captureStream(t *testing.T, stream **os.File) func() string {
	t.Helper()

	orig := *stream
	r, w, err := os.Pipe()
	require.NoError(t, err)
	*stream = w

	var buf bytes.Buffer
	var copyErr error
	done := make(chan struct{})
	go func() {
		_, copyErr = io.Copy(&buf, r)
		close(done)
	}()

	restored := false
	restore := func() string {
		if !restored {
			restored = true
			*stream = orig
			require.NoError(t, w.Close())
			<-done
			require.NoError(t, copyErr)
		}
		return buf.String()
	}
	t.Cleanup(func() { restore() })

	return restore
}

func logFormatFromJSON(t *testing.T, raw string) config.LogFormat {
	t.Helper()
	var lf config.LogFormat
	require.NoError(t, json.Unmarshal([]byte(raw), &lf))
	return lf
}

const splitSinks = `[
	{"level": "debug", "high_level": "warn", "format": "json", "output": "stdout"},
	{"level": "error", "format": "text", "output": "stderr"}
]`

func buildTestLogger(t *testing.T, cfg config.Config) *tyklog.Logger {
	t.Helper()
	l := tyklog.New()
	newLoggerTestGateway(t, cfg).initLogger(l)
	return l
}

func newLoggerTestGateway(t *testing.T, cfg config.Config) *Gateway {
	t.Helper()
	restoreStandardLogger(t)
	t.Cleanup(loghook.CloseAll)
	gw := NewGateway(cfg, t.Context())
	gw.setTestMode(false)
	return gw
}

// restoreStandardLogger undoes changes setupLogger makes to the global logrus logger and the standard library logger.
func restoreStandardLogger(t *testing.T) {
	t.Helper()
	restoreLogrusLogger(t, logrus.StandardLogger())
	stdlibFlags, stdlibWriter := stdlog.Flags(), stdlog.Writer()
	t.Cleanup(func() {
		stdlog.SetFlags(stdlibFlags)
		stdlog.SetOutput(stdlibWriter)
	})
}

// restoreLogrusLogger puts back l's output, formatter, level and hooks; AddHook appends in place, so the hooks are copied.
func restoreLogrusLogger(t *testing.T, l *logrus.Logger) {
	t.Helper()
	out, formatter, level := l.Out, l.Formatter, l.GetLevel()
	hooks := make(logrus.LevelHooks, len(l.Hooks))
	for lvl, levelHooks := range l.Hooks {
		hooks[lvl] = slices.Clone(levelHooks)
	}
	t.Cleanup(func() {
		l.SetOutput(out)
		l.SetFormatter(formatter)
		l.SetLevel(level)
		l.ReplaceHooks(hooks)
	})
}

// newExitCatchingLogger returns a logger whose fatal entries record the exit code instead of exiting.
func newExitCatchingLogger() (*tyklog.Logger, *int) {
	l := tyklog.New()
	exitCode := -1
	l.AsLogrus().ExitFunc = func(code int) {
		l.Flush()
		exitCode = code
	}
	return l, &exitCode
}

func nonEmptyLines(out string) []string {
	return lo.Filter(strings.Split(out, "\n"), func(line string, _ int) bool { return strings.TrimSpace(line) != "" })
}

func fatalJSONLines(t *testing.T, out string) []map[string]any {
	t.Helper()
	var fatals []map[string]any
	for _, line := range nonEmptyLines(out) {
		var entry map[string]any
		require.NoErrorf(t, json.Unmarshal([]byte(line), &entry), "not a JSON line: %s", line)
		if entry["level"] == "fatal" {
			fatals = append(fatals, entry)
		}
	}
	return fatals
}

func Test_GW_initLogger(t *testing.T) {
	jsonFormat := `"json"`

	t.Run("a fatal before the hooks are attached is a single JSON line", func(t *testing.T) {
		cli.InitTest(t, nil)
		stderr := captureStream(t, &os.Stderr)
		l, exitCode := newExitCatchingLogger()

		l.Debug("early-debug")
		l.WithField("prefix", "main").Info("early-info")
		newLoggerTestGateway(t, config.Config{LogLevel: "info", LogFormat: logFormatFromJSON(t, jsonFormat)}).initLogger(l)
		fatal := l.WithField("prefix", "main").Fatal
		fatal("startup-failure")

		out := stderr()
		fatals := fatalJSONLines(t, out)
		require.Len(t, fatals, 1)
		assert.Equal(t, "startup-failure", fatals[0]["message"])
		assert.Contains(t, out, `"message":"early-info"`)
		assert.NotContains(t, out, "early-debug")
		assert.NotContains(t, out, "level=")
		assert.NotContains(t, out, "msg=")
		assert.Equal(t, 1, *exitCode)
	})

	t.Run("an invalid level is fatal in the configured format", func(t *testing.T) {
		cases := map[string]func(t *testing.T) config.Config{
			"from the config": func(t *testing.T) config.Config {
				t.Helper()
				return config.Config{LogLevel: "bogus", LogFormat: logFormatFromJSON(t, jsonFormat)}
			},
			"from TYK_GW_LOGLEVEL": func(t *testing.T) config.Config {
				t.Helper()
				t.Setenv(tyklog.EnvTykGwLoglevel, "bogus")
				t.Setenv(tyklog.EnvTykGwLogformat, "json")
				path := filepath.Join(t.TempDir(), "tyk.conf")
				require.NoError(t, os.WriteFile(path, []byte(`{}`), 0o600))
				var cfg config.Config
				require.NoError(t, config.Load([]string{path}, &cfg))
				return cfg
			},
		}

		for name, newConfig := range cases {
			t.Run(name, func(t *testing.T) {
				cli.InitTest(t, nil)
				cfg := newConfig(t)
				stderr := captureStream(t, &os.Stderr)
				l, exitCode := newExitCatchingLogger()

				newLoggerTestGateway(t, cfg).initLogger(l)

				fatals := fatalJSONLines(t, stderr())
				require.Len(t, fatals, 1)
				assert.Equal(t, `Invalid log level "bogus" specified in config, must be error, warn, debug or info. `, fatals[0]["message"])
				assert.Equal(t, "main", fatals[0]["prefix"])
				assert.Equal(t, 1, *exitCode)
			})
		}
	})

	t.Run("invalid sinks are fatal as text on stderr", func(t *testing.T) {
		cli.InitTest(t, nil)
		stdout, stderr := captureStream(t, &os.Stdout), captureStream(t, &os.Stderr)
		l, exitCode := newExitCatchingLogger()

		cfg := config.Config{LogLevel: "info", LogFormat: logFormatFromJSON(t, `[{"level": "loud", "format": "json", "output": "stdout"}]`)}
		newLoggerTestGateway(t, cfg).initLogger(l)

		errOut := stderr()
		assert.Contains(t, errOut, "level=fatal")
		assert.Contains(t, errOut, `Failed to build log sinks: log_format[0]: unknown level \"loud\"`)
		assert.Empty(t, stdout())
		assert.Equal(t, 1, *exitCode)
	})

	t.Run("entries go out as they are logged", func(t *testing.T) {
		cli.InitTest(t, nil)
		stderr := captureStream(t, &os.Stderr)
		l := tyklog.New()

		newLoggerTestGateway(t, config.Config{LogLevel: "info", LogFormat: logFormatFromJSON(t, jsonFormat)}).initLogger(l)
		l.Info("immediate-entry")

		assert.Contains(t, stderr(), `"message":"immediate-entry"`)
	})
}

func listenUDP(t *testing.T) net.PacketConn {
	t.Helper()
	conn, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, conn.Close()) })
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	return conn
}

// awaitPacket reads packets from conn until one matches; it fails on the read deadline.
func awaitPacket(t *testing.T, conn net.PacketConn, match func([]byte) bool) {
	t.Helper()
	buf := make([]byte, 64*1024)
	for {
		n, _, err := conn.ReadFrom(buf)
		require.NoError(t, err, "no matching packet received")
		if match(buf[:n]) {
			return
		}
	}
}

func Test_GW_initLogger_hooks(t *testing.T) {
	t.Run("hooks that open no connection get the entries logged before Setup", func(t *testing.T) {
		cli.InitTest(t, nil)
		captureStream(t, &os.Stderr)
		received := make(chan string, 16)
		sentry := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			assert.NoError(t, err)
			received <- string(body)
		}))
		t.Cleanup(sentry.Close)

		l := tyklog.New()
		l.WithField("prefix", "main").Error("early-error")
		newLoggerTestGateway(t, config.Config{
			LogLevel:   "info",
			UseSentry:  true,
			SentryCode: "http://public:secret@" + strings.TrimPrefix(sentry.URL, "http://") + "/1",
		}).initLogger(l)

		select {
		case body := <-received:
			assert.Contains(t, body, "early-error")
		case <-time.After(5 * time.Second):
			t.Fatal("Sentry did not receive the entry logged before Setup")
		}
	})

	t.Run("hooks that connect are not dialled by initLogger", func(t *testing.T) {
		cli.InitTest(t, nil)
		captureStream(t, &os.Stderr)
		ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { assert.NoError(t, ln.Close()) })

		newLoggerTestGateway(t, config.Config{
			LogLevel:          "info",
			UseSyslog:         true,
			SyslogTransport:   "tcp",
			SyslogNetworkAddr: ln.Addr().String(),
		}).initLogger(tyklog.New())

		tcpListener, ok := ln.(*net.TCPListener)
		require.True(t, ok)
		require.NoError(t, tcpListener.SetDeadline(time.Now().Add(100*time.Millisecond)))
		_, err = ln.Accept()
		assert.ErrorIs(t, err, os.ErrDeadlineExceeded, "initLogger dialled syslog")
	})
}

func Test_GW_attachConnectfulLogHooks(t *testing.T) {
	cli.InitTest(t, nil)
	captureStream(t, &os.Stderr)
	syslogConn := listenUDP(t)
	gw := newLoggerTestGateway(t, config.Config{
		LogLevel:          "info",
		UseSyslog:         true,
		SyslogTransport:   "udp",
		SyslogNetworkAddr: syslogConn.LocalAddr().String(),
		UseRedisLog:       true,
	})
	l := tyklog.New()
	gw.initLogger(l)
	before := len(l.Hooks[logrus.InfoLevel])
	stdBefore := len(logrus.StandardLogger().Hooks[logrus.InfoLevel])

	gw.attachConnectfulLogHooks(l)

	assert.Len(t, l.Hooks[logrus.InfoLevel], before+2)
	assert.Len(t, logrus.StandardLogger().Hooks[logrus.InfoLevel], stdBefore+2)

	l.Error("after-attach")
	awaitPacket(t, syslogConn, func(packet []byte) bool {
		return bytes.HasPrefix(packet, []byte("<3>")) && bytes.Contains(packet, []byte("after-attach"))
	})
}

// An output that is off, or that cannot be built, leaves the hooks of both loggers as they were.
func Test_GW_attachConnectfulLogHooks_addsNoHook(t *testing.T) {
	testCases := map[string]struct {
		cfg    config.Config
		stderr string
	}{
		"when no output is enabled": {
			cfg: config.Config{LogLevel: "info"},
		},
		"when the syslog transport is not supported": {
			cfg: config.Config{
				LogLevel:          "info",
				UseSyslog:         true,
				SyslogTransport:   "carrier-pigeon",
				SyslogNetworkAddr: "127.0.0.1:514",
			},
			stderr: `Error making connection for syslog: unsupported syslog transport \"carrier-pigeon\"`,
		},
		"when the logstash transport is not supported": {
			cfg: config.Config{
				LogLevel:            "info",
				UseLogstash:         true,
				LogstashNetworkAddr: "127.0.0.1:5000",
			},
			stderr: `Error making connection for logstash: unsupported logstash transport \"\"`,
		},
	}

	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			cli.InitTest(t, nil)
			stderr := captureStream(t, &os.Stderr)
			gw := newLoggerTestGateway(t, tc.cfg)
			l := tyklog.New()
			gw.initLogger(l)
			before := len(l.Hooks[logrus.InfoLevel])
			stdBefore := len(logrus.StandardLogger().Hooks[logrus.InfoLevel])

			gw.attachConnectfulLogHooks(l)

			assert.Len(t, l.Hooks[logrus.InfoLevel], before)
			assert.Len(t, logrus.StandardLogger().Hooks[logrus.InfoLevel], stdBefore)
			assert.Contains(t, stderr(), tc.stderr)
		})
	}
}

// logReceiver is a TCP log receiver. It reads the connections chosen by read and only holds the rest,
// like a receiver that hangs.
type logReceiver struct {
	net.Listener
	lines chan string
	// stalled makes the receiver stop reading the connections it was reading
	stalled atomic.Bool

	mu       sync.Mutex
	conns    []net.Conn
	accepted int
}

// listenLogReceiver listens on addr ("127.0.0.1:0" for a free port). read says, by the connection's
// number from 1, whether its lines are read.
func listenLogReceiver(t *testing.T, addr string, read func(n int) bool) *logReceiver {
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

	r := &logReceiver{Listener: ln, lines: make(chan string, 1<<16)}
	go func() {
		for n := 1; ; n++ {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			r.mu.Lock()
			r.conns = append(r.conns, conn)
			r.accepted = n
			r.mu.Unlock()
			if read(n) {
				go r.readLines(conn)
			}
		}
	}()
	t.Cleanup(r.release)
	return r
}

func everyConnection(int) bool { return true }
func noConnection(int) bool    { return false }

func (r *logReceiver) readLines(conn net.Conn) {
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 1<<20), 1<<20)
	for !r.stalled.Load() && scanner.Scan() {
		r.lines <- scanner.Text()
	}
}

// connections returns how many connections the receiver accepted so far.
func (r *logReceiver) connections() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.accepted
}

// release closes the listener and its connections, which ends any write blocked on them.
func (r *logReceiver) release() {
	_ = r.Close()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, conn := range r.conns {
		_ = conn.Close()
	}
	r.conns = nil
}

// await reads lines until one contains want.
func (r *logReceiver) await(t *testing.T, want string) string {
	t.Helper()
	timeout := time.After(15 * time.Second)
	for {
		select {
		case line := <-r.lines:
			if strings.Contains(line, want) {
				return line
			}
		case <-timeout:
			t.Fatalf("the log receiver got no line with %q", want)
		}
	}
}

// closedTCPAddr returns an address that refuses connections.
func closedTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())
	return addr
}

// logUntilDone logs more than the socket buffers hold from another goroutine, and fails when the
// calls do not all return in time. It releases the receiver first, so a blocked logger does not
// outlive the test.
func logUntilDone(t *testing.T, l *tyklog.Logger, receiver *logReceiver) {
	t.Helper()
	const lines, lineSize = 400, 64 * 1024
	line := strings.Repeat("x", lineSize)

	done := make(chan struct{})
	go func() {
		defer close(done)
		for range lines {
			l.Error(line)
		}
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		receiver.release()
		<-done
		t.Fatal("logging blocked on a log receiver that stopped reading")
	}
}

// returnsWithin fails the test when fn is still running after limit.
func returnsWithin(t *testing.T, limit time.Duration, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
	case <-time.After(limit):
		t.Fatalf("did not return within %s", limit)
	}
}

func tcpSyslogConfig(addr string) config.Config {
	return config.Config{
		LogLevel:          "info",
		UseSyslog:         true,
		SyslogTransport:   "tcp",
		SyslogNetworkAddr: addr,
	}
}

// attachedTestLogger returns a new logger set up from cfg with the connecting hooks attached.
func attachedTestLogger(t *testing.T, cfg config.Config) *tyklog.Logger {
	t.Helper()
	gw := newLoggerTestGateway(t, cfg)
	l := tyklog.New()
	gw.initLogger(l)
	gw.attachConnectfulLogHooks(l)
	return l
}

func Test_GW_syslogStalledReceiver(t *testing.T) {
	cli.InitTest(t, nil)
	captureStream(t, &os.Stderr)
	receiver := listenLogReceiver(t, "127.0.0.1:0", noConnection)
	l := attachedTestLogger(t, tcpSyslogConfig(receiver.Addr().String()))

	logUntilDone(t, l, receiver)
}

func Test_GW_syslogReceiver(t *testing.T) {
	t.Run("a healthy receiver gets the lines logged after the hooks are attached", func(t *testing.T) {
		cli.InitTest(t, nil)
		captureStream(t, &os.Stderr)
		receiver := listenLogReceiver(t, "127.0.0.1:0", everyConnection)
		l := attachedTestLogger(t, tcpSyslogConfig(receiver.Addr().String()))

		l.Info("after-attach")

		assert.True(t, strings.HasPrefix(receiver.await(t, "after-attach"), "<6>"))
	})

	t.Run("a receiver that refuses the connection is reported and does not hold up logging", func(t *testing.T) {
		cli.InitTest(t, nil)
		stderr := captureStream(t, &os.Stderr)
		loghook.SetLimitsForTest(t, loghook.Limits{MinBackoff: time.Millisecond, MaxBackoff: time.Millisecond})
		var l *tyklog.Logger
		returnsWithin(t, 5*time.Second, func() {
			l = attachedTestLogger(t, tcpSyslogConfig(closedTCPAddr(t)))
			l.Info("nobody listens")
		})
		warned := watchMessages(l, "dropped log lines")

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		assert.Empty(t, loghook.Flush(ctx))
		warned.await(t)
		// the reports are not sent to syslog, or each would fail and cause the next
		time.Sleep(100 * time.Millisecond)
		assert.Empty(t, loghook.Flush(ctx))
		out := stderr()
		assert.Equal(t, 1, strings.Count(out, "Error making connection for syslog"))
		assert.Equal(t, 1, strings.Count(out, "dropped log lines"))
		assert.Contains(t, out, "at least 1 lines were not sent")
	})

	t.Run("a receiver that never answers the connection does not hold up start-up", func(t *testing.T) {
		cli.InitTest(t, nil)
		captureStream(t, &os.Stderr)
		// a reserved address: the connection attempt gets no answer, or fails at once without a route
		returnsWithin(t, 2*time.Second, func() {
			l := attachedTestLogger(t, tcpSyslogConfig("192.0.2.1:514"))
			l.Info("nobody answers")
		})
	})

	t.Run("a receiver that starts after the Gateway gets new lines", func(t *testing.T) {
		cli.InitTest(t, nil)
		captureStream(t, &os.Stderr)
		loghook.SetLimitsForTest(t, loghook.Limits{MinBackoff: 10 * time.Millisecond, MaxBackoff: 50 * time.Millisecond})
		addr := closedTCPAddr(t)
		l := attachedTestLogger(t, tcpSyslogConfig(addr))
		l.Info("while the receiver is down")
		time.Sleep(100 * time.Millisecond)

		receiver := listenLogReceiver(t, addr, everyConnection)

		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			l.Info("receiver is up")
			select {
			case <-receiver.lines:
				return
			case <-time.After(50 * time.Millisecond):
			}
		}
		t.Fatal("no line arrived after the receiver started")
	})

	t.Run("a healthy receiver that replaces a stalled one gets new lines", func(t *testing.T) {
		cli.InitTest(t, nil)
		captureStream(t, &os.Stderr)
		loghook.SetLimitsForTest(t, loghook.Limits{
			WriteTimeout: 200 * time.Millisecond,
			MinBackoff:   time.Millisecond,
			MaxBackoff:   time.Millisecond,
		})
		// the first connection is never read; every later one is
		receiver := listenLogReceiver(t, "127.0.0.1:0", func(n int) bool { return n > 1 })
		l := attachedTestLogger(t, tcpSyslogConfig(receiver.Addr().String()))

		logUntilDone(t, l, receiver)
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		require.Empty(t, loghook.Flush(ctx))
		l.Info("after the stall")

		receiver.await(t, "after the stall")
	})
}

// A Gateway that starts with a stalled log receiver loads its APIs and answers requests.
func Test_GW_loadsAPIsWithStalledLogReceiver(t *testing.T) {
	outputs := map[string]func(c *config.Config, addr string){
		"syslog": func(c *config.Config, addr string) {
			c.UseSyslog = true
			c.SyslogTransport = "tcp"
			c.SyslogNetworkAddr = addr
		},
		"logstash": func(c *config.Config, addr string) {
			c.UseLogstash = true
			c.LogstashTransport = "tcp"
			c.LogstashNetworkAddr = addr
		},
	}

	for name, enable := range outputs {
		t.Run(name, func(t *testing.T) {
			restoreStandardLogger(t)
			restoreLogrusLogger(t, log.AsLogrus())
			t.Cleanup(loghook.CloseAll)
			receiver := listenLogReceiver(t, "127.0.0.1:0", noConnection)

			var ts *Test
			returnsWithin(t, 60*time.Second, func() {
				ts = StartTest(func(c *config.Config) { enable(c, receiver.Addr().String()) })
			})
			t.Cleanup(ts.Close)
			// fill the socket buffers, whatever the log level of the test run is
			logUntilDone(t, log, receiver)

			const apis = 175
			gens := make([]func(*APISpec), apis)
			for i := range gens {
				gens[i] = func(spec *APISpec) {
					spec.APIID = fmt.Sprintf("stalled-receiver-%d", i)
					spec.Proxy.ListenPath = fmt.Sprintf("/stalled-receiver-%d/", i)
				}
			}
			returnsWithin(t, 60*time.Second, func() { ts.Gw.BuildAndLoadAPI(gens...) })

			assert.Equal(t, apis, ts.Gw.apisByIDLen())
			_, err := ts.Run(t, test.TestCase{Path: "/stalled-receiver-174/", Code: http.StatusOK})
			assert.NoError(t, err)
		})
	}
}

// messageWatcher is a hook that signals when an entry's message contains its text.
type messageWatcher struct {
	text  string
	found chan struct{}
	once  sync.Once
}

func watchMessages(l *tyklog.Logger, text string) *messageWatcher {
	w := &messageWatcher{text: text, found: make(chan struct{})}
	l.AddHook(w)
	return w
}

func (w *messageWatcher) Levels() []logrus.Level { return logrus.AllLevels }

func (w *messageWatcher) Fire(entry *logrus.Entry) error {
	if strings.Contains(entry.Message, w.text) {
		w.once.Do(func() { close(w.found) })
	}
	return nil
}

func (w *messageWatcher) await(t *testing.T) {
	t.Helper()
	select {
	case <-w.found:
	case <-time.After(10 * time.Second):
		t.Fatalf("no entry with %q was logged", w.text)
	}
}

func Test_GW_droppedLogLinesWarning(t *testing.T) {
	outputs := map[string]func(addr string) config.Config{
		"syslog":   tcpSyslogConfig,
		"logstash": tcpLogstashConfig,
	}

	for name, cfg := range outputs {
		t.Run(name, func(t *testing.T) {
			cli.InitTest(t, nil)
			stderr := captureStream(t, &os.Stderr)
			receiver := listenLogReceiver(t, "127.0.0.1:0", noConnection)
			l := attachedTestLogger(t, cfg(receiver.Addr().String()))
			warned := watchMessages(l, "dropped log lines")

			// more than the queue's byte limit, so lines are dropped
			logUntilDone(t, l, receiver)
			warned.await(t)

			warning, ok := lo.Find(nonEmptyLines(stderr()), func(line string) bool {
				return strings.Contains(line, "dropped log lines")
			})
			require.True(t, ok, "the warning did not reach stderr")
			assert.Contains(t, warning, "the "+name+" receiver is not keeping up")
			assert.Regexp(t, `at least \d+ lines were not sent`, warning)
			assert.Contains(t, warning, "level=warning")
			assert.NotContains(t, warning, receiver.Addr().String())
		})
	}
}

// After a stall the receiver that takes lines again is told how many lines it missed.
func Test_GW_syslogReceiverGetsDropCount(t *testing.T) {
	cli.InitTest(t, nil)
	captureStream(t, &os.Stderr)
	// a short queue, so lines are dropped however fast the machine sends
	loghook.SetLimitsForTest(t, loghook.Limits{
		MaxLines:     50,
		WriteTimeout: 200 * time.Millisecond,
		MinBackoff:   time.Millisecond,
		MaxBackoff:   time.Millisecond,
	})
	// the first connection is never read; every later one is
	receiver := listenLogReceiver(t, "127.0.0.1:0", func(n int) bool { return n > 1 })
	l := attachedTestLogger(t, tcpSyslogConfig(receiver.Addr().String()))
	warned := watchMessages(l, "dropped log lines")

	logUntilDone(t, l, receiver)
	warned.await(t)

	line := receiver.await(t, "lines for syslog were not sent since the last report")
	assert.True(t, strings.HasPrefix(line, "<4>"), "the report is not a syslog warning: %.80q", line)
	assert.Regexp(t, `dropped log lines: [1-9]\d* lines for syslog`, line)
}

// shutdownTestGateway returns a Gateway with nothing to shut down but servers.
func shutdownTestGateway(servers ...*http.Server) *Gateway {
	mux := &proxyMux{again: again.New()}
	for _, server := range servers {
		mux.proxies = append(mux.proxies, &proxy{httpServer: server})
	}
	gw := &Gateway{DefaultProxyMux: mux}
	gw.SetConfig(config.Config{})
	gw.cacheCreate()
	return gw
}

// serverWithOpenRequest returns a server whose Shutdown cannot finish: one request never ends.
func serverWithOpenRequest(t *testing.T) *http.Server {
	t.Helper()
	release := make(chan struct{})
	started := make(chan struct{})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		close(started)
		<-release
	}))
	server.Start()
	t.Cleanup(func() {
		close(release)
		server.Close()
	})

	go func() {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
		if err != nil {
			return
		}
		if resp, err := http.DefaultClient.Do(req); err == nil {
			_ = resp.Body.Close()
		}
	}()
	<-started
	return server.Config
}

func Test_GW_shutdownFlushesLogQueue(t *testing.T) {
	const lines = 5000
	logLines := func(l *tyklog.Logger) {
		for i := range lines {
			l.Infof("before-shutdown-%d", i)
		}
	}
	// every line was handed to the connection when the shutdown returned
	assertFlushed := func(t *testing.T, receiver *logReceiver) {
		t.Helper()
		done, cancel := context.WithCancel(t.Context())
		cancel()
		assert.Empty(t, loghook.Flush(done), "lines were still queued after the shutdown")
		receiver.await(t, fmt.Sprintf("before-shutdown-%d", lines-1))
	}

	t.Run("a shutdown that succeeds", func(t *testing.T) {
		cli.InitTest(t, nil)
		captureStream(t, &os.Stderr)
		receiver := listenLogReceiver(t, "127.0.0.1:0", everyConnection)
		l := attachedTestLogger(t, tcpSyslogConfig(receiver.Addr().String()))
		logLines(l)

		require.NoError(t, shutdownTestGateway().gracefulShutdown(t.Context()))

		assertFlushed(t, receiver)
	})

	t.Run("a shutdown that returns an error", func(t *testing.T) {
		cli.InitTest(t, nil)
		captureStream(t, &os.Stderr)
		receiver := listenLogReceiver(t, "127.0.0.1:0", everyConnection)
		l := attachedTestLogger(t, tcpSyslogConfig(receiver.Addr().String()))
		gw := shutdownTestGateway(serverWithOpenRequest(t))
		logLines(l)

		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		require.ErrorContains(t, gw.gracefulShutdown(ctx), "errors during shutdown")

		assertFlushed(t, receiver)
	})
}

func Test_GW_shutdownWithStalledSyslog(t *testing.T) {
	cli.InitTest(t, nil)
	captureStream(t, &os.Stderr)
	previous := logFlushTimeout
	logFlushTimeout = 200 * time.Millisecond
	t.Cleanup(func() { logFlushTimeout = previous })

	receiver := listenLogReceiver(t, "127.0.0.1:0", noConnection)
	l := attachedTestLogger(t, tcpSyslogConfig(receiver.Addr().String()))
	logUntilDone(t, l, receiver)

	t.Run("the shutdown returns", func(t *testing.T) {
		returnsWithin(t, 5*time.Second, func() {
			assert.NoError(t, shutdownTestGateway().gracefulShutdown(t.Context()))
		})
	})

	t.Run("a warning names the destination", func(t *testing.T) {
		warned := watchMessages(l, "queued log lines for syslog were not delivered before shutdown")

		flushLogQueues(l)

		warned.await(t)
	})
}

// With both receivers down, the report of one output is not sent to the other, where it would be
// dropped and cause that one's report in turn.
func Test_GW_logReceiversBothDown(t *testing.T) {
	cli.InitTest(t, nil)
	stderr := captureStream(t, &os.Stderr)
	loghook.SetLimitsForTest(t, loghook.Limits{
		MinBackoff:     time.Millisecond,
		MaxBackoff:     time.Millisecond,
		ReportInterval: 10 * time.Millisecond,
	})
	cfg := tcpSyslogConfig(closedTCPAddr(t))
	cfg.UseLogstash = true
	cfg.LogstashTransport = "tcp"
	cfg.LogstashNetworkAddr = closedTCPAddr(t)
	l := attachedTestLogger(t, cfg)

	l.Info("nobody listens")
	// many report intervals
	time.Sleep(500 * time.Millisecond)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.Empty(t, loghook.Flush(ctx))
	out := stderr()
	for _, name := range []string{"syslog", "logstash"} {
		assert.Equal(t, 1, strings.Count(out, "Error making connection for "+name), name)
		assert.Contains(t, out, "the "+name+" receiver is not keeping up or cannot be reached, at least 1 lines")
	}
	assert.Equal(t, 2, strings.Count(out, "dropped log lines"))
}

func tcpLogstashConfig(addr string) config.Config {
	return config.Config{
		LogLevel:            "info",
		UseLogstash:         true,
		LogstashTransport:   "tcp",
		LogstashNetworkAddr: addr,
	}
}

func Test_GW_logstashStalledReceiver(t *testing.T) {
	cli.InitTest(t, nil)
	captureStream(t, &os.Stderr)
	receiver := listenLogReceiver(t, "127.0.0.1:0", noConnection)
	l := attachedTestLogger(t, tcpLogstashConfig(receiver.Addr().String()))

	logUntilDone(t, l, receiver)
}

func Test_GW_logstashReceiver(t *testing.T) {
	t.Run("udp delivers the entries", func(t *testing.T) {
		cli.InitTest(t, nil)
		captureStream(t, &os.Stderr)
		receiver := listenUDP(t)
		l := attachedTestLogger(t, config.Config{
			LogLevel:            "info",
			UseLogstash:         true,
			LogstashTransport:   "udp",
			LogstashNetworkAddr: receiver.LocalAddr().String(),
		})

		l.Info("over-udp")

		awaitPacket(t, receiver, func(packet []byte) bool {
			var line map[string]any
			return json.Unmarshal(packet, &line) == nil && line["message"] == "over-udp" && line["type"] == appName
		})
	})

	t.Run("a healthy receiver that replaces a stalled one gets new lines", func(t *testing.T) {
		cli.InitTest(t, nil)
		captureStream(t, &os.Stderr)
		loghook.SetLimitsForTest(t, loghook.Limits{
			WriteTimeout: 200 * time.Millisecond,
			MinBackoff:   time.Millisecond,
			MaxBackoff:   time.Millisecond,
		})
		receiver := listenLogReceiver(t, "127.0.0.1:0", func(n int) bool { return n > 1 })
		l := attachedTestLogger(t, tcpLogstashConfig(receiver.Addr().String()))

		logUntilDone(t, l, receiver)
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		require.Empty(t, loghook.Flush(ctx))
		l.Info("after the stall")

		receiver.await(t, "after the stall")
	})

	t.Run("a receiver that refuses the connection is reported", func(t *testing.T) {
		cli.InitTest(t, nil)
		stderr := captureStream(t, &os.Stderr)
		loghook.SetLimitsForTest(t, loghook.Limits{MinBackoff: time.Millisecond, MaxBackoff: time.Millisecond})
		l := attachedTestLogger(t, tcpLogstashConfig(closedTCPAddr(t)))
		l.Info("nobody listens")

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		assert.Empty(t, loghook.Flush(ctx))
		assert.Contains(t, stderr(), "Error making connection for logstash")
	})
}

// The hook replaces the Logstash hook that wrote on the logging goroutine, so a receiver must get
// the same bytes from both.
func Test_GW_logstashWireFormat(t *testing.T) {
	entry := &logrus.Entry{
		Level:   logrus.WarnLevel,
		Message: "same bytes",
		Time:    time.Date(2026, 3, 4, 5, 6, 7, 8, time.UTC),
		Data:    logrus.Fields{"prefix": "main", "api_id": "abc"},
	}

	var want bytes.Buffer
	reference := logstashhook.New(&want, logstashhook.DefaultFormatter(logrus.Fields{"type": appName}))
	require.NoError(t, reference.Fire(entry))

	fire := func(t *testing.T, cfg config.Config) {
		t.Helper()
		cli.InitTest(t, nil)
		captureStream(t, &os.Stderr)
		hooks := newLoggerTestGateway(t, cfg).connectfulLogHooks(tyklog.New())
		require.Len(t, hooks, 1)
		require.NoError(t, hooks[0].Fire(entry))
	}

	t.Run("tcp", func(t *testing.T) {
		receiver := listenLogReceiver(t, "127.0.0.1:0", everyConnection)
		fire(t, tcpLogstashConfig(receiver.Addr().String()))

		assert.Equal(t, want.String(), receiver.await(t, "same bytes")+"\n")
	})

	t.Run("udp", func(t *testing.T) {
		receiver := listenUDP(t)
		fire(t, config.Config{UseLogstash: true, LogstashTransport: "udp", LogstashNetworkAddr: receiver.LocalAddr().String()})

		awaitPacket(t, receiver, func(packet []byte) bool { return assert.Equal(t, want.String(), string(packet)) })
	})
}

// The syslog hook formats with the format the logger resolved, so the message body is not empty.
func Test_GW_syslogHookFormat(t *testing.T) {
	testCases := []struct {
		name      string
		logFormat string
		want      string
	}{
		{name: "text by default", want: `level=error message=after-attach`},
		{name: "json from TYK_LOGFORMAT", logFormat: "json", want: `"message":"after-attach"`},
		{name: "text when log_format lists sinks", logFormat: `[{"format":"json","output":"stderr"}]`, want: `level=error message=after-attach`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			cli.InitTest(t, nil)
			captureStream(t, &os.Stderr)
			t.Setenv(tyklog.EnvTykLogformat, tc.logFormat)
			syslogConn := listenUDP(t)
			gw := newLoggerTestGateway(t, config.Config{
				LogLevel:          "info",
				UseSyslog:         true,
				SyslogTransport:   "udp",
				SyslogNetworkAddr: syslogConn.LocalAddr().String(),
			})
			l := tyklog.New()
			gw.initLogger(l)
			gw.attachConnectfulLogHooks(l)

			l.Error("after-attach")
			awaitPacket(t, syslogConn, func(packet []byte) bool { return bytes.Contains(packet, []byte(tc.want)) })
		})
	}
}

// Startup that blocks on an unreachable KV backend must not hold back the entries logged before it,
// or a kill during the wait loses them.
func Test_GW_startupEntriesWrittenWhileKVBlocks(t *testing.T) {
	logSetupMu.Lock()
	t.Cleanup(logSetupMu.Unlock)
	cli.InitTest(t, nil)
	restoreStandardLogger(t)
	t.Setenv(tyklog.EnvTykGwLogformat, "json")

	requested, release := make(chan struct{}), make(chan struct{})
	notifyRequested, releaseOnce := sync.OnceFunc(func() { close(requested) }), sync.OnceFunc(func() { close(release) })
	consul := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		notifyRequested()
		<-release
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(consul.Close)
	t.Cleanup(releaseOnce)

	confPath := filepath.Join(t.TempDir(), "tyk.conf")
	confJSON, err := json.Marshal(map[string]any{
		"secret":  "consul://tyk/secret",
		"storage": map[string]any{"type": "redis", "host": "127.0.0.1", "port": 1},
		"kv":      map[string]any{"consul": map[string]any{"address": strings.TrimPrefix(consul.URL, "http://"), "scheme": "http"}},
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(confPath, confJSON, 0o600))
	*cli.Conf = confPath
	origConfPaths := confPaths
	t.Cleanup(func() { confPaths = origConfPaths })

	r, w, err := os.Pipe()
	require.NoError(t, err)
	reader := bufio.NewReader(r)
	origStderr := os.Stderr
	os.Stderr = w

	inner := log.AsLogrus()
	restoreLogrusLogger(t, inner)
	origExit := inner.ExitFunc
	inner.ExitFunc = func(int) { runtime.Goexit() }
	restoreLogState := log.Reset()

	done, drained := make(chan struct{}), make(chan error, 1)
	var initErr error
	t.Cleanup(func() {
		assert.NoError(t, r.SetReadDeadline(time.Time{}))
		go func() {
			_, err := io.Copy(io.Discard, reader)
			drained <- err
		}()
		releaseOnce()
		select {
		case <-done:
			assert.NoError(t, initErr)
		case <-time.After(10 * time.Second):
			t.Error("initSystem did not finish after the KV backend answered")
		}
		restoreLogState()
		inner.ExitFunc = origExit
		os.Stderr = origStderr
		assert.NoError(t, w.Close())
		assert.NoError(t, <-drained)
		assert.NoError(t, r.Close())
	})

	go func() {
		defer close(done)
		_, _, initErr = initGateway(t.Context(), log)
	}()

	select {
	case <-requested:
	case <-time.After(5 * time.Second):
		t.Fatal("startup did not reach the KV backend")
	}

	require.NoError(t, r.SetReadDeadline(time.Now().Add(time.Second)))
	var version map[string]any
	for version == nil {
		line, err := reader.ReadString('\n')
		require.NoError(t, err, "no version line written while startup is blocked")
		var entry map[string]any
		require.NoErrorf(t, json.Unmarshal([]byte(line), &entry), "not a JSON line: %s", line)
		if entry["message"] == "Tyk API Gateway "+VERSION {
			version = entry
		}
	}

	select {
	case <-done:
		t.Fatal("initSystem returned before the KV backend answered")
	default:
	}
	assert.Equal(t, "info", version["level"])
}

// A start-up that cannot build any configuration logs its fatal in the format and level from the environment.
func Test_GW_initGateway_fatalWithoutConfigUsesEnvLogger(t *testing.T) {
	logSetupMu.Lock()
	t.Cleanup(logSetupMu.Unlock)
	cli.InitTest(t, nil)
	restoreStandardLogger(t)
	t.Setenv(tyklog.EnvTykGwLogformat, "json")
	t.Setenv("TYK_GW_LISTENPORT", "notanumber")

	confPath := filepath.Join(t.TempDir(), "tyk.conf")
	require.NoError(t, os.WriteFile(confPath, []byte(`{}`), 0o600))
	*cli.Conf = confPath
	origConfPaths := confPaths
	t.Cleanup(func() { confPaths = origConfPaths })

	stderr := captureStream(t, &os.Stderr)
	inner := log.AsLogrus()
	restoreLogrusLogger(t, inner)
	origExit := inner.ExitFunc
	t.Cleanup(func() { inner.ExitFunc = origExit })
	inner.ExitFunc = func(int) { runtime.Goexit() }
	t.Cleanup(log.Reset())

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _, _ = initGateway(t.Context(), log)
	}()
	<-done

	lines := nonEmptyLines(stderr())
	require.NotEmpty(t, lines)
	for _, line := range lines {
		var entry map[string]any
		require.NoErrorf(t, json.Unmarshal([]byte(line), &entry), "not a JSON line: %s", line)
		assert.NotEqual(t, "debug", entry["level"], line)
	}
	assert.Contains(t, lines[len(lines)-1], `"message":"Error falling back to default config with env:`)
}

func Test_GW_setupLogger_propagatesToStandardLogger(t *testing.T) {
	cli.InitTest(t, nil)
	stderr := captureStream(t, &os.Stderr)

	buildTestLogger(t, config.Config{LogLevel: "info", LogFormat: logFormatFromJSON(t, `"json"`)})
	logrus.WithError(io.EOF).Error("global-entry")
	logrus.Debug("global-debug-entry")

	out := stderr()
	assert.Contains(t, out, `"message":"global-entry"`)
	assert.Contains(t, out, `"level":"error"`)
	assert.NotContains(t, out, "level=error")
	assert.NotContains(t, out, "global-debug-entry")
}

func Test_GW_setupLogger_sinks(t *testing.T) {
	t.Run("split routing", func(t *testing.T) {
		cli.InitTest(t, nil)
		stdout, stderr := captureStream(t, &os.Stdout), captureStream(t, &os.Stderr)

		l := buildTestLogger(t, config.Config{LogLevel: "debug", LogFormat: logFormatFromJSON(t, splitSinks)})
		l.Debug("debug-entry")
		l.Info("info-entry")
		l.Warn("warn-entry")
		l.Error("error-entry")

		out, errOut := stdout(), stderr()
		assert.Contains(t, out, `"message":"debug-entry"`)
		assert.Contains(t, out, `"message":"info-entry"`)
		assert.Contains(t, out, `"message":"warn-entry"`)
		assert.NotContains(t, out, "error-entry")
		assert.Contains(t, errOut, "level=error message=error-entry")
		assert.NotContains(t, errOut, "debug-entry")
		assert.NotContains(t, errOut, "info-entry")
	})

	t.Run("log_level still applies with sinks", func(t *testing.T) {
		cli.InitTest(t, nil)
		stdout, stderr := captureStream(t, &os.Stdout), captureStream(t, &os.Stderr)

		l := buildTestLogger(t, config.Config{LogLevel: "info", LogFormat: logFormatFromJSON(t, splitSinks)})
		assert.Equal(t, logrus.InfoLevel, l.GetLevel())
		l.Debug("debug-entry")
		l.Info("info-entry")

		out := stdout()
		assert.NotContains(t, out, "debug-entry")
		assert.Contains(t, out, "info-entry")
		assert.Empty(t, stderr())
	})

	t.Run("--debug generates debug entries routed by the sinks", func(t *testing.T) {
		cli.InitTest(t, nil)
		*cli.DebugMode = true
		stdout, stderr := captureStream(t, &os.Stdout), captureStream(t, &os.Stderr)

		l := buildTestLogger(t, config.Config{LogLevel: "info", LogFormat: logFormatFromJSON(t, splitSinks)})
		assert.Equal(t, logrus.DebugLevel, l.GetLevel())
		l.Debug("debug-entry")

		assert.Contains(t, stdout(), `"message":"debug-entry"`)
		assert.NotContains(t, stderr(), "debug-entry")
	})

	t.Run("TYK_GW_LOGFORMAT json array overrides the file", func(t *testing.T) {
		cli.InitTest(t, nil)
		t.Setenv(tyklog.EnvTykGwLogformat, splitSinks)
		stdout, stderr := captureStream(t, &os.Stdout), captureStream(t, &os.Stderr)

		l := buildTestLogger(t, config.Config{LogLevel: "info", LogFormat: logFormatFromJSON(t, `"legacy"`)})
		l.Info("info-entry")
		l.Error("error-entry")

		assert.Contains(t, stdout(), `"message":"info-entry"`)
		assert.Contains(t, stderr(), "level=error message=error-entry")
	})

	t.Run("blank or unknown environment values fall through to the file", func(t *testing.T) {
		cli.InitTest(t, nil)
		t.Setenv(tyklog.EnvTykLogformat, "  ")
		t.Setenv(tyklog.EnvTykGwLogformat, "yaml")
		stdout, stderr := captureStream(t, &os.Stdout), captureStream(t, &os.Stderr)

		l := buildTestLogger(t, config.Config{LogLevel: "info", LogFormat: logFormatFromJSON(t, splitSinks)})
		l.Info("info-entry")

		assert.Contains(t, stdout(), `"message":"info-entry"`)
		assert.Empty(t, stderr())
	})

	t.Run("TYK_LOGFORMAT string overrides sinks in the file", func(t *testing.T) {
		cli.InitTest(t, nil)
		t.Setenv(tyklog.EnvTykLogformat, "json")
		stdout, stderr := captureStream(t, &os.Stdout), captureStream(t, &os.Stderr)

		l := buildTestLogger(t, config.Config{LogLevel: "info", LogFormat: logFormatFromJSON(t, splitSinks)})
		l.Info("info-entry")

		assert.Empty(t, stdout())
		assert.Contains(t, stderr(), `"message":"info-entry"`)
	})

	t.Run("empty array and unknown strings fall back to text on stderr", func(t *testing.T) {
		for _, raw := range []string{`[]`, `""`, `null`, `"garbage"`} {
			t.Run(raw, func(t *testing.T) {
				cli.InitTest(t, nil)
				stdout, stderr := captureStream(t, &os.Stdout), captureStream(t, &os.Stderr)

				l := buildTestLogger(t, config.Config{LogFormat: logFormatFromJSON(t, raw)})
				l.Info("info-entry")

				assert.Empty(t, stdout())
				assert.Contains(t, stderr(), "level=info message=info-entry")
			})
		}
	})

	t.Run("standard library messages become warn entries", func(t *testing.T) {
		cli.InitTest(t, nil)
		captureStream(t, &os.Stderr)
		origFlags, origWriter := stdlog.Flags(), stdlog.Writer()
		t.Cleanup(func() {
			stdlog.SetFlags(origFlags)
			stdlog.SetOutput(origWriter)
		})

		l := buildTestLogger(t, config.Config{LogFormat: logFormatFromJSON(t, splitSinks)})
		hook := l.GetTestHook(t)
		stdlog.Print("http: TLS handshake error from 10.0.0.1: EOF")

		require.Len(t, hook.AllEntries(), 1)
		assert.Equal(t, logrus.WarnLevel, hook.LastEntry().Level)
		assert.Equal(t, "stdlib", hook.LastEntry().Data["prefix"])
		assert.Equal(t, "http: TLS handshake error from 10.0.0.1: EOF", hook.LastEntry().Message)
	})

	t.Run("legacy format flag follows the string format", func(t *testing.T) {
		cli.InitTest(t, nil)
		captureStream(t, &os.Stderr)

		l := buildTestLogger(t, config.Config{LogFormat: logFormatFromJSON(t, `"legacy"`)})
		assert.True(t, l.IsLegacyFormatterEnabled())
	})

	t.Run("uncovered levels are reported on stderr when no sink shows warnings", func(t *testing.T) {
		cli.InitTest(t, nil)
		stdout, stderr := captureStream(t, &os.Stdout), captureStream(t, &os.Stderr)

		buildTestLogger(t, config.Config{
			LogLevel:  "info",
			LogFormat: logFormatFromJSON(t, `[{"level": "error", "format": "json", "output": "stdout"}]`),
		})

		assert.Empty(t, stdout())
		assert.Contains(t, stderr(), "No log sink accepts warning, info entries; they will be discarded")
	})

	t.Run("invalid sinks stop the build", func(t *testing.T) {
		cli.InitTest(t, nil)

		cfg := config.Config{LogFormat: logFormatFromJSON(t, `[{"level": "loud", "format": "json", "output": "stdout"}, {"format": "json"}]`)}
		_, _, err := buildSinks(&cfg)
		assert.ErrorContains(t, err, `log_format[0]: unknown level "loud"`)
		assert.ErrorContains(t, err, "log_format[1]: missing output")

		t.Setenv(tyklog.EnvTykGwLogformat, `[{"format": "json", "output": "stdout", "colour": true}]`)
		_, _, err = buildSinks(&config.Config{})
		assert.ErrorContains(t, err, `TYK_GW_LOGFORMAT: log_format[0]: json: unknown field "colour"`)
	})
}
