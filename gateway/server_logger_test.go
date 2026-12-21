package gateway

import (
	"bufio"
	"bytes"
	"encoding/json"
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
	"testing"
	"time"

	"github.com/samber/lo"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/cli"
	"github.com/TykTechnologies/tyk/config"
	tyklog "github.com/TykTechnologies/tyk/log"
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
