package rpc

import (
	"fmt"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/gorpc"
)

// The default rpc.Log is a zero-value logger, which panics once its level is raised.
// Replaced before any test starts, so no goroutine sees the swap.
var _ = func() bool {
	Log = logrus.New()
	Log.SetOutput(io.Discard)
	return true
}()

func setupLogReducerTest(t *testing.T, level logrus.Level) *logrustest.Hook {
	t.Helper()

	hook := &logrustest.Hook{}
	oldHooks := Log.ReplaceHooks(logrus.LevelHooks{})
	oldLevel := Log.GetLevel()
	Log.AddHook(hook)
	Log.SetLevel(level)

	oldReducer := logReducer
	logReducer = newLogReducer()
	t.Cleanup(func() {
		logReducer = oldReducer
		Log.SetLevel(oldLevel)
		Log.ReplaceHooks(oldHooks)
	})

	return hook
}

func entriesWithMessage(hook *logrustest.Hook, msg string) []*logrus.Entry {
	var out []*logrus.Entry
	for _, e := range hook.AllEntries() {
		if e.Message == msg {
			out = append(out, e)
		}
	}
	return out
}

func occurrences(entries []*logrus.Entry) []interface{} {
	var out []interface{}
	for _, e := range entries {
		out = append(out, e.Data["occurrences"])
	}
	return out
}

func funcPointer(f interface{}) uintptr {
	return reflect.ValueOf(f).Pointer()
}

func TestRPCLogReducer(t *testing.T) {
	t.Run("early drops warn at occurrences 1 and 10 with causes and details", func(t *testing.T) {
		hook := setupLogReducerTest(t, logrus.InfoLevel)

		for i := 0; i < 12; i++ {
			reportEarlyDrop(testAddr, 500*time.Millisecond)
		}

		entries := entriesWithMessage(hook, earlyDropMessage)
		require.Len(t, entries, 2)
		assert.Equal(t, []interface{}{uint64(1), uint64(10)}, occurrences(entries))

		e := entries[0]
		assert.Equal(t, logrus.WarnLevel, e.Level)
		assert.Contains(t, e.Message, "within 5s of opening")
		for _, cause := range []string{"slave_options.use_ssl", "server_options.max_connections", "no healthy backend"} {
			assert.Contains(t, e.Message, cause)
		}
		assert.Equal(t, testAddr.String(), e.Data["remoteAddr"])
		assert.Equal(t, "500ms", e.Data["nextRetryIn"])
		assert.Equal(t, false, e.Data["useSSL"])
	})

	t.Run("reduced lines follow a reassigned rpc.Log", func(t *testing.T) {
		setupLogReducerTest(t, logrus.DebugLevel)
		oldLog := Log
		t.Cleanup(func() { Log = oldLog })
		replacement, hook := logrustest.NewNullLogger()
		replacement.SetLevel(logrus.DebugLevel)
		Log = replacement

		reportEarlyDrop(testAddr, time.Second)
		logGorpcError("gorpc: %s", "dropped")
		client, server := net.Pipe()
		t.Cleanup(func() {
			_ = client.Close()
			_ = server.Close()
		})
		_, _, err := onConnectFunc(client)
		require.NoError(t, err)

		assert.Len(t, entriesWithMessage(hook, earlyDropMessage), 1)
		assert.Len(t, entriesWithMessage(hook, "gorpc: dropped"), 1)
		assert.Len(t, entriesWithMessage(hook, "connected to RPC server"), 1)
	})

	t.Run("early drop of a tracked conn is logged", func(t *testing.T) {
		hook := setupLogReducerTest(t, logrus.InfoLevel)
		tr := newTestReconnect(fixedStrategy(&fakeBackOff{next: []time.Duration{time.Second}}))
		_, conn, _ := tr.acquireConn(t)

		_ = conn.Close()

		entries := entriesWithMessage(hook, earlyDropMessage)
		require.Len(t, entries, 1)
		assert.Equal(t, "1s", entries[0].Data["nextRetryIn"])
	})

	t.Run("closing a tracked conn after stop does not warn", func(t *testing.T) {
		hook := setupLogReducerTest(t, logrus.InfoLevel)
		strategy := &fakeBackOff{next: []time.Duration{time.Second}}
		tr := newTestReconnect(fixedStrategy(strategy))
		slot, conn, _ := tr.acquireConn(t)

		tr.stop()
		_ = conn.Close()

		assert.Empty(t, entriesWithMessage(hook, earlyDropMessage))
		assert.Zero(t, strategy.nextHits)
		assert.Equal(t, []*reconnectSlot{slot}, tr.free)
	})

	t.Run("gorpc errors stay discarded below debug", func(t *testing.T) {
		setupLogReducerTest(t, logrus.InfoLevel)

		assert.Equal(t, funcPointer(gorpc.NilErrorLogger), funcPointer(gorpcErrorLogger()))
	})

	t.Run("an initialized client logs gorpc errors only at debug", func(t *testing.T) {
		for level, want := range map[logrus.Level]gorpc.LoggerFunc{
			logrus.InfoLevel:  gorpc.NilErrorLogger,
			logrus.DebugLevel: logGorpcError,
		} {
			t.Run(level.String(), func(t *testing.T) {
				server := startStormServer(t, false)
				startStormClient(t, server.ln.Addr().String(), level)

				assert.Equal(t, funcPointer(want), funcPointer(clientSingleton.LogError))
				// gorpc's last dial goroutine outlives Stop and would log while the reducer is restored.
				clientSingleton.LogError = gorpc.NilErrorLogger
			})
		}
	})

	t.Run("gorpc errors at debug keep their text and are reduced per formatted message", func(t *testing.T) {
		hook := setupLogReducerTest(t, logrus.DebugLevel)
		logError := gorpcErrorLogger()
		require.Equal(t, funcPointer(logGorpcError), funcPointer(logError))

		const format = "gorpc.Client: [%s]. Cannot decode response: [%s]"
		for i := 0; i < 11; i++ {
			logError(format, "mdcb-a:9091", "unexpected EOF")
		}
		logError(format, "mdcb-b:9091", "unexpected EOF")
		logError("%s\n", "with trailing newline")

		a := entriesWithMessage(hook, fmt.Sprintf(format, "mdcb-a:9091", "unexpected EOF"))
		require.Len(t, a, 2)
		assert.Equal(t, []interface{}{uint64(1), uint64(10)}, occurrences(a))
		assert.Equal(t, logrus.WarnLevel, a[0].Level)
		assert.Equal(t, "stdlib", a[0].Data["prefix"])

		b := entriesWithMessage(hook, fmt.Sprintf(format, "mdcb-b:9091", "unexpected EOF"))
		require.Len(t, b, 1)
		assert.Equal(t, uint64(1), b[0].Data["occurrences"])

		assert.Len(t, entriesWithMessage(hook, "with trailing newline"), 1)
	})

	t.Run("connected to RPC server is reduced", func(t *testing.T) {
		hook := setupLogReducerTest(t, logrus.DebugLevel)
		wasConnected := values.ClientIsConnected()
		t.Cleanup(func() { values.clientIsConnected.Store(wasConnected) })

		client, server := net.Pipe()
		t.Cleanup(func() {
			_ = client.Close()
			_ = server.Close()
		})

		for i := 0; i < 10; i++ {
			_, _, err := onConnectFunc(client)
			require.NoError(t, err)
		}

		entries := entriesWithMessage(hook, "connected to RPC server")
		require.Len(t, entries, 2)
		assert.Equal(t, []interface{}{uint64(1), uint64(10)}, occurrences(entries))
		assert.Equal(t, logrus.DebugLevel, entries[0].Level)
		assert.True(t, strings.HasPrefix(entries[0].Data["remoteAddr"].(string), "pipe"))
	})
}
