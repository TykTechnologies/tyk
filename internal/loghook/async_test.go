package loghook

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAsyncHookFireDoesNotBlock(t *testing.T) {
	SetLimitsForTest(t, Limits{MaxLines: 100})
	sender := newBlockedSender()
	h := newTestHook(t, sender)
	t.Cleanup(func() { close(sender.release) })

	require.NoError(t, h.Fire(entryAt(logrus.InfoLevel, "with the sender")))
	<-sender.started

	const lines = 1000
	returnsBefore(t, 5*time.Second, func() {
		for i := range lines {
			assert.NoError(t, h.Fire(entryAt(logrus.InfoLevel, fmt.Sprint("line-", i))))
		}
	})

	// the queue holds its limit and every other line was dropped
	assert.Equal(t, uint64(lines-100), h.Dropped())
}

func TestAsyncHookFatalWaits(t *testing.T) {
	for _, level := range []logrus.Level{logrus.FatalLevel, logrus.PanicLevel} {
		t.Run(level.String(), func(t *testing.T) {
			sender := &recordingSender{delay: 20 * time.Millisecond}
			h := newTestHook(t, sender)

			require.NoError(t, h.Fire(entryAt(logrus.InfoLevel, "before")))
			require.NoError(t, h.Fire(entryAt(level, "last words")))

			assert.Equal(t, []string{"before\n", "last words\n"}, sender.sent())
		})
	}

	t.Run("a stalled receiver holds a fatal line only for the fatal wait", func(t *testing.T) {
		SetLimitsForTest(t, Limits{FatalWait: 50 * time.Millisecond})
		sender := newBlockedSender()
		h := newTestHook(t, sender)
		t.Cleanup(func() { close(sender.release) })

		start := time.Now()
		returnsBefore(t, 5*time.Second, func() {
			assert.NoError(t, h.Fire(entryAt(logrus.FatalLevel, "last words")))
		})

		assert.GreaterOrEqual(t, time.Since(start), 50*time.Millisecond, "the fatal line did not wait")
	})
}

func TestAsyncHookSkipsEntriesMarkedForItsDestination(t *testing.T) {
	sender := &recordingSender{}
	h := newTestHook(t, sender)

	own := entryAt(logrus.ErrorLevel, "about test")
	own.Context = SkipDestination(t.Context(), "test")
	other := entryAt(logrus.ErrorLevel, "about another output")
	other.Context = SkipDestination(t.Context(), "other")
	for _, entry := range []*logrus.Entry{own, other} {
		require.NoError(t, h.Fire(entry))
	}
	flushed(t, h)

	assert.Equal(t, []string{"about another output\n"}, sender.sent())
	assert.Zero(t, h.Dropped())
}

func TestAsyncHookClose(t *testing.T) {
	t.Run("stops sending and keeps Fire from blocking", func(t *testing.T) {
		sender := newBlockedSender()
		h := New("test", messageLine, sender)
		require.NoError(t, h.Fire(entryAt(logrus.InfoLevel, "with the sender")))
		<-sender.started
		require.NoError(t, h.Fire(entryAt(logrus.InfoLevel, "queued")))

		h.Close()
		h.Close()
		close(sender.release)

		assert.False(t, h.Flush(t.Context()), "a closed hook reported its queue as flushed")
		assert.NotContains(t, Flush(t.Context()), "test")
		returnsBefore(t, 5*time.Second, func() {
			for range 2 * defaultMaxLines {
				assert.NoError(t, h.Fire(entryAt(logrus.InfoLevel, "after close")))
			}
		})
	})

	t.Run("closes the connection", func(t *testing.T) {
		receiver := listenReceiver(t, "127.0.0.1:0", func(int) bool { return true })
		h := New("test", messageLine, NewConnSender(tcpDialer(receiver.Addr().String())))
		require.NoError(t, h.Fire(entryAt(logrus.InfoLevel, "hello")))
		receiver.await(t, "hello")

		h.Close()

		select {
		case <-receiver.closed:
		case <-time.After(5 * time.Second):
			t.Fatal("the connection stayed open after Close")
		}
		assert.Zero(t, h.Dropped())
	})
}

func TestAsyncHookFullQueueSkipsFormatting(t *testing.T) {
	SetLimitsForTest(t, Limits{MaxLines: 2})
	sender := newBlockedSender()
	t.Cleanup(func() { close(sender.release) })

	var formatted atomic.Int32
	h := New("test", func(entry *logrus.Entry) ([]byte, error) {
		formatted.Add(1)
		return messageLine(entry)
	}, sender)
	t.Cleanup(h.Close)

	require.NoError(t, h.Fire(entryAt(logrus.InfoLevel, "with the sender")))
	<-sender.started
	for range 2 {
		require.NoError(t, h.Fire(entryAt(logrus.InfoLevel, "queued")))
	}
	require.EqualValues(t, 3, formatted.Load())

	require.NoError(t, h.Fire(entryAt(logrus.InfoLevel, "dropped")))

	assert.EqualValues(t, 3, formatted.Load(), "a line dropped for a full queue was formatted")
	assert.EqualValues(t, 1, h.Dropped())
}

func TestAsyncHookByteLimit(t *testing.T) {
	const mib = 1 << 20

	t.Run("queued bytes stay at or below the limit", func(t *testing.T) {
		sender := newBlockedSender()
		t.Cleanup(func() { close(sender.release) })
		// every entry shares one buffer, so the test does not allocate what it logs
		line := bytes.Repeat([]byte("x"), mib)
		h := New("test", func(*logrus.Entry) ([]byte, error) { return line, nil }, sender)
		t.Cleanup(h.Close)

		const lines = 1000
		returnsBefore(t, 5*time.Second, func() {
			for range lines {
				assert.NoError(t, h.Fire(entryAt(logrus.InfoLevel, "")))
				h.mu.Lock()
				assert.LessOrEqual(t, h.bytes, defaultMaxBytes)
				h.mu.Unlock()
			}
		})

		<-sender.started
		h.mu.Lock()
		held := h.queued + 1
		h.mu.Unlock()
		assert.Equal(t, defaultMaxBytes/mib, held)
		assert.EqualValues(t, lines, uint64(held)+h.Dropped())
	})

	t.Run("a line larger than the limit is dropped and counted", func(t *testing.T) {
		SetLimitsForTest(t, Limits{MaxBytes: 1024})
		sender := &recordingSender{}
		h := newTestHook(t, sender)

		returnsBefore(t, 5*time.Second, func() {
			assert.NoError(t, h.Fire(entryAt(logrus.InfoLevel, strings.Repeat("x", 2048))))
		})
		require.NoError(t, h.Fire(entryAt(logrus.InfoLevel, "small")))
		flushed(t, h)

		assert.EqualValues(t, 1, h.Dropped())
		assert.Equal(t, []string{"small\n", "dropped log lines: 1 lines for test were not sent since the last report\n"},
			sender.sent())
	})
}

func TestAsyncHookFailedSend(t *testing.T) {
	t.Run("counts the line as dropped and sends the next one", func(t *testing.T) {
		sender := &recordingSender{fail: func(line string) error {
			if line == "bad\n" {
				return errors.New("receiver gone")
			}
			return nil
		}}
		h := newTestHook(t, sender)
		h.errOut = &bytes.Buffer{}

		for _, msg := range []string{"bad", "good"} {
			require.NoError(t, h.Fire(entryAt(logrus.InfoLevel, msg)))
		}
		flushed(t, h)

		assert.EqualValues(t, 1, h.Dropped())
		assert.Equal(t, []string{"good\n", "dropped log lines: 1 lines for test were not sent since the last report\n"},
			sender.sent())
	})

	t.Run("writes the error to stderr once per interval", func(t *testing.T) {
		SetLimitsForTest(t, Limits{ReportInterval: time.Hour})
		h := newTestHook(t, &recordingSender{fail: func(string) error { return errors.New("receiver gone") }})
		var stderr bytes.Buffer
		h.errOut = &stderr

		for range 5 {
			require.NoError(t, h.Fire(entryAt(logrus.InfoLevel, "line")))
		}
		flushed(t, h)

		assert.Equal(t, "loghook: sending to test failed: receiver gone\n", stderr.String())
	})

	t.Run("writes the error again after the interval", func(t *testing.T) {
		SetLimitsForTest(t, Limits{ReportInterval: time.Nanosecond})
		var reported atomic.Int32
		h := newTestHook(t,
			&recordingSender{delay: time.Millisecond, fail: func(string) error { return errors.New("receiver gone") }},
			WithErrorHandler(func(error) { reported.Add(1) }))

		for range 3 {
			require.NoError(t, h.Fire(entryAt(logrus.InfoLevel, "line")))
		}
		flushed(t, h)

		assert.EqualValues(t, 3, reported.Load())
	})
}

func TestAsyncHookReportsDrops(t *testing.T) {
	t.Run("calls the drop handler with the total while the sender is stuck", func(t *testing.T) {
		SetLimitsForTest(t, Limits{MaxLines: 10, ReportInterval: time.Hour})
		sender := newBlockedSender()
		t.Cleanup(func() { close(sender.release) })
		totals := make(chan uint64, 16)
		h := newTestHook(t, sender, WithDropHandler(func(total uint64) { totals <- total }))

		require.NoError(t, h.Fire(entryAt(logrus.InfoLevel, "with the sender")))
		<-sender.started
		for range 10 {
			require.NoError(t, h.Fire(entryAt(logrus.InfoLevel, "queued")))
		}
		require.NoError(t, h.Fire(entryAt(logrus.InfoLevel, "dropped")))

		select {
		case total := <-totals:
			assert.EqualValues(t, 1, total)
			assert.Equal(t, h.Dropped(), total)
		case <-time.After(5 * time.Second):
			t.Fatal("the drop handler was not called")
		}

		// more drops inside the interval are not reported again
		for range 100 {
			require.NoError(t, h.Fire(entryAt(logrus.InfoLevel, "dropped")))
		}
		select {
		case total := <-totals:
			t.Fatalf("the drop handler was called again inside the interval, with %d", total)
		case <-time.After(50 * time.Millisecond):
		}
	})

	t.Run("reports again after the interval only when the total grew", func(t *testing.T) {
		SetLimitsForTest(t, Limits{MaxLines: 1, ReportInterval: 20 * time.Millisecond})
		sender := newBlockedSender()
		t.Cleanup(func() { close(sender.release) })
		totals := make(chan uint64, 16)
		h := newTestHook(t, sender, WithDropHandler(func(total uint64) { totals <- total }))

		require.NoError(t, h.Fire(entryAt(logrus.InfoLevel, "with the sender")))
		<-sender.started
		require.NoError(t, h.Fire(entryAt(logrus.InfoLevel, "queued")))
		require.NoError(t, h.Fire(entryAt(logrus.InfoLevel, "dropped")))
		require.EqualValues(t, 1, <-totals)

		select {
		case total := <-totals:
			t.Fatalf("the drop handler was called with %d though nothing more was dropped", total)
		case <-time.After(100 * time.Millisecond):
		}

		require.NoError(t, h.Fire(entryAt(logrus.InfoLevel, "dropped")))
		select {
		case total := <-totals:
			assert.EqualValues(t, 2, total)
		case <-time.After(5 * time.Second):
			t.Fatal("the drop handler was not called after the total grew")
		}
	})
}

// When the receiver takes lines again, it gets one line with the number of lines it missed.
func TestAsyncHookTellsReceiverAboutDrops(t *testing.T) {
	const report = "dropped log lines: 2 lines for test were not sent since the last report\n"

	t.Run("after the next line that is sent", func(t *testing.T) {
		SetLimitsForTest(t, Limits{ReportInterval: time.Hour})
		sender := &recordingSender{fail: func(line string) error {
			if strings.HasPrefix(line, "bad") {
				return errors.New("receiver gone")
			}
			return nil
		}}
		h := newTestHook(t, sender)
		h.errOut = &bytes.Buffer{}

		for _, msg := range []string{"bad-1", "bad-2", "good-1", "good-2"} {
			require.NoError(t, h.Fire(entryAt(logrus.InfoLevel, msg)))
		}
		flushed(t, h)

		assert.Equal(t, []string{"good-1\n", report, "good-2\n"}, sender.sent())
		assert.EqualValues(t, 2, h.Dropped(), "the report changed the total")
	})

	t.Run("keeps the number when the report cannot be written", func(t *testing.T) {
		SetLimitsForTest(t, Limits{ReportInterval: time.Hour})
		failReport := true
		sender := &recordingSender{fail: func(line string) error {
			if failReport && strings.HasPrefix(line, "dropped log lines") {
				failReport = false
				return errors.New("receiver gone")
			}
			if strings.HasPrefix(line, "bad") {
				return errors.New("receiver gone")
			}
			return nil
		}}
		h := newTestHook(t, sender)
		h.errOut = &bytes.Buffer{}

		require.NoError(t, h.Fire(entryAt(logrus.InfoLevel, "bad-1")))
		flushed(t, h)
		// bad-2 fails, good-1 is sent, its report fails, good-2 is sent and the report follows
		for _, msg := range []string{"bad-2", "good-1", "good-2"} {
			require.NoError(t, h.Fire(entryAt(logrus.InfoLevel, msg)))
		}
		flushed(t, h)

		assert.Equal(t, []string{"good-1\n", "good-2\n", report}, sender.sent())
	})

	t.Run("at most once per interval", func(t *testing.T) {
		SetLimitsForTest(t, Limits{ReportInterval: time.Hour})
		sender := &recordingSender{fail: func(line string) error {
			if strings.HasPrefix(line, "bad") {
				return errors.New("receiver gone")
			}
			return nil
		}}
		h := newTestHook(t, sender)
		h.errOut = &bytes.Buffer{}

		for _, msg := range []string{"bad-1", "bad-2", "good-1", "bad-3", "good-2"} {
			require.NoError(t, h.Fire(entryAt(logrus.InfoLevel, msg)))
		}
		flushed(t, h)

		assert.Equal(t, []string{"good-1\n", report, "good-2\n"}, sender.sent())
	})
}

func TestAsyncHookFlush(t *testing.T) {
	t.Run("ends with its context when the sender is stuck", func(t *testing.T) {
		sender := newBlockedSender()
		h := newTestHook(t, sender)
		t.Cleanup(func() { close(sender.release) })
		require.NoError(t, h.Fire(entryAt(logrus.InfoLevel, "stuck")))

		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()

		assert.False(t, h.Flush(ctx))
		assert.Contains(t, Flush(ctx), "test")
	})

	t.Run("leaves the hook open for later lines", func(t *testing.T) {
		sender := &recordingSender{}
		h := newTestHook(t, sender)

		require.NoError(t, h.Fire(entryAt(logrus.InfoLevel, "first")))
		assert.Empty(t, Flush(t.Context()))
		require.NoError(t, h.Fire(entryAt(logrus.InfoLevel, "second")))
		flushed(t, h)

		assert.Equal(t, []string{"first\n", "second\n"}, sender.sent())
	})
}

// Each goroutine logs through its own entry and changes that entry's fields between lines, as request
// handlers do. The race detector fails the test if the hook reads an entry after Fire returned.
func TestAsyncHookConcurrentLogging(t *testing.T) {
	sender := &recordingSender{}
	logger := logrus.New()
	logger.SetOutput(&bytes.Buffer{})
	h := New("test", func(entry *logrus.Entry) ([]byte, error) {
		return entry.Bytes()
	}, sender)
	t.Cleanup(h.Close)
	logger.AddHook(h)

	const goroutines, lines = 8, 200
	var wg sync.WaitGroup
	for g := range goroutines {
		wg.Go(func() {
			fields := logrus.Fields{"goroutine": g}
			entry := logger.WithFields(fields)
			for i := range lines {
				entry.Data["line"] = i
				entry.Info("concurrent")
			}
		})
	}
	wg.Wait()
	flushed(t, h)

	assert.Len(t, sender.sent(), goroutines*lines)
	assert.Zero(t, h.Dropped())
}

func BenchmarkAsyncHookFire(b *testing.B) {
	entry := entryAt(logrus.InfoLevel, strings.Repeat("x", 200))
	formatter := &logrus.JSONFormatter{}
	format := func(e *logrus.Entry) ([]byte, error) { return formatter.Format(e) }

	b.Run("queued", func(b *testing.B) {
		h := New("bench", format, &discardSender{})
		b.Cleanup(h.Close)
		b.ReportAllocs()
		for b.Loop() {
			fire(b, h, entry)
		}
	})

	b.Run("full-queue", func(b *testing.B) {
		sender := newBlockedSender()
		h := New("bench", format, sender)
		b.Cleanup(func() {
			close(sender.release)
			h.Close()
		})
		for h.Dropped() == 0 {
			fire(b, h, entry)
		}
		b.ReportAllocs()
		for b.Loop() {
			fire(b, h, entry)
		}
	})
}

func fire(b *testing.B, h *AsyncHook, entry *logrus.Entry) {
	if err := h.Fire(entry); err != nil {
		b.Fatal(err)
	}
}

type discardSender struct{}

func (discardSender) Send([]byte) error { return nil }
