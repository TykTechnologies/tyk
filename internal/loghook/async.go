// Package loghook sends log entries to a remote receiver without blocking the goroutine that logs.
//
// A hook formats each entry on the logging goroutine and puts the bytes in a bounded queue. One
// goroutine per hook takes lines from the queue and hands them to a Sender. When the queue is full
// the new line is dropped and counted, so a receiver that stops reading costs log lines, not requests.
package loghook

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
)

const (
	defaultMaxBytes       = 16 << 20
	defaultMaxLines       = 10000
	defaultConnectTimeout = 5 * time.Second
	defaultWriteTimeout   = 30 * time.Second
	defaultMinBackoff     = time.Second
	defaultMaxBackoff     = 60 * time.Second
	defaultFatalWait      = time.Second
	defaultReportInterval = 10 * time.Second
)

// Limits bounds what one destination may use. They are fixed in the code; only tests change them.
type Limits struct {
	// MaxBytes and MaxLines limit the queue. A line that does not fit is dropped.
	MaxBytes int
	MaxLines int
	// ConnectTimeout and WriteTimeout limit one connection attempt and one write.
	ConnectTimeout time.Duration
	WriteTimeout   time.Duration
	// MinBackoff and MaxBackoff limit the wait between attempts after repeated failures.
	MinBackoff time.Duration
	MaxBackoff time.Duration
	// FatalWait is how long a Fatal or Panic entry waits to be sent, since the process exits after it.
	FatalWait time.Duration
	// ReportInterval is the shortest time between two reports of the same kind.
	ReportInterval time.Duration
}

var limits atomic.Pointer[Limits]

func currentLimits() Limits {
	if l := limits.Load(); l != nil {
		return *l
	}
	return Limits{
		MaxBytes:       defaultMaxBytes,
		MaxLines:       defaultMaxLines,
		ConnectTimeout: defaultConnectTimeout,
		WriteTimeout:   defaultWriteTimeout,
		MinBackoff:     defaultMinBackoff,
		MaxBackoff:     defaultMaxBackoff,
		FatalWait:      defaultFatalWait,
		ReportInterval: defaultReportInterval,
	}
}

// SetLimitsForTest replaces the limits of hooks and senders built until the test ends.
// Zero fields keep their default.
func SetLimitsForTest(t testing.TB, override Limits) {
	t.Helper()
	l := currentLimits()
	setIfPositive(&l.MaxBytes, override.MaxBytes)
	setIfPositive(&l.MaxLines, override.MaxLines)
	setIfPositive(&l.ConnectTimeout, override.ConnectTimeout)
	setIfPositive(&l.WriteTimeout, override.WriteTimeout)
	setIfPositive(&l.MinBackoff, override.MinBackoff)
	setIfPositive(&l.MaxBackoff, override.MaxBackoff)
	setIfPositive(&l.FatalWait, override.FatalWait)
	setIfPositive(&l.ReportInterval, override.ReportInterval)
	previous := limits.Swap(&l)
	t.Cleanup(func() { limits.Store(previous) })
}

func setIfPositive[T int | time.Duration](dst *T, v T) {
	if v > 0 {
		*dst = v
	}
}

// Sender delivers one line to the receiver. Send may block, but only for a bounded time.
// A sender that also implements io.Closer is closed with its hook.
type Sender interface {
	Send(line []byte) error
}

// FormatFunc turns an entry into the bytes sent to the receiver. It runs on the logging goroutine.
type FormatFunc func(entry *logrus.Entry) ([]byte, error)

// Option changes how a hook reports.
type Option func(*AsyncHook)

// WithErrorHandler replaces the default report of a failed send, which is a line on stderr.
// It is called from the sending goroutine, at most once per report interval.
func WithErrorHandler(fn func(err error)) Option {
	return func(h *AsyncHook) { h.onError = fn }
}

// WithDropHandler sets what is called with the total of dropped lines after it grew. It is called
// from its own goroutine, because the sending one may be stuck, at most once per report interval.
func WithDropHandler(fn func(total uint64)) Option {
	return func(h *AsyncHook) { h.onDrop = fn }
}

type skipKey struct{}

// LocalOnly returns a context for entries that no hook of this package sends. The Gateway logs its
// reports about these outputs with it: sent to a receiver that is down, a report would fail, count
// as dropped and cause the next report, also when it is the report of another output.
func LocalOnly(ctx context.Context) context.Context {
	return context.WithValue(ctx, skipKey{}, true)
}

// AsyncHook is a logrus hook that never waits for the receiver.
type AsyncHook struct {
	name    string
	format  FormatFunc
	sender  Sender
	lim     Limits
	onError func(err error)
	onDrop  func(total uint64)
	errOut  io.Writer

	mu sync.Mutex
	// ring holds the queued lines; head is the oldest and queued is how many there are.
	ring   [][]byte
	head   int
	queued int
	// bytes counts the queued lines and the one being sent.
	bytes int
	// pushed and done number the lines put in the queue and those sent or given up on.
	pushed, done uint64
	waiters      int
	doneCh       chan struct{}

	wake     chan struct{}
	stop     chan struct{}
	stopOnce sync.Once

	dropped atomic.Uint64
	// unreported counts the dropped lines the receiver was not told about yet.
	unreported atomic.Uint64
	dropWake   chan struct{}

	// only the sending goroutine uses these
	lastErrorAt      time.Time
	lastDropReportAt time.Time
}

var (
	registryMu sync.Mutex
	registry   = map[*AsyncHook]struct{}{}
)

// New builds a hook that sends to sender and starts its sending goroutine.
// name is the destination's name in reports, such as "syslog".
func New(name string, format FormatFunc, sender Sender, opts ...Option) *AsyncHook {
	lim := currentLimits()
	h := &AsyncHook{
		name:     name,
		format:   format,
		sender:   sender,
		lim:      lim,
		errOut:   os.Stderr,
		ring:     make([][]byte, lim.MaxLines),
		doneCh:   make(chan struct{}),
		wake:     make(chan struct{}, 1),
		stop:     make(chan struct{}),
		dropWake: make(chan struct{}, 1),
	}
	for _, opt := range opts {
		opt(h)
	}

	registryMu.Lock()
	registry[h] = struct{}{}
	registryMu.Unlock()

	go h.run()
	if h.onDrop != nil {
		go h.reportDrops()
	}
	return h
}

// Dropped returns how many lines were lost so far: those that did not fit in the queue and those
// whose send failed.
func (h *AsyncHook) Dropped() uint64 { return h.dropped.Load() }

// Levels implements logrus.Hook.
func (h *AsyncHook) Levels() []logrus.Level { return logrus.AllLevels }

// Fire implements logrus.Hook. It formats the entry and queues it, and drops it when the queue is full.
// Only a Fatal or Panic entry waits, for at most the fatal wait.
func (h *AsyncHook) Fire(entry *logrus.Entry) error {
	if entry.Context != nil && entry.Context.Value(skipKey{}) != nil {
		return nil
	}

	// a queue full of lines is checked first, so a stalled receiver does not cost the formatting
	if h.fullOfLines() {
		h.drop()
		return nil
	}

	line, err := h.format(entry)
	if err != nil {
		return err
	}

	seq, ok := h.push(line)
	if !ok {
		h.drop()
		return nil
	}

	if entry.Level <= logrus.FatalLevel {
		ctx, cancel := context.WithTimeout(context.Background(), h.lim.FatalWait)
		defer cancel()
		h.waitDone(ctx, seq)
	}
	return nil
}

func (h *AsyncHook) drop() {
	h.dropped.Add(1)
	h.unreported.Add(1)
	select {
	case h.dropWake <- struct{}{}:
	default:
	}
}

// reportDrops calls the drop handler when lines were dropped, then waits the report interval.
func (h *AsyncHook) reportDrops() {
	var reported uint64
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-h.dropWake:
		case <-h.stop:
			return
		}

		if total := h.dropped.Load(); total > reported {
			reported = total
			h.onDrop(total)
		}

		timer.Reset(h.lim.ReportInterval)
		select {
		case <-timer.C:
		case <-h.stop:
			return
		}
	}
}

// tellReceiver sends the receiver one line with the number of lines dropped since the last such
// line. It runs after a send that worked. The line does not go through the queue, so it cannot be
// dropped itself, and the number is kept when the write fails.
func (h *AsyncHook) tellReceiver() {
	dropped := h.unreported.Load()
	if dropped == 0 {
		return
	}
	if !h.lastDropReportAt.IsZero() && time.Since(h.lastDropReportAt) < h.lim.ReportInterval {
		return
	}

	line, err := h.format(&logrus.Entry{
		Level:   logrus.WarnLevel,
		Time:    time.Now(),
		Message: fmt.Sprintf("dropped log lines: %d lines for %s were not sent since the last report", dropped, h.name),
		Data:    logrus.Fields{"prefix": "main", "destination": h.name, "dropped": dropped},
	})
	if err != nil || h.sender.Send(line) != nil {
		return
	}
	// subtracts what was reported and keeps the drops counted during the send
	h.unreported.Add(^(dropped - 1))
	h.lastDropReportAt = time.Now()
}

func (h *AsyncHook) fullOfLines() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.queued >= len(h.ring)
}

func (h *AsyncHook) push(line []byte) (uint64, bool) {
	h.mu.Lock()
	// the capacity is what the queue keeps alive, and a formatter's buffer can be larger than the line
	if h.queued >= len(h.ring) || h.bytes+cap(line) > h.lim.MaxBytes {
		h.mu.Unlock()
		return 0, false
	}
	h.ring[(h.head+h.queued)%len(h.ring)] = line
	h.queued++
	h.bytes += cap(line)
	h.pushed++
	seq := h.pushed
	h.mu.Unlock()

	select {
	case h.wake <- struct{}{}:
	default:
	}
	return seq, true
}

// pop waits for the next line. It returns false when the hook is closed.
func (h *AsyncHook) pop() ([]byte, bool) {
	for {
		if h.closed() {
			return nil, false
		}

		h.mu.Lock()
		if h.queued > 0 {
			line := h.ring[h.head]
			h.ring[h.head] = nil
			h.head = (h.head + 1) % len(h.ring)
			h.queued--
			h.mu.Unlock()
			return line, true
		}
		h.mu.Unlock()

		select {
		case <-h.wake:
		case <-h.stop:
			return nil, false
		}
	}
}

func (h *AsyncHook) run() {
	for {
		line, ok := h.pop()
		if !ok {
			return
		}
		err := h.sender.Send(line)
		switch {
		case err == nil:
			h.tellReceiver()
		case errors.Is(err, ErrClosed) || h.closed():
			// an error of a closed hook is not a fault of the receiver
			h.dropped.Add(1)
		default:
			h.drop()
			h.reportError(err)
		}
		h.finish(cap(line))
	}
}

func (h *AsyncHook) closed() bool {
	select {
	case <-h.stop:
		return true
	default:
		return false
	}
}

func (h *AsyncHook) finish(size int) {
	h.mu.Lock()
	h.bytes -= size
	h.done++
	if h.waiters > 0 {
		close(h.doneCh)
		h.doneCh = make(chan struct{})
	}
	h.mu.Unlock()
}

// reportError runs on the sending goroutine only.
func (h *AsyncHook) reportError(err error) {
	if !h.lastErrorAt.IsZero() && time.Since(h.lastErrorAt) < h.lim.ReportInterval {
		return
	}
	h.lastErrorAt = time.Now()
	if h.onError != nil {
		h.onError(err)
		return
	}
	fmt.Fprintf(h.errOut, "loghook: sending to %s failed: %v\n", h.name, err)
}

// waitDone waits until line number seq was sent or given up on. It reports false when ctx ends first.
func (h *AsyncHook) waitDone(ctx context.Context, seq uint64) bool {
	for {
		h.mu.Lock()
		if h.done >= seq {
			h.mu.Unlock()
			return true
		}
		h.waiters++
		ch := h.doneCh
		h.mu.Unlock()

		select {
		case <-ch:
		case <-ctx.Done():
		case <-h.stop:
		}

		h.mu.Lock()
		h.waiters--
		finished := h.done >= seq
		h.mu.Unlock()
		// a line that finished as the wait ended still counts as sent
		if finished {
			return true
		}

		if h.closed() || ctx.Err() != nil {
			return false
		}
	}
}

// Flush waits until every line queued so far was sent or given up on. It reports false when ctx
// ends first. Lines can still be logged during and after it.
func (h *AsyncHook) Flush(ctx context.Context) bool {
	h.mu.Lock()
	seq := h.pushed
	h.mu.Unlock()
	return h.waitDone(ctx, seq)
}

// Close stops the sending goroutine. Queued lines are not sent. Later entries are queued or dropped
// as before, so a logger that still holds the hook never blocks on it.
func (h *AsyncHook) Close() {
	h.stopOnce.Do(func() {
		registryMu.Lock()
		delete(registry, h)
		registryMu.Unlock()

		close(h.stop)
		if closer, ok := h.sender.(io.Closer); ok {
			_ = closer.Close()
		}
	})
}

func openHooks() []*AsyncHook {
	registryMu.Lock()
	defer registryMu.Unlock()
	return slices.Collect(maps.Keys(registry))
}

// CloseAll closes every open hook. Tests use it to stop the hooks a Gateway built.
func CloseAll() {
	for _, h := range openHooks() {
		h.Close()
	}
}

// Flush flushes every open hook and returns the names of those that did not finish before ctx ended.
func Flush(ctx context.Context) []string {
	var (
		wg         sync.WaitGroup
		mu         sync.Mutex
		unfinished []string
	)
	for _, h := range openHooks() {
		wg.Go(func() {
			if !h.Flush(ctx) {
				mu.Lock()
				unfinished = append(unfinished, h.name)
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	return unfinished
}
