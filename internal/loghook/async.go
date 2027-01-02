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
	"os"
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

// AsyncHook is a logrus hook that never waits for the receiver.
type AsyncHook struct {
	name    string
	format  FormatFunc
	sender  Sender
	lim     Limits
	onError func(err error)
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

	dropped     atomic.Uint64
	lastErrorAt time.Time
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
		name:   name,
		format: format,
		sender: sender,
		lim:    lim,
		errOut: os.Stderr,
		ring:   make([][]byte, lim.MaxLines),
		doneCh: make(chan struct{}),
		wake:   make(chan struct{}, 1),
		stop:   make(chan struct{}),
	}
	for _, opt := range opts {
		opt(h)
	}

	registryMu.Lock()
	registry[h] = struct{}{}
	registryMu.Unlock()

	go h.run()
	return h
}

// Name returns the destination's name.
func (h *AsyncHook) Name() string { return h.name }

// Dropped returns how many lines were lost so far: those that did not fit in the queue and those
// whose send failed.
func (h *AsyncHook) Dropped() uint64 { return h.dropped.Load() }

// Levels implements logrus.Hook.
func (h *AsyncHook) Levels() []logrus.Level { return logrus.AllLevels }

// Fire implements logrus.Hook. It formats the entry and queues it, and drops it when the queue is full.
// Only a Fatal or Panic entry waits, for at most the fatal wait.
func (h *AsyncHook) Fire(entry *logrus.Entry) error {
	// a queue full of lines is checked first, so a stalled receiver does not cost the formatting
	if h.fullOfLines() {
		h.dropped.Add(1)
		return nil
	}

	line, err := h.format(entry)
	if err != nil {
		return err
	}

	seq, ok := h.push(line)
	if !ok {
		h.dropped.Add(1)
		return nil
	}

	if entry.Level <= logrus.FatalLevel {
		ctx, cancel := context.WithTimeout(context.Background(), h.lim.FatalWait)
		defer cancel()
		h.waitDone(ctx, seq)
	}
	return nil
}

func (h *AsyncHook) fullOfLines() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.queued >= len(h.ring)
}

func (h *AsyncHook) push(line []byte) (uint64, bool) {
	h.mu.Lock()
	if h.queued >= len(h.ring) || h.bytes+len(line) > h.lim.MaxBytes {
		h.mu.Unlock()
		return 0, false
	}
	h.ring[(h.head+h.queued)%len(h.ring)] = line
	h.queued++
	h.bytes += len(line)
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
		select {
		case <-h.stop:
			return nil, false
		default:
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
		if err != nil {
			h.dropped.Add(1)
			// a closed sender is not a fault of the receiver
			if !errors.Is(err, ErrClosed) {
				h.reportError(err)
			}
		}
		h.finish(len(line))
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
		h.mu.Unlock()

		select {
		case <-h.stop:
			return false
		default:
		}
		if ctx.Err() != nil {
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

// CloseAll closes every open hook. Tests use it to stop the hooks a Gateway built.
func CloseAll() {
	registryMu.Lock()
	hooks := make([]*AsyncHook, 0, len(registry))
	for h := range registry {
		hooks = append(hooks, h)
	}
	registryMu.Unlock()

	for _, h := range hooks {
		h.Close()
	}
}

// Flush flushes every open hook and returns the names of those that did not finish before ctx ended.
func Flush(ctx context.Context) []string {
	registryMu.Lock()
	hooks := make([]*AsyncHook, 0, len(registry))
	for h := range registry {
		hooks = append(hooks, h)
	}
	registryMu.Unlock()

	var (
		wg         sync.WaitGroup
		mu         sync.Mutex
		unfinished []string
	)
	for _, h := range hooks {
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
