package log

import (
	"io"
	"time"

	"github.com/sirupsen/logrus"
)

const (
	// DefaultReducerResetAfter is the quiet period after which a message starts counting from 1 again.
	DefaultReducerResetAfter = 5 * time.Minute

	reducerFieldOccurrences = "occurrences"
	reducerFieldSince       = "since"
	reducerStepCap          = 10000
	reducerMaxEntries       = 1000
)

var (
	_ logrus.FieldLogger = (*Reducer)(nil)
	_ logrus.Formatter   = (*reducingFormatter)(nil)
)

type (
	// Reducer is a logrus.FieldLogger that forwards each (level, message) only at its 1st, 10th, 100th, 1000th,
	// 10000th and every further 10000th occurrence. Messages should be constant; put dynamic values into fields.
	// Fatal and Panic are never reduced.
	// The wrapped logger (hooks, formatter, writer) must not log back into the same Reducer: forwarding holds its
	// internal mutex, so that would deadlock. Caller info, if reported, points at the Reducer.
	Reducer struct {
		logger     logrus.FieldLogger
		loggerFunc func() logrus.FieldLogger
		internal   *logrus.Logger
		resetAfter time.Duration
		now        func() time.Time

		entries   map[reducerKey]*reducerEntry
		lastSweep time.Time
	}

	// ReducerOption configures a Reducer.
	ReducerOption func(*Reducer)

	reducerKey struct {
		level logrus.Level
		msg   string
	}

	reducerEntry struct {
		count     uint64
		firstSeen time.Time
		lastSeen  time.Time
	}

	reducingFormatter struct {
		reducer *Reducer
	}
)

// NewReducer returns a Reducer that forwards to l.
func NewReducer(l logrus.FieldLogger, opts ...ReducerOption) *Reducer {
	return newReducer(l, nil, opts)
}

// NewReducerFunc returns a Reducer that forwards to the logger get returns when an entry is forwarded.
func NewReducerFunc(get func() logrus.FieldLogger, opts ...ReducerOption) *Reducer {
	return newReducer(nil, get, opts)
}

func newReducer(l logrus.FieldLogger, get func() logrus.FieldLogger, opts []ReducerOption) *Reducer {
	r := &Reducer{
		logger:     l,
		loggerFunc: get,
		resetAfter: DefaultReducerResetAfter,
		now:        time.Now,
		entries:    make(map[reducerKey]*reducerEntry),
	}

	r.internal = &logrus.Logger{
		Out:       io.Discard,
		Formatter: &reducingFormatter{reducer: r},
		Hooks:     make(logrus.LevelHooks),
		Level:     logrus.TraceLevel,
		ExitFunc:  func(int) {},
	}

	for _, opt := range opts {
		opt(r)
	}

	return r
}

// WithResetAfter sets the quiet period after which a message is counted from 1 again; d <= 0 keeps the default.
func WithResetAfter(d time.Duration) ReducerOption {
	return func(r *Reducer) {
		if d > 0 {
			r.resetAfter = d
		}
	}
}

func (r *Reducer) WithField(key string, value any) *logrus.Entry {
	return r.internal.WithField(key, value)
}

func (r *Reducer) WithFields(fields logrus.Fields) *logrus.Entry {
	return r.internal.WithFields(fields)
}

func (r *Reducer) WithError(err error) *logrus.Entry {
	return r.internal.WithError(err)
}

func (r *Reducer) Debugf(format string, args ...any)   { r.internal.Debugf(format, args...) }
func (r *Reducer) Infof(format string, args ...any)    { r.internal.Infof(format, args...) }
func (r *Reducer) Printf(format string, args ...any)   { r.internal.Printf(format, args...) }
func (r *Reducer) Warnf(format string, args ...any)    { r.internal.Warnf(format, args...) }
func (r *Reducer) Warningf(format string, args ...any) { r.internal.Warningf(format, args...) }
func (r *Reducer) Errorf(format string, args ...any)   { r.internal.Errorf(format, args...) }
func (r *Reducer) Fatalf(format string, args ...any)   { r.internal.Fatalf(format, args...) }
func (r *Reducer) Panicf(format string, args ...any)   { r.internal.Panicf(format, args...) }

func (r *Reducer) Debug(args ...any)   { r.internal.Debug(args...) }
func (r *Reducer) Info(args ...any)    { r.internal.Info(args...) }
func (r *Reducer) Print(args ...any)   { r.internal.Print(args...) }
func (r *Reducer) Warn(args ...any)    { r.internal.Warn(args...) }
func (r *Reducer) Warning(args ...any) { r.internal.Warning(args...) }
func (r *Reducer) Error(args ...any)   { r.internal.Error(args...) }
func (r *Reducer) Fatal(args ...any)   { r.internal.Fatal(args...) }
func (r *Reducer) Panic(args ...any)   { r.internal.Panic(args...) }

func (r *Reducer) Debugln(args ...any)   { r.internal.Debugln(args...) }
func (r *Reducer) Infoln(args ...any)    { r.internal.Infoln(args...) }
func (r *Reducer) Println(args ...any)   { r.internal.Println(args...) }
func (r *Reducer) Warnln(args ...any)    { r.internal.Warnln(args...) }
func (r *Reducer) Warningln(args ...any) { r.internal.Warningln(args...) }
func (r *Reducer) Errorln(args ...any)   { r.internal.Errorln(args...) }
func (r *Reducer) Fatalln(args ...any)   { r.internal.Fatalln(args...) }
func (r *Reducer) Panicln(args ...any)   { r.internal.Panicln(args...) }

// Format forwards the entry to the wrapped logger when it is due and writes nothing itself.
// logrus calls it under the internal logger's mutex, so forwarded lines keep their order.
func (f *reducingFormatter) Format(entry *logrus.Entry) ([]byte, error) {
	r := f.reducer

	switch entry.Level {
	case logrus.PanicLevel:
		r.forward(entry, entry.Data).Log(logrus.PanicLevel, entry.Message)
		return nil, nil
	case logrus.FatalLevel:
		r.forward(entry, entry.Data).Fatal(entry.Message)
		return nil, nil
	}

	s, ok := r.record(reducerKey{level: entry.Level, msg: entry.Message})
	if !ok {
		return nil, nil
	}

	data := make(logrus.Fields, len(entry.Data)+2)
	for k, v := range entry.Data {
		data[k] = v
	}
	data[reducerFieldOccurrences] = s.count
	data[reducerFieldSince] = s.firstSeen

	r.forward(entry, data).Log(entry.Level, entry.Message)

	return nil, nil
}

func (r *Reducer) forward(entry *logrus.Entry, data logrus.Fields) *logrus.Entry {
	l := r.logger
	if r.loggerFunc != nil {
		l = r.loggerFunc()
	}

	return l.WithFields(data).WithTime(entry.Time).WithContext(entry.Context)
}

// record must be called only from Format, which logrus runs under the internal logger's mutex.
func (r *Reducer) record(key reducerKey) (reducerEntry, bool) {
	now := r.now()
	r.sweep(now)

	e, found := r.entries[key]
	if !found && len(r.entries) >= reducerMaxEntries {
		clear(r.entries)
	}
	if !found || now.Sub(e.lastSeen) > r.resetAfter {
		e = &reducerEntry{firstSeen: now.Round(0)}
		r.entries[key] = e
	}

	e.count++
	e.lastSeen = now

	return *e, isReducerStep(e.count)
}

func (r *Reducer) sweep(now time.Time) {
	if now.Sub(r.lastSweep) <= r.resetAfter {
		return
	}

	for k, e := range r.entries {
		if now.Sub(e.lastSeen) > r.resetAfter {
			delete(r.entries, k)
		}
	}

	r.lastSweep = now
}

func isReducerStep(n uint64) bool {
	if n >= reducerStepCap {
		return n%reducerStepCap == 0
	}

	for p := uint64(1); p < reducerStepCap; p *= 10 {
		if n == p {
			return true
		}
	}

	return false
}
