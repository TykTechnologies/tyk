package log

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/gorpc"
)

var (
	_ gorpc.LoggerFunc = (*Reducer)(nil).Debugf
	_ gorpc.LoggerFunc = (*Reducer)(nil).Errorf

	_ logrus.FieldLogger = (*logrus.Logger)(nil)
	_ logrus.FieldLogger = (*logrus.Entry)(nil)
)

type reducerCtxKey struct{}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func newTraceNullLogger() (*logrus.Logger, *logrustest.Hook) {
	l, hook := logrustest.NewNullLogger()
	l.SetLevel(logrus.TraceLevel)
	return l, hook
}

func newTestReducer(t *testing.T, resetAfter time.Duration) (*Reducer, *logrustest.Hook, *fakeClock) {
	t.Helper()
	l, hook := newTraceNullLogger()
	clock := &fakeClock{now: time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)}
	r := NewReducer(l, WithResetAfter(resetAfter))
	r.now = clock.Now
	return r, hook, clock
}

func filterEntries(hook *logrustest.Hook, keep func(*logrus.Entry) bool) []*logrus.Entry {
	var out []*logrus.Entry
	for _, e := range hook.AllEntries() {
		if keep(e) {
			out = append(out, e)
		}
	}
	return out
}

func occurrences(hook *logrustest.Hook) []uint64 {
	var out []uint64
	for _, e := range hook.AllEntries() {
		out = append(out, e.Data[reducerFieldOccurrences].(uint64))
	}
	return out
}

func repeat(n int, fn func()) {
	for i := 0; i < n; i++ {
		fn()
	}
}

func TestReducer(t *testing.T) {
	t.Run("NewReducer", func(t *testing.T) {
		t.Run("uses DefaultReducerResetAfter unless WithResetAfter gives a positive duration", func(t *testing.T) {
			l, _ := newTraceNullLogger()
			assert.Equal(t, DefaultReducerResetAfter, NewReducer(l).resetAfter)
			assert.Equal(t, DefaultReducerResetAfter, NewReducer(l, WithResetAfter(0)).resetAfter)
			assert.Equal(t, DefaultReducerResetAfter, NewReducer(l, WithResetAfter(-time.Second)).resetAfter)
			assert.Equal(t, time.Second, NewReducer(l, WithResetAfter(time.Second)).resetAfter)
		})
	})

	t.Run("NewReducerFunc", func(t *testing.T) {
		t.Run("forwards to the logger returned when the entry is forwarded", func(t *testing.T) {
			first, firstHook := newTraceNullLogger()
			second, secondHook := newTraceNullLogger()
			current := first
			r := NewReducerFunc(func() logrus.FieldLogger { return current })

			r.Error("first")
			current = second
			r.Error("second")

			assert.Len(t, firstHook.AllEntries(), 1)
			require.Len(t, secondHook.AllEntries(), 1)
			assert.Equal(t, "second", secondHook.AllEntries()[0].Message)
		})
	})

	t.Run("steps", func(t *testing.T) {
		t.Run("emits a repeated message only at 1, 10, 100, 1000, 10000 and every further 10000", func(t *testing.T) {
			r, hook, _ := newTestReducer(t, time.Minute)

			repeat(30000, func() { r.Error("boom") })

			assert.Equal(t, []uint64{1, 10, 100, 1000, 10000, 20000, 30000}, occurrences(hook))
		})

		t.Run("are a power of ten below 10000 and a multiple of 10000 from there", func(t *testing.T) {
			steps := map[uint64]bool{
				0: false, 1: true, 2: false, 9: false, 10: true, 11: false, 99: false, 100: true,
				999: false, 1000: true, 9999: false, 10000: true, 10001: false, 19999: false,
				20000: true, 100000: true, 100001: false,
			}
			for n, want := range steps {
				assert.Equal(t, want, isReducerStep(n), "n=%d", n)
			}
		})

		t.Run("emitted lines carry since as the time of the first occurrence", func(t *testing.T) {
			r, hook, clock := newTestReducer(t, time.Minute)
			start := clock.Now()

			repeat(10, func() {
				r.Warn("k")
				clock.Advance(time.Second)
			})

			entries := hook.AllEntries()
			require.Len(t, entries, 2)
			assert.Equal(t, start, entries[0].Data[reducerFieldSince])
			assert.Equal(t, start, entries[1].Data[reducerFieldSince])
		})

		t.Run("since carries no monotonic clock reading", func(t *testing.T) {
			var buf bytes.Buffer
			l := logrus.New()
			l.SetOutput(&buf)
			l.SetFormatter(&logrus.TextFormatter{DisableColors: true})

			NewReducer(l).Info("msg")

			out := buf.String()
			assert.Contains(t, out, reducerFieldSince+"=")
			assert.False(t, strings.Contains(out, "m=+"), "since carries the monotonic clock reading: %s", out)
		})
	})

	t.Run("keys", func(t *testing.T) {
		t.Run("different messages are counted independently", func(t *testing.T) {
			r, hook, _ := newTestReducer(t, time.Minute)

			repeat(50, func() { r.Error("a") })
			repeat(5, func() { r.Error("b") })
			repeat(50, func() { r.Error("a") })
			repeat(5, func() { r.Error("b") })

			assert.Equal(t, []uint64{1, 10, 1, 100, 10}, occurrences(hook))
		})

		t.Run("the same message at two levels is two keys", func(t *testing.T) {
			r, hook, _ := newTestReducer(t, time.Minute)

			repeat(5, func() { r.Debug("msg") })
			repeat(10, func() { r.Error("msg") })

			errorLines := filterEntries(hook, func(e *logrus.Entry) bool { return e.Level == logrus.ErrorLevel })
			require.Len(t, errorLines, 2)
			assert.Equal(t, uint64(10), errorLines[1].Data[reducerFieldOccurrences])
		})

		t.Run("the key is the formatted message, so different args are different keys", func(t *testing.T) {
			r, hook, _ := newTestReducer(t, time.Minute)

			repeat(10, func() { r.Errorf("%s", "connection refused") })
			r.Errorf("%s", "i/o timeout")

			entries := hook.AllEntries()
			require.Len(t, entries, 3)
			assert.Equal(t, "connection refused", entries[0].Message)
			assert.Equal(t, uint64(1), entries[0].Data[reducerFieldOccurrences])
			assert.Equal(t, "connection refused", entries[1].Message)
			assert.Equal(t, uint64(10), entries[1].Data[reducerFieldOccurrences])
			assert.Equal(t, "i/o timeout", entries[2].Message)
			assert.Equal(t, uint64(1), entries[2].Data[reducerFieldOccurrences])
		})

		t.Run("fields are not part of the key", func(t *testing.T) {
			r, hook, _ := newTestReducer(t, time.Minute)

			for i := 0; i < 10; i++ {
				r.WithField("attempt", i).Warn("dial failed")
			}

			assert.Equal(t, []uint64{1, 10}, occurrences(hook))
		})
	})

	t.Run("reset and eviction", func(t *testing.T) {
		t.Run("counts again from 1 after a quiet period longer than resetAfter", func(t *testing.T) {
			r, hook, clock := newTestReducer(t, time.Minute)

			repeat(15, func() { r.Error("k") })
			clock.Advance(time.Minute + time.Nanosecond)
			r.Error("k")

			assert.Equal(t, []uint64{1, 10, 1}, occurrences(hook))
		})

		t.Run("keeps counting after a quiet period of exactly resetAfter", func(t *testing.T) {
			r, hook, clock := newTestReducer(t, time.Minute)

			repeat(9, func() { r.Error("k") })
			clock.Advance(time.Minute)
			r.Error("k")

			assert.Equal(t, []uint64{1, 10}, occurrences(hook))
		})

		t.Run("does not reset while traffic continues", func(t *testing.T) {
			r, hook, clock := newTestReducer(t, time.Minute)

			repeat(100, func() {
				clock.Advance(50 * time.Second)
				r.Warn("k")
			})

			assert.Equal(t, []uint64{1, 10, 100}, occurrences(hook))
		})

		t.Run("evicts keys quiet for longer than resetAfter", func(t *testing.T) {
			r, _, clock := newTestReducer(t, time.Minute)

			r.Error("stale-1")
			r.Error("stale-2")
			clock.Advance(30 * time.Second)
			r.Error("fresh")
			require.Len(t, r.entries, 3)

			clock.Advance(31 * time.Second)
			r.Error("other")

			assert.Len(t, r.entries, 2)
			assert.Contains(t, r.entries, reducerKey{logrus.ErrorLevel, "fresh"})
			assert.Contains(t, r.entries, reducerKey{logrus.ErrorLevel, "other"})
		})

		t.Run("a sweep keeps a key quiet for exactly resetAfter", func(t *testing.T) {
			r, hook, clock := newTestReducer(t, time.Minute)

			r.Error("first")
			require.Equal(t, clock.Now(), r.lastSweep)
			clock.Advance(time.Second)
			repeat(9, func() { r.Error("kept") })

			clock.Advance(time.Minute)
			r.Error("trigger-sweep")
			require.Equal(t, clock.Now(), r.lastSweep, "the sweep has to run")
			require.Contains(t, r.entries, reducerKey{logrus.ErrorLevel, "kept"})

			r.Error("kept")
			kept := filterEntries(hook, func(e *logrus.Entry) bool { return e.Message == "kept" })
			require.Len(t, kept, 2)
			assert.Equal(t, uint64(10), kept[1].Data[reducerFieldOccurrences])
		})

		t.Run("the number of keys is capped", func(t *testing.T) {
			r, hook, _ := newTestReducer(t, time.Hour)

			for i := 0; i < reducerMaxEntries; i++ {
				r.Error(fmt.Sprintf("distinct-%d", i))
			}
			require.Len(t, r.entries, reducerMaxEntries)

			r.Error("one-more")

			assert.Len(t, r.entries, 1)
			assert.Len(t, hook.AllEntries(), reducerMaxEntries+1, "no message is dropped")
		})

		t.Run("an evicted key is emitted again from 1", func(t *testing.T) {
			r, hook, clock := newTestReducer(t, time.Minute)

			repeat(5, func() { r.Error("k") })
			clock.Advance(time.Minute + time.Second)
			r.Error("trigger-sweep")
			require.NotContains(t, r.entries, reducerKey{logrus.ErrorLevel, "k"})

			r.Error("k")

			k := filterEntries(hook, func(e *logrus.Entry) bool { return e.Message == "k" })
			require.Len(t, k, 2)
			assert.Equal(t, uint64(1), k[1].Data[reducerFieldOccurrences])
		})
	})

	t.Run("levels", func(t *testing.T) {
		t.Run("every non-fatal method is reduced and forwarded at its level", func(t *testing.T) {
			calls := []struct {
				name  string
				level logrus.Level
				log   func(r *Reducer)
			}{
				{"Debug", logrus.DebugLevel, func(r *Reducer) { r.Debug("m") }},
				{"Debugf", logrus.DebugLevel, func(r *Reducer) { r.Debugf("m") }},
				{"Debugln", logrus.DebugLevel, func(r *Reducer) { r.Debugln("m") }},
				{"Info", logrus.InfoLevel, func(r *Reducer) { r.Info("m") }},
				{"Infof", logrus.InfoLevel, func(r *Reducer) { r.Infof("m") }},
				{"Infoln", logrus.InfoLevel, func(r *Reducer) { r.Infoln("m") }},
				{"Print", logrus.InfoLevel, func(r *Reducer) { r.Print("m") }},
				{"Printf", logrus.InfoLevel, func(r *Reducer) { r.Printf("m") }},
				{"Println", logrus.InfoLevel, func(r *Reducer) { r.Println("m") }},
				{"Warn", logrus.WarnLevel, func(r *Reducer) { r.Warn("m") }},
				{"Warnf", logrus.WarnLevel, func(r *Reducer) { r.Warnf("m") }},
				{"Warnln", logrus.WarnLevel, func(r *Reducer) { r.Warnln("m") }},
				{"Warning", logrus.WarnLevel, func(r *Reducer) { r.Warning("m") }},
				{"Warningf", logrus.WarnLevel, func(r *Reducer) { r.Warningf("m") }},
				{"Warningln", logrus.WarnLevel, func(r *Reducer) { r.Warningln("m") }},
				{"Error", logrus.ErrorLevel, func(r *Reducer) { r.Error("m") }},
				{"Errorf", logrus.ErrorLevel, func(r *Reducer) { r.Errorf("m") }},
				{"Errorln", logrus.ErrorLevel, func(r *Reducer) { r.Errorln("m") }},
			}

			for _, c := range calls {
				t.Run(c.name, func(t *testing.T) {
					r, hook, _ := newTestReducer(t, time.Minute)

					repeat(20, func() { c.log(r) })

					assert.Equal(t, []uint64{1, 10}, occurrences(hook))
					for _, e := range hook.AllEntries() {
						assert.Equal(t, c.level, e.Level)
						assert.Equal(t, "m", e.Message)
					}
				})
			}
		})

		t.Run("the wrapped logger's level still filters forwarded lines", func(t *testing.T) {
			r, hook, _ := newTestReducer(t, time.Minute)
			r.logger.(*logrus.Logger).SetLevel(logrus.InfoLevel)

			r.Debug("msg")

			assert.Empty(t, hook.AllEntries())
		})

		t.Run("keeps counting lines the wrapped logger's level hides", func(t *testing.T) {
			r, hook, _ := newTestReducer(t, time.Minute)
			wrapped := r.logger.(*logrus.Logger)
			wrapped.SetLevel(logrus.InfoLevel)

			repeat(99, func() { r.Debug("msg") })
			require.Empty(t, hook.AllEntries())

			wrapped.SetLevel(logrus.DebugLevel)
			r.Debug("msg")

			assert.Equal(t, []uint64{100}, occurrences(hook))
		})

		t.Run("Fatal", func(t *testing.T) {
			t.Run("is forwarded with the caller's time and context", func(t *testing.T) {
				l, hook := logrustest.NewNullLogger()
				l.ExitFunc = func(int) {}
				r := NewReducer(l)
				at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
				ctx := context.WithValue(context.Background(), reducerCtxKey{}, "v")

				fatalFn := func() { r.WithField("k", "v").WithTime(at).WithContext(ctx).Fatal("fatal") }
				fatalFn()

				require.NotNil(t, hook.LastEntry())
				assert.Equal(t, at, hook.LastEntry().Time)
				assert.Equal(t, ctx, hook.LastEntry().Context)
			})

			t.Run("is never reduced and exits through the wrapped logger every time", func(t *testing.T) {
				l, hook := logrustest.NewNullLogger()
				var exits []int
				l.ExitFunc = func(code int) { exits = append(exits, code) }
				r := NewReducer(l.WithField("prefix", "rpc"))

				for _, fatalFn := range []func(){
					func() { r.Fatal("fatal") },
					func() { r.Fatalf("fatal %d", 2) },
					func() { r.Fatalln("fatal") },
					func() { r.WithError(errors.New("x")).Fatal("fatal") },
				} {
					fatalFn()
				}

				assert.Equal(t, []int{1, 1, 1, 1}, exits)
				entries := hook.AllEntries()
				require.Len(t, entries, 4)
				for _, e := range entries {
					assert.Equal(t, logrus.FatalLevel, e.Level)
					assert.Equal(t, "rpc", e.Data["prefix"])
					assert.NotContains(t, e.Data, reducerFieldOccurrences)
				}
				assert.EqualError(t, entries[3].Data[logrus.ErrorKey].(error), "x")
			})
		})

		t.Run("Panic", func(t *testing.T) {
			t.Run("is never reduced and panics with the wrapped logger's entry every time", func(t *testing.T) {
				r, hook, _ := newTestReducer(t, time.Minute)

				for i, panicFn := range []func(){
					func() { r.Panic("panic") },
					func() { r.Panicf("panic %d", 1) },
					func() { r.Panicln("panic") },
					func() { r.WithField("k", "v").Panicln("panic") },
				} {
					assert.Panics(t, panicFn, "call %d", i)
				}

				entries := hook.AllEntries()
				require.Len(t, entries, 4)
				for _, e := range entries {
					assert.Equal(t, logrus.PanicLevel, e.Level)
					assert.NotContains(t, e.Data, reducerFieldOccurrences)
				}
				assert.Equal(t, "v", entries[3].Data["k"])
			})

			t.Run("leaves the reducer usable afterwards", func(t *testing.T) {
				r, hook, _ := newTestReducer(t, time.Minute)

				assert.Panics(t, func() { r.Panic("panic") })
				r.Info("after")

				assert.Equal(t, "after", hook.LastEntry().Message)
			})
		})
	})

	t.Run("chaining", func(t *testing.T) {
		t.Run("WithError keeps reducing and carries the error field", func(t *testing.T) {
			r, hook, _ := newTestReducer(t, time.Minute)
			err := errors.New("connection refused")

			repeat(10, func() { r.WithError(err).Error("dial failed") })

			entries := hook.AllEntries()
			require.Len(t, entries, 2)
			for i, want := range []uint64{1, 10} {
				assert.Equal(t, "dial failed", entries[i].Message)
				assert.Equal(t, err, entries[i].Data[logrus.ErrorKey])
				assert.Equal(t, want, entries[i].Data[reducerFieldOccurrences])
			}
		})

		t.Run("WithField and WithFields keep reducing and carry their fields", func(t *testing.T) {
			r, hook, _ := newTestReducer(t, time.Minute)

			repeat(10, func() {
				r.WithField("addr", "10.0.0.1:9091").WithFields(logrus.Fields{"useSSL": true}).Warn("dropped")
			})

			entries := hook.AllEntries()
			require.Len(t, entries, 2)
			for _, e := range entries {
				assert.Equal(t, logrus.WarnLevel, e.Level)
				assert.Equal(t, "10.0.0.1:9091", e.Data["addr"])
				assert.Equal(t, true, e.Data["useSSL"])
			}
		})

		t.Run("does not mutate the caller's fields", func(t *testing.T) {
			r, _, _ := newTestReducer(t, time.Minute)
			fields := logrus.Fields{"a": 1}

			r.WithFields(fields).WithField("b", 2).Info("msg")

			assert.Equal(t, logrus.Fields{"a": 1}, fields)
		})

		t.Run("WithTime and WithContext reach the emitted line", func(t *testing.T) {
			r, hook, _ := newTestReducer(t, time.Minute)
			at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
			ctx := context.WithValue(context.Background(), reducerCtxKey{}, "v")

			r.WithField("k", "v").WithTime(at).WithContext(ctx).Info("msg")

			require.NotNil(t, hook.LastEntry())
			assert.Equal(t, at, hook.LastEntry().Time)
			assert.Equal(t, ctx, hook.LastEntry().Context)
		})

		t.Run("without WithTime the emitted line keeps the time of the call", func(t *testing.T) {
			r, hook, _ := newTestReducer(t, time.Minute)
			before := time.Now()

			r.Info("msg")

			require.NotNil(t, hook.LastEntry())
			assert.False(t, hook.LastEntry().Time.Before(before))
			assert.False(t, hook.LastEntry().Time.After(time.Now()))
		})
	})

	t.Run("wrapped logger", func(t *testing.T) {
		t.Run("works with *logrus.Logger", func(t *testing.T) {
			l, hook := newTraceNullLogger()

			NewReducer(l).Info("msg")

			require.NotNil(t, hook.LastEntry())
			assert.Equal(t, uint64(1), hook.LastEntry().Data[reducerFieldOccurrences])
		})

		t.Run("keeps the fields of a wrapped *logrus.Entry", func(t *testing.T) {
			l, hook := newTraceNullLogger()

			NewReducer(l.WithField("prefix", "rpc")).Info("msg")

			require.NotNil(t, hook.LastEntry())
			assert.Equal(t, "rpc", hook.LastEntry().Data["prefix"])
		})

		t.Run("Errorf is usable as gorpc.LoggerFunc", func(t *testing.T) {
			r, hook, _ := newTestReducer(t, time.Minute)
			var logf gorpc.LoggerFunc = r.Errorf

			logf("gorpc.Client: [%s]. Cannot establish rpc connection: [%s]", "10.0.0.1:9091", "connection refused")

			require.NotNil(t, hook.LastEntry())
			assert.Equal(t, "gorpc.Client: [10.0.0.1:9091]. Cannot establish rpc connection: [connection refused]", hook.LastEntry().Message)
		})
	})

	t.Run("concurrency", func(t *testing.T) {
		t.Run("concurrent calls are counted exactly and each step is emitted once", func(t *testing.T) {
			r, hook, _ := newTestReducer(t, time.Minute)

			const goroutines, perGoroutine = 16, 1000

			var wg sync.WaitGroup
			for i := 0; i < goroutines; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					repeat(perGoroutine, func() { r.Error("k") })
				}()
			}
			wg.Wait()

			assert.Equal(t, uint64(goroutines*perGoroutine), r.entries[reducerKey{logrus.ErrorLevel, "k"}].count)
			assert.Equal(t, []uint64{1, 10, 100, 1000, 10000}, occurrences(hook), "forwarded in order")
		})
	})
}
