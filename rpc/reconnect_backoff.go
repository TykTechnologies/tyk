package rpc

import (
	"errors"
	"net"
	"sync"
	"time"

	"github.com/cenkalti/backoff/v4"
	"github.com/sirupsen/logrus"
)

const (
	reconnectInitialInterval     = 500 * time.Millisecond
	reconnectMultiplier          = 2
	reconnectRandomizationFactor = 0.5
	reconnectMaxInterval         = 10 * time.Second

	earlyDropThreshold = 5 * time.Second
)

var (
	reconnectBackOffMu      sync.RWMutex
	reconnectBackOffFactory = newDefaultReconnectBackOff
	reconnectHealthFactory  = newDefaultHealthPolicy
)

// SetReconnectBackOff sets the strategy used to delay redials after connections dropped right after opening.
// It applies to RPC clients created afterwards. A backoff.Stop from the strategy never stops dialling.
func SetReconnectBackOff(newBackOff func() backoff.BackOff) {
	reconnectBackOffMu.Lock()
	defer reconnectBackOffMu.Unlock()

	reconnectBackOffFactory = newBackOff
}

func newDefaultReconnectBackOff() backoff.BackOff {
	return backoff.NewExponentialBackOff(
		backoff.WithInitialInterval(reconnectInitialInterval),
		backoff.WithMultiplier(reconnectMultiplier),
		backoff.WithRandomizationFactor(reconnectRandomizationFactor), // jitter
		backoff.WithMaxInterval(reconnectMaxInterval),
		backoff.WithMaxElapsedTime(0),
	)
}

var errReconnectStopped = errors.New("rpc client stopped, not dialling")

type reconnectBackOff struct {
	mu          sync.Mutex
	newStrategy func() backoff.BackOff
	newPolicy   func() healthPolicy
	free        []*reconnectSlot
	stopped     chan struct{}
	stopOnce    sync.Once

	now   func() time.Time
	after func(time.Duration) <-chan time.Time
}

type reconnectSlot struct {
	strategy backoff.BackOff
	delay    time.Duration
}

func newReconnectBackOff() *reconnectBackOff {
	reconnectBackOffMu.RLock()
	newStrategy, newPolicy := reconnectBackOffFactory, reconnectHealthFactory
	reconnectBackOffMu.RUnlock()

	return &reconnectBackOff{
		newStrategy: newStrategy,
		newPolicy:   newPolicy,
		stopped:     make(chan struct{}),
		now:         time.Now,
		after:       time.After,
	}
}

func (r *reconnectBackOff) stop() {
	r.stopOnce.Do(func() { close(r.stopped) })
}

func (r *reconnectBackOff) isStopped() bool {
	select {
	case <-r.stopped:
		return true
	default:
		return false
	}
}

// acquire takes a slot state and waits its delay; it fails once the client is stopped.
func (r *reconnectBackOff) acquire() (*reconnectSlot, error) {
	slot := r.take()

	if slot.delay > 0 {
		select {
		case <-r.stopped:
		case <-r.after(slot.delay):
		}
	}

	if r.isStopped() {
		r.release(slot)
		return nil, errReconnectStopped
	}
	return slot, nil
}

func (r *reconnectBackOff) take() *reconnectSlot {
	r.mu.Lock()
	defer r.mu.Unlock()

	if n := len(r.free); n > 0 {
		slot := r.free[n-1]
		r.free = r.free[:n-1]
		return slot
	}
	return &reconnectSlot{strategy: r.newStrategy()}
}

func (r *reconnectBackOff) release(slot *reconnectSlot) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.free = append(r.free, slot)
}

func (r *reconnectBackOff) onHealthy(slot *reconnectSlot) {
	slot.strategy.Reset()
	slot.delay = 0
	r.release(slot)
}

func (r *reconnectBackOff) onEarlyDrop(slot *reconnectSlot, remoteAddr net.Addr) {
	next := slot.strategy.NextBackOff()
	if next == backoff.Stop {
		next = slot.delay
		if next <= 0 {
			next = reconnectMaxInterval
		}
	}
	slot.delay = next
	r.release(slot)

	reportEarlyDrop(remoteAddr, next)
}

const earlyDropMessage = "RPC connection closed right after opening, before any response from the server. " +
	"Likely causes: slave_options.use_ssl does not match MDCB server_options.use_ssl, " +
	"MDCB server_options.max_connections reached, or a proxy in front of MDCB has no healthy backend"

func reportEarlyDrop(remoteAddr net.Addr, nextRetryIn time.Duration) {
	logReducer.WithFields(logrus.Fields{
		"remoteAddr":  remoteAddr.String(),
		"useSSL":      values.Config().UseSSL,
		"nextRetryIn": nextRetryIn.String(),
	}).Warn(earlyDropMessage)
}

func (r *reconnectBackOff) track(conn net.Conn, slot *reconnectSlot) net.Conn {
	return &trackedConn{
		Conn:     conn,
		backOff:  r,
		slot:     slot,
		openedAt: r.now(),
		policy:   r.newPolicy(),
	}
}

type trackedConn struct {
	net.Conn

	backOff   *reconnectBackOff
	slot      *reconnectSlot
	openedAt  time.Time
	policy    healthPolicy
	closeOnce sync.Once
}

func (c *trackedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.policy.observe(n)
	return n, err
}

func (c *trackedConn) Close() error {
	c.closeOnce.Do(func() {
		if c.backOff.isStopped() {
			c.backOff.release(c.slot)
			return
		}
		if !c.policy.healthy(c.backOff.now().Sub(c.openedAt)) {
			c.backOff.onEarlyDrop(c.slot, c.RemoteAddr())
			return
		}
		c.backOff.onHealthy(c.slot)
	})
	return c.Conn.Close()
}
