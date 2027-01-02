package loghook

import (
	"context"
	"errors"
	"net"
	"sync"
	"syscall"
	"time"
)

// ErrClosed is returned by Send after the sender was closed.
var ErrClosed = errors.New("loghook: sender closed")

// DialError is the error of Send when no connection could be opened.
type DialError struct {
	Err error
}

func (e *DialError) Error() string { return e.Err.Error() }
func (e *DialError) Unwrap() error { return e.Err }

// DialFunc opens a connection to the receiver. ctx ends at the connect time limit.
type DialFunc func(ctx context.Context) (net.Conn, error)

// ConnSender writes lines to a connection it opens itself. Only the hook's sending goroutine calls
// Send. The lock guards the conn field for Close and is never held during a dial or a write.
type ConnSender struct {
	dial DialFunc
	lim  Limits

	mu     sync.Mutex
	conn   net.Conn
	closed bool
	// cancelDial ends the connection attempt in progress, if any.
	cancelDial context.CancelFunc

	// only the sending goroutine uses these
	// failures counts connection attempts and writes that failed since the last good write.
	failures    int
	lastFailure time.Time

	stop     chan struct{}
	stopOnce sync.Once
}

// NewConnSender returns a sender that connects on the first Send, not when built.
func NewConnSender(dial DialFunc) *ConnSender {
	return &ConnSender{dial: dial, lim: currentLimits(), stop: make(chan struct{})}
}

// Send writes the whole line with a time limit. After a failure it closes the connection, opens a
// new one and writes the whole line once more: a failed write may have sent part of the line, and
// the rest must not be glued to the next one. The receiver may then see a cut or a repeated line.
func (s *ConnSender) Send(line []byte) error {
	err := s.try(line)
	if err != nil && !errors.Is(err, ErrClosed) && !errors.Is(err, syscall.EMSGSIZE) {
		err = s.try(line)
	}
	return err
}

func (s *ConnSender) try(line []byte) error {
	if err := s.waitBackoff(); err != nil {
		s.closeConn()
		return err
	}

	conn, err := s.connect()
	if err != nil {
		return err
	}

	err = conn.SetWriteDeadline(time.Now().Add(s.lim.WriteTimeout))
	if err == nil {
		_, err = conn.Write(line)
	}
	if errors.Is(err, syscall.EMSGSIZE) {
		// the line is too long for a datagram: the line is at fault, the connection is fine
		return err
	}
	if err != nil {
		s.closeConn()
		s.failed()
		return err
	}

	s.failures = 0
	return nil
}

func (s *ConnSender) failed() {
	s.failures++
	s.lastFailure = time.Now()
}

// connect returns the open connection, or opens one within the connect time limit.
func (s *ConnSender) connect() (net.Conn, error) {
	s.mu.Lock()
	conn := s.conn
	s.mu.Unlock()
	if conn != nil {
		return conn, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), s.lim.ConnectTimeout)
	defer cancel()
	s.mu.Lock()
	s.cancelDial = cancel
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return nil, ErrClosed
	}

	conn, err := s.dial(ctx)
	if err != nil {
		s.failed()
		return nil, &DialError{Err: err}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		_ = conn.Close()
		return nil, ErrClosed
	}
	s.conn = conn
	return conn, nil
}

func (s *ConnSender) closeConn() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn != nil {
		_ = s.conn.Close()
		s.conn = nil
	}
}

// backoff gives no wait after the first failure, so a broken connection is replaced at once.
// Later failures wait, twice as long each time up to the maximum.
func (s *ConnSender) backoff() time.Duration {
	if s.failures <= 1 {
		return 0
	}
	d := s.lim.MinBackoff
	for range s.failures - 2 {
		d *= 2
		if d >= s.lim.MaxBackoff {
			return s.lim.MaxBackoff
		}
	}
	return min(d, s.lim.MaxBackoff)
}

func (s *ConnSender) waitBackoff() error {
	wait := s.backoff() - time.Since(s.lastFailure)
	if wait <= 0 {
		select {
		case <-s.stop:
			return ErrClosed
		default:
			return nil
		}
	}

	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-s.stop:
		return ErrClosed
	}
}

// Close closes the connection, which also ends a write in progress or a wait between attempts.
func (s *ConnSender) Close() error {
	s.stopOnce.Do(func() {
		close(s.stop)
		s.mu.Lock()
		s.closed = true
		if s.cancelDial != nil {
			s.cancelDial()
		}
		s.mu.Unlock()
		s.closeConn()
	})
	return nil
}
