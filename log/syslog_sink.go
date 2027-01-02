//go:build !windows && !plan9

package log

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/TykTechnologies/tyk/internal/loghook"
)

// syslogLocalPaths are the sockets of the local syslog daemon, in the order Go's log/syslog tries them.
var syslogLocalPaths = []string{"/dev/log", "/var/run/syslog", "/var/run/log"}

// SyslogSinkOptions are the callbacks of a syslog sink. Each may be nil.
type SyslogSinkOptions struct {
	// OnSendError is called when a line could not be sent, at most once per report interval.
	// Without it the error goes to stderr.
	OnSendError func(err error)
	// OnDrop is called with the total of dropped entries after it grew, at most once per report interval.
	OnDrop func(total uint64)
}

// NewSyslogSink sends entries to syslog, formatted with formatter, in the wire format of Go's log/syslog.
// Entries are queued and sent in the background, so a receiver that stops reading cannot block the
// goroutine that logs; when the queue is full, new entries are dropped. The sink connects in the
// background and reconnects after a failure, so an error is returned only for a network it cannot use.
func NewSyslogSink(network, addr string, formatter logrus.Formatter) (*Sink, error) {
	return NewSyslogSinkWithOptions(network, addr, formatter, SyslogSinkOptions{})
}

// NewSyslogSinkWithOptions is NewSyslogSink with callbacks.
func NewSyslogSinkWithOptions(network, addr string, formatter logrus.Formatter, opts SyslogSinkOptions) (*Sink, error) {
	dial, local, err := syslogDialer(network, addr)
	if err != nil {
		return nil, err
	}

	hostname, _ := os.Hostname() //nolint:errcheck // an empty name is replaced below, as log/syslog does
	if hostname == "" {
		hostname = "localhost"
	}
	format := &syslogFormat{
		formatter: formatter,
		local:     local,
		hostname:  hostname,
		tag:       os.Args[0],
		pid:       os.Getpid(),
	}

	hook := loghook.New("syslog", format.line, loghook.NewConnSender(dial),
		loghook.WithErrorHandler(opts.OnSendError), loghook.WithDropHandler(opts.OnDrop))

	// the hook formats with formatter itself, so the sink's own logger need not format the entry again
	return NewHookSink(hook, &dummyFormatter{}), nil
}

// syslogDialer returns how to reach the receiver and whether it is a local socket.
// An empty network means the local syslog daemon.
func syslogDialer(network, addr string) (loghook.DialFunc, bool, error) {
	switch network {
	case "":
		return dialLocalSyslog, true, nil
	case "tcp", "tcp4", "tcp6", "udp", "udp4", "udp6", "unix", "unixgram", "unixpacket":
		local := network == "unix" || network == "unixgram"
		return func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}, local, nil
	default:
		return nil, false, fmt.Errorf("unsupported syslog transport %q", network)
	}
}

func dialLocalSyslog(ctx context.Context) (net.Conn, error) {
	var (
		dialer net.Dialer
		errs   []error
	)
	for _, network := range []string{"unixgram", "unix"} {
		for _, path := range syslogLocalPaths {
			conn, err := dialer.DialContext(ctx, network, path)
			if err == nil {
				return conn, nil
			}
			errs = append(errs, err)
		}
	}
	return nil, fmt.Errorf("no local syslog socket reachable: %w", errors.Join(errs...))
}

// syslogFormat writes what Go's log/syslog writes with the facility of LOG_INFO and an empty tag.
type syslogFormat struct {
	formatter logrus.Formatter
	local     bool
	hostname  string
	tag       string
	pid       int
}

func (f *syslogFormat) line(entry *logrus.Entry) ([]byte, error) {
	msg, err := f.formatter.Format(entry)
	if err != nil {
		return nil, err
	}

	line := make([]byte, 0, len(msg)+len(f.hostname)+len(f.tag)+64)
	line = fmt.Appendf(line, "<%d>", syslogSeverity(entry.Level))
	if f.local {
		// the local daemon knows the host, so that form has a shorter time and no host name
		line = time.Now().AppendFormat(line, time.Stamp)
	} else {
		line = time.Now().AppendFormat(line, time.RFC3339)
		line = append(line, ' ')
		line = append(line, f.hostname...)
	}
	line = fmt.Appendf(line, " %s[%d]: ", f.tag, f.pid)
	line = append(line, msg...)
	if len(msg) == 0 || msg[len(msg)-1] != '\n' {
		line = append(line, '\n')
	}
	return line, nil
}

// syslogSeverity maps levels as the logrus syslog hook did.
func syslogSeverity(level logrus.Level) int {
	switch level {
	case logrus.PanicLevel, logrus.FatalLevel:
		return 2
	case logrus.ErrorLevel:
		return 3
	case logrus.WarnLevel:
		return 4
	case logrus.InfoLevel:
		return 6
	default:
		return 7
	}
}
