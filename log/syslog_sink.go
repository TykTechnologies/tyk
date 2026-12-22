//go:build !windows && !plan9

package log

import (
	"log/syslog"

	"github.com/sirupsen/logrus"
	logrussyslog "github.com/sirupsen/logrus/hooks/syslog"
)

// NewSyslogSink sends entries to syslog through the logrus syslog hook, formatted with formatter.
// The hook dials when built and owns the connection.
func NewSyslogSink(network, addr string, formatter logrus.Formatter) (*Sink, error) {
	hook, err := logrussyslog.NewSyslogHook(network, addr, syslog.LOG_INFO, "")
	if err != nil {
		return nil, err
	}

	return NewHookSink(hook, formatter), nil
}
