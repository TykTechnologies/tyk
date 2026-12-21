package gateway

import (
	"errors"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/cli"
	tyklog "github.com/TykTechnologies/tyk/log"
)

func Test_initEnvLogger(t *testing.T) {
	run := func(t *testing.T, env map[string]string, logEntries func(l *tyklog.Logger)) (stdout, stderr string) {
		t.Helper()
		cli.InitTest(t, nil)
		restoreStandardLogger(t)
		t.Chdir(t.TempDir())
		for _, name := range []string{tyklog.EnvTykLoglevel, tyklog.EnvTykGwLoglevel, tyklog.EnvTykLogformat, tyklog.EnvTykGwLogformat} {
			t.Setenv(name, env[name])
		}

		captureStdout := captureStream(t, &os.Stdout)
		captureStderr := captureStream(t, &os.Stderr)
		l := tyklog.New()
		initEnvLogger(l)
		logEntries(l)
		stdout, stderr = captureStdout(), captureStderr()

		_, err := os.Stat("tyk.conf")
		assert.True(t, errors.Is(err, os.ErrNotExist), "the configuration file must not be created")
		return stdout, stderr
	}

	t.Run("text on stderr by default", func(t *testing.T) {
		stdout, stderr := run(t, nil, func(l *tyklog.Logger) {
			l.WithField("prefix", "tyk").Info("cli-entry")
		})

		assert.Empty(t, stdout)
		lines := nonEmptyLines(stderr)
		require.Len(t, lines, 1, stderr)
		assert.Contains(t, lines[0], "level=info")
		assert.Contains(t, lines[0], "message=cli-entry")
		assert.Contains(t, lines[0], "prefix=tyk")
	})

	t.Run("format from the environment", func(t *testing.T) {
		stdout, stderr := run(t, map[string]string{tyklog.EnvTykGwLogformat: "json"}, func(l *tyklog.Logger) {
			l.Info("cli-entry")
		})

		assert.Empty(t, stdout)
		lines := nonEmptyLines(stderr)
		require.Len(t, lines, 1, stderr)
		assert.Contains(t, lines[0], `"message":"cli-entry"`)
	})

	t.Run("level from the environment", func(t *testing.T) {
		stdout, stderr := run(t, map[string]string{tyklog.EnvTykLoglevel: "error"}, func(l *tyklog.Logger) {
			l.Warn("cli-warning")
			l.Error("cli-error")
		})

		assert.Empty(t, stdout)
		assert.NotContains(t, stderr, "cli-warning")
		assert.Contains(t, stderr, "cli-error")
	})
}
