package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	tyklog "github.com/TykTechnologies/tyk/log"
)

// writeBundleSources writes a bundle manifest and its middleware into the current directory.
func writeBundleSources(t *testing.T) {
	t.Helper()
	manifest := `{"file_list": ["mw.js"], "custom_middleware": {"pre": [{"name": "x"}], "driver": "otto"}}`
	require.NoError(t, os.WriteFile("manifest.json", []byte(manifest), 0600))
	require.NoError(t, os.WriteFile("mw.js", []byte("var x = 1;"), 0600))
}

func TestSetup_subcommandSetsUpLogger(t *testing.T) {
	t.Chdir(t.TempDir())
	writeBundleSources(t)
	InitTest(t, nil)

	var out bytes.Buffer
	log := tyklog.New()
	setup(nil, log, func(l *tyklog.Logger) {
		l.Setup(func(b *tyklog.Builder) {
			b.WithLevel(logrus.InfoLevel)
			b.AddSinker(tyklog.NewSink(&out, tyklog.NewFormatter(tyklog.FormatJson), tyklog.AcceptorAllowAll))
		})
	})

	_, err := app.Parse([]string{"bundle", "build", "-y"})
	require.NoError(t, err)

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	require.Len(t, lines, 4, out.String())
	messages := make([]string, 0, len(lines))
	for _, line := range lines {
		var entry map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &entry), line)
		assert.Equal(t, "tyk", entry["prefix"])
		messages = append(messages, entry["message"].(string))
	}
	assert.Equal(t, []string{
		"Building bundle using 'manifest.json'",
		"Using default bundle path 'bundle.zip'",
		"The bundle will be unsigned",
	}, messages[:3])
	assert.True(t, strings.HasPrefix(messages[3], "Wrote 'bundle.zip' ("), messages[3])
}

func TestSetup_setupLogOnlyForSubcommands(t *testing.T) {
	tests := []struct {
		name        string
		args        []string
		setupCalls  int
		defaultMode bool
		wantErr     string
	}{
		{name: "no arguments", args: []string{}, defaultMode: true},
		{name: "start", args: []string{"start"}, defaultMode: true},
		{name: "start with flags", args: []string{"start", "--port", "1"}, defaultMode: true},
		{name: "bundle build", args: []string{"bundle", "build", "-m", "missing.json"}, setupCalls: 1, wantErr: "Couldn't load manifest file"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			InitTest(t, nil)
			DefaultMode = false

			var calls int
			setup(nil, tyklog.New(), func(*tyklog.Logger) { calls++ })

			_, err := app.Parse(tc.args)

			if tc.wantErr != "" {
				assert.EqualError(t, err, tc.wantErr)
			} else {
				assert.NoError(t, err)
			}
			assert.Equal(t, tc.setupCalls, calls)
			assert.Equal(t, tc.defaultMode, DefaultMode)
		})
	}
}
