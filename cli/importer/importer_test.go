package importer

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	kingpin "github.com/alecthomas/kingpin/v2"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	tyklog "github.com/TykTechnologies/tyk/log"
)

const (
	envChildArgs = "TYK_TEST_IMPORTER_ARGS"

	testSwagger = `{"swagger": "2.0", "info": {"title": "pets", "version": "1.0"}, "basePath": "/v1",
		"paths": {"/pets": {"get": {"responses": {"200": {"description": "ok"}}}}}}`
)

// runImportChild runs the import command in this process with a logger writing JSON to stderr.
// Import always exits, so the test runs it in a child process.
func runImportChild(rawArgs string) {
	var args []string
	if err := json.Unmarshal([]byte(rawArgs), &args); err != nil {
		panic(err)
	}

	log := tyklog.Build(func(b *tyklog.Builder) {
		b.WithLevel(logrus.InfoLevel)
		b.AddSinker(tyklog.NewSink(os.Stderr, tyklog.NewFormatter(tyklog.FormatJson), tyklog.AcceptorAllowAll))
	})

	app := kingpin.New("tyk", "")
	AddTo(app, log)
	if _, err := app.Parse(args); err != nil {
		panic(err)
	}
	panic("import returned without exiting")
}

func runImport(t *testing.T, args ...string) (stdout, stderr string, exitCode int) {
	t.Helper()
	rawArgs, err := json.Marshal(args)
	require.NoError(t, err)

	var outBuf, errBuf bytes.Buffer
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestImport_logsToInjectedLogger$")
	cmd.Env = append(os.Environ(), envChildArgs+"="+string(rawArgs))
	cmd.Stdout, cmd.Stderr = &outBuf, &errBuf

	err = cmd.Run()
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return outBuf.String(), errBuf.String(), exitErr.ExitCode()
	}
	require.NoError(t, err)
	return outBuf.String(), errBuf.String(), 0
}

func TestImport_logsToInjectedLogger(t *testing.T) {
	if rawArgs := os.Getenv(envChildArgs); rawArgs != "" {
		runImportChild(rawArgs)
		return
	}

	swaggerPath := filepath.Join(t.TempDir(), "swagger.json")
	require.NoError(t, os.WriteFile(swaggerPath, []byte(testSwagger), 0600))

	t.Run("stdout holds only the API definition", func(t *testing.T) {
		stdout, stderr, exitCode := runImport(t, "import", swaggerPath, "--swagger", "--create-api",
			"--org-id", "org1", "--upstream-target", "http://upstream")

		assert.Equal(t, 0, exitCode, stderr)
		assert.Empty(t, stderr)

		var def map[string]any
		require.NoError(t, json.Unmarshal([]byte(stdout), &def), stdout)
		assert.Equal(t, "pets", def["name"])
	})

	t.Run("a failure goes to the injected logger", func(t *testing.T) {
		stdout, stderr, exitCode := runImport(t, "import", swaggerPath)

		assert.Equal(t, 1, exitCode, stderr)
		assert.Empty(t, stdout)

		lines := strings.Split(strings.TrimSpace(stderr), "\n")
		require.Len(t, lines, 1, stderr)
		var entry map[string]any
		require.NoError(t, json.Unmarshal([]byte(lines[0]), &entry), lines[0])
		assert.Equal(t, "fatal", entry["level"])
		assert.Equal(t, errUnknownMode.Error(), entry["message"])
	})
}
