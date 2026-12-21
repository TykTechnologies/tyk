package bundler

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"io/ioutil"
	"os"
	"strings"
	"testing"

	"github.com/alecthomas/kingpin/v2"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/apidef"
	tyklog "github.com/TykTechnologies/tyk/log"
)

var (
	testApp *kingpin.Application

	standardManifest = &apidef.BundleManifest{
		FileList: []string{},
		CustomMiddleware: apidef.MiddlewareSection{
			Pre: []apidef.MiddlewareDefinition{
				{
					Name: "MyPreHook",
				},
			},
			Driver: "python",
		},
	}
)

func TestMain(m *testing.M) {
	testApp = kingpin.New("tyk-cli", "")
	AddTo(testApp, tyklog.New())

	os.Exit(m.Run())
}

// newTestBundler returns a Bundler with the default paths that logs through log.
func newTestBundler(log *tyklog.Logger) *Bundler {
	keyPath, bundlePath, manifestPath, skipSigning := "", defaultBundlePath, defaultManifestPath, false
	return &Bundler{
		keyPath:      &keyPath,
		bundlePath:   &bundlePath,
		manifestPath: &manifestPath,
		skipSigning:  &skipSigning,
		log:          log.WithField("prefix", "tyk"),
		stdin:        os.Stdin,
	}
}

func writeManifestFile(t testing.TB, manifest interface{}, filename string) *string {
	t.Helper()
	var data []byte
	var err error
	switch manifest.(type) {
	case *apidef.BundleManifest:
		data, err = json.Marshal(&manifest)
		if err != nil {
			t.Fatalf("Couldn't marshal manifest file: %s", err.Error())
		}
	case string:
		manifestString := manifest.(string)
		data = []byte(manifestString)
	}
	ioutil.WriteFile(filename, data, 0600)
	if err != nil {
		t.Fatalf("Couldn't write manifest file: %s", err.Error())
	}
	return &filename
}

func TestCommands(t *testing.T) {
	defer os.Remove(defaultManifestPath)
	writeManifestFile(t, standardManifest, defaultManifestPath)
	_, err := testApp.Parse([]string{"bundle", "build", "-y"})
	if err != nil {
		t.Fatalf("Command not found")
	}
}

func TestBuild(t *testing.T) {
	defer os.Remove(defaultManifestPath)
	bundler := newTestBundler(tyklog.New())

	// Test for common errors first:
	t.Run("Bundle errors", func(t *testing.T) {
		ctx := &kingpin.ParseContext{}
		err := bundler.Build(ctx)
		if !errors.Is(err, errManifestLoad) {
			t.Fatalf("Expected manifest load error, got: %s", err.Error())
		}
		filename := writeManifestFile(t, "{", defaultManifestPath)
		bundler.manifestPath = filename
		err = bundler.Build(ctx)
		if !strings.Contains(err.Error(), "unexpected end of JSON input") {
			t.Fatalf("Expected JSON error, got: %s", err.Error())
		}
		filename = writeManifestFile(t, &apidef.BundleManifest{
			FileList: []string{},
			CustomMiddleware: apidef.MiddlewareSection{
				Pre: []apidef.MiddlewareDefinition{
					{
						Name: "MyPreHook",
					},
				},
			},
		}, defaultManifestPath)
		bundler.manifestPath = filename
		err = bundler.Build(ctx)
		if !errors.Is(err, errNoDriver) {
			t.Fatal("Expected no driver error")
		}
		filename = writeManifestFile(t, &apidef.BundleManifest{
			FileList:         []string{},
			CustomMiddleware: apidef.MiddlewareSection{},
		}, defaultManifestPath)
		bundler.manifestPath = filename
		err = bundler.Build(ctx)
		if !errors.Is(err, errNoHooks) {
			t.Fatal("Expected no hooks error")
		}
		filename = writeManifestFile(t, &apidef.BundleManifest{
			FileList: []string{
				"middleware.py",
			},
			CustomMiddleware: apidef.MiddlewareSection{
				Pre: []apidef.MiddlewareDefinition{
					{
						Name: "MyPreHook",
					},
				},
				Driver: "python",
			},
		}, defaultManifestPath)
		bundler.manifestPath = filename
		err = bundler.Build(ctx)
		if !strings.Contains(err.Error(), "nonexistent") {
			t.Fatalf("Expected nonexistent file error, got %s", err.Error())
		}
	})

	// Build a simple bundle:
	t.Run("Simple bundle build", func(t *testing.T) {
		ctx := &kingpin.ParseContext{}
		err := ioutil.WriteFile("middleware.py", []byte(""), 0600)
		if err != nil {
			t.Fatalf("Couldn't write middleware.py: %s", err.Error())
		}
		defer os.Remove("middleware.py")
		filename := writeManifestFile(t, &apidef.BundleManifest{
			FileList: []string{
				"middleware.py",
			},
			CustomMiddleware: apidef.MiddlewareSection{
				Pre: []apidef.MiddlewareDefinition{
					{
						Name: "MyPreHook",
					},
				},
				Driver: "python",
			},
		}, defaultManifestPath)
		bundler.manifestPath = filename
		skipSigning := true
		bundler.skipSigning = &skipSigning
		err = bundler.Build(ctx)
		zipFile, err := zip.OpenReader("bundle.zip")
		if err != nil {
			t.Fatalf("Couldn't initialize ZIP reader: %s\n", err.Error())
		}
		defer func() {
			zipFile.Close()
			os.Remove("bundle.zip")
		}()
		if len(zipFile.File) != 2 {
			t.Fatal("Number of bundled files doesn't match")
		}
		files := make(map[string][]byte)
		for _, f := range zipFile.File {
			reader, err := f.Open()
			defer reader.Close()
			if err != nil {
				t.Fatalf("Couldn't read from ZIP file: %s", err.Error())
			}
			if f.Name != defaultManifestPath && f.Name != "middleware.py" {
				t.Fatalf("Unexpected file: %s", f.Name)
			}
			var buf bytes.Buffer
			_, err = buf.ReadFrom(reader)
			if err != nil {
				t.Fatalf("Couldn't read from ZIP file: %s", err.Error())
			}
			files[defaultManifestPath] = buf.Bytes()
		}
		manifestData, ok := files[defaultManifestPath]
		if !ok {
			t.Fatalf("Couldn't found manifest data: %s", err.Error())
		}
		var manifest apidef.BundleManifest
		err = json.Unmarshal(manifestData, &manifest)
		if err != nil {
			t.Fatalf("Couldn't decode manifest data: %s", err.Error())
		}
		if manifest.Checksum != "d41d8cd98f00b204e9800998ecf8427e" {
			t.Fatalf("Bundle checksum doesn't match")
		}
		preHooks := manifest.CustomMiddleware.Pre
		if len(preHooks) != 1 {
			t.Fatalf("Bundle hooks doesn't match, got %d, expected 1", len(preHooks))
		}
		fileList := manifest.FileList
		if len(fileList) != 1 {
			t.Fatalf("Bundle file list doesn't match, got %d, expected 1", len(fileList))
		}
		if fileList[0] != "middleware.py" {
			t.Fatal("Bundle file 'middleware.py' wasn't found")
		}
		if manifest.CustomMiddleware.Driver != apidef.PythonDriver {
			t.Fatalf("Bundle driver doesn't match, got %s, expected %s", manifest.CustomMiddleware.Driver, apidef.PythonDriver)
		}
	})
}

func TestValidateBundle(t *testing.T) {
	b := Bundler{}
	manifest := &apidef.BundleManifest{
		FileList: []string{},
		CustomMiddleware: apidef.MiddlewareSection{
			TrafficLogs: apidef.MiddlewareDefinition{
				Name: "analyticsBundle",
			},
			Driver: apidef.GoPluginDriver,
		},
	}

	t.Run("manifest validation should pass with only analytics section as custom middleware", func(t *testing.T) {
		err := b.validateManifest(manifest)

		assert.NoError(t, err)
	})
}

// writeTestBundleSources writes a manifest with a single python file into the current directory.
func writeTestBundleSources(t *testing.T) {
	t.Helper()
	require.NoError(t, os.WriteFile("middleware.py", []byte(""), 0600))
	writeManifestFile(t, &apidef.BundleManifest{
		FileList: []string{"middleware.py"},
		CustomMiddleware: apidef.MiddlewareSection{
			Pre:    []apidef.MiddlewareDefinition{{Name: "MyPreHook"}},
			Driver: "python",
		},
	}, defaultManifestPath)
}

type loggedEntry struct {
	level   logrus.Level
	message string
}

func loggedEntries(hook *tyklog.Hook) []loggedEntry {
	entries := make([]loggedEntry, 0, len(hook.AllEntries()))
	for _, e := range hook.AllEntries() {
		entries = append(entries, loggedEntry{level: e.Level, message: e.Message})
	}
	return entries
}

func TestBuild_logsToInjectedLogger(t *testing.T) {
	t.Chdir(t.TempDir())
	writeTestBundleSources(t)

	log, hook := tyklog.NewNullLogger()
	b := newTestBundler(log)
	*b.skipSigning = true

	require.NoError(t, b.Build(&kingpin.ParseContext{}))

	entries := loggedEntries(hook)
	require.Len(t, entries, 4)
	assert.Equal(t, []loggedEntry{
		{logrus.InfoLevel, "Building bundle using 'manifest.json'"},
		{logrus.WarnLevel, "Using default bundle path 'bundle.zip'"},
		{logrus.WarnLevel, "The bundle will be unsigned"},
	}, entries[:3])
	assert.Equal(t, logrus.InfoLevel, entries[3].level)
	assert.True(t, strings.HasPrefix(entries[3].message, "Wrote 'bundle.zip' ("), entries[3].message)
	for _, e := range hook.AllEntries() {
		assert.Equal(t, "tyk", e.Data["prefix"])
	}
}

// readerFunc is an io.Reader backed by a function.
type readerFunc func(p []byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

func TestBuild_promptBeforeStdinRead(t *testing.T) {
	const prompt = `The bundle will be unsigned, type "y" or "yes" to confirm:`
	t.Chdir(t.TempDir())
	writeTestBundleSources(t)

	log, hook := tyklog.NewNullLogger()
	b := newTestBundler(log)

	var promptBeforeRead, read bool
	b.stdin = readerFunc(func(p []byte) (int, error) {
		promptBeforeRead = !read && hook.SomeBy(func(e *logrus.Entry) bool {
			return e.Level == logrus.WarnLevel && e.Message == prompt
		})
		read = true
		return copy(p, "y\n"), nil
	})

	require.NoError(t, b.Build(&kingpin.ParseContext{}))

	assert.True(t, promptBeforeRead, "the prompt must be logged before stdin is read")
	assert.True(t, strings.HasPrefix(hook.LastEntry().Message, "Wrote 'bundle.zip' ("), hook.LastEntry().Message)
	_, err := os.Stat(defaultBundlePath)
	assert.NoError(t, err)
}
