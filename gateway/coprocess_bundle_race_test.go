package gateway

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/md5"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/config"
)

// TT-14782 reproductions: each test asserts the expected behaviour and fails on the current code.

const raceMiddlewareJS = `var raceMW = new TykJS.TykMiddleware.NewMiddleware({});
raceMW.NewProcessRequest(function(request, session) {
    request.SetHeaders["X-Race-Bundle"] = "loaded";
    return raceMW.ReturnData(request, {});
});
`

type raceBundle struct {
	zip      []byte
	files    map[string][]byte
	manifest []byte
}

// buildRaceBundle writes padding.js first and manifest.json last, as a large plugin would.
func buildRaceBundle(t *testing.T, paddingBytes int) raceBundle {
	t.Helper()

	padding := bytes.Repeat([]byte("// padding\n"), paddingBytes/11+1)
	files := map[string][]byte{
		"middleware.js": []byte(raceMiddlewareJS),
		"padding.js":    padding,
	}
	fileList := []string{"middleware.js", "padding.js"}

	sum := md5.New()
	for _, name := range fileList {
		sum.Write(files[name])
	}

	manifest, err := json.Marshal(apidef.BundleManifest{
		FileList: fileList,
		CustomMiddleware: apidef.MiddlewareSection{
			Driver: apidef.OttoDriver,
			Pre:    []apidef.MiddlewareDefinition{{Name: "raceMW", Path: "middleware.js"}},
		},
		Checksum: fmt.Sprintf("%x", sum.Sum(nil)),
	})
	require.NoError(t, err)

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, entry := range []struct {
		name string
		data []byte
	}{
		{"padding.js", padding},
		{"middleware.js", files["middleware.js"]},
		{"manifest.json", manifest},
	} {
		w, err := zw.Create(entry.name)
		require.NoError(t, err)
		_, err = w.Write(entry.data)
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())

	return raceBundle{zip: buf.Bytes(), files: files, manifest: manifest}
}

func serveRaceBundle(t *testing.T, b raceBundle) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, ".zip") {
			http.NotFound(w, r)
			return
		}
		if _, err := w.Write(b.zip); err != nil {
			t.Logf("serving bundle: %v", err)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/"
}

// newRaceGateway models one Gateway process; instances share only the middleware directory.
func newRaceGateway(t *testing.T, middlewarePath, bundleBaseURL string) *Gateway {
	t.Helper()
	conf := config.Config{}
	conf.MiddlewarePath = middlewarePath
	conf.BundleBaseURL = bundleBaseURL
	conf.EnableBundleDownloader = true

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return NewGateway(conf, ctx)
}

func raceSpec(bundle string) *APISpec {
	return &APISpec{APIDefinition: &apidef.APIDefinition{
		APIID:                  "race-api",
		OrgID:                  "race-org",
		CustomMiddlewareBundle: bundle,
	}}
}

func TestBundleRace(t *testing.T) {
	t.Run("shared dir concurrent first load", testBundleRaceSharedDirConcurrentFirstLoad)
	t.Run("interrupted save recovers", testBundleRaceInterruptedSaveRecovers)
}

func testBundleRaceSharedDirConcurrentFirstLoad(t *testing.T) {
	const (
		instances = 8
		rounds    = 20
	)

	b := buildRaceBundle(t, 4<<20)
	baseURL := serveRaceBundle(t, b)

	for _, tc := range []struct {
		name    string
		bundle  string
		wantPre int
	}{
		{"single bundle", "race-bundle.zip", 1},
		{"multi bundle", "race-a.zip,race-b.zip", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			failures := map[string]int{}
			failed := 0

			for round := 0; round < rounds; round++ {
				middlewarePath := t.TempDir()
				fs := afero.NewOsFs()

				gws := make([]*Gateway, instances)
				specs := make([]*APISpec, instances)
				errs := make([]error, instances)
				for i := range gws {
					gws[i] = newRaceGateway(t, middlewarePath, baseURL)
					specs[i] = raceSpec(tc.bundle)
				}

				start := make(chan struct{})
				var wg sync.WaitGroup
				for i := range gws {
					wg.Add(1)
					go func(i int) {
						defer wg.Done()
						<-start
						// Odd rounds stagger starts (reader sees a half-saved dir), even rounds start together (writers collide).
						time.Sleep(time.Duration(i*(round%2)) * time.Millisecond)
						errs[i] = gws[i].loadBundleWithFs(specs[i], fs)
					}(i)
				}
				close(start)
				wg.Wait()

				for i := range gws {
					switch {
					case errs[i] != nil:
						failures[strings.ReplaceAll(errs[i].Error(), middlewarePath, "<middleware_path>")]++
						failed++
					case len(specs[i].CustomMiddleware.Pre) != tc.wantPre:
						failures[fmt.Sprintf("loaded %d pre hooks, want %d", len(specs[i].CustomMiddleware.Pre), tc.wantPre)]++
						failed++
					}
				}
			}

			assert.Empty(t, failures, "%d of %d loads failed (error -> count)", failed, instances*rounds)
		})
	}
}

func testBundleRaceInterruptedSaveRecovers(t *testing.T) {
	b := buildRaceBundle(t, 1<<10)
	baseURL := serveRaceBundle(t, b)

	t.Run("directory without manifest", func(t *testing.T) {
		gw := newRaceGateway(t, t.TempDir(), baseURL)
		spec := raceSpec("race-bundle.zip")
		fs := afero.NewOsFs()

		dest := gw.getBundleDestPath(spec)
		require.NoError(t, fs.MkdirAll(dest, 0700))
		require.NoError(t, afero.WriteFile(fs, filepath.Join(dest, "padding.js"), b.files["padding.js"][:100], 0600))

		require.NoError(t, gw.loadBundleWithFs(spec, fs))
		assert.Len(t, spec.CustomMiddleware.Pre, 1)
	})

	t.Run("unsigned manifest with a missing file", func(t *testing.T) {
		gw := newRaceGateway(t, t.TempDir(), baseURL)
		spec := raceSpec("race-bundle.zip")
		fs := afero.NewOsFs()

		dest := gw.getBundleDestPath(spec)
		require.NoError(t, fs.MkdirAll(dest, 0700))
		require.NoError(t, afero.WriteFile(fs, filepath.Join(dest, "manifest.json"), b.manifest, 0600))
		require.NoError(t, afero.WriteFile(fs, filepath.Join(dest, "padding.js"), b.files["padding.js"], 0600))

		require.NoError(t, gw.loadBundleWithFs(spec, fs))

		onDisk := Bundle{Path: dest, Gw: gw}
		require.NoError(t, json.Unmarshal(b.manifest, &onDisk.Manifest))
		_, err := defaultBundleVerifyFunction(&onDisk, fs)
		assert.NoError(t, err, "bundle was loaded from an incomplete directory")
	})
}

// Pins pre-TT-14782 behaviour: an existing dir with a loadable unsigned manifest loads even if a file_list entry is missing and no refetch is possible.
func TestBundleExistingDirMissingFileKeepsLegacyBehaviour(t *testing.T) {
	b := buildRaceBundle(t, 1<<10)
	failingURL := serveFailingBundleServer(t)

	writeBrokenDir := func(t *testing.T, fs afero.Fs, dest string) {
		t.Helper()
		require.NoError(t, fs.MkdirAll(dest, 0700))
		require.NoError(t, afero.WriteFile(fs, filepath.Join(dest, "manifest.json"), b.manifest, 0600))
		require.NoError(t, afero.WriteFile(fs, filepath.Join(dest, "middleware.js"), b.files["middleware.js"], 0600))
	}

	for _, tc := range []struct {
		name       string
		bundle     string
		downloader bool
		wantPre    int
	}{
		{"single bundle, downloader disabled", "race-bundle.zip", false, 1},
		{"single bundle, bundle server fails", "race-bundle.zip", true, 1},
		{"multi bundle, downloader disabled", "race-a.zip,race-b.zip", false, 2},
		{"multi bundle, bundle server fails", "race-a.zip,race-b.zip", true, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gw := newRaceGatewayDownloader(t, t.TempDir(), failingURL, tc.downloader)
			spec := raceSpec(tc.bundle)
			fs := afero.NewOsFs()

			names := parseBundleNames(tc.bundle)
			if len(names) == 1 {
				writeBrokenDir(t, fs, gw.getBundleDestPath(spec))
			} else {
				for _, name := range names {
					writeBrokenDir(t, fs, filepath.Join(gw.getBundleDestPath(spec), bundleSubdirName(name)))
				}
			}

			require.NoError(t, gw.loadBundleWithFs(spec, fs))
			assert.Len(t, spec.CustomMiddleware.Pre, tc.wantPre)
		})
	}

	// Pins that a single-bundle dir without a manifest still fails when it cannot be refetched.
	t.Run("single bundle, no manifest, downloader disabled", func(t *testing.T) {
		gw := newRaceGatewayDownloader(t, t.TempDir(), failingURL, false)
		spec := raceSpec("race-bundle.zip")
		fs := afero.NewOsFs()

		dest := gw.getBundleDestPath(spec)
		require.NoError(t, fs.MkdirAll(dest, 0700))
		require.NoError(t, afero.WriteFile(fs, filepath.Join(dest, "middleware.js"), b.files["middleware.js"], 0600))

		assert.Error(t, gw.loadBundleWithFs(spec, fs))
	})
}

func newRaceGatewayDownloader(t *testing.T, middlewarePath, bundleBaseURL string, enabled bool) *Gateway {
	t.Helper()
	gw := newRaceGateway(t, middlewarePath, bundleBaseURL)
	conf := gw.GetConfig()
	conf.EnableBundleDownloader = enabled
	gw.SetConfig(conf)
	return gw
}

func serveFailingBundleServer(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "bundle gone", http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/"
}

func TestMultiBundleNameCannotEscape(t *testing.T) {
	b := buildRaceBundle(t, 1<<10)
	baseURL := serveRaceBundle(t, b)

	for _, name := range []string{"...zip", "..zip"} {
		t.Run(name, func(t *testing.T) {
			middlewarePath := t.TempDir()
			gw := newRaceGateway(t, middlewarePath, baseURL)
			spec := raceSpec("race-a.zip," + name)
			fs := afero.NewOsFs()

			err := gw.loadBundleWithFs(spec, fs)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "outside the API bundle directory")

			entries, err := afero.ReadDir(fs, filepath.Join(middlewarePath, "bundles"))
			require.NoError(t, err)
			require.Len(t, entries, 1, "only the API bundle directory may exist")
			assert.Equal(t, filepath.Base(gw.getBundleDestPath(spec)), entries[0].Name())
		})
	}
}

func TestPublishBundleDir(t *testing.T) {
	spec := raceSpec("race-bundle.zip")
	setup := func(t *testing.T) (afero.Fs, string, string) {
		t.Helper()
		fs := afero.NewOsFs()
		dir := t.TempDir()
		dest := filepath.Join(dir, "bundle")
		tmp, err := stageBundleDir(spec, fs, dest)
		require.NoError(t, err)
		require.NoError(t, afero.WriteFile(fs, filepath.Join(tmp, "ours"), nil, 0600))
		return fs, tmp, dest
	}

	t.Run("first publisher wins", func(t *testing.T) {
		fs, tmp, dest := setup(t)

		published, err := publishBundleDir(spec, fs, tmp, dest, false)
		require.NoError(t, err)
		assert.True(t, published)
		assertFileExists(t, fs, filepath.Join(dest, "ours"))
	})

	t.Run("loser keeps the winner's directory", func(t *testing.T) {
		fs, tmp, dest := setup(t)
		require.NoError(t, fs.MkdirAll(dest, 0700))
		require.NoError(t, afero.WriteFile(fs, filepath.Join(dest, "winner"), nil, 0600))

		published, err := publishBundleDir(spec, fs, tmp, dest, false)
		require.NoError(t, err)
		assert.False(t, published)
		assertFileExists(t, fs, filepath.Join(dest, "winner"))
	})

	t.Run("replace moves a broken directory aside", func(t *testing.T) {
		fs, tmp, dest := setup(t)
		require.NoError(t, fs.MkdirAll(dest, 0700))
		require.NoError(t, afero.WriteFile(fs, filepath.Join(dest, "broken"), nil, 0600))

		published, err := publishBundleDir(spec, fs, tmp, dest, true)
		require.NoError(t, err)
		assert.True(t, published)
		assertFileExists(t, fs, filepath.Join(dest, "ours"))

		entries, err := afero.ReadDir(fs, filepath.Dir(dest))
		require.NoError(t, err)
		require.Len(t, entries, 1, "temporary and moved-aside directories must be removed")
	})

	t.Run("stale temporary directories are removed", func(t *testing.T) {
		fs := afero.NewOsFs()
		dir := t.TempDir()
		stale := filepath.Join(dir, bundleTmpDirPrefix+"bundle-crashed")
		fresh := filepath.Join(dir, bundleTmpDirPrefix+"bundle-inflight")
		require.NoError(t, fs.MkdirAll(stale, 0700))
		require.NoError(t, fs.MkdirAll(fresh, 0700))
		old := time.Now().Add(-2 * bundleStaleTmpAge)
		require.NoError(t, fs.Chtimes(stale, old, old))

		_, err := stageBundleDir(spec, fs, filepath.Join(dir, "bundle"))
		require.NoError(t, err)

		_, err = fs.Stat(stale)
		assert.Error(t, err, "stale directory should be removed")
		assertFileExists(t, fs, fresh)
	})
}

func assertFileExists(t *testing.T, fs afero.Fs, path string) {
	t.Helper()
	_, err := fs.Stat(path)
	assert.NoError(t, err)
}
