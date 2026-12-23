package gateway

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/md5"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"
	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/apidef"
	"github.com/TykTechnologies/tyk/config"
)

// Tests for plugin bundle directories shared by several gateways (TT-14782).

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
	return serveRaceBundleHook(t, b, func(string) {})
}

// serveRaceBundleHook calls onHit with the requested file name before it serves the bundle.
func serveRaceBundleHook(t *testing.T, b raceBundle, onHit func(name string)) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, ".zip") {
			http.NotFound(w, r)
			return
		}
		onHit(filepath.Base(r.URL.Path))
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
				assertNoTempDirs(t, middlewarePath)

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

			for _, dest := range raceBundleDests(gw, spec) {
				writeBrokenDir(t, fs, dest)
			}

			require.NoError(t, gw.loadBundleWithFs(spec, fs))
			assert.Len(t, spec.CustomMiddleware.Pre, tc.wantPre)
		})
	}

	for _, tc := range []struct {
		name    string
		bundle  string
		wantPre int
	}{
		{"single bundle, skip verify", "race-bundle.zip", 1},
		{"multi bundle, skip verify", "race-a.zip,race-b.zip", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			baseURL := serveRaceBundleHook(t, b, func(string) { hits.Add(1) })
			gw := newRaceGateway(t, t.TempDir(), baseURL)
			setSkipVerify(gw, true)
			spec := raceSpec(tc.bundle)
			fs := afero.NewOsFs()

			dests := raceBundleDests(gw, spec)
			for _, dest := range dests {
				writeBrokenDir(t, fs, dest)
			}

			require.NoError(t, gw.loadBundleWithFs(spec, fs))
			assert.Len(t, spec.CustomMiddleware.Pre, tc.wantPre)
			assert.Zero(t, hits.Load(), "bundle must not be fetched again")
			for _, dest := range dests {
				assert.NoFileExists(t, filepath.Join(dest, "padding.js"))
			}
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

func assertNoTempDirs(t *testing.T, middlewarePath string) {
	t.Helper()
	for _, pattern := range []string{bundleTmpDirPrefix + "*", filepath.Join("*", bundleTmpDirPrefix+"*")} {
		left, err := filepath.Glob(filepath.Join(middlewarePath, "bundles", pattern))
		assert.NoError(t, err)
		assert.Empty(t, left, "temporary directories must be removed")
	}
}

func setSkipVerify(gw *Gateway, skip bool) {
	conf := gw.GetConfig()
	conf.SkipVerifyExistingPluginBundle = skip
	gw.SetConfig(conf)
}

// raceBundleDests returns the directory of every bundle of spec, in declaration order.
func raceBundleDests(gw *Gateway, spec *APISpec) []string {
	root := gw.getBundleDestPath(spec)
	names := parseBundleNames(spec.CustomMiddlewareBundle)
	if len(names) == 1 {
		return []string{root}
	}
	dests := make([]string, 0, len(names))
	for _, name := range names {
		dests = append(dests, filepath.Join(root, bundleSubdirName(name)))
	}
	return dests
}

// withHook returns b with its pre hook renamed; the checksum covers only the listed files, so it stays valid.
func (b raceBundle) withHook(t *testing.T, hook, checksum string) raceBundle {
	t.Helper()
	var m apidef.BundleManifest
	require.NoError(t, json.Unmarshal(b.manifest, &m))
	m.CustomMiddleware.Pre[0].Name = hook
	if checksum != "" {
		m.Checksum = checksum
	}
	manifest, err := json.Marshal(m)
	require.NoError(t, err)
	b.manifest = manifest
	return b
}

// writeTo unpacks b into dir without the skipped files. It is also called from server handlers, so it returns the error.
func (b raceBundle) writeTo(fs afero.Fs, dir string, skipFiles ...string) error {
	if err := fs.MkdirAll(dir, 0700); err != nil {
		return err
	}
	files := map[string][]byte{"manifest.json": b.manifest}
	for name, data := range b.files {
		files[name] = data
	}
	for _, name := range skipFiles {
		delete(files, name)
	}
	for name, data := range files {
		if err := afero.WriteFile(fs, filepath.Join(dir, name), data, 0600); err != nil {
			return err
		}
	}
	return nil
}

func assertBundleOnDisk(t *testing.T, gw *Gateway, fs afero.Fs, dir, wantHook string) {
	t.Helper()
	data, err := afero.ReadFile(fs, filepath.Join(dir, "manifest.json"))
	require.NoError(t, err)
	onDisk := Bundle{Path: dir, Gw: gw}
	require.NoError(t, json.Unmarshal(data, &onDisk.Manifest))
	assert.Equal(t, wantHook, onDisk.Manifest.CustomMiddleware.Pre[0].Name)
	_, err = defaultBundleVerifyFunction(&onDisk, fs)
	assert.NoError(t, err)
}

func TestStaleCleanupKeepsLiveBundle(t *testing.T) {
	b := buildRaceBundle(t, 1<<10)
	baseURL := serveRaceBundle(t, b)

	for _, name := range []string{".tmp-auth.zip", ".tmp-auth-123456789.zip"} {
		t.Run(name, func(t *testing.T) {
			gw := newRaceGateway(t, t.TempDir(), baseURL)
			bundle := name + ",race-b.zip"
			spec := raceSpec(bundle)
			fs := afero.NewOsFs()
			require.NoError(t, gw.loadBundleWithFs(spec, fs))

			root := gw.getBundleDestPath(spec)
			live := filepath.Join(root, bundleSubdirName(name))
			crashed := filepath.Join(root, ".tmp-race-b-111111111")
			movedAside := crashed + "-old"
			require.NoError(t, fs.RemoveAll(filepath.Join(root, "race-b")))
			old := time.Now().Add(-2 * bundleStaleTmpAge)
			for _, dir := range []string{live, crashed, movedAside} {
				require.NoError(t, fs.MkdirAll(dir, 0700))
				require.NoError(t, fs.Chtimes(dir, old, old))
			}

			spec = raceSpec(bundle)
			require.NoError(t, gw.loadBundleWithFs(spec, fs))
			assert.Len(t, spec.CustomMiddleware.Pre, 2)
			assert.FileExists(t, filepath.Join(live, "middleware.js"))
			assert.NoDirExists(t, crashed)
			assert.NoDirExists(t, movedAside)
		})
	}
}

func TestBundleLostPublish(t *testing.T) {
	b := buildRaceBundle(t, 1<<10)
	valid := b.withHook(t, "winnerMW", "")
	badChecksum := b.withHook(t, "winnerMW", "bad")

	for _, tc := range []struct {
		name         string
		brokenBefore bool
		winner       raceBundle
		skipFiles    []string
		skipVerify   bool
		wantHook     string
	}{
		{name: "valid winner", winner: valid, wantHook: "winnerMW"},
		{name: "repaired meanwhile", brokenBefore: true, winner: valid, wantHook: "winnerMW"},
		{name: "bad checksum", winner: badChecksum, wantHook: "raceMW"},
		{name: "bad checksum, skip verify", winner: badChecksum, skipVerify: true, wantHook: "raceMW"},
		{name: "half-written winner", winner: valid, skipFiles: []string{"padding.js"}, wantHook: "raceMW"},
	} {
		for _, bundle := range []string{"race-bundle.zip", "race-a.zip,race-b.zip"} {
			t.Run(tc.name+"/"+bundle, func(t *testing.T) {
				fs := afero.NewOsFs()
				middlewarePath := t.TempDir()
				first := parseBundleNames(bundle)[0]

				var dest string
				baseURL := serveRaceBundleHook(t, b, func(name string) {
					if name == first {
						assert.NoError(t, tc.winner.writeTo(fs, dest, tc.skipFiles...))
					}
				})
				gw := newRaceGateway(t, middlewarePath, baseURL)
				setSkipVerify(gw, tc.skipVerify)
				spec := raceSpec(bundle)
				dest = raceBundleDests(gw, spec)[0]
				if tc.brokenBefore {
					require.NoError(t, b.writeTo(fs, dest, "manifest.json"))
				}

				require.NoError(t, gw.loadBundleWithFs(spec, fs))
				require.NotEmpty(t, spec.CustomMiddleware.Pre)
				assert.Equal(t, tc.wantHook, spec.CustomMiddleware.Pre[0].Name)
				assertBundleOnDisk(t, gw, fs, dest, tc.wantHook)
				assertNoTempDirs(t, middlewarePath)
			})
		}
	}
}

// renameHookFs calls beforeRename before every Rename and fails the rename if it returns an error.
type renameHookFs struct {
	afero.Fs
	beforeRename func(oldname, newname string) error
}

func (f renameHookFs) Rename(oldname, newname string) error {
	if err := f.beforeRename(oldname, newname); err != nil {
		return err
	}
	return f.Fs.Rename(oldname, newname)
}

func TestPublishBundleAttemptsAreLimited(t *testing.T) {
	b := buildRaceBundle(t, 1<<10)
	badChecksum := b.withHook(t, "winnerMW", "bad")

	setup := func(t *testing.T) (afero.Fs, *Bundle, string) {
		t.Helper()
		gw := newRaceGateway(t, t.TempDir(), "")
		spec := raceSpec("race-bundle.zip")
		fs := afero.NewOsFs()
		dest := gw.getBundleDestPath(spec)
		tmp, err := stageBundleDir(spec, fs, dest)
		require.NoError(t, err)
		require.NoError(t, b.writeTo(fs, tmp))
		return fs, &Bundle{Name: "race-bundle.zip", Path: tmp, Spec: spec, Gw: gw}, dest
	}

	t.Run("every winner is unusable", func(t *testing.T) {
		fs, bundle, dest := setup(t)
		renames := 0
		hooked := renameHookFs{Fs: fs, beforeRename: func(_, newname string) error {
			if newname != dest {
				return nil
			}
			renames++
			return badChecksum.writeTo(fs, dest)
		}}

		assert.ErrorContains(t, publishBundle(bundle.Spec, hooked, bundle, dest), "nvalid checksum")
		assert.Equal(t, bundlePublishAttempts, renames)
	})

	t.Run("winner moved away by another gateway", func(t *testing.T) {
		fs, bundle, dest := setup(t)
		renames := 0
		hooked := renameHookFs{Fs: fs, beforeRename: func(_, newname string) error {
			if newname != dest {
				return nil
			}
			renames++
			if renames == 1 {
				return os.ErrExist
			}
			return nil
		}}

		require.NoError(t, publishBundle(bundle.Spec, hooked, bundle, dest))
		assert.Equal(t, dest, bundle.Path)
		assert.FileExists(t, filepath.Join(dest, "manifest.json"))
	})

	t.Run("no other gateway", func(t *testing.T) {
		fs, bundle, dest := setup(t)
		require.NoError(t, publishBundle(bundle.Spec, fs, bundle, dest))
		assert.Equal(t, dest, bundle.Path)
	})
}

func TestBundleFallbackWhenPublishFails(t *testing.T) {
	b := buildRaceBundle(t, 1<<10)
	baseURL := serveRaceBundle(t, b)

	for _, bundle := range []string{"race-bundle.zip", "race-a.zip,race-b.zip"} {
		for _, tc := range []struct {
			name       string
			failRename func(oldname, newname, dest string) bool
			wantErr    bool
		}{
			{"existing directory cannot be moved", func(oldname, _, dest string) bool { return oldname == dest }, false},
			{"existing directory is put back", func(oldname, newname, dest string) bool {
				_, err := afero.NewOsFs().Stat(dest)
				return newname == dest && err != nil && !strings.HasSuffix(oldname, "-old")
			}, false},
			{"existing directory cannot be put back", func(_, newname, dest string) bool {
				_, err := afero.NewOsFs().Stat(dest)
				return newname == dest && err != nil
			}, true},
		} {
			t.Run(tc.name+"/"+bundle, func(t *testing.T) {
				gw := newRaceGateway(t, t.TempDir(), baseURL)
				spec := raceSpec(bundle)
				osFs := afero.NewOsFs()
				dests := raceBundleDests(gw, spec)
				for _, dest := range dests {
					require.NoError(t, b.writeTo(osFs, dest, "padding.js"))
				}
				fs := renameHookFs{Fs: osFs, beforeRename: func(oldname, newname string) error {
					if tc.failRename(oldname, newname, dests[0]) {
						return errors.New("rename refused")
					}
					return nil
				}}

				err := gw.loadBundleWithFs(spec, fs)
				if tc.wantErr {
					assert.ErrorContains(t, err, "rename refused")
					return
				}
				require.NoError(t, err)
				assert.Len(t, spec.CustomMiddleware.Pre, len(dests))
				assert.FileExists(t, filepath.Join(dests[0], "manifest.json"))
			})
		}
	}
}

// zipWith repacks b with its current manifest and the extra entries.
func (b raceBundle) zipWith(t *testing.T, extra ...string) raceBundle {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	files := map[string][]byte{"manifest.json": b.manifest}
	for name, data := range b.files {
		files[name] = data
	}
	for _, name := range extra {
		files[name] = nil
	}
	for name, data := range files {
		w, err := zw.Create(name)
		require.NoError(t, err)
		_, err = w.Write(data)
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	b.zip = buf.Bytes()
	return b
}

func TestBundleRejectedDownloadIsNotReplacedByDiskCopy(t *testing.T) {
	b := buildRaceBundle(t, 1<<10)
	corrupt := b
	corrupt.zip = []byte("not a zip")

	for _, tc := range []struct {
		name     string
		download raceBundle
		wantErr  string
	}{
		{"wrong checksum", b.withHook(t, "raceMW", "bad").zipWith(t), "invalid checksum"},
		{"path traversal", b.zipWith(t, "../escape.js"), "invalid file path"},
		{"corrupt archive", corrupt, "not a valid zip"},
	} {
		for _, bundle := range []string{"race-bundle.zip", "race-a.zip,race-b.zip"} {
			t.Run(tc.name+"/"+bundle, func(t *testing.T) {
				gw := newRaceGateway(t, t.TempDir(), serveRaceBundle(t, tc.download))
				spec := raceSpec(bundle)
				fs := afero.NewOsFs()
				for _, dest := range raceBundleDests(gw, spec) {
					require.NoError(t, b.writeTo(fs, dest, "padding.js"))
				}

				assert.ErrorContains(t, gw.loadBundleWithFs(spec, fs), tc.wantErr)
			})
		}
	}
}

func TestBundleInvalidPublishedCopyIsNotLoaded(t *testing.T) {
	b := buildRaceBundle(t, 1<<10)
	badChecksum := b.withHook(t, "winnerMW", "bad")
	baseURL := serveRaceBundle(t, b)

	for _, bundle := range []string{"race-bundle.zip", "race-a.zip,race-b.zip"} {
		t.Run(bundle, func(t *testing.T) {
			gw := newRaceGateway(t, t.TempDir(), baseURL)
			spec := raceSpec(bundle)
			osFs := afero.NewOsFs()
			dest := raceBundleDests(gw, spec)[0]
			require.NoError(t, b.writeTo(osFs, dest, "padding.js"))
			fs := renameHookFs{Fs: osFs, beforeRename: func(_, newname string) error {
				if newname != dest {
					return nil
				}
				return badChecksum.writeTo(osFs, dest)
			}}

			assert.ErrorContains(t, gw.loadBundleWithFs(spec, fs), "invalid checksum")
		})
	}
}

// Pins that a load which ends up using a bundle logs no error.
func TestBundleSuccessfulLoadLogsNoError(t *testing.T) {
	b := buildRaceBundle(t, 1<<10)

	for _, server := range []struct {
		name string
		url  string
	}{
		{"repair", serveRaceBundle(t, b)},
		{"fallback", serveFailingBundleServer(t)},
	} {
		for _, bundle := range []string{"race-bundle.zip", "race-a.zip,race-b.zip"} {
			t.Run(server.name+"/"+bundle, func(t *testing.T) {
				gw := newRaceGateway(t, t.TempDir(), server.url)
				spec := raceSpec(bundle)
				fs := afero.NewOsFs()
				for _, dest := range raceBundleDests(gw, spec) {
					require.NoError(t, b.writeTo(fs, dest, "padding.js"))
				}
				hook := logrustest.NewLocal(log.AsLogrus())
				t.Cleanup(func() { log.RemoveHook(hook) })

				require.NoError(t, gw.loadBundleWithFs(spec, fs))
				for _, entry := range hook.AllEntries() {
					assert.NotEqual(t, logrus.ErrorLevel, entry.Level, entry.Message)
					assert.NotContains(t, entry.Message, "Couldn't load bundle")
				}
			})
		}
	}
}

func TestMultiBundleRejectedDownloadLeavesNothing(t *testing.T) {
	b := buildRaceBundle(t, 1<<10)
	gw := newRaceGateway(t, t.TempDir(), serveRaceBundle(t, b.withHook(t, "raceMW", "bad").zipWith(t)))
	spec := raceSpec("race-a.zip,race-b.zip")
	fs := afero.NewOsFs()

	assert.ErrorContains(t, gw.loadBundleWithFs(spec, fs), "invalid checksum")
	for _, dest := range raceBundleDests(gw, spec) {
		assert.NoDirExists(t, dest)
	}
}
