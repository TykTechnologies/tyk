package assetloader

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/pkg/osutil"
)

// newLayout creates <base>/root as the confined directory and <base>/outside with
// a file the loader must never reach, plus a symlink inside the root pointing at it.
func newLayout(t *testing.T) (base, root, outside string) {
	t.Helper()

	base, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)

	root = filepath.Join(base, "root")
	outside = filepath.Join(base, "outside")
	require.NoError(t, os.MkdirAll(root, 0o755))
	require.NoError(t, os.MkdirAll(outside, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "asset.js"), []byte("ok"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(outside, "secret.js"), []byte("secret"), 0o644))
	require.NoError(t, os.Symlink(filepath.Join(outside, "secret.js"), filepath.Join(root, "escape.js")))

	return base, root, outside
}

func mustNew(t *testing.T, root string, opts ...Option) *Loader {
	t.Helper()

	l, err := New(root, opts...)
	require.NoError(t, err)
	return l
}

func TestLoader_Resolve(t *testing.T) {
	base, root, outside := newLayout(t)

	t.Run("unsafe flag returns the path verbatim", func(t *testing.T) {
		l := mustNew(t, root, WithAllowUnsafe(true))

		for _, path := range []string{"../outside/secret.js", "/etc/passwd", "escape.js"} {
			got, err := l.ResolvePath(path)

			assert.NoError(t, err)
			assert.Equal(t, path, got)
		}
	})

	t.Run("rejects traversal and absolute paths outside the root", func(t *testing.T) {
		l := mustNew(t, root)

		for _, path := range []string{"../outside/secret.js", filepath.Join(outside, "secret.js"), "/etc/passwd", "../../../../../../etc/passwd"} {
			got, err := l.ResolvePath(path)

			assert.ErrorIs(t, err, ErrPathRejected, "path %q", path)
			assert.ErrorContains(t, err, "attempts to escape root directory", "path %q", path)
			assert.Empty(t, got)
		}
	})

	t.Run("rejects a symlink escaping the root", func(t *testing.T) {
		l := mustNew(t, root)

		for _, path := range []string{"escape.js", filepath.Join(root, "escape.js")} {
			got, err := l.ResolvePath(path)

			assert.ErrorIs(t, err, ErrPathRejected, "path %q", path)
			assert.Empty(t, got)
		}
	})

	t.Run("a permission error is not a rejection", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores directory permissions")
		}
		private := filepath.Join(root, "private")
		require.NoError(t, os.Mkdir(private, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(private, "x.js"), []byte("x"), 0o644))
		require.NoError(t, os.Chmod(private, 0o000))
		t.Cleanup(func() {
			assert.NoError(t, os.Chmod(private, 0o755))
			assert.NoError(t, os.RemoveAll(private))
		})

		for _, path := range []string{"private/x.js", filepath.Join(private, "x.js")} {
			_, err := mustNew(t, root).ResolvePath(path)

			assert.ErrorContains(t, err, "permission denied", "path %q", path)
			assert.NotErrorIs(t, err, ErrPathRejected, "path %q", path)
		}
	})

	t.Run("rejects an unreadable working directory folder for scripts", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores directory permissions")
		}
		locked := filepath.Join(base, "locked")
		require.NoError(t, os.Mkdir(locked, 0o000))
		t.Cleanup(func() {
			assert.NoError(t, os.Chmod(locked, 0o755))
			assert.NoError(t, os.Remove(locked))
		})
		t.Chdir(base)

		_, err := mustNew(t, root, WithRootOptions(osutil.WithWorkingDirFirst())).ResolvePath("locked/x.js")

		assert.ErrorIs(t, err, ErrPathRejected)
	})

	t.Run("resolves paths inside the root", func(t *testing.T) {
		l := mustNew(t, root)

		for _, path := range []string{"asset.js", filepath.Join(root, "asset.js"), "nested/../asset.js", "missing.js"} {
			got, err := l.ResolvePath(path)

			assert.NoError(t, err, "path %q", path)
			assert.Equal(t, filepath.Join(root, filepath.Base(path)), got)
		}
	})

	fallback := WithRootOptions(osutil.WithWorkingDirFallback())
	first := WithRootOptions(osutil.WithWorkingDirFirst())

	t.Run("accepts both spellings", func(t *testing.T) {
		t.Chdir(base)

		for _, opt := range []Option{fallback, first} {
			l := mustNew(t, root, opt)

			for _, path := range []string{"asset.js", "root/asset.js", "./root/asset.js", "root/nested/../asset.js"} {
				got, err := l.ResolvePath(path)

				assert.NoError(t, err, "path %q", path)
				assert.Equal(t, filepath.Join(root, "asset.js"), got, "path %q", path)
			}
		}
	})

	t.Run("accepts the working directory spelling when the root is a symlink", func(t *testing.T) {
		wd := t.TempDir()
		require.NoError(t, os.Symlink(root, filepath.Join(wd, "link")))
		t.Chdir(wd)

		for _, opt := range []Option{fallback, first} {
			got, err := mustNew(t, "link", opt).ResolvePath("link/asset.js")

			assert.NoError(t, err)
			assert.Equal(t, filepath.Join(root, "asset.js"), got)
		}
	})

	t.Run("order decides when both files exist", func(t *testing.T) {
		nested := filepath.Join(root, "root")
		require.NoError(t, os.MkdirAll(nested, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(nested, "asset.js"), []byte("nested"), 0o644))
		t.Cleanup(func() { assert.NoError(t, os.RemoveAll(nested)) })
		t.Chdir(base)

		got, err := mustNew(t, root, fallback).ResolvePath("root/asset.js")
		assert.NoError(t, err)
		assert.Equal(t, filepath.Join(nested, "asset.js"), got)

		got, err = mustNew(t, root, first).ResolvePath("root/asset.js")
		assert.NoError(t, err)
		assert.Equal(t, filepath.Join(root, "asset.js"), got)
	})

	t.Run("rejects a working directory file outside the root", func(t *testing.T) {
		t.Chdir(base)

		for _, opt := range []Option{fallback, first} {
			got, err := mustNew(t, root, opt).ResolvePath("outside/secret.js")

			assert.ErrorIs(t, err, ErrPathRejected)
			assert.Empty(t, got)
		}
	})

	t.Run("without options paths are root-relative only", func(t *testing.T) {
		t.Chdir(base)

		got, err := mustNew(t, root).ResolvePath("root/asset.js")

		assert.NoError(t, err)
		assert.Equal(t, filepath.Join(root, "root", "asset.js"), got)
	})
}

func TestNew_MissingRoot(t *testing.T) {
	base, _, _ := newLayout(t)
	missing := filepath.Join(base, "missing")

	t.Run("reports the cause and fails closed", func(t *testing.T) {
		l, err := New(missing)

		require.Error(t, err)
		require.NotNil(t, l)

		got, resolveErr := l.ResolvePath("asset.js")

		assert.EqualError(t, resolveErr, err.Error())
		assert.Empty(t, got)
	})

	t.Run("a root created later is picked up", func(t *testing.T) {
		late := filepath.Join(base, "late")
		l, err := New(late)
		require.Error(t, err)

		require.NoError(t, os.Mkdir(late, 0o755))

		got, err := l.ResolvePath("asset.js")

		assert.NoError(t, err)
		assert.Equal(t, filepath.Join(late, "asset.js"), got)
	})

	t.Run("a repointed root symlink is followed", func(t *testing.T) {
		first, second := filepath.Join(base, "release-1"), filepath.Join(base, "release-2")
		require.NoError(t, os.Mkdir(first, 0o755))
		require.NoError(t, os.Mkdir(second, 0o755))
		current := filepath.Join(base, "current")
		require.NoError(t, os.Symlink(first, current))
		l := mustNew(t, current)

		require.NoError(t, os.Remove(current))
		require.NoError(t, os.Symlink(second, current))

		got, err := l.ResolvePath("asset.js")

		assert.NoError(t, err)
		assert.Equal(t, filepath.Join(second, "asset.js"), got)
	})

	t.Run("a custom message keeps the cause", func(t *testing.T) {
		l, err := New(missing, WithUnavailableMessage("OSRoot is not initialized"))

		assert.EqualError(t, err, "OSRoot is not initialized")
		assert.ErrorIs(t, err, os.ErrNotExist)

		_, err = l.ResolvePath("asset.js")

		assert.EqualError(t, err, "OSRoot is not initialized")
		assert.ErrorIs(t, err, os.ErrNotExist)
	})

	t.Run("unsafe flag does not need the root", func(t *testing.T) {
		l, err := New(missing, WithAllowUnsafe(true))

		assert.ErrorIs(t, err, os.ErrNotExist, "the root is still reported")

		got, err := l.ResolvePath("/etc/passwd")

		assert.NoError(t, err)
		assert.Equal(t, "/etc/passwd", got)
	})
}

func TestLoader_Load(t *testing.T) {
	base, root, outside := newLayout(t)

	t.Run("reads a file inside the root", func(t *testing.T) {
		l := mustNew(t, root)

		data, err := l.Load("asset.js")

		assert.NoError(t, err)
		assert.Equal(t, "ok", string(data))
	})

	t.Run("rejects a file outside the root", func(t *testing.T) {
		l := mustNew(t, root)

		for _, path := range []string{"../outside/secret.js", filepath.Join(outside, "secret.js"), "escape.js"} {
			data, err := l.Load(path)

			assert.ErrorIs(t, err, ErrPathRejected, "path %q", path)
			assert.Nil(t, data)
		}
	})

	t.Run("reports a missing file as a read error", func(t *testing.T) {
		l := mustNew(t, root)

		data, err := l.Load("missing.js")

		assert.ErrorIs(t, err, os.ErrNotExist)
		assert.NotErrorIs(t, err, ErrPathRejected)
		assert.Nil(t, data)
	})

	t.Run("unsafe flag reads any file", func(t *testing.T) {
		l := mustNew(t, root, WithAllowUnsafe(true))

		data, err := l.Load(filepath.Join(base, "outside", "secret.js"))

		assert.NoError(t, err)
		assert.Equal(t, "secret", string(data))
	})
}

func TestLoader_Load_UnavailableRoot(t *testing.T) {
	l, err := New(filepath.Join(t.TempDir(), "missing"))
	require.Error(t, err)

	data, err := l.Load("asset.js")

	assert.ErrorContains(t, err, "is not available")
	assert.Empty(t, data)
}

func TestLoader_RootRemovedAfterNew(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	root = filepath.Join(root, "root")
	require.NoError(t, os.Mkdir(root, 0o755))
	l := mustNew(t, root)
	require.NoError(t, os.Remove(root))

	got, err := l.ResolvePath("asset.js")
	assert.NoError(t, err)
	assert.Equal(t, filepath.Join(root, "asset.js"), got)

	_, err = l.Load("asset.js")
	assert.ErrorIs(t, err, os.ErrNotExist)

	_, err = l.ResolvePath("../secret.js")
	assert.ErrorIs(t, err, ErrPathRejected)
}

// An empty path fails the way opening it did before paths were resolved.
func TestLoader_Load_EmptyPath(t *testing.T) {
	_, want := os.ReadFile("")
	require.Error(t, want)

	for _, allowUnsafe := range []bool{false, true} {
		_, err := mustNew(t, t.TempDir(), WithAllowUnsafe(allowUnsafe)).Load("")

		assert.EqualError(t, err, want.Error(), "allow_unsafe=%v", allowUnsafe)
	}
}
