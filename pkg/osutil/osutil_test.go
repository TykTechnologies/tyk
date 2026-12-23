package osutil_test

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/pkg/osutil"
)

// setupTestDir creates a temporary directory for testing and returns its path.
// It uses t.Cleanup to automatically remove the directory after the test.
func setupTestDir(t *testing.T) string {
	t.Helper()
	tempDir, err := os.MkdirTemp("", "osutil-test-*")
	assert.NoError(t, err, "Failed to create temp directory")

	t.Cleanup(func() {
		err = os.RemoveAll(tempDir)
		assert.NoError(t, err, "Failed to remove temp directory")
	})

	return tempDir
}

func TestNewRoot(t *testing.T) {
	t.Run("ValidDirectory", func(t *testing.T) {
		tempDir := setupTestDir(t)

		root, err := osutil.NewRoot(tempDir)
		assert.NoError(t, err, "Should not return an error for a valid directory")
		assert.NotNil(t, root, "Should return a non-nil Root instance")
	})

	t.Run("NonExistentPath", func(t *testing.T) {
		nonExistentPath := filepath.Join(os.TempDir(), "this-should-not-exist-12345")
		root, err := osutil.NewRoot(nonExistentPath)
		assert.Error(t, err, "Should return an error for a non-existent path")
		assert.Nil(t, root, "Should not return a Root instance on error")
	})

	t.Run("PathIsAFile", func(t *testing.T) {
		tempDir := setupTestDir(t)

		tempFile, err := os.CreateTemp(tempDir, "test-file-*")
		assert.NoError(t, err)
		tempFile.Close()

		root, err := osutil.NewRoot(tempFile.Name())
		assert.Error(t, err, "Should return an error when path is a file")
		assert.Contains(t, err.Error(), "is not a directory")
		assert.Nil(t, root, "Should not return a Root instance on error")
	})
}

func TestEnsure(t *testing.T) {
	tempDir := setupTestDir(t)
	root, err := osutil.NewRoot(tempDir)
	assert.NoError(t, err)

	t.Run("ValidPath", func(t *testing.T) {
		relPath := "safe/file.txt"
		fullPath, err := root.Ensure(relPath)
		assert.NoError(t, err)
		expectedPath := filepath.Join(tempDir, relPath)
		assert.Equal(t, expectedPath, fullPath)
	})

	t.Run("PathTraversalAttack", func(t *testing.T) {
		relPath := "../../../etc/passwd"
		fullPath, err := root.Ensure(relPath)
		assert.Error(t, err)
		assert.Empty(t, fullPath)
		assert.EqualError(t, err, "invalid path: '../../../etc/passwd' attempts to escape root directory")
	})

	t.Run("PathTraversalAttack by similar name", func(t *testing.T) {
		_, file := filepath.Split(tempDir)
		attackFile := fmt.Sprintf("../%s-wrong", file)

		ensured, err := root.Ensure(attackFile)
		assert.Error(t, err)
		assert.Equal(t, "", ensured)
	})

	t.Run("ValidAbsolutePath", func(t *testing.T) {
		absPath := filepath.Join(tempDir, "internal_dir", "safe_file.txt")

		fullPath, err := root.Ensure(absPath)

		assert.NoError(t, err)
		assert.Equal(t, absPath, fullPath)
	})

	t.Run("InvalidAbsolutePath_OutsideRoot", func(t *testing.T) {
		parentDir := filepath.Dir(tempDir)
		absPath := filepath.Join(parentDir, "unauthorized_file.txt")

		fullPath, err := root.Ensure(absPath)

		assert.Error(t, err)
		assert.Empty(t, fullPath)
		assert.Contains(t, err.Error(), "attempts to escape root directory")
	})

	t.Run("InvalidAbsolutePath_Traversal", func(t *testing.T) {
		rawAbsPath := fmt.Sprintf("%s%c..%cunauthorized_file.txt", tempDir, os.PathSeparator, os.PathSeparator)

		fullPath, err := root.Ensure(rawAbsPath)

		assert.Error(t, err)
		assert.Empty(t, fullPath)
		assert.Contains(t, err.Error(), "attempts to escape root directory")
	})

	t.Run("BlocksSymlinkEscapingRoot", func(t *testing.T) {
		// Create an external file completely outside the root
		externalDir := setupTestDir(t)
		secretFile := filepath.Join(externalDir, "secret.txt")
		err := os.WriteFile(secretFile, []byte("sensitive data"), 0644)
		assert.NoError(t, err)

		// Create a symlink INSIDE the root pointing to the EXTERNAL directory
		symlinkName := filepath.Join(tempDir, "malicious_link")
		err = os.Symlink(externalDir, symlinkName)
		assert.NoError(t, err)

		// Attempt to read the external file through the internal symlink
		attackPath := "malicious_link/secret.txt"

		fullPath, err := root.Ensure(attackPath)

		assert.Error(t, err, "Ensure must detect and block symlinks pointing outside root")
		assert.Empty(t, fullPath)
		assert.Contains(t, err.Error(), "attempts to escape root directory")
	})

	t.Run("AllowsNewFileCreation", func(t *testing.T) {
		// Proves that we did not break standard operations on non-existent files.
		newFilePath := "nested/dir/that/does/not/exist/yet.txt"

		fullPath, err := root.Ensure(newFilePath)

		assert.NoError(t, err, "Ensure must allow non-existent files to be validated")
		assert.Equal(t, filepath.Join(root.RootPath(), newFilePath), fullPath)
	})
}

func TestWriteFile(t *testing.T) {
	tempDir := setupTestDir(t)
	root, err := osutil.NewRoot(tempDir)
	assert.NoError(t, err)

	fileName := "test.txt"
	content := []byte("hello world")
	perm := os.FileMode(0644)

	err = root.WriteFile(fileName, content, perm)
	assert.NoError(t, err, "WriteFile should not return an error")

	fullPath := filepath.Join(tempDir, fileName)
	readContent, err := os.ReadFile(fullPath)
	assert.NoError(t, err)
	assert.Equal(t, content, readContent)
}

func TestRemove(t *testing.T) {
	tempDir := setupTestDir(t)
	root, err := osutil.NewRoot(tempDir)
	assert.NoError(t, err)

	t.Run("SuccessfulRemove", func(t *testing.T) {
		fileName := "to_be_removed.txt"
		filePath := filepath.Join(tempDir, fileName)
		err := os.WriteFile(filePath, []byte("delete me"), 0644)
		assert.NoError(t, err)
		assert.FileExists(t, filePath)

		err = root.Remove(fileName)
		assert.NoError(t, err)
		assert.NoFileExists(t, filePath)
	})

	t.Run("PathTraversalAttack", func(t *testing.T) {
		err := root.Remove("../../../etc/passwd")
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "attempts to escape root directory")
	})
}

func TestStat(t *testing.T) {
	tempDir := setupTestDir(t)
	root, err := osutil.NewRoot(tempDir)
	assert.NoError(t, err)

	t.Run("SuccessfulStat", func(t *testing.T) {
		fileName := "stat_me.txt"
		content := []byte("some data")
		filePath := filepath.Join(tempDir, fileName)
		err := os.WriteFile(filePath, content, 0644)
		assert.NoError(t, err)

		info, err := root.Stat(fileName)
		assert.NoError(t, err)
		assert.NotNil(t, info)
		assert.Equal(t, fileName, info.Name())
		assert.Equal(t, int64(len(content)), info.Size())
	})

	t.Run("PathTraversalAttack", func(t *testing.T) {
		info, err := root.Stat("../../../etc/passwd")
		assert.Error(t, err)
		assert.Nil(t, info)
		assert.Contains(t, err.Error(), "attempts to escape root directory")
	})

	t.Run("FileDoesNotExist", func(t *testing.T) {
		info, err := root.Stat("non_existent_file.txt")
		assert.Error(t, err)
		assert.True(t, os.IsNotExist(err))
		assert.Nil(t, info)
	})
}

func TestRoot_Ensure_DefaultIgnoresWorkingDir(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)

	dir := filepath.Join(base, "root")
	require.NoError(t, os.Mkdir(dir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "asset.js"), nil, 0o644))
	t.Chdir(base)

	root, err := osutil.NewRoot(dir)
	require.NoError(t, err)

	got, err := root.Ensure("root/asset.js")

	require.NoError(t, err)
	assert.Equal(t, filepath.Join(dir, "root", "asset.js"), got)
}

func TestRoot_Ensure_WorkingDir(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)

	rootDir := filepath.Join(base, "root")
	private := filepath.Join(rootDir, "private")
	require.NoError(t, os.MkdirAll(private, 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(base, "outside"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(base, "outside", "secret.js"), []byte("secret"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(private, "x.js"), []byte("x"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(base, "asset.js"), []byte("outside"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(rootDir, "asset.js"), []byte("inside"), 0o644))
	require.NoError(t, os.Symlink(filepath.Join(base, "outside", "secret.js"), filepath.Join(rootDir, "escape.js")))
	t.Chdir(base)

	options := map[string]osutil.RootOption{
		"fallback": osutil.WithWorkingDirFallback(),
		"first":    osutil.WithWorkingDirFirst(),
	}

	for name, option := range options {
		t.Run(name, func(t *testing.T) {
			root, err := osutil.NewRoot(rootDir, option)
			require.NoError(t, err)

			for _, path := range []string{"outside/secret.js", "root/escape.js", "root/../outside/secret.js", "../outside/secret.js"} {
				got, err := root.Ensure(path)

				assert.ErrorIs(t, err, osutil.ErrPathEscapesRoot, "path %q", path)
				assert.Empty(t, got, "path %q", path)
			}

			got, err := root.Ensure("asset.js")
			assert.NoError(t, err)
			assert.Equal(t, filepath.Join(rootDir, "asset.js"), got)

			got, err = root.Ensure("outside/missing.js")
			assert.NoError(t, err)
			assert.Equal(t, filepath.Join(rootDir, "outside", "missing.js"), got)

			t.Run("evaluation error is not an escape", func(t *testing.T) {
				if os.Geteuid() == 0 {
					t.Skip("root ignores directory permissions")
				}
				require.NoError(t, os.Chmod(private, 0o000))
				t.Cleanup(func() { assert.NoError(t, os.Chmod(private, 0o755)) })

				for _, path := range []string{"private/x.js", filepath.Join(private, "x.js")} {
					_, err := root.Ensure(path)

					assert.ErrorContains(t, err, "permission denied", "path %q", path)
					assert.NotErrorIs(t, err, osutil.ErrPathEscapesRoot, "path %q", path)
				}
			})
		})
	}
}

func TestRoot_Ensure_UnusableCandidateDoesNotStopTheLookup(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)

	rootDir := filepath.Join(base, "root")
	require.NoError(t, os.MkdirAll(filepath.Join(rootDir, "lib"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(rootDir, "locked"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(rootDir, "lib", "virt.js"), []byte("x"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(rootDir, "locked", "virt.js"), []byte("x"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(rootDir, "asset.js"), []byte("x"), 0o644))
	// Files where a candidate expects a directory.
	require.NoError(t, os.WriteFile(filepath.Join(base, "lib"), []byte("x"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(rootDir, "root"), []byte("x"), 0o644))
	require.NoError(t, os.Mkdir(filepath.Join(base, "locked"), 0o000))
	t.Cleanup(func() { assert.NoError(t, os.Chmod(filepath.Join(base, "locked"), 0o755)) })
	t.Chdir(base)

	options := map[string]osutil.RootOption{
		"fallback": osutil.WithWorkingDirFallback(),
		"first":    osutil.WithWorkingDirFirst(),
	}

	for name, option := range options {
		t.Run(name, func(t *testing.T) {
			root, err := osutil.NewRoot(rootDir, option)
			require.NoError(t, err)

			t.Run("working directory has a file named like a folder", func(t *testing.T) {
				got, err := root.Ensure("lib/virt.js")

				assert.NoError(t, err)
				assert.Equal(t, filepath.Join(rootDir, "lib", "virt.js"), got)
			})

			t.Run("working directory has an unreadable folder", func(t *testing.T) {
				if os.Geteuid() == 0 {
					t.Skip("root ignores directory permissions")
				}

				got, err := root.Ensure("locked/virt.js")

				assert.NoError(t, err)
				assert.Equal(t, filepath.Join(rootDir, "locked", "virt.js"), got)
			})

			t.Run("root has a file named like a folder", func(t *testing.T) {
				got, err := root.Ensure("root/asset.js")

				assert.NoError(t, err)
				assert.Equal(t, filepath.Join(rootDir, "asset.js"), got)
			})

			t.Run("unreadable working directory folder and nothing under the root", func(t *testing.T) {
				if os.Geteuid() == 0 {
					t.Skip("root ignores directory permissions")
				}

				got, err := root.Ensure("locked/missing.js")

				// Templates keep answering 500 for this, as before: only scripts reject it.
				if name == "fallback" {
					assert.NoError(t, err)
					assert.Equal(t, filepath.Join(rootDir, "locked", "missing.js"), got)
					return
				}
				assert.ErrorIs(t, err, osutil.ErrPathEscapesRoot)
				assert.Empty(t, got)
			})

			t.Run("neither spelling is usable", func(t *testing.T) {
				_, err := root.Ensure("root/missing.js")

				assert.ErrorContains(t, err, "not a directory")
				assert.NotErrorIs(t, err, osutil.ErrPathEscapesRoot)
			})
		})
	}
}

func TestRoot_Ensure_DirectoryIsNotAFile(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)

	rootDir := filepath.Join(base, "middleware")
	require.NoError(t, os.MkdirAll(filepath.Join(rootDir, "middleware", "a.tmpl"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(rootDir, "a.tmpl"), []byte("x"), 0o644))
	require.NoError(t, os.Mkdir(filepath.Join(base, "outside"), 0o755))
	t.Chdir(base)

	root, err := osutil.NewRoot(rootDir, osutil.WithWorkingDirFallback())
	require.NoError(t, err)

	got, err := root.Ensure("middleware/a.tmpl")
	assert.NoError(t, err)
	assert.Equal(t, filepath.Join(rootDir, "a.tmpl"), got)

	got, err = root.Ensure("outside")
	assert.NoError(t, err)
	assert.Equal(t, filepath.Join(rootDir, "outside"), got)
}

func TestRoot_Ensure_UnresolvablePathOutsideRoot(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)

	rootDir := filepath.Join(base, "root")
	require.NoError(t, os.Mkdir(rootDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(base, "file"), []byte("x"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(rootDir, "file"), []byte("x"), 0o644))
	require.NoError(t, os.Mkdir(filepath.Join(base, "locked"), 0o000))
	t.Cleanup(func() { assert.NoError(t, os.Chmod(filepath.Join(base, "locked"), 0o755)) })

	outside := []string{filepath.Join(base, "file", "x.js"), "../file/x.js"}
	if os.Geteuid() != 0 {
		outside = append(outside, filepath.Join(base, "locked", "x.js"), "../locked/x.js")
	}

	scripts, err := osutil.NewRoot(rootDir, osutil.WithWorkingDirFirst())
	require.NoError(t, err)

	for _, path := range outside {
		_, err := scripts.Ensure(path)
		assert.ErrorIs(t, err, osutil.ErrPathEscapesRoot, "path %q", path)
	}

	_, err = scripts.Ensure("file/x.js")
	assert.ErrorContains(t, err, "not a directory")
	assert.NotErrorIs(t, err, osutil.ErrPathEscapesRoot)

	for _, opts := range [][]osutil.RootOption{nil, {osutil.WithWorkingDirFallback()}} {
		root, err := osutil.NewRoot(rootDir, opts...)
		require.NoError(t, err)

		for _, path := range outside {
			_, err := root.Ensure(path)
			assert.ErrorContains(t, err, "path evaluation failed", "path %q", path)
			assert.NotErrorIs(t, err, osutil.ErrPathEscapesRoot, "path %q", path)
		}
	}
}

func TestRoot_Ensure_WorkingDirFolder(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)

	rootDir := filepath.Join(base, "middleware")
	require.NoError(t, os.MkdirAll(filepath.Join(rootDir, "dir"), 0o755))
	t.Chdir(base)

	scripts, err := osutil.NewRoot(rootDir, osutil.WithWorkingDirFirst())
	require.NoError(t, err)

	got, err := scripts.Ensure("middleware/dir")
	assert.NoError(t, err)
	assert.Equal(t, filepath.Join(rootDir, "dir"), got)

	templates, err := osutil.NewRoot(rootDir, osutil.WithWorkingDirFallback())
	require.NoError(t, err)

	got, err = templates.Ensure("middleware/dir")
	assert.NoError(t, err)
	assert.Equal(t, filepath.Join(rootDir, "middleware", "dir"), got)
}

func TestRoot_Ensure_RemovedWorkingDir(t *testing.T) {
	root, err := osutil.NewRoot(t.TempDir(), osutil.WithWorkingDirFirst())
	require.NoError(t, err)

	removed := t.TempDir()
	t.Chdir(removed)
	require.NoError(t, os.Remove(removed))
	if _, err := os.Getwd(); err == nil {
		t.Skip("the platform still reports a removed working directory")
	}

	got, err := root.Ensure("asset.js")

	assert.ErrorContains(t, err, "failed to get absolute path")
	assert.Empty(t, got)
}

// Templates loaded from the root before the working directory was consulted, so its removal must not break them.
func TestRoot_Ensure_RemovedWorkingDirFallback(t *testing.T) {
	rootDir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(rootDir, "asset.tmpl"), []byte("x"), 0o644))
	root, err := osutil.NewRoot(rootDir, osutil.WithWorkingDirFallback())
	require.NoError(t, err)

	removed := t.TempDir()
	t.Chdir(removed)
	require.NoError(t, os.Remove(removed))
	if _, err := os.Getwd(); err == nil {
		t.Skip("the platform still reports a removed working directory")
	}

	for _, name := range []string{"asset.tmpl", "missing.tmpl"} {
		got, err := root.Ensure(name)

		assert.NoError(t, err)
		assert.Equal(t, filepath.Join(rootDir, name), got)
	}
}

func TestRoot_Ensure_FallbackEscapeNamesWorkingDirFile(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)

	for _, dir := range []string{"root", "cwd", "other"} {
		require.NoError(t, os.Mkdir(filepath.Join(base, dir), 0o755))
	}
	secret := filepath.Join(base, "other", "y.tmpl")
	require.NoError(t, os.WriteFile(secret, []byte("x"), 0o644))
	t.Chdir(filepath.Join(base, "cwd"))

	root, err := osutil.NewRoot(filepath.Join(base, "root"), osutil.WithWorkingDirFallback())
	require.NoError(t, err)

	_, err = root.Ensure("../other/y.tmpl")

	assert.ErrorIs(t, err, osutil.ErrPathEscapesRoot)
	assert.EqualError(t, err, "invalid path: '"+secret+"' attempts to escape root directory")
}

// Template lookups must give the same path or error as the resolver shipped before the fallback mode.
func TestRoot_Ensure_FallbackMatchesShippedTemplateResolver(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)

	rootDir, cwd := filepath.Join(base, "templates"), filepath.Join(base, "cwd")
	for _, dir := range []string{"templates/sub", "templates/dir", "cwd/outside", "cwd/dir", "other"} {
		require.NoError(t, os.MkdirAll(filepath.Join(base, dir), 0o755))
	}
	for _, file := range []string{"templates/in.tmpl", "templates/sub/x.tmpl", "templates/file", "other/y.tmpl", "cwd/outside/secret.tmpl", "cwd/in.tmpl"} {
		require.NoError(t, os.WriteFile(filepath.Join(base, file), []byte("x"), 0o644))
	}
	require.NoError(t, os.Symlink(filepath.Join(base, "other", "y.tmpl"), filepath.Join(rootDir, "escape.tmpl")))
	require.NoError(t, os.Symlink(filepath.Join(base, "other", "y.tmpl"), filepath.Join(cwd, "link.tmpl")))
	require.NoError(t, os.Symlink(rootDir, filepath.Join(cwd, "templates")))
	require.NoError(t, os.Symlink("loop", filepath.Join(rootDir, "loop")))
	t.Chdir(cwd)

	plain, err := osutil.NewRoot(rootDir)
	require.NoError(t, err)
	fallback, err := osutil.NewRoot(rootDir, osutil.WithWorkingDirFallback())
	require.NoError(t, err)

	isFile := func(path string) bool {
		info, err := os.Stat(path)
		return err == nil && !info.IsDir()
	}
	shipped := func(path string) (string, error) {
		resolved, err := plain.Ensure(path)
		if filepath.IsAbs(path) || (err == nil && isFile(resolved)) {
			return resolved, err
		}
		if legacy, absErr := filepath.Abs(path); absErr == nil && isFile(legacy) {
			return plain.Ensure(legacy)
		}
		return resolved, err
	}

	for _, path := range []string{
		"in.tmpl", "sub/x.tmpl", "templates/in.tmpl", "templates/sub/x.tmpl", "missing.tmpl", "dir", "templates",
		"../other/y.tmpl", "../../nowhere.tmpl", "../cwd/in.tmpl", "outside/secret.tmpl", "outside/missing.tmpl",
		"link.tmpl", "escape.tmpl", "file/x.tmpl", "loop", "loop/x.tmpl", "",
		filepath.Join(rootDir, "in.tmpl"), filepath.Join(base, "other", "y.tmpl"),
	} {
		want, wantErr := shipped(path)
		got, gotErr := fallback.Ensure(path)

		assert.Equal(t, want, got, "path %q", path)
		assert.Equal(t, fmt.Sprint(wantErr), fmt.Sprint(gotErr), "path %q", path)
	}
}
