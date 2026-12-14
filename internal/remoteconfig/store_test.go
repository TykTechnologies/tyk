package remoteconfig

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStore(t *testing.T) {
	dir := t.TempDir()
	s := NewStore(filepath.Join(dir, "overrides.json"))
	assert.Equal(t, filepath.Join(dir, "overrides.json"), s.Path())

	doc, err := s.Load()
	require.NoError(t, err, "a missing file is an empty document")
	assert.Empty(t, doc)

	want := mustObject(t, `{"enable_jsvm":true,"http_server_options":{"enable_websockets":true},"big":9007199254740993}`)
	require.NoError(t, s.Save(want))

	got, err := s.Load()
	require.NoError(t, err)
	assert.JSONEq(t, mustJSON(t, want), mustJSON(t, got))

	if runtime.GOOS != "windows" {
		info, err := os.Stat(s.Path())
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 1, "no temporary files are left behind")

	require.NoError(t, s.Clear())
	_, err = os.Stat(s.Path())
	assert.True(t, os.IsNotExist(err))
	require.NoError(t, s.Clear(), "clearing a missing file is not an error")
}

func TestStore_CorruptFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "overrides.json")
	require.NoError(t, os.WriteFile(path, []byte("{not json"), 0o600))

	_, err := NewStore(path).Load()
	assert.Error(t, err)
}

func TestStore_SaveFailsInMissingDir(t *testing.T) {
	s := NewStore(filepath.Join(t.TempDir(), "missing", "overrides.json"))
	assert.Error(t, s.Save(map[string]any{"a": 1}))
}
