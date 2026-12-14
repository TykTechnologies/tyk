package remoteconfig

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mustObject(t *testing.T, s string) map[string]any {
	t.Helper()
	doc, err := DecodeObject(strings.NewReader(s))
	require.NoError(t, err)
	return doc
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return string(b)
}

// Test cases from RFC 7386, Appendix A, restricted to object targets and
// object patches (the endpoint only accepts objects).
func TestMergePatch_RFC7386(t *testing.T) {
	cases := []struct {
		target, patch, want string
	}{
		{`{"a":"b"}`, `{"a":"c"}`, `{"a":"c"}`},
		{`{"a":"b"}`, `{"b":"c"}`, `{"a":"b","b":"c"}`},
		{`{"a":"b"}`, `{"a":null}`, `{}`},
		{`{"a":"b","b":"c"}`, `{"a":null}`, `{"b":"c"}`},
		{`{"a":["b"]}`, `{"a":"c"}`, `{"a":"c"}`},
		{`{"a":"c"}`, `{"a":["b"]}`, `{"a":["b"]}`},
		{`{"a":{"b":"c"}}`, `{"a":{"b":"d","c":null}}`, `{"a":{"b":"d"}}`},
		{`{"a":[{"b":"c"}]}`, `{"a":[1]}`, `{"a":[1]}`},
		{`{"e":null}`, `{"a":1}`, `{"a":1,"e":null}`},
		{`{}`, `{"a":{"bb":{"ccc":null}}}`, `{"a":{"bb":{}}}`},
	}

	for _, tc := range cases {
		t.Run(tc.target+"+"+tc.patch, func(t *testing.T) {
			got := MergePatch(mustObject(t, tc.target), mustObject(t, tc.patch))
			assert.JSONEq(t, tc.want, mustJSON(t, got))
		})
	}
}

func TestMergePatch_DoesNotModifyInputs(t *testing.T) {
	target := mustObject(t, `{"a":{"b":1,"c":2},"d":3}`)
	patch := mustObject(t, `{"a":{"b":null,"x":9},"d":null}`)

	targetBefore := mustJSON(t, target)
	patchBefore := mustJSON(t, patch)

	got := MergePatch(target, patch)

	assert.JSONEq(t, `{"a":{"c":2,"x":9}}`, mustJSON(t, got))
	assert.JSONEq(t, targetBefore, mustJSON(t, target))
	assert.JSONEq(t, patchBefore, mustJSON(t, patch))
}

func TestMergePatch_NilTarget(t *testing.T) {
	got := MergePatch(nil, mustObject(t, `{"a":1}`))
	assert.JSONEq(t, `{"a":1}`, mustJSON(t, got))
}

func TestLeafPaths(t *testing.T) {
	doc := mustObject(t, `{"a":{"b":1,"c":{"d":null}},"e":[1,2],"f":{}}`)
	assert.Equal(t, []string{"a.b", "a.c.d", "e", "f"}, LeafPaths(doc))
	assert.Empty(t, LeafPaths(map[string]any{}))
}

func TestDiffPaths(t *testing.T) {
	a := mustObject(t, `{"same":1,"changed":1,"gone":1,"nested":{"x":1,"y":2},"list":[1,2],"type":{"k":1}}`)
	b := mustObject(t, `{"same":1,"changed":2,"added":1,"nested":{"x":1,"y":3},"list":[1,3],"type":"flat"}`)

	assert.Equal(t, []string{"added", "changed", "gone", "list", "nested.y", "type"}, DiffPaths(a, b))
	assert.Empty(t, DiffPaths(a, a))
}

func TestHasPathPrefix(t *testing.T) {
	assert.True(t, hasPathPrefix("storage", "storage"))
	assert.True(t, hasPathPrefix("storage.password", "storage"))
	assert.False(t, hasPathPrefix("storage_x", "storage"))
	assert.False(t, hasPathPrefix("stor", "storage"))
}

func TestDecodeObject(t *testing.T) {
	_, err := DecodeObject(strings.NewReader(`[1]`))
	assert.Error(t, err, "arrays are rejected")

	_, err = DecodeObject(strings.NewReader(`null`))
	assert.Error(t, err, "null is rejected")

	_, err = DecodeObject(strings.NewReader(`{"a":1} {"b":2}`))
	assert.Error(t, err, "trailing data is rejected")

	doc, err := DecodeObject(strings.NewReader(`{"big":9007199254740993}`))
	require.NoError(t, err)
	assert.Equal(t, `{"big":9007199254740993}`, mustJSON(t, doc), "numbers keep full precision")
}
