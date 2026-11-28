// Package remoteconfig holds the component-independent logic behind the
// test-only remote configuration endpoint: JSON Merge Patch handling,
// overrides persistence, field classification and candidate building.
//
// The HTTP endpoint itself is compiled into the gateway only with the
// `remoteconfig` build tag. This package is always compiled so that its
// logic is unit-tested in every build, but nothing references it from an
// untagged gateway.
package remoteconfig

import (
	"reflect"
	"sort"
)

// MergePatch applies patch to target following RFC 7386 (JSON Merge Patch)
// and returns the result. Neither input is modified.
//
//   - a null value removes the key;
//   - an object value is merged recursively;
//   - any other value (including arrays) replaces the target value.
func MergePatch(target, patch map[string]any) map[string]any {
	out := make(map[string]any, len(target)+len(patch))
	for k, v := range target {
		out[k] = v
	}

	for k, pv := range patch {
		if pv == nil {
			delete(out, k)
			continue
		}

		pm, ok := pv.(map[string]any)
		if !ok {
			out[k] = pv
			continue
		}

		tm, _ := out[k].(map[string]any)
		out[k] = MergePatch(tm, pm)
	}

	return out
}

// LeafPaths returns the sorted dotted paths of every non-object value in doc.
// An empty object is reported as a leaf. Null values are included, so the
// paths of a merge patch include the keys it removes.
func LeafPaths(doc map[string]any) []string {
	var paths []string
	collectLeafPaths("", doc, &paths)
	sort.Strings(paths)
	return paths
}

func collectLeafPaths(prefix string, doc map[string]any, paths *[]string) {
	for k, v := range doc {
		p := joinPath(prefix, k)
		if m, ok := v.(map[string]any); ok && len(m) > 0 {
			collectLeafPaths(p, m, paths)
			continue
		}
		*paths = append(*paths, p)
	}
}

// DiffPaths returns the sorted dotted paths whose values differ between a
// and b. Objects present on both sides are compared recursively; any other
// difference is reported at the path where it occurs.
func DiffPaths(a, b map[string]any) []string {
	var paths []string
	collectDiffPaths("", a, b, &paths)
	sort.Strings(paths)
	return paths
}

func collectDiffPaths(prefix string, a, b map[string]any, paths *[]string) {
	for k, av := range a {
		p := joinPath(prefix, k)
		bv, ok := b[k]
		if !ok {
			*paths = append(*paths, p)
			continue
		}

		am, aIsMap := av.(map[string]any)
		bm, bIsMap := bv.(map[string]any)
		if aIsMap && bIsMap {
			collectDiffPaths(p, am, bm, paths)
			continue
		}

		if !reflect.DeepEqual(av, bv) {
			*paths = append(*paths, p)
		}
	}

	for k := range b {
		if _, ok := a[k]; !ok {
			*paths = append(*paths, joinPath(prefix, k))
		}
	}
}

func joinPath(prefix, key string) string {
	if prefix == "" {
		return key
	}
	return prefix + "." + key
}

// hasPathPrefix reports whether path equals prefix or lies beneath it.
func hasPathPrefix(path, prefix string) bool {
	return path == prefix || (len(path) > len(prefix) && path[:len(prefix)] == prefix && path[len(prefix)] == '.')
}
