package remoteconfig

import (
	"reflect"
	"sort"
	"strings"
	"sync"

	"github.com/TykTechnologies/tyk/config"
)

// obfuscateTag marks secret fields in config.Config. The same tag drives the
// redaction of the /config inspection endpoint.
const (
	structViewerTag = "structviewer"
	obfuscateTag    = "obfuscate"
)

var configType = reflect.TypeOf(config.Config{})

// jsonName returns the JSON key of a struct field and whether the field is
// serialised at all.
func jsonName(f reflect.StructField) (string, bool) {
	if !f.IsExported() {
		return "", false
	}
	tag := strings.Split(f.Tag.Get("json"), ",")[0]
	if tag == "-" {
		return "", false
	}
	if tag == "" {
		return f.Name, true
	}
	return tag, true
}

// structFields maps the JSON keys of t to their field index, flattening
// anonymous embedded structs without a JSON name the way encoding/json does.
func structFields(t reflect.Type) map[string][]int {
	out := map[string][]int{}
	collectStructFields(t, nil, out)
	return out
}

func collectStructFields(t reflect.Type, index []int, out map[string][]int) {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		idx := append(append([]int{}, index...), i)

		if f.Anonymous && f.Tag.Get("json") == "" {
			ft := f.Type
			if ft.Kind() == reflect.Ptr {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				collectStructFields(ft, idx, out)
				continue
			}
		}

		name, ok := jsonName(f)
		if !ok {
			continue
		}
		if _, exists := out[name]; !exists {
			out[name] = idx
		}
	}
}

var (
	configFieldsOnce sync.Once
	configFields     map[string][]int
)

// configTopLevelFields returns the JSON keys of config.Config mapped to field indexes.
func configTopLevelFields() map[string][]int {
	configFieldsOnce.Do(func() {
		configFields = structFields(configType)
	})
	return configFields
}

// TopLevelKeys returns the sorted JSON keys of config.Config.
func TopLevelKeys() []string {
	fields := configTopLevelFields()
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

var (
	protectedOnce  sync.Once
	protectedPaths []string
)

// ProtectedPaths returns the dotted JSON paths of every config.Config field
// tagged `structviewer:"obfuscate"`. Those fields hold secrets and can never
// be changed through the remote config endpoint.
func ProtectedPaths() []string {
	protectedOnce.Do(func() {
		collectProtected(configType, "", map[reflect.Type]bool{}, &protectedPaths)
		sort.Strings(protectedPaths)
	})
	return protectedPaths
}

func collectProtected(t reflect.Type, prefix string, seen map[reflect.Type]bool, out *[]string) {
	if seen[t] {
		return
	}
	seen[t] = true
	defer delete(seen, t)

	for name, idx := range structFields(t) {
		f := t.FieldByIndex(idx)
		p := joinPath(prefix, name)

		if strings.EqualFold(f.Tag.Get(structViewerTag), obfuscateTag) {
			*out = append(*out, p)
			continue
		}

		ft := f.Type
		if ft.Kind() == reflect.Ptr {
			ft = ft.Elem()
		}
		if ft.Kind() == reflect.Struct {
			collectProtected(ft, p, seen, out)
		}
	}
}

// IsProtected reports whether path is, or lies beneath, a protected path.
func IsProtected(path string) bool {
	for _, p := range ProtectedPaths() {
		if hasPathPrefix(path, p) {
			return true
		}
	}
	return false
}

// fieldByJSONPath walks struct fields of v by JSON key. It returns false if
// the path leaves struct fields (for example it enters a map) or a key does
// not exist. v must be addressable for the returned value to be settable.
func fieldByJSONPath(v reflect.Value, path []string) (reflect.Value, bool) {
	for _, key := range path {
		for v.Kind() == reflect.Ptr {
			if v.IsNil() {
				return reflect.Value{}, false
			}
			v = v.Elem()
		}
		if v.Kind() != reflect.Struct {
			return reflect.Value{}, false
		}
		idx, ok := structFields(v.Type())[key]
		if !ok {
			return reflect.Value{}, false
		}
		v = v.FieldByIndex(idx)
	}
	return v, true
}
