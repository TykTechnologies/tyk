package remoteconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"sort"
	"strings"

	"github.com/TykTechnologies/tyk/cli/linter"
	"github.com/TykTechnologies/tyk/config"
	"github.com/TykTechnologies/tyk/internal/service/gojsonschema"
)

// Error codes shared by every component implementing the contract.
const (
	CodeInvalidJSON          = "invalid_json"
	CodeUnknownField         = "unknown_field"
	CodeSchemaViolation      = "schema_violation"
	CodeForbidden            = "forbidden"
	CodeApplyInProgress      = "apply_in_progress"
	CodePayloadTooLarge      = "payload_too_large"
	CodeUnsupportedMediaType = "unsupported_media_type"
	CodeProtectedField       = "protected_field"
	CodeRestartRequired      = "restart_required"
	CodeApplyFailed          = "apply_failed"
	CodePersistFailed        = "persist_failed"
)

// kvPrefixes are the secret-store reference schemes the gateway resolves.
// file:// is left out on purpose: it is also a legitimate URL scheme.
var kvPrefixes = []string{"env://", "secrets://", "consul://", "vault://"}

// Detail points at one offending field.
type Detail struct {
	Field  string `json:"field"`
	Reason string `json:"reason"`
}

// Error is a contract error with its HTTP status.
type Error struct {
	HTTPStatus int      `json:"-"`
	Status     string   `json:"status"`
	Code       string   `json:"code"`
	Message    string   `json:"message"`
	Details    []Detail `json:"details,omitempty"`
}

func (e *Error) Error() string {
	return e.Code + ": " + e.Message
}

// NewError builds a contract error.
func NewError(status int, code, message string, details ...Detail) *Error {
	return &Error{HTTPStatus: status, Status: "error", Code: code, Message: message, Details: details}
}

// DecodeObject decodes a JSON object, keeping numbers exact.
func DecodeObject(r io.Reader) (map[string]any, error) {
	dec := json.NewDecoder(r)
	dec.UseNumber()

	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	if doc == nil {
		return nil, errors.New("expected a JSON object")
	}
	if dec.More() {
		return nil, errors.New("unexpected data after the JSON object")
	}
	return doc, nil
}

// ToMap converts v to a generic JSON object, keeping numbers exact.
func ToMap(v any) (map[string]any, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return DecodeObject(bytes.NewReader(data))
}

// CheckPatch rejects a patch that touches a protected field or carries a
// secret-store reference. Keys set to null are removals and always allowed:
// protected fields can never be stored as overrides in the first place.
func CheckPatch(patch map[string]any) *Error {
	var details []Detail

	for _, path := range LeafPaths(patch) {
		if v, _ := lookup(patch, path); v == nil {
			continue
		}
		if IsProtected(path) {
			details = append(details, Detail{Field: path, Reason: "secret fields cannot be changed remotely"})
		}
	}
	collectKVReferences("", patch, &details)

	if len(details) > 0 {
		sortDetails(details)
		return NewError(http.StatusUnprocessableEntity, CodeProtectedField, "the patch changes protected fields", details...)
	}
	return nil
}

func collectKVReferences(path string, v any, details *[]Detail) {
	switch t := v.(type) {
	case map[string]any:
		for k, child := range t {
			collectKVReferences(joinPath(path, k), child, details)
		}
	case []any:
		for i, child := range t {
			collectKVReferences(fmt.Sprintf("%s[%d]", path, i), child, details)
		}
	case string:
		for _, prefix := range kvPrefixes {
			if strings.HasPrefix(t, prefix) {
				*details = append(*details, Detail{Field: path, Reason: "secret store references (" + prefix + ") are not allowed"})
				return
			}
		}
	}
}

func lookup(doc map[string]any, path string) (any, bool) {
	var cur any = doc
	for _, key := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		if cur, ok = m[key]; !ok {
			return nil, false
		}
	}
	return cur, true
}

// ValidateSchema checks the overrides document against the embedded config
// schema. Unknown keys are not reported here; the strict decode in
// BuildCandidate is the authority on which keys exist.
func ValidateSchema(doc map[string]any) *Error {
	result, err := gojsonschema.Validate(
		gojsonschema.NewBytesLoader(linter.ConfigSchema),
		gojsonschema.NewGoLoader(doc),
	)
	if err != nil {
		return NewError(http.StatusBadRequest, CodeSchemaViolation, "schema validation failed: "+err.Error())
	}

	var details []Detail
	for _, re := range result.Errors() {
		if re.Type() == "additional_property_not_allowed" {
			continue
		}
		details = append(details, Detail{Field: strings.TrimPrefix(re.Field(), "(root)."), Reason: re.Description()})
	}
	if len(details) > 0 {
		sortDetails(details)
		return NewError(http.StatusBadRequest, CodeSchemaViolation, "the configuration does not match the schema", details...)
	}
	return nil
}

// BuildCandidate returns baseline with overrides applied. Only the top-level
// fields named in overrides are replaced, each by a fresh copy, so baseline
// is never modified and fields that are not overridden keep their exact
// value, including state that does not survive JSON (unexported and
// json:"-" fields). Unknown keys are rejected.
func BuildCandidate(baseline config.Config, overrides map[string]any) (config.Config, *Error) {
	candidate := baseline
	rv := reflect.ValueOf(&candidate).Elem()
	fields := configTopLevelFields()

	keys := make([]string, 0, len(overrides))
	for k := range overrides {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, key := range keys {
		idx, ok := fields[key]
		if !ok {
			return candidate, NewError(http.StatusBadRequest, CodeUnknownField, "unknown configuration field",
				Detail{Field: key, Reason: "not a configuration field"})
		}

		field := rv.FieldByIndex(idx)
		fresh := reflect.New(field.Type())
		if err := jsonCopy(field.Interface(), fresh.Interface()); err != nil {
			return candidate, NewError(http.StatusBadRequest, CodeSchemaViolation, "field cannot be overridden",
				Detail{Field: key, Reason: err.Error()})
		}

		raw, err := json.Marshal(overrides[key])
		if err != nil {
			return candidate, NewError(http.StatusBadRequest, CodeInvalidJSON, err.Error(), Detail{Field: key})
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(fresh.Interface()); err != nil {
			return candidate, decodeError(key, err)
		}

		field.Set(fresh.Elem())
	}

	return candidate, nil
}

func decodeError(key string, err error) *Error {
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &typeErr) {
		field := key
		if typeErr.Field != "" {
			field = key + "." + typeErr.Field
		}
		return NewError(http.StatusBadRequest, CodeSchemaViolation, "invalid value type",
			Detail{Field: field, Reason: "expected " + typeErr.Type.String() + ", got " + typeErr.Value})
	}

	const unknownPrefix = "json: unknown field "
	if msg := err.Error(); strings.HasPrefix(msg, unknownPrefix) {
		name := strings.Trim(strings.TrimPrefix(msg, unknownPrefix), `"`)
		return NewError(http.StatusBadRequest, CodeUnknownField, "unknown configuration field",
			Detail{Field: key + "." + name, Reason: "not a configuration field"})
	}

	return NewError(http.StatusBadRequest, CodeSchemaViolation, "invalid value", Detail{Field: key, Reason: err.Error()})
}

// jsonCopy deep-copies src into dst through JSON.
func jsonCopy(src, dst any) error {
	data, err := json.Marshal(src)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, dst)
}

// Plan is a validated change, ready to be applied.
type Plan struct {
	// Overrides is the overrides document to persist.
	Overrides map[string]any
	// Config is the live configuration with the change applied.
	Config config.Config
	// Applied lists the changed dotted paths.
	Applied []string
	// Touched lists the top-level keys copied from the candidate.
	Touched []string
}

// Prepare validates moving from the current overrides to next and returns the
// configuration to apply. Every field outside the touched keys keeps its live
// value, and protected fields always keep their live value.
func Prepare(live, baseline config.Config, current, next map[string]any) (*Plan, *Error) {
	if err := ValidateSchema(next); err != nil {
		return nil, err
	}

	prev, cerr := BuildCandidate(baseline, current)
	if cerr != nil {
		// The stored overrides were valid when saved; treat as a server error.
		return nil, NewError(http.StatusInternalServerError, CodeApplyFailed, "stored overrides are no longer valid: "+cerr.Message, cerr.Details...)
	}

	candidate, cerr := BuildCandidate(baseline, next)
	if cerr != nil {
		return nil, cerr
	}

	prevMap, err := ToMap(prev)
	if err != nil {
		return nil, NewError(http.StatusInternalServerError, CodeApplyFailed, err.Error())
	}
	nextMap, err := ToMap(candidate)
	if err != nil {
		return nil, NewError(http.StatusInternalServerError, CodeApplyFailed, err.Error())
	}

	changed := DiffPaths(prevMap, nextMap)
	if cold := ColdPaths(changed); len(cold) > 0 {
		details := make([]Detail, 0, len(cold))
		for _, p := range cold {
			details = append(details, Detail{Field: p, Reason: "read only at start-up; a restart is needed to change it"})
		}
		return nil, NewError(http.StatusUnprocessableEntity, CodeRestartRequired, "the patch changes fields that need a restart", details...)
	}

	touched := touchedKeys(current, next)
	final, err := compose(live, candidate, touched)
	if err != nil {
		return nil, NewError(http.StatusInternalServerError, CodeApplyFailed, err.Error())
	}

	if changed == nil {
		changed = []string{}
	}
	return &Plan{Overrides: next, Config: final, Applied: changed, Touched: touched}, nil
}

// PrepareStartup builds the configuration to start with from baseline and
// the persisted overrides. Cold fields are allowed here because the gateway
// has not started yet; protected fields are not.
func PrepareStartup(baseline config.Config, overrides map[string]any) (config.Config, *Error) {
	if err := CheckPatch(overrides); err != nil {
		return baseline, err
	}
	if err := ValidateSchema(overrides); err != nil {
		return baseline, err
	}
	return BuildCandidate(baseline, overrides)
}

func touchedKeys(a, b map[string]any) []string {
	set := map[string]struct{}{}
	for k := range a {
		set[k] = struct{}{}
	}
	for k := range b {
		set[k] = struct{}{}
	}
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// compose copies the touched fields of candidate onto live. A Hot top-level
// field is copied whole; for a Cold top-level field only its Hot nested
// fields are copied (Prepare has already rejected any Cold change). Protected
// fields are then restored from live.
func compose(live, candidate config.Config, touched []string) (config.Config, error) {
	final := live
	dst := reflect.ValueOf(&final).Elem()
	src := reflect.ValueOf(&candidate).Elem()

	copyPath := func(path string) error {
		keys := strings.Split(path, ".")
		from, ok := fieldByJSONPath(src, keys)
		if !ok {
			return fmt.Errorf("cannot resolve %s", path)
		}
		to, ok := fieldByJSONPath(dst, keys)
		if !ok {
			return fmt.Errorf("cannot resolve %s", path)
		}
		fresh := reflect.New(to.Type())
		if err := jsonCopy(from.Interface(), fresh.Interface()); err != nil {
			return fmt.Errorf("copy %s: %w", path, err)
		}
		to.Set(fresh.Elem())
		return nil
	}

	for _, key := range touched {
		if gatewayClasses[key] == Hot {
			if err := copyPath(key); err != nil {
				return live, err
			}
			continue
		}
		for _, nested := range hotNestedPaths(key) {
			if err := copyPath(nested); err != nil {
				return live, err
			}
		}
	}

	liveV := reflect.ValueOf(&live).Elem()
	for _, p := range ProtectedPaths() {
		keys := strings.Split(p, ".")
		from, ok := fieldByJSONPath(liveV, keys)
		if !ok {
			continue
		}
		if to, ok := fieldByJSONPath(dst, keys); ok {
			to.Set(from)
		}
	}

	return final, nil
}

// Redact replaces the value of every protected path present in doc.
func Redact(doc map[string]any) map[string]any {
	for _, p := range ProtectedPaths() {
		redactPath(doc, strings.Split(p, "."))
	}
	return doc
}

const redacted = "*REDACTED*"

func redactPath(doc map[string]any, keys []string) {
	v, ok := doc[keys[0]]
	if !ok {
		return
	}
	if len(keys) > 1 {
		if m, ok := v.(map[string]any); ok {
			redactPath(m, keys[1:])
		}
		return
	}
	if isEmptyJSON(v) {
		return
	}
	doc[keys[0]] = redacted
}

func isEmptyJSON(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case string:
		return t == ""
	case map[string]any:
		return len(t) == 0
	case []any:
		return len(t) == 0
	}
	return false
}

func sortDetails(d []Detail) {
	sort.Slice(d, func(i, j int) bool { return d[i].Field < d[j].Field })
}
