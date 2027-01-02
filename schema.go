package uai

import (
	"encoding/json/v2"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
)

// JSONSchema202012 is the canonical JSON Schema draft URI stamped on all UAI schemas.
const JSONSchema202012 = "https://json-schema.org/draft/2020-12/schema"

// MaxJSONDepth caps JSON object and array nesting depth during validation.
const MaxJSONDepth = 64

// SchemaCustomizer mutates a compiled JSON Schema 2020-12 object before resolution.
type SchemaCustomizer func(*jsonschema.Schema)

// FalseSchema returns the canonical JSON Schema representation of boolean false
// (`additionalProperties: false`) for google/jsonschema-go.
func FalseSchema() *jsonschema.Schema {
	return &jsonschema.Schema{Not: &jsonschema.Schema{}}
}

// CompileInputSchema derives a strict JSON Schema 2020-12 input schema from t,
// enforcing additionalProperties: false, applying uai struct tag constraints
// and customizers, and resolving the schema for runtime validation.
func CompileInputSchema(t reflect.Type, customizers ...SchemaCustomizer) (*jsonschema.Schema, *jsonschema.Resolved, error) {
	t = derefType(t)
	if t.Kind() != reflect.Struct {
		return nil, nil, fmt.Errorf("input type %s must be a struct", t)
	}
	s, err := jsonschema.ForType(t, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("infer input schema for %s: %w", t, err)
	}
	s.Schema = JSONSchema202012
	if err := applyStructConstraints(t, s, true); err != nil {
		return nil, nil, err
	}
	for _, fn := range customizers {
		if fn != nil {
			fn(s)
		}
	}
	res, err := s.Resolve(&jsonschema.ResolveOptions{ValidateDefaults: true})
	if err != nil {
		return nil, nil, fmt.Errorf("resolve input schema for %s: %w", t, err)
	}
	return s, res, nil
}

// CompileOutputSchema derives a JSON Schema 2020-12 output schema from t.
// When projectable is true, required properties on the projected object (the
// item schema of a Page[T] or the root object) are trimmed to keepRequired so
// --fields projected structuredContent stays schema-valid.
func CompileOutputSchema(t reflect.Type, projectable bool, keepRequired []string, customizers ...SchemaCustomizer) (*jsonschema.Schema, *jsonschema.Resolved, error) {
	t = derefType(t)
	if t.Kind() != reflect.Struct {
		return nil, nil, fmt.Errorf("output type %s must be a struct", t)
	}
	s, err := jsonschema.ForType(t, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("infer output schema for %s: %w", t, err)
	}
	s.Schema = JSONSchema202012
	if err := applyStructConstraints(t, s, false); err != nil {
		return nil, nil, err
	}
	if projectable {
		target := projectionTargetSchema(s, isPageType(t))
		if target != nil {
			keep := make([]string, 0, len(keepRequired))
			for _, req := range target.Required {
				if slices.Contains(keepRequired, req) {
					keep = append(keep, req)
				}
			}
			target.Required = keep
		}
	}
	for _, fn := range customizers {
		if fn != nil {
			fn(s)
		}
	}
	res, err := s.Resolve(&jsonschema.ResolveOptions{ValidateDefaults: true})
	if err != nil {
		return nil, nil, fmt.Errorf("resolve output schema for %s: %w", t, err)
	}
	return s, res, nil
}

// ErrorSchema returns the canonical compiled JSON Schema 2020-12 for ErrorEnvelope.
func ErrorSchema() (*jsonschema.Schema, *jsonschema.Resolved, error) {
	return CompileOutputSchema(reflect.TypeFor[ErrorEnvelope](), false, nil, func(s *jsonschema.Schema) {
		s.Title = "UAI Error Envelope"
		if ec, ok := s.Properties["error_code"]; ok {
			enum := make([]any, 0, len(allErrorCodes))
			for _, code := range allErrorCodes {
				enum = append(enum, string(code))
			}
			ec.Enum = enum
		}
	})
}

// DryRunSchema returns the canonical compiled JSON Schema 2020-12 for DryRunResult.
func DryRunSchema() (*jsonschema.Schema, *jsonschema.Resolved, error) {
	return CompileOutputSchema(reflect.TypeFor[DryRunResult](), false, nil, func(s *jsonschema.Schema) {
		s.Title = "UAI Dry-Run Result"
	})
}

type cachedInputSchema struct {
	schema   *jsonschema.Schema
	resolved *jsonschema.Resolved
}

var inputSchemaCache sync.Map // map[reflect.Type]cachedInputSchema

// ValidateInput validates a typed Go input struct against its compiled JSON
// Schema 2020-12 and uai tag constraints, letting pure Go SDK methods enforce
// the exact same input contract as CLI, MCP, and HTTP surfaces.
func ValidateInput[T any](in T) error {
	t := reflect.TypeFor[T]()
	v := reflect.ValueOf(in)
	if t.Kind() == reflect.Pointer && (!v.IsValid() || v.IsNil()) {
		return UsageError("input must not be nil")
	}
	entry, ok := inputSchemaCache.Load(t)
	if !ok {
		schema, resolved, err := CompileInputSchema(t)
		if err != nil {
			return RuntimeError("compile input schema", err)
		}
		entry, _ = inputSchemaCache.LoadOrStore(t, cachedInputSchema{schema: schema, resolved: resolved})
	}
	cached, _ := entry.(cachedInputSchema)
	raw, err := json.Marshal(in)
	if err != nil {
		return UsageError("encode input struct")
	}
	decoded, err := DecodeExactJSON(raw)
	if err != nil {
		return UsageError("decode input struct")
	}
	return ValidateValue(cached.schema, cached.resolved, decoded)
}

// ValidateValue enforces JSON nesting depth (<= MaxJSONDepth), resolved JSON
// Schema 2020-12 validation, and explicit UAI format checks, returning a
// redacted *Error (CodeUsage) with JSON Pointer field errors.
func ValidateValue(s *jsonschema.Schema, res *jsonschema.Resolved, value any) error {
	if err := checkJSONDepth(value, 0); err != nil {
		return UsageError("invalid input payload", FieldError{Pointer: "", Message: err.Error()})
	}
	var fields []FieldError
	if err := res.Validate(value); err != nil {
		ptr, msg := parseSchemaErr(err)
		fields = append(fields, FieldError{Pointer: ptr, Message: msg})
	}
	fields = append(fields, validateFormats(s, value, "")...)
	if len(fields) > 0 {
		return UsageError("input validation failed", fields...)
	}
	return nil
}

// AllowedFieldSet returns the set of projectable JSON property names for an
// output schema (Page.items properties for paged responses, or root properties).
func AllowedFieldSet(s *jsonschema.Schema) map[string]struct{} {
	return extractAllowedFields(s, looksLikePageSchema(s))
}

func extractAllowedFields(s *jsonschema.Schema, isPaged bool) map[string]struct{} {
	target := projectionTargetSchema(s, isPaged)
	if target == nil || len(target.Properties) == 0 {
		return nil
	}
	out := make(map[string]struct{}, len(target.Properties))
	for name := range target.Properties {
		out[name] = struct{}{}
	}
	return out
}

func looksLikePageSchema(s *jsonschema.Schema) bool {
	if s == nil || s.Properties == nil {
		return false
	}
	itemsProp, hasItems := s.Properties["items"]
	_, hasLimit := s.Properties["limit"]
	_, hasTrunc := s.Properties["truncated"]
	return hasItems && hasLimit && hasTrunc && itemsProp != nil && itemsProp.Items != nil && effectiveSchemaType(itemsProp.Items) == "object"
}

func projectionTargetSchema(s *jsonschema.Schema, isPaged bool) *jsonschema.Schema {
	if s == nil {
		return nil
	}
	if isPaged {
		if itemsProp, ok := s.Properties["items"]; ok && itemsProp != nil && itemsProp.Items != nil && effectiveSchemaType(itemsProp.Items) == "object" {
			return itemsProp.Items
		}
	}
	return s
}

func derefType(t reflect.Type) reflect.Type {
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t
}

func applyStructConstraints(t reflect.Type, s *jsonschema.Schema, strictObjects bool) error {
	return applyStructConstraintsVisited(t, s, strictObjects, make(map[reflect.Type]bool))
}

func applyStructConstraintsVisited(t reflect.Type, s *jsonschema.Schema, strictObjects bool, visited map[reflect.Type]bool) error {
	t = derefType(t)
	if t == nil || s == nil || t.Kind() != reflect.Struct {
		return nil
	}
	if visited[t] {
		return nil
	}
	visited[t] = true
	defer delete(visited, t)

	if strictObjects && s.AdditionalProperties == nil {
		s.AdditionalProperties = FalseSchema()
	}
	for f := range t.Fields() {
		if err := applyFieldConstraint(f, s, strictObjects, visited); err != nil {
			return err
		}
	}
	return nil
}

func applyFieldConstraint(f reflect.StructField, s *jsonschema.Schema, strictObjects bool, visited map[reflect.Type]bool) error {
	if !f.IsExported() {
		return nil
	}
	if f.Anonymous {
		return applyStructConstraintsVisited(f.Type, s, strictObjects, visited)
	}
	propName := jsonFieldName(f)
	if propName == "" || propName == "-" {
		return nil
	}
	prop, ok := s.Properties[propName]
	if !ok || prop == nil {
		return nil
	}
	if tag := f.Tag.Get("uai"); tag != "" {
		if err := applyUAITag(prop, tag); err != nil {
			return fmt.Errorf("field %s uai tag: %w", f.Name, err)
		}
	}
	return applyTypeConstraints(f.Type, prop, strictObjects, visited)
}

func applyTypeConstraints(ft reflect.Type, prop *jsonschema.Schema, strictObjects bool, visited map[reflect.Type]bool) error {
	ft = derefType(ft)
	if ft == nil || prop == nil {
		return nil
	}
	switch ft.Kind() {
	case reflect.Struct:
		if ft != reflect.TypeFor[time.Time]() {
			return applyStructConstraintsVisited(ft, prop, strictObjects, visited)
		}
	case reflect.Slice, reflect.Array:
		if prop.Items != nil {
			return applyTypeConstraints(ft.Elem(), prop.Items, strictObjects, visited)
		}
	case reflect.Map:
		if prop.AdditionalProperties != nil {
			return applyTypeConstraints(ft.Elem(), prop.AdditionalProperties, strictObjects, visited)
		}
	}
	return nil
}

func jsonFieldName(f reflect.StructField) string {
	raw := f.Tag.Get("json")
	if raw == "-" {
		return "-"
	}
	if name, _, ok := strings.Cut(raw, ","); ok {
		if name != "" {
			return name
		}
		return f.Name
	}
	if raw != "" {
		return raw
	}
	return f.Name
}

// applyUAITag parses semicolon-separated key=value directives in `uai:"..."`.
// Supported keys: title, enum (pipe-separated), pattern, format, min, max,
// minlen, maxlen, default, example, deprecated, nonnull.
func applyUAITag(prop *jsonschema.Schema, tag string) error {
	for rawPart := range strings.SplitSeq(tag, ";") {
		part := strings.TrimSpace(rawPart)
		if part == "" {
			continue
		}
		if part == "deprecated" {
			prop.Deprecated = true
			continue
		}
		if part == "nonnull" {
			normalizeNonNullArray(prop)
			continue
		}
		if part == "nonsecret" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			return fmt.Errorf("invalid directive %q (expected key=value)", part)
		}
		if err := applyUAIDirective(prop, strings.TrimSpace(k), strings.TrimSpace(v)); err != nil {
			return err
		}
	}
	return nil
}

func normalizeNonNullArray(prop *jsonschema.Schema) {
	if slices.Contains(prop.Types, "array") {
		prop.Types = nil
		prop.Type = "array"
	}
}

func applyUAIDirective(prop *jsonschema.Schema, k, v string) error {
	switch k {
	case "title":
		prop.Title = v
	case "pattern":
		prop.Pattern = v
	case "format":
		prop.Format = v
	case "enum":
		parts := strings.Split(v, "|")
		vals := make([]any, 0, len(parts))
		for _, p := range parts {
			vals = append(vals, coerceTagExample(prop, p))
		}
		prop.Enum = vals
	case "min":
		n, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return fmt.Errorf("parse min %q: %w", v, err)
		}
		prop.Minimum = new(n)
	case "max":
		n, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return fmt.Errorf("parse max %q: %w", v, err)
		}
		prop.Maximum = new(n)
	case "minlen":
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("parse minlen %q: %w", v, err)
		}
		prop.MinLength = new(n)
	case "maxlen":
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("parse maxlen %q: %w", v, err)
		}
		prop.MaxLength = new(n)
	case "default":
		raw, err := marshalTagScalar(prop, v)
		if err != nil {
			return fmt.Errorf("encode default %q: %w", v, err)
		}
		prop.Default = raw
	case "example":
		prop.Examples = append(prop.Examples, coerceTagExample(prop, v))
	default:
		return fmt.Errorf("unsupported uai schema directive %q", k)
	}
	return nil
}

func effectiveSchemaType(prop *jsonschema.Schema) string {
	if prop == nil {
		return "string"
	}
	if prop.Type != "" {
		return prop.Type
	}
	for _, t := range prop.Types {
		if t != "null" {
			return t
		}
	}
	return "string"
}

func coerceTagExample(prop *jsonschema.Schema, v string) any {
	switch effectiveSchemaType(prop) {
	case "integer":
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			return n
		}
	case "number":
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			return f
		}
	case "boolean":
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return v
}

func marshalTagScalar(prop *jsonschema.Schema, v string) ([]byte, error) {
	return json.Marshal(coerceTagExample(prop, v))
}
