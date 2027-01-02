package uai

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"uuid"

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

func checkJSONDepth(v any, depth int) error {
	if depth > MaxJSONDepth {
		return fmt.Errorf("JSON nesting depth exceeds maximum of %d", MaxJSONDepth)
	}
	switch x := v.(type) {
	case map[string]any: //allow:dynamic-map schema-less JSON AST traversal
		for _, child := range x {
			if err := checkJSONDepth(child, depth+1); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range x {
			if err := checkJSONDepth(child, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateFormats(s *jsonschema.Schema, v any, pointer string) []FieldError {
	if s == nil || v == nil {
		return nil
	}
	var errs []FieldError
	if str, ok := v.(string); ok && s.Format != "" {
		if err := validateFormatString(s.Format, str); err != nil {
			errs = append(errs, FieldError{Pointer: pointer, Message: err.Error()})
		}
	}
	if obj, ok := v.(map[string]any); ok && len(s.Properties) > 0 { //allow:dynamic-map schema-less JSON AST validation
		keys := make([]string, 0, len(s.Properties))
		for k := range s.Properties {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if child, exists := obj[k]; exists {
				errs = append(errs, validateFormats(s.Properties[k], child, pointer+"/"+escapeJSONPointer(k))...)
			}
		}
	}
	if arr, ok := v.([]any); ok && s.Items != nil {
		for i, elem := range arr {
			errs = append(errs, validateFormats(s.Items, elem, pointer+"/"+strconv.Itoa(i))...)
		}
	}
	return errs
}

func validateFormatString(format, val string) error {
	switch format {
	case "date-time":
		if _, err := time.Parse(time.RFC3339, val); err != nil {
			return errors.New("must be a valid RFC 3339 date-time")
		}
	case "date":
		if _, err := time.Parse(time.DateOnly, val); err != nil {
			return errors.New("must be a valid YYYY-MM-DD date")
		}
	case "uuid":
		if _, err := uuid.Parse(val); err != nil {
			return errors.New("must be a valid UUID")
		}
	case "uri":
		u, err := url.ParseRequestURI(val)
		if err != nil || u.Scheme == "" {
			return errors.New("must be a valid absolute URI")
		}
	case "email":
		if _, err := mail.ParseAddress(val); err != nil {
			return errors.New("must be a valid email address")
		}
	}
	return nil
}

func escapeJSONPointer(token string) string {
	token = strings.ReplaceAll(token, "~", "~0")
	return strings.ReplaceAll(token, "/", "~1")
}

// DecodeExactJSON decodes a JSON payload into native Go trees while preserving
// exact 64-bit integer precision (int64/uint64) instead of lossy float64.
func DecodeExactJSON(raw []byte) (any, error) {
	dec := jsontext.NewDecoder(bytes.NewReader(raw))
	val, err := decodeExactValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if tok, err := dec.ReadToken(); err != io.EOF {
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("unexpected trailing JSON token %v", tok.Kind())
	}
	return val, nil
}

// DecodeExactJSONObject decodes a JSON object into a dynamic map while
// preserving 64-bit integers and rejecting non-object values (including null).
func DecodeExactJSONObject(raw []byte) (map[string]any, error) { //allow:dynamic-map schema-less JSON AST object boundary
	val, err := DecodeExactJSON(raw)
	if err != nil {
		return nil, err
	}
	obj, ok := val.(map[string]any) //allow:dynamic-map schema-less JSON AST object boundary
	if !ok || obj == nil {
		return nil, errors.New("expected a JSON object")
	}
	return obj, nil
}

func decodeExactValue(dec *jsontext.Decoder, depth int) (any, error) {
	if depth > MaxJSONDepth {
		return nil, fmt.Errorf("JSON nesting depth exceeds maximum of %d", MaxJSONDepth)
	}
	tok, err := dec.ReadToken()
	if err != nil {
		return nil, err
	}
	var res any
	switch tok.Kind() {
	case '{':
		return decodeExactObject(dec, depth+1)
	case '[':
		return decodeExactArray(dec, depth+1)
	case '"':
		return tok.String(), nil
	case 't':
		return true, nil
	case 'f':
		return false, nil
	case 'n':
		return res, nil
	case '0':
		return parseExactJSONNumber(tok.String())
	default:
		return nil, fmt.Errorf("unexpected JSON token %v", tok.Kind())
	}
}

func decodeExactObject(dec *jsontext.Decoder, depth int) (map[string]any, error) { //allow:dynamic-map schema-less JSON AST decoder
	out := make(map[string]any) //allow:dynamic-map schema-less JSON AST decoder
	for dec.PeekKind() != '}' {
		kTok, err := dec.ReadToken()
		if err != nil {
			return nil, err
		}
		key := kTok.String()
		v, err := decodeExactValue(dec, depth)
		if err != nil {
			return nil, err
		}
		out[key] = v
	}
	if _, err := dec.ReadToken(); err != nil {
		return nil, err
	}
	return out, nil
}

func decodeExactArray(dec *jsontext.Decoder, depth int) ([]any, error) {
	out := make([]any, 0)
	for dec.PeekKind() != ']' {
		v, err := decodeExactValue(dec, depth)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	if _, err := dec.ReadToken(); err != nil {
		return nil, err
	}
	return out, nil
}

func parseExactJSONNumber(s string) (any, error) {
	if !strings.ContainsAny(s, ".eE") {
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			return n, nil
		}
		if u, err := strconv.ParseUint(s, 10, 64); err == nil {
			return u, nil
		}
	}
	return strconv.ParseFloat(s, 64)
}

func cloneJSONMap(src map[string]any) map[string]any { //allow:dynamic-map schema-less JSON AST clone
	if src == nil {
		return map[string]any{} //allow:dynamic-map schema-less JSON AST clone
	}
	out := make(map[string]any, len(src)) //allow:dynamic-map schema-less JSON AST clone
	for k, v := range src {
		out[k] = cloneJSONValue(v)
	}
	return out
}

func cloneJSONValue(v any) any {
	switch x := v.(type) {
	case map[string]any: //allow:dynamic-map schema-less JSON AST clone
		return cloneJSONMap(x)
	case []any:
		cp := make([]any, len(x))
		for i, elem := range x {
			cp[i] = cloneJSONValue(elem)
		}
		return cp
	default:
		return v
	}
}

// parseSchemaErr extracts nested JSON Pointer paths and strips ALL raw
// untrusted instance values from jsonschema-go validation errors fail-closed.
func parseSchemaErr(err error) (pointer, message string) {
	if err == nil {
		return "", ""
	}
	msg := strings.TrimSpace(err.Error())
	var segs []string
	for {
		after, ok := strings.CutPrefix(msg, "validating ")
		if !ok {
			break
		}
		pathPart, rest, found := strings.Cut(after, ": ")
		if !found {
			break
		}
		if strings.HasPrefix(pathPart, "/") {
			segs = append(segs, schemaPathSegments(pathPart)...)
		}
		msg = strings.TrimSpace(rest)
	}
	ptr := ""
	if len(segs) > 0 {
		ptr = "/" + strings.Join(segs, "/")
	}
	return ptr, sanitizeSchemaKeywordMessage(msg)
}

func sanitizeSchemaKeywordMessage(msg string) string {
	keyword, rest, hasKeyword := strings.Cut(msg, ": ")
	if !hasKeyword {
		return "value failed schema constraint"
	}
	switch keyword {
	case "type":
		if _, afterHas, ok := strings.Cut(rest, " has type "); ok {
			return "type: value has type " + afterHas
		}
		return "type: invalid JSON value type"
	case "enum":
		if _, allowed, ok := strings.Cut(rest, "does not equal any of: "); ok {
			return "enum: value must be one of " + allowed
		}
		return "enum: value is not an allowed option"
	case "const":
		return "const: value does not match required constant"
	case "multipleOf":
		if _, mod, ok := strings.Cut(rest, "is not a multiple of "); ok {
			return "multipleOf: value is not a multiple of " + mod
		}
		return "multipleOf: value failed multiple constraint"
	case "minimum":
		if _, bound, ok := strings.Cut(rest, "is less than "); ok {
			return "minimum: value is less than " + bound
		}
		return "minimum: value is below minimum"
	case "maximum":
		if _, bound, ok := strings.Cut(rest, "is greater than "); ok {
			return "maximum: value is greater than " + bound
		}
		return "maximum: value exceeds maximum"
	case "exclusiveMinimum":
		if _, bound, ok := strings.Cut(rest, "is less than or equal to "); ok {
			return "exclusiveMinimum: value must be greater than " + bound
		}
		return "exclusiveMinimum: value is below exclusive minimum"
	case "exclusiveMaximum":
		if _, bound, ok := strings.Cut(rest, "is greater than or equal to "); ok {
			return "exclusiveMaximum: value must be less than " + bound
		}
		return "exclusiveMaximum: value exceeds exclusive maximum"
	case "minLength":
		if _, bound, ok := strings.Cut(rest, ", fewer than "); ok {
			return "minLength: string has fewer than " + bound + " characters"
		}
		return "minLength: string is too short"
	case "maxLength":
		if _, bound, ok := strings.Cut(rest, ", more than "); ok {
			return "maxLength: string exceeds " + bound + " characters"
		}
		return "maxLength: string is too long"
	case "pattern":
		return "pattern: string does not match required pattern"
	case "contains":
		return "contains: array does not contain a matching item"
	case "required", "minItems", "maxItems", "minProperties", "maxProperties", "minContains", "maxContains", "uniqueItems":
		return keyword + ": " + rest
	case "additionalProperties":
		return "additionalProperties: unexpected property is not allowed"
	default:
		return "value failed schema constraint"
	}
}

func schemaPathSegments(p string) []string {
	segs := strings.Split(strings.TrimPrefix(p, "/"), "/")
	out := make([]string, 0, len(segs))
	for i := 0; i < len(segs); i++ {
		if segs[i] == "properties" && i+1 < len(segs) {
			out = append(out, segs[i+1])
			i++
			continue
		}
		if segs[i] != "" && segs[i] != "root" && segs[i] != "items" {
			out = append(out, segs[i])
		}
	}
	return out
}

var strictSecretFieldTokens = []string{
	"password",
	"passwd",
	"api_key",
	"apikey",
	"api_token",
	"auth_token",
	"access_token",
	"refresh_token",
	"session_token",
	"id_token",
	"csrf_token",
	"oauth_token",
	"cookie",
	"passphrase",
	"bearer",
	"private_key",
}

var contextualSecretFieldTokens = []string{
	"secret",
	"credential",
	"authorization",
}

var nonSecretIdentifierSuffixes = []string{
	"_id",
	"_ids",
	"_name",
	"_names",
	"_ref",
	"_arn",
	"_count",
	"_type",
	"_url",
	"_uri",
	"_path",
	"_env",
	"_hint",
	"_status",
	"_state",
	"_at",
	"_date",
}

func hasUAITagFlag(tag, flag string) bool {
	for raw := range strings.SplitSeq(tag, ";") {
		if strings.TrimSpace(raw) == flag {
			return true
		}
	}
	return false
}

func isSecretFieldName(lower string) bool {
	for _, tok := range strictSecretFieldTokens {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	for _, tok := range contextualSecretFieldTokens {
		if !strings.Contains(lower, tok) {
			continue
		}
		isIdentifier := false
		for _, sfx := range nonSecretIdentifierSuffixes {
			if strings.HasSuffix(lower, sfx) {
				isIdentifier = true
				break
			}
		}
		if !isIdentifier {
			return true
		}
	}
	return false
}

// hasSecretInputField reports the first JSON property name in t that looks like
// a credential field, preventing secrets from entering CLI --input argv or logs.
func hasSecretInputField(t reflect.Type) string {
	return hasSecretInputFieldVisited(t, make(map[reflect.Type]bool))
}

func hasSecretInputFieldVisited(t reflect.Type, visited map[reflect.Type]bool) string {
	t = derefType(t)
	if t == nil {
		return ""
	}
	switch t.Kind() {
	case reflect.Slice, reflect.Array, reflect.Map:
		return hasSecretInputFieldVisited(t.Elem(), visited)
	case reflect.Struct:
		if t == reflect.TypeFor[time.Time]() || visited[t] {
			return ""
		}
		visited[t] = true
		defer delete(visited, t)
		for f := range t.Fields() {
			if hit := checkFieldSecret(f, visited); hit != "" {
				return hit
			}
		}
	}
	return ""
}

func checkFieldSecret(f reflect.StructField, visited map[reflect.Type]bool) string {
	if !f.IsExported() {
		return ""
	}
	if f.Anonymous {
		return hasSecretInputFieldVisited(f.Type, visited)
	}
	name := jsonFieldName(f)
	if name == "" || name == "-" {
		return ""
	}
	if !hasUAITagFlag(f.Tag.Get("uai"), "nonsecret") {
		lower := strings.ToLower(name)
		if isSecretFieldName(lower) {
			return name
		}
	}
	if hit := hasSecretInputFieldVisited(f.Type, visited); hit != "" {
		return name + "." + hit
	}
	return ""
}
