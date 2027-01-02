package uai

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/google/jsonschema-go/jsonschema"
)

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
