package uai

import (
	"fmt"
	"strings"
)

// IsUnsafeUnicodeRune reports whether r is an invisible Unicode Tag character
// (U+E0000..U+E007F) or bidirectional override/isolate control rune.
func IsUnsafeUnicodeRune(r rune) bool {
	if r >= 0xE0000 && r <= 0xE007F {
		return true
	}
	if (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) {
		return true
	}
	return r == 0x200E || r == 0x200F || r == 0x061C
}

// HasUnsafeUnicode reports whether s contains any invisible Unicode Tag or
// bidirectional control override rune.
func HasUnsafeUnicode(s string) bool {
	return strings.ContainsFunc(s, IsUnsafeUnicodeRune)
}

// SanitizeUntrustedText strips invisible Unicode Tag characters and bidi
// control overrides from untrusted remote text across all output modes.
func SanitizeUntrustedText(s string) string {
	if !HasUnsafeUnicode(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if !IsUnsafeUnicodeRune(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// EscapeTTYText neutralizes ANSI/ESC sequences, C0/C1 controls, DEL, bare CR,
// and Unicode bidi/line-separator runes before writing untrusted text to a TTY.
func EscapeTTYText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n' || r == '\t':
			b.WriteRune(r)
		case r == '\r':
			b.WriteString(`\r`)
		case r == 0x1B:
			b.WriteString(`\x1b`)
		case r < 0x20 || r == 0x7F || (r >= 0x80 && r <= 0x9F):
			fmt.Fprintf(&b, `\x%02x`, r)
		case IsUnsafeUnicodeRune(r) || r == 0x2028 || r == 0x2029:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// SanitizeJSONValue recursively sanitizes all string values inside decoded
// JSON trees (maps and slices) without mutating callers' inputs.
func SanitizeJSONValue(v any) any {
	switch x := v.(type) {
	case string:
		return SanitizeUntrustedText(x)
	case []any:
		out := make([]any, len(x))
		for i, elem := range x {
			out[i] = SanitizeJSONValue(elem)
		}
		return out
	case map[string]any: //allow:dynamic-map schema-less JSON AST sanitization
		out := make(map[string]any, len(x)) //allow:dynamic-map schema-less JSON AST sanitization
		for k, val := range x {
			out[SanitizeUntrustedText(k)] = SanitizeJSONValue(val)
		}
		return out
	default:
		return v
	}
}
