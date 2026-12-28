// Package logx provides stderr-only log/slog handlers with mandatory recursive
// redaction of sensitive attribute keys, URL credentials/queries, and
// registered secret values.
package logx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// RedactedPlaceholder replaces masked secret values in logs and errors.
const RedactedPlaceholder = "[REDACTED]"

var (
	urlTokenRe = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"'<>]+`)

	sensitiveKeys = []string{
		"authorization",
		"proxy-authorization",
		"cookie",
		"set-cookie",
		"token",
		"secret",
		"password",
		"passwd",
		"api_key",
		"apikey",
		"x-api-key",
		"x-insee-api-key",
		"credential",
		"private_key",
	}
)

// Redactor tracks loaded secret values and scrubs them alongside URL queries
// and userinfo from arbitrary strings.
type Redactor struct {
	mu      sync.RWMutex
	secrets []string
}

// NewRedactor creates an empty thread-safe Redactor.
func NewRedactor() *Redactor {
	return &Redactor{}
}

// Add registers a non-empty secret value for exact redaction.
func (r *Redactor) Add(secret string) {
	if r == nil || len(secret) < 4 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if slices.Contains(r.secrets, secret) {
		return
	}
	r.secrets = append(r.secrets, secret)
	// Sort longest-first so shorter substrings cannot partially match a longer secret.
	slices.SortFunc(r.secrets, func(a, b string) int { return len(b) - len(a) })
}

// RedactString strips registered secret values and scrubs query strings and
// userinfo from embedded HTTP(S) URLs.
func (r *Redactor) RedactString(s string) string {
	if s == "" {
		return s
	}
	out := redactURLsInText(s)
	if r == nil {
		return out
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, sec := range r.secrets {
		if strings.Contains(out, sec) {
			out = strings.ReplaceAll(out, sec, RedactedPlaceholder)
		}
	}
	return out
}

// Options configures a redacted logx slog handler.
type Options struct {
	Level    slog.Leveler
	JSON     bool
	Redactor *Redactor
}

// NewLogger creates a *slog.Logger writing redacted diagnostics to w (typically
// os.Stderr). CLI commands should default to slog.LevelWarn; servers to JSON
// slog.LevelInfo.
func NewLogger(w io.Writer, opts Options) *slog.Logger {
	return slog.New(NewHandler(w, opts))
}

// NewHandler wraps a stdlib slog handler with recursive Group, URL, key, and
// secret-value redaction.
func NewHandler(w io.Writer, opts Options) slog.Handler {
	level := opts.Level
	if level == nil {
		level = slog.LevelWarn
	}
	hopts := &slog.HandlerOptions{Level: level}
	var base slog.Handler
	if opts.JSON {
		base = slog.NewJSONHandler(w, hopts)
	} else {
		base = slog.NewTextHandler(w, hopts)
	}
	return &redactingHandler{next: base, redactor: opts.Redactor}
}

type redactingHandler struct {
	next     slog.Handler
	redactor *Redactor
}

func (h *redactingHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *redactingHandler) Handle(ctx context.Context, r slog.Record) error {
	clean := slog.NewRecord(r.Time, r.Level, h.redactor.RedactString(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		clean.AddAttrs(h.redactAttr(a))
		return true
	})
	return h.next.Handle(ctx, clean)
}

func (h *redactingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	clean := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		clean[i] = h.redactAttr(a)
	}
	return &redactingHandler{next: h.next.WithAttrs(clean), redactor: h.redactor}
}

func (h *redactingHandler) WithGroup(name string) slog.Handler {
	return &redactingHandler{next: h.next.WithGroup(name), redactor: h.redactor}
}

func (h *redactingHandler) redactAttr(a slog.Attr) slog.Attr {
	if isSensitiveKey(a.Key) {
		return slog.String(a.Key, RedactedPlaceholder)
	}
	val := a.Value.Resolve()
	switch val.Kind() {
	case slog.KindGroup:
		group := val.Group()
		cleaned := make([]slog.Attr, len(group))
		for i, child := range group {
			cleaned[i] = h.redactAttr(child)
		}
		return slog.Attr{Key: a.Key, Value: slog.GroupValue(cleaned...)}
	case slog.KindString:
		return slog.String(a.Key, h.redactor.RedactString(val.String()))
	case slog.KindAny:
		return slog.String(a.Key, h.redactAny(val.Any()))
	default:
		return a
	}
}

func (h *redactingHandler) redactAny(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case error:
		return h.redactError(x)
	case *url.URL:
		if x == nil {
			return ""
		}
		return h.redactor.RedactString(sanitizeURL(x))
	case url.URL:
		return h.redactor.RedactString(sanitizeURL(&x))
	case http.Header:
		return h.redactHeader(x)
	case []byte:
		return h.redactor.RedactString(string(x))
	case fmt.Stringer:
		return h.redactor.RedactString(x.String())
	default:
		return h.redactor.RedactString(fmt.Sprint(v))
	}
}

func (h *redactingHandler) redactHeader(hdr http.Header) string {
	keys := make([]string, 0, len(hdr))
	for k := range hdr {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		if isSensitiveKey(k) {
			parts = append(parts, k+"="+RedactedPlaceholder)
			continue
		}
		parts = append(parts, k+"="+h.redactor.RedactString(strings.Join(hdr.Values(k), ",")))
	}
	return strings.Join(parts, " ")
}

func (h *redactingHandler) redactError(err error) string {
	if uerr, ok := errors.AsType[*url.Error](err); ok {
		parsed, parseErr := url.Parse(uerr.URL)
		safeURL := RedactedPlaceholder
		if parseErr == nil {
			safeURL = sanitizeURL(parsed)
		}
		inner := ""
		if uerr.Err != nil {
			inner = uerr.Err.Error()
		}
		return h.redactor.RedactString(uerr.Op + " " + safeURL + ": " + inner)
	}
	return h.redactor.RedactString(err.Error())
}

func isSensitiveKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	for _, tok := range sensitiveKeys {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func redactURLsInText(s string) string {
	return urlTokenRe.ReplaceAllStringFunc(s, func(raw string) string {
		u, err := url.Parse(raw)
		if err != nil {
			return RedactedPlaceholder
		}
		return sanitizeURL(u)
	})
}

func sanitizeURL(u *url.URL) string {
	cp := *u
	cp.User = nil
	if cp.RawQuery != "" {
		cp.RawQuery = "redacted"
	}
	cp.Fragment = ""
	return cp.String()
}
