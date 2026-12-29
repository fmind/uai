package uai_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/fmind/uai"
)

func TestErrorsSanitizeAndPageHelpers(t *testing.T) {
	t.Parallel()

	// Exercise error constructors, Envelope redaction, and Unwrap.
	cause := errors.New("raw-secret-db-err")
	err := uai.NewError(uai.CodeConflict, "conflict "+string(rune(0xE0041))).
		WithHint("retry with fresh token-secret").
		WithCause(cause).
		WithRetryAfter(2 * time.Second)
	if !errors.Is(err, cause) || !strings.Contains(err.Error(), "conflict") {
		t.Fatalf("unexpected error formatting/unwrap: %v", err)
	}
	env := err.Envelope(func(s string) string { return strings.ReplaceAll(s, "token-secret", "[REDACTED]") })
	if strings.Contains(env.Hint, "token-secret") || uai.HasUnsafeUnicode(env.Message) || env.RetryAfterMS != 2000 {
		t.Fatalf("unexpected error envelope: %+v", env)
	}

	// Exercise remaining error constructors and TTY escaping.
	for _, e := range []*uai.Error{
		uai.AuthError("a", "h"),
		uai.ForbiddenError("f"),
		uai.NotFoundError("n"),
		uai.ConflictError("c"),
		uai.RateLimitedError("r", time.Second),
		uai.UpstreamError("u", cause),
		uai.TimeoutError("t", cause),
		uai.IOError("i", cause),
		uai.RuntimeError("x", cause),
	} {
		if e.Error() == "" {
			t.Fatalf("empty Error() for %+v", e)
		}
	}
	escaped := uai.EscapeTTYText("hi\x1b[31m\r\x07" + string(rune(0x202E)) + "\n\t")
	if strings.ContainsRune(escaped, 0x1B) || strings.ContainsRune(escaped, '\r') || strings.ContainsRune(escaped, 0x202E) {
		t.Fatalf("EscapeTTYText failed to escape controls: %q", escaped)
	}

	// Exercise typed Page[T] EnforceByteBudget directly.
	page := uai.Page[string]{Items: []string{strings.Repeat("a", 100), strings.Repeat("b", 100), strings.Repeat("c", 100)}, Limit: 3}
	trimmed, bErr := uai.EnforceByteBudget(page, 220)
	if bErr != nil || !trimmed.Truncated || len(trimmed.Items) >= 3 || len(trimmed.Warnings) == 0 {
		t.Fatalf("unexpected EnforceByteBudget result: %+v err=%v", trimmed, bErr)
	}

	// Exercise format validators, uai directives, root ProjectFields, and ResponseMeta.
	type fmtIn struct {
		DT    string `json:"dt" uai:"format=date-time;title=Timestamp"`
		Date  string `json:"date" uai:"format=date"`
		URI   string `json:"uri" uai:"format=uri"`
		Email string `json:"email" uai:"format=email"`
		Old   string `json:"old,omitzero" uai:"deprecated"`
	}
	type fmtOut struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	app := uai.NewApp("fmt-demo", "0.1.0", "demo")
	app.Origins = []uai.Origin{{Name: "api", BaseURL: "https://api.example.com"}}
	if err := uai.Handle(app, uai.OpSpec[fmtIn, fmtOut]{
		ID:             "fmt.check",
		Summary:        "Validate rich formats",
		CLIPath:        []string{"fmt", "check"},
		HTTPMethod:     "GET",
		HTTPPath:       "/v1/fmt",
		Annotations:    uai.ReadOnly(),
		SupportsFields: true,
		KeepRequired:   []string{"id"},
	}, func(ctx context.Context, _ fmtIn) (fmtOut, error) {
		uai.SetResponseMeta(ctx, uai.ResponseMeta{ETag: `"v1"`, CacheMaxAge: time.Minute})
		return fmtOut{ID: "1", Name: "ok"}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := app.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
	op, _ := app.Operation("fmt.check")
	res, invErr := op.Invoke(t.Context(), map[string]any{
		"dt":    "2026-12-28T10:00:00Z",
		"date":  "2026-12-28",
		"uri":   "https://example.com/a",
		"email": "a@example.com",
	}, uai.InvokeOptions{Fields: []string{"name"}})
	if invErr != nil || res.Meta.ETag != `"v1"` || len(res.JSON) == 0 {
		t.Fatalf("Invoke valid formats failed: res=%+v err=%v", res, invErr)
	}
	// Mutating returned defensive copies does not alter immutable Operation state.
	cliCopy := op.CLIPath()
	cliCopy[0] = "tampered"
	if got := op.CLIPath()[0]; got != "fmt" {
		t.Fatalf("Operation.CLIPath() was mutated: got %q, want fmt", got)
	}
	if _, err := op.Invoke(t.Context(), map[string]any{
		"dt": "bad", "date": "bad", "uri": "not-a-uri", "email": "bad",
	}, uai.InvokeOptions{}); err == nil {
		t.Fatal("expected invalid format errors")
	}
	if _, err := op.Invoke(t.Context(), map[string]any{
		"dt": "2026-12-28T10:00:00Z", "date": "2026-12-28", "uri": "https://example.com/a", "email": "a@example.com",
	}, uai.InvokeOptions{Fields: []string{"unknown_field"}}); err == nil {
		t.Fatal("expected unknown field error")
	}
}
