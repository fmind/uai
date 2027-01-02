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

	// Exercise typed Page[T] EnforceByteBudget directly, verifying NextCursor is cleared on truncation.
	page := uai.Page[string]{
		Items:      []string{strings.Repeat("a", 100), strings.Repeat("b", 100), strings.Repeat("c", 100)},
		Limit:      3,
		NextCursor: "page-2",
	}
	trimmed, bErr := uai.EnforceByteBudget(page, 220)
	if bErr != nil || !trimmed.Truncated || len(trimmed.Items) >= 3 || len(trimmed.Warnings) == 0 || trimmed.NextCursor != "" {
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

func TestNonPageItemsStructAndSecretOptOutAndRequiredSecrets(t *testing.T) {
	t.Parallel()

	type lineItem struct {
		SKU string `json:"sku"`
	}
	type orderOut struct {
		ID       string     `json:"id"`
		Customer string     `json:"customer"`
		Items    []lineItem `json:"items"`
	}
	type orderIn struct {
		CredentialID string `json:"credential_id"`
		SecretName   string `json:"secret_name"`
		CustomTag    string `json:"auth_token_label,omitzero" uai:"nonsecret"`
	}

	app := uai.NewApp("orders", "0.2.0", "Orders adapter")
	if err := uai.HandleRead(app, uai.OpSpec[orderIn, orderOut]{
		ID:             "orders.get",
		Summary:        "Fetch one order",
		SupportsFields: true,
		KeepRequired:   []string{"id"},
		Auth:           uai.AuthSpec{Mode: uai.AuthRequired, Secrets: []string{"ORDERS_API_KEY"}},
	}, func(_ context.Context, _ orderIn) (orderOut, error) {
		return orderOut{
			ID:       "ord-1",
			Customer: "Acme",
			Items:    []lineItem{{SKU: strings.Repeat("x", 80)}, {SKU: strings.Repeat("y", 80)}},
		}, nil
	}); err != nil {
		t.Fatalf("HandleRead failed on identifier/nonsecret fields: %v", err)
	}
	op, _ := app.Operation("orders.get")
	if op.IsPaged() {
		t.Fatal("non-Page struct with Items field must not be marked IsPaged")
	}

	// Required outbound secret must fail closed with CodeAuthRequired when absent.
	if _, err := op.Invoke(t.Context(), map[string]any{"credential_id": "c1", "secret_name": "s1"}, uai.InvokeOptions{}); err == nil {
		t.Fatal("expected AuthRequired when ORDERS_API_KEY is absent")
	} else if uerr, ok := errors.AsType[*uai.Error](err); !ok || uerr.Code != uai.CodeAuthRequired {
		t.Fatalf("expected CodeAuthRequired, got %v", err)
	}

	// With secret provided: field projection operates on root Order fields, not Order.Items.
	ctx := uai.WithSecrets(t.Context(), mapSecrets{"ORDERS_API_KEY": "valid-key"})
	res, err := op.Invoke(ctx, map[string]any{"credential_id": "c1", "secret_name": "s1"}, uai.InvokeOptions{Fields: []string{"customer"}})
	if err != nil {
		t.Fatalf("Invoke with secret failed: %v", err)
	}
	if !strings.Contains(string(res.JSON), `"customer":"Acme"`) || strings.Contains(string(res.JSON), `"items"`) {
		t.Fatalf("expected root field projection on non-Page struct, got %s", res.JSON)
	}

	// Byte-budget overflow on non-Page struct must fail closed without injecting truncated/warnings.
	if _, err := op.Invoke(ctx, map[string]any{"credential_id": "c1", "secret_name": "s1"}, uai.InvokeOptions{MaxResponseBytes: 50}); err == nil {
		t.Fatal("expected byte budget error on oversized non-Page struct")
	}
}

type mapSecrets map[string]string

func (m mapSecrets) Get(_ context.Context, name string) (string, bool, error) {
	v, ok := m[name]
	return v, ok, nil
}

func (m mapSecrets) Require(_ context.Context, name string) (string, error) {
	v, ok := m[name]
	if ok {
		return v, nil
	}
	return "", uai.AuthError("missing "+name, "")
}

func TestSecretInputGuardAndCLIPrefixCollision(t *testing.T) {
	t.Parallel()

	type nestedSecret struct {
		APIKey string `json:"api_key"`
	}
	type containerIn struct {
		Meta nestedSecret `json:"meta" uai:"nonsecret"`
	}
	type cookieIn struct {
		Cookie string `json:"cookie"`
	}
	type out struct {
		OK bool `json:"ok"`
	}

	app := uai.NewApp("guard-test", "0.2.0", "Guard test")
	if err := uai.HandleRead(app, uai.OpSpec[containerIn, out]{
		ID:      "nested.check",
		Summary: "Nested secret check",
	}, func(_ context.Context, _ containerIn) (out, error) { return out{OK: true}, nil }); err == nil {
		t.Fatal("expected uai:\"nonsecret\" on parent struct to still reject nested api_key field")
	}
	if err := uai.HandleRead(app, uai.OpSpec[cookieIn, out]{
		ID:      "cookie.check",
		Summary: "Cookie secret check",
	}, func(_ context.Context, _ cookieIn) (out, error) { return out{OK: true}, nil }); err == nil {
		t.Fatal("expected cookie input field to be rejected")
	}

	type emptyIn struct{}
	if err := uai.HandleRead(app, uai.OpSpec[emptyIn, out]{
		ID:      "items.root",
		Summary: "Root items command",
		CLIPath: []string{"items"},
	}, func(_ context.Context, _ emptyIn) (out, error) { return out{OK: true}, nil }); err != nil {
		t.Fatal(err)
	}
	if err := uai.HandleRead(app, uai.OpSpec[emptyIn, out]{
		ID:      "items.list",
		Summary: "Nested items list command",
		CLIPath: []string{"items", "list"},
	}, func(_ context.Context, _ emptyIn) (out, error) { return out{OK: true}, nil }); err == nil {
		t.Fatal("expected CLI path prefix collision between [items] and [items list] to fail registration")
	}
}

func TestGroupRegistrarValidateInputOriginSecretsAndLocalOnlyOp(t *testing.T) {
	t.Parallel()

	type searchIn struct {
		Query string `json:"q" uai:"minlen=2;maxlen=20"`
		Limit int    `json:"limit,omitzero" uai:"min=1;max=50"`
	}
	type searchOut struct {
		ID string `json:"id"`
	}

	// ValidateInput enforces struct tags identically for pure Go SDK callers.
	if err := uai.ValidateInput(searchIn{Query: "ok", Limit: 10}); err != nil {
		t.Fatalf("expected valid input to pass ValidateInput: %v", err)
	}
	if err := uai.ValidateInput(searchIn{Query: "x"}); err == nil {
		t.Fatal("expected minlen=2 failure from ValidateInput")
	}
	if err := uai.ValidateInput(searchIn{Query: "ok", Limit: 999}); err == nil {
		t.Fatal("expected max=50 failure from ValidateInput")
	}

	app := uai.NewApp("dgf", "0.4.0", "Group test")
	app.SkillSlug = "data-gouv-fr"
	if app.EffectiveSkillSlug() != "data-gouv-fr" {
		t.Fatalf("unexpected EffectiveSkillSlug: %q", app.EffectiveSkillSlug())
	}
	app.Origins = []uai.Origin{{
		Name:           "oauth",
		BaseURL:        "https://api.example.com",
		Secrets:        []string{"CLIENT_ID", "CLIENT_SECRET"},
		SecretRequired: true,
	}}
	if !app.HasDeclaredSecrets() {
		t.Fatal("expected Origin.Secrets to satisfy HasDeclaredSecrets")
	}

	g := app.Group("datasets", "Search datasets").
		WithHTTPPrefix("/v1/datasets").
		WithAuth(uai.AuthSpec{Mode: uai.AuthOptional, Secrets: []string{"API_KEY"}}).
		WithResponseMeta(uai.ResponseMeta{CacheMaxAge: 5 * time.Minute})

	if err := uai.HandleRead(g, uai.OpSpec[searchIn, searchOut]{
		ID:       "search",
		Summary:  "Search datasets",
		HTTPPath: "/",
	}, func(_ context.Context, in searchIn) (searchOut, error) {
		return searchOut{ID: in.Query}, nil
	}); err != nil {
		t.Fatalf("HandleRead on group failed: %v", err)
	}
	sub := g.Group("extra", "Extra dataset tools")
	if err := uai.HandleWrite(sub, uai.OpSpec[searchIn, searchOut]{
		ID:        "download",
		Summary:   "Download locally",
		LocalOnly: true,
	}, func(_ context.Context, in searchIn) (searchOut, error) {
		return searchOut{ID: in.Query}, nil
	}); err != nil {
		t.Fatalf("HandleWrite LocalOnly on sub-group failed: %v", err)
	}
	// LocalOnly op with HTTPPath fails closed.
	if err := uai.HandleWrite(g, uai.OpSpec[searchIn, searchOut]{
		ID:        "bad_download",
		Summary:   "Bad HTTP local op",
		HTTPPath:  "/bad",
		LocalOnly: true,
	}, func(_ context.Context, in searchIn) (searchOut, error) {
		return searchOut{ID: in.Query}, nil
	}); err == nil {
		t.Fatal("expected LocalOnly operation with HTTPPath to fail registration")
	}

	op, ok := app.Operation("datasets.search")
	if !ok || op.HTTPPath() != "/v1/datasets" || op.Auth().Mode != uai.AuthOptional || len(op.Auth().Secrets) != 1 {
		t.Fatalf("unexpected grouped op metadata: ok=%v path=%q auth=%+v", ok, op.HTTPPath(), op.Auth())
	}
	res, err := op.Invoke(t.Context(), map[string]any{"q": "dvf"}, uai.InvokeOptions{})
	if err != nil || res.Meta.CacheMaxAge != 5*time.Minute {
		t.Fatalf("expected group default ResponseMeta CacheMaxAge=5m, got meta=%+v err=%v", res.Meta, err)
	}
	dlOp, ok := app.Operation("datasets.extra.download")
	if !ok || !dlOp.LocalOnly() || dlOp.HTTPPath() != "" {
		t.Fatalf("expected nested LocalOnly op without HTTPPath, got ok=%v local=%v path=%q", ok, dlOp.LocalOnly(), dlOp.HTTPPath())
	}

	// Page[map[string]any] supports dynamic column projection via --fields.
	if err := uai.HandleRead(app, uai.OpSpec[searchIn, uai.Page[map[string]any]]{
		ID:             "rows.query",
		Summary:        "Query dynamic tabular rows",
		SupportsFields: true,
	}, func(_ context.Context, _ searchIn) (uai.Page[map[string]any], error) {
		return uai.Page[map[string]any]{
			Items: []map[string]any{{"commune": "Paris", "code": "75056"}},
			Limit: 1,
		}, nil
	}); err != nil {
		t.Fatalf("HandleRead dynamic Page failed: %v", err)
	}
	rowsOp, _ := app.Operation("rows.query")
	if allowed := uai.AllowedFieldSet(rowsOp.OutputSchema()); allowed != nil {
		t.Fatalf("expected nil AllowedFieldSet for Page[map[string]any], got %v", allowed)
	}
	projRes, err := rowsOp.Invoke(t.Context(), map[string]any{"q": "ok"}, uai.InvokeOptions{Fields: []string{"commune"}})
	if err != nil || !strings.Contains(string(projRes.JSON), `"commune":"Paris"`) || strings.Contains(string(projRes.JSON), `"code"`) {
		t.Fatalf("expected dynamic Page --fields projection to keep only commune, got json=%s err=%v", projRes.JSON, err)
	}

	// Group partial auth override inherits Mode and Secrets when op adds only Scopes.
	authGrp := app.Group("admin", "Admin ops").
		WithHTTPPrefix("v1/admin").
		WithAuth(uai.AuthSpec{Mode: uai.AuthRequired, Secrets: []string{"ADMIN_KEY"}})
	if err := uai.HandleWrite(authGrp, uai.OpSpec[searchIn, searchOut]{
		ID:       "rotate",
		Summary:  "Rotate token",
		HTTPPath: "/rotate",
		Auth:     uai.AuthSpec{Scopes: []string{"admin:write"}},
	}, func(_ context.Context, in searchIn) (searchOut, error) { return searchOut{ID: in.Query}, nil }); err != nil {
		t.Fatalf("partial auth override on group failed: %v", err)
	}
	rotOp, _ := app.Operation("admin.rotate")
	if rotOp.HTTPPath() != "/v1/admin/rotate" || rotOp.Auth().Mode != uai.AuthRequired || len(rotOp.Auth().Secrets) != 1 || len(rotOp.Auth().Scopes) != 1 {
		t.Fatalf("expected normalized /v1/admin/rotate + inherited AuthRequired/Secrets + op Scopes, got path=%q auth=%+v", rotOp.HTTPPath(), rotOp.Auth())
	}
}
