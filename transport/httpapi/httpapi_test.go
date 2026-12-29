package httpapi

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/fmind/uai"
)

func TestHTTPAPIEndpointsAndValidation(t *testing.T) {
	t.Parallel()

	type queryIn struct {
		Count  int      `json:"count,omitzero"`
		Ratio  float64  `json:"ratio,omitzero"`
		Active bool     `json:"active,omitzero"`
		Tags   []string `json:"tags,omitzero"`
		ID     string   `json:"id"`
	}
	type queryOut struct {
		ID    string `json:"id"`
		Count int    `json:"count"`
	}

	app := uai.NewApp("testapi", "0.1.0", "Test API")
	app.SkillFS = fstest.MapFS{
		"skills/testapi/SKILL.md": {Data: []byte("---\nname: testapi\ndescription: Test skill.\n---\nBody.\n")},
	}
	app.PromptsFS = fstest.MapFS{
		"prompts/hello.md": {Data: []byte("---\nname: hello\ntitle: Hello\ndescription: Greet\narguments:\n  - name: who\n    description: Target\n    required: true\n---\nHi {{.who}}\n")},
	}
	if err := uai.Handle(app, uai.OpSpec[queryIn, queryOut]{
		ID:          "items.get",
		Summary:     "Get item",
		CLIPath:     []string{"items", "get"},
		HTTPMethod:  http.MethodGet,
		HTTPPath:    "/v1/items/{id}",
		Annotations: uai.ReadOnlyAnnotations(),
		Auth:        uai.AuthSpec{Mode: uai.AuthOptional, Secrets: []string{"OPT_KEY"}},
	}, func(ctx context.Context, in queryIn) (queryOut, error) {
		if sec := uai.SecretsFromContext(ctx); sec != nil {
			_, _, _ = sec.Get(ctx, "OPT_KEY")
		}
		uai.SetResponseMeta(ctx, uai.ResponseMeta{
			ETag:              `"etag-1"`,
			CacheMaxAge:       30 * time.Second,
			UpstreamRateLimit: `"upstream";r=9;t=60`,
		})
		return queryOut{ID: in.ID, Count: in.Count}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := uai.HandleWrite(app, true, true, uai.OpSpec[queryIn, queryOut]{
		ID:       "items.delete",
		Summary:  "Delete item",
		HTTPPath: "/v1/items/{id}",
	}, func(_ context.Context, in queryIn) (queryOut, error) {
		return queryOut{ID: in.ID}, nil
	}); err != nil {
		t.Fatal(err)
	}

	// Non-loopback bind with mutations and nil AuthVerifier fails closed.
	if _, err := NewHandler(app, Config{ListenAddr: "0.0.0.0:8080", AllowMutations: true}); err == nil {
		t.Fatal("expected non-loopback mutating handler without AuthVerifier to fail closed")
	}

	var extCalled bool
	h, err := NewHandler(app, Config{
		RateLimiter: NewMemoryRateLimiter(20, time.Minute),
		ExternalMiddleware: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				extCalled = true
				next.ServeHTTP(w, r)
			})
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	do := func(method, path, ct, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), method, "http://127.0.0.1:8080"+path, bytes.NewBufferString(body))
		req.Host = "127.0.0.1:8080"
		if ct != "" {
			req.Header.Set("Content-Type", ct)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Query coercion + unauthenticated response metadata headers.
	rec := do(http.MethodGet, "/v1/items/abc?count=5&ratio=1.5&active=true&tags=a&tags=b", "", "")
	if rec.Code != http.StatusOK || !extCalled || rec.Header().Get("ETag") != `"etag-1"` || !strings.Contains(rec.Header().Get("Cache-Control"), "max-age=30") {
		t.Fatalf("GET item failed: code=%d hdr=%v body=%s", rec.Code, rec.Header(), rec.Body.String())
	}

	// Bad query coercion -> 422 Problem Details.
	rec = do(http.MethodGet, "/v1/items/abc?count=notanint", "", "")
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on invalid query integer, got %d", rec.Code)
	}

	// Schemas & skill endpoints.
	for _, path := range []string{
		"/schemas/error.json",
		"/schemas/items.get.json",
		"/.well-known/agent-skills/testapi/SKILL.md",
		"/.well-known/agent-skills/testapi/skill.tar.gz",
		"/v1/prompts",
	} {
		rec = do(http.MethodGet, path, "", "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", path, rec.Code)
		}
	}
	if rec := do(http.MethodGet, "/schemas/missing.json", "", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown schema, got %d", rec.Code)
	}
	if rec := do(http.MethodGet, "/schemas/items.delete.json", "", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for disabled mutating op schema, got %d", rec.Code)
	}
	if rec := do(http.MethodPost, "/health", "", ""); rec.Code != http.StatusMethodNotAllowed || !strings.Contains(rec.Header().Get("Content-Type"), "application/problem+json") {
		t.Fatalf("expected 405 RFC 9457 problem+json on POST /health, got %d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
	}
	// Verify effectivePublicBase sanitizes wildcard listen addresses.
	wildSrv := &server{cfg: Config{ListenAddr: "0.0.0.0:9090"}}
	if got := wildSrv.effectivePublicBase(); got != "http://127.0.0.1:9090" {
		t.Fatalf("expected sanitized loopback URL, got %q", got)
	}

	// Prompt render happy path + error paths.
	if rec := do(http.MethodPost, "/v1/prompts/hello/render", "application/json", `{"who":"world"}`); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Hi world") {
		t.Fatalf("prompt render failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodPost, "/v1/prompts/hello/render", "text/plain", `{}`); rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 on prompt render, got %d", rec.Code)
	}
	if rec := do(http.MethodPost, "/v1/prompts/missing/render", "application/json", `{}`); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown prompt, got %d", rec.Code)
	}
	if rec := do(http.MethodPost, "/v1/prompts/hello/render", "application/json", `{bad`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad JSON, got %d", rec.Code)
	}
	if rec := do(http.MethodPost, "/v1/prompts/hello/render", "application/json", `{}`); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on missing required prompt arg, got %d", rec.Code)
	}
}

func TestHTTPAPIMiddlewareEdges(t *testing.T) {
	t.Parallel()

	// Rate limiter exhaustion returns 429 + Retry-After.
	rl := NewMemoryRateLimiter(1, time.Minute)
	if _, ok := rl.Allow(t.Context(), "s1"); !ok {
		t.Fatal("first request should be allowed")
	}
	if info, ok := rl.Allow(t.Context(), "s1"); ok || info.Remaining != 0 {
		t.Fatalf("second request should be rate-limited: ok=%v info=%+v", ok, info)
	}

	// Idempotency store TTL expiry and capacity cap.
	store := NewMemoryIdempotencyStore(1, 10*time.Millisecond)
	if err := store.Store(t.Context(), "k1", IdempotencyEntry{BodySHA256: "h1", Status: 200}); err != nil {
		t.Fatal(err)
	}
	if err := store.Store(t.Context(), "k2", IdempotencyEntry{BodySHA256: "h2", Status: 200}); err == nil {
		t.Fatal("expected capacity error when maxEntries=1 is full")
	}
	time.Sleep(15 * time.Millisecond)
	if _, found, _ := store.Lookup(t.Context(), "k1"); found {
		t.Fatal("expected expired idempotency entry to be evicted")
	}
	if err := store.Store(t.Context(), "k2", IdempotencyEntry{BodySHA256: "h2", Status: 200}); err != nil {
		t.Fatalf("expected store to succeed after expiry eviction: %v", err)
	}

	// Insufficient OAuth scope returns 403 and exhausted RateLimiter returns 429.
	type postIn struct {
		Name string `json:"name"`
	}
	type postOut struct {
		OK bool `json:"ok"`
	}
	app := uai.NewApp("edge", "0.1.0", "Edge API")
	if err := uai.Handle(app, uai.OpSpec[postIn, postOut]{
		ID:          "w.do",
		Summary:     "Write",
		CLIPath:     []string{"w", "do"},
		HTTPMethod:  http.MethodPost,
		HTTPPath:    "/v1/w",
		Annotations: uai.MutatingAnnotations(false, false),
		Auth:        uai.AuthSpec{Mode: uai.AuthRequired, Scopes: []string{"write"}},
	}, func(_ context.Context, _ postIn) (postOut, error) {
		return postOut{OK: true}, nil
	}); err != nil {
		t.Fatal(err)
	}

	h, err := NewHandler(app, Config{
		AllowMutations:   true,
		IdempotencyStore: NewMemoryIdempotencyStore(4, time.Minute),
		RateLimiter:      NewMemoryRateLimiter(4, time.Minute),
		AuthVerifier: func(_ context.Context, r *http.Request) (Principal, error) {
			if r.Header.Get("X-Scope") == "read" {
				return Principal{ID: "p1", Scopes: []string{"read"}}, nil
			}
			return Principal{ID: "p1", Scopes: []string{"read", "write"}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	post := func(scope, idemKey string) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://127.0.0.1:8080/v1/w", bytes.NewBufferString(`{"name":"x"}`))
		r.Host = "127.0.0.1:8080"
		r.Header.Set("Content-Type", "application/json")
		if scope != "" {
			r.Header.Set("X-Scope", scope)
		}
		if idemKey != "" {
			r.Header.Set("Idempotency-Key", idemKey)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// Scope check runs strictly before Idempotency-Key replay/validation.
	if w := post("read", ""); w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 insufficient scope before idempotency check, got %d", w.Code)
	}
	if w := post("write", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 missing Idempotency-Key, got %d", w.Code)
	}
	if w := post("write", strings.Repeat("a", 300)); w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 oversized Idempotency-Key, got %d", w.Code)
	}
	if w := post("write", "k-valid"); w.Code != http.StatusOK {
		t.Fatalf("expected 200 for authorized idempotent write, got %d", w.Code)
	}
	if w := post("write", "k-rate-limited"); w.Code != http.StatusTooManyRequests || w.Header().Get("Ratelimit") == "" || w.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 rate limited with Retry-After, got %d hdr=%v", w.Code, w.Header())
	}
}
