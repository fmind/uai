package httpapi

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/fmind/uai"
	"github.com/fmind/uai/surfaces/httpsec"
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
	app.PromptFS = fstest.MapFS{
		"prompts/hello.md": {Data: []byte("---\nname: hello\ntitle: Hello\ndescription: Greet\narguments:\n  - name: who\n    description: Target\n    required: true\n---\nHi {{.who}}\n")},
	}
	if err := uai.HandleRead(app, uai.OpSpec[queryIn, queryOut]{
		ID:       "items.get",
		Summary:  "Get item",
		CLIPath:  []string{"items", "get"},
		HTTPPath: "/v1/items/{id}",
		Auth:     uai.AuthSpec{Mode: uai.AuthOptional, Secrets: []string{"OPT_KEY"}},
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
	if err := uai.HandleWrite(app, uai.OpSpec[queryIn, queryOut]{
		ID:          "items.delete",
		Summary:     "Delete item",
		HTTPPath:    "/v1/items/{id}",
		Annotations: uai.Mutating().AsDestructive().AsIdempotent(),
	}, func(_ context.Context, in queryIn) (queryOut, error) {
		return queryOut{ID: in.ID}, nil
	}); err != nil {
		t.Fatal(err)
	}

	if _, err := NewHandler(app, Config{
		ListenAddr: "0.0.0.0:8080", AllowMutations: true,
	}); err == nil {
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

	rec := do(http.MethodGet, "/v1/items/abc?count=5&ratio=1.5&active=true&tags=a&tags=b", "", "")
	if rec.Code != http.StatusOK || !extCalled || rec.Header().Get("ETag") != `"etag-1"` || !strings.Contains(rec.Header().Get("Cache-Control"), "max-age=30") {
		t.Fatalf("GET item failed: code=%d hdr=%v body=%s", rec.Code, rec.Header(), rec.Body.String())
	}

	rec = do(http.MethodGet, "/v1/items/abc?count=notanint", "", "")
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on invalid query integer, got %d", rec.Code)
	}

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
	wildSrv := &server{cfg: Config{ServerConfig: httpsec.ServerConfig{ListenAddr: "0.0.0.0:9090"}}}
	if got := wildSrv.effectivePublicBase(); got != "http://127.0.0.1:9090" {
		t.Fatalf("expected sanitized loopback URL, got %q", got)
	}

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

func TestHTTPAPIMiddlewareEdgesAndPreAuthRateLimit(t *testing.T) {
	t.Parallel()

	rl := NewMemoryRateLimiter(1, time.Minute)
	if _, ok := rl.Allow(t.Context(), "s1"); !ok {
		t.Fatal("first request should be allowed")
	}
	if info, ok := rl.Allow(t.Context(), "s1"); ok || info.Remaining != 0 {
		t.Fatalf("second request should be rate-limited: ok=%v info=%+v", ok, info)
	}

	synctest.Test(t, func(t *testing.T) {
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
	})

	// Per-principal byte cap isolates noisy tenants without blocking other principals.
	byteStore := NewMemoryIdempotencyStore(16, time.Minute)
	bigPayload := bytes.Repeat([]byte("a"), int(DefaultMaxIdempotencyBytes/4)+1)
	if err := byteStore.Store(t.Context(), encodeIdempotencyKey("noisy", http.MethodPost, "/v1/w", "k-big"), IdempotencyEntry{
		BodySHA256: "hbig",
		Status:     200,
		Body:       bigPayload,
	}); err == nil {
		t.Fatal("expected per-principal byte cap error for oversized single-principal payload")
	}
	halfCap := bytes.Repeat([]byte("b"), int(DefaultMaxIdempotencyBytes/4))
	if err := byteStore.Store(t.Context(), encodeIdempotencyKey("noisy", http.MethodPost, "/v1/w", "k-1"), IdempotencyEntry{
		BodySHA256: "h1",
		Status:     200,
		Body:       halfCap,
	}); err != nil {
		t.Fatalf("expected principal to store up to its byte quota: %v", err)
	}
	if err := byteStore.Store(t.Context(), encodeIdempotencyKey("noisy", http.MethodPost, "/v1/w", "k-2"), IdempotencyEntry{
		BodySHA256: "h2",
		Status:     200,
		Body:       []byte("x"),
	}); err == nil {
		t.Fatal("expected noisy principal to be capped after filling per-principal byte quota")
	}
	if err := byteStore.Store(t.Context(), encodeIdempotencyKey("other", http.MethodPost, "/v1/w", "k-other"), IdempotencyEntry{
		BodySHA256: "h3",
		Status:     200,
		Body:       []byte(`{"ok":true}`),
	}); err != nil {
		t.Fatalf("expected other principal to store cleanly while noisy principal is at byte quota: %v", err)
	}

	type postIn struct {
		Name string `json:"name"`
	}
	type postOut struct {
		OK bool `json:"ok"`
	}
	app := uai.NewApp("edge", "0.1.0", "Edge API")
	uai.MustHandleWrite(app, uai.OpSpec[postIn, postOut]{
		ID:       "w.do",
		Summary:  "Write",
		CLIPath:  []string{"w", "do"},
		HTTPPath: "/v1/w",
		Auth:     uai.AuthSpec{Mode: uai.AuthRequired, Scopes: []string{"write"}},
	}, func(_ context.Context, _ postIn) (postOut, error) {
		return postOut{OK: true}, nil
	})

	h, err := NewHandler(app, Config{
		AllowMutations: true,
		AuthVerifier: func(_ context.Context, r *http.Request) (httpsec.Principal, error) {
			if r.Header.Get("X-Scope") == "read" {
				return httpsec.Principal{ID: "p1", Scopes: []string{"read"}}, nil
			}
			return httpsec.Principal{ID: "p1", Scopes: []string{"read", "write"}}, nil
		},
		IdempotencyStore: NewMemoryIdempotencyStore(4, time.Minute),
		RateLimiter:      NewMemoryRateLimiter(4, time.Minute),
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

	// PreAuthRateLimiter sheds unauthenticated IP floods BEFORE AuthVerifier runs,
	// without charging the post-auth per-principal RateLimiter or affecting other IPs.
	var authCalls atomic.Int32
	preH, err := NewHandler(app, Config{
		AuthVerifier: func(_ context.Context, r *http.Request) (httpsec.Principal, error) {
			authCalls.Add(1)
			if r.Header.Get("Authorization") == "Bearer ok" {
				return httpsec.Principal{ID: "good-user", Scopes: []string{"write"}}, nil
			}
			return httpsec.Principal{}, httpsec.ErrInvalidToken
		},
		PreAuthRateLimiter: NewMemoryRateLimiter(2, time.Minute),
		RateLimiter:        NewMemoryRateLimiter(5, time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	reqFromIP := func(ip, tok string) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:8080/openapi.json", http.NoBody)
		r.Host = "127.0.0.1:8080"
		r.RemoteAddr = ip + ":5555"
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		w := httptest.NewRecorder()
		preH.ServeHTTP(w, r)
		return w
	}
	// Two unauthenticated hits from attacker IP reach AuthVerifier (401).
	if w := reqFromIP("198.51.100.10", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on first bad hit, got %d", w.Code)
	}
	if w := reqFromIP("198.51.100.10", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on second bad hit, got %d", w.Code)
	}
	// Third hit from attacker IP is shed at 429 BEFORE AuthVerifier runs.
	if w := reqFromIP("198.51.100.10", ""); w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 from PreAuthRateLimiter, got %d", w.Code)
	}
	if authCalls.Load() != 2 {
		t.Fatalf("expected PreAuthRateLimiter to block before AuthVerifier (calls=%d, want 2)", authCalls.Load())
	}
	// Distinct clean IP with valid token succeeds cleanly (200) and hits AuthVerifier once.
	if w := reqFromIP("203.0.113.20", "ok"); w.Code != http.StatusOK {
		t.Fatalf("expected clean IP to succeed, got %d", w.Code)
	}
	if authCalls.Load() != 3 {
		t.Fatalf("expected 3 total auth calls, got %d", authCalls.Load())
	}
}

func TestHTTPAPIRequiredScopesIdempotencyQueryAndOpenAPIDefs(t *testing.T) {
	t.Parallel()

	type nestedTag struct {
		Key string `json:"key"`
	}
	type localIn struct {
		Fields string `json:"fields,omitzero"`
	}
	type searchIn struct {
		ID     string `json:"id"`
		Filter string `json:"filter,omitzero"`
	}
	type postIn struct {
		Name string    `json:"name"`
		Tag  nestedTag `json:"tag"`
	}
	type postOut struct {
		ID   string    `json:"id"`
		Name string    `json:"name"`
		Tag  nestedTag `json:"tag"`
	}
	calls := 0
	app := uai.NewApp("scope-test", "0.1.0", "Scope and OpenAPI defs test")
	uai.MustHandleRead(app, uai.OpSpec[localIn, postOut]{
		ID:      "local.only",
		Summary: "Non-HTTP local op must not appear in llms.txt",
	}, func(_ context.Context, _ localIn) (postOut, error) { return postOut{ID: "1"}, nil })
	uai.MustHandleRead(app, uai.OpSpec[localIn, postOut]{
		ID:       "fields.raw",
		Summary:  "Op without SupportsFields retains raw fields query param",
		HTTPPath: "/v1/raw",
	}, func(_ context.Context, in localIn) (postOut, error) {
		return postOut{ID: in.Fields, Name: "ok"}, nil
	})
	uai.MustHandleRead(app, uai.OpSpec[searchIn, postOut]{
		ID:       "search.get",
		Summary:  "GET op with $defs-referenced query parameter",
		HTTPPath: "/v1/search/{id}",
		InputCustomizers: []uai.SchemaCustomizer{func(s *jsonschema.Schema) {
			s.Defs = map[string]*jsonschema.Schema{
				"Shared": {Type: "string", Enum: []any{"open", "closed"}},
			}
			s.Properties["filter"] = &jsonschema.Schema{Ref: "#/$defs/Shared"}
		}},
	}, func(_ context.Context, in searchIn) (postOut, error) {
		return postOut{ID: in.ID, Name: in.Filter}, nil
	})
	uai.MustHandleWrite(app, uai.OpSpec[postIn, postOut]{
		ID:             "items.create",
		Summary:        "Create item",
		HTTPPath:       "/v1/items",
		SupportsFields: true,
		KeepRequired:   []string{"id"},
		InputCustomizers: []uai.SchemaCustomizer{func(s *jsonschema.Schema) {
			s.Defs = map[string]*jsonschema.Schema{
				"Shared": {Type: "string", MinLength: new(2)},
			}
			s.Properties["name"] = &jsonschema.Schema{Ref: "#/$defs/Shared"}
		}},
	}, func(_ context.Context, in postIn) (postOut, error) {
		calls++
		return postOut{ID: "1", Name: in.Name, Tag: in.Tag}, nil
	})

	if _, err := NewHandler(app, Config{
		RequiredScopes: []string{"api:access"},
	}); err == nil {
		t.Fatal("expected NewHandler to reject RequiredScopes when AuthVerifier is nil")
	}

	h, err := NewHandler(app, Config{
		PublicURL:      "https://api.example.com",
		AllowMutations: true,
		RequiredScopes: []string{"api:access"},
		AuthVerifier: func(_ context.Context, r *http.Request) (httpsec.Principal, error) {
			switch r.Header.Get("Authorization") {
			case "Bearer scoped":
				return httpsec.Principal{ID: "u1", Scopes: []string{"api:access"}}, nil
			case "Bearer unscoped":
				return httpsec.Principal{ID: "u2", Scopes: []string{"other"}}, nil
			default:
				return httpsec.Principal{}, httpsec.ErrInvalidToken
			}
		},
		IdempotencyStore: NewMemoryIdempotencyStore(16, time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}

	do := func(method, path, tok, idem, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(t.Context(), method, "http://127.0.0.1:8080"+path, bytes.NewBufferString(body))
		r.Host = "127.0.0.1:8080"
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		if idem != "" {
			r.Header.Set("Idempotency-Key", idem)
		}
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	if w := do(http.MethodGet, "/openapi.json", "unscoped", "", ""); w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on missing Config.RequiredScopes, got %d (%s)", w.Code, w.Body.String())
	}
	if w := do(http.MethodGet, "/openapi.json", "scoped", "", ""); w.Code != http.StatusOK ||
		strings.Contains(w.Body.String(), "#/$defs/") ||
		!strings.Contains(w.Body.String(), "#/components/schemas/search_get_Input_Shared") ||
		!strings.Contains(w.Body.String(), "#/components/schemas/items_create_Input_Shared") {
		t.Fatalf("expected op-scoped hoisted OpenAPI 3.1.0 defs with zero #/$defs/, got %d body=%s", w.Code, w.Body.String())
	}
	if w := do(http.MethodGet, "/llms.txt", "scoped", "", ""); w.Code != http.StatusOK || strings.Contains(w.Body.String(), "local.only") {
		t.Fatalf("expected /llms.txt to skip non-HTTP ops, got %d body=%s", w.Code, w.Body.String())
	}
	if w := do(http.MethodGet, "/v1/raw?fields=customval", "scoped", "", ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"id":"customval"`) {
		t.Fatalf("expected raw fields query param preserved, got %d body=%s", w.Code, w.Body.String())
	}
	body := `{"name":"n1","tag":{"key":"k1"}}`
	if w := do(http.MethodPost, "/v1/items", "scoped", "idem-fields", body); w.Code != http.StatusOK {
		t.Fatalf("initial POST failed: %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodPost, "/v1/items?fields=name", "scoped", "idem-fields", body); w.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict when changing ?fields= with same Idempotency-Key, got %d (%s)", w.Code, w.Body.String())
	}
	if calls != 1 {
		t.Fatalf("expected exactly 1 mutating execution, got %d", calls)
	}
}

func TestHTTPAPIPostQueryBindingDeleteQueryParamsAndLocalOnlyOp(t *testing.T) {
	t.Parallel()

	type searchIn struct {
		Query string `json:"q"`
		Page  int    `json:"page,omitzero"`
	}
	type delIn struct {
		ID    string `json:"id"`
		Force bool   `json:"force,omitzero"`
	}
	type out struct {
		Summary string `json:"summary"`
	}

	app := uai.NewApp("post-search", "0.4.0", "POST read-only and DELETE query params")
	uai.MustHandleRead(app, uai.OpSpec[searchIn, out]{
		ID:         "laws.search",
		Summary:    "Search laws via POST with query + body",
		HTTPMethod: http.MethodPost,
		HTTPPath:   "/v1/search",
	}, func(ctx context.Context, in searchIn) (out, error) {
		uai.SetResponseMeta(ctx, uai.ResponseMeta{CacheMaxAge: 5 * time.Minute})
		uai.MarkAuthenticated(ctx)
		return out{Summary: in.Query + ":" + strconv.Itoa(in.Page)}, nil
	})
	uai.MustHandleWrite(app, uai.OpSpec[searchIn, out]{
		ID:         "orders.create",
		Summary:    "Create order with body and query",
		HTTPMethod: http.MethodPost,
		HTTPPath:   "/v1/orders",
	}, func(_ context.Context, in searchIn) (out, error) {
		return out{Summary: in.Query + ":" + strconv.Itoa(in.Page)}, nil
	})
	uai.MustHandleWrite(app, uai.OpSpec[delIn, out]{
		ID:          "items.delete",
		Summary:     "Delete item with query flag",
		HTTPMethod:  http.MethodDelete,
		HTTPPath:    "/v1/items/{id}",
		Annotations: uai.Mutating().AsDestructive().AsIdempotent(),
	}, func(_ context.Context, in delIn) (out, error) {
		return out{Summary: in.ID + ":" + strconv.FormatBool(in.Force)}, nil
	})
	uai.MustHandleWrite(app, uai.OpSpec[delIn, out]{
		ID:        "files.download",
		Summary:   "Local disk download",
		LocalOnly: true,
	}, func(_ context.Context, in delIn) (out, error) {
		return out{Summary: in.ID}, nil
	})

	h, err := NewHandler(app, Config{
		PublicURL:        "https://api.example.com",
		AllowMutations:   true,
		IdempotencyStore: NewMemoryIdempotencyStore(64, time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}

	// POST binds query params (?page=2), overlays JSON body, and MarkAuthenticated forces private, no-store.
	postReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://127.0.0.1:8080/v1/search?page=2", bytes.NewBufferString(`{"q":"code"}`))
	postReq.Host = "127.0.0.1:8080"
	postReq.Header.Set("Content-Type", "application/json")
	postRec := httptest.NewRecorder()
	h.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusOK || !strings.Contains(postRec.Body.String(), `"summary":"code:2"`) || postRec.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("POST query+body bind or private cache failed: code=%d cc=%q body=%s", postRec.Code, postRec.Header().Get("Cache-Control"), postRec.Body.String())
	}

	// Mutating POST idempotency hashes query-bound params too (reusing key with ?page=1 vs ?page=2 -> 409).
	ord1 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://127.0.0.1:8080/v1/orders?page=1", bytes.NewBufferString(`{"q":"item"}`))
	ord1.Host = "127.0.0.1:8080"
	ord1.Header.Set("Content-Type", "application/json")
	ord1.Header.Set("Idempotency-Key", "k-query")
	ord1Rec := httptest.NewRecorder()
	h.ServeHTTP(ord1Rec, ord1)
	if ord1Rec.Code != http.StatusOK {
		t.Fatalf("first idempotent POST failed: %d %s", ord1Rec.Code, ord1Rec.Body.String())
	}
	ord2 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://127.0.0.1:8080/v1/orders?page=2", bytes.NewBufferString(`{"q":"item"}`))
	ord2.Host = "127.0.0.1:8080"
	ord2.Header.Set("Content-Type", "application/json")
	ord2.Header.Set("Idempotency-Key", "k-query")
	ord2Rec := httptest.NewRecorder()
	h.ServeHTTP(ord2Rec, ord2)
	if ord2Rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict when query-bound param changes with same Idempotency-Key, got %d (%s)", ord2Rec.Code, ord2Rec.Body.String())
	}

	// LocalOnly op schema is never leaked via /schemas/{op}.json even when AllowMutations=true.
	localSchemaReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:8080/schemas/files.download.json", http.NoBody)
	localSchemaReq.Host = "127.0.0.1:8080"
	localSchemaRec := httptest.NewRecorder()
	h.ServeHTTP(localSchemaRec, localSchemaReq)
	if localSchemaRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for LocalOnly /schemas/files.download.json, got %d", localSchemaRec.Code)
	}

	// DELETE accepts query params (?force=true) without requiring a JSON body, and OpenAPI documents it as query.
	delReq := httptest.NewRequestWithContext(t.Context(), http.MethodDelete, "http://127.0.0.1:8080/v1/items/42?force=true", http.NoBody)
	delReq.Host = "127.0.0.1:8080"
	delRec := httptest.NewRecorder()
	h.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusOK || !strings.Contains(delRec.Body.String(), `"summary":"42:true"`) {
		t.Fatalf("DELETE query param bind failed: code=%d body=%s", delRec.Code, delRec.Body.String())
	}

	oaReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:8080/openapi.json", http.NoBody)
	oaReq.Host = "127.0.0.1:8080"
	oaRec := httptest.NewRecorder()
	h.ServeHTTP(oaRec, oaReq)
	if oaRec.Code != http.StatusOK || strings.Contains(oaRec.Body.String(), "files.download") || !strings.Contains(oaRec.Body.String(), `"name": "force"`) {
		t.Fatalf("unexpected OpenAPI output: code=%d body=%s", oaRec.Code, oaRec.Body.String())
	}
}
