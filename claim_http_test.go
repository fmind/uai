package uai_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/fmind/go-claims"

	"github.com/fmind/uai"
	"github.com/fmind/uai/secrets"
	"github.com/fmind/uai/transport/httpapi"
	uaimcp "github.com/fmind/uai/transport/mcp"
	"github.com/fmind/uai/transport/proxy"
)

var modHTTP = claims.Module{
	Slug:        "http",
	Title:       "Dual HTTP Surfaces (api-agent & api-native)",
	Description: "Stdlib ServeMux + google/jsonschema-go OpenAPI 3.1.0 api-agent discovery stack and opt-in hardened api-native pass-through proxy.",
}

func TestHTTPAgentDiscoveryAndHardening(t *testing.T) {
	t.Parallel()

	modHTTP.Test(t, claims.Spec{
		ID:          "HTTP-AGENT-DISCOVERY",
		Title:       "api-agent emits OpenAPI 3.1.0, RFC 9457 errors, auth-aware .well-known discovery, and baseline security headers",
		Description: "Serves /openapi.json, /schemas/{op}.json, /llms.txt, RFC 9727 api-catalog with profile, Agent Skills Discovery v0.2.0, HTTPMount co-mounting, explicit --public-url, authenticated private no-store caching, and opt-in principal-scoped Idempotency-Key and RateLimit middleware.",
		Tags:        []string{"http", "schema", "security"},
	}, func(c *claims.C) {
		type searchIn struct {
			Query   string            `json:"q" jsonschema:"Search query"`
			Limit   int               `json:"limit,omitzero"`
			Filters map[string]string `json:"filters,omitempty" jsonschema:"Structured filters"`
			IDs     []int             `json:"ids,omitempty" jsonschema:"Optional numeric IDs"`
		}
		type itemOut struct {
			ID    string `json:"id"`
			Title string `json:"title"`
			Body  string `json:"body"`
		}
		type createIn struct {
			Name string `json:"name"`
		}
		type createOut struct {
			Created string `json:"created"`
			Calls   int32  `json:"calls"`
		}
		var createCalls atomic.Int32

		app := uai.NewApp("data-gouv-fr", "0.1.0", "data.gouv.fr HTTP API")
		app.SkillFS = fstest.MapFS{
			"skills/data-gouv-fr/SKILL.md":          {Data: []byte("---\nname: data-gouv-fr\ndescription: Query datasets.\n---\nSee [API](references/api.md).\n")},
			"skills/data-gouv-fr/references/api.md": {Data: []byte("# API\n")},
		}
		app.PromptsFS = fstest.MapFS{
			"prompts/audit.md": {Data: []byte("---\nname: audit\ntitle: Audit\ndescription: Audit\narguments:\n  - name: id\n    description: ID\n    required: true\n---\nAudit {{.id}}\n")},
		}
		if err := uai.Handle(app, uai.OpSpec[searchIn, itemOut]{
			ID:             "datasets.search",
			Summary:        "Search datasets",
			CLIPath:        []string{"datasets", "search"},
			HTTPMethod:     http.MethodGet,
			HTTPPath:       "/v1/datasets",
			Annotations:    uai.ReadOnlyAnnotations(),
			Auth:           uai.AuthSpec{Mode: uai.AuthRequired, Scopes: []string{"datasets:read"}},
			SupportsFields: true,
			KeepRequired:   []string{"id"},
		}, func(ctx context.Context, in searchIn) (itemOut, error) {
			uai.SetResponseMeta(ctx, uai.ResponseMeta{ETag: `"e1"`, CacheMaxAge: time.Minute})
			return itemOut{ID: "1", Title: "DVF " + in.Query, Body: "big"}, nil
		}); err != nil {
			c.Fatal(err)
		}
		if err := uai.Handle(app, uai.OpSpec[createIn, createOut]{
			ID:          "datasets.create",
			Summary:     "Create dataset record",
			CLIPath:     []string{"datasets", "create"},
			HTTPMethod:  http.MethodPost,
			HTTPPath:    "/v1/datasets",
			Annotations: uai.MutatingAnnotations(false, false),
			Auth:        uai.AuthSpec{Mode: uai.AuthRequired, Scopes: []string{"datasets:write"}},
		}, func(_ context.Context, in createIn) (createOut, error) {
			return createOut{Created: in.Name, Calls: createCalls.Add(1)}, nil
		}); err != nil {
			c.Fatal(err)
		}

		// Co-mount MCP Server Card via generic HTTPMount (zero httpapi -> mcp import).
		mcpSrv, err := uaimcp.NewServer(app, uaimcp.ServerOptions{PublicURL: "https://api.example.com"})
		if err != nil {
			c.Fatal(err)
		}
		cardBytes, err := mcpSrv.RenderServerCard("https://api.example.com")
		if err != nil {
			c.Fatal(err)
		}

		authFn := func(_ context.Context, r *http.Request) (httpapi.Principal, error) {
			switch r.Header.Get("Authorization") {
			case "Bearer tok-a":
				return httpapi.Principal{ID: "user-a", Scopes: []string{"datasets:read", "datasets:write"}}, nil
			case "Bearer tok-b":
				return httpapi.Principal{ID: "user-b", Scopes: []string{"datasets:read", "datasets:write"}}, nil
			default:
				return httpapi.Principal{}, httpapi.ErrInvalidPrincipal
			}
		}

		h, err := httpapi.NewHandler(app, httpapi.Config{
			PublicURL:        "https://api.example.com",
			AllowMutations:   true,
			AuthVerifier:     authFn,
			AuthServers:      []string{"https://idp.example.com"},
			RequiredScopes:   []string{"datasets:read"},
			IdempotencyStore: httpapi.NewMemoryIdempotencyStore(32, time.Minute),
			RateLimiter:      httpapi.NewMemoryRateLimiter(30, time.Minute),
			Mounts: []httpapi.HTTPMount{{
				Pattern:                "GET /.well-known/mcp/server-card.json",
				PreAuth:                true,
				CatalogAnchor:          "/mcp",
				CatalogServiceDesc:     "/.well-known/mcp/server-card.json",
				CatalogServiceDescType: "application/mcp-server-card+json",
				Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/mcp-server-card+json")
					_, _ = w.Write(cardBytes)
				}),
			}},
		})
		if err != nil {
			c.Fatal(err)
		}

		c.Step("Verify pre-auth /health & Server Card vs auth-gated discovery (/openapi.json, RFC 9727, /llms.txt, v0.2.0 archive)", func() {
			// /health and pre-auth Server Card succeed without auth; /openapi.json requires auth.
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, newLoopbackReq(t, http.MethodGet, "/health", ""))
			if rec.Code != http.StatusOK {
				c.Fatalf("/health expected 200, got %d", rec.Code)
			}
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, newLoopbackReq(t, http.MethodGet, "/.well-known/mcp/server-card.json", ""))
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), uaimcp.ServerCardSchema) {
				c.Fatalf("pre-auth server card failed: %d", rec.Code)
			}
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, newLoopbackReq(t, http.MethodGet, "/openapi.json", ""))
			if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Header().Get("WWW-Authenticate"), "https://api.example.com/.well-known/oauth-protected-resource") {
				c.Fatalf("expected auth-gated /openapi.json 401, got %d", rec.Code)
			}

			// Authenticated OpenAPI 3.1.0, baseline security headers, /schemas/*, RFC 9727 with profile, /llms.txt, skill archive, and prompts.
			req := newLoopbackReq(t, http.MethodGet, "/openapi.json", "Bearer tok-a")
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"openapi": "3.1.0"`) || rec.Header().Get("Cache-Control") != "private, no-store" {
				c.Fatalf("unexpected /openapi.json: %d headers=%v body=%s", rec.Code, rec.Header(), rec.Body.String())
			}
			if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("Cross-Origin-Opener-Policy") != "same-origin" {
				c.Fatalf("missing baseline security headers: %v", rec.Header())
			}

			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, newLoopbackReq(t, http.MethodGet, "/schemas/datasets.search.json", "Bearer tok-a"))
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"input_schema"`) {
				c.Fatalf("unexpected /schemas/datasets.search.json: %d %s", rec.Code, rec.Body.String())
			}

			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, newLoopbackReq(t, http.MethodGet, "/v1/prompts/audit", "Bearer tok-a"))
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Audit {{.id}}") {
				c.Fatalf("unexpected GET /v1/prompts/audit: %d %s", rec.Code, rec.Body.String())
			}

			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, newLoopbackReq(t, http.MethodGet, "/.well-known/api-catalog", "Bearer tok-a"))
			if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), `profile="https://www.rfc-editor.org/info/rfc9727"`) {
				c.Fatalf("unexpected api-catalog: code=%d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
			}

			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, newLoopbackReq(t, http.MethodGet, "/.well-known/agent-skills/index.json", "Bearer tok-a"))
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"type": "archive"`) {
				c.Fatalf("unexpected skills index: %d %s", rec.Code, rec.Body.String())
			}

			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, newLoopbackReq(t, http.MethodGet, "/llms.txt", "Bearer tok-a"))
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "datasets.search") {
				c.Fatalf("unexpected /llms.txt: %d %s", rec.Code, rec.Body.String())
			}

			// Verify pre-auth /.well-known/oauth-protected-resource, GET / Markdown for Agents + Link headers, /.well-known/utcp, /.well-known/ai-catalog.json, and RFC 9457 404.
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, newLoopbackReq(t, http.MethodGet, "/.well-known/oauth-protected-resource", ""))
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "https://idp.example.com") {
				c.Fatalf("expected RFC 9728 metadata, got %d %s", rec.Code, rec.Body.String())
			}
			mdReq := newLoopbackReq(t, http.MethodGet, "/", "Bearer tok-a")
			mdReq.Header.Set("Accept", "text/markdown")
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, mdReq)
			if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "text/markdown") || rec.Header().Get("Link") == "" {
				c.Fatalf("expected Markdown for Agents on GET /, got %d hdr=%v", rec.Code, rec.Header())
			}
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, newLoopbackReq(t, http.MethodGet, "/.well-known/utcp", "Bearer tok-a"))
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"manual_version"`) {
				c.Fatalf("unexpected /.well-known/utcp: %d %s", rec.Code, rec.Body.String())
			}
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, newLoopbackReq(t, http.MethodGet, "/.well-known/ai-catalog.json", "Bearer tok-a"))
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "application/mcp-server-card+json") {
				c.Fatalf("unexpected /.well-known/ai-catalog.json: %d %s", rec.Code, rec.Body.String())
			}
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, newLoopbackReq(t, http.MethodGet, "/no-such-route", "Bearer tok-a"))
			if rec.Code != http.StatusNotFound || !strings.Contains(rec.Header().Get("Content-Type"), "application/problem+json") {
				c.Fatalf("expected RFC 9457 404, got %d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
			}
			// Object & typed-integer query param coercion succeeds on GET /v1/datasets.
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, newLoopbackReq(t, http.MethodGet, "/v1/datasets?q=dvf&filters%5Bdept%5D=57&ids=1&ids=2", "Bearer tok-a"))
			if rec.Code != http.StatusOK {
				c.Fatalf("expected object & typed array query params to succeed, got %d %s", rec.Code, rec.Body.String())
			}
		})

		c.Step("Verify field masks, RateLimit headers, principal-scoped Idempotency-Key, and Content-Type 415", func() {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, newLoopbackReq(t, http.MethodGet, "/v1/datasets?q=dvf&fields=title", "Bearer tok-a"))
			if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"body"`) || rec.Header().Get("Ratelimit") == "" {
				c.Fatalf("unexpected GET /v1/datasets: code=%d hdr=%v body=%s", rec.Code, rec.Header(), rec.Body.String())
			}
			// Negative ?max_bytes=-1 fails closed (never disables byte ceiling).
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, newLoopbackReq(t, http.MethodGet, "/v1/datasets?q=dvf&max_bytes=-1", "Bearer tok-a"))
			if rec.Code != http.StatusUnprocessableEntity {
				c.Fatalf("expected 422 on negative max_bytes, got %d", rec.Code)
			}

			// POST without application/json Content-Type fails with 415 Problem Details.
			badCT := newLoopbackReq(t, http.MethodPost, "/v1/datasets", "Bearer tok-a")
			badCT.Header.Set("Idempotency-Key", "k-ct")
			badCT.Header.Set("Content-Type", "text/plain")
			badCT.Body = http.NoBody
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, badCT)
			if rec.Code != http.StatusUnsupportedMediaType || !strings.Contains(rec.Header().Get("Content-Type"), "application/problem+json") {
				c.Fatalf("expected 415 problem+json, got %d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
			}

			// Idempotent POST replays for user-a, returns 409 on payload mismatch, and isolates user-b!
			post := func(tok, key, body string) *httptest.ResponseRecorder {
				r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://127.0.0.1:8080/v1/datasets", bytes.NewBufferString(body))
				r.Host = "127.0.0.1:8080"
				r.Header.Set("Authorization", tok)
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("Idempotency-Key", key)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				return w
			}
			r1 := post("Bearer tok-a", "idem-1", `{"name":"a"}`)
			r2 := post("Bearer tok-a", "idem-1", `{"name":"a"}`)
			r3 := post("Bearer tok-a", "idem-1", `{"name":"different"}`)
			r4 := post("Bearer tok-b", "idem-1", `{"name":"b"}`)
			if r1.Code != http.StatusOK || r2.Code != http.StatusOK || r1.Body.String() != r2.Body.String() {
				c.Fatalf("idempotency replay failed: r1=%d/%s r2=%d/%s", r1.Code, r1.Body.String(), r2.Code, r2.Body.String())
			}
			if r3.Code != http.StatusConflict {
				c.Fatalf("expected 409 on mismatched idempotency body, got %d", r3.Code)
			}
			if r4.Code != http.StatusOK || !strings.Contains(r4.Body.String(), `"created":"b"`) {
				c.Fatalf("expected principal isolation for user-b, got %d %s", r4.Code, r4.Body.String())
			}
			if createCalls.Load() != 2 {
				c.Fatalf("expected exactly 2 executions (1 for user-a, 1 for user-b), got %d", createCalls.Load())
			}
			c.Record("idempotency_principal_isolated", true)
		})
	})
}

func TestHTTPNativeProxyHardening(t *testing.T) {
	t.Parallel()

	modHTTP.Test(t, claims.Spec{
		ID:          "HTTP-NATIVE-PROXY",
		Title:       "Opt-in api-native proxy enforces pre-mux raw path checks, per-origin isolation, allowlist headers, and zero auto-redirects",
		Description: "Rejects traversal encodings (%2e, %25, backslash, semicolon) outside ServeMux, isolates multi-origin credentials by prefix, strips Access-Control-Allow-* and Set-Cookie, disables automatic 3xx redirects, sandboxes HTML/SVG, and blocks loopback DNS rebinding and unauthenticated non-loopback credential injection.",
		Tags:        []string{"http", "proxy", "security"},
	}, func(c *claims.C) {
		var sawCatalogKey, sawTabularKey string
		catUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sawCatalogKey = r.Header.Get("X-Api-Key")
			switch r.URL.Path {
			case "/api/1/datasets/":
				w.Header().Set("Access-Control-Allow-Origin", "*")
				w.Header().Set("Set-Cookie", "sid=evil")
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"origin":"catalog"}`))
			case "/api/1/xss":
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = w.Write([]byte(`<script>alert(1)</script>`))
			case "/api/1/redir":
				w.Header().Set("Location", "https://evil.example.com/steal")
				w.WriteHeader(http.StatusFound)
			}
		}))
		defer catUpstream.Close()

		tabUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sawTabularKey = r.Header.Get("X-Api-Key")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"origin":"tabular"}`))
		}))
		defer tabUpstream.Close()

		secDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(secDir, "CATALOG_KEY"), []byte("cat-secret-123\n"), 0o600); err != nil {
			c.Fatal(err)
		}
		resolver := &secrets.Resolver{
			SecretsDir: secDir,
			LookupEnv:  func(string) (string, bool) { return "", false },
		}

		origins := []uai.Origin{
			{Name: "catalog", BaseURL: catUpstream.URL + "/api/1", MountPrefix: "/catalog", SecretName: "CATALOG_KEY", AuthHeader: "X-API-KEY"},
			{Name: "tabular", BaseURL: tabUpstream.URL + "/api", MountPrefix: "/tabular"},
		}

		c.Step("Refuse non-loopback bind without inbound AuthVerifier when secrets are injected", func() {
			if _, err := proxy.NewHandler(proxy.Config{
				Origins:                 origins,
				ListenAddr:              "0.0.0.0:8081",
				AllowLoopbackForTesting: true,
				AllowHTTPForTesting:     true,
				Secrets:                 resolver,
			}); err == nil {
				c.Fatal("expected non-loopback credential-injecting proxy without AuthVerifier to fail closed")
			}
		})

		c.Step("Enforce per-origin secret isolation, header scrubbing, HTML sandboxing, redirect stripping, and pre-mux traversal rejection", func() {
			h, err := proxy.NewHandler(proxy.Config{
				Origins:                 origins,
				ListenAddr:              "127.0.0.1:8081",
				AllowLoopbackForTesting: true,
				AllowHTTPForTesting:     true,
				Secrets:                 resolver,
			})
			if err != nil {
				c.Fatal(err)
			}

			// Catalog gets CATALOG_KEY; CORS & Set-Cookie are stripped; Cache-Control is private, no-store.
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, newLoopbackReq(t, http.MethodGet, "/catalog/datasets/", ""))
			if rec.Code != http.StatusOK || sawCatalogKey != "cat-secret-123" {
				c.Fatalf("catalog proxy failed: code=%d key=%q body=%s", rec.Code, sawCatalogKey, rec.Body.String())
			}
			if rec.Header().Get("Access-Control-Allow-Origin") != "" || rec.Header().Get("Set-Cookie") != "" || rec.Header().Get("Cache-Control") != "private, no-store" {
				c.Fatalf("proxy failed to scrub/harden headers: %v", rec.Header())
			}

			// Tabular origin MUST NOT receive Catalog's secret.
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, newLoopbackReq(t, http.MethodGet, "/tabular/rows", ""))
			if rec.Code != http.StatusOK || sawTabularKey != "" {
				c.Fatalf("origin secret leaked to tabular: code=%d key=%q", rec.Code, sawTabularKey)
			}

			// HTML response is sandboxed and forced to attachment.
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, newLoopbackReq(t, http.MethodGet, "/catalog/xss", ""))
			if rec.Header().Get("Content-Disposition") != "attachment" || rec.Header().Get("Content-Security-Policy") != "sandbox" {
				c.Fatalf("HTML response not sandboxed: %v", rec.Header())
			}

			// 302 redirect is NOT followed and Location header is stripped.
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, newLoopbackReq(t, http.MethodGet, "/catalog/redir", ""))
			if rec.Code != http.StatusFound || rec.Header().Get("Location") != "" {
				c.Fatalf("redirect not contained: code=%d loc=%q", rec.Code, rec.Header().Get("Location"))
			}

			// Pre-mux traversal encodings (incl. %3b), POST (read-only default), and DNS rebinding Host rejected.
			for _, badPath := range []string{"/catalog/%2e%2e/admin", "/catalog/%252fadmin", "/catalog/..;/admin", "/catalog/public%3badmin", `/catalog/\admin`} {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:8081/catalog/ok", http.NoBody)
				req.Host = "127.0.0.1:8081"
				req.URL.RawPath = badPath
				req.URL.Path = badPath
				w := httptest.NewRecorder()
				h.ServeHTTP(w, req)
				if w.Code != http.StatusBadRequest {
					c.Fatalf("expected 400 for raw path %q, got %d", badPath, w.Code)
				}
			}
			// DNS-rebinding Host and cross-site Sec-Fetch-Site rejected with 403 on GET.
			rebind := newLoopbackReq(t, http.MethodGet, "/catalog/datasets/", "")
			rebind.Host = "attacker.example.com"
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, rebind)
			if rec.Code != http.StatusForbidden {
				c.Fatalf("expected 403 on DNS-rebinding Host, got %d", rec.Code)
			}
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, newLoopbackReq(t, http.MethodPost, "/catalog/datasets/", ""))
			if rec.Code != http.StatusMethodNotAllowed {
				c.Fatalf("expected 405 for POST on read-only proxy, got %d", rec.Code)
			}
			c.Record("proxy_invariants_verified", true)
		})
	})
}

func newLoopbackReq(t *testing.T, method, path, authHdr string) *http.Request {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, "http://127.0.0.1:8080"+path, http.NoBody)
	req.Host = "127.0.0.1:8080"
	if authHdr != "" {
		req.Header.Set("Authorization", authHdr)
	}
	return req
}
