package surfaces_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/fmind/go-claims"
	"github.com/fmind/go-claims/httpseq"

	"github.com/fmind/uai"
	"github.com/fmind/uai/surfaces/httpapi"
	"github.com/fmind/uai/surfaces/httpsec"
	uaimcp "github.com/fmind/uai/surfaces/mcp"
)

var modHTTP = claims.Module{
	Slug:        "http",
	Title:       "Curated HTTP Surface (api-agent)",
	Description: "Stdlib ServeMux + google/jsonschema-go OpenAPI 3.1.0 api-agent discovery stack, RFC 9457 Problem Details, and fail-closed LocalOnly guards.",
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
		app.PromptFS = fstest.MapFS{
			"prompts/audit.md": {Data: []byte("---\nname: audit\ntitle: Audit\ndescription: Audit\narguments:\n  - name: id\n    description: ID\n    required: true\n---\nAudit {{.id}}\n")},
		}
		if err := uai.Handle(app, uai.OpSpec[searchIn, itemOut]{
			ID:             "datasets.search",
			Summary:        "Search datasets",
			CLIPath:        []string{"datasets", "search"},
			HTTPMethod:     http.MethodGet,
			HTTPPath:       "/v1/datasets",
			Annotations:    uai.ReadOnly(),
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
			Annotations: uai.Mutating(),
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

		authFn := func(_ context.Context, r *http.Request) (httpsec.Principal, error) {
			switch r.Header.Get("Authorization") {
			case "Bearer tok-a":
				return httpsec.Principal{ID: "user-a", Scopes: []string{"datasets:read", "datasets:write"}}, nil
			case "Bearer tok-b":
				return httpsec.Principal{ID: "user-b", Scopes: []string{"datasets:read", "datasets:write"}}, nil
			default:
				return httpsec.Principal{}, httpsec.ErrInvalidToken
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

		seq := c.Sequence(claims.SequenceSpec{Group: "http", Title: "Agent HTTP discovery and invocation"})
		traced := httpseq.WrapHandler(seq, "Agent", "UAI HTTP", h)

		bndHTTP.Verify(c,
			claims.Accept("serves OpenAPI 3.1.0, RFC 9727 catalog, and authenticated operations", func() {
				// /health and pre-auth Server Card succeed without auth.
				rec := httptest.NewRecorder()
				traced.ServeHTTP(rec, newLoopbackReq(c, http.MethodGet, "/health", ""))
				if rec.Code != http.StatusOK {
					c.Fatalf("/health expected 200, got %d", rec.Code)
				}
				rec = httptest.NewRecorder()
				traced.ServeHTTP(rec, newLoopbackReq(c, http.MethodGet, "/.well-known/mcp/server-card.json", ""))
				if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), uaimcp.ServerCardSchema) {
					c.Fatalf("pre-auth server card failed: %d", rec.Code)
				}
				rec = httptest.NewRecorder()
				traced.ServeHTTP(rec, newLoopbackReq(c, http.MethodGet, "/openapi.json", ""))
				if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Header().Get("WWW-Authenticate"), "https://api.example.com/.well-known/oauth-protected-resource") {
					c.Fatalf("expected auth-gated /openapi.json 401, got %d", rec.Code)
				}

				// Authenticated OpenAPI 3.1.0, baseline security headers, /schemas/*, RFC 9727 with profile, /llms.txt, skill archive, and prompts.
				req := newLoopbackReq(c, http.MethodGet, "/openapi.json", "Bearer tok-a")
				rec = httptest.NewRecorder()
				traced.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"openapi": "3.1.0"`) || rec.Header().Get("Cache-Control") != "private, no-store" {
					c.Fatalf("unexpected /openapi.json: %d headers=%v body=%s", rec.Code, rec.Header(), rec.Body.String())
				}
				if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("Cross-Origin-Opener-Policy") != "same-origin" {
					c.Fatalf("missing baseline security headers: %v", rec.Header())
				}

				rec = httptest.NewRecorder()
				traced.ServeHTTP(rec, newLoopbackReq(c, http.MethodGet, "/v1/datasets?q=dvf&filters%5Bdept%5D=57&ids=1&ids=2", "Bearer tok-a"))
				if rec.Code != http.StatusOK {
					c.Fatalf("expected object & typed array query params to succeed, got %d %s", rec.Code, rec.Body.String())
				}
				seq.Stop()

				rec = httptest.NewRecorder()
				h.ServeHTTP(rec, newLoopbackReq(c, http.MethodGet, "/schemas/datasets.search.json", "Bearer tok-a"))
				if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"input_schema"`) {
					c.Fatalf("unexpected /schemas/datasets.search.json: %d %s", rec.Code, rec.Body.String())
				}

				rec = httptest.NewRecorder()
				h.ServeHTTP(rec, newLoopbackReq(c, http.MethodGet, "/v1/prompts/audit", "Bearer tok-a"))
				if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Audit {{.id}}") {
					c.Fatalf("unexpected GET /v1/prompts/audit: %d %s", rec.Code, rec.Body.String())
				}

				rec = httptest.NewRecorder()
				h.ServeHTTP(rec, newLoopbackReq(c, http.MethodGet, "/.well-known/api-catalog", "Bearer tok-a"))
				if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), `profile="https://www.rfc-editor.org/info/rfc9727"`) {
					c.Fatalf("unexpected api-catalog: code=%d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
				}

				rec = httptest.NewRecorder()
				h.ServeHTTP(rec, newLoopbackReq(c, http.MethodGet, "/.well-known/agent-skills/index.json", "Bearer tok-a"))
				if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"type": "archive"`) {
					c.Fatalf("unexpected skills index: %d %s", rec.Code, rec.Body.String())
				}

				rec = httptest.NewRecorder()
				h.ServeHTTP(rec, newLoopbackReq(c, http.MethodGet, "/llms.txt", "Bearer tok-a"))
				if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "datasets.search") {
					c.Fatalf("unexpected /llms.txt: %d %s", rec.Code, rec.Body.String())
				}

				// Verify pre-auth /.well-known/oauth-protected-resource and GET / Markdown for Agents + Link headers.
				rec = httptest.NewRecorder()
				h.ServeHTTP(rec, newLoopbackReq(c, http.MethodGet, "/.well-known/oauth-protected-resource", ""))
				if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "https://idp.example.com") {
					c.Fatalf("expected RFC 9728 metadata, got %d %s", rec.Code, rec.Body.String())
				}
				mdReq := newLoopbackReq(c, http.MethodGet, "/", "Bearer tok-a")
				mdReq.Header.Set("Accept", "text/markdown")
				rec = httptest.NewRecorder()
				h.ServeHTTP(rec, mdReq)
				if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "text/markdown") || rec.Header().Get("Link") == "" {
					c.Fatalf("expected Markdown for Agents on GET /, got %d hdr=%v", rec.Code, rec.Header())
				}
			}),
			claims.Reject("rejects unauthenticated discovery, invalid Content-Type, negative max_bytes, and mismatched idempotency with RFC 9457 errors", func() {
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, newLoopbackReq(c, http.MethodGet, "/no-such-route", "Bearer tok-a"))
				if rec.Code != http.StatusNotFound || !strings.Contains(rec.Header().Get("Content-Type"), "application/problem+json") {
					c.Fatalf("expected RFC 9457 404, got %d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
				}
				rec = httptest.NewRecorder()
				h.ServeHTTP(rec, newLoopbackReq(c, http.MethodGet, "/v1/datasets?q=dvf&fields=title", "Bearer tok-a"))
				if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"body"`) || rec.Header().Get("Ratelimit") == "" {
					c.Fatalf("unexpected GET /v1/datasets: code=%d hdr=%v body=%s", rec.Code, rec.Header(), rec.Body.String())
				}
				// Negative ?max_bytes=-1 fails closed (never disables byte ceiling).
				rec = httptest.NewRecorder()
				h.ServeHTTP(rec, newLoopbackReq(c, http.MethodGet, "/v1/datasets?q=dvf&max_bytes=-1", "Bearer tok-a"))
				if rec.Code != http.StatusUnprocessableEntity {
					c.Fatalf("expected 422 on negative max_bytes, got %d", rec.Code)
				}

				// POST without application/json Content-Type fails with 415 Problem Details.
				badCT := newLoopbackReq(c, http.MethodPost, "/v1/datasets", "Bearer tok-a")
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
					r := httptest.NewRequestWithContext(c.Context(), http.MethodPost, "http://127.0.0.1:8080/v1/datasets", bytes.NewBufferString(body))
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
			}),
		)
	})
}

func TestHTTPLocalOnlyAndCustomStatusCode(t *testing.T) {
	t.Parallel()

	modHTTP.Test(t, claims.Spec{
		ID:          "HTTP-LOCAL-ONLY-AND-STATUS",
		Title:       "api-agent refuses LocalOnly apps, emits OpenAPI bearerAuth strictly from inbound AuthVerifier, and honors ResponseMeta.StatusCode",
		Description: "Prevents accidental HTTP exposure of single-user LocalOnly session adapters, keeps outbound secret specs from emitting false OpenAPI bearerAuth, and supports 201/202/204 status codes via ResponseMeta.",
		Tags:        []string{"http", "security"},
	}, func(c *claims.C) {
		bndHTTP.Verify(c,
			claims.Reject("refuses LocalOnly apps from exposing network HTTP surfaces", func() {
				localApp := uai.NewApp("portal-local", "0.2.0", "Local portal")
				localApp.LocalOnly = true
				if _, err := httpapi.NewHandler(localApp, httpapi.Config{}); err == nil {
					c.Fatal("expected LocalOnly app to fail closed in httpapi.NewHandler")
				}
			}),
		)

		c.Step("Verify ResponseMeta.StatusCode 201 Created and inbound-only OpenAPI bearerAuth", func() {
			type createIn struct {
				Name string `json:"name"`
			}
			type createOut struct {
				ID string `json:"id"`
			}
			app := uai.NewApp("items", "0.2.0", "Items API")
			uai.MustHandleWrite(app, uai.OpSpec[createIn, createOut]{
				ID:       "items.create",
				Summary:  "Create item",
				HTTPPath: "/v1/items",
				Auth:     uai.AuthSpec{Mode: uai.AuthOptional, Secrets: []string{"UPSTREAM_KEY"}},
			}, func(ctx context.Context, in createIn) (createOut, error) {
				uai.SetResponseMeta(ctx, uai.ResponseMeta{StatusCode: http.StatusCreated})
				return createOut{ID: in.Name}, nil
			})
			h, err := httpapi.NewHandler(app, httpapi.Config{
				AllowMutations: true,
			})
			if err != nil {
				c.Fatal(err)
			}
			oaRec := httptest.NewRecorder()
			h.ServeHTTP(oaRec, newLoopbackReq(c, http.MethodGet, "/openapi.json", ""))
			if oaRec.Code != http.StatusOK || strings.Contains(oaRec.Body.String(), `"bearerAuth"`) {
				c.Fatalf("expected no bearerAuth when inbound AuthVerifier is nil: code=%d body=%s", oaRec.Code, oaRec.Body.String())
			}
			postReq := httptest.NewRequestWithContext(c.Context(), http.MethodPost, "http://127.0.0.1:8080/v1/items", strings.NewReader(`{"name":"n1"}`))
			postReq.Host = "127.0.0.1:8080"
			postReq.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, postReq)
			if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), `"id":"n1"`) {
				c.Fatalf("expected 201 Created from ResponseMeta.StatusCode, got %d %s", rec.Code, rec.Body.String())
			}
		})
	})
}

func newLoopbackReq(c *claims.C, method, path, authHdr string) *http.Request {
	c.Helper()
	req := httptest.NewRequestWithContext(c.Context(), method, "http://127.0.0.1:8080"+path, http.NoBody)
	req.Host = "127.0.0.1:8080"
	if authHdr != "" {
		req.Header.Set("Authorization", authHdr)
	}
	return req
}
