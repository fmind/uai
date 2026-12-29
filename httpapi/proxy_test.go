package httpapi

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fmind/uai"
	"github.com/fmind/uai/httpsec"
	"github.com/fmind/uai/secrets"
)

func TestProxyValidationAndHardeningEdges(t *testing.T) {
	t.Parallel()

	if _, err := NewProxyHandler(ProxyConfig{}); err == nil {
		t.Fatal("expected error for empty origins")
	}
	if _, err := NewProxyHandler(ProxyConfig{Origins: []uai.Origin{{Name: "bad", BaseURL: "://bad"}}}); err == nil {
		t.Fatal("expected error for invalid base URL")
	}
	if _, err := NewProxyHandler(ProxyConfig{Origins: []uai.Origin{
		{Name: "a", BaseURL: "https://a.example.com", MountPrefix: "/same"},
		{Name: "b", BaseURL: "https://b.example.com", MountPrefix: "/same"},
	}}); err == nil {
		t.Fatal("expected error for duplicate mount prefix")
	}
	if _, err := NewProxyHandler(ProxyConfig{
		RequiredScopes: []string{"proxy:read"},
		Origins:        []uai.Origin{{Name: "a", BaseURL: "https://a.example.com"}},
	}); err == nil {
		t.Fatal("expected RequiredScopes without AuthVerifier to fail closed")
	}

	if err := ValidateRawEscapedPath(""); err == nil {
		t.Fatal("expected error for empty path")
	}
	if err := ValidateRawEscapedPath("/ok/\x07bad"); err == nil {
		t.Fatal("expected error for control byte in path")
	}

	var gotAuth, gotAccept, gotDropped, gotQuery string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotAccept = r.Header.Get("Accept")
		gotDropped = r.Header.Get("Accept-Language")
		gotQuery = r.URL.RawQuery
		switch r.URL.Path {
		case "/big":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(strings.Repeat("x", 2048)))
		case "/multi-ct":
			w.Header().Add("Content-Type", "text/plain")
			w.Header().Add("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<script>alert(1)</script>`))
		case "/xml":
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(`<root/>`))
		case "/atom-xml":
			w.Header().Set("Content-Type", "application/atom+xml; charset=utf-8")
			_, _ = w.Write([]byte(`<feed/>`))
		case "/comma-ct":
			w.Header().Set("Content-Type", "application/json; charset=utf-8, text/html")
			_, _ = w.Write([]byte(`<script>alert(1)</script>`))
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer upstream.Close()

	secDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(secDir, "UP_TOKEN"), []byte("tok-999"), 0o600); err != nil {
		t.Fatal(err)
	}
	resolver := &secrets.Resolver{
		SecretsDir: secDir,
		LookupEnv:  func(string) (string, bool) { return "", false },
	}

	h, err := NewProxyHandler(ProxyConfig{
		AllowedOrigins: []string{"http://localhost:6274"},
		AllowMutations: true,
		RequiredScopes: []string{"proxy:read"},
		AuthVerifier: func(_ context.Context, r *http.Request) (httpsec.Principal, error) {
			switch r.Header.Get("Authorization") {
			case "Bearer inbound-ok":
				return httpsec.Principal{ID: "u1", Scopes: []string{"proxy:read"}}, nil
			case "Bearer unscoped":
				return httpsec.Principal{ID: "u2", Scopes: []string{"other"}}, nil
			default:
				return httpsec.Principal{}, httpsec.ErrInvalidToken
			}
		},
		Origins: []uai.Origin{{
			Name:       "single",
			BaseURL:    upstream.URL,
			SecretName: "UP_TOKEN",
			AuthPrefix: "Bearer ",
		}},
		AllowLoopback:     true,
		AllowInsecureHTTP: true,
		MaxResponseBytes:  256,
		Secrets:           resolver,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Unauthorized caller fails with 401; insufficient scope fails with 403.
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:8081/items", http.NoBody)
	req.Host = "127.0.0.1:8081"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
	unscopedReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:8081/items", http.NoBody)
	unscopedReq.Host = "127.0.0.1:8081"
	unscopedReq.Header.Set("Authorization", "Bearer unscoped")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, unscopedReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for missing RequiredScopes, got %d", rec.Code)
	}

	req = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://127.0.0.1:8081/items?q=ok&api_key=spoofed&token=bad", bytes.NewBufferString(`{"a":1}`))
	req.Host = "127.0.0.1:8081"
	req.Header.Set("Authorization", "Bearer inbound-ok")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Language", "en")
	req.Header.Set("Connection", "Accept-Language")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || gotAuth != "Bearer tok-999" || gotAccept != "application/json" || gotDropped != "" || gotQuery != "q=ok" {
		t.Fatalf("POST proxy failed: code=%d auth=%q accept=%q dropped=%q query=%q", rec.Code, gotAuth, gotAccept, gotDropped, gotQuery)
	}

	semiReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:8081/items?q=1;api_key=evil", http.NoBody)
	semiReq.Host = "127.0.0.1:8081"
	semiReq.Header.Set("Authorization", "Bearer inbound-ok")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, semiReq)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for semicolon query delimiter, got %d", rec.Code)
	}

	for _, p := range []string{"/multi-ct", "/xml", "/atom-xml", "/comma-ct"} {
		ctReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:8081"+p, http.NoBody)
		ctReq.Host = "127.0.0.1:8081"
		ctReq.Header.Set("Authorization", "Bearer inbound-ok")
		ctReq.Header.Set("Origin", "http://localhost:6274")
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, ctReq)
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Disposition") != "attachment" || rec.Header().Get("Content-Security-Policy") != "sandbox" {
			t.Fatalf("path %s not sandboxed: code=%d hdr=%v", p, rec.Code, rec.Header())
		}
		if (p == "/multi-ct" || p == "/comma-ct") && rec.Header().Get("Content-Type") != "application/octet-stream" {
			t.Fatalf("path %s expected sanitized application/octet-stream Content-Type, got %q", p, rec.Header().Get("Content-Type"))
		}
		if !strings.Contains(strings.Join(rec.Header().Values("Vary"), ","), "Origin") {
			t.Fatalf("expected Vary: Origin preserved on path %s, got %v", p, rec.Header().Values("Vary"))
		}
	}

	req = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:8081/big", http.NoBody)
	req.Host = "127.0.0.1:8081"
	req.Header.Set("Authorization", "Bearer inbound-ok")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatalf("expected 502 with CSP on oversized upstream response, got %d hdr=%v", rec.Code, rec.Header())
	}

	// Multi-origin proxy with PreAuthRateLimiter returns 404 on unknown prefix and 429 on flood.
	multi, err := NewProxyHandler(ProxyConfig{
		Origins: []uai.Origin{
			{Name: "one", BaseURL: upstream.URL},
			{Name: "two", BaseURL: upstream.URL},
		},
		AllowLoopback:      true,
		AllowInsecureHTTP:  true,
		PreAuthRateLimiter: NewMemoryRateLimiter(1, time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:8081/unknown/x", http.NoBody)
	req.Host = "127.0.0.1:8081"
	rec = httptest.NewRecorder()
	multi.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown origin mount, got %d", rec.Code)
	}
	req2 := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:8081/one/items", http.NoBody)
	req2.Host = "127.0.0.1:8081"
	rec2 := httptest.NewRecorder()
	multi.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 from proxy PreAuthRateLimiter, got %d", rec2.Code)
	}
}
