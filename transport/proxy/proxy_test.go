package proxy

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fmind/uai"
	"github.com/fmind/uai/secrets"
)

func TestProxyValidationAndHardeningEdges(t *testing.T) {
	t.Parallel()

	// Missing origins, invalid URL, and duplicate prefixes fail closed.
	if _, err := NewHandler(Config{}); err == nil {
		t.Fatal("expected error for empty origins")
	}
	if _, err := NewHandler(Config{Origins: []uai.Origin{{Name: "bad", BaseURL: "://bad"}}}); err == nil {
		t.Fatal("expected error for invalid base URL")
	}
	if _, err := NewHandler(Config{Origins: []uai.Origin{
		{Name: "a", BaseURL: "https://a.example.com", MountPrefix: "/same"},
		{Name: "b", BaseURL: "https://b.example.com", MountPrefix: "/same"},
	}}); err == nil {
		t.Fatal("expected error for duplicate mount prefix")
	}

	// Raw path control byte and empty path checks.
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

	h, err := NewHandler(Config{
		Origins: []uai.Origin{{
			Name:       "single",
			BaseURL:    upstream.URL,
			SecretName: "UP_TOKEN",
			AuthPrefix: "Bearer ",
		}},
		AllowMutations:          true,
		AllowLoopbackForTesting: true,
		AllowHTTPForTesting:     true,
		MaxResponseBytes:        256,
		Secrets:                 resolver,
		AuthVerifier: func(_ context.Context, r *http.Request) error {
			if r.Header.Get("Authorization") != "Bearer inbound-ok" {
				return errors.New("denied")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Unauthorized caller fails with 401.
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:8081/items", http.NoBody)
	req.Host = "127.0.0.1:8081"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	// Authorized POST swaps inbound token for upstream secret, respects Connection drop, and scrubs auth query overrides.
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

	// Oversized upstream response fails closed with 502 and restores baseline CSP.
	req = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:8081/big", http.NoBody)
	req.Host = "127.0.0.1:8081"
	req.Header.Set("Authorization", "Bearer inbound-ok")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatalf("expected 502 with CSP on oversized upstream response, got %d hdr=%v", rec.Code, rec.Header())
	}

	// Unknown prefix on multi-origin proxy returns 404.
	multi, err := NewHandler(Config{
		Origins: []uai.Origin{
			{Name: "one", BaseURL: upstream.URL},
			{Name: "two", BaseURL: upstream.URL},
		},
		AllowLoopbackForTesting: true,
		AllowHTTPForTesting:     true,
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
}
