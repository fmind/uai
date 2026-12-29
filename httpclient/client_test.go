package httpclient_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fmind/uai"
	"github.com/fmind/uai/httpclient"
)

func TestClientValidationRedirectsAndRetries(t *testing.T) {
	t.Parallel()

	if _, err := httpclient.New(httpclient.Config{}); err == nil {
		t.Fatal("expected error with empty AllowedHosts")
	}
	if err := httpclient.ValidateIP(netip.MustParseAddr("fe80::1%eth0"), false); err == nil {
		t.Fatal("expected zoned IP rejection")
	}
	for _, blocked := range []string{"::169.254.169.254", "::ffff:0:127.0.0.1", "fec0::1", "192.0.0.1", "192.88.99.1", "2001:2::1", "2001:10::1", "2001:20::1"} {
		if err := httpclient.ValidateIP(netip.MustParseAddr(blocked), false); err == nil {
			t.Fatalf("expected RFC 6890 / translation IP %s to be blocked", blocked)
		}
	}

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/flaky":
			if attempts.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write([]byte(`{"recovered":true}`))
		case "/api/redir-ok":
			http.Redirect(w, r, "/api/target", http.StatusFound)
		case "/api/redir-escape":
			http.Redirect(w, r, "/admin/secret", http.StatusFound)
		case "/api/target":
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/notfound":
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	hc, err := httpclient.New(httpclient.Config{
		AllowedHosts:        []string{u.Hostname()},
		AllowedPathPrefixes: []string{"/api/"},
		AllowLoopback:       true,
		AllowInsecureHTTP:   true,
		MaxRetries:          2,
		MaxRetrySleep:       2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Reject userinfo, disallowed host, and disallowed path.
	if _, err := hc.ValidateURL("http://user:pass@" + u.Host + "/api/ok"); err == nil {
		t.Fatal("expected userinfo rejection")
	}
	if _, err := hc.ValidateURL("https://evil.example.com/api/ok"); err == nil {
		t.Fatal("expected disallowed host rejection")
	}
	if _, err := hc.ValidateURL(srv.URL + "/admin/secret"); err == nil {
		t.Fatal("expected disallowed path prefix rejection")
	}

	// Retry recovers from transient 503 on GET.
	var res map[string]any
	if _, err := hc.GetJSON(t.Context(), srv.URL+"/api/flaky", nil, &res); err != nil {
		t.Fatalf("expected retry recovery, got err=%v", err)
	}
	if recovered, _ := res["recovered"].(bool); !recovered {
		t.Fatalf("expected recovered=true, got res=%v", res)
	}

	// Same-origin redirect within /api/ succeeds; redirect escaping to /admin/ fails closed.
	if _, err := hc.GetJSON(t.Context(), srv.URL+"/api/redir-ok", nil, &res); err != nil {
		t.Fatalf("expected allowed redirect, got %v", err)
	}
	if okFlag, _ := res["ok"].(bool); !okFlag {
		t.Fatalf("expected ok=true on redirect, got res=%v", res)
	}
	if _, err := hc.GetJSON(t.Context(), srv.URL+"/api/redir-escape", nil, &res); err == nil {
		t.Fatal("expected prefix-escaping redirect to fail")
	}

	// 404 maps to CodeNotFound.
	if _, err := hc.GetJSON(t.Context(), srv.URL+"/api/notfound", nil, &res); err == nil {
		t.Fatal("expected 404 error")
	} else if uerr, ok := errors.AsType[*uai.Error](err); !ok || uerr.Code != uai.CodeNotFound {
		t.Fatalf("expected CodeNotFound, got %v", err)
	}
	if _, err := hc.GetJSON(t.Context(), srv.URL+"/api/forbidden", nil, &res); err == nil {
		t.Fatal("expected 403 error")
	} else if uerr, ok := errors.AsType[*uai.Error](err); !ok || uerr.Code != uai.CodeForbidden {
		t.Fatalf("expected CodeForbidden, got %v", err)
	}

	// Enforce HTTPS-only, segment-bounded AllowedPathPrefixes, and traversal rejection.
	strict, err := httpclient.New(httpclient.Config{
		AllowedHosts:        []string{"api.example.com"},
		AllowedPathPrefixes: []string{"/v1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		"http://api.example.com/v1",
		"https://api.example.com:8443/v1",
		"https://api.example.com/v1/../admin",
		"https://api.example.com/v1-other/x",
		"https://api.example.com/v1/%2e%2e/admin",
		"https://api.example.com/v1/%252fadmin",
		"https://api.example.com/v1/a%00b",
		"https://api.example.com/v1/a;b",
	} {
		if _, err := strict.ValidateURL(bad); err == nil {
			t.Fatalf("expected strict ValidateURL to reject %q", bad)
		}
	}
	if _, err := strict.ValidateURL("https://api.example.com/v1/items"); err != nil {
		t.Fatalf("expected valid path under /v1 to pass: %v", err)
	}
	if strict.Transport() == nil {
		t.Fatal("expected non-nil Transport()")
	}

	// AllowedHostSuffixes enforces domain boundaries (exact or subdomain, never evil-suffix).
	sfxClient, err := httpclient.New(httpclient.Config{
		AllowedHostSuffixes: []string{".data.gouv.fr"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, good := range []string{"https://data.gouv.fr/a", "https://static.data.gouv.fr/file.csv"} {
		if _, err := sfxClient.ValidateURL(good); err != nil {
			t.Fatalf("expected suffix client to allow %q: %v", good, err)
		}
	}
	if _, err := sfxClient.ValidateURL("https://evil-data.gouv.fr/file.csv"); err == nil {
		t.Fatal("expected suffix client to reject non-boundary host evil-data.gouv.fr")
	}

	// AllowPublicHTTPS permits public HTTPS hosts while forbidding credential headers.
	pubClient, err := httpclient.New(httpclient.Config{AllowPublicHTTPS: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pubClient.ValidateURL("https://cdn.example.org/data.csv"); err != nil {
		t.Fatalf("expected AllowPublicHTTPS to accept public HTTPS URL: %v", err)
	}
	if _, err := pubClient.ValidateURL("http://cdn.example.org/data.csv"); err == nil {
		t.Fatal("expected AllowPublicHTTPS to reject plain HTTP")
	}
	reqWithKey, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://cdn.example.org/data.csv", http.NoBody)
	reqWithKey.Header.Set("Authorization", "Bearer secret")
	if _, err := pubClient.Do(t.Context(), reqWithKey); err == nil {
		t.Fatal("expected AllowPublicHTTPS to forbid credential headers")
	}
}

type staticSecrets map[string]string

func (s staticSecrets) Get(_ context.Context, name string) (string, bool, error) {
	v, ok := s[name]
	return v, ok, nil
}

func (s staticSecrets) Require(_ context.Context, name string) (string, error) {
	if v, ok := s[name]; ok {
		return v, nil
	}
	return "", uai.AuthError("missing", "")
}

func TestOriginClientJSONVerbsTraceparentAndStreamingDownload(t *testing.T) {
	t.Parallel()

	var sawAuth, sawTP, sawMethod string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = r.Header.Get("X-Api-Key")
		sawTP = r.Header.Get("Traceparent")
		sawMethod = r.Method
		switch r.URL.Path {
		case "/v1/items":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"method":"` + r.Method + `"}`))
		case "/v1/file.bin":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte("streamed-binary-payload"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	hc, err := httpclient.NewForOrigin(uai.Origin{
		Name:       "api",
		BaseURL:    srv.URL + "/v1",
		SecretName: "DEMO_KEY",
		AuthHeader: "X-API-KEY",
	}, func(cfg *httpclient.Config) {
		cfg.AllowLoopback = true
		cfg.AllowInsecureHTTP = true
	})
	if err != nil {
		t.Fatalf("NewForOrigin error = %v", err)
	}

	const tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	ctx := uai.WithTraceparent(uai.WithSecrets(t.Context(), staticSecrets{"DEMO_KEY": "origin-secret"}), tp)

	var out map[string]string
	if _, err := hc.PostJSON(ctx, srv.URL+"/v1/items", nil, map[string]string{"name": "a"}, &out); err != nil {
		t.Fatalf("PostJSON error = %v", err)
	}
	if sawAuth != "origin-secret" || sawTP != tp || sawMethod != http.MethodPost || out["method"] != http.MethodPost {
		t.Fatalf("unexpected PostJSON telemetry: auth=%q tp=%q method=%q out=%v", sawAuth, sawTP, sawMethod, out)
	}
	if _, err := hc.PutJSON(ctx, srv.URL+"/v1/items", nil, map[string]string{"name": "b"}, &out); err != nil || out["method"] != http.MethodPut {
		t.Fatalf("PutJSON failed: err=%v out=%v", err, out)
	}
	if _, err := hc.PatchJSON(ctx, srv.URL+"/v1/items", nil, map[string]string{"name": "c"}, &out); err != nil || out["method"] != http.MethodPatch {
		t.Fatalf("PatchJSON failed: err=%v out=%v", err, out)
	}
	if _, err := hc.DeleteJSON(ctx, srv.URL+"/v1/items", nil, &out); err != nil || out["method"] != http.MethodDelete {
		t.Fatalf("DeleteJSON failed: err=%v out=%v", err, out)
	}

	// AllowPublicHTTPS + Origin SecretName fails closed.
	if _, err := httpclient.NewForOrigin(uai.Origin{
		Name:       "bad",
		BaseURL:    "https://api.example.com/v1",
		SecretName: "SECRET_KEY",
	}, func(cfg *httpclient.Config) {
		cfg.AllowPublicHTTPS = true
	}); err == nil {
		t.Fatal("expected AllowPublicHTTPS + SecretName to fail closed")
	}

	dir := t.TempDir()
	rec, err := hc.Download(ctx, srv.URL+"/v1/file.bin", nil, dir, "sub/file.bin", 1024, false)
	if err != nil || rec.Bytes != int64(len("streamed-binary-payload")) || rec.SHA256 == "" {
		t.Fatalf("Download failed: rec=%+v err=%v", rec, err)
	}
}
