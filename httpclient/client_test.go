package httpclient_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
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

	const tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01" // typos: ignore-line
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

func TestStatusErrorAllowedHTTPSPortsCookieJarAndRequiredOriginSecret(t *testing.T) {
	t.Parallel()

	// AllowedHTTPSPorts decouples enterprise ports (e.g. 8443) from AllowInsecureHTTP.
	portClient, err := httpclient.New(httpclient.Config{
		AllowedHosts:      []string{"api.example.com"},
		AllowedHTTPSPorts: []int{8443},
	})
	if err != nil {
		t.Fatalf("httpclient.New: %v", err)
	}
	if _, err := portClient.ValidateURL("https://api.example.com:8443/v1"); err != nil {
		t.Fatalf("expected :8443 to pass AllowedHTTPSPorts: %v", err)
	}
	if _, err := portClient.ValidateURL("http://api.example.com:8443/v1"); err == nil {
		t.Fatal("expected plain HTTP to stay forbidden even with AllowedHTTPSPorts")
	}

	// StatusError exposes bounded error body to Go adapters while still unwrapping to *uai.Error.
	var sawCookie string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/set-cookie":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "jar-42", Path: "/"})
			http.Redirect(w, r, "/step2", http.StatusFound)
		case "/step2":
			http.Redirect(w, r, "/step3", http.StatusFound)
		case "/step3":
			http.Redirect(w, r, "/step4", http.StatusFound)
		case "/step4":
			http.Redirect(w, r, "/done", http.StatusFound)
		case "/done":
			sawCookie = r.Header.Get("Cookie")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/bad":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"vendor_code":"INVALID_SIRET"}`))
		}
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)

	jarClient, err := httpclient.New(httpclient.Config{
		AllowedHosts:      []string{u.Hostname()},
		AllowLoopback:     true,
		AllowInsecureHTTP: true,
		EnableCookieJar:   true,
		MaxRedirects:      6,
	})
	if err != nil {
		t.Fatalf("httpclient.New(jar): %v", err)
	}
	var out map[string]any
	if _, err := jarClient.GetJSON(t.Context(), srv.URL+"/set-cookie", nil, &out); err != nil {
		t.Fatalf("4-hop redirect with CookieJar failed: %v", err)
	}
	if sawCookie != "sid=jar-42" {
		t.Fatalf("expected cookie jar to forward sid=jar-42, got %q", sawCookie)
	}

	_, err = jarClient.GetJSON(t.Context(), srv.URL+"/bad", nil, &out)
	se, ok := errors.AsType[*httpclient.StatusError](err)
	if !ok || se.StatusCode != http.StatusUnprocessableEntity || string(se.Body) != `{"vendor_code":"INVALID_SIRET"}` {
		t.Fatalf("expected StatusError with vendor body, got %v", err)
	}
	uerr, ok := errors.AsType[*uai.Error](err)
	if !ok || uerr.Code != uai.CodeUsage {
		t.Fatalf("expected StatusError to unwrap to CodeUsage, got %v", err)
	}

	// Origin with SecretRequired must fail closed when secret is absent.
	reqClient, err := httpclient.NewForOrigin(uai.Origin{
		Name:           "private",
		BaseURL:        srv.URL,
		SecretName:     "MISSING_KEY",
		SecretRequired: true,
	}, func(cfg *httpclient.Config) {
		cfg.AllowLoopback = true
		cfg.AllowInsecureHTTP = true
	})
	if err != nil {
		t.Fatalf("NewForOrigin: %v", err)
	}
	if _, err := reqClient.GetJSON(t.Context(), srv.URL+"/done", nil, &out); err == nil {
		t.Fatal("expected SecretRequired origin to fail closed without secrets")
	} else if uaiErr, ok := errors.AsType[*uai.Error](err); !ok || uaiErr.Code != uai.CodeAuthRequired {
		t.Fatalf("expected CodeAuthRequired, got %v", err)
	}
}

func TestStatusErrorAllowedPortsCookieJarAndRequiredOriginSecret(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/err":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"vendor_code":"E_BAD_DATE","detail":"use YYYY-MM-DD"}`))
		case "/v1/hop1":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "jar-123", Path: "/"})
			http.Redirect(w, r, "/v1/hop2", http.StatusFound)
		case "/v1/hop2":
			http.Redirect(w, r, "/v1/hop3", http.StatusFound)
		case "/v1/hop3":
			http.Redirect(w, r, "/v1/hop4", http.StatusFound)
		case "/v1/hop4":
			http.Redirect(w, r, "/v1/final", http.StatusFound)
		case "/v1/final":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"cookie":"` + r.Header.Get("Cookie") + `"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	hc, err := httpclient.New(httpclient.Config{
		AllowedHosts:      []string{u.Hostname()},
		AllowLoopback:     true,
		AllowInsecureHTTP: true,
		EnableCookieJar:   true,
		MaxRedirects:      6,
	})
	if err != nil {
		t.Fatal(err)
	}

	// DoJSON returns *httpclient.StatusError preserving bounded upstream body while unwrapping to *uai.Error.
	var dst map[string]any
	_, err = hc.GetJSON(t.Context(), srv.URL+"/v1/err", nil, &dst)
	se, ok := errors.AsType[*httpclient.StatusError](err)
	if !ok || se.StatusCode != http.StatusBadRequest || string(se.Body) != `{"vendor_code":"E_BAD_DATE","detail":"use YYYY-MM-DD"}` {
		t.Fatalf("expected StatusError with vendor body, got %v", err)
	}
	uerr, ok := errors.AsType[*uai.Error](err)
	if !ok || uerr.Code != uai.CodeUsage {
		t.Fatalf("expected StatusError to unwrap to CodeUsage, got %v", err)
	}

	// 4-hop redirect chain succeeds with MaxRedirects: 6 and preserves CookieJar cookie.
	if _, err := hc.GetJSON(t.Context(), srv.URL+"/v1/hop1", nil, &dst); err != nil {
		t.Fatalf("multi-hop redirect with CookieJar failed: %v", err)
	}
	if dst["cookie"] != "sid=jar-123" {
		t.Fatalf("expected CookieJar cookie sid=jar-123, got %v", dst)
	}

	// AllowedHTTPSPorts permits :8443 while still rejecting plain http://.
	portClient, err := httpclient.New(httpclient.Config{
		AllowedHosts:      []string{"api.example.com"},
		AllowedHTTPSPorts: []int{8443},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := portClient.ValidateURL("https://api.example.com:8443/v1"); err != nil {
		t.Fatalf("expected AllowedHTTPSPorts 8443 to pass: %v", err)
	}
	if _, err := portClient.ValidateURL("http://api.example.com:8443/v1"); err == nil {
		t.Fatal("expected plain HTTP on 8443 to remain rejected")
	}

	// Origin.SecretRequired fails closed when secret is missing from context.
	reqClient, err := httpclient.NewForOrigin(uai.Origin{
		Name:           "secure",
		BaseURL:        srv.URL + "/v1",
		SecretName:     "REQUIRED_TOKEN",
		SecretRequired: true,
	}, func(cfg *httpclient.Config) {
		cfg.AllowLoopback = true
		cfg.AllowInsecureHTTP = true
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reqClient.GetJSON(t.Context(), srv.URL+"/v1/final", nil, &dst); err == nil {
		t.Fatal("expected auth_required when Origin.SecretRequired is missing")
	} else if uaiErr, ok := errors.AsType[*uai.Error](err); !ok || uaiErr.Code != uai.CodeAuthRequired {
		t.Fatalf("expected CodeAuthRequired, got %v", err)
	}
}

func TestMultiHopCrossOriginRedirectStripsReinjectedHeaders(t *testing.T) {
	t.Parallel()

	var hop2Auth, hop2APIKey, hop2Cookie string
	var backToAKey string
	var serverBURL string

	// Server B receives a cross-origin redirect from A, then redirects once
	// internally on B (/b1 -> /b2) AND has an endpoint /bounce back to A.
	var serverAURL string
	srvB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/b1":
			http.Redirect(w, r, serverBURL+"/b2", http.StatusFound)
		case "/b2":
			hop2Auth = r.Header.Get("Authorization")
			hop2APIKey = r.Header.Get("X-Api-Key")
			hop2Cookie = r.Header.Get("Cookie")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/bounce":
			http.Redirect(w, r, serverAURL+"/a-secret", http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srvB.Close)
	serverBURL = srvB.URL

	srvA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, serverBURL+"/b1", http.StatusFound)
		case "/start-bounce":
			http.Redirect(w, r, serverBURL+"/bounce", http.StatusFound)
		case "/a-secret":
			backToAKey = r.Header.Get("X-Api-Key")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srvA.Close)
	serverAURL = srvA.URL

	hc, err := httpclient.New(httpclient.Config{
		AllowedHosts:      []string{"127.0.0.1"},
		AllowLoopback:     true,
		AllowInsecureHTTP: true,
		MaxRedirects:      5,
	})
	if err != nil {
		t.Fatal(err)
	}
	headers := map[string]string{
		"Authorization": "Bearer super-secret",
		"X-API-Key":     "key-secret",
		"Cookie":        "SID=cookie-secret",
	}
	var out map[string]any
	// 1. A -> B/1 -> B/2 must NOT leak A's headers onto B/2.
	if _, err := hc.GetJSON(t.Context(), srvA.URL+"/start", headers, &out); err != nil {
		t.Fatalf("A -> B/1 -> B/2 failed: %v", err)
	}
	if hop2Auth != "" || hop2APIKey != "" || hop2Cookie != "" {
		t.Fatalf("cross-origin 2-hop redirect leaked headers to B/2: auth=%q key=%q cookie=%q", hop2Auth, hop2APIKey, hop2Cookie)
	}
	// 2. A -> B -> A must NOT let cross-origin B steer credentials back to A.
	if _, err := hc.GetJSON(t.Context(), srvA.URL+"/start-bounce", headers, &out); err != nil {
		t.Fatalf("A -> B -> A failed: %v", err)
	}
	if backToAKey != "" {
		t.Fatalf("A -> B -> A redirect preserved sensitive X-API-Key=%q", backToAKey)
	}
}

func TestCookieJarRotationRetryAndPublicSuffixConfinement(t *testing.T) {
	t.Parallel()

	var attempts int
	var seenCookies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenCookies = append(seenCookies, r.Header.Get("Cookie"))
		switch r.URL.Path {
		case "/retry":
			attempts++
			if attempts == 1 {
				http.SetCookie(w, &http.Cookie{Name: "SID", Value: "rotated", Path: "/"})
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/redirect":
			http.SetCookie(w, &http.Cookie{Name: "SID", Value: "rotated-redir", Path: "/"})
			http.Redirect(w, r, "/after", http.StatusFound)
		case "/after":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/download":
			w.Header().Set("Content-Type", "application/pdf")
			_, _ = w.Write([]byte("%PDF-1.7\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	hc, err := httpclient.New(httpclient.Config{
		AllowedHosts:      []string{"127.0.0.1"},
		AllowLoopback:     true,
		AllowInsecureHTTP: true,
		EnableCookieJar:   true,
		MaxRetries:        1,
		MaxRedirects:      4,
		Authenticator: httpclient.AuthenticatorFunc(func(_ context.Context, req *http.Request) error {
			req.Header.Set("Cookie", "SID=stale; XSRF=keep")
			return nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if _, err := hc.GetJSON(t.Context(), srv.URL+"/retry", nil, &out); err != nil {
		t.Fatalf("retry with CookieJar failed: %v", err)
	}
	if len(seenCookies) != 2 || seenCookies[1] != "XSRF=keep; SID=rotated" {
		t.Fatalf("expected retry to supersede stale SID without duplicating Cookie, got %v", seenCookies)
	}

	seenCookies = nil
	if _, err := hc.GetJSON(t.Context(), srv.URL+"/redirect", nil, &out); err != nil {
		t.Fatalf("redirect with CookieJar rotation failed: %v", err)
	}
	if len(seenCookies) != 2 || strings.Contains(seenCookies[1], "SID=stale") || !strings.Contains(seenCookies[1], "SID=rotated-redir") {
		t.Fatalf("expected redirect hop to use rotated cookie without stale duplicate, got %v", seenCookies)
	}

	// Sibling Client.Download also deduplicates rotated jar cookies against static authenticator headers.
	seenCookies = nil
	if _, err := hc.Download(t.Context(), srv.URL+"/download", nil, t.TempDir(), "doc.pdf", 1024, false); err != nil {
		t.Fatalf("Download with rotated CookieJar failed: %v", err)
	}
	if len(seenCookies) != 1 || strings.Contains(seenCookies[0], "SID=stale") || !strings.Contains(seenCookies[0], "SID=rotated-redir") {
		t.Fatalf("expected Download to send rotated cookie without stale duplicate, got %v", seenCookies)
	}
}

func TestNewForOriginConfigSecretsFallbackAndMultiSecretGuard(t *testing.T) {
	t.Parallel()

	var sawHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawHeader = r.Header.Get("X-Api-Key")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(srv.Close)

	orig := uai.Origin{
		Name:       "catalog",
		BaseURL:    srv.URL + "/api/1",
		SecretName: "TEST_API_KEY",
		AuthHeader: "X-API-KEY",
	}
	hc, err := httpclient.NewForOrigin(orig, func(cfg *httpclient.Config) {
		cfg.AllowLoopback = true
		cfg.AllowInsecureHTTP = true
		cfg.Secrets = staticSecrets{"TEST_API_KEY": "from-config"}
	})
	if err != nil {
		t.Fatalf("NewForOrigin: %v", err)
	}
	var out map[string]any
	metaCtx, meta := uai.WithResponseMeta(t.Context())
	// Even when ctx carries a non-nil empty SecretLookup (as CLI/MCP/HTTP surfaces do),
	// per-key fallback resolves Config.Secrets AND marks ResponseMeta.Authenticated.
	metaCtx = uai.WithSecrets(metaCtx, staticSecrets{})
	if _, err := hc.GetJSON(metaCtx, srv.URL+"/api/1/items", nil, &out); err != nil {
		t.Fatalf("GetJSON with Config.Secrets fallback failed: %v", err)
	}
	if sawHeader != "from-config" || !meta.Authenticated {
		t.Fatalf("expected X-API-KEY from Config.Secrets fallback and Authenticated=true, got header=%q auth=%v", sawHeader, meta.Authenticated)
	}
	// Context secrets take precedence over Config.Secrets fallback.
	ctx := uai.WithSecrets(t.Context(), staticSecrets{"TEST_API_KEY": "from-ctx"})
	if _, err := hc.GetJSON(ctx, srv.URL+"/api/1/items", nil, &out); err != nil {
		t.Fatalf("GetJSON with ctx secrets failed: %v", err)
	}
	if sawHeader != "from-ctx" {
		t.Fatalf("expected ctx secret to override Config.Secrets, got %q", sawHeader)
	}

	// AllowPublicHTTPS rejects Origin.Secrets as well as Origin.SecretName.
	if _, err := httpclient.NewForOrigin(uai.Origin{
		Name:    "oauth",
		BaseURL: "https://api.example.com",
		Secrets: []string{"CLIENT_ID", "CLIENT_SECRET"},
	}, func(cfg *httpclient.Config) {
		cfg.AllowPublicHTTPS = true
	}); err == nil {
		t.Fatal("expected AllowPublicHTTPS + Origin.Secrets to fail closed")
	}
}

func TestDownloadRetriesTransient5xx(t *testing.T) {
	t.Parallel()

	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts++
		if attempts == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("recovered-payload"))
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)

	hc, err := httpclient.New(httpclient.Config{
		AllowedHosts:      []string{u.Hostname()},
		AllowLoopback:     true,
		AllowInsecureHTTP: true,
		MaxRetries:        1,
		MaxRetrySleep:     time.Second,
	})
	if err != nil {
		t.Fatalf("httpclient.New: %v", err)
	}
	rec, err := hc.Download(t.Context(), srv.URL+"/file.txt", nil, t.TempDir(), "file.txt", 1024, false)
	if err != nil || attempts != 2 || rec.Bytes != int64(len("recovered-payload")) {
		t.Fatalf("expected download retry to succeed on attempt 2: attempts=%d rec=%+v err=%v", attempts, rec, err)
	}
}
