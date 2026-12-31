package httpsec_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fmind/uai"
	"github.com/fmind/uai/surfaces/httpsec"
)

func TestHostOriginCompressionAndClientIP(t *testing.T) {
	t.Parallel()

	var seenTP string
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenTP = uai.TraceparentFromContext(r.Context())
		httpsec.SetPrivateNoStore(w)
		httpsec.ClearWriteDeadline(w)
		w.WriteHeader(http.StatusOK)
	})
	h := httpsec.BaselineHeadersMiddleware(
		httpsec.PropagateTraceparent(
			httpsec.GuardHostAndOrigin(nil, httpsec.RejectCompressed(okHandler)),
		),
	)

	// Valid loopback GET succeeds with security headers and traceparent propagation to response and context.
	const validTP = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01" // typos: ignore-line
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:8080/v1/x", http.NoBody)
	req.Host = "127.0.0.1:8080"
	req.Header.Set("Traceparent", validTP)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("Cache-Control") != "private, no-store" || rec.Header().Get("Traceparent") != validTP || seenTP != validTP {
		t.Fatalf("unexpected valid response: code=%d headers=%v seenTP=%q", rec.Code, rec.Header(), seenTP)
	}

	// DNS rebinding Host rejected.
	badHost := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://evil.com:8080/v1/x", http.NoBody)
	badHost.Host = "evil.com:8080"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, badHost)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on bad Host, got %d", rec.Code)
	}

	// Cross-site GET rejected even though CrossOriginProtection alone permits GET.
	badSFS := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:8080/v1/x", http.NoBody)
	badSFS.Host = "127.0.0.1:8080"
	badSFS.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, badSFS)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-site GET, got %d", rec.Code)
	}

	// Null Origin rejected.
	badOrigin := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:8080/v1/x", http.NoBody)
	badOrigin.Host = "127.0.0.1:8080"
	badOrigin.Header.Set("Origin", "null")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, badOrigin)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on null Origin, got %d", rec.Code)
	}

	// Compressed body rejected with 415.
	comp := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://127.0.0.1:8080/v1/x", http.NoBody)
	comp.Host = "127.0.0.1:8080"
	comp.Header.Set("Content-Encoding", "gzip")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, comp)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 on gzip body, got %d", rec.Code)
	}

	// Loopback detection and trusted-proxy ClientIP.
	if !httpsec.IsLoopbackListen("127.0.0.1:8080") || !httpsec.IsLoopbackListen("[::1]:8080") || httpsec.IsLoopbackListen("0.0.0.0:8080") {
		t.Fatal("unexpected IsLoopbackListen result")
	}
	ipReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1/", http.NoBody)
	ipReq.RemoteAddr = "10.0.0.5:1234"
	ipReq.Header.Set("X-Forwarded-For", "203.0.113.9, 10.0.0.5")
	if got := httpsec.ClientIP(ipReq, nil); got != "10.0.0.5" {
		t.Fatalf("untrusted XFF must be ignored, got %q", got)
	}
	if got := httpsec.ClientIP(ipReq, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}); got != "203.0.113.9" {
		t.Fatalf("trusted proxy XFF expected 203.0.113.9, got %q", got)
	}
	spoofReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1/", http.NoBody)
	spoofReq.RemoteAddr = "10.0.0.5:1234"
	spoofReq.Header.Add("X-Forwarded-For", "198.51.100.1")
	spoofReq.Header.Add("X-Forwarded-For", "203.0.113.42, 10.0.0.2")
	if got := httpsec.ClientIP(spoofReq, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}); got != "203.0.113.42" {
		t.Fatalf("rightmost untrusted XFF expected 203.0.113.42, got %q", got)
	}

	// Multi-header Content-Encoding smuggling rejected with 415.
	smuggle := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://127.0.0.1:8080/v1/x", http.NoBody)
	smuggle.Host = "127.0.0.1:8080"
	smuggle.Header.Add("Content-Encoding", "identity")
	smuggle.Header.Add("Content-Encoding", "gzip")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, smuggle)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 on multi-header gzip smuggling, got %d", rec.Code)
	}

	// Invalid all-zero Traceparent rejected.
	badTP := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:8080/", http.NoBody)
	badTP.Host = "127.0.0.1:8080"
	badTP.Header.Set("Traceparent", "00-00000000000000000000000000000000-0000000000000000-01")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, badTP)
	if rec.Header().Get("Traceparent") != "" {
		t.Fatal("expected all-zero traceparent to be rejected")
	}

	if id, err := httpsec.RandomHexID(16); err != nil || len(id) != 32 {
		t.Fatalf("unexpected RandomHexID: %q %v", id, err)
	}
	srv := httpsec.NewServer("127.0.0.1:0", h)
	if srv.ReadHeaderTimeout == 0 || srv.MaxHeaderBytes != 1<<20 {
		t.Fatalf("unexpected NewServer timeouts: %+v", srv)
	}
}

func TestTrustedOriginsAutoPublicHostAndServeGraceful(t *testing.T) {
	t.Parallel()

	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	hosts := httpsec.AutoAllowPublicHost(nil, "https://mcp.example.com")
	if !slices.Contains(hosts, "mcp.example.com") || !slices.Contains(hosts, "127.0.0.1") {
		t.Fatalf("expected AutoAllowPublicHost to include public host and loopback, got %v", hosts)
	}

	h := httpsec.Harden(httpsec.GuardOptions{
		AllowedHosts:   hosts,
		AllowedOrigins: []string{"http://localhost:6274", "https://app.example.com:443", "http://[::1]:6274"},
		PublicURL:      "https://mcp.example.com",
	}, okHandler)

	// Trusted origin (MCP Inspector) succeeds on cross-site preflight and POST.
	pre := httptest.NewRequestWithContext(t.Context(), http.MethodOptions, "http://127.0.0.1:8080/mcp", http.NoBody)
	pre.Host = "127.0.0.1:8080"
	pre.Header.Set("Origin", "http://localhost:6274")
	pre.Header.Set("Sec-Fetch-Site", "same-site")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, pre)
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != "http://localhost:6274" {
		t.Fatalf("expected trusted preflight 204 with ACAO, got %d hdr=%v", rec.Code, rec.Header())
	}

	// Browser omits default :443 on Origin when --allowed-origin configured with :443, and IPv6 trusted origin works on POST.
	for _, orig := range []string{"http://localhost:6274", "https://app.example.com", "http://[::1]:6274"} {
		post := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://mcp.example.com/mcp", http.NoBody)
		post.Host = "mcp.example.com"
		post.Header.Set("Origin", orig)
		post.Header.Set("Sec-Fetch-Site", "cross-site")
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, post)
		if rec.Code != http.StatusOK || rec.Header().Get("Access-Control-Allow-Origin") != orig {
			t.Fatalf("expected trusted POST 200 for origin %s, got %d", orig, rec.Code)
		}
	}

	// Same-origin HTTPS Origin behind TLS termination (r.TLS == nil with https PublicURL) succeeds.
	tlsProxied := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://mcp.example.com/mcp", http.NoBody)
	tlsProxied.Host = "mcp.example.com"
	tlsProxied.Header.Set("Origin", "https://mcp.example.com")
	tlsProxied.Header.Set("Sec-Fetch-Site", "same-origin")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, tlsProxied)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected same-origin HTTPS behind TLS proxy to succeed, got %d", rec.Code)
	}

	// Cross-scheme HTTP Origin (without Sec-Fetch-Site) is rejected behind HTTPS PublicURL.
	for _, downgrade := range []string{"http://mcp.example.com", "http://mcp.example.com:80"} {
		badScheme := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://mcp.example.com/mcp", http.NoBody)
		badScheme.Host = "mcp.example.com"
		badScheme.Header.Set("Origin", downgrade)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, badScheme)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 on cross-scheme Origin %s behind HTTPS PublicURL, got %d", downgrade, rec.Code)
		}
	}

	// Cross-scheme HTTPS Origin is rejected against plain HTTP loopback handler.
	plainLoopback := httpsec.Harden(httpsec.GuardOptions{}, okHandler)
	badHTTPS := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://127.0.0.1:80/mcp", http.NoBody)
	badHTTPS.Host = "127.0.0.1:80"
	badHTTPS.Header.Set("Origin", "https://127.0.0.1:443")
	rec = httptest.NewRecorder()
	plainLoopback.ServeHTTP(rec, badHTTPS)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on https Origin against plain http host, got %d", rec.Code)
	}

	// Untrusted origin is still rejected with 403.
	evil := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://mcp.example.com/mcp", http.NoBody)
	evil.Host = "mcp.example.com"
	evil.Header.Set("Origin", "https://evil.example.com")
	evil.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, evil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected untrusted origin 403, got %d", rec.Code)
	}

	// ServeGraceful rejects empty addr and drains cleanly on cancel.
	if err := httpsec.ServeGraceful(t.Context(), "", okHandler); err == nil {
		t.Fatal("expected empty listen address error")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Millisecond)
	defer cancel()
	if err := httpsec.ServeGraceful(ctx, "127.0.0.1:0", okHandler); err != nil {
		t.Fatalf("ServeGraceful error = %v", err)
	}
}

func TestLifecycleHeadersAndPublicCacheMiddleware(t *testing.T) {
	t.Parallel()

	// Zero values return a clean pass-through middleware without setting headers.
	noopMW, err := httpsec.LifecycleHeaders(time.Time{}, time.Time{}, "")
	if err != nil {
		t.Fatalf("expected zero LifecycleHeaders to succeed, got %v", err)
	}
	noopRec := httptest.NewRecorder()
	noopMW(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })).
		ServeHTTP(noopRec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1/", http.NoBody))
	if noopRec.Header().Get("Deprecation") != "" || noopRec.Header().Get("Sunset") != "" || noopRec.Header().Get("Link") != "" {
		t.Fatalf("expected zero LifecycleHeaders to emit no headers, got %v", noopRec.Header())
	}
	// Header injection or non-http(s) URLs in sunsetLink fail closed.
	for _, bad := range []string{"javascript:alert(1)", "https://example.com/a\r\nX-Inject: 1", "https://example.com/a>;rel=evil", "https://user:pass@example.com/doc"} {
		if _, err := httpsec.LifecycleHeaders(time.Time{}, time.Time{}, bad); err == nil {
			t.Fatalf("expected invalid sunsetLink %q to fail", bad)
		}
	}

	depAt := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	sunsetAt := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	lifeMW, err := httpsec.LifecycleHeaders(depAt, sunsetAt, "https://docs.example.com/migration")
	if err != nil {
		t.Fatal(err)
	}
	cacheMW := httpsec.PublicCacheMiddleware(2 * time.Minute)
	h := lifeMW(cacheMW(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/private" {
			httpsec.SetPrivateNoStore(w)
		}
		w.WriteHeader(http.StatusOK)
	})))

	// Unauthenticated GET gets RFC 9745 Deprecation, RFC 8594 Sunset, rel="sunset" Link, and public max-age=120.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1/public", http.NoBody))
	if rec.Header().Get("Deprecation") != "@1780272000" || rec.Header().Get("Sunset") != "Fri, 01 Jan 2027 00:00:00 GMT" ||
		!strings.Contains(rec.Header().Get("Link"), `<https://docs.example.com/migration>; rel="sunset"`) ||
		rec.Header().Get("Cache-Control") != "public, max-age=120" {
		t.Fatalf("unexpected lifecycle/public-cache headers: %v", rec.Header())
	}

	// Handler-set private, no-store is NEVER overwritten by PublicCacheMiddleware.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1/private", http.NoBody))
	if rec.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("expected private, no-store preserved, got %q", rec.Header().Get("Cache-Control"))
	}

	// Authenticated requests (Authorization header or Principal in context) and POST requests never receive public Cache-Control.
	authReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1/public", http.NoBody)
	authReq.Header.Set("Authorization", "Bearer tok")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, authReq)
	if rec.Header().Get("Cache-Control") != "" {
		t.Fatalf("expected no public Cache-Control on Authorization request, got %q", rec.Header().Get("Cache-Control"))
	}

	ctxReq := httptest.NewRequestWithContext(httpsec.WithPrincipal(t.Context(), httpsec.Principal{ID: "u1"}), http.MethodGet, "http://127.0.0.1/public", http.NoBody)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, ctxReq)
	if rec.Header().Get("Cache-Control") != "" {
		t.Fatalf("expected no public Cache-Control with context principal, got %q", rec.Header().Get("Cache-Control"))
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://127.0.0.1/public", http.NoBody))
	if rec.Header().Get("Cache-Control") != "" {
		t.Fatalf("expected no public Cache-Control on POST, got %q", rec.Header().Get("Cache-Control"))
	}
}
