package httpsec_test

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/fmind/uai/internal/httpsec"
)

func TestHostOriginCompressionAndClientIP(t *testing.T) {
	t.Parallel()

	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		httpsec.SetPrivateNoStore(w)
		httpsec.ClearWriteDeadline(w)
		w.WriteHeader(http.StatusOK)
	})
	h := httpsec.BaselineHeadersMiddleware(
		httpsec.PropagateTraceparent(
			httpsec.GuardHostAndOrigin(nil, httpsec.RejectCompressed(okHandler)),
		),
	)

	// Valid loopback GET succeeds with security headers and traceparent propagation.
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:8080/v1/x", http.NoBody)
	req.Host = "127.0.0.1:8080"
	req.Header.Set("Traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("Cache-Control") != "private, no-store" || rec.Header().Get("Traceparent") == "" {
		t.Fatalf("unexpected valid response: code=%d headers=%v", rec.Code, rec.Header())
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
	// Spoofed leftmost XFF entry is ignored when walking right-to-left past trusted proxies.
	spoofReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1/", http.NoBody)
	spoofReq.RemoteAddr = "10.0.0.5:1234"
	spoofReq.Header.Add("X-Forwarded-For", "198.51.100.1")
	spoofReq.Header.Add("X-Forwarded-For", "203.0.113.42, 10.0.0.2")
	if got := httpsec.ClientIP(spoofReq, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}); got != "203.0.113.42" {
		t.Fatalf("rightmost untrusted XFF expected 203.0.113.42, got %q", got)
	}
	// Multi-header Content-Encoding smuggling (identity + gzip) rejected with 415.
	smuggle := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://127.0.0.1:8080/v1/x", http.NoBody)
	smuggle.Host = "127.0.0.1:8080"
	smuggle.Header.Add("Content-Encoding", "identity")
	smuggle.Header.Add("Content-Encoding", "gzip")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, smuggle)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 on multi-header gzip smuggling, got %d", rec.Code)
	}
	// Valid vs invalid Traceparent validation.
	tpReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:8080/", http.NoBody)
	tpReq.Host = "127.0.0.1:8080"
	tpReq.Header.Set("Traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, tpReq)
	if rec.Header().Get("Traceparent") == "" {
		t.Fatal("expected valid traceparent to be echoed")
	}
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
