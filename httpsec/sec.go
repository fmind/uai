// Package httpsec provides shared fail-closed HTTP security middlewares,
// unified OAuth 2.1 JWT/JWKS authentication, and shared ServerConfig used
// across mcp, httpapi, and custom UAI protocol surfaces.
package httpsec

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/fmind/uai"
)

// DefaultLoopbackHosts is the default Host allowlist for local servers.
var DefaultLoopbackHosts = []string{"127.0.0.1", "localhost", "::1"}

// GuardOptions configures Host, Origin, optional public URL scheme, and
// explicit cross-origin allowlists for GuardHostAndOriginWithOptions and Harden.
type GuardOptions struct {
	AllowedHosts   []string
	AllowedOrigins []string
	PublicURL      string
}

// Harden wraps next with UAI's canonical 4-layer HTTP security stack:
// baseline security headers -> W3C traceparent -> Host/Origin/CORS guard ->
// compressed-body rejection.
func Harden(opts GuardOptions, next http.Handler) http.Handler {
	effectiveHosts := AutoAllowPublicHost(opts.AllowedHosts, opts.PublicURL)
	h := RejectCompressed(next)
	h = GuardHostAndOriginWithOptions(GuardOptions{
		AllowedHosts:   effectiveHosts,
		AllowedOrigins: opts.AllowedOrigins,
		PublicURL:      opts.PublicURL,
	}, h)
	h = PropagateTraceparent(h)
	return BaselineHeadersMiddleware(h)
}

// ApplyBaselineHeaders sets baseline defense-in-depth HTTP security headers.
func ApplyBaselineHeaders(w http.ResponseWriter, isHTTPS bool) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	if isHTTPS {
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
	}
}

// BaselineHeadersMiddleware wraps next to apply baseline security headers on every response.
func BaselineHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ApplyBaselineHeaders(w, r.TLS != nil)
		next.ServeHTTP(w, r)
	})
}

// GuardHostAndOrigin unconditionally enforces an explicit Host allowlist plus
// strict same-origin Sec-Fetch-Site and Origin validation across ALL HTTP
// methods (including GET and HEAD), layered with stdlib http.CrossOriginProtection.
func GuardHostAndOrigin(allowedHosts []string, next http.Handler) http.Handler {
	return GuardHostAndOriginWithOptions(GuardOptions{AllowedHosts: allowedHosts}, next)
}

// GuardHostAndOriginWithOptions enforces Host allowlisting plus same-origin
// Sec-Fetch-Site/Origin protection while honoring explicit trusted origins
// (for example MCP Inspector at http://localhost:6274) with scoped CORS headers.
func GuardHostAndOriginWithOptions(opts GuardOptions, next http.Handler) http.Handler {
	hosts := normalizeHosts(opts.AllowedHosts)
	trustedOrigins := normalizeOrigins(opts.AllowedOrigins)
	publicScheme := extractPublicScheme(opts.PublicURL)
	cop := http.NewCrossOriginProtection()
	for _, orig := range trustedOrigins {
		_ = cop.AddTrustedOrigin(orig)
	}
	guarded := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqHost := ExtractHost(r.Host)
		if reqHost == "" || !slices.Contains(hosts, reqHost) {
			http.Error(w, "Invalid Host header", http.StatusForbidden)
			return
		}
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		trustedOrigin := origin != "" && matchesTrustedOrigin(origin, trustedOrigins)
		if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "same-origin" && sfs != "none" {
			if !trustedOrigin {
				http.Error(w, "Cross-site or same-site request rejected", http.StatusForbidden)
				return
			}
		}
		if origin != "" && !trustedOrigin {
			if !isSameOriginHeader(origin, r, hosts, publicScheme) {
				http.Error(w, "Cross-origin request rejected", http.StatusForbidden)
				return
			}
		}
		if trustedOrigin {
			applyScopedCORSHeaders(w, origin)
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
	return cop.Handler(guarded)
}

// AutoAllowPublicHost returns an effective Host allowlist that includes the
// hostname from publicURL alongside allowedHosts (or DefaultLoopbackHosts when
// allowedHosts is empty).
func AutoAllowPublicHost(allowedHosts []string, publicURL string) []string {
	hosts := normalizeHosts(allowedHosts)
	pub := strings.TrimSpace(publicURL)
	if pub == "" {
		return hosts
	}
	u, err := url.Parse(pub)
	if err != nil || u.Host == "" {
		return hosts
	}
	pubHost := ExtractHost(u.Host)
	if pubHost != "" && !slices.Contains(hosts, pubHost) {
		hosts = append(hosts, pubHost)
	}
	return hosts
}

// RejectCompressed rejects requests carrying any non-identity Content-Encoding
// header value or token with 415 Unsupported Media Type to prevent decompression bombs.
func RejectCompressed(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, hdr := range r.Header.Values("Content-Encoding") {
			for tok := range strings.SplitSeq(hdr, ",") {
				enc := strings.ToLower(strings.TrimSpace(tok))
				if enc != "" && enc != "identity" {
					http.Error(w, "Compressed request bodies are not supported", http.StatusUnsupportedMediaType)
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

// SetPrivateNoStore marks authenticated or credential-injecting responses as
// non-cacheable across shared CDNs and proxies.
func SetPrivateNoStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Add("Vary", "Authorization")
}

// ClearWriteDeadline clears the per-request write deadline via ResponseController
// so long-lived SSE streams are governed by context/session timeouts rather
// than http.Server.WriteTimeout.
func ClearWriteDeadline(w http.ResponseWriter) {
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})
}

// ExtractHost returns the lowercase hostname portion of a Host header,
// stripping any port and IPv6 brackets.
func ExtractHost(hostHeader string) string {
	trimmed := strings.TrimSpace(hostHeader)
	if trimmed == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		return strings.ToLower(strings.Trim(h, "[]"))
	}
	return strings.ToLower(strings.Trim(trimmed, "[]"))
}

// IsLoopbackListen reports whether addr binds strictly to a loopback host.
func IsLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		host = strings.TrimSpace(addr)
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// ClientIP returns the caller's IP address, walking X-Forwarded-For from
// right to left (skipping trustedProxies) ONLY when RemoteAddr falls within
// trustedProxies, preventing leftmost-IP spoofing.
func ClientIP(r *http.Request, trustedProxies []netip.Prefix) string {
	remoteHost, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		remoteHost = r.RemoteAddr
	}
	remoteIP, parseErr := netip.ParseAddr(strings.Trim(remoteHost, "[]"))
	if parseErr == nil && len(trustedProxies) > 0 && isTrusted(remoteIP, trustedProxies) {
		var chain []netip.Addr
		for _, hdr := range r.Header.Values("X-Forwarded-For") {
			for tok := range strings.SplitSeq(hdr, ",") {
				if ip, pErr := netip.ParseAddr(strings.TrimSpace(tok)); pErr == nil {
					chain = append(chain, ip.Unmap())
				}
			}
		}
		for _, ip := range slices.Backward(chain) {
			if !isTrusted(ip, trustedProxies) {
				return ip.String()
			}
		}
		if len(chain) > 0 {
			return chain[0].String()
		}
	}
	if parseErr == nil {
		return remoteIP.Unmap().String()
	}
	return remoteHost
}

// NewServer creates a hardened *http.Server with explicit Slowloris timeouts,
// 1 MiB MaxHeaderBytes, and HTTP/1.1 + unencrypted HTTP/2 (h2c) support.
func NewServer(addr string, handler http.Handler) *http.Server {
	var protos http.Protocols
	protos.SetHTTP1(true)
	protos.SetUnencryptedHTTP2(true)
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
		Protocols:         &protos,
	}
}

// ServeGraceful binds addr on a hardened http.Server and shuts down cleanly
// within 10 seconds when ctx is canceled.
func ServeGraceful(ctx context.Context, addr string, handler http.Handler) error {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return uai.UsageError("--listen address must not be empty")
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", trimmed)
	if err != nil {
		return uai.RuntimeError("listen on "+trimmed, err)
	}
	srv := NewServer(trimmed, handler)
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()
	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return nil
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return uai.RuntimeError("serve HTTP", err)
	}
}

// RandomHexID returns n random bytes encoded as lowercase hex (>= 16 bytes for 128-bit IDs).
func RandomHexID(n int) (string, error) {
	if n < 16 {
		n = 16
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// StatusWriter wraps http.ResponseWriter to capture status codes while
// preserving Unwrap() for http.ResponseController, Flusher, and deadlines.
type StatusWriter struct {
	http.ResponseWriter

	Status int
}

// WriteHeader records status and delegates to the underlying ResponseWriter.
func (w *StatusWriter) WriteHeader(status int) {
	w.Status = status
	w.ResponseWriter.WriteHeader(status)
}

// Unwrap exposes the underlying ResponseWriter for http.ResponseController.
func (w *StatusWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// PropagateTraceparent echoes a valid W3C traceparent header onto the response
// AND stores it on r.Context() so outbound httpclient requests propagate it
// without importing OpenTelemetry.
func PropagateTraceparent(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if tp := strings.TrimSpace(r.Header.Get("Traceparent")); isValidTraceparent(tp) {
			w.Header().Set("Traceparent", tp)
			r = r.WithContext(uai.WithTraceparent(r.Context(), tp))
		}
		next.ServeHTTP(w, r)
	})
}

func applyScopedCORSHeaders(w http.ResponseWriter, origin string) {
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", origin)
	h.Add("Vary", "Origin")
	h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
	h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept, Idempotency-Key, Mcp-Session-Id, MCP-Protocol-Version, Last-Event-ID, Traceparent")
	h.Set("Access-Control-Expose-Headers", "Mcp-Session-Id, MCP-Protocol-Version, RateLimit, RateLimit-Policy, Retry-After, Link")
	h.Set("Cross-Origin-Resource-Policy", "cross-origin")
}

func normalizeOrigins(origins []string) []string {
	out := make([]string, 0, len(origins))
	for _, raw := range origins {
		norm, ok := canonicalOrigin(raw)
		if ok && !slices.Contains(out, norm) {
			out = append(out, norm)
		}
	}
	return out
}

func canonicalOrigin(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "null") {
		return "", false
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", false
	}
	if u.Path != "" && u.Path != "/" {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	return scheme + "://" + formatOriginHost(u.Host, scheme), true
}

func matchesTrustedOrigin(origin string, trusted []string) bool {
	if len(trusted) == 0 {
		return false
	}
	norm, ok := canonicalOrigin(origin)
	return ok && slices.Contains(trusted, norm)
}

func isSameOriginHeader(origin string, r *http.Request, allowedHosts []string, publicScheme string) bool {
	if strings.EqualFold(origin, "null") {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if u.Path != "" && u.Path != "/" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	if r.TLS != nil && scheme != "https" {
		return false
	}
	originHost := ExtractHost(u.Host)
	if !slices.Contains(allowedHosts, originHost) {
		return false
	}
	reqScheme := requestScheme(r, publicScheme)
	if r.TLS == nil && publicScheme == "https" && scheme == "https" {
		return formatOriginHost(u.Host, "https") == formatOriginHost(r.Host, "https")
	}
	if scheme != reqScheme {
		return false
	}
	return formatOriginHost(u.Host, scheme) == formatOriginHost(r.Host, reqScheme)
}

func requestScheme(r *http.Request, publicScheme string) string {
	if r.TLS != nil {
		return "https"
	}
	if publicScheme == "https" && !IsLoopbackListen(r.Host) {
		return "https"
	}
	return "http"
}

func extractPublicScheme(publicURL string) string {
	pub := strings.TrimSpace(publicURL)
	if pub == "" {
		return ""
	}
	u, err := url.Parse(pub)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Scheme)
}

func formatOriginHost(hostPort, scheme string) string {
	trimmed := strings.TrimSpace(hostPort)
	host, port, err := net.SplitHostPort(trimmed)
	if err != nil {
		host = strings.Trim(trimmed, "[]")
		port = ""
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	isDefaultPort := port == "" || (scheme == "https" && port == "443") || (scheme == "http" && port == "80")
	if isDefaultPort {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(host, port)
}

func isValidTraceparent(tp string) bool {
	parts := strings.Split(tp, "-")
	if len(parts) != 4 || len(parts[0]) != 2 || len(parts[1]) != 32 || len(parts[2]) != 16 || len(parts[3]) != 2 {
		return false
	}
	if parts[0] == "ff" {
		return false
	}
	for _, p := range parts {
		if !isLowerHex(p) {
			return false
		}
	}
	return !isAllZeros(parts[1]) && !isAllZeros(parts[2])
}

func isLowerHex(s string) bool {
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func isAllZeros(s string) bool {
	for _, c := range s {
		if c != '0' {
			return false
		}
	}
	return true
}

func isTrusted(ip netip.Addr, prefixes []netip.Prefix) bool {
	ip = ip.Unmap()
	for _, p := range prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func normalizeHosts(hosts []string) []string {
	if len(hosts) == 0 {
		return slices.Clone(DefaultLoopbackHosts)
	}
	out := make([]string, 0, len(hosts))
	for _, h := range hosts {
		if clean := ExtractHost(h); clean != "" {
			out = append(out, clean)
		}
	}
	if len(out) == 0 {
		return slices.Clone(DefaultLoopbackHosts)
	}
	return out
}
