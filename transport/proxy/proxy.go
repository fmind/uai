// Package proxy implements the opt-in hardened api-native pass-through reverse
// proxy enforcing pre-mux raw path validation, per-origin prefix and credential
// isolation, allowlist request/response headers, zero auto-redirects, HTML/SVG
// sandboxing, and loopback DNS-rebinding protection.
package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/fmind/uai"
	"github.com/fmind/uai/httpclient"
	"github.com/fmind/uai/httpsec"
)

// Default proxy payload ceilings.
const (
	DefaultMaxRequestBytes  int64 = 1 << 20
	DefaultMaxResponseBytes int64 = 4 << 20
)

var (
	allowedReqHeaders = []string{
		"Accept",
		"Accept-Language",
		"Content-Type",
		"If-Modified-Since",
		"If-None-Match",
		"Range",
		"Traceparent",
	}
	allowedRespHeaders = []string{
		"Content-Type",
		"ETag",
		"Last-Modified",
		"RateLimit",
		"RateLimit-Policy",
		"Retry-After",
	}
	activeContentTypes = []string{
		"text/html",
		"application/xhtml+xml",
		"image/svg+xml",
		"application/javascript",
		"text/javascript",
	}
)

// AuthVerifier validates inbound callers before api-native forwards requests.
type AuthVerifier func(ctx context.Context, r *http.Request) error

// Config configures the opt-in api-native reverse proxy.
type Config struct {
	Origins                 []uai.Origin
	ListenAddr              string
	AllowedHosts            []string
	AllowedOrigins          []string
	AllowMutations          bool
	AllowLoopbackForTesting bool
	AllowHTTPForTesting     bool
	MaxRequestBytes         int64
	MaxResponseBytes        int64
	Secrets                 uai.SecretLookup
	AuthVerifier            AuthVerifier
	Logger                  *slog.Logger
}

type originMount struct {
	origin    uai.Origin
	prefix    string
	targetURL *url.URL
	proxy     *httputil.ReverseProxy
}

// NewHandler constructs a hardened api-native http.Handler from cfg.
func NewHandler(cfg Config) (http.Handler, error) {
	if len(cfg.Origins) == 0 {
		return nil, uai.UsageError("api-native requires at least one declared upstream Origin")
	}
	if cfg.MaxRequestBytes <= 0 {
		cfg.MaxRequestBytes = DefaultMaxRequestBytes
	}
	if cfg.MaxResponseBytes <= 0 {
		cfg.MaxResponseBytes = DefaultMaxResponseBytes
	}

	hasSecrets := false
	for _, orig := range cfg.Origins {
		if orig.SecretName != "" {
			hasSecrets = true
			break
		}
	}
	if cfg.ListenAddr != "" && !httpsec.IsLoopbackListen(cfg.ListenAddr) && (hasSecrets || cfg.AllowMutations) && cfg.AuthVerifier == nil {
		return nil, uai.AuthError("non-loopback api-native injecting upstream secrets or allowing mutations requires inbound AuthVerifier", "bind to 127.0.0.1 or configure AuthVerifier")
	}

	mounts, err := buildOriginMounts(cfg)
	if err != nil {
		return nil, err
	}

	// Pre-mux raw path validator executes strictly BEFORE any mux path cleaning.
	var handler http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveProxyRequest(w, r, cfg, mounts)
	})

	handler = httpsec.RejectCompressed(handler)
	handler = httpsec.GuardHostAndOriginWithOptions(httpsec.GuardOptions{
		AllowedHosts:   cfg.AllowedHosts,
		AllowedOrigins: cfg.AllowedOrigins,
	}, handler)
	handler = httpsec.PropagateTraceparent(handler)
	handler = httpsec.BaselineHeadersMiddleware(handler)
	return handler, nil
}

func serveProxyRequest(w http.ResponseWriter, r *http.Request, cfg Config, mounts []originMount) {
	if err := ValidateRawEscapedPath(r.URL.EscapedPath()); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := validateDecodedPath(r.URL.Path); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !cfg.AllowMutations && r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "api-native is read-only by default", http.StatusMethodNotAllowed)
		return
	}
	if cfg.AuthVerifier != nil {
		if err := cfg.AuthVerifier(r.Context(), r); err != nil {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
	}
	mount, stripped := matchOriginMount(mounts, r.URL.Path)
	if mount == nil {
		http.Error(w, "Unknown upstream origin mount", http.StatusNotFound)
		return
	}
	resolvedSec, err := resolveOriginSecret(r.Context(), mount.origin, cfg.Secrets)
	if err != nil {
		if cfg.Logger != nil {
			cfg.Logger.ErrorContext(r.Context(), "api-native origin secret resolution failed", "origin", mount.origin.Name, "err", err)
		}
		http.Error(w, "Upstream credential resolution failed", http.StatusInternalServerError)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, cfg.MaxRequestBytes)
	cloned := r.Clone(withOriginSecret(r.Context(), resolvedSec))
	cloned.URL.Path = stripped
	cloned.URL.RawPath = ""
	// Clear headers that ReverseProxy replaces from ModifyResponse or ErrorHandler
	// so copyHeader never emits duplicate values alongside BaselineHeadersMiddleware.
	w.Header().Del("Content-Security-Policy")
	w.Header().Del("Cache-Control")
	w.Header().Del("Vary")
	mount.proxy.ServeHTTP(w, cloned)
}

// ValidateRawEscapedPath inspects the raw URL path outside ServeMux, rejecting
// traversal, double-encoding, backslashes, matrix semicolons (%3b/;), and
// raw or percent-encoded C0/DEL control bytes.
func ValidateRawEscapedPath(escaped string) error {
	if escaped == "" || !strings.HasPrefix(escaped, "/") {
		return uai.UsageError("invalid proxy path")
	}
	lower := strings.ToLower(escaped)
	for _, bad := range []string{"..", "//", "%2f", "%5c", "%2e", "%25", `\`, ";", "%3b", "%00", "%7f"} {
		if strings.Contains(lower, bad) {
			return uai.UsageError("disallowed traversal or encoding sequence in proxy path")
		}
	}
	if hasEncodedControlByte(lower) {
		return uai.UsageError("percent-encoded control bytes are forbidden in proxy path")
	}
	for _, r := range escaped {
		if r < 0x20 || r == 0x7F {
			return uai.UsageError("control bytes are forbidden in proxy path")
		}
	}
	return nil
}

func validateDecodedPath(decoded string) error {
	if decoded == "" || !strings.HasPrefix(decoded, "/") {
		return uai.UsageError("invalid proxy path")
	}
	if strings.Contains(decoded, "..") || strings.Contains(decoded, `\`) || strings.Contains(decoded, ";") {
		return uai.UsageError("disallowed traversal or delimiter in decoded proxy path")
	}
	for _, r := range decoded {
		if r < 0x20 || r == 0x7F {
			return uai.UsageError("control bytes are forbidden in decoded proxy path")
		}
	}
	return nil
}

func hasEncodedControlByte(lower string) bool {
	for i := 0; i+2 < len(lower); i++ {
		if lower[i] != '%' {
			continue
		}
		if (lower[i+1] == '0' || lower[i+1] == '1') && isHexDigit(lower[i+2]) {
			return true
		}
	}
	return false
}

func isHexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')
}

func buildOriginMounts(cfg Config) ([]originMount, error) {
	mounts := make([]originMount, 0, len(cfg.Origins))
	seenPrefix := make(map[string]struct{}, len(cfg.Origins))
	for _, orig := range cfg.Origins {
		u, err := url.Parse(strings.TrimRight(orig.BaseURL, "/"))
		if err != nil || u.Scheme == "" || u.Hostname() == "" {
			return nil, uai.UsageError(fmt.Sprintf("invalid origin base_url for %q", orig.Name))
		}
		prefix := normalizeMountPrefix(orig.MountPrefix, orig.Name, len(cfg.Origins) == 1)
		if _, dup := seenPrefix[prefix]; dup {
			return nil, uai.UsageError(fmt.Sprintf("duplicate api-native mount prefix %q", prefix))
		}
		seenPrefix[prefix] = struct{}{}

		hc, err := httpclient.New(httpclient.Config{
			AllowedHosts:            []string{u.Hostname()},
			AllowLoopbackForTesting: cfg.AllowLoopbackForTesting,
			AllowHTTPForTesting:     cfg.AllowHTTPForTesting,
			MaxResponseBytes:        cfg.MaxResponseBytes,
		})
		if err != nil {
			return nil, err
		}
		if _, err := hc.ValidateURL(u.String()); err != nil {
			return nil, err
		}
		rp := makeReverseProxy(orig, u, hc.Transport(), cfg)
		mounts = append(mounts, originMount{origin: orig, prefix: prefix, targetURL: u, proxy: rp})
	}
	// Longest prefix wins for deterministic routing.
	slices.SortFunc(mounts, func(a, b originMount) int { return len(b.prefix) - len(a.prefix) })
	return mounts, nil
}

func makeReverseProxy(orig uai.Origin, target *url.URL, rt http.RoundTripper, cfg Config) *httputil.ReverseProxy {
	injectsCreds := orig.SecretName != ""
	return &httputil.ReverseProxy{
		Transport: rt,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = target.Host
			scrubAuthQueryParams(pr.Out.URL)
			// Build outbound headers strictly from an explicit allowlist, ignoring Connection-nominated headers.
			connDrop := parseConnectionTokens(pr.In.Header.Values("Connection"))
			cleanHdrs := make(http.Header)
			for _, name := range allowedReqHeaders {
				if _, dropped := connDrop[strings.ToLower(name)]; dropped {
					continue
				}
				if vals := pr.In.Header.Values(name); len(vals) > 0 {
					cleanHdrs[http.CanonicalHeaderKey(name)] = slices.Clone(vals)
				}
			}
			cleanHdrs.Set("User-Agent", "uai-proxy/"+uai.ContractVersion)
			if sec := originSecretFromContext(pr.In.Context()); sec != "" {
				hdr := orig.AuthHeader
				if hdr == "" {
					hdr = "Authorization"
				}
				cleanHdrs.Set(hdr, orig.AuthPrefix+sec)
			}
			pr.Out.Header = cleanHdrs
		},
		ModifyResponse: func(resp *http.Response) error {
			return hardenProxyResponse(resp, cfg.MaxResponseBytes, injectsCreds || cfg.AuthVerifier != nil)
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
			if _, isMax := errors.AsType[*http.MaxBytesError](err); isMax {
				http.Error(w, "Request Entity Too Large", http.StatusRequestEntityTooLarge)
				return
			}
			if cfg.Logger != nil {
				cfg.Logger.ErrorContext(r.Context(), "api-native upstream proxy error", "origin", orig.Name, "err", err)
			}
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
		},
	}
}

func hardenProxyResponse(resp *http.Response, maxBytes int64, authenticated bool) error {
	// Read bounded body (decompressing gzip safely when present) so oversized
	// responses fail closed with 502 instead of mid-stream truncation or corruption.
	data, err := readBoundedUpstreamBody(resp, maxBytes)
	if err != nil {
		return err
	}
	resp.Body = io.NopCloser(bytes.NewReader(data))
	resp.ContentLength = int64(len(data))

	// Replace upstream response headers with an explicit allowlist (strips Access-Control-Allow-*, Set-Cookie, WWW-Authenticate, Location).
	clean := make(http.Header)
	for _, name := range allowedRespHeaders {
		if vals := resp.Header.Values(name); len(vals) > 0 {
			clean[http.CanonicalHeaderKey(name)] = slices.Clone(vals)
		}
	}
	clean.Set("Content-Length", strconv.Itoa(len(data)))
	if authenticated {
		clean.Set("Cache-Control", "private, no-store")
		clean.Add("Vary", "Authorization")
	}
	ct := strings.ToLower(strings.TrimSpace(clean.Get("Content-Type")))
	if isActiveContentType(ct) {
		clean.Set("Content-Disposition", "attachment")
		clean.Set("Content-Security-Policy", "sandbox")
	} else {
		clean.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
	}
	resp.Header = clean
	return nil
}

func isActiveContentType(ct string) bool {
	media, _, _ := strings.Cut(ct, ";")
	return slices.Contains(activeContentTypes, strings.TrimSpace(media))
}

func parseConnectionTokens(values []string) map[string]struct{} {
	out := make(map[string]struct{})
	for _, v := range values {
		for tok := range strings.SplitSeq(v, ",") {
			if clean := strings.ToLower(strings.TrimSpace(tok)); clean != "" {
				out[clean] = struct{}{}
			}
		}
	}
	return out
}

func normalizeMountPrefix(explicit, name string, single bool) string {
	p := strings.TrimSpace(explicit)
	if p == "" {
		if single {
			return "/"
		}
		p = "/" + strings.Trim(name, "/")
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if p != "/" {
		p = strings.TrimRight(p, "/") + "/"
	}
	return p
}

type originSecretCtxKey struct{}

func withOriginSecret(ctx context.Context, secret string) context.Context {
	if secret == "" {
		return ctx
	}
	return context.WithValue(ctx, originSecretCtxKey{}, secret)
}

func originSecretFromContext(ctx context.Context) string {
	s, _ := ctx.Value(originSecretCtxKey{}).(string)
	return s
}

var forbiddenProxyQueryAuthKeys = []string{
	"api_key",
	"apikey",
	"x-api-key",
	"access_token",
	"token",
	"auth",
	"authorization",
	"secret",
	"password",
	"client_secret",
}

func scrubAuthQueryParams(u *url.URL) {
	if u == nil || u.RawQuery == "" {
		return
	}
	q := u.Query()
	changed := false
	for k := range q {
		if slices.Contains(forbiddenProxyQueryAuthKeys, strings.ToLower(strings.TrimSpace(k))) {
			q.Del(k)
			changed = true
		}
	}
	if changed {
		u.RawQuery = q.Encode()
	}
}

func resolveOriginSecret(ctx context.Context, orig uai.Origin, resolver uai.SecretLookup) (string, error) {
	if orig.SecretName == "" || resolver == nil {
		return "", nil
	}
	sec, ok, err := resolver.Get(ctx, orig.SecretName)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", nil
	}
	return sec, nil
}

func readBoundedUpstreamBody(resp *http.Response, maxBytes int64) ([]byte, error) {
	defer func() { _ = resp.Body.Close() }()
	wireLimited := &io.LimitedReader{R: resp.Body, N: maxBytes + 1}
	var reader io.Reader = wireLimited
	enc := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
	switch enc {
	case "", "identity":
	case "gzip":
		gz, err := gzip.NewReader(wireLimited)
		if err != nil {
			return nil, uai.UpstreamError("invalid gzip response from upstream", err)
		}
		defer func() { _ = gz.Close() }()
		reader = &io.LimitedReader{R: gz, N: maxBytes + 1}
	default:
		return nil, uai.UpstreamError("unsupported upstream Content-Encoding", nil)
	}
	data, err := io.ReadAll(reader)
	if err != nil || int64(len(data)) > maxBytes || wireLimited.N == 0 {
		return nil, uai.UpstreamError("upstream proxy response exceeded limit", err)
	}
	return data, nil
}

func matchOriginMount(mounts []originMount, reqPath string) (*originMount, string) {
	for i := range mounts {
		m := &mounts[i]
		if m.prefix == "/" {
			return m, reqPath
		}
		if rest, ok := strings.CutPrefix(reqPath, m.prefix); ok {
			return m, "/" + rest
		}
	}
	return nil, ""
}
