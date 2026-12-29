// Package httpclient provides an SSRF-hardened net/http client with explicit
// timeouts, Proxy: nil default, TLS 1.2+, connect-time IP pinning, manual
// same-origin redirect validation, bounded decompression, and capped retries.
package httpclient

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fmind/uai"
)

// Default client safety limits.
const (
	DefaultTimeout          = 30 * time.Second
	DefaultMaxResponseBytes = 4 << 20
	DefaultMaxRetries       = 2
	DefaultMaxRetrySleep    = 5 * time.Second
	DefaultMaxRedirects     = 3
)

var (
	prefixCGNAT      = netip.MustParsePrefix("100.64.0.0/10")
	prefixNAT64Well  = netip.MustParsePrefix("64:ff9b::/96")
	prefixNAT64Local = netip.MustParsePrefix("64:ff9b:1::/48")
	prefix6to4       = netip.MustParsePrefix("2002::/16")
	prefixTeredo     = netip.MustParsePrefix("2001::/32")
	prefixDocV4A     = netip.MustParsePrefix("192.0.2.0/24")
	prefixDocV4B     = netip.MustParsePrefix("198.51.100.0/24")
	prefixDocV4C     = netip.MustParsePrefix("203.0.113.0/24")
	prefixBenchV4    = netip.MustParsePrefix("198.18.0.0/15")
	prefixThisNet    = netip.MustParsePrefix("0.0.0.0/8")
	prefixReservedV4 = netip.MustParsePrefix("240.0.0.0/4")
	prefixIETFProto  = netip.MustParsePrefix("192.0.0.0/24")
	prefix6to4Relay  = netip.MustParsePrefix("192.88.99.0/24")
	prefixDocV6      = netip.MustParsePrefix("2001:db8::/32")
	prefixDiscardV6  = netip.MustParsePrefix("100::/64")
	prefixCompatV6   = netip.MustParsePrefix("::/96")
	prefixTransV6    = netip.MustParsePrefix("::ffff:0:0:0/96")
	prefixSiteLocal  = netip.MustParsePrefix("fec0::/10")
	prefixBenchV6    = netip.MustParsePrefix("2001:2::/48")
	prefixOrchidV6   = netip.MustParsePrefix("2001:10::/28")
	prefixOrchid2V6  = netip.MustParsePrefix("2001:20::/28")
	addrAWSMetadata  = netip.MustParseAddr("fd00:ec2::254")
)

// Config configures a hardened outbound HTTP Client.
type Config struct {
	AllowedHosts        []string
	AllowedHostSuffixes []string
	AllowPublicHTTPS    bool
	AllowedPathPrefixes []string
	AllowLoopback       bool
	AllowInsecureHTTP   bool
	Timeout             time.Duration
	MaxResponseBytes    int64
	MaxRetries          int
	MaxRetrySleep       time.Duration
	UserAgent           string
	Logger              *slog.Logger
}

// Client is a hardened outbound HTTP client enforcing SSRF and budget bounds.
type Client struct {
	cfg        Config
	httpClient *http.Client
	hosts      map[string]struct{}
	suffixes   []string
	origin     *uai.Origin
	originHost string
}

// NewForOrigin constructs an SSRF-hardened Client pinned to orig.BaseURL that
// automatically injects orig.SecretName from uai.SecretsFromContext(ctx) on
// requests targeting orig's host.
func NewForOrigin(orig uai.Origin, customize ...func(*Config)) (*Client, error) {
	u, err := url.Parse(strings.TrimSpace(orig.BaseURL))
	if err != nil || u.Hostname() == "" {
		return nil, uai.UsageError(fmt.Sprintf("invalid origin base_url for %q", orig.Name))
	}
	cfg := Config{
		AllowedHosts: []string{u.Hostname()},
	}
	if cleaned := path.Clean("/" + strings.TrimPrefix(u.Path, "/")); cleaned != "/" {
		cfg.AllowedPathPrefixes = []string{cleaned}
	}
	for _, fn := range customize {
		if fn != nil {
			fn(&cfg)
		}
	}
	if cfg.AllowPublicHTTPS && orig.SecretName != "" {
		return nil, uai.UsageError("AllowPublicHTTPS cannot be combined with an origin SecretName")
	}
	c, err := New(cfg)
	if err != nil {
		return nil, err
	}
	cp := orig
	c.origin = &cp
	c.originHost = strings.ToLower(u.Hostname())
	return c, nil
}

// New constructs a hardened Client. At least one of AllowedHosts,
// AllowedHostSuffixes, or AllowPublicHTTPS must be configured.
func New(cfg Config) (*Client, error) {
	if len(cfg.AllowedHosts) == 0 && len(cfg.AllowedHostSuffixes) == 0 && !cfg.AllowPublicHTTPS {
		return nil, uai.UsageError("httpclient requires AllowedHosts, AllowedHostSuffixes, or AllowPublicHTTPS")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.MaxResponseBytes <= 0 {
		cfg.MaxResponseBytes = DefaultMaxResponseBytes
	}
	if cfg.MaxRetries < 0 {
		cfg.MaxRetries = 0
	}
	if cfg.MaxRetrySleep <= 0 {
		cfg.MaxRetrySleep = DefaultMaxRetrySleep
	}
	if cfg.UserAgent == "" {
		cfg.UserAgent = "uai-httpclient/" + uai.ContractVersion
	}

	hosts := make(map[string]struct{}, len(cfg.AllowedHosts))
	for _, h := range cfg.AllowedHosts {
		clean := strings.ToLower(strings.TrimSpace(h))
		if clean != "" {
			hosts[clean] = struct{}{}
		}
	}
	suffixes := make([]string, 0, len(cfg.AllowedHostSuffixes))
	for _, s := range cfg.AllowedHostSuffixes {
		clean := strings.ToLower(strings.Trim(strings.TrimSpace(s), "."))
		if clean != "" {
			suffixes = append(suffixes, clean)
		}
	}
	if len(hosts) == 0 && len(suffixes) == 0 && !cfg.AllowPublicHTTPS {
		return nil, uai.UsageError("httpclient requires at least one non-empty allowed host, suffix, or AllowPublicHTTPS")
	}

	c := &Client{cfg: cfg, hosts: hosts, suffixes: suffixes}
	transport := &http.Transport{
		Proxy:                 nil, // Explicitly nil so ambient HTTP_PROXY never bypasses SSRF checks.
		DialContext:           c.pinnedDialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		DisableCompression:    true, // Handle gzip explicitly so decompressed bytes are strictly bounded.
	}
	c.httpClient = &http.Client{
		Transport:     transport,
		Timeout:       cfg.Timeout,
		CheckRedirect: c.checkRedirect,
	}
	return c, nil
}

// ValidateIP rejects any private, loopback (unless allowLoopback), link-local,
// CGNAT, NAT64, metadata, 6to4, Teredo, multicast, unspecified, or zoned IP.
func ValidateIP(addr netip.Addr, allowLoopback bool) error {
	if !addr.IsValid() {
		return uai.UsageError("invalid IP address")
	}
	if addr.Zone() != "" {
		return uai.UsageError("zoned IP addresses are forbidden")
	}
	addr = addr.Unmap()
	if addr.IsLoopback() {
		if allowLoopback {
			return nil
		}
		return uai.UsageError("loopback IP addresses are forbidden")
	}
	if addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		addr.IsInterfaceLocalMulticast() ||
		addr == addrAWSMetadata ||
		prefixCGNAT.Contains(addr) ||
		prefixNAT64Well.Contains(addr) ||
		prefixNAT64Local.Contains(addr) ||
		prefix6to4.Contains(addr) ||
		prefixTeredo.Contains(addr) ||
		prefixDocV4A.Contains(addr) ||
		prefixDocV4B.Contains(addr) ||
		prefixDocV4C.Contains(addr) ||
		prefixBenchV4.Contains(addr) ||
		prefixThisNet.Contains(addr) ||
		prefixReservedV4.Contains(addr) ||
		prefixIETFProto.Contains(addr) ||
		prefix6to4Relay.Contains(addr) ||
		prefixDocV6.Contains(addr) ||
		prefixDiscardV6.Contains(addr) ||
		prefixCompatV6.Contains(addr) ||
		prefixTransV6.Contains(addr) ||
		prefixSiteLocal.Contains(addr) ||
		prefixBenchV6.Contains(addr) ||
		prefixOrchidV6.Contains(addr) ||
		prefixOrchid2V6.Contains(addr) {
		return uai.UsageError("target IP address is in a blocked range")
	}
	return nil
}

// ValidateURL enforces scheme, port, userinfo, host allowlist, and path prefix.
func (c *Client) ValidateURL(rawURL string) (*url.URL, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, uai.UsageError("invalid upstream URL")
	}
	if u.User != nil {
		return nil, uai.UsageError("userinfo in upstream URL is forbidden")
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		if p := u.Port(); p != "" && p != "443" && !c.cfg.AllowInsecureHTTP {
			return nil, uai.UsageError("non-443 HTTPS ports are forbidden")
		}
	case "http":
		if !c.cfg.AllowInsecureHTTP {
			return nil, uai.UsageError("plain HTTP is forbidden; HTTPS is required")
		}
	default:
		return nil, uai.UsageError("unsupported URL scheme")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || !c.isHostAllowed(host) {
		return nil, uai.UsageError("upstream host is not in allowlist")
	}
	if len(c.cfg.AllowedPathPrefixes) > 0 {
		if err := validateURLPathAllowed(u, c.cfg.AllowedPathPrefixes); err != nil {
			return nil, err
		}
	}
	return u, nil
}

func validateURLPathAllowed(u *url.URL, prefixes []string) error {
	rawEscaped := strings.ToLower(u.EscapedPath())
	for _, bad := range []string{"..", "%2e", "%2f", "%5c", "%25", `\`, ";", "%3b", "%00", "%7f"} {
		if strings.Contains(rawEscaped, bad) {
			return uai.UsageError("upstream URL path contains disallowed traversal or encoding")
		}
	}
	if hasEncodedControlByte(rawEscaped) {
		return uai.UsageError("upstream URL path contains percent-encoded control bytes")
	}
	for _, r := range u.Path {
		if r < 0x20 || r == 0x7F || r == '\\' || r == ';' {
			return uai.UsageError("upstream URL path contains disallowed control or delimiter character")
		}
	}
	cleaned := path.Clean("/" + strings.TrimPrefix(u.Path, "/"))
	for _, prefix := range prefixes {
		p := path.Clean("/" + strings.TrimPrefix(prefix, "/"))
		if p == "/" || cleaned == p || strings.HasPrefix(cleaned, p+"/") {
			return nil
		}
	}
	return uai.UsageError("upstream path is outside allowed prefixes")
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

// Response holds a bounded, decompressed upstream HTTP response.
type Response struct {
	StatusCode int
	Headers    http.Header
	Body       []byte
}

// Do executes req with URL validation, W3C traceparent propagation, bounded
// compressed/decompressed reads, and safe retries for idempotent requests.
func (c *Client) Do(ctx context.Context, req *http.Request) (Response, error) {
	if req == nil || req.URL == nil {
		return Response{}, uai.UsageError("request and URL must not be nil")
	}
	if _, err := c.ValidateURL(req.URL.String()); err != nil {
		return Response{}, err
	}
	req = req.Clone(ctx)
	if err := c.injectOriginAuth(ctx, req); err != nil {
		return Response{}, err
	}
	if c.cfg.AllowPublicHTTPS && hasSensitiveRequestHeader(req.Header) {
		return Response{}, uai.UsageError("credential headers are forbidden when AllowPublicHTTPS is enabled")
	}
	if tp := uai.TraceparentFromContext(ctx); tp != "" && req.Header.Get("Traceparent") == "" {
		req.Header.Set("Traceparent", tp)
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", c.cfg.UserAgent)
	}
	if req.Header.Get("Accept-Encoding") == "" {
		req.Header.Set("Accept-Encoding", "gzip")
	}

	canRetry := isIdempotentRequest(req) && (req.Body == nil || req.Body == http.NoBody || req.GetBody != nil)
	attempts := 1
	if canRetry {
		attempts += c.cfg.MaxRetries
	}

	var lastErr error
	for attempt := range attempts {
		if err := rewindRequestBody(req, attempt); err != nil {
			return Response{}, err
		}
		resp, retryDelay, shouldRetry, err := c.doOnce(ctx, req)
		if err == nil {
			return resp, nil
		}
		lastErr = err
		if !canRetry || !shouldRetry || attempt+1 >= attempts {
			return Response{}, lastErr
		}
		if err := c.waitBeforeRetry(ctx, attempt, retryDelay, lastErr); err != nil {
			return Response{}, err
		}
	}
	return Response{}, lastErr
}

func rewindRequestBody(req *http.Request, attempt int) error {
	if attempt == 0 || req.GetBody == nil {
		return nil
	}
	body, err := req.GetBody()
	if err != nil {
		return uai.RuntimeError("rewind request body", err)
	}
	req.Body = body
	return nil
}

// GetJSON performs a bounded GET request and decodes JSON into dst.
func (c *Client) GetJSON(ctx context.Context, rawURL string, headers map[string]string, dst any) (http.Header, error) {
	return c.DoJSON(ctx, http.MethodGet, rawURL, headers, nil, dst)
}

// PostJSON performs a bounded JSON POST request and decodes JSON into dst.
func (c *Client) PostJSON(ctx context.Context, rawURL string, headers map[string]string, body, dst any) (http.Header, error) {
	return c.DoJSON(ctx, http.MethodPost, rawURL, headers, body, dst)
}

// PutJSON performs a bounded JSON PUT request and decodes JSON into dst.
func (c *Client) PutJSON(ctx context.Context, rawURL string, headers map[string]string, body, dst any) (http.Header, error) {
	return c.DoJSON(ctx, http.MethodPut, rawURL, headers, body, dst)
}

// PatchJSON performs a bounded JSON PATCH request and decodes JSON into dst.
func (c *Client) PatchJSON(ctx context.Context, rawURL string, headers map[string]string, body, dst any) (http.Header, error) {
	return c.DoJSON(ctx, http.MethodPatch, rawURL, headers, body, dst)
}

// DeleteJSON performs a bounded DELETE request and optionally decodes JSON into dst.
func (c *Client) DeleteJSON(ctx context.Context, rawURL string, headers map[string]string, dst any) (http.Header, error) {
	return c.DoJSON(ctx, http.MethodDelete, rawURL, headers, nil, dst)
}

// DoJSON performs a bounded HTTP JSON request with optional JSON body and decodes
// any response body into dst when dst is non-nil.
func (c *Client) DoJSON(ctx context.Context, method, rawURL string, headers map[string]string, body, dst any) (http.Header, error) {
	var bodyReader io.Reader = http.NoBody
	var rawBody []byte
	if body != nil {
		encoded, err := json.Marshal(body, json.Deterministic(true))
		if err != nil {
			return nil, uai.UsageError("encode JSON request body")
		}
		rawBody = encoded
		bodyReader = bytes.NewReader(rawBody)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, bodyReader)
	if err != nil {
		return nil, uai.UsageError("construct HTTP request")
	}
	if body != nil {
		req.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(rawBody)), nil
		}
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(ctx, req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return resp.Headers, mapHTTPStatusError(resp.StatusCode, resp.Headers)
	}
	if dst != nil && len(bytes.TrimSpace(resp.Body)) > 0 {
		if err := json.Unmarshal(resp.Body, dst); err != nil {
			return resp.Headers, uai.UpstreamError("decode upstream JSON response", err)
		}
	}
	return resp.Headers, nil
}

// Download streams a bounded upstream response directly into baseDir/relPath via
// uai.WriteFileConfined without buffering the full payload in memory.
func (c *Client) Download(ctx context.Context, rawURL string, headers map[string]string, baseDir, relPath string, maxBytes int64, overwrite bool) (uai.DownloadReceipt, error) {
	if maxBytes <= 0 {
		return uai.DownloadReceipt{}, uai.UsageError("maxBytes must be positive")
	}
	if _, err := c.ValidateURL(rawURL); err != nil {
		return uai.DownloadReceipt{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, http.NoBody)
	if err != nil {
		return uai.DownloadReceipt{}, uai.UsageError("construct download request")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if err := c.injectOriginAuth(ctx, req); err != nil {
		return uai.DownloadReceipt{}, err
	}
	if c.cfg.AllowPublicHTTPS && hasSensitiveRequestHeader(req.Header) {
		return uai.DownloadReceipt{}, uai.UsageError("credential headers are forbidden when AllowPublicHTTPS is enabled")
	}
	if tp := uai.TraceparentFromContext(ctx); tp != "" && req.Header.Get("Traceparent") == "" {
		req.Header.Set("Traceparent", tp)
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", c.cfg.UserAgent)
	}
	if req.Header.Get("Accept-Encoding") == "" {
		req.Header.Set("Accept-Encoding", "gzip")
	}
	httpResp, err := c.httpClient.Do(req)
	if err != nil {
		if uerr, ok := errors.AsType[*uai.Error](err); ok {
			return uai.DownloadReceipt{}, uerr
		}
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return uai.DownloadReceipt{}, uai.TimeoutError("upstream download timed out", err)
		}
		return uai.DownloadReceipt{}, uai.UpstreamError("upstream download network error", err)
	}
	defer func() { _ = httpResp.Body.Close() }()
	if httpResp.StatusCode >= 400 {
		return uai.DownloadReceipt{}, mapHTTPStatusError(httpResp.StatusCode, httpResp.Header)
	}
	wireLimited := &io.LimitedReader{R: httpResp.Body, N: maxBytes + 1}
	var reader io.Reader = wireLimited
	if strings.EqualFold(httpResp.Header.Get("Content-Encoding"), "gzip") {
		gz, gzErr := gzip.NewReader(wireLimited)
		if gzErr != nil {
			return uai.DownloadReceipt{}, uai.UpstreamError("invalid gzip stream from upstream", gzErr)
		}
		defer func() { _ = gz.Close() }()
		reader = gz
	}
	ct := httpResp.Header.Get("Content-Type")
	return uai.WriteFileConfined(baseDir, relPath, ct, reader, maxBytes, overwrite)
}

// Transport exposes the SSRF-pinned http.RoundTripper for hardened proxies.
func (c *Client) Transport() http.RoundTripper {
	return c.httpClient.Transport
}

func (c *Client) injectOriginAuth(ctx context.Context, req *http.Request) error {
	if c.origin == nil || c.origin.SecretName == "" || !strings.EqualFold(req.URL.Hostname(), c.originHost) {
		return nil
	}
	hdr := c.origin.AuthHeader
	if hdr == "" {
		hdr = "Authorization"
	}
	if req.Header.Get(hdr) != "" {
		return nil
	}
	lookup := uai.SecretsFromContext(ctx)
	if lookup == nil {
		return nil
	}
	val, ok, err := lookup.Get(ctx, c.origin.SecretName)
	if err != nil {
		return err
	}
	if ok && val != "" {
		req.Header.Set(hdr, c.origin.AuthPrefix+val)
	}
	return nil
}

func (c *Client) waitBeforeRetry(ctx context.Context, attempt int, retryDelay time.Duration, lastErr error) error {
	if retryDelay > c.cfg.MaxRetrySleep {
		return lastErr
	}
	if dl, hasDL := ctx.Deadline(); hasDL && time.Until(dl) <= retryDelay {
		return lastErr
	}
	if c.cfg.Logger != nil {
		c.cfg.Logger.WarnContext(ctx, "retrying upstream request", "attempt", attempt+1, "delay_ms", retryDelay.Milliseconds())
	}
	if err := sleepContext(ctx, retryDelay); err != nil {
		if errors.Is(err, context.Canceled) {
			return uai.RuntimeError("request canceled during retry backoff", err)
		}
		return uai.TimeoutError("request timed out during retry backoff", err)
	}
	return nil
}

func (c *Client) doOnce(ctx context.Context, req *http.Request) (Response, time.Duration, bool, error) {
	httpResp, err := c.httpClient.Do(req)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			return Response{}, 0, false, uai.RuntimeError("upstream request canceled", err)
		}
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return Response{}, 0, true, uai.TimeoutError("upstream request timed out", err)
		}
		if uerr, ok := errors.AsType[*uai.Error](err); ok {
			return Response{}, 0, false, uerr
		}
		return Response{}, 100 * time.Millisecond, true, uai.UpstreamError("upstream network error", err)
	}
	defer func() { _ = httpResp.Body.Close() }()

	if httpResp.StatusCode == http.StatusTooManyRequests {
		wait := parseRetryAfter(httpResp.Header.Get("Retry-After"))
		uerr := uai.RateLimitedError("upstream API rate limit exceeded", wait)
		if wait > c.cfg.MaxRetrySleep {
			return Response{}, wait, false, uerr
		}
		if wait <= 0 {
			wait = 250 * time.Millisecond
		}
		return Response{}, wait, true, uerr
	}
	if httpResp.StatusCode >= 500 {
		return Response{}, 200 * time.Millisecond, true, uai.UpstreamError(fmt.Sprintf("upstream returned HTTP %d", httpResp.StatusCode), nil)
	}

	body, err := readBoundedResponseBody(httpResp, c.cfg.MaxResponseBytes)
	if err != nil {
		return Response{}, 0, false, err
	}
	return Response{
		StatusCode: httpResp.StatusCode,
		Headers:    httpResp.Header.Clone(),
		Body:       body,
	}, 0, false, nil
}

func readBoundedResponseBody(resp *http.Response, maxBytes int64) ([]byte, error) {
	wireLimited := &io.LimitedReader{R: resp.Body, N: maxBytes + 1}
	var reader io.Reader = wireLimited
	if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
		gz, err := gzip.NewReader(wireLimited)
		if err != nil {
			return nil, uai.UpstreamError("invalid gzip response from upstream", err)
		}
		defer func() { _ = gz.Close() }()
		reader = &io.LimitedReader{R: gz, N: maxBytes + 1}
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, uai.UpstreamError("read upstream response body", err)
	}
	if int64(len(data)) > maxBytes || wireLimited.N == 0 {
		return nil, uai.UpstreamError("upstream response exceeded byte limit", nil)
	}
	return data, nil
}

func (c *Client) pinnedDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, uai.UsageError("invalid target host:port")
	}
	if !c.isHostAllowed(strings.ToLower(host)) {
		return nil, uai.UsageError("dial host is not in allowlist")
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return nil, uai.UpstreamError("resolve upstream host", err)
	}
	var valid []netip.Addr
	for _, ip := range ips {
		if err := ValidateIP(ip, c.cfg.AllowLoopback); err != nil {
			return nil, err
		}
		valid = append(valid, ip.Unmap())
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	var lastErr error
	for _, ip := range valid {
		conn, dErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if dErr == nil {
			return conn, nil
		}
		lastErr = dErr
	}
	return nil, uai.UpstreamError("connect to upstream host", lastErr)
}

var safeCrossOriginRedirectHeaders = []string{
	"Accept",
	"Accept-Encoding",
	"Accept-Language",
	"User-Agent",
	"Traceparent",
}

func (c *Client) checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > DefaultMaxRedirects {
		return uai.UpstreamError("too many upstream redirects", nil)
	}
	prev := via[len(via)-1]
	if strings.EqualFold(prev.URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
		return uai.UpstreamError("HTTPS downgrade redirect rejected", nil)
	}
	if _, err := c.ValidateURL(req.URL.String()); err != nil {
		return err
	}
	if !sameOrigin(prev.URL, req.URL) {
		clean := make(http.Header)
		for _, hdr := range safeCrossOriginRedirectHeaders {
			if vals := req.Header.Values(hdr); len(vals) > 0 {
				clean[http.CanonicalHeaderKey(hdr)] = slices.Clone(vals)
			}
		}
		req.Header = clean //nolint:gosec // G119: replaces req.Header with explicit non-sensitive allowlist on cross-origin redirect
	}
	return nil
}

func sameOrigin(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}

func isIdempotentRequest(req *http.Request) bool {
	if slices.Contains([]string{http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete}, req.Method) {
		return true
	}
	return req.Method == http.MethodPost && req.Header.Get("Idempotency-Key") != ""
}

func parseRetryAfter(raw string) time.Duration {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(raw); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

func mapHTTPStatusError(status int, hdrs http.Header) *uai.Error {
	switch status {
	case http.StatusUnauthorized:
		return uai.AuthError("upstream rejected credentials", "check configured API key or token")
	case http.StatusForbidden:
		return uai.ForbiddenError("upstream denied access")
	case http.StatusNotFound:
		return uai.NotFoundError("upstream resource not found")
	case http.StatusConflict:
		return uai.ConflictError("upstream state conflict")
	case http.StatusTooManyRequests:
		return uai.RateLimitedError("upstream API rate limit exceeded", parseRetryAfter(hdrs.Get("Retry-After")))
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return uai.UsageError(fmt.Sprintf("upstream rejected request with HTTP %d", status))
	default:
		return uai.UpstreamError(fmt.Sprintf("upstream returned HTTP %d", status), nil)
	}
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (c *Client) isHostAllowed(host string) bool {
	if c.cfg.AllowPublicHTTPS {
		return true
	}
	if _, ok := c.hosts[host]; ok {
		return true
	}
	for _, sfx := range c.suffixes {
		if host == sfx || strings.HasSuffix(host, "."+sfx) {
			return true
		}
	}
	return false
}

var sensitiveReqHeaderTokens = []string{
	"authorization",
	"cookie",
	"token",
	"secret",
	"key",
	"credential",
}

func hasSensitiveRequestHeader(hdr http.Header) bool {
	for name := range hdr {
		lower := strings.ToLower(strings.TrimSpace(name))
		for _, tok := range sensitiveReqHeaderTokens {
			if strings.Contains(lower, tok) {
				return true
			}
		}
	}
	return false
}
