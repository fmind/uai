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
	"math/rand/v2"
	"net/http"
	"net/http/cookiejar"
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
	MaxAllowedRedirects     = 12
	MaxErrorBodyBytes       = 16 << 10
)

// Authenticator attaches outbound credentials (such as OAuth2 tokens, API keys,
// or local portal session cookies/headers) to validated requests.
type Authenticator interface {
	Authenticate(ctx context.Context, req *http.Request) error
}

// UnauthorizedHandler is optionally implemented by an Authenticator that can
// invalidate or refresh credentials once after an upstream HTTP 401 response.
type UnauthorizedHandler interface {
	OnUnauthorized(ctx context.Context, req *http.Request) (retry bool, err error)
}

// AuthenticatorFunc adapts a function into an Authenticator.
type AuthenticatorFunc func(ctx context.Context, req *http.Request) error

// Authenticate invokes f.
func (f AuthenticatorFunc) Authenticate(ctx context.Context, req *http.Request) error {
	return f(ctx, req)
}

// StatusError wraps a canonical *uai.Error alongside bounded upstream HTTP
// metadata so Go adapters can translate vendor error payloads into safe hints
// without ever leaking raw upstream bodies onto external surfaces.
type StatusError struct {
	StatusCode int
	Headers    http.Header
	Body       []byte
	Err        *uai.Error
}

// Error returns the redacted canonical UAI error summary.
func (e *StatusError) Error() string {
	if e == nil || e.Err == nil {
		return ""
	}
	return e.Err.Error()
}

// Unwrap exposes the underlying *uai.Error for errors.AsType[*uai.Error].
func (e *StatusError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// Config configures a hardened outbound HTTP Client.
type Config struct {
	AllowedHosts        []string
	AllowedHostSuffixes []string
	AllowPublicHTTPS    bool
	AllowedPathPrefixes []string
	AllowedHTTPSPorts   []int
	AllowLoopback       bool
	AllowInsecureHTTP   bool
	Timeout             time.Duration
	MaxResponseBytes    int64
	MaxRetries          int
	MaxRetrySleep       time.Duration
	MaxRedirects        int
	EnableCookieJar     bool
	CookieJar           http.CookieJar
	Authenticator       Authenticator
	Secrets             uai.SecretLookup
	UserAgent           string
	Logger              *slog.Logger
}

// Client is a hardened outbound HTTP client enforcing SSRF and budget bounds.
type Client struct {
	cfg          Config
	httpClient   *http.Client
	hosts        map[string]struct{}
	suffixes     []string
	httpsPorts   map[string]struct{}
	maxRedirects int
	origin       *uai.Origin
	originHost   string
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
	if cfg.AllowPublicHTTPS && (orig.SecretName != "" || len(orig.Secrets) > 0) {
		return nil, uai.UsageError("AllowPublicHTTPS cannot be combined with origin secrets")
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

	if cfg.AllowPublicHTTPS && (cfg.Authenticator != nil || cfg.EnableCookieJar || cfg.CookieJar != nil) {
		return nil, uai.UsageError("AllowPublicHTTPS cannot be combined with Authenticator or CookieJar")
	}
	if cfg.MaxRedirects < 0 || cfg.MaxRedirects > MaxAllowedRedirects {
		return nil, uai.UsageError(fmt.Sprintf("MaxRedirects must be between 0 and %d", MaxAllowedRedirects))
	}
	maxRedirects := cfg.MaxRedirects
	if maxRedirects == 0 {
		maxRedirects = DefaultMaxRedirects
	}
	httpsPorts := map[string]struct{}{"443": {}}
	for _, p := range cfg.AllowedHTTPSPorts {
		if p < 1 || p > 65535 {
			return nil, uai.UsageError("invalid port in AllowedHTTPSPorts")
		}
		httpsPorts[strconv.Itoa(p)] = struct{}{}
	}
	c := &Client{
		cfg:          cfg,
		hosts:        hosts,
		suffixes:     suffixes,
		httpsPorts:   httpsPorts,
		maxRedirects: maxRedirects,
	}
	var jar http.CookieJar
	if cfg.CookieJar != nil {
		jar = &confinedCookieJar{client: c, inner: cfg.CookieJar}
	} else if cfg.EnableCookieJar {
		inner, err := cookiejar.New(&cookiejar.Options{PublicSuffixList: confinedPSL{hosts: hosts, suffixes: suffixes}})
		if err != nil {
			return nil, uai.RuntimeError("initialize cookie jar", err)
		}
		jar = &confinedCookieJar{client: c, inner: inner}
	}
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
		Jar:           jar,
	}
	return c, nil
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
	hadCallerAuth := req.Header.Get("Authorization") != ""
	if err := c.injectOriginAuth(ctx, req); err != nil {
		return Response{}, err
	}
	if c.cfg.Authenticator != nil {
		if err := c.cfg.Authenticator.Authenticate(ctx, req); err != nil {
			return Response{}, err
		}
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

	bodyReplayable := req.Body == nil || req.Body == http.NoBody || req.GetBody != nil
	canRetry := isIdempotentRequest(req) && bodyReplayable
	attempts := 1
	if canRetry {
		attempts += c.cfg.MaxRetries
	}
	unauthHandler, hasUnauthHandler := c.cfg.Authenticator.(UnauthorizedHandler)
	authRefreshed := false

	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		attemptReq := req.Clone(ctx)
		if err := rewindRequestBody(attemptReq, req, attempt); err != nil {
			return Response{}, err
		}
		if c.httpClient.Jar != nil {
			dedupeRequestCookiesAgainstJar(attemptReq, c.httpClient.Jar)
		}
		resp, retryDelay, shouldRetry, err := c.doOnce(ctx, attemptReq)
		if err == nil {
			if resp.StatusCode == http.StatusUnauthorized && !authRefreshed && !hadCallerAuth && bodyReplayable && hasUnauthHandler {
				retry, rErr := unauthHandler.OnUnauthorized(ctx, attemptReq)
				if rErr != nil {
					return Response{}, rErr
				}
				if retry {
					authRefreshed = true
					req.Header.Del("Authorization")
					if aErr := c.cfg.Authenticator.Authenticate(ctx, req); aErr != nil {
						return Response{}, aErr
					}
					attempts++
					continue
				}
			}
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

func rewindRequestBody(attemptReq, baseReq *http.Request, attempt int) error {
	if attempt == 0 {
		attemptReq.Body = baseReq.Body
		return nil
	}
	if baseReq.GetBody == nil {
		return nil
	}
	body, err := baseReq.GetBody()
	if err != nil {
		return uai.RuntimeError("rewind request body", err)
	}
	attemptReq.Body = body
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

// PostForm performs a bounded application/x-www-form-urlencoded POST request
// with a replayable body (supporting 401 refresh-retry via Authenticator).
func (c *Client) PostForm(ctx context.Context, rawURL string, headers map[string]string, form url.Values) (Response, error) {
	encoded := form.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, strings.NewReader(encoded))
	if err != nil {
		return Response{}, uai.UsageError("construct HTTP form request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return c.Do(ctx, req)
}

// PostFormJSON performs a bounded form-encoded POST request, maps HTTP >= 400
// responses to *StatusError, and decodes JSON into dst when dst is non-nil.
func (c *Client) PostFormJSON(ctx context.Context, rawURL string, headers map[string]string, form url.Values, dst any) (http.Header, error) {
	resp, err := c.PostForm(ctx, rawURL, headers, form)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return resp.Headers, newStatusError(resp.StatusCode, resp.Headers, resp.Body)
	}
	if dst != nil && len(bytes.TrimSpace(resp.Body)) > 0 {
		if err := json.Unmarshal(resp.Body, dst); err != nil {
			return resp.Headers, uai.UpstreamError("decode upstream JSON response", err)
		}
	}
	return resp.Headers, nil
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
		return resp.Headers, newStatusError(resp.StatusCode, resp.Headers, resp.Body)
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
	hadCallerAuth := req.Header.Get("Authorization") != ""
	if err := c.injectOriginAuth(ctx, req); err != nil {
		return uai.DownloadReceipt{}, err
	}
	if c.cfg.Authenticator != nil {
		if err := c.cfg.Authenticator.Authenticate(ctx, req); err != nil {
			return uai.DownloadReceipt{}, err
		}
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
	attempts := 1 + c.cfg.MaxRetries
	unauthHandler, hasUnauthHandler := c.cfg.Authenticator.(UnauthorizedHandler)
	authRefreshed := false
	var httpResp *http.Response
	for attempt := 0; attempt < attempts; attempt++ {
		attemptReq := req.Clone(ctx)
		if c.httpClient.Jar != nil {
			dedupeRequestCookiesAgainstJar(attemptReq, c.httpClient.Jar)
		}
		resp, err := c.httpClient.Do(attemptReq)
		if err != nil {
			mapped, retryDelay, shouldRetry := classifyDownloadNetErr(ctx, err)
			if !shouldRetry || attempt+1 >= attempts {
				return uai.DownloadReceipt{}, mapped
			}
			if wErr := c.waitBeforeRetry(ctx, attempt, retryDelay, mapped); wErr != nil {
				return uai.DownloadReceipt{}, wErr
			}
			continue
		}
		if resp.StatusCode == http.StatusUnauthorized && !authRefreshed && !hadCallerAuth && hasUnauthHandler {
			_ = resp.Body.Close()
			retry, rErr := unauthHandler.OnUnauthorized(ctx, attemptReq)
			if rErr != nil {
				return uai.DownloadReceipt{}, rErr
			}
			if retry {
				authRefreshed = true
				req.Header.Del("Authorization")
				if aErr := c.cfg.Authenticator.Authenticate(ctx, req); aErr != nil {
					return uai.DownloadReceipt{}, aErr
				}
				attempts++
				continue
			}
			return uai.DownloadReceipt{}, newStatusError(http.StatusUnauthorized, resp.Header, nil)
		}
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			wait := parseRetryAfter(resp.Header.Get("Retry-After"))
			_ = resp.Body.Close()
			var uerr *uai.Error
			shouldRetry := true
			if resp.StatusCode == http.StatusTooManyRequests {
				uerr = uai.RateLimitedError("upstream API rate limit exceeded", wait)
				if wait > c.cfg.MaxRetrySleep {
					shouldRetry = false
				} else if wait <= 0 {
					wait = 250 * time.Millisecond
				}
			} else {
				uerr = uai.UpstreamError(fmt.Sprintf("upstream returned HTTP %d", resp.StatusCode), nil)
				wait = 200 * time.Millisecond
			}
			if !shouldRetry || attempt+1 >= attempts {
				return uai.DownloadReceipt{}, uerr
			}
			if wErr := c.waitBeforeRetry(ctx, attempt, wait, uerr); wErr != nil {
				return uai.DownloadReceipt{}, wErr
			}
			continue
		}
		httpResp = resp
		break
	}
	defer func() { _ = httpResp.Body.Close() }()
	if httpResp.StatusCode >= 400 {
		errBody, _ := readBoundedResponseBody(httpResp, MaxErrorBodyBytes)
		return uai.DownloadReceipt{}, newStatusError(httpResp.StatusCode, httpResp.Header, errBody)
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
		uai.MarkAuthenticated(ctx)
		return nil
	}
	val, ok, err := uai.ResolveSecret(ctx, c.cfg.Secrets, c.origin.SecretName, c.origin.SecretRequired)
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
	delay := exponentialBackoff(attempt, retryDelay, c.cfg.MaxRetrySleep)
	if dl, hasDL := ctx.Deadline(); hasDL && time.Until(dl) <= delay {
		return lastErr
	}
	if c.cfg.Logger != nil {
		c.cfg.Logger.WarnContext(ctx, "retrying upstream request", "attempt", attempt+1, "delay_ms", delay.Milliseconds())
	}
	if err := sleepContext(ctx, delay); err != nil {
		if errors.Is(err, context.Canceled) {
			return uai.RuntimeError("request canceled during retry backoff", err)
		}
		return uai.TimeoutError("request timed out during retry backoff", err)
	}
	return nil
}

func exponentialBackoff(attempt int, base, maxSleep time.Duration) time.Duration {
	if base <= 0 {
		base = 100 * time.Millisecond
	}
	scaled := base
	for range attempt {
		if scaled >= maxSleep {
			scaled = maxSleep
			break
		}
		scaled *= 2
	}
	if scaled > maxSleep {
		scaled = maxSleep
	}
	// Apply 50%..100% full jitter to avoid synchronized retry bursts.
	half := scaled / 2
	if half <= 0 {
		return scaled
	}
	return half + time.Duration(rand.Int64N(int64(half)+1)) //nolint:gosec // non-cryptographic jitter for retry backoff
}

func classifyDownloadNetErr(ctx context.Context, err error) (*uai.Error, time.Duration, bool) {
	if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
		return uai.RuntimeError("upstream download canceled", err), 0, false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return uai.TimeoutError("upstream download timed out", err), 0, true
	}
	if uerr, ok := errors.AsType[*uai.Error](err); ok {
		return uerr, 0, false
	}
	return uai.UpstreamError("upstream download network error", err), 100 * time.Millisecond, true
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

func newStatusError(status int, hdrs http.Header, body []byte) *StatusError {
	bounded := body
	if len(bounded) > MaxErrorBodyBytes {
		bounded = bounded[:MaxErrorBodyBytes]
	}
	return &StatusError{
		StatusCode: status,
		Headers:    hdrs.Clone(),
		Body:       slices.Clone(bounded),
		Err:        mapHTTPStatusError(status, hdrs),
	}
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
