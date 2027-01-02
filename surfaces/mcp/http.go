package mcp

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/fmind/uai"
	"github.com/fmind/uai/surfaces/httpsec"
)

// HTTPMode selects the Streamable HTTP MCP transport profile.
type HTTPMode string

// Supported Streamable HTTP MCP profiles (deprecated 2024-11-05 SSE is excluded).
const (
	ModeStatelessJSON HTTPMode = "stateless-json"
	ModeStreamableSSE HTTPMode = "streamable-sse"
)

// Default HTTP MCP operational bounds.
const (
	DefaultMaxBodyBytes            int64 = 1 << 20
	DefaultMaxConcurrentSSEStreams       = 64
)

// HTTPConfig configures the stateless Streamable HTTP handler for an MCP Server.
type HTTPConfig struct {
	httpsec.ServerConfig

	// PreAuthenticated indicates an outer router (such as httpapi.authMiddleware)
	// already enforces inbound OAuth 2.1 authentication before delegating to /mcp.
	PreAuthenticated                    bool
	Mode                                HTTPMode
	MaxConcurrentSSEStreams             int
	MaxConcurrentSSEStreamsPerPrincipal int
}

// NewHTTPHandler constructs a hardened stateless Streamable HTTP handler
// supporting stateless-json (MCP 2026-07-28 default) and streamable-sse (with
// cleared write deadlines).
func (s *Server) NewHTTPHandler(cfg HTTPConfig) (http.Handler, error) {
	cfg, err := s.normalizeHTTPConfig(cfg)
	if err != nil {
		return nil, err
	}
	opts := s.buildStreamableOptions(cfg)
	sdkHandler := sdkmcp.NewStreamableHTTPHandler(func(_ *http.Request) *sdkmcp.Server { return s.SDK }, opts)
	streams := newSSEStreamLimiter(cfg.MaxConcurrentSSEStreams, cfg.MaxConcurrentSSEStreamsPerPrincipal)

	var handler http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.serveMCPHTTP(w, r, cfg, streams, sdkHandler)
	})
	if cfg.AuthVerifier != nil {
		handler = s.wrapBearerAuth(handler, cfg)
	}
	if !cfg.PreGuarded {
		handler = httpsec.Harden(httpsec.GuardOptions{
			AllowedHosts:   cfg.AllowedHosts,
			AllowedOrigins: cfg.AllowedOrigins,
			PublicURL:      cfg.PublicURL,
		}, handler)
	}
	return handler, nil
}

func (s *Server) normalizeHTTPConfig(cfg HTTPConfig) (HTTPConfig, error) {
	if cfg.Mode == "" {
		cfg.Mode = ModeStatelessJSON
	}
	if cfg.Mode != ModeStatelessJSON && cfg.Mode != ModeStreamableSSE {
		return HTTPConfig{}, uai.UsageError(fmt.Sprintf("unsupported MCP HTTP mode %q (expected stateless-json or streamable-sse)", cfg.Mode))
	}
	if s.LocalTransport {
		return HTTPConfig{}, uai.ForbiddenError("local-transport MCP server cannot be exposed over HTTP")
	}
	if s.App.LocalOnly && cfg.ListenAddr != "" && !httpsec.IsLoopbackListen(cfg.ListenAddr) {
		return HTTPConfig{}, uai.ForbiddenError("LocalOnly app cannot listen on non-loopback MCP HTTP addresses")
	}
	if cfg.ListenAddr != "" && !httpsec.IsLoopbackListen(cfg.ListenAddr) && cfg.AuthVerifier == nil && !cfg.PreAuthenticated {
		if !cfg.AllowUnauthenticated || !s.isPublicReadOnlyNoSecrets() {
			return HTTPConfig{}, uai.AuthError("non-loopback MCP HTTP requires an inbound OAuth 2.1 AuthVerifier", "bind to 127.0.0.1, configure AuthVerifier, or pass --allow-unauthenticated for read-only zero-secret services")
		}
	}
	if cfg.MaxRequestBodyBytes <= 0 {
		cfg.MaxRequestBodyBytes = DefaultMaxBodyBytes
	}
	if cfg.MaxConcurrentSSEStreams <= 0 {
		cfg.MaxConcurrentSSEStreams = DefaultMaxConcurrentSSEStreams
	}
	if cfg.MaxConcurrentSSEStreamsPerPrincipal <= 0 {
		cfg.MaxConcurrentSSEStreamsPerPrincipal = max(1, cfg.MaxConcurrentSSEStreams/8)
	}
	return cfg, nil
}

func (s *Server) isPublicReadOnlyNoSecrets() bool {
	return !s.AllowMutations && !s.App.HasDeclaredSecrets() && !s.App.HasAuthRequiredOps()
}

func (s *Server) buildStreamableOptions(cfg HTTPConfig) *sdkmcp.StreamableHTTPOptions {
	logger := s.Logger
	if cfg.Logger != nil {
		logger = cfg.Logger
	}
	return &sdkmcp.StreamableHTTPOptions{
		Stateless:                    true,
		JSONResponse:                 cfg.Mode == ModeStatelessJSON,
		MaxRequestBodyBytes:          cfg.MaxRequestBodyBytes,
		Logger:                       logger,
		PropagateRequestCancellation: true,
	}
}

type sseStreamLimiter struct {
	mu         sync.Mutex
	maxTotal   int
	maxPerUser int
	total      int
	perUser    map[string]int
}

func newSSEStreamLimiter(maxTotal, maxPerUser int) *sseStreamLimiter {
	return &sseStreamLimiter{
		maxTotal:   maxTotal,
		maxPerUser: maxPerUser,
		perUser:    make(map[string]int),
	}
}

func (l *sseStreamLimiter) acquire(principal string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total >= l.maxTotal || l.perUser[principal] >= l.maxPerUser {
		return false
	}
	l.total++
	l.perUser[principal]++
	return true
}

func (l *sseStreamLimiter) release(principal string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total > 0 {
		l.total--
	}
	if l.perUser[principal] > 1 {
		l.perUser[principal]--
	} else {
		delete(l.perUser, principal)
	}
}

func (s *Server) serveMCPHTTP(w http.ResponseWriter, r *http.Request, cfg HTTPConfig, streams *sseStreamLimiter, sdkHandler http.Handler) {
	principal, hasPrincipal := contextPrincipal(r.Context())
	requireNoStore := cfg.AuthVerifier != nil || s.AuthEnabled || hasPrincipal || strings.Contains(strings.ToLower(w.Header().Get("Cache-Control")), "no-store")
	if requireNoStore {
		httpsec.SetPrivateNoStore(w)
		r = r.WithContext(withAuthActive(r.Context()))
		w = &noStoreWriter{ResponseWriter: w}
	} else {
		w.Header().Set("Cache-Control", "no-cache, no-transform")
	}
	// Fail closed on RequiredScopes even when AuthVerifier is nil (e.g. external auth middleware).
	if len(cfg.RequiredScopes) > 0 && cfg.AuthVerifier == nil {
		if !hasPrincipal {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		if err := httpsec.RequireScopes(principal, cfg.RequiredScopes); err != nil {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "Stateless MCP accepts POST only", http.StatusMethodNotAllowed)
		return
	}
	if cfg.Mode == ModeStreamableSSE {
		principalID := callerPrincipal(r.Context())
		if !streams.acquire(principalID) {
			http.Error(w, "Too many concurrent MCP streams", http.StatusTooManyRequests)
			return
		}
		defer streams.release(principalID)
		httpsec.ClearWriteDeadline(w)
	}
	sdkHandler.ServeHTTP(w, r)
}

type noStoreWriter struct {
	http.ResponseWriter
}

func (w *noStoreWriter) WriteHeader(status int) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.ResponseWriter.WriteHeader(status)
}

func (w *noStoreWriter) Write(p []byte) (int, error) {
	w.Header().Set("Cache-Control", "private, no-store")
	return w.ResponseWriter.Write(p)
}

func (w *noStoreWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (s *Server) wrapBearerAuth(next http.Handler, cfg HTTPConfig) http.Handler {
	publicURL := strings.TrimRight(strings.TrimSpace(cfg.PublicURL), "/")
	if publicURL == "" {
		publicURL = s.PublicURL
	}
	metaURL := ""
	if publicURL != "" {
		metaURL = publicURL + "/.well-known/oauth-protected-resource"
	}
	verifier := cfg.AuthVerifier
	sdkVerifier := func(ctx context.Context, _ string, req *http.Request) (*auth.TokenInfo, error) {
		p, err := verifier(ctx, req)
		if err != nil {
			return nil, auth.ErrInvalidToken
		}
		exp := p.Expiration
		if exp.IsZero() {
			exp = time.Now().Add(time.Minute)
		}
		return &auth.TokenInfo{
			UserID:     p.ID,
			Scopes:     p.Scopes,
			Expiration: exp,
		}, nil
	}
	return auth.RequireBearerToken(sdkVerifier, &auth.RequireBearerTokenOptions{
		ResourceMetadataURL: metaURL,
		Scopes:              cfg.RequiredScopes,
		ClockSkew:           cfg.ClockSkew,
	})(next)
}

func callerPrincipal(ctx context.Context) string {
	if p, ok := contextPrincipal(ctx); ok && p.ID != "" {
		return p.ID
	}
	return "local-anonymous"
}
