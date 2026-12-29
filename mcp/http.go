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
	"github.com/fmind/uai/httpsec"
)

// HTTPMode selects the Streamable HTTP MCP transport profile.
type HTTPMode string

// Supported Streamable HTTP MCP profiles (deprecated 2024-11-05 SSE is excluded).
const (
	ModeStatelessJSON HTTPMode = "stateless-json"
	ModeStreamableSSE HTTPMode = "streamable-sse"
	ModeStateful      HTTPMode = "stateful"
)

// Default HTTP MCP operational bounds.
const (
	DefaultMaxBodyBytes            int64 = 1 << 20
	DefaultEventStoreMaxBytes            = 4 << 20
	DefaultSessionTimeout                = 15 * time.Minute
	DefaultMaxSessions                   = 256
	DefaultMaxSessionsPerUser            = 8
	DefaultMaxConcurrentSSEStreams       = 64
)

// SessionOwnerStore persists stateful MCP session ownership across replicas.
type SessionOwnerStore interface {
	VerifyAndTouch(ctx context.Context, sessionID, principal string, ttl time.Duration) (bool, error)
	Reserve(ctx context.Context, principal string, maxTotal, maxPerUser int, ttl time.Duration) error
	ReleaseReservation(ctx context.Context, principal string)
	Bind(ctx context.Context, sessionID, principal string, ttl time.Duration) error
	Delete(ctx context.Context, sessionID, principal string) error
}

// HTTPConfig configures the Streamable HTTP handler for an MCP Server.
type HTTPConfig struct {
	httpsec.ServerConfig

	Mode                                HTTPMode
	SessionTimeout                      time.Duration
	MaxSessions                         int
	MaxSessionsPerPrincipal             int
	MaxConcurrentSSEStreams             int
	MaxConcurrentSSEStreamsPerPrincipal int
	MultiReplica                        bool
	EventStore                          sdkmcp.EventStore
	SessionStore                        SessionOwnerStore
}

// NewHTTPHandler constructs a hardened Streamable HTTP handler supporting
// stateless-json (MCP 2026-07-28 default), streamable-sse (with cleared write
// deadlines), and opt-in stateful (principal-bound sessions + EventStore).
func (s *Server) NewHTTPHandler(cfg HTTPConfig) (http.Handler, error) {
	cfg, err := s.normalizeHTTPConfig(cfg)
	if err != nil {
		return nil, err
	}
	opts, sessions := s.buildStreamableOptions(cfg)
	sdkHandler := sdkmcp.NewStreamableHTTPHandler(func(_ *http.Request) *sdkmcp.Server { return s.SDK }, opts)
	streams := newSSEStreamLimiter(cfg.MaxConcurrentSSEStreams, cfg.MaxConcurrentSSEStreamsPerPrincipal)

	var handler http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.serveMCPHTTP(w, r, cfg, sessions, streams, sdkHandler)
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
	if cfg.Mode != ModeStatelessJSON && cfg.Mode != ModeStreamableSSE && cfg.Mode != ModeStateful {
		return HTTPConfig{}, uai.UsageError(fmt.Sprintf("unsupported MCP HTTP mode %q", cfg.Mode))
	}
	if cfg.ListenAddr != "" && !httpsec.IsLoopbackListen(cfg.ListenAddr) && cfg.AuthVerifier == nil {
		if !cfg.AllowUnauthenticated || !s.isPublicReadOnlyNoSecrets() {
			return HTTPConfig{}, uai.AuthError("non-loopback MCP HTTP requires an inbound OAuth 2.1 AuthVerifier", "bind to 127.0.0.1, configure AuthVerifier, or pass --allow-unauthenticated for read-only zero-secret services")
		}
	}
	if cfg.Mode == ModeStateful && cfg.MultiReplica && (cfg.EventStore == nil || cfg.SessionStore == nil) {
		return HTTPConfig{}, uai.UsageError("stateful MCP mode in multi-replica deployments requires shared EventStore and SessionStore")
	}
	if cfg.MaxRequestBodyBytes <= 0 {
		cfg.MaxRequestBodyBytes = DefaultMaxBodyBytes
	}
	if cfg.SessionTimeout <= 0 {
		cfg.SessionTimeout = DefaultSessionTimeout
	}
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = DefaultMaxSessions
	}
	if cfg.MaxSessionsPerPrincipal <= 0 {
		cfg.MaxSessionsPerPrincipal = DefaultMaxSessionsPerUser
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
	return !s.AllowMutations && !s.App.HasDeclaredSecrets()
}

func (s *Server) buildStreamableOptions(cfg HTTPConfig) (*sdkmcp.StreamableHTTPOptions, *principalSessionGuard) {
	logger := s.Logger
	if cfg.Logger != nil {
		logger = cfg.Logger
	}
	opts := &sdkmcp.StreamableHTTPOptions{
		Stateless:                    cfg.Mode != ModeStateful,
		JSONResponse:                 cfg.Mode == ModeStatelessJSON,
		MaxRequestBodyBytes:          cfg.MaxRequestBodyBytes,
		Logger:                       logger,
		PropagateRequestCancellation: true,
	}
	if cfg.Mode != ModeStateful {
		return opts, nil
	}
	opts.SessionTimeout = cfg.SessionTimeout
	store := cfg.EventStore
	if store == nil {
		mem := sdkmcp.NewMemoryEventStore(nil)
		mem.SetMaxBytes(DefaultEventStoreMaxBytes)
		store = mem
	}
	opts.EventStore = store
	sessStore := cfg.SessionStore
	if sessStore == nil {
		sessStore = newMemorySessionOwnerStore()
	}
	return opts, &principalSessionGuard{
		store:      sessStore,
		maxTotal:   cfg.MaxSessions,
		maxPerUser: cfg.MaxSessionsPerPrincipal,
		timeout:    cfg.SessionTimeout,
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

func (s *Server) serveMCPHTTP(w http.ResponseWriter, r *http.Request, cfg HTTPConfig, sessions *principalSessionGuard, streams *sseStreamLimiter, sdkHandler http.Handler) {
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
	if cfg.Mode != ModeStateful && r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "Stateless MCP accepts POST only", http.StatusMethodNotAllowed)
		return
	}
	if cfg.Mode == ModeStreamableSSE || cfg.Mode == ModeStateful {
		principalID := callerPrincipal(r.Context())
		if !streams.acquire(principalID) {
			http.Error(w, "Too many concurrent MCP streams", http.StatusTooManyRequests)
			return
		}
		defer streams.release(principalID)
		httpsec.ClearWriteDeadline(w)
	}
	if sessions != nil {
		sessions.ServeGuarded(w, r, sdkHandler)
		return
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

type principalSessionGuard struct {
	store      SessionOwnerStore
	maxTotal   int
	maxPerUser int
	timeout    time.Duration
}

type sessionEntry struct {
	owner     string
	expiresAt time.Time
}

type memorySessionOwnerStore struct {
	mu             sync.Mutex
	sessions       map[string]sessionEntry
	userCounts     map[string]int
	pendingTotal   int
	pendingPerUser map[string]int
}

func newMemorySessionOwnerStore() *memorySessionOwnerStore {
	return &memorySessionOwnerStore{
		sessions:       make(map[string]sessionEntry),
		userCounts:     make(map[string]int),
		pendingPerUser: make(map[string]int),
	}
}

func (m *memorySessionOwnerStore) VerifyAndTouch(_ context.Context, sessionID, principal string, ttl time.Duration) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	m.sweepLocked(now)
	rec, exists := m.sessions[sessionID]
	if !exists || rec.owner != principal {
		return false, nil
	}
	rec.expiresAt = now.Add(ttl)
	m.sessions[sessionID] = rec
	return true, nil
}

func (m *memorySessionOwnerStore) Reserve(_ context.Context, principal string, maxTotal, maxPerUser int, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweepLocked(time.Now())
	if len(m.sessions)+m.pendingTotal >= maxTotal || m.userCounts[principal]+m.pendingPerUser[principal] >= maxPerUser {
		return uai.RateLimitedError("maximum MCP sessions exceeded", time.Second)
	}
	m.pendingTotal++
	m.pendingPerUser[principal]++
	return nil
}

func (m *memorySessionOwnerStore) ReleaseReservation(_ context.Context, principal string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pendingTotal > 0 {
		m.pendingTotal--
	}
	if m.pendingPerUser[principal] > 0 {
		m.pendingPerUser[principal]--
		if m.pendingPerUser[principal] == 0 {
			delete(m.pendingPerUser, principal)
		}
	}
}

func (m *memorySessionOwnerStore) Bind(_ context.Context, sessionID, principal string, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	m.sweepLocked(now)
	if _, exists := m.sessions[sessionID]; !exists {
		m.sessions[sessionID] = sessionEntry{owner: principal, expiresAt: now.Add(ttl)}
		m.userCounts[principal]++
	}
	return nil
}

func (m *memorySessionOwnerStore) Delete(_ context.Context, sessionID, principal string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if rec, exists := m.sessions[sessionID]; exists && rec.owner == principal {
		delete(m.sessions, sessionID)
		m.userCounts[principal]--
		if m.userCounts[principal] <= 0 {
			delete(m.userCounts, principal)
		}
	}
	return nil
}

func (m *memorySessionOwnerStore) sweepLocked(now time.Time) {
	for sid, rec := range m.sessions {
		if now.After(rec.expiresAt) {
			delete(m.sessions, sid)
			m.userCounts[rec.owner]--
			if m.userCounts[rec.owner] <= 0 {
				delete(m.userCounts, rec.owner)
			}
		}
	}
}

func (g *principalSessionGuard) ServeGuarded(w http.ResponseWriter, r *http.Request, next http.Handler) {
	principal := callerPrincipal(r.Context())
	reqSID := strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))

	if reqSID != "" {
		ok, err := g.store.VerifyAndTouch(r.Context(), reqSID, principal, g.timeout)
		if err != nil {
			http.Error(w, "Session store unavailable", http.StatusServiceUnavailable)
			return
		}
		if !ok {
			http.Error(w, "Unknown session or session belongs to a different principal", http.StatusForbidden)
			return
		}
		sw := &httpsec.StatusWriter{ResponseWriter: w, Status: http.StatusOK}
		next.ServeHTTP(sw, r)
		if r.Method == http.MethodDelete && sw.Status < 400 {
			_ = g.store.Delete(r.Context(), reqSID, principal)
		}
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, "Mcp-Session-Id header is required", http.StatusBadRequest)
		return
	}
	if err := g.store.Reserve(r.Context(), principal, g.maxTotal, g.maxPerUser, g.timeout); err != nil {
		http.Error(w, "Maximum MCP sessions exceeded", http.StatusTooManyRequests)
		return
	}
	defer g.store.ReleaseReservation(r.Context(), principal)

	reqCtx := r.Context()
	bw := &sessionBindWriter{
		ResponseWriter: w,
		onBind: func(sid string) {
			_ = g.store.Bind(reqCtx, sid, principal, g.timeout)
		},
	}
	next.ServeHTTP(bw, r)
}

type sessionBindWriter struct {
	http.ResponseWriter

	onBind func(sid string)
	bound  bool
}

func (b *sessionBindWriter) WriteHeader(status int) {
	b.bindIfReady(status)
	b.ResponseWriter.WriteHeader(status)
}

func (b *sessionBindWriter) Write(p []byte) (int, error) {
	b.bindIfReady(http.StatusOK)
	return b.ResponseWriter.Write(p)
}

func (b *sessionBindWriter) Unwrap() http.ResponseWriter {
	return b.ResponseWriter
}

func (b *sessionBindWriter) bindIfReady(status int) {
	if b.bound || status >= 400 {
		return
	}
	if sid := strings.TrimSpace(b.Header().Get("Mcp-Session-Id")); sid != "" {
		b.bound = true
		b.onBind(sid)
	}
}

func callerPrincipal(ctx context.Context) string {
	if p, ok := contextPrincipal(ctx); ok && p.ID != "" {
		return p.ID
	}
	return "local-anonymous"
}
