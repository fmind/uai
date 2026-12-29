package mcp

import (
	"context"
	"crypto"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/modelcontextprotocol/go-sdk/auth"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"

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
	DefaultMaxBodyBytes       int64 = 1 << 20
	DefaultEventStoreMaxBytes       = 4 << 20
	DefaultSessionTimeout           = 15 * time.Minute
	DefaultMaxSessions              = 256
	DefaultMaxSessionsPerUser       = 8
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
	Mode                    HTTPMode
	ListenAddr              string
	AllowedHosts            []string
	AllowedOrigins          []string
	PublicURL               string
	AllowUnauthenticated    bool
	MaxRequestBodyBytes     int64
	SessionTimeout          time.Duration
	MaxSessions             int
	MaxSessionsPerPrincipal int
	MultiReplica            bool
	EventStore              sdkmcp.EventStore
	SessionStore            SessionOwnerStore
	TokenVerifier           auth.TokenVerifier
	RequiredScopes          []string
	AuthServers             []string
	ClockSkew               time.Duration
	PreGuarded              bool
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

	var handler http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveMCPHTTP(w, r, cfg, sessions, sdkHandler)
	})
	if cfg.TokenVerifier != nil {
		handler = s.wrapBearerAuth(handler, cfg)
	}
	if !cfg.PreGuarded {
		effectiveHosts := httpsec.AutoAllowPublicHost(cfg.AllowedHosts, cfg.PublicURL)
		handler = httpsec.RejectCompressed(handler)
		handler = httpsec.GuardHostAndOriginWithOptions(httpsec.GuardOptions{
			AllowedHosts:   effectiveHosts,
			AllowedOrigins: cfg.AllowedOrigins,
		}, handler)
		handler = httpsec.PropagateTraceparent(handler)
		handler = httpsec.BaselineHeadersMiddleware(handler)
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
	if cfg.ListenAddr != "" && !httpsec.IsLoopbackListen(cfg.ListenAddr) && cfg.TokenVerifier == nil {
		if !cfg.AllowUnauthenticated || !s.isPublicReadOnlyNoSecrets() {
			return HTTPConfig{}, uai.AuthError("non-loopback MCP HTTP requires an inbound OAuth 2.1 TokenVerifier", "bind to 127.0.0.1, configure TokenVerifier, or pass --allow-unauthenticated for read-only zero-secret services")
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
	return cfg, nil
}

func (s *Server) isPublicReadOnlyNoSecrets() bool {
	if s.AllowMutations {
		return false
	}
	for _, orig := range s.App.Origins {
		if orig.SecretName != "" {
			return false
		}
	}
	for _, op := range s.App.Operations() {
		if op.Auth.Mode == uai.AuthRequired || len(op.Auth.Secrets) > 0 {
			return false
		}
	}
	return true
}

func (s *Server) buildStreamableOptions(cfg HTTPConfig) (*sdkmcp.StreamableHTTPOptions, *principalSessionGuard) {
	opts := &sdkmcp.StreamableHTTPOptions{
		Stateless:                    cfg.Mode != ModeStateful,
		JSONResponse:                 cfg.Mode == ModeStatelessJSON,
		MaxRequestBodyBytes:          cfg.MaxRequestBodyBytes,
		Logger:                       s.Logger,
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

func serveMCPHTTP(w http.ResponseWriter, r *http.Request, cfg HTTPConfig, sessions *principalSessionGuard, sdkHandler http.Handler) {
	requireNoStore := cfg.TokenVerifier != nil || strings.Contains(strings.ToLower(w.Header().Get("Cache-Control")), "no-store")
	if cfg.TokenVerifier != nil {
		httpsec.SetPrivateNoStore(w)
		r = r.WithContext(withAuthActive(r.Context()))
	} else if !requireNoStore {
		w.Header().Set("Cache-Control", "no-cache, no-transform")
	}
	if requireNoStore {
		w = &noStoreWriter{ResponseWriter: w}
	}
	if cfg.Mode != ModeStateful && r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "Stateless MCP accepts POST only", http.StatusMethodNotAllowed)
		return
	}
	if cfg.Mode == ModeStreamableSSE || cfg.Mode == ModeStateful {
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
	return auth.RequireBearerToken(cfg.TokenVerifier, &auth.RequireBearerTokenOptions{
		ResourceMetadataURL: metaURL,
		Scopes:              cfg.RequiredScopes,
		ClockSkew:           cfg.ClockSkew,
	})(next)
}

// ProtectedResourceMetadataHandler serves RFC 9728 /.well-known/oauth-protected-resource
// strictly from explicit publicURL (never r.Host or X-Forwarded-Host).
func ProtectedResourceMetadataHandler(publicURL string, authServers, scopes []string) (http.Handler, error) {
	base := strings.TrimRight(strings.TrimSpace(publicURL), "/")
	if base == "" {
		return nil, uai.UsageError("explicit --public-url is required for RFC 9728 metadata")
	}
	h := auth.ProtectedResourceMetadataHandler(&oauthex.ProtectedResourceMetadata{
		Resource:             base + "/mcp",
		AuthorizationServers: slices.Clone(authServers),
		ScopesSupported:      slices.Clone(scopes),
	})
	return httpsec.BaselineHeadersMiddleware(h), nil
}

// JWTConfig configures an OAuth 2.1 Resource Server JWT verifier pinning
// asymmetric algorithms, exact RFC 9207 issuer, exact RFC 8707 audience,
// and bounded clock skew.
type JWTConfig struct {
	Issuer      string
	Audience    string
	AllowedAlgs []string
	PublicKey   crypto.PublicKey
	ClockSkew   time.Duration
	KeyLookup   func(kid string) (crypto.PublicKey, error)
}

var allowedAsymmetricAlgs = []string{"RS256", "ES256", "EdDSA"}

// NewJWTVerifier returns an auth.TokenVerifier enforcing asymmetric algorithm
// pinning, exact RFC 9207 iss, exact RFC 8707 aud, and expiration leeway.
func NewJWTVerifier(cfg JWTConfig) (auth.TokenVerifier, error) {
	if strings.TrimSpace(cfg.Issuer) == "" || strings.TrimSpace(cfg.Audience) == "" {
		return nil, uai.UsageError("JWT verifier requires explicit issuer and audience")
	}
	if cfg.PublicKey == nil && cfg.KeyLookup == nil {
		return nil, uai.UsageError("JWT verifier requires PublicKey or KeyLookup")
	}
	algs := cfg.AllowedAlgs
	if len(algs) == 0 {
		algs = slices.Clone(allowedAsymmetricAlgs)
	}
	for _, alg := range algs {
		if !slices.Contains(allowedAsymmetricAlgs, alg) {
			return nil, uai.UsageError(fmt.Sprintf("disallowed JWT algorithm %q (asymmetric RS256/ES256/EdDSA only)", alg))
		}
	}
	leeway := cfg.ClockSkew
	if leeway <= 0 {
		leeway = 30 * time.Second
	}

	return func(_ context.Context, rawToken string, _ *http.Request) (*auth.TokenInfo, error) {
		claims := jwt.MapClaims{}
		tok, err := jwt.ParseWithClaims(rawToken, claims, func(t *jwt.Token) (any, error) {
			if !slices.Contains(algs, t.Method.Alg()) {
				return nil, fmt.Errorf("%w: unexpected signing algorithm", auth.ErrInvalidToken)
			}
			if cfg.KeyLookup != nil {
				kid, _ := t.Header["kid"].(string)
				return cfg.KeyLookup(kid)
			}
			return cfg.PublicKey, nil
		},
			jwt.WithValidMethods(algs),
			jwt.WithIssuer(cfg.Issuer),
			jwt.WithAudience(cfg.Audience),
			jwt.WithExpirationRequired(),
			jwt.WithLeeway(leeway),
		)
		if err != nil || !tok.Valid {
			return nil, fmt.Errorf("%w: token verification failed", auth.ErrInvalidToken)
		}
		exp, err := claims.GetExpirationTime()
		if err != nil || exp == nil {
			return nil, fmt.Errorf("%w: missing exp claim", auth.ErrInvalidToken)
		}
		sub, _ := claims.GetSubject()
		clientID, _ := claims["client_id"].(string)
		if strings.TrimSpace(sub) == "" && strings.TrimSpace(clientID) == "" {
			return nil, fmt.Errorf("%w: token must carry sub or client_id", auth.ErrInvalidToken)
		}
		principal := formatPrincipalTuple(cfg.Issuer, sub, clientID)
		return &auth.TokenInfo{
			UserID:     principal,
			Scopes:     parseScopeClaim(claims["scope"]),
			Expiration: exp.Time,
		}, nil
	}, nil
}

func formatPrincipalTuple(issuer, sub, clientID string) string {
	b, err := json.Marshal([]string{issuer, sub, clientID})
	if err != nil {
		return issuer + "\x00" + sub + "\x00" + clientID
	}
	return string(b)
}

func parseScopeClaim(raw any) []string {
	switch v := raw.(type) {
	case string:
		return strings.Fields(v)
	case []any:
		out := make([]string, 0, len(v))
		for _, elem := range v {
			if s, ok := elem.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

// principalSessionGuard binds stateful Mcp-Session-Id values strictly to the
// authenticated caller principal, sweeps expired sessions, reserves slots
// atomically before session initialization, and fails closed on unknown IDs.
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
	if ti := auth.TokenInfoFromContext(ctx); ti != nil && ti.UserID != "" {
		return ti.UserID
	}
	return "local-anonymous"
}
