package httpsec

import (
	"context"
	"crypto"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/fmind/uai"
)

// ErrInvalidToken signals inbound authentication failure from an AuthVerifier.
var ErrInvalidToken = errors.New("invalid credentials")

// Principal identifies an authenticated inbound HTTP caller.
type Principal struct {
	ID         string
	Scopes     []string
	Expiration time.Time
}

// AuthVerifier validates inbound HTTP credentials and returns the caller Principal.
type AuthVerifier func(ctx context.Context, r *http.Request) (Principal, error)

// ServerConfig holds shared network, security, and auth settings embedded by
// httpapi.Config, httpapi.ProxyConfig, and mcp.HTTPConfig.
type ServerConfig struct {
	ListenAddr           string
	AllowedHosts         []string
	AllowedOrigins       []string
	PublicURL            string
	TrustedProxies       []netip.Prefix
	AllowMutations       bool
	AllowUnauthenticated bool
	MaxRequestBodyBytes  int64
	AuthVerifier         AuthVerifier
	RequiredScopes       []string
	AuthServers          []string
	ClockSkew            time.Duration
	PreGuarded           bool
	Logger               *slog.Logger
}

type principalCtxKey struct{}

// WithPrincipal stores an authenticated Principal on ctx.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalCtxKey{}, p)
}

// PrincipalFromContext retrieves the authenticated Principal from ctx, if present.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalCtxKey{}).(Principal)
	return p, ok
}

// ExtractBearerToken parses a Bearer token from an Authorization header value.
func ExtractBearerToken(header string) (string, bool) {
	scheme, tok, ok := strings.Cut(strings.TrimSpace(header), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	tok = strings.TrimSpace(tok)
	return tok, tok != ""
}

// RequireScopes verifies that p carries every scope listed in required,
// returning a uai.CodeForbidden error if any scope is missing.
func RequireScopes(p Principal, required []string) error {
	for _, req := range required {
		if !slices.Contains(p.Scopes, req) {
			return uai.ForbiddenError("insufficient OAuth scope")
		}
	}
	return nil
}

// VerifyBearerToken invokes verifier against a synthetic request carrying
// rawToken as a Bearer Authorization header.
func VerifyBearerToken(ctx context.Context, verifier AuthVerifier, rawToken string) (Principal, error) {
	if verifier == nil {
		return Principal{}, ErrInvalidToken
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://localhost/", http.NoBody)
	if err != nil {
		return Principal{}, ErrInvalidToken
	}
	if rawToken != "" {
		req.Header.Set("Authorization", "Bearer "+rawToken)
	}
	return verifier(ctx, req)
}

type protectedResourceMetadata struct {
	Resource             string   `json:"resource"`
	AuthorizationServers []string `json:"authorization_servers"`
	ScopesSupported      []string `json:"scopes_supported,omitempty"`
}

// ProtectedResourceMetadataHandler serves RFC 9728 /.well-known/oauth-protected-resource
// strictly from explicit publicURL (never r.Host or X-Forwarded-Host).
// Optional resourcePath (for example "/mcp") is appended to publicURL.
func ProtectedResourceMetadataHandler(publicURL, resourcePath string, authServers, scopes []string) (http.Handler, error) {
	base := strings.TrimRight(strings.TrimSpace(publicURL), "/")
	if base == "" {
		return nil, uai.UsageError("explicit --public-url is required for RFC 9728 metadata")
	}
	resource := base
	if trimmed := strings.TrimSpace(resourcePath); trimmed != "" {
		if !strings.HasPrefix(trimmed, "/") {
			trimmed = "/" + trimmed
		}
		resource = base + trimmed
	}
	doc := protectedResourceMetadata{
		Resource:             resource,
		AuthorizationServers: slices.Clone(authServers),
		ScopesSupported:      slices.Clone(scopes),
	}
	raw, err := json.Marshal(doc, json.Deterministic(true), jsontext.WithIndent("  "))
	if err != nil {
		return nil, uai.RuntimeError("marshal RFC 9728 metadata", err)
	}
	raw = append(raw, '\n')
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(raw)
		}
	})
	return BaselineHeadersMiddleware(h), nil
}

// JWTConfig configures an OAuth 2.1 Resource Server JWT verifier pinning
// asymmetric algorithms, exact RFC 9207 issuer, exact RFC 8707 audience,
// and bounded clock skew.
type JWTConfig struct {
	Issuer           string
	Audience         string
	AllowedAlgs      []string
	PublicKey        crypto.PublicKey
	ClockSkew        time.Duration
	KeyLookup        func(kid string) (crypto.PublicKey, error)
	KeyLookupContext func(ctx context.Context, kid string) (crypto.PublicKey, error)
}

var allowedAsymmetricAlgs = []string{"RS256", "ES256", "EdDSA"}

// NewJWTVerifier returns an AuthVerifier enforcing asymmetric algorithm
// pinning, exact RFC 9207 iss, exact RFC 8707 aud, and expiration leeway.
func NewJWTVerifier(cfg JWTConfig) (AuthVerifier, error) {
	if strings.TrimSpace(cfg.Issuer) == "" || strings.TrimSpace(cfg.Audience) == "" {
		return nil, uai.UsageError("JWT verifier requires explicit issuer and audience")
	}
	if cfg.PublicKey == nil && cfg.KeyLookup == nil && cfg.KeyLookupContext == nil {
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

	return func(ctx context.Context, r *http.Request) (Principal, error) {
		if r == nil {
			return Principal{}, ErrInvalidToken
		}
		rawToken, ok := ExtractBearerToken(r.Header.Get("Authorization"))
		if !ok {
			return Principal{}, ErrInvalidToken
		}
		return verifyJWTToken(ctx, rawToken, cfg, algs, leeway)
	}, nil
}

func verifyJWTToken(ctx context.Context, rawToken string, cfg JWTConfig, algs []string, leeway time.Duration) (Principal, error) {
	claims := jwt.MapClaims{}
	tok, err := jwt.ParseWithClaims(rawToken, claims, func(t *jwt.Token) (any, error) {
		if !slices.Contains(algs, t.Method.Alg()) {
			return nil, fmt.Errorf("%w: unexpected signing algorithm", ErrInvalidToken)
		}
		return resolveJWTKey(ctx, cfg, t)
	},
		jwt.WithValidMethods(algs),
		jwt.WithIssuer(cfg.Issuer),
		jwt.WithAudience(cfg.Audience),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(leeway),
	)
	if err != nil || !tok.Valid {
		return Principal{}, fmt.Errorf("%w: token verification failed", ErrInvalidToken)
	}
	exp, err := claims.GetExpirationTime()
	if err != nil || exp == nil {
		return Principal{}, fmt.Errorf("%w: missing exp claim", ErrInvalidToken)
	}
	sub, _ := claims.GetSubject()
	clientID, _ := claims["client_id"].(string)
	if strings.TrimSpace(sub) == "" && strings.TrimSpace(clientID) == "" {
		return Principal{}, fmt.Errorf("%w: token must carry sub or client_id", ErrInvalidToken)
	}
	return Principal{
		ID:         formatPrincipalTuple(cfg.Issuer, sub, clientID),
		Scopes:     parseScopeClaim(claims["scope"]),
		Expiration: exp.Time,
	}, nil
}

func resolveJWTKey(ctx context.Context, cfg JWTConfig, t *jwt.Token) (crypto.PublicKey, error) {
	kid, _ := t.Header["kid"].(string)
	if cfg.KeyLookupContext != nil {
		return cfg.KeyLookupContext(ctx, kid)
	}
	if cfg.KeyLookup != nil {
		return cfg.KeyLookup(kid)
	}
	return cfg.PublicKey, nil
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
