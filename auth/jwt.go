package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/v2"
	"encoding/pem"
	"maps"
	"strings"
	"sync"
	"time"

	"github.com/fmind/uai"
	"github.com/fmind/uai/logx"
)

// Default and bounding lifetimes for stdlib-signed outbound JWT tokens.
const (
	DefaultJWTTTL = 5 * time.Minute
	MinJWTTTL     = 30 * time.Second
	MaxJWTTTL     = 24 * time.Hour
)

// JWTConfig configures a zero-dependency RS256 or ES256 JWT TokenSource backed
// by Go stdlib crypto. Pair with BearerAuthenticator to sign outbound Bearer
// assertions (for example PSD2 Open Banking APIs, GitHub Apps, or service
// account assertions).
type JWTConfig struct {
	Algorithm        string
	KeyID            string
	KeyIDSecret      string
	Issuer           string
	IssuerSecret     string
	Audience         string
	Subject          string
	PrivateKeyPEM    string
	PrivateKeySecret string
	Secrets          uai.SecretLookup
	ExtraClaims      map[string]any //allow:dynamic-map custom RFC 7519 JWT payload claims
	TTL              time.Duration
	RefreshSkew      time.Duration
	Redactor         *logx.Redactor
	Now              func() time.Time
}

// JWTTokenSource mints and caches short-lived RS256 or ES256 JWT Bearer tokens
// using 100% Go standard library cryptography.
type JWTTokenSource struct {
	cfg    JWTConfig
	mu     sync.Mutex
	cached Token
}

// NewJWTTokenSource validates cfg and returns a thread-safe JWTTokenSource
// implementing TokenSource and TokenInvalidator.
func NewJWTTokenSource(cfg JWTConfig) (*JWTTokenSource, error) {
	alg := strings.ToUpper(strings.TrimSpace(cfg.Algorithm))
	if alg == "" {
		alg = "RS256"
	}
	if alg != "RS256" && alg != "ES256" {
		return nil, uai.UsageError("JWT algorithm must be RS256 or ES256")
	}
	cfg.Algorithm = alg
	if strings.TrimSpace(cfg.PrivateKeyPEM) == "" && strings.TrimSpace(cfg.PrivateKeySecret) == "" {
		return nil, uai.UsageError("JWTTokenSource requires PrivateKeyPEM or PrivateKeySecret")
	}
	if cfg.TTL <= 0 {
		cfg.TTL = DefaultJWTTTL
	}
	if cfg.TTL < MinJWTTTL || cfg.TTL > MaxJWTTTL {
		return nil, uai.UsageError("JWT TTL must be between 30s and 24h")
	}
	if cfg.RefreshSkew <= 0 {
		cfg.RefreshSkew = min(DefaultRefreshSkew, cfg.TTL/2)
	}
	if cfg.RefreshSkew >= cfg.TTL {
		cfg.RefreshSkew = cfg.TTL / 2
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if len(cfg.ExtraClaims) > 0 {
		cfg.ExtraClaims = maps.Clone(cfg.ExtraClaims)
	}
	return &JWTTokenSource{cfg: cfg}, nil
}

// Invalidate evicts the cached JWT when failedAccessToken matches or is empty.
func (s *JWTTokenSource) Invalidate(failedAccessToken string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cached.AccessToken != "" && (failedAccessToken == "" || s.cached.AccessToken == failedAccessToken) {
		s.cached = Token{}
	}
}

// Token returns a cached valid JWT or signs a fresh one using stdlib crypto.
func (s *JWTTokenSource) Token(ctx context.Context) (Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.cfg.Now().UTC()
	if s.cached.Valid(now, s.cfg.RefreshSkew) {
		return s.cached, nil
	}
	tok, err := s.mint(ctx, now)
	if err != nil {
		return Token{}, err
	}
	s.cached = tok
	return tok, nil
}

func (s *JWTTokenSource) mint(ctx context.Context, now time.Time) (Token, error) {
	pemRaw := strings.TrimSpace(s.cfg.PrivateKeyPEM)
	if pemRaw == "" {
		var err error
		pemRaw, _, err = uai.ResolveSecret(ctx, s.cfg.Secrets, s.cfg.PrivateKeySecret, true)
		if err != nil {
			return Token{}, err
		}
	}
	if s.cfg.Redactor != nil && pemRaw != "" {
		s.cfg.Redactor.Add(pemRaw)
	}

	kid := strings.TrimSpace(s.cfg.KeyID)
	if kid == "" && strings.TrimSpace(s.cfg.KeyIDSecret) != "" {
		var err error
		kid, _, err = uai.ResolveSecret(ctx, s.cfg.Secrets, s.cfg.KeyIDSecret, true)
		if err != nil {
			return Token{}, err
		}
	}

	iss := strings.TrimSpace(s.cfg.Issuer)
	if iss == "" && strings.TrimSpace(s.cfg.IssuerSecret) != "" {
		var err error
		iss, _, err = uai.ResolveSecret(ctx, s.cfg.Secrets, s.cfg.IssuerSecret, true)
		if err != nil {
			return Token{}, err
		}
	}

	header := struct {
		Typ string `json:"typ"`
		Alg string `json:"alg"`
		Kid string `json:"kid,omitzero"`
	}{
		Typ: "JWT",
		Alg: s.cfg.Algorithm,
		Kid: kid,
	}
	headerBytes, err := json.Marshal(header, json.Deterministic(true))
	if err != nil {
		return Token{}, uai.RuntimeError("encode JWT header", err)
	}

	iat := now.Unix()
	expTime := now.Add(s.cfg.TTL)
	claims := make(map[string]any, len(s.cfg.ExtraClaims)+5) //allow:dynamic-map RFC 7519 JWT claims payload
	maps.Copy(claims, s.cfg.ExtraClaims)
	if iss != "" {
		claims["iss"] = iss
	}
	if aud := strings.TrimSpace(s.cfg.Audience); aud != "" {
		claims["aud"] = aud
	}
	if sub := strings.TrimSpace(s.cfg.Subject); sub != "" {
		claims["sub"] = sub
	}
	claims["iat"] = iat
	claims["exp"] = expTime.Unix()

	payloadBytes, err := json.Marshal(claims, json.Deterministic(true))
	if err != nil {
		return Token{}, uai.RuntimeError("encode JWT payload", err)
	}

	signingInput := base64.RawURLEncoding.EncodeToString(headerBytes) + "." + base64.RawURLEncoding.EncodeToString(payloadBytes)
	sig, err := signJWTInput(s.cfg.Algorithm, pemRaw, signingInput)
	if err != nil {
		return Token{}, err
	}
	jwtStr := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	if s.cfg.Redactor != nil {
		s.cfg.Redactor.Add(jwtStr)
	}
	return Token{
		AccessToken: jwtStr,
		TokenType:   "Bearer",
		ExpiresAt:   expTime,
	}, nil
}

func signJWTInput(alg, pemRaw, signingInput string) ([]byte, error) {
	block, _ := pem.Decode([]byte(pemRaw))
	if block == nil {
		return nil, uai.AuthError("invalid PEM private key for JWT signing", "verify PEM private key formatting")
	}
	digest := sha256.Sum256([]byte(signingInput))

	switch alg {
	case "RS256":
		key, err := parseRSAPrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
		if err != nil {
			return nil, uai.RuntimeError("sign RS256 JWT", err)
		}
		return sig, nil
	case "ES256":
		key, err := parseECPrivateKeyP256(block.Bytes)
		if err != nil {
			return nil, err
		}
		r, sVal, err := ecdsa.Sign(rand.Reader, key, digest[:])
		if err != nil {
			return nil, uai.RuntimeError("sign ES256 JWT", err)
		}
		// RFC 7518 JWS ES256 encodes (r || s) as two 32-byte big-endian integers.
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		sVal.FillBytes(sig[32:])
		return sig, nil
	default:
		return nil, uai.UsageError("unsupported JWT algorithm")
	}
}

func parseRSAPrivateKey(der []byte) (*rsa.PrivateKey, error) {
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return k, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, uai.AuthError("invalid RSA private key", "provide a PKCS#1 or PKCS#8 RSA PEM private key")
	}
	rsaKey, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, uai.AuthError("PEM private key is not an RSA key", "provide an RSA private key for RS256")
	}
	return rsaKey, nil
}

func parseECPrivateKeyP256(der []byte) (*ecdsa.PrivateKey, error) {
	var ecKey *ecdsa.PrivateKey
	if k, err := x509.ParseECPrivateKey(der); err == nil {
		ecKey = k
	} else if parsed, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		if k, ok := parsed.(*ecdsa.PrivateKey); ok {
			ecKey = k
		}
	}
	if ecKey == nil {
		return nil, uai.AuthError("invalid ECDSA private key", "provide a P-256 SEC1 or PKCS#8 EC PEM private key")
	}
	if ecKey.Curve != elliptic.P256() {
		return nil, uai.AuthError("ES256 requires a P-256 EC private key", "provide a P-256 EC private key for ES256")
	}
	return ecKey, nil
}
