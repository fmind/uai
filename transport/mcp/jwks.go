package mcp

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"

	"github.com/fmind/uai"
	"github.com/fmind/uai/httpclient"
)

// Default JWKS cache and refresh bounds.
const (
	DefaultJWKSCacheTTL        = 5 * time.Minute
	DefaultJWKSRefreshCooldown = 15 * time.Second
	DefaultJWKSMaxBytes        = 256 << 10
)

// JWKSConfig configures an SSRF-pinned, cached JWKS-backed OAuth 2.1 Resource
// Server JWT verifier supporting RS256, ES256, and EdDSA with zero extra deps.
type JWKSConfig struct {
	JWKSURL                 string
	Issuer                  string
	Audience                string
	AllowedAlgs             []string
	ClockSkew               time.Duration
	CacheTTL                time.Duration
	RefreshCooldown         time.Duration
	AllowLoopbackForTesting bool
	AllowHTTPForTesting     bool
}

type jwksDocument struct {
	Keys []jwkEntry `json:"keys"`
}

type jwkEntry struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Crv string `json:"crv"`
	N   string `json:"n"`
	E   string `json:"e"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type jwksCache struct {
	client          *httpclient.Client
	url             string
	ttl             time.Duration
	refreshCooldown time.Duration

	mu          sync.Mutex
	keys        map[string]crypto.PublicKey
	fetchedAt   time.Time
	lastAttempt time.Time
}

// NewJWKSVerifier returns an auth.TokenVerifier backed by an SSRF-hardened,
// rate-limited JWKS cache pinning asymmetric algorithms, issuer, and audience.
func NewJWKSVerifier(cfg JWKSConfig) (auth.TokenVerifier, error) {
	rawURL := strings.TrimSpace(cfg.JWKSURL)
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return nil, uai.UsageError("invalid JWKS URL")
	}
	client, err := httpclient.New(httpclient.Config{
		AllowedHosts:            []string{u.Hostname()},
		AllowLoopbackForTesting: cfg.AllowLoopbackForTesting,
		AllowHTTPForTesting:     cfg.AllowHTTPForTesting,
		Timeout:                 10 * time.Second,
		MaxResponseBytes:        DefaultJWKSMaxBytes,
		MaxRetries:              1,
	})
	if err != nil {
		return nil, err
	}
	if _, err := client.ValidateURL(rawURL); err != nil {
		return nil, err
	}
	ttl := cfg.CacheTTL
	if ttl <= 0 {
		ttl = DefaultJWKSCacheTTL
	}
	cooldown := cfg.RefreshCooldown
	if cooldown <= 0 {
		cooldown = DefaultJWKSRefreshCooldown
	}
	cache := &jwksCache{
		client:          client,
		url:             rawURL,
		ttl:             ttl,
		refreshCooldown: cooldown,
		keys:            make(map[string]crypto.PublicKey),
	}
	return NewJWTVerifier(JWTConfig{
		Issuer:      cfg.Issuer,
		Audience:    cfg.Audience,
		AllowedAlgs: cfg.AllowedAlgs,
		ClockSkew:   cfg.ClockSkew,
		KeyLookup:   cache.lookup,
	})
}

func (c *jwksCache) lookup(kid string) (crypto.PublicKey, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := time.Now()
	stale := c.fetchedAt.IsZero() || now.Sub(c.fetchedAt) >= c.ttl
	if !stale {
		if key, ok := selectJWK(c.keys, kid); ok {
			return key, nil
		}
		if now.Sub(c.lastAttempt) < c.refreshCooldown {
			return nil, fmt.Errorf("%w: unknown signing key id", auth.ErrInvalidToken)
		}
	}
	c.lastAttempt = now
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var doc jwksDocument
	if _, err := c.client.GetJSON(ctx, c.url, nil, &doc); err != nil {
		if !c.fetchedAt.IsZero() {
			if key, ok := selectJWK(c.keys, kid); ok {
				return key, nil
			}
		}
		return nil, fmt.Errorf("%w: failed to fetch JWKS", auth.ErrInvalidToken)
	}
	parsed := make(map[string]crypto.PublicKey, len(doc.Keys))
	for _, entry := range doc.Keys {
		if entry.Use != "" && entry.Use != "sig" {
			continue
		}
		pub, err := parseJWKPublicKey(entry)
		if err != nil {
			continue
		}
		parsed[entry.Kid] = pub
	}
	if len(parsed) == 0 {
		return nil, fmt.Errorf("%w: JWKS contained no usable signing keys", auth.ErrInvalidToken)
	}
	c.keys = parsed
	c.fetchedAt = now
	if key, ok := selectJWK(c.keys, kid); ok {
		return key, nil
	}
	return nil, fmt.Errorf("%w: signing key not found in JWKS", auth.ErrInvalidToken)
}

func selectJWK(keys map[string]crypto.PublicKey, kid string) (crypto.PublicKey, bool) {
	if kid != "" {
		k, ok := keys[kid]
		return k, ok
	}
	if len(keys) == 1 {
		for _, k := range keys {
			return k, true
		}
	}
	k, ok := keys[""]
	return k, ok
}

func parseJWKPublicKey(k jwkEntry) (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		return parseRSAJWK(k)
	case "EC":
		return parseECJWK(k)
	case "OKP":
		return parseOKPJWK(k)
	default:
		return nil, uai.UsageError("unsupported JWK key type")
	}
}

func parseRSAJWK(k jwkEntry) (crypto.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
	if err != nil || len(nBytes) < 256 {
		return nil, uai.UsageError("invalid RSA JWK modulus")
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
	if err != nil || len(eBytes) == 0 || len(eBytes) > 8 {
		return nil, uai.UsageError("invalid RSA JWK exponent")
	}
	var e int
	for _, b := range eBytes {
		e = (e << 8) | int(b)
	}
	if e < 3 {
		return nil, uai.UsageError("invalid RSA JWK exponent")
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: e}, nil
}

func parseECJWK(k jwkEntry) (crypto.PublicKey, error) {
	if k.Crv != "P-256" {
		return nil, uai.UsageError("unsupported EC curve")
	}
	const coordSize = 32
	xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil || len(xBytes) == 0 || len(xBytes) > coordSize {
		return nil, uai.UsageError("invalid EC JWK x coordinate")
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(k.Y)
	if err != nil || len(yBytes) == 0 || len(yBytes) > coordSize {
		return nil, uai.UsageError("invalid EC JWK y coordinate")
	}
	uncompressed := make([]byte, 1+2*coordSize)
	uncompressed[0] = 0x04
	copy(uncompressed[1+coordSize-len(xBytes):1+coordSize], xBytes)
	copy(uncompressed[1+2*coordSize-len(yBytes):], yBytes)
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), uncompressed)
	if err != nil {
		return nil, uai.UsageError("invalid P-256 EC JWK public key")
	}
	return pub, nil
}

func parseOKPJWK(k jwkEntry) (crypto.PublicKey, error) {
	if k.Crv != "Ed25519" {
		return nil, uai.UsageError("unsupported OKP curve")
	}
	xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil || len(xBytes) != ed25519.PublicKeySize {
		return nil, uai.UsageError("invalid Ed25519 JWK key")
	}
	return ed25519.PublicKey(xBytes), nil
}
