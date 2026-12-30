package httpsec

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"math"
	"math/big"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fmind/uai"
	"github.com/fmind/uai/httpclient"
)

// Default JWKS cache and refresh bounds.
const (
	DefaultJWKSCacheTTL        = 5 * time.Minute
	DefaultJWKSRefreshCooldown = 15 * time.Second
	DefaultJWKSMaxBytes        = 256 << 10
	minRSABits                 = 2048
	maxRSABits                 = 8192
)

// JWKSConfig configures an SSRF-pinned, cached JWKS-backed OAuth 2.1 Resource
// Server JWT verifier supporting RS256, ES256, and EdDSA with zero extra deps.
type JWKSConfig struct {
	JWKSURL           string
	Issuer            string
	Audience          string
	AllowedAlgs       []string
	ClockSkew         time.Duration
	CacheTTL          time.Duration
	RefreshCooldown   time.Duration
	AllowLoopback     bool
	AllowInsecureHTTP bool
}

type jwksDocument struct {
	Keys []jwkEntry `json:"keys"`
}

type jwkEntry struct {
	Kty    string   `json:"kty"`
	Kid    string   `json:"kid"`
	Use    string   `json:"use"`
	Alg    string   `json:"alg"`
	KeyOps []string `json:"key_ops"`
	Crv    string   `json:"crv"`
	N      string   `json:"n"`
	E      string   `json:"e"`
	X      string   `json:"x"`
	Y      string   `json:"y"`
}

type jwksFlight struct {
	done chan struct{}
	err  error
}

type jwksCache struct {
	client          *httpclient.Client
	url             string
	ttl             time.Duration
	refreshCooldown time.Duration
	allowedAlgs     []string

	mu          sync.Mutex
	keys        map[string]crypto.PublicKey
	fetchedAt   time.Time
	lastAttempt time.Time
	lastFailure time.Time
	inFlight    *jwksFlight
}

// NewJWKSVerifier returns an AuthVerifier backed by an SSRF-hardened,
// rate-limited JWKS cache pinning asymmetric algorithms, issuer, and audience.
func NewJWKSVerifier(cfg JWKSConfig) (AuthVerifier, error) {
	rawURL := strings.TrimSpace(cfg.JWKSURL)
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return nil, uai.UsageError("invalid JWKS URL")
	}
	client, err := httpclient.New(httpclient.Config{
		AllowedHosts:      []string{u.Hostname()},
		AllowLoopback:     cfg.AllowLoopback,
		AllowInsecureHTTP: cfg.AllowInsecureHTTP,
		Timeout:           10 * time.Second,
		MaxResponseBytes:  DefaultJWKSMaxBytes,
		MaxRetries:        1,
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
	algs := cfg.AllowedAlgs
	if len(algs) == 0 {
		algs = slices.Clone(allowedAsymmetricAlgs)
	}
	cache := &jwksCache{
		client:          client,
		url:             rawURL,
		ttl:             ttl,
		refreshCooldown: cooldown,
		allowedAlgs:     algs,
		keys:            make(map[string]crypto.PublicKey),
	}
	return NewJWTVerifier(JWTConfig{
		Issuer:           cfg.Issuer,
		Audience:         cfg.Audience,
		AllowedAlgs:      algs,
		ClockSkew:        cfg.ClockSkew,
		KeyLookupContext: cache.lookup,
	})
}

func (c *jwksCache) lookup(ctx context.Context, kid string) (crypto.PublicKey, error) {
	c.mu.Lock()
	now := time.Now()
	stale := c.fetchedAt.IsZero() || now.Sub(c.fetchedAt) >= c.ttl
	if !stale {
		if key, ok := selectJWK(c.keys, kid); ok {
			c.mu.Unlock()
			return key, nil
		}
	}
	flight := c.inFlight
	if flight == nil {
		// While fresh, throttle unknown-kid refreshes by lastAttempt.
		// While stale, allow healthy TTL-expired caches to refresh immediately
		// and throttle only retries after a recent failed fetch (lastFailure).
		if (!stale && !c.lastAttempt.IsZero() && now.Sub(c.lastAttempt) < c.refreshCooldown) ||
			(stale && !c.lastFailure.IsZero() && now.Sub(c.lastFailure) < c.refreshCooldown) {
			c.mu.Unlock()
			return nil, fmt.Errorf("%w: signing key unavailable during refresh cooldown", ErrInvalidToken)
		}
		flight = &jwksFlight{done: make(chan struct{})}
		c.inFlight = flight
		c.lastAttempt = now
		// Decouple shared upstream fetch from the initiating caller's cancel
		// signal so an aborted unauthenticated connection cannot poison waiters.
		go c.runRefresh(context.WithoutCancel(ctx), flight)
	}
	c.mu.Unlock()

	select {
	case <-flight.done:
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: JWKS lookup canceled", ErrInvalidToken)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	fresh := !c.fetchedAt.IsZero() && time.Since(c.fetchedAt) < c.ttl
	if fresh {
		if key, ok := selectJWK(c.keys, kid); ok {
			return key, nil
		}
	}
	if flight.err != nil {
		return nil, fmt.Errorf("%w: failed to fetch JWKS", ErrInvalidToken)
	}
	return nil, fmt.Errorf("%w: signing key not found in JWKS", ErrInvalidToken)
}

func (c *jwksCache) runRefresh(ctx context.Context, flight *jwksFlight) {
	parsed, fetchErr := c.fetchKeys(ctx)
	flight.err = fetchErr

	c.mu.Lock()
	now := time.Now()
	if fetchErr == nil && len(parsed) > 0 {
		c.keys = parsed
		c.fetchedAt = now
		c.lastFailure = time.Time{}
	} else {
		c.lastFailure = now
	}
	c.inFlight = nil
	close(flight.done)
	c.mu.Unlock()
}

func (c *jwksCache) fetchKeys(ctx context.Context) (map[string]crypto.PublicKey, error) {
	fetchCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	var doc jwksDocument
	if _, err := c.client.GetJSON(fetchCtx, c.url, nil, &doc); err != nil {
		return nil, err
	}
	parsed := make(map[string]crypto.PublicKey, len(doc.Keys))
	for _, entry := range doc.Keys {
		if !isUsableSigningJWK(entry, c.allowedAlgs) {
			continue
		}
		pub, err := parseJWKPublicKey(entry)
		if err != nil {
			continue
		}
		parsed[entry.Kid] = pub
	}
	if len(parsed) == 0 {
		return nil, fmt.Errorf("%w: JWKS contained no usable signing keys", ErrInvalidToken)
	}
	return parsed, nil
}

func isUsableSigningJWK(entry jwkEntry, allowedAlgs []string) bool {
	if entry.Use != "" && entry.Use != "sig" {
		return false
	}
	if len(entry.KeyOps) > 0 && !slices.Contains(entry.KeyOps, "verify") {
		return false
	}
	if entry.Alg != "" {
		if !slices.Contains(allowedAlgs, entry.Alg) {
			return false
		}
		if !algMatchesKty(entry.Alg, entry.Kty) {
			return false
		}
	}
	return true
}

func algMatchesKty(alg, kty string) bool {
	switch alg {
	case "RS256":
		return kty == "RSA"
	case "ES256":
		return kty == "EC"
	case "EdDSA":
		return kty == "OKP"
	default:
		return false
	}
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
	if err != nil {
		return nil, uai.UsageError("invalid RSA JWK modulus")
	}
	n := new(big.Int).SetBytes(nBytes)
	if bits := n.BitLen(); bits < minRSABits || bits > maxRSABits {
		return nil, uai.UsageError("RSA JWK modulus bit length out of allowed range")
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
	if err != nil {
		return nil, uai.UsageError("invalid RSA JWK exponent")
	}
	for len(eBytes) > 0 && eBytes[0] == 0 {
		eBytes = eBytes[1:]
	}
	if len(eBytes) == 0 || len(eBytes) > 4 {
		return nil, uai.UsageError("invalid RSA JWK exponent")
	}
	var e uint64
	for _, b := range eBytes {
		e = (e << 8) | uint64(b)
	}
	if e < 3 || e > math.MaxInt32 || e%2 == 0 {
		return nil, uai.UsageError("invalid RSA JWK exponent")
	}
	return &rsa.PublicKey{N: n, E: int(e)}, nil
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
