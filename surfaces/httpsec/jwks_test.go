package httpsec_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json/v2"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/fmind/uai/surfaces/httpsec"
)

func TestAuthHelpersAndProtectedResourceMetadata(t *testing.T) {
	t.Parallel()

	p := httpsec.Principal{ID: "alice", Scopes: []string{"read", "write"}}
	ctx := httpsec.WithPrincipal(t.Context(), p)
	got, ok := httpsec.PrincipalFromContext(ctx)
	if !ok || got.ID != "alice" {
		t.Fatalf("unexpected PrincipalFromContext: %+v ok=%v", got, ok)
	}
	if err := httpsec.RequireScopes(got, []string{"read"}); err != nil {
		t.Fatalf("expected required scope to pass: %v", err)
	}
	if err := httpsec.RequireScopes(got, []string{"admin"}); err == nil {
		t.Fatal("expected missing scope to fail closed")
	}
	if tok, ok := httpsec.ExtractBearerToken("Bearer abc.def"); !ok || tok != "abc.def" {
		t.Fatalf("unexpected ExtractBearerToken: %q ok=%v", tok, ok)
	}
	if _, ok := httpsec.ExtractBearerToken("Basic xyz"); ok {
		t.Fatal("expected Basic auth scheme to fail bearer extraction")
	}

	if _, err := httpsec.ProtectedResourceMetadataHandler("", "/mcp", []string{"https://idp.example.com"}, nil); err == nil {
		t.Fatal("expected empty publicURL to fail")
	}
	prm, err := httpsec.ProtectedResourceMetadataHandler("https://api.example.com", "/mcp", []string{"https://idp.example.com"}, []string{"read"})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	prm.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1/.well-known/oauth-protected-resource", http.NoBody))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"https://api.example.com/mcp"`) || !strings.Contains(rec.Body.String(), `"https://idp.example.com"`) {
		t.Fatalf("unexpected RFC 9728 response: code=%d body=%s", rec.Code, rec.Body.String())
	}
	postRec := httptest.NewRecorder()
	prm.ServeHTTP(postRec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://127.0.0.1/.well-known/oauth-protected-resource", http.NoBody))
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST RFC 9728 metadata, got %d", postRec.Code)
	}
}

func TestJWKSVerifierRSAECDSAEdDSAAndCacheCooldown(t *testing.T) {
	t.Parallel()

	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	var fetches atomic.Int32
	jwks := map[string]any{
		"keys": []map[string]any{
			{
				"kty": "RSA",
				"kid": "rsa-1",
				"use": "sig",
				"n":   base64.RawURLEncoding.EncodeToString(rsaPriv.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaPriv.E)).Bytes()),
			},
			{
				"kty": "EC",
				"kid": "ec-1",
				"use": "sig",
				"crv": "P-256",
				"x":   base64.RawURLEncoding.EncodeToString(ecPriv.X.Bytes()),
				"y":   base64.RawURLEncoding.EncodeToString(ecPriv.Y.Bytes()),
			},
			{
				"kty": "OKP",
				"kid": "ed-1",
				"use": "sig",
				"crv": "Ed25519",
				"x":   base64.RawURLEncoding.EncodeToString(edPub),
			},
		},
	}
	jwksRaw, err := json.Marshal(jwks)
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksRaw)
	}))
	defer srv.Close()

	verifier, err := httpsec.NewJWKSVerifier(httpsec.JWKSConfig{
		JWKSURL:           srv.URL,
		Issuer:            "https://idp.example.com",
		Audience:          "https://mcp.example.com/mcp",
		AllowLoopback:     true,
		AllowInsecureHTTP: true,
		CacheTTL:          time.Minute,
		RefreshCooldown:   time.Minute,
	})
	if err != nil {
		t.Fatalf("NewJWKSVerifier error = %v", err)
	}

	sign := func(method jwt.SigningMethod, kid string, key any) string {
		tok := jwt.NewWithClaims(method, jwt.MapClaims{
			"iss":   "https://idp.example.com",
			"aud":   "https://mcp.example.com/mcp",
			"sub":   "alice",
			"scope": "read",
			"exp":   time.Now().Add(5 * time.Minute).Unix(),
		})
		tok.Header["kid"] = kid
		s, sErr := tok.SignedString(key)
		if sErr != nil {
			t.Fatal(sErr)
		}
		return s
	}

	for _, rawTok := range []string{
		sign(jwt.SigningMethodRS256, "rsa-1", rsaPriv),
		sign(jwt.SigningMethodES256, "ec-1", ecPriv),
		sign(jwt.SigningMethodEdDSA, "ed-1", edPriv),
	} {
		p, vErr := httpsec.VerifyBearerToken(t.Context(), verifier, rawTok)
		if vErr != nil || p.ID == "" {
			t.Fatalf("expected valid JWKS token verification, got p=%+v err=%v", p, vErr)
		}
	}
	// Unknown kid during cooldown fails closed without triggering extra JWKS fetches.
	if _, err := httpsec.VerifyBearerToken(t.Context(), verifier, sign(jwt.SigningMethodEdDSA, "unknown-kid", edPriv)); err == nil {
		t.Fatal("expected unknown kid to fail")
	}
	if fetches.Load() != 1 {
		t.Fatalf("expected exactly 1 cached JWKS fetch, got %d", fetches.Load())
	}
}

func TestJWKSOutageFailClosedSingleflightAndWeakKeyRejection(t *testing.T) {
	t.Parallel()

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	weakRSA, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	paddedWeakN := append(make([]byte, 200), weakRSA.N.Bytes()...)

	var failUpstream atomic.Bool
	var fetches atomic.Int32
	jwksRaw, err := json.Marshal(map[string]any{
		"keys": []map[string]any{
			{
				"kty": "RSA",
				"kid": "weak-rsa",
				"use": "sig",
				"n":   base64.RawURLEncoding.EncodeToString(paddedWeakN),
				"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(weakRSA.E)).Bytes()),
			},
			{
				"kty":     "OKP",
				"kid":     "enc-only",
				"key_ops": []string{"encrypt"},
				"crv":     "Ed25519",
				"x":       base64.RawURLEncoding.EncodeToString(edPub),
			},
			{
				"kty":     "OKP",
				"kid":     "ed-ok",
				"use":     "sig",
				"alg":     "EdDSA",
				"key_ops": []string{"verify"},
				"crv":     "Ed25519",
				"x":       base64.RawURLEncoding.EncodeToString(edPub),
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		if failUpstream.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksRaw)
	}))
	defer srv.Close()

	verifier, err := httpsec.NewJWKSVerifier(httpsec.JWKSConfig{
		JWKSURL:           srv.URL,
		Issuer:            "https://idp.example.com",
		Audience:          "https://mcp.example.com/mcp",
		AllowLoopback:     true,
		AllowInsecureHTTP: true,
		CacheTTL:          200 * time.Millisecond,
		RefreshCooldown:   time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	sign := func(method jwt.SigningMethod, kid string, key any) string {
		tok := jwt.NewWithClaims(method, jwt.MapClaims{
			"iss": "https://idp.example.com",
			"aud": "https://mcp.example.com/mcp",
			"sub": "alice",
			"exp": time.Now().Add(5 * time.Minute).Unix(),
		})
		tok.Header["kid"] = kid
		s, sErr := tok.SignedString(key)
		if sErr != nil {
			t.Fatal(sErr)
		}
		return s
	}

	goodTok := sign(jwt.SigningMethodEdDSA, "ed-ok", edPriv)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, vErr := httpsec.VerifyBearerToken(t.Context(), verifier, goodTok); vErr != nil {
				t.Errorf("concurrent verify failed: %v", vErr)
			}
		})
	}
	wg.Wait()
	if fetches.Load() != 1 {
		t.Fatalf("expected singleflight to coalesce concurrent fetches into 1, got %d", fetches.Load())
	}

	if _, err := httpsec.VerifyBearerToken(t.Context(), verifier, sign(jwt.SigningMethodRS256, "weak-rsa", weakRSA)); err == nil {
		t.Fatal("expected weak padded RSA key to be rejected")
	}
	if _, err := httpsec.VerifyBearerToken(t.Context(), verifier, sign(jwt.SigningMethodEdDSA, "enc-only", edPriv)); err == nil {
		t.Fatal("expected non-verify key_ops JWK to be rejected")
	}

	// Healthy TTL-expired refresh succeeds even when CacheTTL < RefreshCooldown.
	beforeRefresh := fetches.Load()
	time.Sleep(230 * time.Millisecond)
	if _, err := httpsec.VerifyBearerToken(t.Context(), verifier, goodTok); err != nil {
		t.Fatalf("expected healthy TTL-expired JWKS refresh to succeed, got %v", err)
	}
	afterHealthy := fetches.Load()
	if afterHealthy != beforeRefresh+1 {
		t.Fatalf("expected %d fetches after healthy TTL expiry, got %d", beforeRefresh+1, afterHealthy)
	}

	// Expired cache during IdP outage attempts refresh, fails CLOSED, and throttles retries.
	failUpstream.Store(true)
	time.Sleep(230 * time.Millisecond)
	if _, err := httpsec.VerifyBearerToken(t.Context(), verifier, goodTok); err == nil {
		t.Fatal("expected expired JWKS cache during outage to fail closed")
	}
	afterOutage := fetches.Load()
	if afterOutage <= afterHealthy {
		t.Fatalf("expected expired cache to attempt upstream refresh during outage, got fetches=%d", afterOutage)
	}
	if _, err := httpsec.VerifyBearerToken(t.Context(), verifier, goodTok); err == nil {
		t.Fatal("expected second verification during failure cooldown to fail closed")
	}
	if fetches.Load() != afterOutage {
		t.Fatalf("expected failure cooldown to suppress extra upstream fetches, got %d want %d", fetches.Load(), afterOutage)
	}
}

func TestJWKSSingleflightCallerCancelDoesNotPoisonWaiters(t *testing.T) {
	t.Parallel()

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwksRaw, err := json.Marshal(map[string]any{
		"keys": []map[string]any{{
			"kty": "OKP",
			"kid": "ed-sf",
			"use": "sig",
			"alg": "EdDSA",
			"crv": "Ed25519",
			"x":   base64.RawURLEncoding.EncodeToString(edPub),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	started := make(chan struct{})
	release := make(chan struct{})
	var fetches atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if fetches.Add(1) == 1 {
			close(started)
			<-release
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksRaw)
	}))
	defer srv.Close()

	verifier, err := httpsec.NewJWKSVerifier(httpsec.JWKSConfig{
		JWKSURL:           srv.URL,
		Issuer:            "https://idp.example.com",
		Audience:          "https://mcp.example.com/mcp",
		AllowLoopback:     true,
		AllowInsecureHTTP: true,
		CacheTTL:          time.Minute,
		RefreshCooldown:   time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}

	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, jwt.MapClaims{
		"iss": "https://idp.example.com",
		"aud": "https://mcp.example.com/mcp",
		"sub": "alice",
		"exp": time.Now().Add(5 * time.Minute).Unix(),
	})
	tok.Header["kid"] = "ed-sf"
	signed, err := tok.SignedString(edPriv)
	if err != nil {
		t.Fatal(err)
	}

	ctx1, cancel1 := context.WithCancel(t.Context())
	defer cancel1()
	err1Ch := make(chan error, 1)
	go func() {
		_, vErr := httpsec.VerifyBearerToken(ctx1, verifier, signed)
		err1Ch <- vErr
	}()

	<-started

	err2Ch := make(chan error, 1)
	go func() {
		_, vErr := httpsec.VerifyBearerToken(t.Context(), verifier, signed)
		err2Ch <- vErr
	}()

	cancel1()
	if err1 := <-err1Ch; err1 == nil {
		t.Fatal("expected canceled caller to fail verification")
	}

	close(release)
	if err2 := <-err2Ch; err2 != nil {
		t.Fatalf("expected concurrent waiter to succeed after initiator canceled, got %v", err2)
	}
	if fetches.Load() != 1 {
		t.Fatalf("expected single coalesced upstream fetch, got %d", fetches.Load())
	}
}
