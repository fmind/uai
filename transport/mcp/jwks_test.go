package mcp_test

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
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/fmind/uai"
	uaimcp "github.com/fmind/uai/transport/mcp"
)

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

	verifier, err := uaimcp.NewJWKSVerifier(uaimcp.JWKSConfig{
		JWKSURL:                 srv.URL,
		Issuer:                  "https://idp.example.com",
		Audience:                "https://mcp.example.com/mcp",
		AllowLoopbackForTesting: true,
		AllowHTTPForTesting:     true,
		CacheTTL:                time.Minute,
		RefreshCooldown:         time.Minute,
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
		ti, vErr := verifier(t.Context(), rawTok, nil)
		if vErr != nil || ti == nil || ti.UserID == "" {
			t.Fatalf("expected valid JWKS token verification, got ti=%+v err=%v", ti, vErr)
		}
	}
	// Unknown kid during cooldown fails closed without triggering extra JWKS fetches.
	if _, err := verifier(t.Context(), sign(jwt.SigningMethodEdDSA, "unknown-kid", edPriv), nil); err == nil {
		t.Fatal("expected unknown kid to fail")
	}
	if fetches.Load() != 1 {
		t.Fatalf("expected exactly 1 cached JWKS fetch, got %d", fetches.Load())
	}

	// Verify AllowUnauthenticated permits non-loopback ONLY for read-only zero-secret apps.
	type in struct{}
	type out struct {
		OK bool `json:"ok"`
	}
	publicApp := uai.NewApp("open-data", "0.1.0", "Public read-only app")
	_ = uai.HandleRead(publicApp, uai.OpSpec[in, out]{ID: "items.list", Summary: "List"}, func(_ context.Context, _ in) (out, error) {
		return out{OK: true}, nil
	})
	pubSrv, err := uaimcp.NewServer(publicApp, uaimcp.ServerOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pubSrv.NewHTTPHandler(uaimcp.HTTPConfig{ListenAddr: "0.0.0.0:8080", AllowUnauthenticated: true}); err != nil {
		t.Fatalf("expected read-only zero-secret AllowUnauthenticated to succeed: %v", err)
	}
	mutSrv, err := uaimcp.NewServer(publicApp, uaimcp.ServerOptions{AllowMutations: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mutSrv.NewHTTPHandler(uaimcp.HTTPConfig{ListenAddr: "0.0.0.0:8080", AllowUnauthenticated: true}); err == nil {
		t.Fatal("expected AllowUnauthenticated to fail closed when AllowMutations is enabled")
	}
}
