package auth_test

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
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fmind/uai/auth"
	"github.com/fmind/uai/logx"
)

type staticSecrets map[string]string

func (s staticSecrets) Get(_ context.Context, name string) (string, bool, error) {
	v, ok := s[name]
	return v, ok, nil
}

func (s staticSecrets) Require(_ context.Context, name string) (string, error) {
	v, ok := s[name]
	if !ok {
		return "", context.DeadlineExceeded
	}
	return v, nil
}

func TestJWTTokenSourceRS256AndES256(t *testing.T) {
	t.Parallel()

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaPEM := string(pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(rsaKey),
	}))

	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	red := logx.NewRedactor()
	rsSrc, err := auth.NewJWTTokenSource(auth.JWTConfig{
		Algorithm:        "RS256",
		KeyIDSecret:      "APP_ID",
		Issuer:           "enablebanking.com",
		Audience:         "api.enablebanking.com",
		PrivateKeySecret: "APP_KEY",
		Secrets:          staticSecrets{"APP_ID": "app-123", "APP_KEY": rsaPEM},
		TTL:              5 * time.Minute,
		Redactor:         red,
		Now:              func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	tok1, err := rsSrc.Token(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	tok2, err := rsSrc.Token(t.Context())
	if err != nil || tok1.AccessToken != tok2.AccessToken {
		t.Fatalf("expected cached JWT reuse: tok1=%q tok2=%q err=%v", tok1.AccessToken, tok2.AccessToken, err)
	}

	// Verify RS256 signature and header/payload claims.
	parts := strings.Split(tok1.AccessToken, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 JWT segments, got %d", len(parts))
	}
	hdrRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var hdr map[string]string
	if err := json.Unmarshal(hdrRaw, &hdr); err != nil || hdr["alg"] != "RS256" || hdr["kid"] != "app-123" || hdr["typ"] != "JWT" {
		t.Fatalf("unexpected RS256 header: %+v err=%v", hdr, err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&rsaKey.PublicKey, crypto.SHA256, digest[:], sig); err != nil {
		t.Fatalf("RS256 signature verification failed: %v", err)
	}
	if !strings.Contains(red.RedactString("Bearer "+tok1.AccessToken), "[REDACTED]") {
		t.Fatal("expected minted JWT registered with redactor")
	}

	// Invalidate forces a new JWT when time advances.
	now = now.Add(10 * time.Second)
	rsSrc.Invalidate(tok1.AccessToken)
	tok3, err := rsSrc.Token(t.Context())
	if err != nil || tok3.AccessToken == tok1.AccessToken {
		t.Fatalf("expected invalidated JWT to mint fresh token: err=%v", err)
	}

	// ES256 P-256 verification.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	ecPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER}))
	esSrc, err := auth.NewJWTTokenSource(auth.JWTConfig{
		Algorithm:     "ES256",
		KeyID:         "ec-1",
		Issuer:        "issuer.example",
		Audience:      "aud.example",
		PrivateKeyPEM: ecPEM,
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	ecTok, err := esSrc.Token(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ecParts := strings.Split(ecTok.AccessToken, ".")
	if len(ecParts) != 3 {
		t.Fatalf("expected 3 ES256 segments, got %d", len(ecParts))
	}
	ecSig, err := base64.RawURLEncoding.DecodeString(ecParts[2])
	if err != nil || len(ecSig) != 64 {
		t.Fatalf("expected 64-byte raw ES256 signature, len=%d err=%v", len(ecSig), err)
	}
	ecDigest := sha256.Sum256([]byte(ecParts[0] + "." + ecParts[1]))
	rInt := new(big.Int).SetBytes(ecSig[:32])
	sInt := new(big.Int).SetBytes(ecSig[32:])
	if !ecdsa.Verify(&ecKey.PublicKey, ecDigest[:], rInt, sInt) {
		t.Fatal("ES256 signature verification failed")
	}
}

func TestForceRefreshSessionAndBearer(t *testing.T) {
	t.Parallel()

	refreshes := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		refreshes++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"fresh-at","refresh_token":"fresh-rt","expires_in":3600}`))
	}))
	t.Cleanup(srv.Close)

	store := &auth.SessionStore{Dir: t.TempDir()}
	if err := store.Save("default", auth.SessionRecord{
		Kind:      auth.KindOAuth2,
		Provider:  "withings",
		Token:     auth.Token{AccessToken: "stale-at", RefreshToken: "old-rt", ExpiresAt: time.Now().Add(time.Hour)},
		ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	prov := auth.OAuth2Provider{
		Name:              "withings",
		AuthorizeURL:      "https://idp.example.com/auth",
		TokenURL:          srv.URL,
		AllowLoopback:     true,
		AllowInsecureHTTP: true,
	}
	authn, err := auth.NewSessionAuthenticator(auth.SessionAuthenticatorConfig{
		Store:        store,
		Profile:      "default",
		AllowedHosts: []string{"api.example.com"},
		OAuth2:       &prov,
		ClientID:     "cid",
		ClientSecret: "csec",
	})
	if err != nil {
		t.Fatal(err)
	}

	ok, err := auth.ForceRefresh(t.Context(), authn)
	if err != nil || !ok || refreshes != 1 {
		t.Fatalf("ForceRefresh session failed: ok=%v refreshes=%d err=%v", ok, refreshes, err)
	}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://api.example.com/data", http.NoBody)
	if err := authn.Authenticate(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	if req.Header.Get("Authorization") != "Bearer fresh-at" {
		t.Fatalf("expected refreshed token on next Authenticate, got %q", req.Header.Get("Authorization"))
	}

	// BearerAuthenticator with ClientCredentialsSource invalidates on ForceRefresh.
	ccSrc, err := auth.NewClientCredentialsSource(auth.ClientCredentialsConfig{
		TokenURL:          srv.URL,
		ClientID:          "cid",
		ClientSecret:      "csec",
		AllowLoopback:     true,
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	bearerAuth, err := auth.BearerAuthenticator(ccSrc, []string{"api.example.com"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ccSrc.Token(t.Context()); err != nil {
		t.Fatal(err)
	}
	if ok, err := auth.ForceRefresh(t.Context(), bearerAuth); err != nil || !ok {
		t.Fatalf("ForceRefresh bearer failed: ok=%v err=%v", ok, err)
	}
	if _, err := ccSrc.Token(t.Context()); err != nil {
		t.Fatal(err)
	}
	if refreshes != 3 {
		t.Fatalf("expected token re-fetched after ForceRefresh, got refreshes=%d", refreshes)
	}
}
