package auth_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fmind/uai"
	"github.com/fmind/uai/auth"
	"github.com/fmind/uai/httpclient"
	"github.com/fmind/uai/logx"
)

func TestClientCredentialsCachesAndRedacts(t *testing.T) {
	t.Parallel()

	var tokenCalls atomic.Int32
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenCalls.Add(1)
		if err := r.ParseForm(); err != nil {
			t.Errorf("ParseForm: %v", err)
		}
		if r.FormValue("grant_type") != "client_credentials" || r.FormValue("client_id") != "cid" || r.FormValue("client_secret") != "csec" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"tok-secret-123","token_type":"Bearer","expires_in":3600}`))
	}))
	t.Cleanup(idp.Close)

	var seenAuth string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(api.Close)

	redactor := logx.NewRedactor()
	src, err := auth.NewClientCredentialsSource(auth.ClientCredentialsConfig{
		TokenURL:          idp.URL + "/oauth/token",
		ClientID:          "cid",
		ClientSecret:      "csec",
		Scopes:            []string{"read"},
		AllowLoopback:     true,
		AllowInsecureHTTP: true,
		Redactor:          redactor,
	})
	if err != nil {
		t.Fatalf("NewClientCredentialsSource: %v", err)
	}

	apiURL, _ := url.Parse(api.URL)
	bearerAuth, err := auth.BearerAuthenticator(src, []string{apiURL.Hostname()}, redactor)
	if err != nil {
		t.Fatalf("BearerAuthenticator: %v", err)
	}
	client, err := httpclient.New(httpclient.Config{
		AllowedHosts:      []string{apiURL.Hostname()},
		AllowLoopback:     true,
		AllowInsecureHTTP: true,
		Authenticator:     bearerAuth,
	})
	if err != nil {
		t.Fatalf("httpclient.New: %v", err)
	}

	var out map[string]any
	for range 2 {
		if _, err := client.GetJSON(t.Context(), api.URL+"/items", nil, &out); err != nil {
			t.Fatalf("GetJSON: %v", err)
		}
	}
	if seenAuth != "Bearer tok-secret-123" {
		t.Fatalf("expected Bearer token, got %q", seenAuth)
	}
	if tokenCalls.Load() != 1 {
		t.Fatalf("expected cached token (1 call), got %d", tokenCalls.Load())
	}
	if got := redactor.RedactString("leaked tok-secret-123"); strings.Contains(got, "tok-secret-123") {
		t.Fatalf("expected token registered in redactor, got %q", got)
	}
}

func TestPKCELoopbackAndSessionRefresh(t *testing.T) {
	t.Parallel()

	verifier, challenge, err := auth.MakePKCEPair()
	if err != nil || verifier == "" || challenge == "" {
		t.Fatalf("MakePKCEPair: %v", err)
	}
	state, err := auth.GenerateState()
	if err != nil || state == "" {
		t.Fatalf("GenerateState: %v", err)
	}
	cb, err := auth.StartLoopbackCallback(t.Context(), "127.0.0.1:0", "/callback", state)
	if err != nil {
		t.Fatalf("StartLoopbackCallback: %v", err)
	}
	t.Cleanup(func() { _ = cb.Close(t.Context()) })

	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		w.Header().Set("Content-Type", "application/json")
		switch r.FormValue("grant_type") {
		case "authorization_code":
			if r.FormValue("code_verifier") != verifier {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"tok-initial","refresh_token":"ref-1","expires_in":1}`))
		case "refresh_token":
			if r.FormValue("refresh_token") != "ref-1" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"tok-refreshed","expires_in":3600}`))
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(idp.Close)

	prov := auth.OAuth2Provider{
		Name:              "demo",
		AuthorizeURL:      idp.URL + "/authorize",
		TokenURL:          idp.URL + "/token",
		Scopes:            []string{"profile"},
		PKCE:              true,
		AllowLoopback:     true,
		AllowInsecureHTTP: true,
	}
	authURL, err := prov.BuildAuthorizeURL("cid", cb.RedirectURI, state, challenge)
	if err != nil || !strings.Contains(authURL, "code_challenge="+challenge) {
		t.Fatalf("BuildAuthorizeURL: url=%q err=%v", authURL, err)
	}

	// Simulate browser redirect back to loopback callback.
	cbClient := &http.Client{Timeout: 5 * time.Second}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, cb.RedirectURI+"?code=auth-code-99&state="+state, http.NoBody)
	resp, err := cbClient.Do(req)
	if err != nil {
		t.Fatalf("callback GET: %v", err)
	}
	_ = resp.Body.Close()

	code, err := cb.Wait(t.Context())
	if err != nil || code != "auth-code-99" {
		t.Fatalf("cb.Wait: code=%q err=%v", code, err)
	}
	tok, err := prov.ExchangeCode(t.Context(), "cid", "csec", code, cb.RedirectURI, verifier)
	if err != nil || tok.AccessToken != "tok-initial" || tok.RefreshToken != "ref-1" {
		t.Fatalf("ExchangeCode: tok=%+v err=%v", tok, err)
	}

	store := &auth.SessionStore{Dir: t.TempDir()}
	expiredRec := auth.SessionRecord{
		Kind:      auth.KindOAuth2,
		Provider:  "demo",
		Token:     auth.Token{AccessToken: tok.AccessToken, RefreshToken: tok.RefreshToken, ExpiresAt: time.Now().Add(-time.Minute)},
		ExpiresAt: time.Now().Add(-time.Minute),
	}
	if err := store.Save("default", expiredRec); err != nil {
		t.Fatalf("store.Save: %v", err)
	}

	var gotAuth string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(api.Close)
	apiURL, _ := url.Parse(api.URL)

	authn, err := auth.NewSessionAuthenticator(auth.SessionAuthenticatorConfig{
		Store:        store,
		AppName:      "demo",
		AllowedHosts: []string{apiURL.Hostname()},
		OAuth2:       &prov,
		ClientID:     "cid",
		ClientSecret: "csec",
	})
	if err != nil {
		t.Fatalf("NewSessionAuthenticator: %v", err)
	}
	client, err := httpclient.New(httpclient.Config{
		AllowedHosts:      []string{apiURL.Hostname()},
		AllowLoopback:     true,
		AllowInsecureHTTP: true,
		Authenticator:     authn,
	})
	if err != nil {
		t.Fatalf("httpclient.New: %v", err)
	}
	var res map[string]any
	if _, err := client.GetJSON(t.Context(), api.URL+"/me", nil, &res); err != nil {
		t.Fatalf("GetJSON after refresh: %v", err)
	}
	if gotAuth != "Bearer tok-refreshed" {
		t.Fatalf("expected refreshed token, got %q", gotAuth)
	}
}

func TestWebSessionStorePermissionsAndExpiry(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	redactor := logx.NewRedactor()
	store := &auth.SessionStore{Dir: dir, Redactor: redactor}
	cookies := auth.ParseCookieHeader("SESSION=secret-cookie-val; XSRF=xsrf-99")
	if len(cookies) != 2 {
		t.Fatalf("expected 2 cookies, got %d", len(cookies))
	}
	rec := auth.SessionRecord{
		Kind:         auth.KindWebSession,
		Provider:     "portal-demo",
		Cookies:      cookies,
		ExtraHeaders: map[string]string{"X-Csrf-Token": "xsrf-99"},
		ExpiresAt:    time.Now().Add(time.Hour),
	}
	if err := store.Save("default", rec); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(dir, "default.json"))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 session file, got %o err=%v", info.Mode().Perm(), err)
		}
	}

	st, err := store.Status("default")
	if err != nil || !st.Authenticated || st.CookieCount != 2 {
		t.Fatalf("Status: %+v err=%v", st, err)
	}
	if strings.Contains(redactor.RedactString("SESSION=secret-cookie-val"), "secret-cookie-val") {
		t.Fatal("expected cookie value to be redacted")
	}

	var gotCookie, gotCSRF string
	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCookie = r.Header.Get("Cookie")
		gotCSRF = r.Header.Get("X-Csrf-Token")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	t.Cleanup(portal.Close)
	pURL, _ := url.Parse(portal.URL)

	authn, err := auth.NewSessionAuthenticator(auth.SessionAuthenticatorConfig{
		Store:        store,
		AppName:      "portal",
		AllowedHosts: []string{pURL.Hostname()},
	})
	if err != nil {
		t.Fatalf("NewSessionAuthenticator: %v", err)
	}
	client, err := httpclient.New(httpclient.Config{
		AllowedHosts:      []string{pURL.Hostname()},
		AllowLoopback:     true,
		AllowInsecureHTTP: true,
		EnableCookieJar:   true,
		MaxRedirects:      6,
		Authenticator:     authn,
	})
	if err != nil {
		t.Fatalf("httpclient.New: %v", err)
	}
	var out map[string]any
	if _, err := client.GetJSON(t.Context(), portal.URL+"/api/declarations", nil, &out); err != nil {
		t.Fatalf("GetJSON: %v", err)
	}
	if !strings.Contains(gotCookie, "SESSION=secret-cookie-val") || gotCSRF != "xsrf-99" {
		t.Fatalf("unexpected portal headers: cookie=%q csrf=%q", gotCookie, gotCSRF)
	}

	// Expired web session must fail closed with CodeAuthRequired (exit 3).
	rec.ExpiresAt = time.Now().Add(-time.Minute)
	if err := store.Save("default", rec); err != nil {
		t.Fatalf("Save expired: %v", err)
	}
	_, err = client.GetJSON(t.Context(), portal.URL+"/api/declarations", nil, &out)
	uerr, ok := errors.AsType[*uai.Error](err)
	if !ok || uerr.Code != uai.CodeAuthRequired {
		t.Fatalf("expected auth_required on expired web session, got %v", err)
	}
	if !strings.Contains(uerr.Hint, "portal auth login") {
		t.Fatalf("expected actionable login hint, got %q", uerr.Hint)
	}
}

func TestAuthHardeningEdges(t *testing.T) {
	t.Parallel()

	// 1. BearerAuthenticator fails closed on empty/whitespace host allowlists.
	if _, err := auth.BearerAuthenticator(nil, []string{"api.example.com"}, nil); err == nil {
		t.Fatal("expected error for nil TokenSource")
	}
	src, err := auth.NewClientCredentialsSource(auth.ClientCredentialsConfig{
		TokenURL:     "https://idp.example.com/token",
		ClientID:     "cid",
		ClientSecret: "csec",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.BearerAuthenticator(src, []string{"  "}, nil); err == nil {
		t.Fatal("expected fail-closed error for empty allowedHosts")
	}

	// 2. BuildAuthorizeURL fails closed on http:// (without opt-in), userinfo, empty state, and missing PKCE challenge.
	strictProv := auth.OAuth2Provider{AuthorizeURL: "http://idp.example.com/auth", TokenURL: "https://idp.example.com/token", PKCE: true}
	if _, err := strictProv.BuildAuthorizeURL("cid", "http://127.0.0.1:9999/cb", "st", "ch"); err == nil {
		t.Fatal("expected http AuthorizeURL rejected without AllowInsecureHTTP")
	}
	strictProv.AuthorizeURL = "https://user:pass@idp.example.com/auth"
	if _, err := strictProv.BuildAuthorizeURL("cid", "http://127.0.0.1:9999/cb", "st", "ch"); err == nil {
		t.Fatal("expected userinfo in AuthorizeURL rejected")
	}
	strictProv.AuthorizeURL = "https://idp.example.com/auth"
	if _, err := strictProv.BuildAuthorizeURL("cid", "http://127.0.0.1:9999/cb", "", "ch"); err == nil {
		t.Fatal("expected empty state rejected")
	}
	if _, err := strictProv.BuildAuthorizeURL("cid", "http://127.0.0.1:9999/cb", "st", ""); err == nil {
		t.Fatal("expected empty PKCE challenge rejected when PKCE is true")
	}

	// 3. LoopbackCallback ignores bad Host and bad state without aborting active login.
	cb, err := auth.StartLoopbackCallback(t.Context(), "127.0.0.1:0", "/callback", "expected-state")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cb.Close(t.Context()) })
	httpClient := &http.Client{Timeout: 5 * time.Second}

	badHostReq, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, cb.RedirectURI+"?state=expected-state&code=bad", http.NoBody)
	badHostReq.Host = "evil.example.com"
	badHostResp, err := httpClient.Do(badHostReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = badHostResp.Body.Close()
	if badHostResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for DNS-rebinding Host, got %d", badHostResp.StatusCode)
	}

	badStateReq, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, cb.RedirectURI+"?error=spoofed&state=wrong", http.NoBody)
	badStateResp, err := httpClient.Do(badStateReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = badStateResp.Body.Close()
	if badStateResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for wrong state, got %d", badStateResp.StatusCode)
	}

	goodReq, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, cb.RedirectURI+"?state=expected-state&code=real-code", http.NoBody)
	goodResp, err := httpClient.Do(goodReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = goodResp.Body.Close()
	code, err := cb.Wait(t.Context())
	if err != nil || code != "real-code" {
		t.Fatalf("expected login to survive bad probes and deliver real-code, got code=%q err=%v", code, err)
	}

	// 4. Web session: short TTL (< 60s skew), Secure flag over HTTP, RFC 6265 path boundary, and sorted HeaderNames.
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	store := &auth.SessionStore{Dir: t.TempDir(), Now: func() time.Time { return now }}
	if err := store.Save("default", auth.SessionRecord{
		Kind:     auth.KindWebSession,
		Provider: "portal",
		Cookies: []auth.SessionCookie{
			{Name: "HTTP_OK", Value: "v1", Path: "/admin"},
			{Name: "HTTPS_ONLY", Value: "v2", Path: "/admin", Secure: true},
		},
		ExtraHeaders: map[string]string{"X-Zebra": "1", "X-Alpha": "2"},
		ExpiresAt:    now.Add(45 * time.Second),
	}); err != nil {
		t.Fatal(err)
	}
	st, err := store.Status("default")
	if err != nil || !st.Authenticated || len(st.HeaderNames) != 2 || st.HeaderNames[0] != "X-Alpha" || st.HeaderNames[1] != "X-Zebra" {
		t.Fatalf("expected deterministic sorted HeaderNames, got %+v err=%v", st, err)
	}

	authn, err := auth.NewSessionAuthenticator(auth.SessionAuthenticatorConfig{
		Store:        store,
		AllowedHosts: []string{"portal.example.com"},
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	// Short 45s TTL succeeds on /admin/items over http:// without leaking Secure cookie.
	req1, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://portal.example.com/admin/items", http.NoBody)
	if err := authn.Authenticate(t.Context(), req1); err != nil {
		t.Fatalf("expected 45s web session to pass (no 60s refresh skew), got %v", err)
	}
	if req1.Header.Get("Cookie") != "HTTP_OK=v1" {
		t.Fatalf("expected only non-Secure cookie over http://, got %q", req1.Header.Get("Cookie"))
	}
	// /admin-public must NOT match Path: "/admin".
	req2, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://portal.example.com/admin-public", http.NoBody)
	if err := authn.Authenticate(t.Context(), req2); err != nil {
		t.Fatalf("expected ExtraHeaders to authenticate /admin-public: %v", err)
	}
	if req2.Header.Get("Cookie") != "" {
		t.Fatalf("expected /admin cookie NOT sent to /admin-public, got %q", req2.Header.Get("Cookie"))
	}
	// All per-cookie ExpiresAt expired with no ExtraHeaders must fail closed with CodeAuthRequired.
	if err := store.Save("default", auth.SessionRecord{
		Kind:      auth.KindWebSession,
		Provider:  "portal",
		Cookies:   []auth.SessionCookie{{Name: "OLD", Value: "v1", ExpiresAt: now.Add(-time.Second)}},
		ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	req3, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://portal.example.com/admin", http.NoBody)
	if err := authn.Authenticate(t.Context(), req3); err == nil {
		t.Fatal("expected expired per-cookie session to fail closed")
	} else if uerr, ok := errors.AsType[*uai.Error](err); !ok || uerr.Code != uai.CodeAuthRequired {
		t.Fatalf("expected CodeAuthRequired, got %v", err)
	}
}

func TestSessionStoreIgnoresRelativeXDGStateHome(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", "relative/state/dir")
	store := &auth.SessionStore{AppName: "demo"}
	dir, err := store.ResolveDir()
	if err != nil {
		t.Fatalf("ResolveDir: %v", err)
	}
	if !filepath.IsAbs(dir) || strings.Contains(dir, "relative/state/dir") {
		t.Fatalf("expected relative XDG_STATE_HOME to be ignored, got %q", dir)
	}
}

type mapSecrets map[string]string

func (m mapSecrets) Get(_ context.Context, name string) (string, bool, error) {
	v, ok := m[name]
	return v, ok, nil
}

func (m mapSecrets) Require(_ context.Context, name string) (string, error) {
	if v, ok := m[name]; ok && v != "" {
		return v, nil
	}
	return "", uai.AuthError("missing "+name, "")
}

func TestOAuth2ConfigSecretsFallbackAndSessionRefreshSecretNames(t *testing.T) {
	t.Parallel()

	var lastClientID, lastClientSecret string
	tokSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		lastClientID = r.FormValue("client_id")
		lastClientSecret = r.FormValue("client_secret")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"fresh-tok","token_type":"Bearer","expires_in":3600}`))
	}))
	t.Cleanup(tokSrv.Close)

	sec := mapSecrets{"CID": "my-id", "CSEC": "my-secret"}
	cc, err := auth.NewClientCredentialsSource(auth.ClientCredentialsConfig{
		TokenURL:          tokSrv.URL + "/token",
		ClientIDSecret:    "CID",
		ClientSecretName:  "CSEC",
		Secrets:           sec,
		AllowLoopback:     true,
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := cc.Token(t.Context())
	if err != nil || tok.AccessToken != "fresh-tok" || lastClientID != "my-id" || lastClientSecret != "my-secret" {
		t.Fatalf("ClientCredentialsConfig.Secrets fallback failed: tok=%+v id=%q sec=%q err=%v", tok, lastClientID, lastClientSecret, err)
	}

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	store := &auth.SessionStore{Dir: t.TempDir(), Now: func() time.Time { return now }}
	if err := store.Save("default", auth.SessionRecord{
		Kind: auth.KindOAuth2,
		Token: auth.Token{
			AccessToken:  "old-tok",
			RefreshToken: "ref-1",
			ExpiresAt:    now.Add(-time.Minute),
		},
		ExpiresAt: now.Add(-time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	lastClientID, lastClientSecret = "", ""
	authn, err := auth.NewSessionAuthenticator(auth.SessionAuthenticatorConfig{
		Store:            store,
		AllowedHosts:     []string{"api.example.com"},
		ClientIDSecret:   "CID",
		ClientSecretName: "CSEC",
		Secrets:          sec,
		Now:              func() time.Time { return now },
		OAuth2: &auth.OAuth2Provider{
			TokenURL:          tokSrv.URL + "/token",
			AllowLoopback:     true,
			AllowInsecureHTTP: true,
			Now:               func() time.Time { return now },
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://api.example.com/v1/me", http.NoBody)
	// Even with a non-nil empty ctx SecretLookup, fallback resolves Config.Secrets.
	ctxWithEmpty := uai.WithSecrets(t.Context(), mapSecrets{})
	if err := authn.Authenticate(ctxWithEmpty, req); err != nil {
		t.Fatalf("session refresh with secret names failed: %v", err)
	}
	if req.Header.Get("Authorization") != "Bearer fresh-tok" || lastClientID != "my-id" || lastClientSecret != "my-secret" {
		t.Fatalf("unexpected refreshed auth header=%q id=%q sec=%q", req.Header.Get("Authorization"), lastClientID, lastClientSecret)
	}

	// PKCE public client refresh succeeds when optional ClientSecretName is unset.
	if err := store.Save("pkce", auth.SessionRecord{
		Kind:      auth.KindOAuth2,
		Token:     auth.Token{AccessToken: "old", RefreshToken: "ref-pkce", ExpiresAt: now.Add(-time.Minute)},
		ExpiresAt: now.Add(-time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	pkceAuth, err := auth.NewSessionAuthenticator(auth.SessionAuthenticatorConfig{
		Store:            store,
		Profile:          "pkce",
		AllowedHosts:     []string{"api.example.com"},
		ClientIDSecret:   "CID",
		ClientSecretName: "UNSET_OPTIONAL_SECRET",
		Secrets:          mapSecrets{"CID": "pkce-client"},
		Now:              func() time.Time { return now },
		OAuth2: &auth.OAuth2Provider{
			TokenURL:          tokSrv.URL + "/token",
			PKCE:              true,
			AllowLoopback:     true,
			AllowInsecureHTTP: true,
			Now:               func() time.Time { return now },
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	pkceReq, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://api.example.com/v1/me", http.NoBody)
	if err := pkceAuth.Authenticate(t.Context(), pkceReq); err != nil {
		t.Fatalf("expected PKCE refresh without optional ClientSecretName to succeed, got %v", err)
	}
}

func TestOAuth2TokenEnvelopeKeyAndCrossInstanceLockRefresh(t *testing.T) {
	t.Parallel()

	now := time.Date(2027, 1, 2, 15, 0, 0, 0, time.UTC)
	var refreshCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/missing-body":
			_, _ = w.Write([]byte(`{"status":503,"error":"invalid_grant"}`))
		case "/withings":
			if r.Form.Get("grant_type") == "refresh_token" {
				if r.Form.Get("refresh_token") != "rt-1" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				n := refreshCalls.Add(1)
				if n > 1 {
					// Single-use refresh token rejects any concurrent second exchange.
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				time.Sleep(40 * time.Millisecond)
				_, _ = w.Write([]byte(`{"status":0,"body":{"access_token":"at-2","refresh_token":"rt-2","expires_in":10800,"token_type":"Bearer"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"status":0,"body":{"access_token":"at-cc","expires_in":3600,"token_type":"Bearer"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	// 1. Nested envelope works on ClientCredentialsSource and fails closed when envelope key is absent.
	ccSrc, err := auth.NewClientCredentialsSource(auth.ClientCredentialsConfig{
		TokenURL:          srv.URL + "/withings",
		ClientID:          "cid",
		ClientSecret:      "csec",
		TokenEnvelopeKey:  "body",
		AllowLoopback:     true,
		AllowInsecureHTTP: true,
		Now:               func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	ccTok, err := ccSrc.Token(t.Context())
	if err != nil || ccTok.AccessToken != "at-cc" {
		t.Fatalf("envelope ClientCredentialsSource failed: tok=%+v err=%v", ccTok, err)
	}
	badProv := auth.OAuth2Provider{
		TokenURL:          srv.URL + "/missing-body",
		TokenEnvelopeKey:  "body",
		AllowLoopback:     true,
		AllowInsecureHTTP: true,
		Now:               func() time.Time { return now },
	}
	if _, err := badProv.Refresh(t.Context(), "cid", "csec", "rt-1"); err == nil {
		t.Fatal("expected missing envelope key to fail closed")
	}

	// 2. Two independent SessionAuthenticator instances sharing one directory
	// serialize single-use refresh token rotation via flock + double-checked load.
	storeDir := t.TempDir()
	store1 := &auth.SessionStore{Dir: storeDir, Now: func() time.Time { return now }}
	store2 := &auth.SessionStore{Dir: storeDir, Now: func() time.Time { return now }}
	if err := store1.Save("withings", auth.SessionRecord{
		Kind:      auth.KindOAuth2,
		Token:     auth.Token{AccessToken: "at-1", RefreshToken: "rt-1", ExpiresAt: now.Add(-time.Minute)},
		ExpiresAt: now.Add(-time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	makeAuth := func(st *auth.SessionStore) httpclient.Authenticator {
		a, err := auth.NewSessionAuthenticator(auth.SessionAuthenticatorConfig{
			Store:        st,
			Profile:      "withings",
			AllowedHosts: []string{"wbsapi.withings.net"},
			ClientID:     "cid",
			ClientSecret: "csec",
			Now:          func() time.Time { return now },
			OAuth2: &auth.OAuth2Provider{
				TokenURL:          srv.URL + "/withings",
				ExtraTokenParams:  map[string]string{"action": "requesttoken"},
				TokenEnvelopeKey:  "body",
				AllowLoopback:     true,
				AllowInsecureHTTP: true,
				Now:               func() time.Time { return now },
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	a1 := makeAuth(store1)
	a2 := makeAuth(store2)

	const workers = 6
	errs := make(chan error, workers)
	auths := make(chan string, workers)
	var wg sync.WaitGroup
	for i := range workers {
		idx := i
		wg.Go(func() {
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://wbsapi.withings.net/measure", http.NoBody)
			target := a1
			if idx%2 == 1 {
				target = a2
			}
			if err := target.Authenticate(t.Context(), req); err != nil {
				errs <- err
				return
			}
			auths <- req.Header.Get("Authorization")
		})
	}
	wg.Wait()
	close(errs)
	close(auths)

	for err := range errs {
		t.Fatalf("concurrent locked refresh failed: %v", err)
	}
	if got := refreshCalls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 upstream refresh under flock, got %d", got)
	}
	for hdr := range auths {
		if hdr != "Bearer at-2" {
			t.Fatalf("expected Bearer at-2 on every caller, got %q", hdr)
		}
	}
	saved, ok, err := store2.Load("withings")
	if err != nil || !ok || saved.Token.RefreshToken != "rt-2" {
		t.Fatalf("expected persisted rotated refresh token rt-2, got ok=%v rec=%+v err=%v", ok, saved, err)
	}
}

func TestUnauthorizedRefreshRetryAndLoopbackHost(t *testing.T) {
	t.Parallel()

	// 1. ClientCredentialsSource + BearerAuthenticator refresh once on HTTP 401.
	var ccTokenCalls atomic.Int32
	ccIDP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := ccTokenCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"access_token":"cc-tok-%d","token_type":"Bearer","expires_in":3600}`, n)
	}))
	t.Cleanup(ccIDP.Close)

	ccAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer cc-tok-2" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(ccAPI.Close)
	ccAPIURL, _ := url.Parse(ccAPI.URL)

	ccSrc, err := auth.NewClientCredentialsSource(auth.ClientCredentialsConfig{
		TokenURL:          ccIDP.URL,
		ClientID:          "cid",
		ClientSecret:      "csec",
		AllowLoopback:     true,
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	ccAuth, err := auth.BearerAuthenticator(ccSrc, []string{ccAPIURL.Hostname()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ccClient, err := httpclient.New(httpclient.Config{
		AllowedHosts:      []string{ccAPIURL.Hostname()},
		AllowLoopback:     true,
		AllowInsecureHTTP: true,
		Authenticator:     ccAuth,
	})
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if _, err := ccClient.GetJSON(t.Context(), ccAPI.URL+"/v1/check", nil, &out); err != nil {
		t.Fatalf("expected 401 refresh-and-retry to succeed: %v", err)
	}
	if ccTokenCalls.Load() != 2 {
		t.Fatalf("expected 2 token fetches (initial + 401 retry), got %d", ccTokenCalls.Load())
	}

	// 2. SessionAuthenticator refreshes once on early HTTP 401 and skips duplicate refresh if already rotated.
	var sessRefreshes atomic.Int32
	sessIDP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		sessRefreshes.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"fresh-at","refresh_token":"fresh-rt","expires_in":3600}`))
	}))
	t.Cleanup(sessIDP.Close)

	sessAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fresh-at" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	t.Cleanup(sessAPI.Close)
	sessAPIURL, _ := url.Parse(sessAPI.URL)

	now := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	store := &auth.SessionStore{Dir: t.TempDir(), Now: func() time.Time { return now }}
	if err := store.Save("p", auth.SessionRecord{
		Kind:     auth.KindOAuth2,
		Provider: "demo",
		Token: auth.Token{
			AccessToken:  "revoked-at",
			RefreshToken: "rt-1",
			ExpiresAt:    now.Add(time.Hour),
		},
		ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	sessAuth, err := auth.NewSessionAuthenticator(auth.SessionAuthenticatorConfig{
		Store:        store,
		Profile:      "p",
		AllowedHosts: []string{sessAPIURL.Hostname()},
		OAuth2: &auth.OAuth2Provider{
			TokenURL:          sessIDP.URL,
			AllowLoopback:     true,
			AllowInsecureHTTP: true,
		},
		ClientID: "cid",
		Now:      func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	sessClient, err := httpclient.New(httpclient.Config{
		AllowedHosts:      []string{sessAPIURL.Hostname()},
		AllowLoopback:     true,
		AllowInsecureHTTP: true,
		Authenticator:     sessAuth,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sessClient.GetJSON(t.Context(), sessAPI.URL+"/v1/data", nil, &out); err != nil {
		t.Fatalf("expected session 401 refresh-and-retry to succeed: %v", err)
	}
	if sessRefreshes.Load() != 1 {
		t.Fatalf("expected exactly 1 session refresh on 401, got %d", sessRefreshes.Load())
	}

	// 3. StartLoopbackCallback preserves "localhost" host in RedirectURI.
	cb, err := auth.StartLoopbackCallback(t.Context(), "localhost:0", "/", "st-1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cb.Close(t.Context()) })
	if !strings.HasPrefix(cb.RedirectURI, "http://localhost:") || !strings.HasSuffix(cb.RedirectURI, "/") {
		t.Fatalf("expected localhost preserved in RedirectURI, got %q", cb.RedirectURI)
	}

	// 4. ParseCallbackURL validates state, errors, and code cleanly.
	code, err := auth.ParseCallbackURL("http://localhost:4200/?code=abc123&state=st-1", "st-1")
	if err != nil || code != "abc123" {
		t.Fatalf("ParseCallbackURL failed: code=%q err=%v", code, err)
	}
	if _, err := auth.ParseCallbackURL("http://localhost:4200/?code=abc123&state=wrong", "st-1"); err == nil {
		t.Fatal("expected state mismatch error")
	}
	if _, err := auth.ParseCallbackURL("http://localhost:4200/?error=access_denied&state=st-1", "st-1"); err == nil {
		t.Fatal("expected oauth error rejected")
	}
}

func TestOAuth2FlexibleTokenWireDiskCacheAndRenewableStatus(t *testing.T) {
	t.Parallel()

	now := time.Date(2027, 1, 2, 18, 0, 0, 0, time.UTC)

	// 1. Netatmo-style array scope + expire_in fallback + string expires_in decode cleanly.
	var calls atomic.Int32
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/netatmo":
			_, _ = w.Write([]byte(`{"access_token":"net-at","refresh_token":"net-rt","scope":["read_station","read_thermostat"],"expire_in":10800}`))
		case "/str-exp":
			_, _ = fmt.Fprintf(w, `{"access_token":"cc-at-%d","scope":["openid"],"expires_in":"3600"}`, n)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(idp.Close)

	netProv := auth.OAuth2Provider{
		Name:              "netatmo",
		AuthorizeURL:      "https://api.netatmo.com/oauth2/authorize",
		TokenURL:          idp.URL + "/netatmo",
		Scopes:            []string{"read_station"},
		AllowLoopback:     true,
		AllowInsecureHTTP: true,
		Now:               func() time.Time { return now },
	}
	tok, err := netProv.ExchangeCode(t.Context(), "cid", "csec", "code-1", "http://127.0.0.1:8765/callback", "")
	if err != nil {
		t.Fatalf("Netatmo array-scope ExchangeCode failed: %v", err)
	}
	if tok.AccessToken != "net-at" || tok.RefreshToken != "net-rt" || tok.Scope != "read_station read_thermostat" || !tok.ExpiresAt.Equal(now.Add(10800*time.Second)) {
		t.Fatalf("unexpected decoded Netatmo token: %+v", tok)
	}

	// 2. SessionStore.Status reports HasRefreshToken and Renewable even when access token expired.
	sessDir := t.TempDir()
	store := &auth.SessionStore{Dir: sessDir, Now: func() time.Time { return now }}
	if err := store.Save("default", auth.SessionRecord{
		Kind:      auth.KindOAuth2,
		Provider:  "netatmo",
		Token:     auth.Token{AccessToken: "expired-at", RefreshToken: "net-rt", ExpiresAt: now.Add(-time.Minute)},
		ExpiresAt: now.Add(-time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	st, err := store.Status("default")
	if err != nil {
		t.Fatal(err)
	}
	if st.Authenticated || !st.Expired || !st.HasRefreshToken || !st.Renewable {
		t.Fatalf("expected expired+renewable status, got %+v", st)
	}

	// 3. ClientCredentialsSource shares disk cache across independent instances and clears on Invalidate.
	ccDir := t.TempDir()
	calls.Store(0)
	makeCC := func() *auth.ClientCredentialsSource {
		s, err := auth.NewClientCredentialsSource(auth.ClientCredentialsConfig{
			TokenURL:          idp.URL + "/str-exp",
			ClientID:          "cid",
			ClientSecret:      "csec",
			Store:             &auth.SessionStore{Dir: ccDir, AppName: "legifrance", Now: func() time.Time { return now }},
			AllowLoopback:     true,
			AllowInsecureHTTP: true,
			Now:               func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	cc1 := makeCC()
	cc2 := makeCC()
	t1, err := cc1.Token(t.Context())
	if err != nil || t1.AccessToken != "cc-at-1" {
		t.Fatalf("cc1.Token: tok=%+v err=%v", t1, err)
	}
	t2, err := cc2.Token(t.Context())
	if err != nil || t2.AccessToken != "cc-at-1" || calls.Load() != 1 {
		t.Fatalf("expected cc2 to reuse disk-cached token (1 call), got tok=%+v calls=%d err=%v", t2, calls.Load(), err)
	}
	cc2.Invalidate("cc-at-1")
	t3, err := cc2.Token(t.Context())
	if err != nil || t3.AccessToken != "cc-at-2" || calls.Load() != 2 {
		t.Fatalf("expected Invalidate to evict disk cache and mint cc-at-2, got tok=%+v calls=%d err=%v", t3, calls.Load(), err)
	}
}
