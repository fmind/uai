// Package auth provides SSRF-pinned outbound authentication primitives for UAI
// adapters: OAuth2 client_credentials, OAuth2 Authorization Code with PKCE
// S256 and refresh tokens, and os.Root-confined 0600 local session storage for
// both official OAuth2 APIs and single-user local web portal sessions.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fmind/uai"
	"github.com/fmind/uai/httpclient"
	"github.com/fmind/uai/logx"
)

// DefaultRefreshSkew refreshes cached tokens slightly before their expiry.
const DefaultRefreshSkew = 60 * time.Second

// Token holds an OAuth2 access token and optional refresh token metadata.
type Token struct {
	AccessToken  string    `json:"access_token"`
	TokenType    string    `json:"token_type,omitzero"`
	RefreshToken string    `json:"refresh_token,omitzero"`
	Scope        string    `json:"scope,omitzero"`
	ExpiresAt    time.Time `json:"expires_at,omitzero"`
}

// Valid reports whether t carries a non-empty access token that has not expired
// within skew of now.
func (t Token) Valid(now time.Time, skew time.Duration) bool {
	if strings.TrimSpace(t.AccessToken) == "" {
		return false
	}
	if t.ExpiresAt.IsZero() {
		return true
	}
	return now.Add(skew).Before(t.ExpiresAt)
}

// Scheme returns the normalized Authorization scheme (defaulting to "Bearer").
func (t Token) Scheme() string {
	tt := strings.TrimSpace(t.TokenType)
	if tt == "" || strings.EqualFold(tt, "bearer") {
		return "Bearer"
	}
	return tt
}

// TokenSource returns a valid outbound OAuth2 Token.
type TokenSource interface {
	Token(ctx context.Context) (Token, error)
}

// TokenInvalidator is optionally implemented by a TokenSource to evict a
// rejected access token after an upstream HTTP 401 response without racing a
// newer token already fetched concurrently.
type TokenInvalidator interface {
	Invalidate(failedAccessToken string)
}

// ForceRefresh invalidates or rotates cached credentials on an auth-package
// Authenticator (such as NewSessionAuthenticator or BearerAuthenticator) when
// an upstream API signals token expiry inside an HTTP 200 application envelope.
// It returns (true, nil) when a fresh credential is ready for retry.
func ForceRefresh(ctx context.Context, authn httpclient.Authenticator) (bool, error) {
	switch a := authn.(type) {
	case *sessionAuthenticator:
		return a.forceRefresh(ctx)
	case *bearerAuthenticator:
		inv, ok := a.src.(TokenInvalidator)
		if !ok {
			return false, nil
		}
		inv.Invalidate("")
		return true, nil
	default:
		return false, nil
	}
}

type bearerAuthenticator struct {
	src      TokenSource
	hostSet  map[string]struct{}
	redactor *logx.Redactor
}

func (b *bearerAuthenticator) Authenticate(ctx context.Context, req *http.Request) error {
	if req == nil || req.URL == nil {
		return nil
	}
	if _, ok := b.hostSet[strings.ToLower(req.URL.Hostname())]; !ok {
		return nil
	}
	if req.Header.Get("Authorization") != "" {
		return nil
	}
	tok, err := b.src.Token(ctx)
	if err != nil {
		return err
	}
	if b.redactor != nil && tok.AccessToken != "" {
		b.redactor.Add(tok.AccessToken)
	}
	req.Header.Set("Authorization", tok.Scheme()+" "+tok.AccessToken)
	uai.MarkAuthenticated(ctx)
	return nil
}

func (b *bearerAuthenticator) OnUnauthorized(_ context.Context, req *http.Request) (bool, error) {
	if req == nil || req.URL == nil {
		return false, nil
	}
	if _, ok := b.hostSet[strings.ToLower(req.URL.Hostname())]; !ok {
		return false, nil
	}
	inv, ok := b.src.(TokenInvalidator)
	if !ok {
		return false, nil
	}
	inv.Invalidate(extractAuthTokenValue(req.Header.Get("Authorization")))
	return true, nil
}

// BearerAuthenticator adapts a TokenSource into an httpclient.Authenticator
// (and httpclient.UnauthorizedHandler when src implements TokenInvalidator)
// that only injects Authorization headers on allowlisted hosts and registers
// token values with redactor when provided. It fails closed if src is nil or
// allowedHosts has no valid entries.
func BearerAuthenticator(src TokenSource, allowedHosts []string, redactor *logx.Redactor) (httpclient.Authenticator, error) {
	if src == nil {
		return nil, uai.UsageError("BearerAuthenticator requires a non-nil TokenSource")
	}
	hostSet := normalizeHostSet(allowedHosts)
	if len(hostSet) == 0 {
		return nil, uai.UsageError("BearerAuthenticator requires at least one allowed host")
	}
	return &bearerAuthenticator{
		src:      src,
		hostSet:  hostSet,
		redactor: redactor,
	}, nil
}

// ClientCredentialsConfig configures an SSRF-pinned OAuth2 client_credentials
// token source with optional cross-process 0600 disk caching via Store.
type ClientCredentialsConfig struct {
	TokenURL          string
	ClientID          string
	ClientSecret      string
	ClientIDSecret    string
	ClientSecretName  string
	Secrets           uai.SecretLookup
	Scopes            []string
	ScopeSeparator    string
	UseBasicAuth      bool
	ExtraParams       map[string]string
	TokenEnvelopeKey  string
	Store             *SessionStore
	Profile           string
	Provider          string
	RefreshSkew       time.Duration
	AllowLoopback     bool
	AllowInsecureHTTP bool
	AllowedHTTPSPorts []int
	Redactor          *logx.Redactor
	Now               func() time.Time
}

// ClientCredentialsSource is a cached, thread-safe, SSRF-pinned OAuth2
// client_credentials TokenSource.
type ClientCredentialsSource struct {
	cfg    ClientCredentialsConfig
	client *httpclient.Client
	mu     sync.Mutex
	cached Token
}

// NewClientCredentialsSource builds a cached, thread-safe, SSRF-pinned OAuth2
// client_credentials TokenSource.
func NewClientCredentialsSource(cfg ClientCredentialsConfig) (*ClientCredentialsSource, error) {
	u, err := url.Parse(strings.TrimSpace(cfg.TokenURL))
	if err != nil || u.Hostname() == "" {
		return nil, uai.UsageError("invalid OAuth2 TokenURL")
	}
	if cfg.RefreshSkew <= 0 {
		cfg.RefreshSkew = DefaultRefreshSkew
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Store != nil {
		if strings.TrimSpace(cfg.Profile) == "" {
			cfg.Profile = "default"
		}
		if strings.TrimSpace(cfg.Provider) == "" {
			cfg.Provider = strings.TrimSpace(cfg.Store.AppName)
		}
	}
	client, err := httpclient.New(httpclient.Config{
		AllowedHosts:      []string{u.Hostname()},
		AllowedHTTPSPorts: cfg.AllowedHTTPSPorts,
		AllowLoopback:     cfg.AllowLoopback,
		AllowInsecureHTTP: cfg.AllowInsecureHTTP,
		MaxRetries:        1,
	})
	if err != nil {
		return nil, err
	}
	return &ClientCredentialsSource{cfg: cfg, client: client}, nil
}

// Invalidate clears the cached token (and optional disk cache) if it matches
// failedAccessToken (or if failedAccessToken is empty), avoiding evicting a
// newer token refreshed by a concurrent caller.
func (s *ClientCredentialsSource) Invalidate(failedAccessToken string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cached.AccessToken != "" && (failedAccessToken == "" || s.cached.AccessToken == failedAccessToken) {
		s.cached = Token{}
	}
	if s.cfg.Store != nil {
		_ = s.cfg.Store.WithLock(s.cfg.Profile, func() error {
			rec, ok, err := s.cfg.Store.Load(s.cfg.Profile)
			if err != nil {
				return err
			}
			if !ok {
				return nil
			}
			if failedAccessToken == "" || rec.Token.AccessToken == failedAccessToken {
				return s.cfg.Store.deleteUnlocked(s.cfg.Profile)
			}
			return nil
		})
	}
}

// Token returns a valid cached (in-memory or optional 0600 disk Store) or
// freshly fetched OAuth2 access token.
func (s *ClientCredentialsSource) Token(ctx context.Context) (Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.cfg.Now()
	if s.cached.Valid(now, s.cfg.RefreshSkew) {
		return s.cached, nil
	}
	if s.cfg.Store != nil {
		if rec, ok, err := s.cfg.Store.Load(s.cfg.Profile); err == nil && ok && rec.Kind == KindOAuth2 && rec.Token.Valid(now, s.cfg.RefreshSkew) {
			s.redactToken(rec.Token)
			s.cached = rec.Token
			return rec.Token, nil
		}
		var out Token
		err := s.cfg.Store.WithLock(s.cfg.Profile, func() error {
			nowLocked := s.cfg.Now()
			if rec, ok, lErr := s.cfg.Store.Load(s.cfg.Profile); lErr == nil && ok && rec.Kind == KindOAuth2 && rec.Token.Valid(nowLocked, s.cfg.RefreshSkew) {
				s.redactToken(rec.Token)
				out = rec.Token
				return nil
			}
			tok, fErr := s.fetchToken(ctx, nowLocked)
			if fErr != nil {
				return fErr
			}
			rec := SessionRecord{
				Kind:      KindOAuth2,
				Provider:  s.cfg.Provider,
				Token:     tok,
				UpdatedAt: nowLocked.UTC(),
				ExpiresAt: tok.ExpiresAt,
			}
			if sErr := s.cfg.Store.saveUnlocked(s.cfg.Profile, rec); sErr != nil {
				return sErr
			}
			out = tok
			return nil
		})
		if err != nil {
			return Token{}, err
		}
		s.cached = out
		return out, nil
	}
	tok, err := s.fetchToken(ctx, now)
	if err != nil {
		return Token{}, err
	}
	s.cached = tok
	return tok, nil
}

func (s *ClientCredentialsSource) fetchToken(ctx context.Context, now time.Time) (Token, error) {
	clientID, clientSecret, err := s.resolveClientCreds(ctx)
	if err != nil {
		return Token{}, err
	}
	form := url.Values{"grant_type": {"client_credentials"}}
	if len(s.cfg.Scopes) > 0 {
		sep := s.cfg.ScopeSeparator
		if sep == "" {
			sep = " "
		}
		form.Set("scope", strings.Join(s.cfg.Scopes, sep))
	}
	for k, v := range s.cfg.ExtraParams {
		form.Set(k, v)
	}
	headers := map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
		"Accept":       "application/json",
	}
	if s.cfg.UseBasicAuth {
		creds := base64.StdEncoding.EncodeToString([]byte(clientID + ":" + clientSecret))
		headers["Authorization"] = "Basic " + creds
	} else {
		form.Set("client_id", clientID)
		if clientSecret != "" {
			form.Set("client_secret", clientSecret)
		}
	}
	tok, err := postTokenForm(ctx, s.client, s.cfg.TokenURL, form, headers, s.cfg.TokenEnvelopeKey, now)
	if err != nil {
		return Token{}, err
	}
	s.redactToken(tok)
	return tok, nil
}

func (s *ClientCredentialsSource) redactToken(tok Token) {
	if s.cfg.Redactor == nil {
		return
	}
	if tok.AccessToken != "" {
		s.cfg.Redactor.Add(tok.AccessToken)
	}
	if tok.RefreshToken != "" {
		s.cfg.Redactor.Add(tok.RefreshToken)
	}
}

func (s *ClientCredentialsSource) resolveClientCreds(ctx context.Context) (id, secret string, err error) {
	id = strings.TrimSpace(s.cfg.ClientID)
	secret = strings.TrimSpace(s.cfg.ClientSecret)
	if id == "" && s.cfg.ClientIDSecret != "" {
		id, _, err = uai.ResolveSecret(ctx, s.cfg.Secrets, s.cfg.ClientIDSecret, true)
		if err != nil {
			return "", "", err
		}
	}
	if secret == "" && s.cfg.ClientSecretName != "" {
		secret, _, err = uai.ResolveSecret(ctx, s.cfg.Secrets, s.cfg.ClientSecretName, true)
		if err != nil {
			return "", "", err
		}
	}
	if s.cfg.Redactor != nil && secret != "" {
		s.cfg.Redactor.Add(secret)
	}
	if id == "" {
		return "", "", uai.AuthError("OAuth2 client_id is not configured", "configure client credentials before calling this API")
	}
	return id, secret, nil
}

// OAuth2Provider declaratively describes an OAuth2 Authorization Code provider
// (with optional PKCE S256 and refresh tokens).
type OAuth2Provider struct {
	Name              string
	AuthorizeURL      string
	TokenURL          string
	Scopes            []string
	ScopeSeparator    string
	PKCE              bool
	UseBasicAuth      bool
	ExtraAuthParams   map[string]string
	ExtraTokenParams  map[string]string
	TokenEnvelopeKey  string
	AllowLoopback     bool
	AllowInsecureHTTP bool
	AllowedHTTPSPorts []int
	Now               func() time.Time
}

func (p OAuth2Provider) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// MakePKCEPair generates a cryptographically random S256 PKCE verifier and challenge.
func MakePKCEPair() (verifier, challenge string, err error) {
	raw := make([]byte, 48)
	if _, err := rand.Read(raw); err != nil {
		return "", "", uai.RuntimeError("generate PKCE entropy", err)
	}
	verifier = base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge, nil
}

// GenerateState returns a random URL-safe OAuth2 CSRF state token.
func GenerateState() (string, error) {
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return "", uai.RuntimeError("generate OAuth state", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// BuildAuthorizeURL constructs the OAuth2 authorization URL with state and optional PKCE.
func (p OAuth2Provider) BuildAuthorizeURL(clientID, redirectURI, state, codeChallenge string) (string, error) {
	if strings.TrimSpace(p.AuthorizeURL) == "" || strings.TrimSpace(clientID) == "" || strings.TrimSpace(redirectURI) == "" {
		return "", uai.UsageError("AuthorizeURL, clientID, and redirectURI are required")
	}
	if strings.TrimSpace(state) == "" {
		return "", uai.UsageError("OAuth2 state must not be empty")
	}
	if p.PKCE && strings.TrimSpace(codeChallenge) == "" {
		return "", uai.UsageError("PKCE requires a non-empty codeChallenge")
	}
	u, err := url.Parse(strings.TrimSpace(p.AuthorizeURL))
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return "", uai.UsageError("invalid OAuth2 AuthorizeURL")
	}
	if u.User != nil {
		return "", uai.UsageError("OAuth2 AuthorizeURL must not contain userinfo")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && (scheme != "http" || !p.AllowInsecureHTTP) {
		return "", uai.UsageError("OAuth2 AuthorizeURL must use https")
	}
	sep := p.ScopeSeparator
	if sep == "" {
		sep = " "
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", clientID)
	q.Set("redirect_uri", redirectURI)
	if len(p.Scopes) > 0 {
		q.Set("scope", strings.Join(p.Scopes, sep))
	}
	q.Set("state", state)
	for k, v := range p.ExtraAuthParams {
		q.Set(k, v)
	}
	if p.PKCE {
		q.Set("code_challenge", codeChallenge)
		q.Set("code_challenge_method", "S256")
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// ExchangeCode exchanges an authorization code for a Token over an SSRF-pinned client.
func (p OAuth2Provider) ExchangeCode(ctx context.Context, clientID, clientSecret, code, redirectURI, codeVerifier string) (Token, error) {
	if strings.TrimSpace(code) == "" {
		return Token{}, uai.UsageError("authorization code must not be empty")
	}
	if p.PKCE && strings.TrimSpace(codeVerifier) == "" {
		return Token{}, uai.UsageError("PKCE requires a non-empty codeVerifier")
	}
	client, err := p.tokenHTTPClient()
	if err != nil {
		return Token{}, err
	}
	form := url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {code},
		"redirect_uri": {redirectURI},
	}
	if p.PKCE {
		form.Set("code_verifier", codeVerifier)
	}
	for k, v := range p.ExtraTokenParams {
		form.Set(k, v)
	}
	headers := map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
		"Accept":       "application/json",
	}
	if p.UseBasicAuth && clientSecret != "" {
		creds := base64.StdEncoding.EncodeToString([]byte(clientID + ":" + clientSecret))
		headers["Authorization"] = "Basic " + creds
	} else {
		form.Set("client_id", clientID)
		if clientSecret != "" {
			form.Set("client_secret", clientSecret)
		}
	}
	return postTokenForm(ctx, client, p.TokenURL, form, headers, p.TokenEnvelopeKey, p.now())
}

// Refresh exchanges a refresh token for a fresh Token over an SSRF-pinned client.
func (p OAuth2Provider) Refresh(ctx context.Context, clientID, clientSecret, refreshToken string) (Token, error) {
	if strings.TrimSpace(refreshToken) == "" {
		return Token{}, uai.AuthError("refresh token is missing", "run auth login to re-authenticate")
	}
	client, err := p.tokenHTTPClient()
	if err != nil {
		return Token{}, err
	}
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
	}
	for k, v := range p.ExtraTokenParams {
		form.Set(k, v)
	}
	headers := map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
		"Accept":       "application/json",
	}
	if p.UseBasicAuth && clientSecret != "" {
		creds := base64.StdEncoding.EncodeToString([]byte(clientID + ":" + clientSecret))
		headers["Authorization"] = "Basic " + creds
	} else {
		form.Set("client_id", clientID)
		if clientSecret != "" {
			form.Set("client_secret", clientSecret)
		}
	}
	tok, err := postTokenForm(ctx, client, p.TokenURL, form, headers, p.TokenEnvelopeKey, p.now())
	if err != nil {
		return Token{}, err
	}
	if tok.RefreshToken == "" {
		tok.RefreshToken = refreshToken
	}
	return tok, nil
}

func (p OAuth2Provider) tokenHTTPClient() (*httpclient.Client, error) {
	u, err := url.Parse(strings.TrimSpace(p.TokenURL))
	if err != nil || u.Hostname() == "" {
		return nil, uai.UsageError("invalid OAuth2 TokenURL")
	}
	return httpclient.New(httpclient.Config{
		AllowedHosts:      []string{u.Hostname()},
		AllowedHTTPSPorts: p.AllowedHTTPSPorts,
		AllowLoopback:     p.AllowLoopback,
		AllowInsecureHTTP: p.AllowInsecureHTTP,
		MaxRetries:        1,
	})
}

// LoopbackCallback listens strictly on 127.0.0.1 to capture a single OAuth2
// authorization_code callback with constant-time CSRF state validation.
type LoopbackCallback struct {
	RedirectURI string
	srv         *http.Server
	resCh       chan callbackResult
}

type callbackResult struct {
	code string
	err  error
}

// StartLoopbackCallback starts a local loopback OAuth2 callback listener on
// listenAddr (defaults to "127.0.0.1:0") and callbackPath (defaults to "/callback").
func StartLoopbackCallback(ctx context.Context, listenAddr, callbackPath, expectedState string) (*LoopbackCallback, error) {
	if strings.TrimSpace(listenAddr) == "" {
		listenAddr = "127.0.0.1:0"
	}
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil || (host != "127.0.0.1" && host != "::1" && host != "localhost") {
		return nil, uai.UsageError("loopback OAuth2 callback must bind strictly to 127.0.0.1 or localhost")
	}
	if strings.TrimSpace(callbackPath) == "" {
		callbackPath = "/callback"
	}
	if !strings.HasPrefix(callbackPath, "/") {
		callbackPath = "/" + callbackPath
	}
	if strings.TrimSpace(expectedState) == "" {
		return nil, uai.UsageError("OAuth2 callback expectedState must not be empty")
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", listenAddr)
	if err != nil {
		return nil, uai.IOError("bind loopback OAuth2 callback listener", err)
	}
	resCh := make(chan callbackResult, 1)
	var once sync.Once
	deliver := func(res callbackResult) {
		once.Do(func() {
			resCh <- res
		})
	}
	_, boundPort, _ := net.SplitHostPort(ln.Addr().String())
	allowedCallbackHosts := map[string]struct{}{
		net.JoinHostPort("127.0.0.1", boundPort): {},
		net.JoinHostPort("localhost", boundPort): {},
		net.JoinHostPort("::1", boundPort):       {},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+callbackPath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		if _, ok := allowedCallbackHosts[strings.ToLower(strings.TrimSpace(r.Host))]; !ok {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("Invalid Host header.\n"))
			return
		}
		q := r.URL.Query()
		gotState := q.Get("state")
		if subtle.ConstantTimeCompare([]byte(gotState), []byte(expectedState)) != 1 {
			// Ignore stray or cross-site probes without aborting an active login.
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("Invalid OAuth2 state.\n"))
			return
		}
		if oauthErr := strings.TrimSpace(q.Get("error")); oauthErr != "" {
			if !isSafeOAuthErrorToken(oauthErr) {
				oauthErr = "provider_error"
			}
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("Authentication failed. You may close this window.\n"))
			deliver(callbackResult{err: uai.AuthError("OAuth2 authorization rejected ("+oauthErr+")", "retry auth login")})
			return
		}
		code := strings.TrimSpace(q.Get("code"))
		if code == "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("Missing authorization code.\n"))
			deliver(callbackResult{err: uai.AuthError("OAuth2 callback missing code", "retry auth login")})
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("Authentication complete. You may close this window.\n"))
		deliver(callbackResult{code: code})
	})
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}
	go func() {
		if sErr := srv.Serve(ln); sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
			deliver(callbackResult{err: uai.IOError("loopback callback server failed", sErr)})
		}
	}()
	return &LoopbackCallback{
		RedirectURI: fmt.Sprintf("http://%s%s", net.JoinHostPort(host, boundPort), callbackPath),
		srv:         srv,
		resCh:       resCh,
	}, nil
}

// ParseCallbackURL extracts and validates an OAuth2 authorization code from a
// manually pasted redirect callback URL using constant-time CSRF state checks.
func ParseCallbackURL(rawURL, expectedState string) (string, error) {
	if strings.TrimSpace(expectedState) == "" {
		return "", uai.UsageError("OAuth2 callback expectedState must not be empty")
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return "", uai.UsageError("invalid OAuth2 callback URL")
	}
	q := u.Query()
	gotState := q.Get("state")
	if subtle.ConstantTimeCompare([]byte(gotState), []byte(expectedState)) != 1 {
		return "", uai.AuthError("OAuth2 callback state mismatch", "restart auth login and paste the exact callback URL")
	}
	if oauthErr := strings.TrimSpace(q.Get("error")); oauthErr != "" {
		if !isSafeOAuthErrorToken(oauthErr) {
			oauthErr = "provider_error"
		}
		return "", uai.AuthError("OAuth2 authorization rejected ("+oauthErr+")", "retry auth login")
	}
	code := strings.TrimSpace(q.Get("code"))
	if code == "" {
		return "", uai.AuthError("OAuth2 callback missing code", "retry auth login")
	}
	return code, nil
}

func extractAuthTokenValue(header string) string {
	trimmed := strings.TrimSpace(header)
	if trimmed == "" {
		return ""
	}
	_, val, ok := strings.Cut(trimmed, " ")
	if !ok {
		return ""
	}
	return strings.TrimSpace(val)
}

// Wait blocks until an OAuth2 callback arrives or ctx is canceled.
func (cb *LoopbackCallback) Wait(ctx context.Context) (string, error) {
	select {
	case res := <-cb.resCh:
		return res.code, res.err
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return "", uai.TimeoutError("timed out waiting for OAuth2 callback", ctx.Err())
		}
		return "", uai.RuntimeError("OAuth2 login canceled", ctx.Err())
	}
}

// Close shuts down the loopback callback listener cleanly.
func (cb *LoopbackCallback) Close(ctx context.Context) error {
	if cb == nil || cb.srv == nil {
		return nil
	}
	shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	return cb.srv.Shutdown(shutCtx)
}

type tokenWire struct {
	AccessToken  string         `json:"access_token"`
	TokenType    string         `json:"token_type"`
	RefreshToken string         `json:"refresh_token"`
	Scope        jsontext.Value `json:"scope"`
	ExpiresIn    jsontext.Value `json:"expires_in"`
	ExpireIn     jsontext.Value `json:"expire_in"`
}

func decodeTokenScope(raw jsontext.Value) (string, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return "", nil
	}
	if trimmed[0] == '[' {
		var list []string
		if err := json.Unmarshal(raw, &list); err != nil {
			return "", err
		}
		parts := make([]string, 0, len(list))
		for _, item := range list {
			if clean := strings.TrimSpace(item); clean != "" {
				parts = append(parts, clean)
			}
		}
		return strings.Join(parts, " "), nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", err
	}
	return strings.TrimSpace(s), nil
}

func decodeTokenExpiresIn(primary, fallback jsontext.Value) (float64, error) {
	raw := primary
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		raw = fallback
		trimmed = strings.TrimSpace(string(raw))
	}
	if trimmed == "" || trimmed == "null" {
		return 0, nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return 0, err
		}
		s = strings.TrimSpace(s)
		if s == "" {
			return 0, nil
		}
		return strconv.ParseFloat(s, 64)
	}
	var n float64
	if err := json.Unmarshal(raw, &n); err != nil {
		return 0, err
	}
	return n, nil
}

func postTokenForm(ctx context.Context, client *httpclient.Client, tokenURL string, form url.Values, headers map[string]string, envelopeKey string, now time.Time) (Token, error) {
	encoded := form.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(encoded))
	if err != nil {
		return Token{}, uai.UsageError("construct OAuth2 token request")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(ctx, req)
	if err != nil {
		return Token{}, err
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusBadRequest {
		return Token{}, uai.AuthError(fmt.Sprintf("OAuth2 token endpoint rejected credentials (HTTP %d)", resp.StatusCode), "verify OAuth2 credentials or re-authenticate")
	}
	if resp.StatusCode >= 400 {
		return Token{}, uai.UpstreamError(fmt.Sprintf("OAuth2 token endpoint returned HTTP %d", resp.StatusCode), nil)
	}
	payload := resp.Body
	if key := strings.TrimSpace(envelopeKey); key != "" {
		var outer map[string]jsontext.Value
		if err := json.Unmarshal(payload, &outer); err != nil {
			return Token{}, uai.UpstreamError("decode OAuth2 token envelope", err)
		}
		inner, ok := outer[key]
		if !ok || len(inner) == 0 || string(inner) == "null" {
			return Token{}, uai.UpstreamError("OAuth2 token response missing envelope key "+key, nil)
		}
		payload = inner
	}
	var wire tokenWire
	if err := json.Unmarshal(payload, &wire); err != nil {
		return Token{}, uai.UpstreamError("decode OAuth2 token response", err)
	}
	scope, err := decodeTokenScope(wire.Scope)
	if err != nil {
		return Token{}, uai.UpstreamError("decode OAuth2 token scope", err)
	}
	expiresIn, err := decodeTokenExpiresIn(wire.ExpiresIn, wire.ExpireIn)
	if err != nil {
		return Token{}, uai.UpstreamError("decode OAuth2 token expiry", err)
	}
	if strings.TrimSpace(wire.AccessToken) == "" {
		return Token{}, uai.UpstreamError("OAuth2 token response missing access_token", nil)
	}
	var exp time.Time
	if expiresIn > 0 && !math.IsNaN(expiresIn) && !math.IsInf(expiresIn, 0) {
		exp = now.Add(time.Duration(int64(expiresIn)) * time.Second).UTC()
	}
	return Token{
		AccessToken:  strings.TrimSpace(wire.AccessToken),
		TokenType:    strings.TrimSpace(wire.TokenType),
		RefreshToken: strings.TrimSpace(wire.RefreshToken),
		Scope:        scope,
		ExpiresAt:    exp,
	}, nil
}

func normalizeHostSet(hosts []string) map[string]struct{} {
	if len(hosts) == 0 {
		return nil
	}
	out := make(map[string]struct{}, len(hosts))
	for _, h := range hosts {
		clean := strings.ToLower(strings.TrimSpace(h))
		if clean != "" {
			out[clean] = struct{}{}
		}
	}
	return out
}

func hostAllowed(host string, allow map[string]struct{}, suffixes []string) bool {
	if len(allow) == 0 && len(suffixes) == 0 {
		return false
	}
	if _, ok := allow[host]; ok {
		return true
	}
	for _, sfx := range suffixes {
		if host == sfx || strings.HasSuffix(host, "."+sfx) {
			return true
		}
	}
	return false
}

func isSafeOAuthErrorToken(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-'
		if !ok {
			return false
		}
	}
	return true
}

// ParseCookieHeader parses a semicolon-separated Cookie header string into
// SessionCookie entries for local single-user portal session imports.
func ParseCookieHeader(raw string) []SessionCookie {
	var cookies []SessionCookie
	for part := range strings.SplitSeq(raw, ";") {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		name, val, ok := strings.Cut(trimmed, "=")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		val = strings.TrimSpace(val)
		if name == "" || val == "" {
			continue
		}
		cookies = append(cookies, SessionCookie{Name: name, Value: val})
	}
	return cookies
}

func cloneCookies(src []SessionCookie) []SessionCookie {
	return slices.Clone(src)
}
