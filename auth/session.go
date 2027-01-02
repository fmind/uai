package auth

import (
	"context"
	"encoding/json/v2"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fmind/uai"
	"github.com/fmind/uai/httpclient"
	"github.com/fmind/uai/internal/safefs"
	"github.com/fmind/uai/logx"
)

// MaxSessionFileBytes caps persisted session files at 64 KiB.
const MaxSessionFileBytes = 64 << 10

// SessionKind distinguishes OAuth2 token sessions from local web portal sessions.
type SessionKind string

// Supported SessionKind values.
const (
	KindOAuth2     SessionKind = "oauth2"
	KindWebSession SessionKind = "web_session"
)

// SessionCookie models one persisted cookie for a local web portal session.
type SessionCookie struct {
	Name      string    `json:"name"`
	Value     string    `json:"value"`
	Domain    string    `json:"domain,omitzero"`
	Path      string    `json:"path,omitzero"`
	ExpiresAt time.Time `json:"expires_at,omitzero"`
	Secure    bool      `json:"secure,omitzero"`
	HTTPOnly  bool      `json:"http_only,omitzero"`
}

// SessionRecord stores a bounded OAuth2 or local web portal session on disk
// with 0600 permissions inside an os.Root-confined state directory.
type SessionRecord struct {
	Kind         SessionKind       `json:"kind"`
	Provider     string            `json:"provider,omitzero"`
	Token        Token             `json:"token,omitzero"`
	Cookies      []SessionCookie   `json:"cookies,omitempty"`
	ExtraHeaders map[string]string `json:"extra_headers,omitempty"`
	UpdatedAt    time.Time         `json:"updated_at,omitzero"`
	ExpiresAt    time.Time         `json:"expires_at,omitzero"`
}

// EffectiveExpiry returns the earliest non-zero expiry across record and token.
func (r SessionRecord) EffectiveExpiry() time.Time {
	switch {
	case !r.ExpiresAt.IsZero() && !r.Token.ExpiresAt.IsZero():
		if r.ExpiresAt.Before(r.Token.ExpiresAt) {
			return r.ExpiresAt
		}
		return r.Token.ExpiresAt
	case !r.ExpiresAt.IsZero():
		return r.ExpiresAt
	default:
		return r.Token.ExpiresAt
	}
}

// IsExpired reports whether r has expired relative to now + skew.
func (r SessionRecord) IsExpired(now time.Time, skew time.Duration) bool {
	exp := r.EffectiveExpiry()
	if exp.IsZero() {
		return false
	}
	return !now.Add(skew).Before(exp)
}

// SessionStatus exposes non-secret session metadata safe for CLI stdout.
type SessionStatus struct {
	Authenticated   bool        `json:"authenticated"`
	Kind            SessionKind `json:"kind,omitzero"`
	Provider        string      `json:"provider,omitzero"`
	Expired         bool        `json:"expired"`
	HasRefreshToken bool        `json:"has_refresh_token,omitzero"`
	Renewable       bool        `json:"renewable,omitzero"`
	ExpiresAt       string      `json:"expires_at,omitzero"`
	UpdatedAt       string      `json:"updated_at,omitzero"`
	CookieCount     int         `json:"cookie_count,omitzero"`
	HeaderNames     []string    `json:"header_names,omitempty"`
}

// SessionStore persists and loads 0600 session files confined under Dir (or
// XDG_STATE_HOME/<AppName>/sessions, never CWD).
type SessionStore struct {
	Dir      string
	AppName  string
	Redactor *logx.Redactor
	Now      func() time.Time
}

// ResolveDir returns the confined directory where session files live.
func (s *SessionStore) ResolveDir() (string, error) {
	if s == nil {
		return "", uai.UsageError("session store is nil")
	}
	if strings.TrimSpace(s.Dir) != "" {
		return strings.TrimSpace(s.Dir), nil
	}
	app := strings.TrimSpace(s.AppName)
	if app == "" {
		return "", uai.UsageError("session store requires Dir or AppName")
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); xdg != "" && filepath.IsAbs(xdg) {
		return filepath.Join(xdg, app, "sessions"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", uai.IOError("resolve user home directory for session store", err)
	}
	return filepath.Join(home, ".local", "state", app, "sessions"), nil
}

// WithLock executes fn while holding an exclusive cross-process file lock
// (flock on Unix) for the given session profile inside the confined store root.
func (s *SessionStore) WithLock(name string, fn func() error) error {
	rel, err := sessionFileName(name)
	if err != nil {
		return err
	}
	dir, err := s.ResolveDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return uai.IOError("create session directory", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return uai.IOError("open session store root", err)
	}
	defer func() { _ = root.Close() }()

	lockName := strings.TrimSuffix(rel, ".json") + ".lock"
	unlock, err := lockSessionFile(root, lockName)
	if err != nil {
		return err
	}
	defer unlock()
	return fn()
}

// Save writes rec atomically with 0600 permissions inside the 0700 session root
// while holding the per-profile cross-process lock.
func (s *SessionStore) Save(name string, rec SessionRecord) error {
	return s.WithLock(name, func() error {
		return s.saveUnlocked(name, rec)
	})
}

func (s *SessionStore) saveUnlocked(name string, rec SessionRecord) error {
	rel, err := sessionFileName(name)
	if err != nil {
		return err
	}
	dir, err := s.ResolveDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return uai.IOError("create session directory", err)
	}
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = s.now().UTC()
	}
	raw, err := json.Marshal(rec, json.Deterministic(true))
	if err != nil {
		return uai.RuntimeError("encode session record", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return uai.IOError("open session store root", err)
	}
	defer func() { _ = root.Close() }()

	if err := safefs.WriteFileAtomic(root, rel, append(raw, '\n'), 0o600, true, "session exists"); err != nil {
		return err
	}
	s.redactRecord(rec)
	return nil
}

// Load reads and verifies a 0600 non-symlink session file under the store root.
func (s *SessionStore) Load(name string) (SessionRecord, bool, error) {
	rel, err := sessionFileName(name)
	if err != nil {
		return SessionRecord{}, false, err
	}
	dir, err := s.ResolveDir()
	if err != nil {
		return SessionRecord{}, false, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return SessionRecord{}, false, nil
		}
		return SessionRecord{}, false, uai.IOError("open session store root", err)
	}
	defer func() { _ = root.Close() }()

	f, err := openSessionNoFollow(root, rel)
	if err != nil {
		if os.IsNotExist(err) {
			return SessionRecord{}, false, nil
		}
		return SessionRecord{}, false, uai.IOError("open session file (symlinks are forbidden)", err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return SessionRecord{}, false, uai.IOError("stat session file", err)
	}
	if !info.Mode().IsRegular() {
		return SessionRecord{}, false, uai.AuthError("session path must be a regular file", "remove non-regular session file and run auth login")
	}
	if err := checkSessionFileOwnershipAndPerm(info); err != nil {
		return SessionRecord{}, false, err
	}
	limited := &io.LimitedReader{R: f, N: MaxSessionFileBytes + 1}
	raw, err := io.ReadAll(limited)
	if err != nil {
		return SessionRecord{}, false, uai.IOError("read session file", err)
	}
	if limited.N == 0 {
		return SessionRecord{}, false, uai.UsageError("session file exceeds 64 KiB limit")
	}
	var rec SessionRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return SessionRecord{}, false, uai.AuthError("corrupted session record", "run auth logout and auth login")
	}
	s.redactRecord(rec)
	return rec, true, nil
}

// Delete removes the named session file if present while holding the
// per-profile cross-process lock.
func (s *SessionStore) Delete(name string) error {
	if _, err := sessionFileName(name); err != nil {
		return err
	}
	dir, err := s.ResolveDir()
	if err != nil {
		return err
	}
	if _, statErr := os.Stat(dir); os.IsNotExist(statErr) {
		return nil
	}
	return s.WithLock(name, func() error {
		return s.deleteUnlocked(name)
	})
}

func (s *SessionStore) deleteUnlocked(name string) error {
	rel, err := sessionFileName(name)
	if err != nil {
		return err
	}
	dir, err := s.ResolveDir()
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return uai.IOError("open session store root", err)
	}
	defer func() { _ = root.Close() }()

	if err := root.Remove(rel); err != nil && !os.IsNotExist(err) {
		return uai.IOError("delete session file", err)
	}
	return nil
}

// Status returns non-secret session health metadata suitable for `<tool> auth status`.
func (s *SessionStore) Status(name string) (SessionStatus, error) {
	rec, ok, err := s.Load(name)
	if err != nil {
		return SessionStatus{}, err
	}
	if !ok {
		return SessionStatus{Authenticated: false}, nil
	}
	expired := rec.IsExpired(s.now(), 0)
	hasCreds := recordHasCredentials(rec)
	hasRefresh := rec.Kind == KindOAuth2 && strings.TrimSpace(rec.Token.RefreshToken) != ""
	st := SessionStatus{
		Authenticated:   hasCreds && !expired,
		Kind:            rec.Kind,
		Provider:        rec.Provider,
		Expired:         expired,
		HasRefreshToken: hasRefresh,
		Renewable:       hasRefresh,
		CookieCount:     len(rec.Cookies),
	}
	if exp := rec.EffectiveExpiry(); !exp.IsZero() {
		st.ExpiresAt = exp.UTC().Format(time.RFC3339)
	}
	if !rec.UpdatedAt.IsZero() {
		st.UpdatedAt = rec.UpdatedAt.UTC().Format(time.RFC3339)
	}
	if len(rec.ExtraHeaders) > 0 {
		names := make([]string, 0, len(rec.ExtraHeaders))
		for k := range rec.ExtraHeaders {
			names = append(names, k)
		}
		slices.Sort(names)
		st.HeaderNames = names
	}
	return st, nil
}

func recordHasCredentials(rec SessionRecord) bool {
	switch rec.Kind {
	case KindOAuth2:
		return strings.TrimSpace(rec.Token.AccessToken) != "" || strings.TrimSpace(rec.Token.RefreshToken) != ""
	case KindWebSession:
		for _, c := range rec.Cookies {
			if strings.TrimSpace(c.Name) != "" && strings.TrimSpace(c.Value) != "" {
				return true
			}
		}
		for k, v := range rec.ExtraHeaders {
			if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func (s *SessionStore) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *SessionStore) redactRecord(rec SessionRecord) {
	if s == nil || s.Redactor == nil {
		return
	}
	if rec.Token.AccessToken != "" {
		s.Redactor.Add(rec.Token.AccessToken)
	}
	if rec.Token.RefreshToken != "" {
		s.Redactor.Add(rec.Token.RefreshToken)
	}
	for _, c := range rec.Cookies {
		if c.Value != "" {
			s.Redactor.Add(c.Value)
		}
	}
	for _, v := range rec.ExtraHeaders {
		if v != "" {
			s.Redactor.Add(v)
		}
	}
}

func sessionFileName(name string) (string, error) {
	clean := strings.TrimSpace(name)
	if clean == "" {
		clean = "default"
	}
	for _, r := range clean {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_'
		if !ok {
			return "", uai.UsageError("invalid session profile name")
		}
	}
	return clean + ".json", nil
}

// SessionAuthenticatorConfig wires a SessionStore (with optional OAuth2 refresh)
// into an httpclient.Authenticator confined strictly to AllowedHosts.
type SessionAuthenticatorConfig struct {
	Store               *SessionStore
	Profile             string
	AppName             string
	AllowedHosts        []string
	AllowedHostSuffixes []string
	OAuth2              *OAuth2Provider
	ClientID            string
	ClientSecret        string
	ClientIDSecret      string
	ClientSecretName    string
	Secrets             uai.SecretLookup
	RefreshSkew         time.Duration
	Now                 func() time.Time
}

type sessionAuthenticator struct {
	cfg      SessionAuthenticatorConfig
	hosts    map[string]struct{}
	suffixes []string
	mu       sync.Mutex
}

// NewSessionAuthenticator builds an httpclient.Authenticator backed by a local
// 0600 SessionStore, automatically refreshing OAuth2 tokens when possible and
// failing closed with exit 3 (auth_required) when a session is missing or expired.
func NewSessionAuthenticator(cfg SessionAuthenticatorConfig) (httpclient.Authenticator, error) {
	if cfg.Store == nil {
		return nil, uai.UsageError("SessionAuthenticator requires a non-nil Store")
	}
	if len(cfg.AllowedHosts) == 0 && len(cfg.AllowedHostSuffixes) == 0 {
		return nil, uai.UsageError("SessionAuthenticator requires AllowedHosts or AllowedHostSuffixes")
	}
	if cfg.RefreshSkew <= 0 {
		cfg.RefreshSkew = DefaultRefreshSkew
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if strings.TrimSpace(cfg.Profile) == "" {
		cfg.Profile = "default"
	}
	hosts := normalizeHostSet(cfg.AllowedHosts)
	suffixes := make([]string, 0, len(cfg.AllowedHostSuffixes))
	for _, s := range cfg.AllowedHostSuffixes {
		clean := strings.ToLower(strings.Trim(strings.TrimSpace(s), "."))
		if clean != "" {
			suffixes = append(suffixes, clean)
		}
	}
	if len(hosts) == 0 && len(suffixes) == 0 {
		return nil, uai.UsageError("SessionAuthenticator requires AllowedHosts or AllowedHostSuffixes")
	}
	return &sessionAuthenticator{
		cfg:      cfg,
		hosts:    hosts,
		suffixes: suffixes,
	}, nil
}

func (a *sessionAuthenticator) Authenticate(ctx context.Context, req *http.Request) error {
	if req == nil || req.URL == nil {
		return nil
	}
	host := strings.ToLower(req.URL.Hostname())
	if !hostAllowed(host, a.hosts, a.suffixes) {
		return nil
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	rec, ok, err := a.cfg.Store.Load(a.cfg.Profile)
	if err != nil {
		return err
	}
	hint := "run 'auth login' to authenticate"
	if a.cfg.AppName != "" {
		hint = "run '" + a.cfg.AppName + " auth login' to authenticate"
	}
	if !ok {
		return uai.AuthError("no active session", hint)
	}

	now := a.cfg.Now()
	canRefresh := rec.Kind == KindOAuth2 && rec.Token.RefreshToken != "" && a.cfg.OAuth2 != nil
	skew := time.Duration(0)
	if canRefresh {
		skew = a.cfg.RefreshSkew
	}
	if rec.IsExpired(now, skew) || (canRefresh && strings.TrimSpace(rec.Token.AccessToken) == "") {
		if !canRefresh {
			return uai.AuthError("session expired", hint)
		}
		if err := a.cfg.Store.WithLock(a.cfg.Profile, func() error {
			// Re-load inside the cross-process lock so concurrent callers
			// reuse a token already rotated by another process.
			latest, exists, lErr := a.cfg.Store.Load(a.cfg.Profile)
			if lErr != nil {
				return lErr
			}
			if !exists {
				return uai.AuthError("no active session", hint)
			}
			nowLocked := a.cfg.Now()
			if !latest.IsExpired(nowLocked, skew) && strings.TrimSpace(latest.Token.AccessToken) != "" {
				rec = latest
				return nil
			}
			if latest.Kind != KindOAuth2 || latest.Token.RefreshToken == "" {
				return uai.AuthError("session expired", hint)
			}
			prov := *a.cfg.OAuth2
			if prov.Now == nil {
				prov.Now = a.cfg.Now
			}
			clientID, clientSecret, cErr := a.resolveOAuthClientCreds(ctx)
			if cErr != nil {
				return cErr
			}
			refreshed, rErr := prov.Refresh(ctx, clientID, clientSecret, latest.Token.RefreshToken)
			if rErr != nil {
				return uai.AuthError("session refresh failed", hint).WithCause(rErr)
			}
			latest.Token = refreshed
			latest.ExpiresAt = refreshed.ExpiresAt
			latest.UpdatedAt = nowLocked.UTC()
			if sErr := a.cfg.Store.saveUnlocked(a.cfg.Profile, latest); sErr != nil {
				return sErr
			}
			rec = latest
			return nil
		}); err != nil {
			return err
		}
	}

	switch rec.Kind {
	case KindOAuth2:
		if strings.TrimSpace(rec.Token.AccessToken) == "" {
			return uai.AuthError("session missing access token", hint)
		}
		if req.Header.Get("Authorization") == "" {
			req.Header.Set("Authorization", rec.Token.Scheme()+" "+rec.Token.AccessToken)
		}
		uai.MarkAuthenticated(ctx)
	case KindWebSession:
		if len(rec.Cookies) == 0 && len(rec.ExtraHeaders) == 0 {
			return uai.AuthError("web session has no cookies or headers", hint)
		}
		if err := applyWebSession(req, host, rec, now, hint); err != nil {
			return err
		}
		uai.MarkAuthenticated(ctx)
	default:
		return uai.AuthError("unsupported session kind", hint)
	}
	return nil
}

// OnUnauthorized performs a single cross-process locked OAuth2 refresh when an
// upstream API rejects a cached access token with HTTP 401 before its declared
// expiry. If another process already rotated the token, it reuses it cleanly.
func (a *sessionAuthenticator) OnUnauthorized(ctx context.Context, req *http.Request) (bool, error) {
	if req == nil || req.URL == nil || a.cfg.OAuth2 == nil {
		return false, nil
	}
	host := strings.ToLower(req.URL.Hostname())
	if !hostAllowed(host, a.hosts, a.suffixes) {
		return false, nil
	}
	failedToken := extractAuthTokenValue(req.Header.Get("Authorization"))
	if failedToken == "" {
		return false, nil
	}
	return a.refreshSession(ctx, failedToken)
}

func (a *sessionAuthenticator) forceRefresh(ctx context.Context) (bool, error) {
	if a.cfg.OAuth2 == nil {
		return false, nil
	}
	return a.refreshSession(ctx, "")
}

func (a *sessionAuthenticator) refreshSession(ctx context.Context, failedToken string) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	hint := "run 'auth login' to authenticate"
	if a.cfg.AppName != "" {
		hint = "run '" + a.cfg.AppName + " auth login' to authenticate"
	}
	var shouldRetry bool
	err := a.cfg.Store.WithLock(a.cfg.Profile, func() error {
		latest, exists, lErr := a.cfg.Store.Load(a.cfg.Profile)
		if lErr != nil {
			return lErr
		}
		if !exists || latest.Kind != KindOAuth2 || strings.TrimSpace(latest.Token.RefreshToken) == "" {
			return nil
		}
		nowLocked := a.cfg.Now()
		// Another process already rotated the token; retry with the fresh one.
		if failedToken != "" &&
			strings.TrimSpace(latest.Token.AccessToken) != "" &&
			latest.Token.AccessToken != failedToken &&
			!latest.IsExpired(nowLocked, a.cfg.RefreshSkew) {
			shouldRetry = true
			return nil
		}
		prov := *a.cfg.OAuth2
		if prov.Now == nil {
			prov.Now = a.cfg.Now
		}
		clientID, clientSecret, cErr := a.resolveOAuthClientCreds(ctx)
		if cErr != nil {
			return cErr
		}
		refreshed, rErr := prov.Refresh(ctx, clientID, clientSecret, latest.Token.RefreshToken)
		if rErr != nil {
			return uai.AuthError("session refresh failed", hint).WithCause(rErr)
		}
		latest.Token = refreshed
		latest.ExpiresAt = refreshed.ExpiresAt
		latest.UpdatedAt = nowLocked.UTC()
		if sErr := a.cfg.Store.saveUnlocked(a.cfg.Profile, latest); sErr != nil {
			return sErr
		}
		shouldRetry = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return shouldRetry, nil
}

func (a *sessionAuthenticator) resolveOAuthClientCreds(ctx context.Context) (id, secret string, err error) {
	id = strings.TrimSpace(a.cfg.ClientID)
	secret = strings.TrimSpace(a.cfg.ClientSecret)
	if id == "" && a.cfg.ClientIDSecret != "" {
		id, _, err = uai.ResolveSecret(ctx, a.cfg.Secrets, a.cfg.ClientIDSecret, true)
		if err != nil {
			return "", "", err
		}
	}
	if secret == "" && a.cfg.ClientSecretName != "" {
		secretRequired := a.cfg.OAuth2 == nil || !a.cfg.OAuth2.PKCE
		secret, _, err = uai.ResolveSecret(ctx, a.cfg.Secrets, a.cfg.ClientSecretName, secretRequired)
		if err != nil {
			return "", "", err
		}
	}
	if a.cfg.Store != nil && a.cfg.Store.Redactor != nil && secret != "" {
		a.cfg.Store.Redactor.Add(secret)
	}
	if id == "" {
		return "", "", uai.AuthError("OAuth2 client_id is not configured", "configure client credentials before refreshing this session")
	}
	return id, secret, nil
}

func applyWebSession(req *http.Request, host string, rec SessionRecord, now time.Time, hint string) error {
	isHTTPS := strings.EqualFold(req.URL.Scheme, "https")
	applied := 0
	if req.Header.Get("Cookie") == "" && len(rec.Cookies) > 0 {
		var parts []string
		for _, c := range cloneCookies(rec.Cookies) {
			if c.Name == "" || c.Value == "" {
				continue
			}
			if c.Secure && !isHTTPS {
				continue
			}
			if !c.ExpiresAt.IsZero() && !now.Before(c.ExpiresAt) {
				continue
			}
			if c.Domain != "" {
				dom := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(c.Domain), "."))
				if host != dom && !strings.HasSuffix(host, "."+dom) {
					continue
				}
			}
			if !cookiePathMatches(req.URL.Path, c.Path) {
				continue
			}
			parts = append(parts, c.Name+"="+c.Value)
		}
		if len(parts) > 0 {
			req.Header.Set("Cookie", strings.Join(parts, "; "))
			applied += len(parts)
		}
	}
	for k, v := range maps.Clone(rec.ExtraHeaders) {
		if req.Header.Get(k) == "" && v != "" {
			req.Header.Set(k, v)
			applied++
		}
	}
	if applied == 0 && req.Header.Get("Cookie") == "" {
		return uai.AuthError("session expired", hint)
	}
	return nil
}

func cookiePathMatches(reqPath, cookiePath string) bool {
	if cookiePath == "" {
		return true
	}
	if reqPath == "" {
		reqPath = "/"
	}
	if reqPath == cookiePath {
		return true
	}
	if strings.HasSuffix(cookiePath, "/") {
		return strings.HasPrefix(reqPath, cookiePath)
	}
	return strings.HasPrefix(reqPath, cookiePath+"/")
}
