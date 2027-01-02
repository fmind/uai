package surfaces

import (
	"bufio"
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"time"

	ufcli "github.com/urfave/cli/v3"

	"github.com/fmind/uai"
	"github.com/fmind/uai/auth"
	"github.com/fmind/uai/surfaces/cli"
)

// DefaultWebSessionTTL bounds imported web portal sessions when --ttl is omitted.
const DefaultWebSessionTTL = 12 * time.Hour

// AuthSurfaceOptions configures the optional `<tool> auth login|status|logout`
// CLI surface for OAuth2 PKCE APIs and single-user local web portal sessions.
type AuthSurfaceOptions struct {
	Store            *auth.SessionStore
	ProviderName     string
	Profile          string
	OAuth2           *auth.OAuth2Provider
	ClientIDSecret   string
	ClientSecretName string
	RedirectURI      string
	CallbackListen   string
	CallbackPath     string
	AllowWebSession  bool
	CacheOnly        bool
	DefaultTTL       time.Duration
}

type authSurface struct {
	opts AuthSurfaceOptions
}

// NewAuthSurface mounts `<tool> auth login|status|logout` onto cli using
// os.Root-confined 0600 session files and never accepting secrets via CLI flags.
func NewAuthSurface(opts AuthSurfaceOptions) cli.Surface {
	return &authSurface{opts: opts}
}

func (*authSurface) Name() string { return "auth" }
func (*authSurface) Summary() string {
	return "Manage local OAuth2 and single-user web portal sessions (login, status, logout)"
}

func (s *authSurface) Commands(rt *cli.Runtime) ([]*ufcli.Command, error) {
	defaultProfile := strings.TrimSpace(s.opts.Profile)
	if defaultProfile == "" {
		defaultProfile = "default"
	}
	profileFlag := &ufcli.StringFlag{Name: "profile", Value: defaultProfile, Usage: "Session profile name"}

	loginFlags := []ufcli.Flag{profileFlag}
	if s.opts.AllowWebSession || s.opts.OAuth2 != nil {
		loginFlags = append(loginFlags,
			&ufcli.BoolFlag{Name: "session-stdin", Usage: "Read a JSON auth.SessionRecord from stdin and store a bounded 0600 session"},
		)
	}
	if s.opts.AllowWebSession {
		ttl := s.opts.DefaultTTL
		if ttl <= 0 {
			ttl = DefaultWebSessionTTL
		}
		loginFlags = append(loginFlags,
			&ufcli.BoolFlag{Name: "cookie-stdin", Usage: "Read Cookie header string from stdin and store a bounded 0600 web session"},
			&ufcli.StringFlag{Name: "csrf-header", Usage: "Optional CSRF header name read alongside --cookie-stdin via --csrf-env"},
			&ufcli.StringFlag{Name: "csrf-env", Usage: "Optional environment variable name holding a CSRF header value"},
			&ufcli.DurationFlag{Name: "ttl", Value: ttl, Usage: "Local session validity duration"},
		)
	}
	if s.opts.OAuth2 != nil {
		loginFlags = append(loginFlags,
			&ufcli.DurationFlag{Name: "login-timeout", Value: 2 * time.Minute, Usage: "Timeout waiting for loopback OAuth2 callback"},
			&ufcli.BoolFlag{Name: "callback-url-stdin", Usage: "Read the redirected OAuth2 callback URL from stdin instead of starting a loopback listener"},
			&ufcli.StringFlag{Name: "redirect-uri", Value: s.opts.RedirectURI, Usage: "Optional explicit OAuth2 redirect_uri (must be loopback unless using --callback-url-stdin)"},
		)
	}

	subcmds := []*ufcli.Command{
		{
			Name:  "status",
			Usage: "Inspect local session metadata without exposing credentials",
			Flags: []ufcli.Flag{profileFlag},
			Action: func(_ context.Context, c *ufcli.Command) error {
				store := s.resolveStore(rt)
				st, err := store.Status(c.String("profile"))
				if err != nil {
					return err
				}
				return cli.WriteOutput(rt, c, st)
			},
		},
		{
			Name:  "logout",
			Usage: "Delete the local 0600 session file",
			Flags: []ufcli.Flag{profileFlag},
			Action: func(_ context.Context, c *ufcli.Command) error {
				store := s.resolveStore(rt)
				prof := c.String("profile")
				if err := store.Delete(prof); err != nil {
					return err
				}
				return cli.WriteOutput(rt, c, map[string]any{"ok": true, "profile": prof}) //allow:dynamic-map logout receipt
			},
		},
	}
	if !s.opts.CacheOnly {
		subcmds = append(subcmds, &ufcli.Command{
			Name:  "login",
			Usage: "Authenticate via OAuth2 PKCE loopback or bounded stdin session import",
			Flags: loginFlags,
			Action: func(ctx context.Context, c *ufcli.Command) error {
				return s.runLogin(ctx, rt, c)
			},
		})
	}
	return []*ufcli.Command{
		{
			Name:     "auth",
			Category: "Auth",
			Usage:    "Manage local OAuth2 and single-user web portal sessions",
			Commands: subcmds,
		},
	}, nil
}

func (s *authSurface) resolveStore(rt *cli.Runtime) *auth.SessionStore {
	if s.opts.Store != nil {
		cp := *s.opts.Store
		if cp.Redactor == nil {
			cp.Redactor = rt.Redactor
		}
		return &cp
	}
	return &auth.SessionStore{
		AppName:  rt.App.Name,
		Redactor: rt.Redactor,
	}
}

func (s *authSurface) runLogin(ctx context.Context, rt *cli.Runtime, c *ufcli.Command) error {
	store := s.resolveStore(rt)
	profile := c.String("profile")
	if c.Bool("session-stdin") || (s.opts.AllowWebSession && c.Bool("cookie-stdin")) {
		return s.importSession(rt, c, store, profile)
	}
	if s.opts.OAuth2 != nil {
		if rt.NoInput {
			return uai.UsageError("interactive OAuth2 login refused under --no-input")
		}
		return s.runOAuth2Login(ctx, rt, c, store, profile)
	}
	return uai.UsageError("provide --cookie-stdin or --session-stdin to import a local session")
}

func (s *authSurface) importSession(rt *cli.Runtime, c *ufcli.Command, store *auth.SessionStore, profile string) error {
	if s.opts.AllowWebSession && c.Bool("cookie-stdin") && c.Bool("session-stdin") {
		return uai.UsageError("--cookie-stdin and --session-stdin are mutually exclusive")
	}
	limited := &io.LimitedReader{R: rt.Stdin, N: auth.MaxSessionFileBytes + 1}
	raw, err := io.ReadAll(limited)
	if err != nil {
		return uai.IOError("read session from stdin", err)
	}
	if limited.N == 0 {
		return uai.UsageError("stdin session payload exceeds 64 KiB limit")
	}
	ttl := s.opts.DefaultTTL
	if s.opts.AllowWebSession {
		ttl = c.Duration("ttl")
	}
	if ttl <= 0 {
		ttl = DefaultWebSessionTTL
	}
	now := storeNow(store)
	var rec auth.SessionRecord
	if c.Bool("session-stdin") {
		if err := json.Unmarshal(raw, &rec); err != nil {
			return uai.UsageError("invalid JSON session payload on stdin")
		}
		if rec.Kind == "" {
			if s.opts.OAuth2 != nil && !s.opts.AllowWebSession {
				rec.Kind = auth.KindOAuth2
			} else {
				rec.Kind = auth.KindWebSession
			}
		}
		if rec.Kind == auth.KindWebSession && !s.opts.AllowWebSession {
			return uai.UsageError("web sessions are not enabled for this tool")
		}
		if rec.Kind == auth.KindOAuth2 && s.opts.OAuth2 == nil && !s.opts.AllowWebSession {
			return uai.UsageError("OAuth2 sessions are not enabled for this tool")
		}
		if !sessionHasCredentials(rec) {
			return uai.UsageError("stdin session payload contains no credentials")
		}
		if rec.Kind == auth.KindWebSession && rec.ExpiresAt.IsZero() && rec.Token.ExpiresAt.IsZero() {
			rec.ExpiresAt = now.Add(ttl)
		}
	} else {
		cookies := auth.ParseCookieHeader(strings.TrimSpace(string(raw)))
		if len(cookies) == 0 {
			return uai.UsageError("no valid name=value cookies found on stdin")
		}
		rec = auth.SessionRecord{
			Kind:      auth.KindWebSession,
			Provider:  s.providerName(rt),
			Cookies:   cookies,
			UpdatedAt: now,
			ExpiresAt: now.Add(ttl),
		}
		if hdrName := strings.TrimSpace(c.String("csrf-header")); hdrName != "" {
			envName := strings.TrimSpace(c.String("csrf-env"))
			if envName == "" {
				return uai.UsageError("--csrf-header requires --csrf-env")
			}
			val, ok := rt.LookupEnv(envName)
			if !ok || strings.TrimSpace(val) == "" {
				return uai.AuthError("CSRF environment variable "+envName+" is not set", "export "+envName+" before importing session")
			}
			rec.ExtraHeaders = map[string]string{hdrName: strings.TrimSpace(val)}
		}
	}
	if rec.Provider == "" {
		rec.Provider = s.providerName(rt)
	}
	if err := store.Save(profile, rec); err != nil {
		return err
	}
	st, err := store.Status(profile)
	if err != nil {
		return err
	}
	return cli.WriteOutput(rt, c, st)
}

func (s *authSurface) runOAuth2Login(ctx context.Context, rt *cli.Runtime, c *ufcli.Command, store *auth.SessionStore, profile string) error {
	prov := *s.opts.OAuth2
	if rt.Secrets == nil {
		return uai.AuthError("secret resolver is not configured", "configure OAuth2 client credentials")
	}
	clientID, err := rt.Secrets.Require(ctx, s.opts.ClientIDSecret)
	if err != nil {
		return err
	}
	var clientSecret string
	if s.opts.ClientSecretName != "" {
		clientSecret, _, err = rt.Secrets.Get(ctx, s.opts.ClientSecretName)
		if err != nil {
			return err
		}
	}
	var verifier, challenge string
	if prov.PKCE {
		verifier, challenge, err = auth.MakePKCEPair()
		if err != nil {
			return err
		}
	}
	state, err := auth.GenerateState()
	if err != nil {
		return err
	}

	explicitRedirect := strings.TrimSpace(c.String("redirect-uri"))
	if explicitRedirect == "" {
		explicitRedirect = strings.TrimSpace(s.opts.RedirectURI)
	}

	var redirectURI, code string
	if c.Bool("callback-url-stdin") {
		redirectURI = explicitRedirect
		if redirectURI == "" {
			listen := strings.TrimSpace(s.opts.CallbackListen)
			if listen == "" {
				listen = "127.0.0.1:8765"
			}
			cbPath := strings.TrimSpace(s.opts.CallbackPath)
			if cbPath == "" {
				cbPath = "/callback"
			}
			redirectURI = "http://" + listen + cbPath
		}
		authURL, err := prov.BuildAuthorizeURL(clientID, redirectURI, state, challenge)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(rt.Stderr, "Open this URL to authenticate: %s\nPaste the redirected callback URL on stdin:\n", authURL)
		rawCB, err := readBoundedLine(rt.Stdin, 8<<10)
		if err != nil {
			return err
		}
		code, err = auth.ParseCallbackURL(rawCB, state)
		if err != nil {
			return err
		}
	} else {
		listenAddr := s.opts.CallbackListen
		cbPath := s.opts.CallbackPath
		if explicitRedirect != "" {
			parsedListen, parsedPath, pErr := parseLoopbackRedirectURI(explicitRedirect)
			if pErr != nil {
				return pErr
			}
			listenAddr = parsedListen
			cbPath = parsedPath
		}
		cb, err := auth.StartLoopbackCallback(ctx, listenAddr, cbPath, state)
		if err != nil {
			return err
		}
		defer func() { _ = cb.Close(ctx) }()
		redirectURI = cb.RedirectURI

		authURL, err := prov.BuildAuthorizeURL(clientID, redirectURI, state, challenge)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(rt.Stderr, "Open this URL to authenticate: %s\n", authURL)

		waitTimeout := c.Duration("login-timeout")
		if waitTimeout <= 0 {
			waitTimeout = 2 * time.Minute
		}
		waitCtx, cancel := context.WithTimeout(ctx, waitTimeout)
		defer cancel()

		code, err = cb.Wait(waitCtx)
		if err != nil {
			return err
		}
	}
	tok, err := prov.ExchangeCode(ctx, clientID, clientSecret, code, redirectURI, verifier)
	if err != nil {
		return err
	}
	rec := auth.SessionRecord{
		Kind:      auth.KindOAuth2,
		Provider:  s.providerName(rt),
		Token:     tok,
		UpdatedAt: storeNow(store),
		ExpiresAt: tok.ExpiresAt,
	}
	if err := store.Save(profile, rec); err != nil {
		return err
	}
	st, err := store.Status(profile)
	if err != nil {
		return err
	}
	return cli.WriteOutput(rt, c, st)
}

func parseLoopbackRedirectURI(raw string) (listenAddr, cbPath string, err error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(u.Scheme, "http") || u.Hostname() == "" {
		return "", "", uai.UsageError("loopback redirect_uri must be an http:// loopback URL")
	}
	host := strings.ToLower(u.Hostname())
	if host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return "", "", uai.UsageError("loopback redirect_uri host must be 127.0.0.1, localhost, or ::1")
	}
	port := u.Port()
	if port == "" {
		port = "0"
	}
	cbPath = u.Path
	if cbPath == "" {
		cbPath = "/"
	}
	return net.JoinHostPort(host, port), cbPath, nil
}

func readBoundedLine(r io.Reader, maxBytes int64) (string, error) {
	if r == nil {
		return "", uai.UsageError("stdin is not configured")
	}
	limited := &io.LimitedReader{R: r, N: maxBytes + 1}
	scanner := bufio.NewScanner(limited)
	scanner.Buffer(make([]byte, 0, 1024), int(maxBytes)+1)
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return "", uai.IOError("read callback URL from stdin", err)
		}
		return "", uai.UsageError("empty callback URL on stdin")
	}
	if limited.N == 0 {
		return "", uai.UsageError("callback URL exceeds byte limit")
	}
	return strings.TrimSpace(scanner.Text()), nil
}

func (s *authSurface) providerName(rt *cli.Runtime) string {
	if p := strings.TrimSpace(s.opts.ProviderName); p != "" {
		return p
	}
	if s.opts.OAuth2 != nil && strings.TrimSpace(s.opts.OAuth2.Name) != "" {
		return strings.TrimSpace(s.opts.OAuth2.Name)
	}
	return rt.App.Name
}

func storeNow(store *auth.SessionStore) time.Time {
	if store != nil && store.Now != nil {
		return store.Now().UTC()
	}
	return time.Now().UTC()
}

func sessionHasCredentials(rec auth.SessionRecord) bool {
	switch rec.Kind {
	case auth.KindOAuth2:
		return strings.TrimSpace(rec.Token.AccessToken) != "" || strings.TrimSpace(rec.Token.RefreshToken) != ""
	case auth.KindWebSession:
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
