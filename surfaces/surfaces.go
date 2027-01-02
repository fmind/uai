// Package surfaces composes UAI's out-of-the-box surface stack (agent-first
// CLI, MCP stdio/stateless HTTP, curated HTTP api-agent, and optional local
// auth session management) while keeping core uai free of transport bloat.
// Downstream binaries wire every surface in one line via surfaces.Main(app) or
// surfaces.MainLocal(app) for single-user LocalOnly adapters.
package surfaces

import (
	"context"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"

	ufcli "github.com/urfave/cli/v3"

	"github.com/fmind/uai"
	"github.com/fmind/uai/surfaces/cli"
	"github.com/fmind/uai/surfaces/httpapi"
	"github.com/fmind/uai/surfaces/httpsec"
	uaimcp "github.com/fmind/uai/surfaces/mcp"
)

// Options customizes UAI's composed surface stack.
type Options struct {
	AuthVerifier   httpsec.AuthVerifier
	RequiredScopes []string
	AuthServers    []string
	MCPServerName  string
	HTTPMiddleware func(http.Handler) http.Handler
	AuthSurface    *AuthSurfaceOptions
	LocalOnly      bool
	Extra          []cli.Surface
}

// Option mutates Options when composing surfaces via Default, LocalOnly, Execute, or Main.
type Option func(*Options)

// WithOptions copies all non-zero settings from src into the surface Options.
func WithOptions(src Options) Option {
	return func(o *Options) {
		if src.AuthVerifier != nil {
			o.AuthVerifier = src.AuthVerifier
		}
		if len(src.RequiredScopes) > 0 {
			o.RequiredScopes = slices.Clone(src.RequiredScopes)
		}
		if len(src.AuthServers) > 0 {
			o.AuthServers = slices.Clone(src.AuthServers)
		}
		if src.MCPServerName != "" {
			o.MCPServerName = src.MCPServerName
		}
		if src.HTTPMiddleware != nil {
			o.HTTPMiddleware = src.HTTPMiddleware
		}
		if src.AuthSurface != nil {
			cp := *src.AuthSurface
			o.AuthSurface = &cp
		}
		if src.LocalOnly {
			o.LocalOnly = true
		}
		if len(src.Extra) > 0 {
			o.Extra = append(o.Extra, src.Extra...)
		}
	}
}

// WithAuthVerifier configures a unified httpsec.AuthVerifier shared across
// MCP HTTP and HTTP api-agent surfaces.
func WithAuthVerifier(v httpsec.AuthVerifier) Option {
	return func(o *Options) { o.AuthVerifier = v }
}

// WithRequiredScopes sets OAuth 2.1 scopes enforced across HTTP surfaces.
func WithRequiredScopes(scopes ...string) Option {
	return func(o *Options) { o.RequiredScopes = slices.Clone(scopes) }
}

// WithAuthServers sets RFC 9728 Authorization Server issuer URLs.
func WithAuthServers(servers ...string) Option {
	return func(o *Options) { o.AuthServers = slices.Clone(servers) }
}

// WithMCPServerName overrides the reverse-DNS MCP Server Card name.
func WithMCPServerName(name string) Option {
	return func(o *Options) { o.MCPServerName = name }
}

// WithHTTPMiddleware attaches external HTTP middleware (such as OpenTelemetry,
// distributed rate limiting, or custom headers) to api-agent.
func WithHTTPMiddleware(mw func(http.Handler) http.Handler) Option {
	return func(o *Options) { o.HTTPMiddleware = mw }
}

// WithAuthSurface mounts `<tool> auth login|status|logout` for OAuth2 PKCE or
// single-user local web portal sessions.
func WithAuthSurface(cfg AuthSurfaceOptions) Option {
	return func(o *Options) {
		cp := cfg
		o.AuthSurface = &cp
	}
}

// WithLocalOnly restricts surfaces to local CLI + MCP stdio (+ optional auth),
// omitting HTTP server commands for single-user stateful adapters.
func WithLocalOnly() Option {
	return func(o *Options) { o.LocalOnly = true }
}

// WithExtraSurfaces appends custom caller-defined cli.Surface implementations
// so new protocols can be added without modifying UAI core.
func WithExtraSurfaces(extra ...cli.Surface) Option {
	return func(o *Options) { o.Extra = append(o.Extra, extra...) }
}

func resolveOptions(opts []Option) Options {
	var cfg Options
	for _, fn := range opts {
		if fn != nil {
			fn(&cfg)
		}
	}
	return cfg
}

// Default returns UAI's lean out-of-the-box surface stack: agent-first CLI,
// MCP (stdio + stateless Streamable HTTP), curated HTTP api-agent, optional
// auth surface, and any extra caller-provided surfaces. When WithLocalOnly()
// is set, HTTP api-agent and MCP HTTP are omitted fail-closed.
func Default(opts ...Option) []cli.Surface {
	cfg := resolveOptions(opts)
	list := make([]cli.Surface, 0, 4+len(cfg.Extra))
	list = append(list, cli.NewSurface())
	if cfg.AuthSurface != nil {
		list = append(list, NewAuthSurface(*cfg.AuthSurface))
	}
	list = append(list, NewMCPSurface(MCPSurfaceOptions{
		AuthVerifier:   cfg.AuthVerifier,
		RequiredScopes: cfg.RequiredScopes,
		AuthServers:    cfg.AuthServers,
		ServerName:     cfg.MCPServerName,
		LocalOnly:      cfg.LocalOnly,
	}))
	if !cfg.LocalOnly {
		list = append(list, NewHTTPAPISurface(HTTPAPISurfaceOptions{
			AuthVerifier:   cfg.AuthVerifier,
			RequiredScopes: cfg.RequiredScopes,
			AuthServers:    cfg.AuthServers,
			MCPServerName:  cfg.MCPServerName,
			HTTPMiddleware: cfg.HTTPMiddleware,
		}))
	}
	list = append(list, cfg.Extra...)
	return list
}

// LocalOnly returns the fail-closed local surface stack (CLI + MCP stdio +
// optional auth) suited for single-user OAuth2 or web portal session adapters.
func LocalOnly(opts ...Option) []cli.Surface {
	return Default(append(opts, WithLocalOnly())...)
}

// Execute runs app with UAI's surface stack and returns the semantic CLI exit
// code. If app.LocalOnly is true, network surfaces are automatically omitted.
func Execute(ctx context.Context, app *uai.App, args []string, ioCfg cli.IO, opts ...Option) int {
	if app != nil && app.LocalOnly {
		opts = append(slices.Clone(opts), WithLocalOnly())
	}
	return cli.Execute(ctx, app, args, ioCfg, Default(opts...)...)
}

// Main is the one-line binary entrypoint for downstream UAI repositories:
// ignores SIGPIPE, installs graceful SIGINT/SIGTERM cancellation, mounts the
// default surfaces (or local-only surfaces when app.LocalOnly is true), and
// returns the semantic exit code.
func Main(app *uai.App, opts ...Option) int {
	sigPipe := make(chan os.Signal, 1)
	signal.Notify(sigPipe, syscall.SIGPIPE)
	defer signal.Stop(sigPipe)
	ctx, stop := cli.SignalContext()
	defer stop()
	return Execute(ctx, app, os.Args, cli.IO{
		Stdin:  os.Stdin,
		Stdout: os.Stdout,
		Stderr: os.Stderr,
	}, opts...)
}

// MainLocal is a convenience entrypoint that marks app.LocalOnly = true and
// runs surfaces.Main with fail-closed local-only surfaces.
func MainLocal(app *uai.App, opts ...Option) int {
	if app != nil {
		app.LocalOnly = true
	}
	return Main(app, append(opts, WithLocalOnly())...)
}

// MCPSurfaceOptions customizes the mounted `mcp` protocol group.
type MCPSurfaceOptions struct {
	AuthVerifier   httpsec.AuthVerifier
	RequiredScopes []string
	AuthServers    []string
	ServerName     string
	LocalOnly      bool
}

type mcpSurface struct {
	opts MCPSurfaceOptions
}

// NewMCPSurface mounts `<tool> mcp stdio` (and `<tool> mcp http` unless LocalOnly).
func NewMCPSurface(opts MCPSurfaceOptions) cli.Surface {
	return &mcpSurface{opts: opts}
}

func (*mcpSurface) Name() string    { return "mcp" }
func (*mcpSurface) Summary() string { return "MCP server over stdio and stateless Streamable HTTP" }

func (s *mcpSurface) Commands(rt *cli.Runtime) ([]*ufcli.Command, error) {
	subcmds := []*ufcli.Command{
		{
			Name:  "stdio",
			Usage: "Run MCP server over stdin/stdout (stdout strictly protocol-only)",
			Flags: []ufcli.Flag{
				&ufcli.BoolFlag{Name: "allow-mutations", Usage: "Expose mutating operations over stdio MCP"},
				&ufcli.StringSliceFlag{Name: "groups", Usage: "Expose only operations in these dotted group prefixes (repeatable or comma-separated)"},
			},
			Action: func(ctx context.Context, c *ufcli.Command) error {
				srv, err := uaimcp.NewServer(rt.App, uaimcp.ServerOptions{
					AllowMutations: c.Bool("allow-mutations"),
					LocalTransport: true,
					AllowedGroups:  c.StringSlice("groups"),
					ServerName:     s.opts.ServerName,
					Logger:         rt.Logger,
					Redactor:       rt.Redactor,
					Secrets:        rt.Secrets,
				})
				if err != nil {
					return err
				}
				return srv.RunStdio(ctx)
			},
		},
	}

	if !s.opts.LocalOnly && !rt.App.LocalOnly {
		httpFlags := append([]ufcli.Flag{
			&ufcli.StringFlag{Name: "listen", Value: "127.0.0.1:8080", Usage: "Listen address (defaults to loopback)"},
			&ufcli.StringFlag{Name: "mode", Value: string(uaimcp.ModeStatelessJSON), Usage: "HTTP mode: stateless-json or streamable-sse"},
			&ufcli.StringFlag{Name: "public-url", Usage: "Explicit canonical external base URL"},
			&ufcli.StringSliceFlag{Name: "allowed-host", Usage: "Allowed Host header values"},
			&ufcli.BoolFlag{Name: "allow-mutations", Usage: "Expose mutating operations over HTTP MCP"},
			&ufcli.StringSliceFlag{Name: "groups", Usage: "Expose only operations in these dotted group prefixes (repeatable or comma-separated)"},
			&ufcli.BoolFlag{Name: "allow-unauthenticated", Usage: "Permit non-loopback unauthenticated MCP strictly for read-only zero-secret apps"},
		}, serverAuthFlags()...)

		subcmds = append(subcmds, &ufcli.Command{
			Name:  "http",
			Usage: "Run stateless MCP server over Streamable HTTP (2026-07-28 & 2025-11-25)",
			Flags: httpFlags,
			Action: func(ctx context.Context, c *ufcli.Command) error {
				rt.EnableServerLogging(c)
				handler, err := s.buildMCPHTTPMux(rt, c)
				if err != nil {
					return err
				}
				return cli.ServeHTTP(ctx, c.String("listen"), handler)
			},
		})
	}

	return []*ufcli.Command{
		{
			Name:     "mcp",
			Category: "Protocols",
			Usage:    "Run Model Context Protocol (MCP) server over stdio or Streamable HTTP",
			Commands: subcmds,
		},
	}, nil
}

func (s *mcpSurface) buildMCPHTTPMux(rt *cli.Runtime, c *ufcli.Command) (http.Handler, error) {
	resolved, err := resolveCLIAuth(c, s.opts.AuthVerifier, s.opts.AuthServers, s.opts.RequiredScopes)
	if err != nil {
		return nil, err
	}
	pub := strings.TrimSpace(c.String("public-url"))
	srv, err := uaimcp.NewServer(rt.App, uaimcp.ServerOptions{
		AllowMutations: c.Bool("allow-mutations"),
		AllowedGroups:  c.StringSlice("groups"),
		PublicURL:      pub,
		ServerName:     s.opts.ServerName,
		AuthEnabled:    resolved.verifier != nil || len(resolved.authServers) > 0,
		Logger:         rt.Logger,
		Redactor:       rt.Redactor,
		Secrets:        rt.Secrets,
	})
	if err != nil {
		return nil, err
	}
	allowedHosts := httpsec.AutoAllowPublicHost(c.StringSlice("allowed-host"), pub)
	allowedOrigins := c.StringSlice("allowed-origin")
	h, err := srv.NewHTTPHandler(uaimcp.HTTPConfig{
		ListenAddr:           c.String("listen"),
		AllowedHosts:         allowedHosts,
		AllowedOrigins:       allowedOrigins,
		PublicURL:            pub,
		AllowUnauthenticated: c.Bool("allow-unauthenticated"),
		AuthVerifier:         resolved.verifier,
		RequiredScopes:       resolved.requiredScopes,
		AuthServers:          resolved.authServers,
		Logger:               rt.Logger,
		Mode:                 uaimcp.HTTPMode(c.String("mode")),
	})
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.Handle("/mcp", h)
	if err := mountMCPDiscoveryRoutes(mux, srv, pub, allowedHosts, allowedOrigins, resolved); err != nil {
		return nil, err
	}
	return mux, nil
}

func mountMCPDiscoveryRoutes(mux *http.ServeMux, srv *uaimcp.Server, pub string, allowedHosts, allowedOrigins []string, resolved resolvedAuth) error {
	if pub == "" {
		return nil
	}
	guardOpts := httpsec.GuardOptions{AllowedHosts: allowedHosts, AllowedOrigins: allowedOrigins, PublicURL: pub}
	card, err := srv.RenderServerCard(pub)
	if err != nil {
		return err
	}
	cardHandler := httpsec.Harden(guardOpts, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/mcp-server-card+json; charset=utf-8")
		_, _ = w.Write(card)
	}))
	mux.Handle("GET /mcp/server-card", cardHandler)
	mux.Handle("GET /.well-known/mcp/server-card.json", cardHandler)

	if len(resolved.authServers) > 0 {
		prm, err := httpsec.ProtectedResourceMetadataHandler(pub, "/mcp", resolved.authServers, resolved.requiredScopes)
		if err != nil {
			return err
		}
		mux.Handle("GET /.well-known/oauth-protected-resource", httpsec.Harden(guardOpts, prm))
	}
	return nil
}

// HTTPAPISurfaceOptions customizes the mounted `api agent` command.
type HTTPAPISurfaceOptions struct {
	AuthVerifier   httpsec.AuthVerifier
	RequiredScopes []string
	AuthServers    []string
	MCPServerName  string
	HTTPMiddleware func(http.Handler) http.Handler
}

type httpAPISurface struct {
	opts HTTPAPISurfaceOptions
}

// NewHTTPAPISurface mounts `<tool> api agent` onto cli.
func NewHTTPAPISurface(opts HTTPAPISurfaceOptions) cli.Surface {
	return &httpAPISurface{opts: opts}
}

func (*httpAPISurface) Name() string { return "api-agent" }
func (*httpAPISurface) Summary() string {
	return "Curated agent HTTP API (OpenAPI 3.1.0, RFC 9457, .well-known, llms.txt)"
}

func (s *httpAPISurface) Commands(rt *cli.Runtime) ([]*ufcli.Command, error) {
	agentFlags := slices.Concat(
		[]ufcli.Flag{
			&ufcli.StringFlag{Name: "listen", Value: "127.0.0.1:8080", Usage: "Listen address (defaults to loopback)"},
			&ufcli.StringFlag{Name: "public-url", Usage: "Explicit canonical external base URL"},
			&ufcli.StringSliceFlag{Name: "allowed-host", Usage: "Allowed Host header values"},
			&ufcli.BoolFlag{Name: "allow-mutations", Usage: "Expose mutating operations over HTTP"},
			&ufcli.BoolFlag{Name: "mount-mcp", Usage: "Co-mount stateless-json MCP endpoint at /mcp and Server Card"},
		},
		serverAuthFlags(),
	)

	return []*ufcli.Command{
		{
			Name:     "api",
			Category: "Protocols",
			Usage:    "Run UAI curated agent HTTP API server",
			Commands: []*ufcli.Command{
				{
					Name:  "agent",
					Usage: "Run curated OpenAPI 3.1.0 + RFC 9457 + .well-known + llms.txt HTTP API",
					Flags: agentFlags,
					Action: func(ctx context.Context, c *ufcli.Command) error {
						rt.EnableServerLogging(c)
						h, err := s.buildHTTPAPIHandler(rt, c)
						if err != nil {
							return err
						}
						return cli.ServeHTTP(ctx, c.String("listen"), h)
					},
				},
			},
		},
	}, nil
}

func (s *httpAPISurface) buildHTTPAPIHandler(rt *cli.Runtime, c *ufcli.Command) (http.Handler, error) {
	resolved, err := resolveCLIAuth(c, s.opts.AuthVerifier, s.opts.AuthServers, s.opts.RequiredScopes)
	if err != nil {
		return nil, err
	}
	cfg := httpapi.Config{
		ListenAddr:         c.String("listen"),
		AllowedHosts:       c.StringSlice("allowed-host"),
		AllowedOrigins:     c.StringSlice("allowed-origin"),
		PublicURL:          c.String("public-url"),
		AllowMutations:     c.Bool("allow-mutations"),
		AuthVerifier:       resolved.verifier,
		AuthServers:        resolved.authServers,
		RequiredScopes:     resolved.requiredScopes,
		Logger:             rt.Logger,
		ExternalMiddleware: s.opts.HTTPMiddleware,
		Redactor:           rt.Redactor,
		Secrets:            rt.Secrets,
	}
	if c.Bool("mount-mcp") {
		mounts, err := buildMCPMounts(rt, c, resolved, s.opts.MCPServerName)
		if err != nil {
			return nil, err
		}
		cfg.Mounts = mounts
	}
	return httpapi.NewHandler(rt.App, cfg)
}

func buildMCPMounts(rt *cli.Runtime, c *ufcli.Command, resolved resolvedAuth, serverName string) ([]httpapi.HTTPMount, error) {
	pub := strings.TrimSpace(c.String("public-url"))
	srv, err := uaimcp.NewServer(rt.App, uaimcp.ServerOptions{
		AllowMutations: c.Bool("allow-mutations"),
		PublicURL:      pub,
		ServerName:     serverName,
		AuthEnabled:    resolved.verifier != nil || len(resolved.authServers) > 0,
		Logger:         rt.Logger,
		Redactor:       rt.Redactor,
		Secrets:        rt.Secrets,
	})
	if err != nil {
		return nil, err
	}
	// When httpapi enforces inbound AuthVerifier, authenticate /mcp once in
	// httpapi.authMiddleware BEFORE post-auth per-principal rate limiting so
	// RateLimiter always sees the verified Principal (never degrading to IP).
	h, err := srv.NewHTTPHandler(uaimcp.HTTPConfig{
		ListenAddr:           c.String("listen"),
		AllowedHosts:         c.StringSlice("allowed-host"),
		AllowedOrigins:       c.StringSlice("allowed-origin"),
		PublicURL:            pub,
		AllowUnauthenticated: resolved.verifier == nil,
		PreAuthenticated:     resolved.verifier != nil,
		AuthVerifier:         nil,
		RequiredScopes:       resolved.requiredScopes,
		AuthServers:          resolved.authServers,
		PreGuarded:           true,
		Logger:               rt.Logger,
		Mode:                 uaimcp.ModeStatelessJSON,
	})
	if err != nil {
		return nil, err
	}
	publicReadOnly := !c.Bool("allow-mutations") && !rt.App.HasDeclaredSecrets() && !rt.App.HasAuthRequiredOps()
	mcpMount := httpapi.HTTPMount{
		Pattern:       "/mcp",
		Handler:       h,
		PreAuth:       resolved.verifier == nil && publicReadOnly,
		CatalogAnchor: "/mcp",
	}
	if pub != "" {
		mcpMount.CatalogServiceDesc = "/.well-known/mcp/server-card.json"
		mcpMount.CatalogServiceDescType = "application/mcp-server-card+json"
		mcpMount.LLMsTitle = "MCP Server Card (SEP-2127)"
		mcpMount.LLMsHref = "/mcp/server-card"
	}
	mounts := []httpapi.HTTPMount{mcpMount}
	if pub != "" {
		card, err := srv.RenderServerCard(pub)
		if err != nil {
			return nil, err
		}
		cardHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/mcp-server-card+json; charset=utf-8")
			_, _ = w.Write(card)
		})
		mounts = append(mounts,
			httpapi.HTTPMount{Pattern: "GET /mcp/server-card", Handler: cardHandler, PreAuth: true, SkipRateLimit: true},
			httpapi.HTTPMount{Pattern: "GET /.well-known/mcp/server-card.json", Handler: cardHandler, PreAuth: true, SkipRateLimit: true},
		)
	}
	return mounts, nil
}
