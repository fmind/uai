// Package surfaces composes UAI's complete out-of-the-box surface stack
// (CLI, MCP, HTTP api-agent, HTTP api-native, and UTCP) while keeping
// cli free of protocol dependencies. Downstream binaries can wire every
// surface in one line via surfaces.Main(app) and opt into server features
// via functional Option helpers or CLI feature flags.
package surfaces

import (
	"context"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	ufcli "github.com/urfave/cli/v3"

	"github.com/fmind/uai"
	"github.com/fmind/uai/cli"
	"github.com/fmind/uai/httpapi"
	"github.com/fmind/uai/httpsec"
	"github.com/fmind/uai/manifest"
	uaimcp "github.com/fmind/uai/mcp"
)

// Features configures opt-in HTTP server protections and lifecycle hooks that
// downstream UAI packages can adopt in Go via WithFeatures(...) or operators
// can toggle via CLI feature flags on `api agent` and `api native`.
type Features struct {
	PreAuthRateLimit      int
	RateLimit             int
	RateLimitWindow       time.Duration
	Idempotency           bool
	IdempotencyMaxEntries int
	IdempotencyTTL        time.Duration
	TrustedProxies        []netip.Prefix
	PublicCacheMaxAge     time.Duration
	DeprecationAt         time.Time
	SunsetAt              time.Time
	SunsetLink            string
	HTTPMiddleware        func(http.Handler) http.Handler
}

func (f Features) isSet() bool {
	return f.PreAuthRateLimit != 0 || f.RateLimit != 0 || f.RateLimitWindow != 0 ||
		f.Idempotency || f.IdempotencyMaxEntries != 0 || f.IdempotencyTTL != 0 ||
		len(f.TrustedProxies) > 0 || f.PublicCacheMaxAge != 0 ||
		!f.DeprecationAt.IsZero() || !f.SunsetAt.IsZero() || f.SunsetLink != "" ||
		f.HTTPMiddleware != nil
}

// Options customizes the unified Default surface stack.
type Options struct {
	AuthVerifier   httpsec.AuthVerifier
	RequiredScopes []string
	AuthServers    []string
	MCPServerName  string
	Features       Features
	Extra          []cli.Surface
}

// Option mutates Options when composing surfaces via Default, Execute, or Main.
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
		if src.Features.isSet() {
			o.Features = src.Features
			o.Features.TrustedProxies = slices.Clone(src.Features.TrustedProxies)
		}
		if len(src.Extra) > 0 {
			o.Extra = append(o.Extra, src.Extra...)
		}
	}
}

// WithAuthVerifier configures a unified httpsec.AuthVerifier shared across
// MCP HTTP, HTTP api-agent, and HTTP api-native surfaces.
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

// WithFeatures enables opt-in HTTP server features (pre-auth rate limiting,
// post-auth rate limiting, idempotency, trusted proxy CIDRs) by default.
func WithFeatures(f Features) Option {
	return func(o *Options) {
		o.Features = f
		o.Features.TrustedProxies = slices.Clone(f.TrustedProxies)
	}
}

// WithExtraSurfaces appends custom caller-defined cli.Surface implementations.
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

// Default returns UAI's complete out-of-the-box surface stack: agent-first CLI,
// MCP (stdio + Streamable HTTP), HTTP api-agent, HTTP api-native proxy, and
// UTCP manual export, plus any extra caller-provided surfaces.
func Default(opts ...Option) []cli.Surface {
	cfg := resolveOptions(opts)
	list := make([]cli.Surface, 0, 5+len(cfg.Extra))
	list = append(list,
		cli.NewSurface(),
		NewMCPSurface(MCPSurfaceOptions{
			AuthVerifier:   cfg.AuthVerifier,
			RequiredScopes: cfg.RequiredScopes,
			AuthServers:    cfg.AuthServers,
			ServerName:     cfg.MCPServerName,
		}),
		NewHTTPAPISurface(HTTPAPISurfaceOptions{
			AuthVerifier:   cfg.AuthVerifier,
			RequiredScopes: cfg.RequiredScopes,
			AuthServers:    cfg.AuthServers,
			Features:       cfg.Features,
		}),
		NewProxySurface(ProxySurfaceOptions{
			AuthVerifier:   cfg.AuthVerifier,
			RequiredScopes: cfg.RequiredScopes,
			Features:       cfg.Features,
		}),
		NewUTCPSurface(),
	)
	list = append(list, cfg.Extra...)
	return list
}

// Execute runs app with UAI's full out-of-the-box surface stack and returns
// the semantic CLI exit code.
func Execute(ctx context.Context, app *uai.App, args []string, ioCfg cli.IO, opts ...Option) int {
	return cli.Execute(ctx, app, args, ioCfg, Default(opts...)...)
}

// Main is the one-line binary entrypoint for downstream UAI repositories:
// ignores SIGPIPE, installs graceful SIGINT/SIGTERM cancellation, mounts all
// default surfaces, and returns the semantic exit code.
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

// MCPSurfaceOptions customizes the mounted `mcp` protocol group.
type MCPSurfaceOptions struct {
	AuthVerifier   httpsec.AuthVerifier
	RequiredScopes []string
	AuthServers    []string
	ServerName     string
}

type mcpSurface struct {
	opts MCPSurfaceOptions
}

// NewMCPSurface mounts `<tool> mcp stdio` and `<tool> mcp http` onto cli.
func NewMCPSurface(opts MCPSurfaceOptions) cli.Surface {
	return &mcpSurface{opts: opts}
}

func (*mcpSurface) Name() string    { return "mcp" }
func (*mcpSurface) Summary() string { return "MCP server over stdio and Streamable HTTP" }

func (s *mcpSurface) Commands(rt *cli.Runtime) ([]*ufcli.Command, error) {
	httpFlags := append([]ufcli.Flag{
		&ufcli.StringFlag{Name: "listen", Value: "127.0.0.1:8080", Usage: "Listen address (defaults to loopback)"},
		&ufcli.StringFlag{Name: "mode", Value: string(uaimcp.ModeStatelessJSON), Usage: "HTTP mode: stateless-json, streamable-sse, or stateful"},
		&ufcli.StringFlag{Name: "public-url", Usage: "Explicit canonical external base URL"},
		&ufcli.StringSliceFlag{Name: "allowed-host", Usage: "Allowed Host header values"},
		&ufcli.BoolFlag{Name: "allow-mutations", Usage: "Expose mutating operations over HTTP MCP"},
		&ufcli.BoolFlag{Name: "allow-unauthenticated", Usage: "Permit non-loopback unauthenticated MCP strictly for read-only zero-secret apps"},
	}, serverAuthFlags()...)

	return []*ufcli.Command{
		{
			Name:     "mcp",
			Category: "Protocols",
			Usage:    "Run Model Context Protocol (MCP) server over stdio or Streamable HTTP",
			Commands: []*ufcli.Command{
				{
					Name:  "stdio",
					Usage: "Run MCP server over stdin/stdout (stdout strictly protocol-only)",
					Flags: []ufcli.Flag{
						&ufcli.BoolFlag{Name: "allow-mutations", Usage: "Expose mutating operations over stdio MCP"},
					},
					Action: func(ctx context.Context, c *ufcli.Command) error {
						srv, err := uaimcp.NewServer(rt.App, uaimcp.ServerOptions{
							AllowMutations: c.Bool("allow-mutations"),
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
				{
					Name:  "http",
					Usage: "Run MCP server over Streamable HTTP (2026-07-28 & 2025-11-25)",
					Flags: httpFlags,
					Action: func(ctx context.Context, c *ufcli.Command) error {
						rt.EnableServerLogging(c)
						handler, err := s.buildMCPHTTPMux(rt, c)
						if err != nil {
							return err
						}
						return cli.ServeHTTP(ctx, c.String("listen"), handler)
					},
				},
			},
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

	aiCat, err := srv.RenderAICatalog(pub)
	if err != nil {
		return err
	}
	mux.Handle("GET /.well-known/ai-catalog.json", httpsec.Harden(guardOpts, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write(aiCat)
	})))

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
	Features       Features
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
	return "Curated agent HTTP API (OpenAPI 3.1.0, .well-known, llms.txt, UTCP)"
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
		serverFeatureFlags(s.opts.Features),
	)

	return []*ufcli.Command{
		{
			Name:     "api",
			Category: "Protocols",
			Usage:    "Run UAI HTTP API servers (agent and native proxy)",
			Commands: []*ufcli.Command{
				{
					Name:  "agent",
					Usage: "Run curated OpenAPI 3.1.0 + .well-known + llms.txt + UTCP agent HTTP API",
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
	feat, err := resolveCLIFeatures(c, s.opts.Features)
	if err != nil {
		return nil, err
	}
	cfg := httpapi.Config{
		ListenAddr:     c.String("listen"),
		AllowedHosts:   c.StringSlice("allowed-host"),
		AllowedOrigins: c.StringSlice("allowed-origin"),
		PublicURL:      c.String("public-url"),
		TrustedProxies: feat.TrustedProxies,
		AllowMutations: c.Bool("allow-mutations"),
		AuthVerifier:   resolved.verifier,
		AuthServers:    resolved.authServers,
		RequiredScopes: resolved.requiredScopes,
		Logger:         rt.Logger,
		Redactor:       rt.Redactor,
		Secrets:        rt.Secrets,
	}
	if feat.PreAuthRateLimit > 0 {
		cfg.PreAuthRateLimiter = httpapi.NewMemoryRateLimiter(feat.PreAuthRateLimit, feat.RateLimitWindow)
	}
	if feat.RateLimit > 0 {
		cfg.RateLimiter = httpapi.NewMemoryRateLimiter(feat.RateLimit, feat.RateLimitWindow)
	}
	if feat.Idempotency {
		cfg.IdempotencyStore = httpapi.NewMemoryIdempotencyStore(feat.IdempotencyMaxEntries, feat.IdempotencyTTL)
	}
	extMW, err := buildFeatureMiddleware(feat, resolved.verifier == nil)
	if err != nil {
		return nil, err
	}
	cfg.ExternalMiddleware = extMW
	if c.Bool("mount-mcp") {
		mounts, err := buildMCPMounts(rt, c, resolved)
		if err != nil {
			return nil, err
		}
		cfg.Mounts = mounts
	}
	return httpapi.NewHandler(rt.App, cfg)
}

func buildFeatureMiddleware(feat Features, allowPublicCache bool) (func(http.Handler) http.Handler, error) {
	var chain []func(http.Handler) http.Handler
	if !feat.DeprecationAt.IsZero() || !feat.SunsetAt.IsZero() || strings.TrimSpace(feat.SunsetLink) != "" {
		lifecycleMW, err := httpsec.LifecycleHeaders(feat.DeprecationAt, feat.SunsetAt, feat.SunsetLink)
		if err != nil {
			return nil, err
		}
		chain = append(chain, lifecycleMW)
	}
	if allowPublicCache && feat.PublicCacheMaxAge > 0 {
		if cacheMW := httpsec.PublicCacheMiddleware(feat.PublicCacheMaxAge); cacheMW != nil {
			chain = append(chain, cacheMW)
		}
	}
	if feat.HTTPMiddleware != nil {
		chain = append(chain, feat.HTTPMiddleware)
	}
	if len(chain) == 0 {
		return func(next http.Handler) http.Handler { return next }, nil
	}
	return func(next http.Handler) http.Handler {
		h := next
		for _, mw := range slices.Backward(chain) {
			h = mw(h)
		}
		return h
	}, nil
}

func buildMCPMounts(rt *cli.Runtime, c *ufcli.Command, resolved resolvedAuth) ([]httpapi.HTTPMount, error) {
	pub := strings.TrimSpace(c.String("public-url"))
	srv, err := uaimcp.NewServer(rt.App, uaimcp.ServerOptions{
		AllowMutations: c.Bool("allow-mutations"),
		PublicURL:      pub,
		AuthEnabled:    resolved.verifier != nil || len(resolved.authServers) > 0,
		Logger:         rt.Logger,
		Redactor:       rt.Redactor,
		Secrets:        rt.Secrets,
	})
	if err != nil {
		return nil, err
	}
	h, err := srv.NewHTTPHandler(uaimcp.HTTPConfig{
		ListenAddr:           c.String("listen"),
		AllowedHosts:         c.StringSlice("allowed-host"),
		AllowedOrigins:       c.StringSlice("allowed-origin"),
		PublicURL:            pub,
		AllowUnauthenticated: resolved.verifier == nil,
		AuthVerifier:         resolved.verifier,
		RequiredScopes:       resolved.requiredScopes,
		AuthServers:          resolved.authServers,
		PreGuarded:           true,
		Logger:               rt.Logger,
		Mode:                 uaimcp.ModeStatelessJSON,
	})
	if err != nil {
		return nil, err
	}
	publicReadOnly := !c.Bool("allow-mutations") && !rt.App.HasDeclaredSecrets()
	mcpMount := httpapi.HTTPMount{
		Pattern:       "/mcp",
		Handler:       h,
		PreAuth:       resolved.verifier != nil || publicReadOnly,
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

// ProxySurfaceOptions customizes the mounted `api native` proxy command.
type ProxySurfaceOptions struct {
	AuthVerifier   httpsec.AuthVerifier
	RequiredScopes []string
	Features       Features
}

type proxySurface struct {
	opts ProxySurfaceOptions
}

// NewProxySurface mounts `<tool> api native` (hardened pass-through reverse
// proxy) merged cleanly under the `api` command group by cli.
func NewProxySurface(opts ProxySurfaceOptions) cli.Surface {
	return &proxySurface{opts: opts}
}

func (*proxySurface) Name() string { return "api-native" }
func (*proxySurface) Summary() string {
	return "Hardened reverse proxy pass-through to declared upstream origins"
}

func (s *proxySurface) Commands(rt *cli.Runtime) ([]*ufcli.Command, error) {
	nativeFlags := slices.Concat(
		[]ufcli.Flag{
			&ufcli.StringFlag{Name: "listen", Value: "127.0.0.1:8081", Usage: "Listen address (defaults to loopback)"},
			&ufcli.StringSliceFlag{Name: "allowed-host", Usage: "Allowed Host header values"},
			&ufcli.BoolFlag{Name: "allow-mutations", Usage: "Allow non-GET/HEAD methods through api-native"},
		},
		serverAuthFlags(),
		proxyFeatureFlags(s.opts.Features),
	)

	return []*ufcli.Command{
		{
			Name:     "api",
			Category: "Protocols",
			Usage:    "Run UAI HTTP API servers (agent and native proxy)",
			Commands: []*ufcli.Command{
				{
					Name:  "native",
					Usage: "Run hardened pass-through reverse proxy for declared upstream origins",
					Flags: nativeFlags,
					Action: func(ctx context.Context, c *ufcli.Command) error {
						rt.EnableServerLogging(c)
						h, err := s.buildProxyHandler(rt, c) //nolint:contextcheck // constructs a stateless http.Handler; per-request Rewrite reads pr.In.Context()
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

func (s *proxySurface) buildProxyHandler(rt *cli.Runtime, c *ufcli.Command) (http.Handler, error) {
	resolved, err := resolveCLIAuth(c, s.opts.AuthVerifier, nil, s.opts.RequiredScopes)
	if err != nil {
		return nil, err
	}
	feat, err := resolveCLIFeatures(c, s.opts.Features)
	if err != nil {
		return nil, err
	}
	cfg := httpapi.ProxyConfig{
		ListenAddr:     c.String("listen"),
		AllowedHosts:   c.StringSlice("allowed-host"),
		AllowedOrigins: c.StringSlice("allowed-origin"),
		TrustedProxies: feat.TrustedProxies,
		AllowMutations: c.Bool("allow-mutations"),
		AuthVerifier:   resolved.verifier,
		RequiredScopes: resolved.requiredScopes,
		Logger:         rt.Logger,
		Origins:        rt.App.Origins,
		Secrets:        rt.Secrets,
	}
	if feat.PreAuthRateLimit > 0 {
		cfg.PreAuthRateLimiter = httpapi.NewMemoryRateLimiter(feat.PreAuthRateLimit, feat.RateLimitWindow)
	}
	h, err := httpapi.NewProxyHandler(cfg)
	if err != nil {
		return nil, err
	}
	extMW, err := buildFeatureMiddleware(feat, false)
	if err != nil {
		return nil, err
	}
	return extMW(h), nil
}

type utcpSurface struct{}

// NewUTCPSurface mounts `<tool> utcp` emitting a deterministic UTCP JSON manual.
func NewUTCPSurface() cli.Surface { return &utcpSurface{} }

func (*utcpSurface) Name() string { return "utcp" }
func (*utcpSurface) Summary() string {
	return "Universal Tool Calling Protocol (UTCP) JSON manual export"
}

func (*utcpSurface) Commands(rt *cli.Runtime) ([]*ufcli.Command, error) {
	return []*ufcli.Command{
		{
			Name:     "utcp",
			Category: "Protocols",
			Usage:    "Emit a deterministic UTCP JSON manual for direct tool calling",
			Flags: []ufcli.Flag{
				&ufcli.StringFlag{Name: "base-url", Usage: "Base HTTP URL for http call templates (omit for CLI call templates)"},
				&ufcli.BoolFlag{Name: "allow-mutations", Usage: "Include mutating operations in the emitted UTCP manual"},
			},
			Action: func(_ context.Context, c *ufcli.Command) error {
				raw, err := manifest.GenerateUTCPManual(rt.App, c.String("base-url"), c.Bool("allow-mutations"))
				if err != nil {
					return err
				}
				_, err = rt.Stdout.Write(raw)
				return err
			},
		},
	}, nil
}
