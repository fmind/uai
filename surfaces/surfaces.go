// Package surfaces composes UAI's complete out-of-the-box surface stack
// (CLI, MCP, HTTP api-agent, HTTP api-native, and UTCP) while keeping
// transport/cli free of protocol dependencies. Downstream binaries can wire
// every surface in one line via surfaces.Main(app).
package surfaces

import (
	"context"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	ufcli "github.com/urfave/cli/v3"

	"github.com/fmind/uai"
	"github.com/fmind/uai/httpsec"
	"github.com/fmind/uai/runner"
	"github.com/fmind/uai/transport/cli"
	"github.com/fmind/uai/transport/httpapi"
	uaimcp "github.com/fmind/uai/transport/mcp"
	"github.com/fmind/uai/transport/proxy"
	"github.com/fmind/uai/transport/utcp"
)

// MCPSurfaceOptions customizes the mounted `mcp` protocol group.
type MCPSurfaceOptions struct {
	TokenVerifier  auth.TokenVerifier
	RequiredScopes []string
	AuthServers    []string
	ServerName     string
}

// Options customizes the unified Default surface stack.
type Options struct {
	MCP         MCPSurfaceOptions
	HTTPAPIAuth httpapi.AuthVerifier
	ProxyAuth   proxy.AuthVerifier
	Extra       []runner.Surface
}

// Default returns UAI's complete out-of-the-box surface stack: agent-first CLI,
// MCP (stdio + Streamable HTTP), HTTP api-agent, HTTP api-native proxy, and
// UTCP manual export, plus any extra caller-provided surfaces.
func Default(opts ...Options) []runner.Surface {
	var cfg Options
	if len(opts) > 0 {
		cfg = opts[0]
	}
	list := make([]runner.Surface, 0, 5+len(cfg.Extra))
	list = append(list,
		cli.NewSurface(),
		NewMCPSurface(cfg.MCP),
		NewHTTPAPISurface(cfg.HTTPAPIAuth),
		NewProxySurface(cfg.ProxyAuth),
		NewUTCPSurface(),
	)
	list = append(list, cfg.Extra...)
	return list
}

// Execute runs app with UAI's full out-of-the-box surface stack and returns
// the semantic CLI exit code.
func Execute(ctx context.Context, app *uai.App, args []string, ioCfg runner.IO, opts ...Options) int {
	return runner.Execute(ctx, app, args, ioCfg, Default(opts...)...)
}

// Main is the one-line binary entrypoint for downstream UAI repositories:
// ignores SIGPIPE, installs graceful SIGINT/SIGTERM cancellation, mounts all
// default surfaces, and returns the semantic exit code.
func Main(app *uai.App, opts ...Options) int {
	signal.Ignore(syscall.SIGPIPE)
	ctx, stop := runner.SignalContext()
	defer stop()
	return Execute(ctx, app, os.Args, runner.IO{
		Stdin:  os.Stdin,
		Stdout: os.Stdout,
		Stderr: os.Stderr,
	}, opts...)
}

type mcpSurface struct {
	opts MCPSurfaceOptions
}

// NewMCPSurface mounts `<tool> mcp stdio` and `<tool> mcp http` onto runner.
func NewMCPSurface(opts MCPSurfaceOptions) runner.Surface {
	return &mcpSurface{opts: opts}
}

func (*mcpSurface) Name() string    { return "mcp" }
func (*mcpSurface) Summary() string { return "MCP server over stdio and Streamable HTTP" }

func (s *mcpSurface) Commands(rt *runner.Runtime) ([]*ufcli.Command, error) {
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
						return runner.ServeHTTP(ctx, c.String("listen"), handler)
					},
				},
			},
		},
	}, nil
}

func (s *mcpSurface) buildMCPHTTPMux(rt *runner.Runtime, c *ufcli.Command) (http.Handler, error) {
	resolved, err := resolveCLIAuth(c, s.opts.TokenVerifier, nil, nil, s.opts.AuthServers, s.opts.RequiredScopes)
	if err != nil {
		return nil, err
	}
	pub := strings.TrimSpace(c.String("public-url"))
	srv, err := uaimcp.NewServer(rt.App, uaimcp.ServerOptions{
		AllowMutations: c.Bool("allow-mutations"),
		PublicURL:      pub,
		ServerName:     s.opts.ServerName,
		AuthEnabled:    resolved.mcpVerifier != nil,
		AuthServers:    resolved.authServers,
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
		Mode:                 uaimcp.HTTPMode(c.String("mode")),
		ListenAddr:           c.String("listen"),
		AllowedHosts:         allowedHosts,
		AllowedOrigins:       allowedOrigins,
		PublicURL:            pub,
		AllowUnauthenticated: c.Bool("allow-unauthenticated"),
		TokenVerifier:        resolved.mcpVerifier,
		RequiredScopes:       resolved.requiredScopes,
		AuthServers:          resolved.authServers,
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
	guardOpts := httpsec.GuardOptions{AllowedHosts: allowedHosts, AllowedOrigins: allowedOrigins}
	card, err := srv.RenderServerCard(pub)
	if err != nil {
		return err
	}
	cardHandler := httpsec.BaselineHeadersMiddleware(httpsec.GuardHostAndOriginWithOptions(guardOpts, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/mcp-server-card+json; charset=utf-8")
		_, _ = w.Write(card)
	})))
	mux.Handle("GET /mcp/server-card", cardHandler)
	mux.Handle("GET /.well-known/mcp/server-card.json", cardHandler)

	aiCat, err := srv.RenderAICatalog(pub)
	if err != nil {
		return err
	}
	mux.Handle("GET /.well-known/ai-catalog.json", httpsec.BaselineHeadersMiddleware(httpsec.GuardHostAndOriginWithOptions(guardOpts, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write(aiCat)
	}))))

	if len(resolved.authServers) > 0 {
		prm, err := uaimcp.ProtectedResourceMetadataHandler(pub, resolved.authServers, resolved.requiredScopes)
		if err != nil {
			return err
		}
		mux.Handle("GET /.well-known/oauth-protected-resource", httpsec.GuardHostAndOriginWithOptions(guardOpts, prm))
	}
	return nil
}

type httpAPISurface struct {
	authVerifier httpapi.AuthVerifier
}

// NewHTTPAPISurface mounts `<tool> api agent` onto runner.
func NewHTTPAPISurface(authVerifier httpapi.AuthVerifier) runner.Surface {
	return &httpAPISurface{authVerifier: authVerifier}
}

func (*httpAPISurface) Name() string { return "api-agent" }
func (*httpAPISurface) Summary() string {
	return "Curated agent HTTP API (OpenAPI 3.1.0, .well-known, llms.txt, UTCP)"
}

func (s *httpAPISurface) Commands(rt *runner.Runtime) ([]*ufcli.Command, error) {
	agentFlags := append([]ufcli.Flag{
		&ufcli.StringFlag{Name: "listen", Value: "127.0.0.1:8080", Usage: "Listen address (defaults to loopback)"},
		&ufcli.StringFlag{Name: "public-url", Usage: "Explicit canonical external base URL"},
		&ufcli.StringSliceFlag{Name: "allowed-host", Usage: "Allowed Host header values"},
		&ufcli.BoolFlag{Name: "allow-mutations", Usage: "Expose mutating operations over HTTP"},
		&ufcli.BoolFlag{Name: "mount-mcp", Usage: "Co-mount stateless-json MCP endpoint at /mcp and Server Card"},
	}, serverAuthFlags()...)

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
						return runner.ServeHTTP(ctx, c.String("listen"), h)
					},
				},
			},
		},
	}, nil
}

func (s *httpAPISurface) buildHTTPAPIHandler(rt *runner.Runtime, c *ufcli.Command) (http.Handler, error) {
	resolved, err := resolveCLIAuth(c, nil, s.authVerifier, nil, nil, nil)
	if err != nil {
		return nil, err
	}
	cfg := httpapi.Config{
		ListenAddr:     c.String("listen"),
		AllowedHosts:   c.StringSlice("allowed-host"),
		AllowedOrigins: c.StringSlice("allowed-origin"),
		PublicURL:      c.String("public-url"),
		AllowMutations: c.Bool("allow-mutations"),
		AuthVerifier:   resolved.httpVerifier,
		AuthServers:    resolved.authServers,
		RequiredScopes: resolved.requiredScopes,
		Logger:         rt.Logger,
		Redactor:       rt.Redactor,
		Secrets:        rt.Secrets,
	}
	if c.Bool("mount-mcp") {
		mounts, err := buildMCPMounts(rt, c, resolved)
		if err != nil {
			return nil, err
		}
		cfg.Mounts = mounts
	}
	return httpapi.NewHandler(rt.App, cfg)
}

func buildMCPMounts(rt *runner.Runtime, c *ufcli.Command, resolved resolvedAuth) ([]httpapi.HTTPMount, error) {
	pub := strings.TrimSpace(c.String("public-url"))
	srv, err := uaimcp.NewServer(rt.App, uaimcp.ServerOptions{
		AllowMutations: c.Bool("allow-mutations"),
		PublicURL:      pub,
		AuthEnabled:    resolved.httpVerifier != nil || resolved.mcpVerifier != nil,
		AuthServers:    resolved.authServers,
		Logger:         rt.Logger,
		Redactor:       rt.Redactor,
		Secrets:        rt.Secrets,
	})
	if err != nil {
		return nil, err
	}
	mcpVerifier := resolved.mcpVerifier
	if mcpVerifier == nil && resolved.httpVerifier != nil {
		verifier := resolved.httpVerifier
		mcpVerifier = func(ctx context.Context, _ string, req *http.Request) (*auth.TokenInfo, error) {
			p, err := verifier(ctx, req)
			if err != nil {
				return nil, auth.ErrInvalidToken
			}
			return &auth.TokenInfo{
				UserID:     p.ID,
				Scopes:     p.Scopes,
				Expiration: time.Now().Add(time.Minute),
			}, nil
		}
	}
	h, err := srv.NewHTTPHandler(uaimcp.HTTPConfig{
		Mode:                 uaimcp.ModeStatelessJSON,
		ListenAddr:           c.String("listen"),
		AllowedHosts:         c.StringSlice("allowed-host"),
		AllowedOrigins:       c.StringSlice("allowed-origin"),
		PublicURL:            pub,
		AllowUnauthenticated: mcpVerifier == nil,
		TokenVerifier:        mcpVerifier,
		RequiredScopes:       resolved.requiredScopes,
		AuthServers:          resolved.authServers,
		PreGuarded:           true,
	})
	if err != nil {
		return nil, err
	}
	// PreAuth skips duplicate authMiddleware on /mcp while keeping RateLimiter active.
	mounts := []httpapi.HTTPMount{{
		Pattern:                "/mcp",
		Handler:                h,
		PreAuth:                mcpVerifier != nil,
		CatalogAnchor:          "/mcp",
		CatalogServiceDesc:     "/.well-known/mcp/server-card.json",
		CatalogServiceDescType: "application/mcp-server-card+json",
		LLMsTitle:              "MCP Server Card (SEP-2127)",
		LLMsHref:               "/mcp/server-card",
	}}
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

type proxySurface struct {
	authVerifier proxy.AuthVerifier
}

// NewProxySurface mounts `<tool> api native` (hardened pass-through reverse
// proxy) merged cleanly under the `api` command group by runner.
func NewProxySurface(authVerifier proxy.AuthVerifier) runner.Surface {
	return &proxySurface{authVerifier: authVerifier}
}

func (*proxySurface) Name() string { return "api-native" }
func (*proxySurface) Summary() string {
	return "Hardened reverse proxy pass-through to declared upstream origins"
}

func (s *proxySurface) Commands(rt *runner.Runtime) ([]*ufcli.Command, error) {
	nativeFlags := append([]ufcli.Flag{
		&ufcli.StringFlag{Name: "listen", Value: "127.0.0.1:8081", Usage: "Listen address (defaults to loopback)"},
		&ufcli.StringSliceFlag{Name: "allowed-host", Usage: "Allowed Host header values"},
		&ufcli.BoolFlag{Name: "allow-mutations", Usage: "Allow non-GET/HEAD methods through api-native"},
	}, serverAuthFlags()...)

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
						return runner.ServeHTTP(ctx, c.String("listen"), h)
					},
				},
			},
		},
	}, nil
}

func (s *proxySurface) buildProxyHandler(rt *runner.Runtime, c *ufcli.Command) (http.Handler, error) {
	resolved, err := resolveCLIAuth(c, nil, nil, s.authVerifier, nil, nil)
	if err != nil {
		return nil, err
	}
	return proxy.NewHandler(proxy.Config{
		Origins:        rt.App.Origins,
		ListenAddr:     c.String("listen"),
		AllowedHosts:   c.StringSlice("allowed-host"),
		AllowedOrigins: c.StringSlice("allowed-origin"),
		AllowMutations: c.Bool("allow-mutations"),
		Secrets:        rt.Secrets,
		AuthVerifier:   resolved.proxyVerifier,
		Logger:         rt.Logger,
	})
}

type utcpSurface struct{}

// NewUTCPSurface mounts `<tool> utcp` emitting a deterministic UTCP JSON manual.
func NewUTCPSurface() runner.Surface { return &utcpSurface{} }

func (*utcpSurface) Name() string { return "utcp" }
func (*utcpSurface) Summary() string {
	return "Universal Tool Calling Protocol (UTCP) JSON manual export"
}

func (*utcpSurface) Commands(rt *runner.Runtime) ([]*ufcli.Command, error) {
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
				raw, err := utcp.GenerateManual(rt.App, c.String("base-url"), c.Bool("allow-mutations"))
				if err != nil {
					return err
				}
				_, err = rt.Stdout.Write(raw)
				return err
			},
		},
	}, nil
}
