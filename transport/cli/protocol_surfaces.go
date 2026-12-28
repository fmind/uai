package cli

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	ufcli "github.com/urfave/cli/v3"

	"github.com/fmind/uai"
	"github.com/fmind/uai/internal/httpsec"
	"github.com/fmind/uai/runner"
	"github.com/fmind/uai/transport/httpapi"
	uaimcp "github.com/fmind/uai/transport/mcp"
	"github.com/fmind/uai/transport/proxy"
)

// MCPSurfaceOptions customizes the mounted `mcp` protocol group.
type MCPSurfaceOptions struct {
	TokenVerifier  auth.TokenVerifier
	RequiredScopes []string
	AuthServers    []string
}

type mcpSurface struct {
	opts MCPSurfaceOptions
}

// NewMCPSurface mounts `<tool> mcp stdio` and `<tool> mcp http` onto runner
// while keeping transport/mcp free of urfave/cli/v3.
func NewMCPSurface(opts MCPSurfaceOptions) runner.Surface {
	return &mcpSurface{opts: opts}
}

func (*mcpSurface) Name() string    { return "mcp" }
func (*mcpSurface) Summary() string { return "MCP server over stdio and Streamable HTTP" }

func (s *mcpSurface) Commands(rt *runner.Runtime) ([]*ufcli.Command, error) {
	return []*ufcli.Command{
		{
			Name:  "mcp",
			Usage: "Run Model Context Protocol (MCP) server over stdio or Streamable HTTP",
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
					Flags: []ufcli.Flag{
						&ufcli.StringFlag{Name: "listen", Value: "127.0.0.1:8080", Usage: "Listen address (defaults to loopback)"},
						&ufcli.StringFlag{Name: "mode", Value: string(uaimcp.ModeStatelessJSON), Usage: "HTTP mode: stateless-json, streamable-sse, or stateful"},
						&ufcli.StringFlag{Name: "public-url", Usage: "Explicit canonical external base URL"},
						&ufcli.StringSliceFlag{Name: "allowed-host", Usage: "Allowed Host header values"},
						&ufcli.BoolFlag{Name: "allow-mutations", Usage: "Expose mutating operations over HTTP MCP"},
					},
					Action: func(ctx context.Context, c *ufcli.Command) error {
						handler, err := s.buildMCPHTTPMux(rt, c)
						if err != nil {
							return err
						}
						return serveGraceful(ctx, c.String("listen"), handler)
					},
				},
			},
		},
	}, nil
}

func (s *mcpSurface) buildMCPHTTPMux(rt *runner.Runtime, c *ufcli.Command) (http.Handler, error) {
	srv, err := uaimcp.NewServer(rt.App, uaimcp.ServerOptions{
		AllowMutations: c.Bool("allow-mutations"),
		PublicURL:      c.String("public-url"),
		Logger:         rt.Logger,
		Redactor:       rt.Redactor,
		Secrets:        rt.Secrets,
	})
	if err != nil {
		return nil, err
	}
	allowedHosts := c.StringSlice("allowed-host")
	pub := strings.TrimSpace(c.String("public-url"))
	h, err := srv.NewHTTPHandler(uaimcp.HTTPConfig{
		Mode:           uaimcp.HTTPMode(c.String("mode")),
		ListenAddr:     c.String("listen"),
		AllowedHosts:   allowedHosts,
		PublicURL:      pub,
		TokenVerifier:  s.opts.TokenVerifier,
		RequiredScopes: s.opts.RequiredScopes,
		AuthServers:    s.opts.AuthServers,
	})
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.Handle("/mcp", h)
	if pub != "" {
		card, err := srv.RenderServerCard(pub)
		if err != nil {
			return nil, err
		}
		cardHandler := httpsec.BaselineHeadersMiddleware(httpsec.GuardHostAndOrigin(allowedHosts, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/mcp-server-card+json; charset=utf-8")
			_, _ = w.Write(card)
		})))
		mux.Handle("GET /mcp/server-card", cardHandler)
		mux.Handle("GET /.well-known/mcp/server-card.json", cardHandler)
		if len(s.opts.AuthServers) > 0 {
			prm, err := uaimcp.ProtectedResourceMetadataHandler(pub, s.opts.AuthServers, s.opts.RequiredScopes)
			if err != nil {
				return nil, err
			}
			mux.Handle("GET /.well-known/oauth-protected-resource", httpsec.GuardHostAndOrigin(allowedHosts, prm))
		}
	}
	return mux, nil
}

type httpAPISurface struct {
	authVerifier httpapi.AuthVerifier
}

// NewHTTPAPISurface mounts `<tool> api agent` onto runner while keeping
// transport/httpapi free of urfave/cli/v3.
func NewHTTPAPISurface(authVerifier httpapi.AuthVerifier) runner.Surface {
	return &httpAPISurface{authVerifier: authVerifier}
}

func (*httpAPISurface) Name() string { return "api-agent" }
func (*httpAPISurface) Summary() string {
	return "Curated agent HTTP API (OpenAPI 3.1.0, .well-known, llms.txt)"
}

func (s *httpAPISurface) Commands(rt *runner.Runtime) ([]*ufcli.Command, error) {
	return []*ufcli.Command{
		{
			Name:  "api",
			Usage: "Run UAI HTTP API servers (agent or opt-in native proxy)",
			Commands: []*ufcli.Command{
				{
					Name:  "agent",
					Usage: "Run curated OpenAPI 3.1.0 + .well-known + llms.txt agent HTTP API",
					Flags: []ufcli.Flag{
						&ufcli.StringFlag{Name: "listen", Value: "127.0.0.1:8080", Usage: "Listen address (defaults to loopback)"},
						&ufcli.StringFlag{Name: "public-url", Usage: "Explicit canonical external base URL"},
						&ufcli.StringSliceFlag{Name: "allowed-host", Usage: "Allowed Host header values"},
						&ufcli.BoolFlag{Name: "allow-mutations", Usage: "Expose mutating operations over HTTP"},
						&ufcli.BoolFlag{Name: "mount-mcp", Usage: "Co-mount stateless-json MCP endpoint at /mcp and Server Card"},
					},
					Action: func(ctx context.Context, c *ufcli.Command) error {
						cfg := httpapi.Config{
							ListenAddr:     c.String("listen"),
							AllowedHosts:   c.StringSlice("allowed-host"),
							PublicURL:      c.String("public-url"),
							AllowMutations: c.Bool("allow-mutations"),
							AuthVerifier:   s.authVerifier,
							Logger:         rt.Logger,
							Redactor:       rt.Redactor,
							Secrets:        rt.Secrets,
						}
						if c.Bool("mount-mcp") {
							mounts, err := buildMCPMounts(rt, c, s.authVerifier)
							if err != nil {
								return err
							}
							cfg.Mounts = mounts
						}
						h, err := httpapi.NewHandler(rt.App, cfg)
						if err != nil {
							return err
						}
						return serveGraceful(ctx, c.String("listen"), h)
					},
				},
			},
		},
	}, nil
}

func buildMCPMounts(rt *runner.Runtime, c *ufcli.Command, verifier httpapi.AuthVerifier) ([]httpapi.HTTPMount, error) {
	srv, err := uaimcp.NewServer(rt.App, uaimcp.ServerOptions{
		AllowMutations: c.Bool("allow-mutations"),
		PublicURL:      c.String("public-url"),
		Logger:         rt.Logger,
		Redactor:       rt.Redactor,
		Secrets:        rt.Secrets,
	})
	if err != nil {
		return nil, err
	}
	var mcpVerifier auth.TokenVerifier
	if verifier != nil {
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
		Mode:          uaimcp.ModeStatelessJSON,
		ListenAddr:    c.String("listen"),
		AllowedHosts:  c.StringSlice("allowed-host"),
		PublicURL:     c.String("public-url"),
		TokenVerifier: mcpVerifier,
		PreGuarded:    true,
	})
	if err != nil {
		return nil, err
	}
	// When verifier is bridged into mcpVerifier, PreAuth avoids duplicate verification
	// while ensuring auth.TokenInfo is populated in ctx for per-op MCP scope checks.
	mounts := []httpapi.HTTPMount{{
		Pattern:                "/mcp",
		Handler:                h,
		PreAuth:                verifier != nil,
		CatalogAnchor:          "/mcp",
		CatalogServiceDesc:     "/.well-known/mcp/server-card.json",
		CatalogServiceDescType: "application/mcp-server-card+json",
	}}
	if pub := strings.TrimSpace(c.String("public-url")); pub != "" {
		card, err := srv.RenderServerCard(pub)
		if err != nil {
			return nil, err
		}
		cardHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/mcp-server-card+json; charset=utf-8")
			_, _ = w.Write(card)
		})
		mounts = append(mounts,
			httpapi.HTTPMount{Pattern: "GET /mcp/server-card", Handler: cardHandler, PreAuth: true},
			httpapi.HTTPMount{Pattern: "GET /.well-known/mcp/server-card.json", Handler: cardHandler, PreAuth: true},
		)
	}
	return mounts, nil
}

type proxySurface struct {
	authVerifier proxy.AuthVerifier
}

// NewProxySurface mounts `<tool> api native` (opt-in hardened pass-through proxy)
// merged cleanly under the `api` command group by runner.
func NewProxySurface(authVerifier proxy.AuthVerifier) runner.Surface {
	return &proxySurface{authVerifier: authVerifier}
}

func (*proxySurface) Name() string    { return "api-native" }
func (*proxySurface) Summary() string { return "Opt-in hardened pass-through upstream reverse proxy" }

func (s *proxySurface) Commands(rt *runner.Runtime) ([]*ufcli.Command, error) {
	return []*ufcli.Command{
		{
			Name:  "api",
			Usage: "Run UAI HTTP API servers (agent or opt-in native proxy)",
			Commands: []*ufcli.Command{
				{
					Name:  "native",
					Usage: "Run opt-in hardened pass-through reverse proxy to declared upstream origins",
					Flags: []ufcli.Flag{
						&ufcli.StringFlag{Name: "listen", Value: "127.0.0.1:8081", Usage: "Listen address (defaults to loopback)"},
						&ufcli.StringSliceFlag{Name: "allowed-host", Usage: "Allowed Host header values"},
						&ufcli.BoolFlag{Name: "allow-mutations", Usage: "Allow non-GET/HEAD methods through the proxy"},
					},
					Action: func(ctx context.Context, c *ufcli.Command) error {
						h, err := s.buildProxyHandler(rt, c) //nolint:contextcheck // ReverseProxy.Rewrite reads per-request pr.In.Context()
						if err != nil {
							return err
						}
						return serveGraceful(ctx, c.String("listen"), h)
					},
				},
			},
		},
	}, nil
}

func (s *proxySurface) buildProxyHandler(rt *runner.Runtime, c *ufcli.Command) (http.Handler, error) {
	return proxy.NewHandler(proxy.Config{
		Origins:        rt.App.Origins,
		ListenAddr:     c.String("listen"),
		AllowedHosts:   c.StringSlice("allowed-host"),
		AllowMutations: c.Bool("allow-mutations"),
		Secrets:        rt.Secrets,
		AuthVerifier:   s.authVerifier,
		Logger:         rt.Logger,
	})
}

func serveGraceful(ctx context.Context, addr string, h http.Handler) error {
	if strings.TrimSpace(addr) == "" {
		return uai.UsageError("--listen address must not be empty")
	}
	srv := httpsec.NewServer(addr, h)
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ListenAndServe()
	}()
	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return nil
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return uai.RuntimeError("HTTP server exited with error", err)
	}
}
