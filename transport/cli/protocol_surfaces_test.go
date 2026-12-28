package cli

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	ufcli "github.com/urfave/cli/v3"

	"github.com/fmind/uai"
	"github.com/fmind/uai/runner"
	"github.com/fmind/uai/transport/httpapi"
)

func TestProtocolSurfacesMountAndMerge(t *testing.T) {
	t.Parallel()

	type pingIn struct {
		Msg string `json:"msg,omitzero"`
	}
	type pingOut struct {
		Reply string `json:"reply"`
	}
	app := uai.NewApp("proto", "0.1.0", "Protocol surface test")
	app.Origins = []uai.Origin{{Name: "api", BaseURL: "https://api.example.com/v1"}}
	if err := uai.Handle(app, uai.OpSpec[pingIn, pingOut]{
		ID:          "items.ping",
		Summary:     "Ping items",
		CLIPath:     []string{"items", "ping"},
		HTTPMethod:  http.MethodGet,
		HTTPPath:    "/v1/ping",
		Annotations: uai.ReadOnlyAnnotations(),
	}, func(_ context.Context, in pingIn) (pingOut, error) {
		return pingOut{Reply: "pong:" + in.Msg}, nil
	}); err != nil {
		t.Fatal(err)
	}

	mcpSurf := NewMCPSurface(MCPSurfaceOptions{
		AuthServers:    []string{"https://auth.example.com"},
		RequiredScopes: []string{"items:read"},
		TokenVerifier: func(_ context.Context, _ string, _ *http.Request) (*auth.TokenInfo, error) {
			return &auth.TokenInfo{UserID: "u1", Scopes: []string{"items:read"}, Expiration: time.Now().Add(time.Hour)}, nil
		},
	})
	apiSurf := NewHTTPAPISurface(func(_ context.Context, _ *http.Request) (httpapi.Principal, error) {
		return httpapi.Principal{ID: "u1"}, nil
	})
	proxySurf := NewProxySurface(func(_ context.Context, _ *http.Request) error { return nil })

	for _, surf := range []runner.Surface{mcpSurf, apiSurf, proxySurf} {
		if surf.Name() == "" || surf.Summary() == "" {
			t.Fatalf("surface %T missing Name or Summary", surf)
		}
	}

	// Verify api group merges both `agent` and `native` subcommands cleanly.
	var out, errBuf bytes.Buffer
	code := runner.Execute(t.Context(), app, []string{"proto", "api", "--help"}, runner.IO{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf}, NewSurface(), mcpSurf, apiSurf, proxySurf)
	if code != 0 || !strings.Contains(out.String(), "agent") || !strings.Contains(out.String(), "native") {
		t.Fatalf("expected merged api subcommands, code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = runner.Execute(t.Context(), app, []string{"proto", "mcp", "--help"}, runner.IO{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf}, NewSurface(), mcpSurf, apiSurf, proxySurf)
	if code != 0 || !strings.Contains(out.String(), "stdio") || !strings.Contains(out.String(), "http") {
		t.Fatalf("expected mcp subcommands, code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// Verify mcp http, api agent --mount-mcp, and api native start and shut down gracefully on canceled context.
	for _, argv := range [][]string{
		{"proto", "mcp", "http", "--listen", "127.0.0.1:0", "--public-url", "https://api.example.com"},
		{"proto", "api", "agent", "--listen", "127.0.0.1:0", "--public-url", "https://api.example.com", "--mount-mcp"},
		{"proto", "api", "native", "--listen", "127.0.0.1:0"},
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		var bOut, bErr bytes.Buffer
		c := runner.Execute(ctx, app, argv, runner.IO{Stdin: strings.NewReader(""), Stdout: &bOut, Stderr: &bErr}, NewSurface(), mcpSurf, apiSurf, proxySurf)
		cancel()
		if c != 0 {
			t.Fatalf("command %v failed with code %d: err=%s", argv, c, bErr.String())
		}
	}

	// Invalid listen address surfaces a runtime error cleanly.
	var bOut, bErr bytes.Buffer
	if code := runner.Execute(t.Context(), app, []string{"proto", "api", "agent", "--listen", "127.0.0.1:99999"}, runner.IO{Stdin: strings.NewReader(""), Stdout: &bOut, Stderr: &bErr}, NewSurface(), apiSurf); code != 1 {
		t.Fatalf("expected runtime error code 1 for invalid port, got %d", code)
	}
	// Empty --listen fails closed with usage error (never binds :80 on all interfaces).
	if code := runner.Execute(t.Context(), app, []string{"proto", "api", "agent", "--listen", ""}, runner.IO{Stdin: strings.NewReader(""), Stdout: &bOut, Stderr: &bErr}, NewSurface(), apiSurf); code != uai.ExitUsage {
		t.Fatalf("expected usage error code 2 for empty --listen, got %d", code)
	}
}

func TestCoMountedMCPEnforcesScopesAndNoStore(t *testing.T) {
	t.Parallel()

	type writeIn struct {
		Name string `json:"name"`
	}
	type writeOut struct {
		OK bool `json:"ok"`
	}
	app := uai.NewApp("comount", "0.1.0", "Co-mount scope test")
	if err := uai.Handle(app, uai.OpSpec[writeIn, writeOut]{
		ID:          "items.write",
		Summary:     "Write item",
		CLIPath:     []string{"items", "write"},
		HTTPMethod:  http.MethodPost,
		HTTPPath:    "/v1/items",
		Annotations: uai.MutatingAnnotations(false, false),
		Auth:        uai.AuthSpec{Mode: uai.AuthRequired, Scopes: []string{"items:write"}},
	}, func(_ context.Context, _ writeIn) (writeOut, error) {
		return writeOut{OK: true}, nil
	}); err != nil {
		t.Fatal(err)
	}

	authFn := func(_ context.Context, r *http.Request) (httpapi.Principal, error) {
		if r.Header.Get("Authorization") == "Bearer read-only" {
			return httpapi.Principal{ID: "reader", Scopes: []string{"items:read"}}, nil
		}
		return httpapi.Principal{}, httpapi.ErrInvalidPrincipal
	}
	rt := &runner.Runtime{App: app}
	apiSurf := &httpAPISurface{authVerifier: authFn}
	cmds, err := apiSurf.Commands(rt)
	if err != nil {
		t.Fatal(err)
	}
	agentCmd := cmds[0].Commands[0]
	var h http.Handler
	agentCmd.Action = func(_ context.Context, c *ufcli.Command) error {
		mounts, mErr := buildMCPMounts(rt, c, authFn)
		if mErr != nil {
			return mErr
		}
		var hErr error
		h, hErr = httpapi.NewHandler(rt.App, httpapi.Config{
			AllowMutations: true,
			AuthVerifier:   authFn,
			Mounts:         mounts,
		})
		return hErr
	}
	if err := agentCmd.Run(t.Context(), []string{"agent", "--allow-mutations", "--mount-mcp"}); err != nil {
		t.Fatal(err)
	}

	// Read-only Bearer token calling items.write over co-mounted /mcp MUST get forbidden isError:true and private, no-store.
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"comount_items_write","arguments":{"name":"x"}}}`
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://127.0.0.1:8080/mcp", strings.NewReader(body))
	req.Host = "127.0.0.1:8080"
	req.Header.Set("Authorization", "Bearer read-only")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "forbidden") || !strings.Contains(rec.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("expected co-mounted /mcp to block missing scope and keep no-store: code=%d hdr=%v body=%s", rec.Code, rec.Header(), rec.Body.String())
	}
}

func TestProtocolSurfaceHandlers(t *testing.T) {
	t.Parallel()

	type in struct{}
	type out struct {
		OK bool `json:"ok"`
	}
	app := uai.NewApp("proto-h", "0.1.0", "Handler check")
	if err := uai.Handle(app, uai.OpSpec[in, out]{
		ID:          "status.get",
		Summary:     "Status",
		CLIPath:     []string{"status", "get"},
		HTTPMethod:  http.MethodGet,
		HTTPPath:    "/v1/status",
		Annotations: uai.ReadOnlyAnnotations(),
	}, func(_ context.Context, _ in) (out, error) {
		return out{OK: true}, nil
	}); err != nil {
		t.Fatal(err)
	}

	rt := &runner.Runtime{App: app}
	ms := &mcpSurface{opts: MCPSurfaceOptions{
		AuthServers:    []string{"https://auth.example.com"},
		RequiredScopes: []string{"read"},
	}}
	cmds, err := ms.Commands(rt)
	if err != nil || len(cmds) != 1 {
		t.Fatalf("mcp commands: %v", err)
	}
	httpCmd := cmds[0].Commands[1]
	_ = httpCmd.Run(t.Context(), []string{"http", "--help"})

	// Exercise buildMCPHTTPMux directly via parsed subcommand flags.
	var built http.Handler
	httpCmd.Action = func(_ context.Context, c *ufcli.Command) error {
		var buildErr error
		built, buildErr = ms.buildMCPHTTPMux(rt, c)
		return buildErr
	}
	if err := httpCmd.Run(t.Context(), []string{"http", "--public-url", "https://api.example.com"}); err != nil {
		t.Fatalf("buildMCPHTTPMux: %v", err)
	}
	for _, path := range []string{"/mcp/server-card", "/.well-known/mcp/server-card.json", "/.well-known/oauth-protected-resource"} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:8080"+path, http.NoBody)
		req.Host = "127.0.0.1:8080"
		rec := httptest.NewRecorder()
		built.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d (%s)", path, rec.Code, rec.Body.String())
		}
	}
}
