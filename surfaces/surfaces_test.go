package surfaces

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

func TestDefaultSurfacesMountAndMerge(t *testing.T) {
	t.Parallel()

	type pingIn struct {
		Msg string `json:"msg,omitzero"`
	}
	type pingOut struct {
		Reply string `json:"reply"`
	}
	app := uai.NewApp("proto", "0.1.0", "Protocol surface test")
	app.Origins = []uai.Origin{{Name: "api", BaseURL: "https://api.example.com/v1"}}
	if err := uai.HandleRead(app, uai.OpSpec[pingIn, pingOut]{
		ID:       "items.ping",
		Summary:  "Ping items",
		HTTPPath: "/v1/ping",
	}, func(_ context.Context, in pingIn) (pingOut, error) {
		return pingOut{Reply: "pong:" + in.Msg}, nil
	}); err != nil {
		t.Fatal(err)
	}

	opts := Options{
		MCP: MCPSurfaceOptions{
			AuthServers:    []string{"https://auth.example.com"},
			RequiredScopes: []string{"items:read"},
			TokenVerifier: func(_ context.Context, _ string, _ *http.Request) (*auth.TokenInfo, error) {
				return &auth.TokenInfo{UserID: "u1", Scopes: []string{"items:read"}, Expiration: time.Now().Add(time.Hour)}, nil
			},
		},
		HTTPAPIAuth: func(_ context.Context, _ *http.Request) (httpapi.Principal, error) {
			return httpapi.Principal{ID: "u1"}, nil
		},
		ProxyAuth: func(_ context.Context, _ *http.Request) error { return nil },
	}

	for _, surf := range Default(opts) {
		if surf.Name() == "" || surf.Summary() == "" {
			t.Fatalf("surface %T missing Name or Summary", surf)
		}
	}

	// Verify api group merges both `agent` and `native` out of the box, plus `utcp` and `mcp`.
	var out, errBuf bytes.Buffer
	code := Execute(t.Context(), app, []string{"proto", "api", "--help"}, runner.IO{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf}, opts)
	if code != 0 || !strings.Contains(out.String(), "agent") || !strings.Contains(out.String(), "native") {
		t.Fatalf("expected merged api subcommands, code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = Execute(t.Context(), app, []string{"proto", "utcp", "--base-url", "https://api.example.com"}, runner.IO{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf}, opts)
	if code != 0 || !strings.Contains(out.String(), `"manual_version"`) || !strings.Contains(out.String(), `"items.ping"`) {
		t.Fatalf("expected UTCP manual JSON, code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// Verify mcp http, api agent --mount-mcp, and api native start and shut down gracefully on canceled context.
	for _, argv := range [][]string{
		{"proto", "mcp", "http", "--listen", "127.0.0.1:0", "--public-url", "https://api.example.com"},
		{"proto", "api", "agent", "--listen", "127.0.0.1:0", "--public-url", "https://api.example.com", "--mount-mcp"},
		{"proto", "api", "native", "--listen", "127.0.0.1:0"},
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		var bOut, bErr bytes.Buffer
		c := Execute(ctx, app, argv, runner.IO{Stdin: strings.NewReader(""), Stdout: &bOut, Stderr: &bErr}, opts)
		cancel()
		if c != 0 {
			t.Fatalf("command %v failed with code %d: err=%s", argv, c, bErr.String())
		}
	}

	// --jwks-url without --jwt-issuer fails closed with exit 2.
	out.Reset()
	errBuf.Reset()
	if code := Execute(t.Context(), app, []string{"proto", "mcp", "http", "--jwks-url", "https://idp.example.com/.well-known/jwks.json"}, runner.IO{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf}); code != uai.ExitUsage {
		t.Fatalf("expected exit 2 for --jwks-url missing issuer/audience, got %d (%s)", code, errBuf.String())
	}

	// Empty --listen fails closed with usage error.
	if code := Execute(t.Context(), app, []string{"proto", "api", "agent", "--listen", ""}, runner.IO{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf}, opts); code != uai.ExitUsage {
		t.Fatalf("expected exit 2 for empty --listen, got %d", code)
	}
}

func TestCoMountedMCPEnforcesScopesRateLimitAndNoStore(t *testing.T) {
	t.Parallel()

	type writeIn struct {
		Name string `json:"name"`
	}
	type writeOut struct {
		OK bool `json:"ok"`
	}
	app := uai.NewApp("comount", "0.1.0", "Co-mount scope test")
	if err := uai.HandleWrite(app, false, false, uai.OpSpec[writeIn, writeOut]{
		ID:       "items.write",
		Summary:  "Write item",
		HTTPPath: "/v1/items",
		Auth:     uai.AuthSpec{Mode: uai.AuthRequired, Scopes: []string{"items:write"}},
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
		mounts, mErr := buildMCPMounts(rt, c, resolvedAuth{httpVerifier: authFn})
		if mErr != nil {
			return mErr
		}
		var hErr error
		h, hErr = httpapi.NewHandler(rt.App, httpapi.Config{
			AllowMutations: true,
			AuthVerifier:   authFn,
			RateLimiter:    httpapi.NewMemoryRateLimiter(1, time.Minute),
			Mounts:         mounts,
		})
		return hErr
	}
	if err := agentCmd.Run(t.Context(), []string{"agent", "--allow-mutations", "--mount-mcp"}); err != nil {
		t.Fatal(err)
	}

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"comount_items_write","arguments":{"name":"x"}}}`
	send := func() *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://127.0.0.1:8080/mcp", strings.NewReader(body))
		req.Host = "127.0.0.1:8080"
		req.Header.Set("Authorization", "Bearer read-only")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// First request hits scope check (forbidden) and keeps private, no-store.
	rec1 := send()
	if rec1.Code != http.StatusOK || !strings.Contains(rec1.Body.String(), "forbidden") || !strings.Contains(rec1.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("expected co-mounted /mcp to block missing scope and keep no-store: code=%d hdr=%v body=%s", rec1.Code, rec1.Header(), rec1.Body.String())
	}
	// Second request MUST hit RateLimiter (429) — proving PreAuth does NOT bypass RateLimiter!
	rec2 := send()
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected co-mounted /mcp to enforce RateLimiter with 429, got %d (%s)", rec2.Code, rec2.Body.String())
	}
}

func TestMCPSurfaceRoutesAndAICatalog(t *testing.T) {
	t.Parallel()

	type in struct{}
	type out struct {
		OK bool `json:"ok"`
	}
	app := uai.NewApp("proto-h", "0.1.0", "Handler check")
	if err := uai.HandleRead(app, uai.OpSpec[in, out]{
		ID:       "status.get",
		Summary:  "Status",
		HTTPPath: "/v1/status",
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
	var built http.Handler
	httpCmd.Action = func(_ context.Context, c *ufcli.Command) error {
		var buildErr error
		built, buildErr = ms.buildMCPHTTPMux(rt, c)
		return buildErr
	}
	if err := httpCmd.Run(t.Context(), []string{"http", "--public-url", "https://api.example.com"}); err != nil {
		t.Fatalf("buildMCPHTTPMux: %v", err)
	}
	for _, path := range []string{"/mcp/server-card", "/.well-known/mcp/server-card.json", "/.well-known/ai-catalog.json", "/.well-known/oauth-protected-resource"} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://api.example.com"+path, http.NoBody)
		req.Host = "api.example.com"
		rec := httptest.NewRecorder()
		built.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d (%s)", path, rec.Code, rec.Body.String())
		}
	}
}

func TestCLIAuthBridgeAndJWKSResolution(t *testing.T) {
	t.Parallel()

	stubVerifier := func(_ context.Context, tok string, _ *http.Request) (*auth.TokenInfo, error) {
		switch tok {
		case "good":
			return &auth.TokenInfo{UserID: "alice", Scopes: []string{"items:read", "items:write"}, Expiration: time.Now().Add(time.Hour)}, nil
		case "limited":
			return &auth.TokenInfo{UserID: "bob", Scopes: []string{"items:read"}, Expiration: time.Now().Add(time.Hour)}, nil
		default:
			return nil, auth.ErrInvalidToken
		}
	}

	httpAuth := bridgeTokenVerifierToHTTP(stubVerifier, []string{"items:write"})
	proxyAuth := bridgeTokenVerifierToProxy(stubVerifier, []string{"items:write"})

	reqGood := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1/", http.NoBody)
	reqGood.Header.Set("Authorization", "Bearer good")
	p, err := httpAuth(t.Context(), reqGood)
	if err != nil || p.ID != "alice" {
		t.Fatalf("expected alice principal, got p=%+v err=%v", p, err)
	}
	if err := proxyAuth(t.Context(), reqGood); err != nil {
		t.Fatalf("expected proxyAuth success, got %v", err)
	}

	// Missing Bearer, wrong scheme, insufficient scope, and invalid token fail closed.
	for _, hdr := range []string{"", "Basic abc", "Bearer ", "Bearer limited", "Bearer bad"} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1/", http.NoBody)
		if hdr != "" {
			r.Header.Set("Authorization", hdr)
		}
		if _, err := httpAuth(t.Context(), r); err == nil {
			t.Fatalf("expected httpAuth failure for Authorization=%q", hdr)
		}
		if err := proxyAuth(t.Context(), r); err == nil {
			t.Fatalf("expected proxyAuth failure for Authorization=%q", hdr)
		}
	}

	// Verify resolveCLIAuth builds a JWKS verifier from CLI flags.
	cmd := &ufcli.Command{
		Name:  "srv",
		Flags: serverAuthFlags(),
		Action: func(_ context.Context, c *ufcli.Command) error {
			res, err := resolveCLIAuth(c, nil, nil, nil, nil, nil)
			if err != nil {
				return err
			}
			if res.mcpVerifier == nil || res.httpVerifier == nil || res.proxyVerifier == nil || len(res.authServers) != 1 || len(res.requiredScopes) != 1 {
				t.Fatalf("unexpected resolved JWKS auth: %+v", res)
			}
			return nil
		},
	}
	if err := cmd.Run(t.Context(), []string{
		"srv",
		"--jwks-url", "https://idp.example.com/.well-known/jwks.json",
		"--jwt-issuer", "https://idp.example.com",
		"--jwt-audience", "https://api.example.com",
		"--required-scope", "items:read",
	}); err != nil {
		t.Fatalf("resolveCLIAuth JWKS flags failed: %v", err)
	}
}
