package surfaces

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	ufcli "github.com/urfave/cli/v3"

	"github.com/fmind/uai"
	"github.com/fmind/uai/cli"
	"github.com/fmind/uai/httpapi"
	"github.com/fmind/uai/httpsec"
)

func TestDefaultSurfacesMountMergeAndFeatureFlags(t *testing.T) {
	t.Parallel()

	type pingIn struct {
		Msg string `json:"msg,omitzero"`
	}
	type pingOut struct {
		Reply string `json:"reply"`
	}
	app := uai.NewApp("proto", "0.1.0", "Protocol surface test")
	app.Origins = []uai.Origin{{Name: "api", BaseURL: "https://api.example.com/v1"}}
	uai.MustHandleRead(app, uai.OpSpec[pingIn, pingOut]{
		ID:       "items.ping",
		Summary:  "Ping items",
		HTTPPath: "/v1/ping",
	}, func(_ context.Context, in pingIn) (pingOut, error) {
		return pingOut{Reply: "pong:" + in.Msg}, nil
	})

	verifier := func(_ context.Context, _ *http.Request) (httpsec.Principal, error) {
		return httpsec.Principal{
			ID:         "u1",
			Scopes:     []string{"items:read"},
			Expiration: time.Now().Add(time.Hour),
		}, nil
	}
	// Verify multiple functional Options compose cleanly (none silently dropped).
	opts := []Option{
		WithAuthVerifier(verifier),
		WithAuthServers("https://auth.example.com"),
		WithRequiredScopes("items:read"),
		WithMCPServerName("io.github.example/proto"),
		WithFeatures(Features{
			PreAuthRateLimit: 10,
			RateLimit:        5,
			RateLimitWindow:  time.Minute,
			Idempotency:      true,
			TrustedProxies:   []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		}),
	}

	resolvedOpts := resolveOptions(opts)
	if resolvedOpts.AuthVerifier == nil || len(resolvedOpts.AuthServers) != 1 || len(resolvedOpts.RequiredScopes) != 1 ||
		resolvedOpts.MCPServerName != "io.github.example/proto" || resolvedOpts.Features.PreAuthRateLimit != 10 || !resolvedOpts.Features.Idempotency {
		t.Fatalf("functional options did not compose cleanly: %+v", resolvedOpts)
	}
	if viaStruct := resolveOptions([]Option{WithOptions(resolvedOpts)}); viaStruct.MCPServerName != "io.github.example/proto" || !viaStruct.Features.Idempotency {
		t.Fatalf("WithOptions did not copy fields: %+v", viaStruct)
	}

	for _, surf := range Default(opts...) {
		if surf.Name() == "" || surf.Summary() == "" {
			t.Fatalf("surface %T missing Name or Summary", surf)
		}
	}

	var out, errBuf bytes.Buffer
	code := Execute(t.Context(), app, []string{"proto", "api", "--help"}, cli.IO{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf}, opts...)
	if code != 0 || !strings.Contains(out.String(), "agent") || !strings.Contains(out.String(), "native") {
		t.Fatalf("expected merged api subcommands, code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = Execute(t.Context(), app, []string{"proto", "utcp", "--base-url", "https://api.example.com"}, cli.IO{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf}, opts...)
	if code != 0 || !strings.Contains(out.String(), `"manual_version"`) || !strings.Contains(out.String(), `"items.ping"`) {
		t.Fatalf("expected UTCP manual JSON, code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	for _, argv := range [][]string{
		{"proto", "mcp", "http", "--listen", "127.0.0.1:0", "--public-url", "https://api.example.com"},
		{"proto", "api", "agent", "--listen", "127.0.0.1:0", "--public-url", "https://api.example.com", "--mount-mcp", "--pre-auth-rate-limit", "30", "--rate-limit", "20", "--idempotency", "--trusted-proxy", "10.0.0.0/8", "--public-cache-max-age", "2m", "--deprecation-at", "2026-06-01T00:00:00Z", "--sunset-at", "2027-01-01T00:00:00Z", "--sunset-link", "https://docs.example.com/v2"},
		{"proto", "api", "native", "--listen", "127.0.0.1:0", "--pre-auth-rate-limit", "30", "--trusted-proxy", "10.0.0.0/8", "--deprecation-at", "2026-06-01T00:00:00Z", "--sunset-at", "2027-01-01T00:00:00Z", "--sunset-link", "https://docs.example.com/v2"},
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		var bOut, bErr bytes.Buffer
		c := Execute(ctx, app, argv, cli.IO{Stdin: strings.NewReader(""), Stdout: &bOut, Stderr: &bErr}, opts...)
		cancel()
		if c != 0 {
			t.Fatalf("command %v failed with code %d: err=%s", argv, c, bErr.String())
		}
	}

	// Fail-closed CLI validation on feature flags and auth flags.
	for _, badArgs := range [][]string{
		{"proto", "mcp", "http", "--jwks-url", "https://idp.example.com/.well-known/jwks.json"},
		{"proto", "api", "agent", "--listen", ""},
		{"proto", "api", "agent", "--pre-auth-rate-limit", "-1"},
		{"proto", "api", "agent", "--rate-limit", "-5"},
		{"proto", "api", "agent", "--trusted-proxy", "not-a-cidr"},
		{"proto", "api", "agent", "--public-cache-max-age", "-5s"},
		{"proto", "api", "agent", "--deprecation-at", "not-a-date"},
		{"proto", "api", "agent", "--sunset-at", "not-a-date"},
		{"proto", "api", "agent", "--sunset-link", "javascript:alert(1)"},
	} {
		out.Reset()
		errBuf.Reset()
		if code := Execute(t.Context(), app, badArgs, cli.IO{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf}, opts...); code != uai.ExitUsage {
			t.Fatalf("expected exit 2 for %v, got %d (%s)", badArgs, code, errBuf.String())
		}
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
	uai.MustHandleWrite(app, uai.OpSpec[writeIn, writeOut]{
		ID:       "items.write",
		Summary:  "Write item",
		HTTPPath: "/v1/items",
		Auth:     uai.AuthSpec{Mode: uai.AuthRequired, Scopes: []string{"items:write"}},
	}, func(_ context.Context, _ writeIn) (writeOut, error) {
		return writeOut{OK: true}, nil
	})

	authFn := func(_ context.Context, r *http.Request) (httpsec.Principal, error) {
		if r.Header.Get("Authorization") == "Bearer read-only" {
			return httpsec.Principal{ID: "reader", Scopes: []string{"items:read"}}, nil
		}
		return httpsec.Principal{}, httpsec.ErrInvalidToken
	}
	rt := &cli.Runtime{App: app}
	apiSurf := &httpAPISurface{opts: HTTPAPISurfaceOptions{AuthVerifier: authFn}}
	cmds, err := apiSurf.Commands(rt)
	if err != nil {
		t.Fatal(err)
	}
	agentCmd := cmds[0].Commands[0]
	var h http.Handler
	agentCmd.Action = func(_ context.Context, c *ufcli.Command) error {
		mounts, mErr := buildMCPMounts(rt, c, resolvedAuth{verifier: authFn})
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

	rec1 := send()
	if rec1.Code != http.StatusOK || !strings.Contains(rec1.Body.String(), "forbidden") || !strings.Contains(rec1.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("expected co-mounted /mcp to block missing scope and keep no-store: code=%d hdr=%v body=%s", rec1.Code, rec1.Header(), rec1.Body.String())
	}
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
	uai.MustHandleRead(app, uai.OpSpec[in, out]{
		ID:       "status.get",
		Summary:  "Status",
		HTTPPath: "/v1/status",
	}, func(_ context.Context, _ in) (out, error) {
		return out{OK: true}, nil
	})

	rt := &cli.Runtime{App: app}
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

func TestCLIAuthJWKSOverrideAndPublicNonLoopback(t *testing.T) {
	t.Parallel()

	fallbackCalled := false
	fallback := func(_ context.Context, _ *http.Request) (httpsec.Principal, error) {
		fallbackCalled = true
		return httpsec.Principal{ID: "fallback"}, nil
	}
	cmd := &ufcli.Command{
		Name:  "srv",
		Flags: serverAuthFlags(),
		Action: func(ctx context.Context, c *ufcli.Command) error {
			res, err := resolveCLIAuth(c, fallback, nil, nil)
			if err != nil {
				return err
			}
			if res.verifier == nil || len(res.authServers) != 1 || len(res.requiredScopes) != 1 {
				t.Fatalf("unexpected resolved JWKS auth: %+v", res)
			}
			_, _ = res.verifier(ctx, httptest.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1/", http.NoBody))
			if fallbackCalled {
				t.Fatal("expected explicit --jwks-url to override fallback verifier")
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

	type emptyIn struct{}
	type emptyOut struct {
		OK bool `json:"ok"`
	}
	pubApp := uai.NewApp("pub-demo", "0.1.0", "Public read-only app")
	pubApp.Origins = []uai.Origin{{Name: "pub", BaseURL: "https://api.example.com"}}
	uai.MustHandleRead(pubApp, uai.OpSpec[emptyIn, emptyOut]{
		ID:       "items.list",
		Summary:  "List items",
		HTTPPath: "/v1/items",
	}, func(_ context.Context, _ emptyIn) (emptyOut, error) {
		return emptyOut{OK: true}, nil
	})
	var outBuf, errBuf bytes.Buffer
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if code := Execute(ctx, pubApp, []string{"pub-demo", "api", "agent", "--listen", "0.0.0.0:0", "--mount-mcp"}, cli.IO{Stdin: strings.NewReader(""), Stdout: &outBuf, Stderr: &errBuf}); code != uai.ExitOK {
		t.Fatalf("expected public read-only api agent --listen 0.0.0.0:0 --mount-mcp to start, code=%d err=%s", code, errBuf.String())
	}

	// Verify api agent feature middleware wires Deprecation, Sunset, PublicCacheMaxAge, and custom HTTPMiddleware cleanly.
	var customMWRan bool
	featSurf := &httpAPISurface{opts: HTTPAPISurfaceOptions{
		Features: Features{
			PublicCacheMaxAge: 90 * time.Second,
			DeprecationAt:     time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC),
			SunsetAt:          time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
			SunsetLink:        "https://docs.example.com/v2",
			HTTPMiddleware: func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					customMWRan = true
					w.Header().Set("X-Feature-Hook", "active")
					next.ServeHTTP(w, r)
				})
			},
		},
	}}
	featRT := &cli.Runtime{App: pubApp}
	featCmds, err := featSurf.Commands(featRT)
	if err != nil {
		t.Fatal(err)
	}
	var featHandler http.Handler
	featAgent := featCmds[0].Commands[0]
	featAgent.Action = func(_ context.Context, c *ufcli.Command) error {
		var hErr error
		featHandler, hErr = featSurf.buildHTTPAPIHandler(featRT, c)
		return hErr
	}
	if err := featAgent.Run(t.Context(), []string{"agent"}); err != nil {
		t.Fatal(err)
	}
	fReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:8080/v1/items", http.NoBody)
	fReq.Host = "127.0.0.1:8080"
	fRec := httptest.NewRecorder()
	featHandler.ServeHTTP(fRec, fReq)
	if fRec.Code != http.StatusOK || !customMWRan || fRec.Header().Get("X-Feature-Hook") != "active" ||
		fRec.Header().Get("Deprecation") == "" || fRec.Header().Get("Sunset") == "" ||
		fRec.Header().Get("Cache-Control") != "public, max-age=90" {
		t.Fatalf("expected opt-in Features middleware active on api agent: code=%d custom=%v hdr=%v", fRec.Code, customMWRan, fRec.Header())
	}

	outBuf.Reset()
	errBuf.Reset()
	if code := Execute(t.Context(), pubApp, []string{"pub-demo", "api", "native", "--required-scope", "items:read"}, cli.IO{Stdin: strings.NewReader(""), Stdout: &outBuf, Stderr: &errBuf}); code != uai.ExitUsage {
		t.Fatalf("expected api native --required-scope without verifier to fail with exit 2, got %d (%s)", code, errBuf.String())
	}
}
