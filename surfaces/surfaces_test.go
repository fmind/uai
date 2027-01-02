package surfaces

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	ufcli "github.com/urfave/cli/v3"

	"github.com/fmind/uai"
	"github.com/fmind/uai/auth"
	"github.com/fmind/uai/surfaces/cli"
	"github.com/fmind/uai/surfaces/httpapi"
	"github.com/fmind/uai/surfaces/httpsec"
)

func TestDefaultSurfacesLocalOnlyAndAuthSurface(t *testing.T) {
	t.Parallel()

	type pingIn struct {
		Msg string `json:"msg,omitzero"`
	}
	type pingOut struct {
		Reply string `json:"reply"`
	}
	app := uai.NewApp("proto", "0.2.0", "Protocol surface test")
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
	opts := []Option{
		WithAuthVerifier(verifier),
		WithAuthServers("https://auth.example.com"),
		WithRequiredScopes("items:read"),
		WithMCPServerName("io.github.example/proto"),
	}

	resolvedOpts := resolveOptions(opts)
	if resolvedOpts.AuthVerifier == nil || len(resolvedOpts.AuthServers) != 1 || len(resolvedOpts.RequiredScopes) != 1 ||
		resolvedOpts.MCPServerName != "io.github.example/proto" {
		t.Fatalf("functional options did not compose cleanly: %+v", resolvedOpts)
	}
	if viaStruct := resolveOptions([]Option{WithOptions(resolvedOpts)}); viaStruct.MCPServerName != "io.github.example/proto" {
		t.Fatalf("WithOptions did not copy fields: %+v", viaStruct)
	}

	for _, surf := range Default(opts...) {
		if surf.Name() == "" || surf.Summary() == "" {
			t.Fatalf("surface %T missing Name or Summary", surf)
		}
	}

	// Default surfaces expose api agent (not api native or utcp) and support trailing shared flags.
	var out, errBuf bytes.Buffer
	code := Execute(t.Context(), app, []string{"proto", "api", "--help"}, cli.IO{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf}, opts...)
	if code != 0 || !strings.Contains(out.String(), "agent") || strings.Contains(out.String(), "native") {
		t.Fatalf("expected lean api agent subcommand, code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = Execute(t.Context(), app, []string{"proto", "items", "ping", "--msg", "hi", "--pretty", "--no-input"}, cli.IO{
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf, ConfigDir: t.TempDir(),
	}, opts...)
	if code != 0 || !strings.Contains(out.String(), "\n  \"reply\": \"pong:hi\"") {
		t.Fatalf("expected trailing --pretty --no-input to work after subcommand, code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	for _, argv := range [][]string{
		{"proto", "mcp", "http", "--listen", "127.0.0.1:0", "--public-url", "https://api.example.com"},
		{"proto", "api", "agent", "--listen", "127.0.0.1:0", "--public-url", "https://api.example.com", "--mount-mcp"},
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		var bOut, bErr bytes.Buffer
		c := Execute(ctx, app, argv, cli.IO{Stdin: strings.NewReader(""), Stdout: &bOut, Stderr: &bErr}, opts...)
		cancel()
		if c != 0 {
			t.Fatalf("command %v failed with code %d: err=%s", argv, c, bErr.String())
		}
	}

	for _, badArgs := range [][]string{
		{"proto", "mcp", "http", "--jwks-url", "https://idp.example.com/.well-known/jwks.json"},
		{"proto", "api", "agent", "--listen", ""},
	} {
		out.Reset()
		errBuf.Reset()
		if code := Execute(t.Context(), app, badArgs, cli.IO{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf}, opts...); code != uai.ExitUsage {
			t.Fatalf("expected exit 2 for %v, got %d (%s)", badArgs, code, errBuf.String())
		}
	}

	// LocalOnly app omits api/mcp-http and mounts auth login|status|logout cleanly.
	store := &auth.SessionStore{Dir: t.TempDir()}
	localApp := uai.NewApp("portal", "0.2.0", "Local portal")
	localApp.LocalOnly = true
	uai.MustHandleLocalRead(localApp, uai.OpSpec[pingIn, pingOut]{
		ID:      "items.ping",
		Summary: "Ping local portal",
	}, func(_ context.Context, in pingIn) (pingOut, error) {
		return pingOut{Reply: in.Msg}, nil
	})
	authOpt := WithAuthSurface(AuthSurfaceOptions{Store: store, AllowWebSession: true, ProviderName: "urssaf-demo"})

	out.Reset()
	errBuf.Reset()
	if code := Execute(t.Context(), localApp, []string{"portal", "api", "agent"}, cli.IO{
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf, ConfigDir: t.TempDir(),
	}, authOpt); code != uai.ExitUsage {
		t.Fatalf("expected LocalOnly app to omit api surface (exit 2), got %d (%s)", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := Execute(t.Context(), localApp, []string{"portal", "auth", "login", "--cookie-stdin", "--ttl", "1h"}, cli.IO{
		Stdin: strings.NewReader("SESSION=abc-secret; XSRF=tok1"), Stdout: &out, Stderr: &errBuf, ConfigDir: t.TempDir(),
	}, authOpt); code != 0 || !strings.Contains(out.String(), `"authenticated":true`) || strings.Contains(out.String(), "abc-secret") {
		t.Fatalf("auth login failed or leaked secret: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := Execute(t.Context(), localApp, []string{"portal", "auth", "status"}, cli.IO{
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf, ConfigDir: t.TempDir(),
	}, authOpt); code != 0 || !strings.Contains(out.String(), `"cookie_count":2`) {
		t.Fatalf("auth status failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := Execute(t.Context(), localApp, []string{"portal", "auth", "logout"}, cli.IO{
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf, ConfigDir: t.TempDir(),
	}, authOpt); code != 0 || !strings.Contains(out.String(), `"ok":true`) {
		t.Fatalf("auth logout failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
}

func TestCoMountedMCPAuthenticatesBeforePerPrincipalRateLimit(t *testing.T) {
	t.Parallel()

	type writeIn struct {
		Name string `json:"name"`
	}
	type writeOut struct {
		OK bool `json:"ok"`
	}
	app := uai.NewApp("comount", "0.2.0", "Co-mount scope and rate-limit test")
	uai.MustHandleWrite(app, uai.OpSpec[writeIn, writeOut]{
		ID:       "items.write",
		Summary:  "Write item",
		HTTPPath: "/v1/items",
		Auth:     uai.AuthSpec{Mode: uai.AuthRequired, Scopes: []string{"items:write"}},
	}, func(_ context.Context, _ writeIn) (writeOut, error) {
		return writeOut{OK: true}, nil
	})

	authFn := func(_ context.Context, r *http.Request) (httpsec.Principal, error) {
		switch r.Header.Get("Authorization") {
		case "Bearer alice":
			return httpsec.Principal{ID: "alice", Scopes: []string{"items:read"}}, nil
		case "Bearer bob":
			return httpsec.Principal{ID: "bob", Scopes: []string{"items:write"}}, nil
		default:
			return httpsec.Principal{}, httpsec.ErrInvalidToken
		}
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
		mounts, mErr := buildMCPMounts(rt, c, resolvedAuth{verifier: authFn}, "")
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
	send := func(token string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://127.0.0.1:8080/mcp", strings.NewReader(body))
		req.Host = "127.0.0.1:8080"
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Unauthenticated request fails 401 BEFORE post-auth rate limiting.
	if rec := send(""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated /mcp, got %d", rec.Code)
	}

	// Alice consumes her 1-req quota (and gets scope forbidden on items:write with no-store).
	recA1 := send("alice")
	if recA1.Code != http.StatusOK || !strings.Contains(recA1.Body.String(), "forbidden") || !strings.Contains(recA1.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("expected alice forbidden + no-store: code=%d hdr=%v body=%s", recA1.Code, recA1.Header(), recA1.Body.String())
	}
	// Alice's second request hits 429.
	if recA2 := send("alice"); recA2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected alice second call to hit 429, got %d", recA2.Code)
	}
	// Bob (different principal, same IP) MUST still succeed — proving rate limit ran post-auth per principal!
	if recB := send("bob"); recB.Code != http.StatusOK || !strings.Contains(recB.Body.String(), `"ok":true`) {
		t.Fatalf("expected bob to have an independent per-principal rate-limit bucket, got %d body=%s", recB.Code, recB.Body.String())
	}
}

func TestMCPSurfaceServerCardAndMiddlewareHook(t *testing.T) {
	t.Parallel()

	type in struct{}
	type out struct {
		OK bool `json:"ok"`
	}
	app := uai.NewApp("proto-h", "0.2.0", "Handler check")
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
	for _, path := range []string{"/mcp/server-card", "/.well-known/mcp/server-card.json", "/.well-known/oauth-protected-resource"} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://api.example.com"+path, http.NoBody)
		req.Host = "api.example.com"
		rec := httptest.NewRecorder()
		built.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d (%s)", path, rec.Code, rec.Body.String())
		}
	}

	var customMWRan bool
	apiSurf := &httpAPISurface{opts: HTTPAPISurfaceOptions{
		HTTPMiddleware: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				customMWRan = true
				w.Header().Set("X-Custom-Hook", "active")
				next.ServeHTTP(w, r)
			})
		},
	}}
	apiCmds, err := apiSurf.Commands(rt)
	if err != nil {
		t.Fatal(err)
	}
	var apiHandler http.Handler
	agentCmd := apiCmds[0].Commands[0]
	agentCmd.Action = func(_ context.Context, c *ufcli.Command) error {
		var hErr error
		apiHandler, hErr = apiSurf.buildHTTPAPIHandler(rt, c)
		return hErr
	}
	if err := agentCmd.Run(t.Context(), []string{"agent"}); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:8080/v1/status", http.NoBody)
	req.Host = "127.0.0.1:8080"
	rec := httptest.NewRecorder()
	apiHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !customMWRan || rec.Header().Get("X-Custom-Hook") != "active" {
		t.Fatalf("expected custom HTTPMiddleware active: code=%d ran=%v hdr=%v", rec.Code, customMWRan, rec.Header())
	}
}

func TestNonLoopbackMountedMCPAuthRequiredAndPromptOverflow(t *testing.T) {
	t.Parallel()

	type in struct{}
	type out struct {
		OK bool `json:"ok"`
	}
	app := uai.NewApp("auth-req", "0.2.0", "AuthRequired and mount test")
	app.PromptFS = fstest.MapFS{
		"prompts/one.md": {Data: []byte("---\nname: one\ntitle: One\ndescription: One\n---\nHello\n")},
	}
	uai.MustHandleRead(app, uai.OpSpec[in, out]{
		ID:       "secret.read",
		Summary:  "Read protected data",
		HTTPPath: "/v1/secret",
		Auth:     uai.AuthSpec{Mode: uai.AuthRequired, Scopes: []string{"data:read"}},
	}, func(_ context.Context, _ in) (out, error) {
		return out{OK: true}, nil
	})

	// 1. AuthRequired op without AuthVerifier fails closed on non-loopback AND returns 401 on loopback.
	if _, err := httpapi.NewHandler(app, httpapi.Config{ListenAddr: "0.0.0.0:8080"}); err == nil {
		t.Fatal("expected non-loopback httpapi with AuthRequired op and nil AuthVerifier to fail closed")
	}
	loopH, err := httpapi.NewHandler(app, httpapi.Config{ListenAddr: "127.0.0.1:8080"})
	if err != nil {
		t.Fatal(err)
	}
	reqUnauth := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:8080/v1/secret", http.NoBody)
	reqUnauth.Host = "127.0.0.1:8080"
	recUnauth := httptest.NewRecorder()
	loopH.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when AuthRequired op has nil AuthVerifier, got %d", recUnauth.Code)
	}

	// 2. GET /v1/prompts with huge limit + cursor >= 1 must not integer-overflow panic.
	reqPrompt := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:8080/v1/prompts?cursor=1&limit=9223372036854775807", http.NoBody)
	reqPrompt.Host = "127.0.0.1:8080"
	recPrompt := httptest.NewRecorder()
	loopH.ServeHTTP(recPrompt, reqPrompt)
	if recPrompt.Code != http.StatusOK {
		t.Fatalf("expected 200 on huge prompt limit without overflow, got %d (%s)", recPrompt.Code, recPrompt.Body.String())
	}

	// 3. Non-loopback api agent --mount-mcp WITH AuthVerifier succeeds and threads MCPServerName.
	authFn := func(_ context.Context, _ *http.Request) (httpsec.Principal, error) {
		return httpsec.Principal{ID: "u1", Scopes: []string{"data:read"}}, nil
	}
	rt := &cli.Runtime{App: app}
	apiSurf := &httpAPISurface{opts: HTTPAPISurfaceOptions{AuthVerifier: authFn, MCPServerName: "custom-mcp-name"}}
	cmds, err := apiSurf.Commands(rt)
	if err != nil {
		t.Fatal(err)
	}
	var built http.Handler
	agentCmd := cmds[0].Commands[0]
	agentCmd.Action = func(_ context.Context, c *ufcli.Command) error {
		var hErr error
		built, hErr = apiSurf.buildHTTPAPIHandler(rt, c)
		return hErr
	}
	if err := agentCmd.Run(t.Context(), []string{"agent", "--listen", "0.0.0.0:8080", "--public-url", "https://api.example.com", "--mount-mcp"}); err != nil {
		t.Fatalf("expected non-loopback api agent --mount-mcp with AuthVerifier to succeed, got %v", err)
	}
	cardReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://api.example.com/mcp/server-card", http.NoBody)
	cardReq.Host = "api.example.com"
	cardRec := httptest.NewRecorder()
	built.ServeHTTP(cardRec, cardReq)
	if cardRec.Code != http.StatusOK || !strings.Contains(cardRec.Body.String(), `"custom-mcp-name"`) {
		t.Fatalf("expected server-card with custom MCPServerName, got %d body=%s", cardRec.Code, cardRec.Body.String())
	}

	// 4. Empty --session-stdin payload is rejected with exit 2.
	var outBuf, errBuf bytes.Buffer
	code := Execute(t.Context(), app, []string{"auth-req", "auth", "login", "--session-stdin"}, cli.IO{
		Stdin: strings.NewReader(`{}`), Stdout: &outBuf, Stderr: &errBuf, ConfigDir: t.TempDir(),
	}, WithAuthSurface(AuthSurfaceOptions{Store: &auth.SessionStore{Dir: t.TempDir()}, AllowWebSession: true}))
	if code != uai.ExitUsage {
		t.Fatalf("expected empty --session-stdin to fail exit 2, got %d (%s)", code, errBuf.String())
	}

	// 5. OAuth2 --callback-url-stdin manual login exchanges code using explicit --redirect-uri.
	var gotCode, gotRedirect string
	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		gotCode = r.FormValue("code")
		gotRedirect = r.FormValue("redirect_uri")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"manual-at","refresh_token":"manual-rt","expires_in":3600}`))
	}))
	t.Cleanup(oauthSrv.Close)

	manualStore := &auth.SessionStore{Dir: t.TempDir()}
	manualAuth := WithAuthSurface(AuthSurfaceOptions{
		Store:          manualStore,
		ProviderName:   "viessmann",
		ClientIDSecret: "DEMO_CLIENT_ID",
		RedirectURI:    "http://localhost:4200/",
		OAuth2: &auth.OAuth2Provider{
			Name:              "viessmann",
			AuthorizeURL:      "https://idp.example.com/authorize",
			TokenURL:          oauthSrv.URL,
			Scopes:            []string{"IoT User"},
			PKCE:              true,
			AllowLoopback:     true,
			AllowInsecureHTTP: true,
		},
	})
	// Capture the generated state via a pipe so we feed a matching callback URL.
	pr, pw := io.Pipe()
	t.Cleanup(func() {
		_ = pr.Close()
		_ = pw.Close()
	})
	var manualOut bytes.Buffer
	var manualErr syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- Execute(t.Context(), app, []string{"auth-req", "auth", "login", "--callback-url-stdin"}, cli.IO{
			Stdin:     pr,
			Stdout:    &manualOut,
			Stderr:    &manualErr,
			ConfigDir: t.TempDir(),
			LookupEnv: func(k string) (string, bool) {
				if k == "DEMO_CLIENT_ID" {
					return "cid-1", true
				}
				return "", false
			},
		}, manualAuth)
	}()
	deadline := time.Now().Add(3 * time.Second)
	var state string
	for time.Now().Before(deadline) {
		txt := manualErr.String()
		if _, rest, ok := strings.Cut(txt, "state="); ok {
			if end := strings.IndexAny(rest, "& \n\r"); end >= 0 {
				state = rest[:end]
			} else {
				state = rest
			}
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if state == "" {
		t.Fatalf("did not observe authorize URL state on stderr: %s", manualErr.String())
	}
	_, _ = pw.Write([]byte("http://localhost:4200/?code=manual-code-9&state=" + state + "\n"))
	_ = pw.Close()
	if code := <-done; code != uai.ExitOK {
		t.Fatalf("manual oauth login failed: code=%d out=%s err=%s", code, manualOut.String(), manualErr.String())
	}
	if gotCode != "manual-code-9" || gotRedirect != "http://localhost:4200/" || !strings.Contains(manualOut.String(), `"authenticated":true`) {
		t.Fatalf("unexpected manual oauth result: code=%q redirect=%q out=%s", gotCode, gotRedirect, manualOut.String())
	}

	// 6. version subcommand returns structured JSON and rejects unexpected positional args.
	var verOut, verErr bytes.Buffer
	if code := Execute(t.Context(), app, []string{"auth-req", "version"}, cli.IO{
		Stdin: strings.NewReader(""), Stdout: &verOut, Stderr: &verErr, ConfigDir: t.TempDir(),
	}); code != uai.ExitOK || !strings.Contains(verOut.String(), `"service":"auth-req"`) || !strings.Contains(verOut.String(), `"version":"0.2.0"`) || !strings.Contains(verOut.String(), `"contract_version":"0.2"`) {
		t.Fatalf("version subcommand failed: code=%d out=%s err=%s", code, verOut.String(), verErr.String())
	}
	verOut.Reset()
	verErr.Reset()
	if code := Execute(t.Context(), app, []string{"auth-req", "version", "extra"}, cli.IO{
		Stdin: strings.NewReader(""), Stdout: &verOut, Stderr: &verErr, ConfigDir: t.TempDir(),
	}); code != uai.ExitUsage {
		t.Fatalf("expected exit 2 on version extra arg, got %d (%s)", code, verErr.String())
	}

	// 7. OAuth2 auth login --session-stdin imports OAuth2 tokens and rejects web_session when AllowWebSession is false.
	importStore := &auth.SessionStore{Dir: t.TempDir()}
	importAuth := WithAuthSurface(AuthSurfaceOptions{
		Store:          importStore,
		ProviderName:   "netatmo",
		ClientIDSecret: "DEMO_CLIENT_ID",
		OAuth2: &auth.OAuth2Provider{
			Name:         "netatmo",
			AuthorizeURL: "https://idp.example.com/authorize",
			TokenURL:     "https://idp.example.com/token",
		},
	})
	var impOut, impErr bytes.Buffer
	if code := Execute(t.Context(), app, []string{"auth-req", "auth", "login", "--session-stdin"}, cli.IO{
		Stdin:     strings.NewReader(`{"token":{"access_token":"imp-at","refresh_token":"imp-rt","expires_at":"2099-01-01T00:00:00Z"}}`),
		Stdout:    &impOut,
		Stderr:    &impErr,
		ConfigDir: t.TempDir(),
	}, importAuth); code != uai.ExitOK || !strings.Contains(impOut.String(), `"has_refresh_token":true`) || !strings.Contains(impOut.String(), `"renewable":true`) {
		t.Fatalf("oauth2 --session-stdin import failed: code=%d out=%s err=%s", code, impOut.String(), impErr.String())
	}
	impOut.Reset()
	impErr.Reset()
	if code := Execute(t.Context(), app, []string{"auth-req", "auth", "login", "--session-stdin"}, cli.IO{
		Stdin:     strings.NewReader(`{"kind":"web_session","cookies":[{"name":"S","value":"V"}]}`),
		Stdout:    &impOut,
		Stderr:    &impErr,
		ConfigDir: t.TempDir(),
	}, importAuth); code != uai.ExitUsage {
		t.Fatalf("expected web_session rejected on OAuth2-only surface, got code=%d err=%s", code, impErr.String())
	}

	// 8. CacheOnly auth surface mounts status and logout while omitting login.
	cacheStore := &auth.SessionStore{Dir: t.TempDir()}
	cacheAuth := WithAuthSurface(AuthSurfaceOptions{
		Store:     cacheStore,
		CacheOnly: true,
	})
	var cacheOut, cacheErr bytes.Buffer
	if code := Execute(t.Context(), app, []string{"auth-req", "auth", "status"}, cli.IO{
		Stdin: strings.NewReader(""), Stdout: &cacheOut, Stderr: &cacheErr, ConfigDir: t.TempDir(),
	}, cacheAuth); code != uai.ExitOK || !strings.Contains(cacheOut.String(), `"authenticated":false`) {
		t.Fatalf("CacheOnly auth status failed: code=%d out=%s err=%s", code, cacheOut.String(), cacheErr.String())
	}
	cacheOut.Reset()
	cacheErr.Reset()
	if code := Execute(t.Context(), app, []string{"auth-req", "auth", "login"}, cli.IO{
		Stdin: strings.NewReader(""), Stdout: &cacheOut, Stderr: &cacheErr, ConfigDir: t.TempDir(),
	}, cacheAuth); code != uai.ExitUsage {
		t.Fatalf("expected CacheOnly auth login to be omitted (exit 2), got code=%d err=%s", code, cacheErr.String())
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
