package mcp_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fmind/uai"
	"github.com/fmind/uai/surfaces/httpsec"
	uaimcp "github.com/fmind/uai/surfaces/mcp"
)

func TestMCPHTTPPerPrincipalSSELimiterExternalAuthAndPublicGate(t *testing.T) {
	t.Parallel()

	type slowIn struct {
		Hold bool `json:"hold,omitzero"`
	}
	type slowOut struct {
		OK bool `json:"ok"`
	}

	entered := make(chan struct{})
	release := make(chan struct{})

	app := uai.NewApp("sse-guard", "0.1.0", "MCP SSE limiter and external auth test")
	uai.MustHandleRead(app, uai.OpSpec[slowIn, slowOut]{
		ID:      "slow.op",
		Summary: "Block until released when hold=true",
	}, func(_ context.Context, in slowIn) (slowOut, error) {
		if in.Hold {
			close(entered)
			<-release
		}
		return slowOut{OK: true}, nil
	})

	srv, err := uaimcp.NewServer(app, uaimcp.ServerOptions{})
	if err != nil {
		t.Fatal(err)
	}

	// Verify AllowUnauthenticated permits non-loopback ONLY for read-only zero-secret apps.
	if _, err := srv.NewHTTPHandler(uaimcp.HTTPConfig{
		ListenAddr: "0.0.0.0:8080", AllowUnauthenticated: true,
	}); err != nil {
		t.Fatalf("expected read-only zero-secret AllowUnauthenticated to succeed: %v", err)
	}
	mutSrv, err := uaimcp.NewServer(app, uaimcp.ServerOptions{AllowMutations: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mutSrv.NewHTTPHandler(uaimcp.HTTPConfig{
		ListenAddr: "0.0.0.0:8080", AllowUnauthenticated: true,
	}); err == nil {
		t.Fatal("expected AllowUnauthenticated to fail closed when AllowMutations is enabled")
	}

	// RequiredScopes enforced even when AuthVerifier == nil (external httpsec middleware).
	extMCP, err := srv.NewHTTPHandler(uaimcp.HTTPConfig{
		RequiredScopes: []string{"mcp:read"},
		Mode:           uaimcp.ModeStatelessJSON,
	})
	if err != nil {
		t.Fatal(err)
	}
	postMCP := func(h http.Handler, tok, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://127.0.0.1:8080/mcp", bytes.NewBufferString(body))
		req.Host = "127.0.0.1:8080"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	callFast := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sse_guard_slow_op","arguments":{"hold":false}}}`
	if rec := postMCP(extMCP, "", callFast); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when RequiredScopes set without principal, got %d", rec.Code)
	}

	extAuthWrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, ok := httpsec.ExtractBearerToken(r.Header.Get("Authorization"))
		if !ok {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		switch tok {
		case "scoped-a":
			r = r.WithContext(httpsec.WithPrincipal(r.Context(), httpsec.Principal{ID: "alice", Scopes: []string{"mcp:read"}}))
		case "unscoped":
			r = r.WithContext(httpsec.WithPrincipal(r.Context(), httpsec.Principal{ID: "mallory", Scopes: []string{"other"}}))
		default:
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		extMCP.ServeHTTP(w, r)
	})

	if rec := postMCP(extAuthWrapped, "unscoped", callFast); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when external principal lacks RequiredScopes, got %d", rec.Code)
	}
	if rec := postMCP(extAuthWrapped, "scoped-a", callFast); rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("expected 200 with private, no-store under external auth, got %d hdr=%v body=%s", rec.Code, rec.Header(), rec.Body.String())
	}

	// Per-principal SSE stream limiter isolates tenants.
	sseHandler, err := srv.NewHTTPHandler(uaimcp.HTTPConfig{
		AuthVerifier: func(_ context.Context, r *http.Request) (httpsec.Principal, error) {
			tok, _ := httpsec.ExtractBearerToken(r.Header.Get("Authorization"))
			switch tok {
			case "alice":
				return httpsec.Principal{ID: "alice", Expiration: time.Now().Add(time.Minute)}, nil
			case "bob":
				return httpsec.Principal{ID: "bob", Expiration: time.Now().Add(time.Minute)}, nil
			default:
				return httpsec.Principal{}, httpsec.ErrInvalidToken
			}
		},
		Mode:                                uaimcp.ModeStreamableSSE,
		MaxConcurrentSSEStreams:             4,
		MaxConcurrentSSEStreamsPerPrincipal: 1,
	})
	if err != nil {
		t.Fatal(err)
	}

	callHold := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sse_guard_slow_op","arguments":{"hold":true}}}`
	aliceDone := make(chan int, 1)
	go func() {
		rec := postMCP(sseHandler, "alice", callHold)
		aliceDone <- rec.Code
	}()

	<-entered

	if rec := postMCP(sseHandler, "alice", callFast); rec.Code != http.StatusTooManyRequests {
		close(release)
		t.Fatalf("expected 429 on second concurrent SSE stream for same principal, got %d", rec.Code)
	}
	if rec := postMCP(sseHandler, "bob", callFast); rec.Code != http.StatusOK {
		close(release)
		t.Fatalf("expected 200 for separate principal while alice holds SSE slot, got %d body=%s", rec.Code, rec.Body.String())
	}

	close(release)
	if code := <-aliceDone; code != http.StatusOK {
		t.Fatalf("expected alice's held SSE call to complete 200, got %d", code)
	}
	if rec := postMCP(sseHandler, "alice", callFast); rec.Code != http.StatusOK {
		t.Fatalf("expected alice to succeed after SSE stream release, got %d", rec.Code)
	}
}

func TestMCPAllowedGroupsAndLocalOnlyIsolation(t *testing.T) {
	t.Parallel()

	type in struct {
		ID string `json:"id"`
	}
	type out struct {
		ID string `json:"id"`
	}

	app := uai.NewApp("filter-demo", "0.4.0", "MCP groups and LocalOnly test")
	uai.MustHandleRead(app, uai.OpSpec[in, out]{ID: "datasets.get", Summary: "Get dataset"}, func(_ context.Context, v in) (out, error) { return out(v), nil })
	uai.MustHandleRead(app, uai.OpSpec[in, out]{ID: "tabular.query", Summary: "Query tabular"}, func(_ context.Context, v in) (out, error) { return out(v), nil })
	uai.MustHandleWrite(app, uai.OpSpec[in, out]{
		ID:        "resources.download",
		Summary:   "Download locally",
		LocalOnly: true,
	}, func(_ context.Context, v in) (out, error) { return out(v), nil })

	// Unknown AllowedGroups and LocalOnly-only groups on HTTP MCP both fail closed.
	if _, err := uaimcp.NewServer(app, uaimcp.ServerOptions{AllowedGroups: []string{"typo"}}); err == nil {
		t.Fatal("expected unknown AllowedGroups to fail closed")
	}
	if _, err := uaimcp.NewServer(app, uaimcp.ServerOptions{AllowMutations: true, AllowedGroups: []string{"resources"}}); err == nil {
		t.Fatal("expected LocalOnly-only AllowedGroups on HTTP MCP to fail closed")
	}

	// HTTP MCP exposes only allowed groups and never exposes LocalOnly operations.
	httpSrv, err := uaimcp.NewServer(app, uaimcp.ServerOptions{
		AllowMutations: true,
		AllowedGroups:  []string{"datasets"},
	})
	if err != nil {
		t.Fatalf("NewServer(AllowedGroups): %v", err)
	}
	h, err := httpSrv.NewHTTPHandler(uaimcp.HTTPConfig{Mode: uaimcp.ModeStatelessJSON})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://127.0.0.1:8080/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`))
	req.Host = "127.0.0.1:8080"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	listRec := httptest.NewRecorder()
	h.ServeHTTP(listRec, req)
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), "filter_demo_datasets_get") || strings.Contains(listRec.Body.String(), "tabular_query") || strings.Contains(listRec.Body.String(), "resources_download") {
		t.Fatalf("expected only datasets tool on filtered HTTP MCP, got %d body=%s", listRec.Code, listRec.Body.String())
	}

	// LocalTransport server refuses HTTP exposure fail-closed.
	localSrv, err := uaimcp.NewServer(app, uaimcp.ServerOptions{
		AllowMutations: true,
		LocalTransport: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := localSrv.NewHTTPHandler(uaimcp.HTTPConfig{Mode: uaimcp.ModeStatelessJSON}); err == nil {
		t.Fatal("expected NewHTTPHandler to refuse LocalTransport server")
	}
}
