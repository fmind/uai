package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/fmind/uai/httpclient"
	"github.com/fmind/uai/surfaces/httpsec"
)

type cappedBuffer struct {
	mu  sync.Mutex
	max int
	buf bytes.Buffer
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	rem := c.max - c.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			_, _ = c.buf.Write(p[:rem])
		} else {
			_, _ = c.buf.Write(p)
		}
	}
	return len(p), nil
}

func (c *cappedBuffer) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String()
}

func checkLocalHTTPServer(ctx context.Context, bin string, report *checkReport) {
	addr, err := reserveLoopbackAddr(ctx)
	if err != nil {
		report.fail("http.agent_local", "allocate loopback port: "+err.Error())
		return
	}
	baseURL := "http://" + addr

	srvCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	cmd := exec.CommandContext(srvCtx, bin, "api", "agent", "--listen", addr, "--public-url", baseURL, "--mount-mcp") //nolint:gosec // user-selected --bin executable bound strictly to 127.0.0.1
	stderrBuf := &cappedBuffer{max: 4096}
	cmd.Stderr = stderrBuf
	if err := cmd.Start(); err != nil {
		report.fail("http.agent_local", "start api agent: "+err.Error())
		return
	}
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		_ = cmd.Wait()
	}()
	defer func() {
		cancel()
		<-doneCh
	}()

	hc, err := newCheckHTTPClient(baseURL, true)
	if err != nil {
		report.fail("http.agent_local", err.Error())
		return
	}
	ready, exitedEarly := waitForHealth(srvCtx, hc, baseURL, doneCh)
	if !ready {
		msg := compactLine(stderrBuf.String())
		if exitedEarly && strings.Contains(msg, `unknown command "api"`) {
			report.skip("http.agent_local", "binary omits api surface (LocalOnly)")
			return
		}
		detail := "api agent /health did not become ready within 5s"
		if exitedEarly {
			detail = "api agent exited before /health became ready"
		}
		if msg != "" {
			detail += ": " + msg
		}
		report.fail("http.agent_local", detail)
		return
	}
	checkHTTPURL(srvCtx, baseURL, "", true, true, report)
}

func reserveLoopbackAddr(ctx context.Context) (string, error) {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr, nil
}

func waitForHealth(ctx context.Context, hc *httpclient.Client, baseURL string, doneCh <-chan struct{}) (ready, exitedEarly bool) {
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-doneCh:
			return false, true
		case <-ctx.Done():
			return false, false
		default:
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/health", http.NoBody)
		if err == nil {
			if resp, doErr := hc.Do(ctx, req); doErr == nil && resp.StatusCode == http.StatusOK {
				return true, false
			}
		}
		select {
		case <-doneCh:
			return false, true
		case <-ctx.Done():
			return false, false
		case <-time.After(40 * time.Millisecond):
		}
	}
	return false, false
}

func newCheckHTTPClient(baseURL string, allowLoopback bool) (*httpclient.Client, error) {
	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid --url %q", baseURL)
	}
	isLoopbackTarget := allowLoopback && httpsec.IsLoopbackListen(u.Hostname())
	return httpclient.New(httpclient.Config{
		AllowedHosts:      []string{u.Hostname()},
		AllowLoopback:     isLoopbackTarget,
		AllowInsecureHTTP: isLoopbackTarget,
		Timeout:           5 * time.Second,
		MaxRetries:        0,
	})
}

func checkHTTPURL(ctx context.Context, rawBase, bearer string, allowLoopback, checkLocalExtras bool, report *checkReport) {
	base := strings.TrimRight(strings.TrimSpace(rawBase), "/")
	hc, err := newCheckHTTPClient(base, allowLoopback)
	if err != nil {
		report.fail("http.url", err.Error())
		return
	}

	probe := func(method, path string, headers map[string]string, body string) (httpclient.Response, error) {
		var rdr io.Reader = http.NoBody
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, reqErr := http.NewRequestWithContext(ctx, method, base+path, rdr)
		if reqErr != nil {
			return httpclient.Response{}, reqErr
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		return hc.Do(ctx, req)
	}

	checkHTTPHealthAndHeaders(probe, report)
	checkHTTPDiscoveryRoutes(probe, report)
	checkHTTPProblem404(probe, report)
	if checkLocalExtras {
		checkHTTPLocalMCPAndHostGuard(ctx, base, hc, probe, report)
	}
}

type probeFunc func(method, path string, headers map[string]string, body string) (httpclient.Response, error)

func checkHTTPHealthAndHeaders(probe probeFunc, report *checkReport) {
	resp, err := probe(http.MethodGet, "/health", nil, "")
	if err != nil || resp.StatusCode != http.StatusOK {
		report.fail("http.health", fmt.Sprintf("GET /health failed: status=%d err=%v", resp.StatusCode, err))
		return
	}
	if resp.Headers.Get("X-Content-Type-Options") != "nosniff" || resp.Headers.Get("X-Frame-Options") != "DENY" {
		report.fail("http.security_headers", "missing baseline X-Content-Type-Options: nosniff or X-Frame-Options: DENY")
		return
	}
	report.pass("http.health", "200 OK with baseline security headers")
}

func checkHTTPDiscoveryRoutes(probe probeFunc, report *checkReport) {
	mdResp, err := probe(http.MethodGet, "/", map[string]string{"Accept": "text/markdown"}, "")
	if err != nil || mdResp.StatusCode != http.StatusOK || !strings.Contains(mdResp.Headers.Get("Content-Type"), "text/markdown") || mdResp.Headers.Get("Link") == "" {
		report.fail("http.root_markdown", fmt.Sprintf("GET / Accept: text/markdown failed: status=%d ct=%q err=%v", mdResp.StatusCode, mdResp.Headers.Get("Content-Type"), err))
	} else {
		report.pass("http.root_markdown", "Markdown for Agents + RFC 8288 Link headers")
	}

	routes := []struct {
		id      string
		path    string
		mustSee string
	}{
		{"http.openapi", "/openapi.json", `"3.1.0"`},
		{"http.llms_txt", "/llms.txt", "# "},
		{"http.api_catalog", "/.well-known/api-catalog", `"linkset"`},
	}
	for _, rt := range routes {
		resp, rErr := probe(http.MethodGet, rt.path, nil, "")
		if rErr != nil || resp.StatusCode != http.StatusOK || !strings.Contains(string(resp.Body), rt.mustSee) {
			report.fail(rt.id, fmt.Sprintf("GET %s failed: status=%d err=%v", rt.path, resp.StatusCode, rErr))
			continue
		}
		report.pass(rt.id, "200 OK")
	}
}

func checkHTTPProblem404(probe probeFunc, report *checkReport) {
	resp, err := probe(http.MethodGet, "/__uai_check_not_found__", nil, "")
	if err != nil || resp.StatusCode != http.StatusNotFound || !strings.Contains(resp.Headers.Get("Content-Type"), "application/problem+json") {
		report.fail("http.rfc9457_404", fmt.Sprintf("expected 404 application/problem+json, got status=%d ct=%q err=%v", resp.StatusCode, resp.Headers.Get("Content-Type"), err))
		return
	}
	report.pass("http.rfc9457_404", "404 emits RFC 9457 application/problem+json")
}

func checkHTTPLocalMCPAndHostGuard(ctx context.Context, base string, hc *httpclient.Client, probe probeFunc, report *checkReport) {
	cardResp, err := probe(http.MethodGet, "/mcp/server-card", nil, "")
	if err != nil || cardResp.StatusCode != http.StatusOK || !strings.Contains(string(cardResp.Body), `"supportedProtocolVersions"`) {
		report.fail("http.mcp_server_card", fmt.Sprintf("GET /mcp/server-card failed: status=%d err=%v", cardResp.StatusCode, err))
	} else {
		report.pass("http.mcp_server_card", "SEP-2127 Server Card present")
	}

	// Verify deprecated MCP 2024-11-05 header is rejected with 400.
	oldResp, err := probe(http.MethodPost, "/mcp", map[string]string{
		"Content-Type":         "application/json",
		"Accept":               "application/json, text/event-stream",
		"Mcp-Protocol-Version": "2024-11-05",
	}, `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`)
	if err != nil || oldResp.StatusCode != http.StatusBadRequest {
		report.fail("http.mcp_reject_2024", fmt.Sprintf("expected 400 for deprecated 2024-11-05, got status=%d err=%v", oldResp.StatusCode, err))
	} else {
		report.pass("http.mcp_reject_2024", "deprecated MCP 2024-11-05 rejected with 400")
	}

	// Verify DNS-rebinding Host header is rejected with 403.
	rebindReq, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/health", http.NoBody)
	if err != nil {
		report.fail("http.host_guard", err.Error())
		return
	}
	rebindReq.Host = "attacker.example.com"
	rebindResp, err := hc.Do(ctx, rebindReq)
	if err != nil || rebindResp.StatusCode != http.StatusForbidden {
		report.fail("http.host_guard", fmt.Sprintf("expected 403 on DNS-rebinding Host, got status=%d err=%v", rebindResp.StatusCode, err))
		return
	}
	report.pass("http.host_guard", "DNS-rebinding Host rejected with 403")
}
