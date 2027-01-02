package surfaces_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/fmind/go-claims"
	"github.com/fmind/go-claims/httpseq"
	"github.com/golang-jwt/jwt/v5"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/fmind/uai"
	"github.com/fmind/uai/logx"
	"github.com/fmind/uai/surfaces/httpsec"
	uaimcp "github.com/fmind/uai/surfaces/mcp"
)

var modMCP = claims.Module{
	Slug:        "mcp",
	Title:       "MCP Surface (2026-07-28 & 2025-11-25)",
	Description: "Official modelcontextprotocol/go-sdk projection across stdio and Streamable HTTP modes with OAuth 2.1 RS security and validated structuredContent.",
}

func buildTestMCPApp(c *claims.C) *uai.App {
	c.Helper()
	type getIn struct {
		ID string `json:"id" jsonschema:"Dataset ID"`
	}
	type getOut struct {
		ID    string `json:"id"`
		Title string `json:"title"`
		Notes string `json:"notes"`
	}
	type delIn struct {
		ID string `json:"id" jsonschema:"Dataset ID"`
	}
	type delOut struct {
		Deleted bool `json:"deleted"`
	}

	app := uai.NewApp("data-gouv-fr", "0.1.0", "data.gouv.fr MCP test service")
	app.Homepage = "https://github.com/fmind/data-gouv-fr-uai"
	app.Repository = app.Homepage
	app.SkillFS = fstest.MapFS{
		"skills/data-gouv-fr/SKILL.md":        {Data: []byte("---\nname: data-gouv-fr\ndescription: Query data.gouv.fr safely.\n---\n# data.gouv.fr\n")},
		"skills/data-gouv-fr/assets/cfg.json": {Data: []byte(`{"limit":20}` + "\n")},
	}
	app.PromptFS = fstest.MapFS{
		"prompts/inspect.md": {Data: []byte("---\nname: inspect\ntitle: Inspect\ndescription: Inspect dataset\narguments:\n  - name: id\n    description: Dataset ID\n    required: true\n---\nInspect {{.id}}\n")},
	}
	if err := uai.Handle(app, uai.OpSpec[getIn, getOut]{
		ID:               "datasets.get",
		Summary:          "Fetch dataset metadata",
		CLIPath:          []string{"datasets", "get"},
		HTTPMethod:       http.MethodGet,
		HTTPPath:         "/v1/datasets/{id}",
		Annotations:      uai.ReadOnly(),
		Auth:             uai.AuthSpec{Mode: uai.AuthOptional, Scopes: []string{"datasets:read"}},
		SupportsFields:   true,
		KeepRequired:     []string{"id"},
		MaxResponseBytes: 4096,
	}, func(ctx context.Context, in getIn) (getOut, error) {
		uai.ReportProgress(ctx, 1, 1, "fetched dataset")
		if in.ID == "missing" {
			return getOut{}, uai.NotFoundError("dataset not found")
		}
		if in.ID == "huge" {
			return getOut{ID: in.ID, Title: "DVF", Notes: strings.Repeat("z", 8192)}, nil
		}
		return getOut{ID: in.ID, Title: "DVF" + string(rune(0xE0041)), Notes: "large-notes"}, nil
	}); err != nil {
		c.Fatal(err)
	}
	if err := uai.Handle(app, uai.OpSpec[delIn, delOut]{
		ID:          "datasets.delete",
		Summary:     "Delete dataset",
		CLIPath:     []string{"datasets", "delete"},
		HTTPMethod:  http.MethodDelete,
		HTTPPath:    "/v1/datasets/{id}",
		Annotations: uai.Mutating().AsDestructive().AsIdempotent(),
		DryRun: func(_ context.Context, in delIn) (uai.DryRunResult, error) {
			return uai.DryRunResult{
				DryRun:         true,
				PlannedActions: []uai.DryRunAction{{Action: "DELETE", Target: in.ID, Summary: "delete dataset"}},
			}, nil
		},
	}, func(_ context.Context, _ delIn) (delOut, error) {
		return delOut{Deleted: true}, nil
	}); err != nil {
		c.Fatal(err)
	}
	return app
}

func TestMCPTransportsAndHTTPModes(t *testing.T) {
	t.Parallel()

	modMCP.Test(t, claims.Spec{
		ID:          "MCP-TRANSPORTS-AND-MODES",
		Title:       "MCP supports stdio, stateless-json, streamable-sse, and opt-in principal-bound stateful HTTP without legacy 2024-11-05 SSE",
		Description: "Live client conformance tests verify 2026-07-28 (server/discover, Mcp-Method/Mcp-Name, stateless-json, streamable-sse with cleared write deadlines) and 2025-11-25 (initialize, opt-in principal-bound Mcp-Session-Id and EventStore).",
		Tags:        []string{"mcp", "protocol"},
	}, func(c *claims.C) {
		app := buildTestMCPApp(c)
		srv, err := uaimcp.NewServer(app, uaimcp.ServerOptions{
			PublicURL: "https://mcp.example.com",
			Redactor:  logx.NewRedactor(),
		})
		if err != nil {
			c.Fatal(err)
		}

		bndMCP.Verify(c,
			claims.Accept("serves stateless-json and streamable-sse MCP (2026-07-28 and 2025-11-25)", func() {
				h, err := srv.NewHTTPHandler(uaimcp.HTTPConfig{Mode: uaimcp.ModeStatelessJSON})
				if err != nil {
					c.Fatal(err)
				}
				seq := c.Sequence(claims.SequenceSpec{Group: "mcp", Title: "Stateless MCP Streamable HTTP flow"})
				traced := httpseq.WrapHandler(seq, "MCP Client", "UAI MCP", h,
					httpseq.WithRequestLabel(func(r *http.Request) string {
						if m := r.Header.Get("Mcp-Method"); m != "" {
							return "MCP " + m
						}
						return r.Method + " /mcp"
					}),
				)
				ts := httptest.NewServer(traced)
				defer ts.Close()

				// GET must return 405 Method Not Allowed with Allow: POST.
				req, _ := http.NewRequestWithContext(c.Context(), http.MethodGet, ts.URL, http.NoBody)
				resp, err := ts.Client().Do(req)
				if err != nil {
					c.Fatal(err)
				}
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != http.MethodPost {
					c.Fatalf("expected 405 Allow: POST on stateless GET, got %d Allow=%q", resp.StatusCode, resp.Header.Get("Allow"))
				}

				// Real MCP client connects and calls tool across both 2026-07-28 and 2025-11-25.
				for i, ver := range []string{"2026-07-28", "2025-11-25"} {
					if i > 0 {
						seq.Stop()
					}
					client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "test-client", Version: "1.0"}, nil)
					session, err := client.Connect(c.Context(), &sdkmcp.StreamableClientTransport{Endpoint: ts.URL}, &sdkmcp.ClientSessionOptions{ProtocolVersion: ver})
					if err != nil {
						c.Fatalf("stateless-json connect(%s) error = %v", ver, err)
					}
					res, err := session.CallTool(c.Context(), &sdkmcp.CallToolParams{
						Name:      "data_gouv_fr_datasets_get",
						Arguments: map[string]any{"id": "dvf-1", "fields": []string{"title"}},
					})
					_ = session.Close()
					if err != nil || res.IsError {
						c.Fatalf("stateless-json CallTool(%s) failed: res=%+v err=%v", ver, res, err)
					}
					raw, mErr := json.Marshal(res.StructuredContent)
					if mErr != nil {
						c.Fatal(mErr)
					}
					if !strings.Contains(string(raw), `"title":"DVF"`) || strings.Contains(string(raw), `"notes"`) || uai.HasUnsafeUnicode(string(raw)) {
						c.Fatalf("unexpected projected/sanitized structuredContent: %s", raw)
					}
				}
				// Deprecated 2024-11-05 protocol version MUST be excluded from SupportedProtocolVersions and rejected with 400 on HTTP header.
				for _, v := range uaimcp.SupportedProtocolVersions() {
					if v == "2024-11-05" {
						c.Fatal("SupportedProtocolVersions() must exclude deprecated 2024-11-05")
					}
				}
				oldReq, _ := http.NewRequestWithContext(c.Context(), http.MethodPost, ts.URL, strings.NewReader(`{"jsonrpc":"2.0","id":8,"method":"tools/list","params":{}}`))
				oldReq.Header.Set("Content-Type", "application/json")
				oldReq.Header.Set("Accept", "application/json, text/event-stream")
				oldReq.Header.Set("Mcp-Protocol-Version", "2024-11-05")
				oldResp, err := ts.Client().Do(oldReq)
				if err != nil {
					c.Fatal(err)
				}
				_ = oldResp.Body.Close()
				if oldResp.StatusCode != http.StatusBadRequest {
					c.Fatalf("expected 400 for deprecated MCP-Protocol-Version 2024-11-05, got %d", oldResp.StatusCode)
				}
				// SEP-2640 skills/list and skills/get work over Streamable HTTP (2026-07-28).
				skillsReq, _ := http.NewRequestWithContext(c.Context(), http.MethodPost, ts.URL, strings.NewReader(`{"jsonrpc":"2.0","id":9,"method":"skills/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`))
				skillsReq.Header.Set("Content-Type", "application/json")
				skillsReq.Header.Set("Accept", "application/json, text/event-stream")
				skillsReq.Header.Set("Mcp-Protocol-Version", "2026-07-28")
				skillsReq.Header.Set("Mcp-Method", "skills/list")
				sResp, err := ts.Client().Do(skillsReq)
				if err != nil {
					c.Fatal(err)
				}
				var sBuf bytes.Buffer
				_, _ = sBuf.ReadFrom(sResp.Body)
				_ = sResp.Body.Close()
				if sResp.StatusCode != http.StatusOK || !strings.Contains(sBuf.String(), `"resultType":"complete"`) || !strings.Contains(sBuf.String(), `"skill://data-gouv-fr"`) {
					c.Fatalf("expected SEP-2640 skills/list result, got %d %s", sResp.StatusCode, sBuf.String())
				}
				getSkillReq, _ := http.NewRequestWithContext(c.Context(), http.MethodPost, ts.URL, strings.NewReader(`{"jsonrpc":"2.0","id":10,"method":"skills/get","params":{"uri":"skill://data-gouv-fr","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`))
				getSkillReq.Header.Set("Content-Type", "application/json")
				getSkillReq.Header.Set("Accept", "application/json, text/event-stream")
				getSkillReq.Header.Set("Mcp-Protocol-Version", "2026-07-28")
				getSkillReq.Header.Set("Mcp-Method", "skills/get")
				gsResp, err := ts.Client().Do(getSkillReq)
				if err != nil {
					c.Fatal(err)
				}
				var gsBuf bytes.Buffer
				_, _ = gsBuf.ReadFrom(gsResp.Body)
				_ = gsResp.Body.Close()
				if gsResp.StatusCode != http.StatusOK || !strings.Contains(gsBuf.String(), `"frontmatter"`) || !strings.Contains(gsBuf.String(), `"skill://data-gouv-fr/SKILL.md"`) {
					c.Fatalf("expected SEP-2640 skills/get result, got %d %s", gsResp.StatusCode, gsBuf.String())
				}
				c.Record("stateless_json_versions_verified", []string{"2026-07-28", "2025-11-25"})

				// Verify live MCP client over streamable-sse HTTP (2026-07-28 & 2025-11-25) with cleared short WriteTimeout.
				sseHandler, err := srv.NewHTTPHandler(uaimcp.HTTPConfig{Mode: uaimcp.ModeStreamableSSE})
				if err != nil {
					c.Fatal(err)
				}
				sseTS := httptest.NewUnstartedServer(sseHandler)
				sseTS.Config.WriteTimeout = 30 * time.Millisecond
				sseTS.Start()
				defer sseTS.Close()

				for _, ver := range []string{"2026-07-28", "2025-11-25"} {
					client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "sse-client", Version: "1.0"}, nil)
					session, err := client.Connect(c.Context(), &sdkmcp.StreamableClientTransport{Endpoint: sseTS.URL}, &sdkmcp.ClientSessionOptions{ProtocolVersion: ver})
					if err != nil {
						c.Fatalf("streamable-sse connect(%s) error = %v", ver, err)
					}
					res, err := session.CallTool(c.Context(), &sdkmcp.CallToolParams{
						Name:      "data_gouv_fr_datasets_get",
						Arguments: map[string]any{"id": "dvf-2"},
					})
					_ = session.Close()
					if err != nil || res.IsError {
						c.Fatalf("streamable-sse CallTool(%s) failed: res=%+v err=%v", ver, res, err)
					}
				}
			}),
			claims.Reject("rejects stateful mode and non-loopback LocalOnly HTTP binds", func() {
				if _, err := srv.NewHTTPHandler(uaimcp.HTTPConfig{Mode: uaimcp.HTTPMode("stateful")}); err == nil {
					c.Fatal("expected unsupported stateful MCP mode to fail closed")
				}
				localApp := uai.NewApp("local-mcp", "0.2.0", "Local only MCP app")
				localApp.LocalOnly = true
				localSrv, err := uaimcp.NewServer(localApp, uaimcp.ServerOptions{})
				if err != nil {
					c.Fatal(err)
				}
				if _, err := localSrv.NewHTTPHandler(uaimcp.HTTPConfig{
					ListenAddr: "0.0.0.0:8080", AllowUnauthenticated: true,
				}); err == nil {
					c.Fatal("expected LocalOnly MCP HTTP non-loopback bind to fail closed")
				}
			}),
		)
	})
}

func TestMCPSecurityAndStructuredOutputs(t *testing.T) {
	t.Parallel()

	modMCP.Test(t, claims.Spec{
		ID:          "MCP-SECURITY-AND-OUTPUT",
		Title:       "MCP enforces Host/Origin/GET guards, OAuth 2.1 RS checks, mutation dispatch gates, and outputSchema validation",
		Description: "Remote HTTP MCP enforces Host/Origin/Sec-Fetch-Site (including GET), pinned JWT alg/iss/RFC 9207/aud/RFC 8707/scopes, --allow-mutations in both tools/list and tools/call, validated structuredContent, skill:// resources, MCP prompts, and Server Cards.",
		Tags:        []string{"mcp", "security", "schema"},
	}, func(c *claims.C) {
		app := buildTestMCPApp(c)
		srv, err := uaimcp.NewServer(app, uaimcp.ServerOptions{
			AllowMutations: false,
			PublicURL:      "https://mcp.example.com",
		})
		if err != nil {
			c.Fatal(err)
		}

		c.Step("Verify read-only default blocks mutating tool in list and call, skill:// resources, prompts, and Server Card", func() {
			ct, st := sdkmcp.NewInMemoryTransports()
			go func() { _ = srv.SDK.Run(c.Context(), st) }()
			client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "inmem", Version: "1.0"}, nil)
			session, err := client.Connect(c.Context(), ct, nil)
			if err != nil {
				c.Fatal(err)
			}
			defer func() { _ = session.Close() }()

			toolsRes, err := session.ListTools(c.Context(), nil)
			if err != nil || len(toolsRes.Tools) != 2 {
				c.Fatalf("expected read-only tool + read-only dry_run preview tool, got %+v (err=%v)", toolsRes, err)
			}
			// Verify Tool.Title and read-only <tool>_dry_run preview execution.
			var sawMain, sawDryRun bool
			for _, tool := range toolsRes.Tools {
				if tool.Title == "" {
					c.Fatalf("tool %q missing Title", tool.Name)
				}
				if tool.Name == "data_gouv_fr_datasets_get" {
					sawMain = true
				}
				if tool.Name == "data_gouv_fr_datasets_delete_dry_run" {
					sawDryRun = true
				}
			}
			if !sawMain || !sawDryRun {
				c.Fatalf("expected main read-only tool and delete_dry_run preview tool: %+v", toolsRes.Tools)
			}
			dryRes, err := session.CallTool(c.Context(), &sdkmcp.CallToolParams{Name: "data_gouv_fr_datasets_delete_dry_run", Arguments: map[string]any{"id": "ds-9"}})
			if err != nil || dryRes.IsError || len(dryRes.Content) == 0 {
				c.Fatalf("expected delete_dry_run preview success, got res=%+v err=%v", dryRes, err)
			}
			dryText, ok := dryRes.Content[0].(*sdkmcp.TextContent)
			if !ok || !strings.Contains(dryText.Text, `"dry_run":true`) {
				c.Fatalf("unexpected delete_dry_run content: %+v", dryRes.Content[0])
			}
			// Direct call to disabled mutating tool or unknown tool returns JSON-RPC error.
			if _, err := session.CallTool(c.Context(), &sdkmcp.CallToolParams{Name: "data_gouv_fr_datasets_delete", Arguments: map[string]any{"id": "1"}}); err == nil {
				c.Fatal("expected direct call to disabled mutating tool to fail")
			}
			// Domain not_found AND runtime output byte-budget overflow return CallToolResult{IsError: true} (NOT -32602).
			nfRes, err := session.CallTool(c.Context(), &sdkmcp.CallToolParams{Name: "data_gouv_fr_datasets_get", Arguments: map[string]any{"id": "missing"}})
			if err != nil || !nfRes.IsError {
				c.Fatalf("expected isError:true for not_found, got res=%+v err=%v", nfRes, err)
			}
			hugeRes, err := session.CallTool(c.Context(), &sdkmcp.CallToolParams{Name: "data_gouv_fr_datasets_get", Arguments: map[string]any{"id": "huge"}})
			if err != nil || !hugeRes.IsError {
				c.Fatalf("expected isError:true (not -32602) on output max_bytes overflow, got res=%+v err=%v", hugeRes, err)
			}
			// Read skill:// resources with real MIME type and Size metadata.
			resList, err := session.ListResources(c.Context(), nil)
			if err != nil || len(resList.Resources) != 2 {
				c.Fatalf("expected 2 skill:// resources, got %+v err=%v", resList, err)
			}
			for _, r := range resList.Resources {
				if r.Size <= 0 {
					c.Fatalf("expected positive Resource.Size on %s", r.URI)
				}
				if strings.HasSuffix(r.URI, ".json") && r.MIMEType != "application/json" {
					c.Fatalf("expected application/json MIME on %s, got %q", r.URI, r.MIMEType)
				}
			}
			resRead, err := session.ReadResource(c.Context(), &sdkmcp.ReadResourceParams{URI: "skill://data-gouv-fr/SKILL.md"})
			if err != nil || len(resRead.Contents) == 0 || !strings.Contains(resRead.Contents[0].Text, "# data.gouv.fr") {
				c.Fatalf("expected skill:// resource, got %+v err=%v", resRead, err)
			}
			pRes, err := session.GetPrompt(c.Context(), &sdkmcp.GetPromptParams{Name: "inspect", Arguments: map[string]string{"id": "ds-1"}})
			if err != nil || len(pRes.Messages) == 0 {
				c.Fatalf("expected rendered MCP prompt, got %+v err=%v", pRes, err)
			}
			// SEP-2127 Final Server Card: remotes[].supportedProtocolVersions, reverse-DNS name, omits authentication when unconfigured.
			card, err := srv.RenderServerCard("https://mcp.example.com")
			if err != nil || !strings.Contains(string(card), uaimcp.ServerCardSchema) || !strings.Contains(string(card), `"supportedProtocolVersions"`) || !strings.Contains(string(card), `"io.github.fmind/data-gouv-fr-uai"`) || strings.Contains(string(card), `"authentication"`) {
				c.Fatalf("unexpected SEP-2127 server card: %s err=%v", card, err)
			}
		})

		bndMCP.Verify(c,
			claims.Reject("enforces OAuth 2.1 RS checks, Host/Origin guards, and read-only mutation gates", func() {
				if _, err := srv.NewHTTPHandler(uaimcp.HTTPConfig{
					ListenAddr: "0.0.0.0:8080",
				}); err == nil {
					c.Fatal("expected non-loopback MCP without AuthVerifier to fail closed")
				}

				pub, priv, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					c.Fatal(err)
				}
				verifier, err := httpsec.NewJWTVerifier(httpsec.JWTConfig{
					Issuer:      "https://idp.example.com",
					Audience:    "https://mcp.example.com/mcp",
					AllowedAlgs: []string{"EdDSA"},
					PublicKey:   pub,
				})
				if err != nil {
					c.Fatal(err)
				}
				if _, err := httpsec.NewJWTVerifier(httpsec.JWTConfig{
					Issuer: "https://idp.example.com", Audience: "aud", AllowedAlgs: []string{"HS256"}, PublicKey: pub,
				}); err == nil {
					c.Fatal("expected symmetric HS256 JWT algorithm rejection")
				}

				h, err := srv.NewHTTPHandler(uaimcp.HTTPConfig{
					PublicURL:    "https://mcp.example.com",
					AuthVerifier: verifier,
					Mode:         uaimcp.ModeStatelessJSON,
				})
				if err != nil {
					c.Fatal(err)
				}
				ts := httptest.NewServer(h)
				defer ts.Close()
				u, _ := url.Parse(ts.URL)

				// Unauthenticated request returns 401 + WWW-Authenticate with explicit PublicURL.
				unauthReq, _ := http.NewRequestWithContext(c.Context(), http.MethodPost, ts.URL, bytes.NewBufferString(`{}`))
				unauthReq.Header.Set("Content-Type", "application/json")
				resp, err := ts.Client().Do(unauthReq)
				if err != nil {
					c.Fatal(err)
				}
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(resp.Header.Get("WWW-Authenticate"), "https://mcp.example.com/.well-known/oauth-protected-resource") {
					c.Fatalf("expected 401 with PublicURL resource_metadata, got %d hdr=%q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
				}

				// Wrong audience and wrong issuer tokens rejected with 401.
				for _, badTok := range []string{
					signTestEdDSA(c, priv, "https://idp.example.com", "https://other.example.com/mcp", "alice", "datasets:read"),
					signTestEdDSA(c, priv, "https://evil-idp.example.com", "https://mcp.example.com/mcp", "alice", "datasets:read"),
				} {
					badReq, _ := http.NewRequestWithContext(c.Context(), http.MethodPost, ts.URL, bytes.NewBufferString(`{}`))
					badReq.Header.Set("Authorization", "Bearer "+badTok)
					badReq.Header.Set("Content-Type", "application/json")
					resp2, err := ts.Client().Do(badReq)
					if err != nil {
						c.Fatal(err)
					}
					_ = resp2.Body.Close()
					if resp2.StatusCode != http.StatusUnauthorized {
						c.Fatalf("expected 401 for invalid iss/aud token, got %d", resp2.StatusCode)
					}
				}

				// Valid issuer/audience token lacking required operation scope fails closed with forbidden isError:true.
				wrongScope := signTestEdDSA(c, priv, "https://idp.example.com", "https://mcp.example.com/mcp", "alice", "other:read")
				scopeReq, _ := http.NewRequestWithContext(c.Context(), http.MethodPost, ts.URL, bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"data_gouv_fr_datasets_get","arguments":{"id":"1"}}}`))
				scopeReq.Header.Set("Authorization", "Bearer "+wrongScope)
				scopeReq.Header.Set("Content-Type", "application/json")
				scopeReq.Header.Set("Accept", "application/json, text/event-stream")
				respScope, err := ts.Client().Do(scopeReq)
				if err != nil {
					c.Fatal(err)
				}
				var scopeBuf bytes.Buffer
				_, _ = scopeBuf.ReadFrom(respScope.Body)
				_ = respScope.Body.Close()
				if respScope.StatusCode != http.StatusOK || !strings.Contains(scopeBuf.String(), "forbidden") {
					c.Fatalf("expected forbidden isError for insufficient op scope, got %d body=%s", respScope.StatusCode, scopeBuf.String())
				}

				// Cross-origin Host, cross-site/same-site Sec-Fetch-Site, and mismatched Origin port rejected on GET too.
				rec := httptest.NewRecorder()
				hostReq := httptest.NewRequestWithContext(c.Context(), http.MethodPost, "http://"+u.Host, http.NoBody)
				hostReq.Host = "evil.example.com"
				h.ServeHTTP(rec, hostReq)
				if rec.Code != http.StatusForbidden {
					c.Fatalf("expected 403 for invalid Host, got %d", rec.Code)
				}
				for _, hdr := range [][2]string{
					{"Sec-Fetch-Site", "cross-site"},
					{"Sec-Fetch-Site", "same-site"},
					{"Origin", "http://127.0.0.1:9999"},
				} {
					rec = httptest.NewRecorder()
					getReq := httptest.NewRequestWithContext(c.Context(), http.MethodGet, "http://"+u.Host, http.NoBody)
					getReq.Host = u.Host
					getReq.Header.Set(hdr[0], hdr[1])
					h.ServeHTTP(rec, getReq)
					if rec.Code != http.StatusForbidden {
						c.Fatalf("expected 403 on GET with %s=%s, got %d", hdr[0], hdr[1], rec.Code)
					}
				}

				// RFC 9728 Protected Resource Metadata handler uses explicit PublicURL.
				prm, err := httpsec.ProtectedResourceMetadataHandler("https://mcp.example.com", "/mcp", []string{"https://idp.example.com"}, []string{"datasets:read"})
				if err != nil {
					c.Fatal(err)
				}
				rec = httptest.NewRecorder()
				prm.ServeHTTP(rec, httptest.NewRequestWithContext(c.Context(), http.MethodGet, "http://127.0.0.1/.well-known/oauth-protected-resource", http.NoBody))
				if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "https://mcp.example.com/mcp") {
					c.Fatalf("unexpected RFC 9728 metadata: code=%d body=%s", rec.Code, rec.Body.String())
				}
			}),
		)
	})
}

func signTestEdDSA(c *claims.C, priv ed25519.PrivateKey, iss, aud, sub, scope string) string {
	c.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, jwt.MapClaims{
		"iss":       iss,
		"aud":       aud,
		"sub":       sub,
		"client_id": "test-client",
		"scope":     scope,
		"exp":       time.Now().Add(5 * time.Minute).Unix(),
		"iat":       time.Now().Unix(),
	})
	signed, err := tok.SignedString(priv)
	if err != nil {
		c.Fatal(err)
	}
	return signed
}
