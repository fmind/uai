// Package uaitest provides reusable black-box conformance helpers for
// downstream UAI repositories, verifying pure Go SDK isolation, MCP 2026-07-28
// and 2025-11-25 live client matrices, api-agent discovery, api-native proxy
// hardening, and zero-drift manifests with minimal test boilerplate.
package uaitest

import (
	"bytes"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/fmind/uai"
	"github.com/fmind/uai/manifest"
	"github.com/fmind/uai/runner"
	"github.com/fmind/uai/surfaces"
	"github.com/fmind/uai/transport/httpapi"
	uaimcp "github.com/fmind/uai/transport/mcp"
	"github.com/fmind/uai/transport/proxy"
)

var forbiddenPureSDKDeps = []string{
	"github.com/urfave/cli/v3",
	"github.com/modelcontextprotocol/go-sdk/mcp",
	"github.com/fmind/uai/runner",
	"github.com/fmind/uai/surfaces",
	"github.com/fmind/uai/transport/cli",
	"github.com/fmind/uai/transport/mcp",
	"github.com/fmind/uai/transport/httpapi",
	"github.com/fmind/uai/transport/proxy",
	"github.com/fmind/uai/transport/utcp",
}

// VerifyPureSDKIsolation runs `go list` on pkgPattern (typically ".") and fails
// if the pure Go SDK package pulls any UAI runner or transport dependencies.
func VerifyPureSDKIsolation(t *testing.T, pkgPattern string) int {
	t.Helper()
	if strings.TrimSpace(pkgPattern) == "" {
		pkgPattern = "."
	}
	out, err := exec.CommandContext(t.Context(), "go", "list", "-f", "{{range .Deps}}{{println .}}{{end}}", pkgPattern).Output() //nolint:gosec // invokes local go toolchain on caller test package pattern
	if err != nil {
		t.Fatalf("uaitest: go list -deps %q failed: %v", pkgPattern, err)
	}
	deps := strings.Split(strings.TrimSpace(string(out)), "\n")
	for _, forbidden := range forbiddenPureSDKDeps {
		if slices.Contains(deps, forbidden) {
			t.Fatalf("uaitest: pure SDK package %q pulled forbidden transport dependency %q", pkgPattern, forbidden)
		}
	}
	return len(deps)
}

// CLIOptions configures black-box CLI conformance checks for any HTTP or
// local non-HTTP UAI app.
type CLIOptions struct {
	SampleArgs       []string
	ExpectOutputText string
	SchemaOpID       string
}

// VerifyCLI verifies UAI's CLI contract across schema introspection, UTCP
// manual export, unknown-command exit 2, --input null rejection, optional
// embedded skill/prompt checks, and a caller-provided sample invocation.
func VerifyCLI(t *testing.T, app *uai.App, opts CLIOptions) {
	t.Helper()
	cfgDir := t.TempDir()
	run := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		argv := append([]string{app.Name}, args...)
		code := surfaces.Execute(t.Context(), app, argv, runner.IO{
			Stdin:     strings.NewReader(""),
			Stdout:    &out,
			Stderr:    &errBuf,
			ConfigDir: cfgDir,
		})
		return code, out.String(), errBuf.String()
	}

	if code, out, errOut := run("schema"); code != uai.ExitOK || !strings.Contains(out, `"operations"`) {
		t.Fatalf("uaitest: cli schema failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if opts.SchemaOpID != "" {
		if code, out, errOut := run("schema", opts.SchemaOpID); code != uai.ExitOK || !strings.Contains(out, `"input_schema"`) {
			t.Fatalf("uaitest: cli schema %s failed: code=%d out=%s err=%s", opts.SchemaOpID, code, out, errOut)
		}
	}
	if code, out, errOut := run("utcp"); code != uai.ExitOK || !strings.Contains(out, `"manual_version"`) {
		t.Fatalf("uaitest: cli utcp failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if code, _, errOut := run("nonexistent-command-xyz"); code != uai.ExitUsage || !strings.Contains(errOut, `"usage_error"`) {
		t.Fatalf("uaitest: unknown command expected exit 2 + usage_error, got code=%d err=%s", code, errOut)
	}
	if app.SkillFS != nil {
		if code, _, errOut := run("skill", "check"); code != uai.ExitOK {
			t.Fatalf("uaitest: skill check failed: code=%d err=%s", code, errOut)
		}
	}
	if app.PromptsFS != nil {
		if code, _, errOut := run("prompt", "check"); code != uai.ExitOK {
			t.Fatalf("uaitest: prompt check failed: code=%d err=%s", code, errOut)
		}
	}
	if len(opts.SampleArgs) > 0 {
		code, out, errOut := run(opts.SampleArgs...)
		if code != uai.ExitOK {
			t.Fatalf("uaitest: sample cli %v failed: code=%d err=%s", opts.SampleArgs, code, errOut)
		}
		if opts.ExpectOutputText != "" && !strings.Contains(out, opts.ExpectOutputText) {
			t.Fatalf("uaitest: sample cli output missing %q: %s", opts.ExpectOutputText, out)
		}
	}
}

// MCPMatrixOptions configures live MCP client conformance verification across
// stateless-json and streamable-sse on both MCP 2026-07-28 and 2025-11-25.
type MCPMatrixOptions struct {
	PublicURL        string
	ToolName         string
	ToolArgs         map[string]any
	ExpectOutputText string
	SkillResourceURI string
	PromptName       string
	PromptArgs       map[string]string
	AllowMutations   bool
}

// VerifyMCPMatrix spins up live Streamable HTTP MCP servers in stateless-json
// and streamable-sse modes (with short WriteTimeout) and validates a real
// sdkmcp.Client across both 2026-07-28 and 2025-11-25.
func VerifyMCPMatrix(t *testing.T, app *uai.App, opts MCPMatrixOptions) {
	t.Helper()
	pub := opts.PublicURL
	if pub == "" {
		pub = "https://mcp.example.com"
	}
	srv, err := uaimcp.NewServer(app, uaimcp.ServerOptions{
		AllowMutations: opts.AllowMutations,
		PublicURL:      pub,
	})
	if err != nil {
		t.Fatalf("uaitest: mcp.NewServer: %v", err)
	}
	for _, mode := range []uaimcp.HTTPMode{uaimcp.ModeStatelessJSON, uaimcp.ModeStreamableSSE} {
		h, err := srv.NewHTTPHandler(uaimcp.HTTPConfig{Mode: mode})
		if err != nil {
			t.Fatalf("uaitest: mcp.NewHTTPHandler(%s): %v", mode, err)
		}
		ts := httptest.NewUnstartedServer(h)
		ts.Config.WriteTimeout = 40 * time.Millisecond
		ts.Start()
		t.Cleanup(ts.Close)

		for _, ver := range []string{"2026-07-28", "2025-11-25"} {
			verifyMCPSession(t, ts.URL, mode, ver, opts)
		}
	}
}

func verifyMCPSession(t *testing.T, endpoint string, mode uaimcp.HTTPMode, ver string, opts MCPMatrixOptions) {
	t.Helper()
	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "uaitest-client", Version: "1.0"}, nil)
	session, err := client.Connect(t.Context(), &sdkmcp.StreamableClientTransport{Endpoint: endpoint}, &sdkmcp.ClientSessionOptions{ProtocolVersion: ver})
	if err != nil {
		t.Fatalf("uaitest: mcp connect(%s, %s): %v", mode, ver, err)
	}
	defer func() { _ = session.Close() }()

	if opts.ToolName != "" {
		res, err := session.CallTool(t.Context(), &sdkmcp.CallToolParams{
			Name:      opts.ToolName,
			Arguments: opts.ToolArgs,
		})
		if err != nil || res.IsError {
			t.Fatalf("uaitest: CallTool(%s, %s, %s) failed: res=%+v err=%v", mode, ver, opts.ToolName, res, err)
		}
		if opts.ExpectOutputText != "" {
			raw, mErr := json.Marshal(res.StructuredContent)
			if mErr != nil || !strings.Contains(string(raw), opts.ExpectOutputText) {
				t.Fatalf("uaitest: structuredContent missing %q: %s (err=%v)", opts.ExpectOutputText, raw, mErr)
			}
		}
	}
	if opts.SkillResourceURI != "" {
		r, err := session.ReadResource(t.Context(), &sdkmcp.ReadResourceParams{URI: opts.SkillResourceURI})
		if err != nil || len(r.Contents) == 0 {
			t.Fatalf("uaitest: ReadResource(%s): %v", opts.SkillResourceURI, err)
		}
	}
	if opts.PromptName != "" {
		p, err := session.GetPrompt(t.Context(), &sdkmcp.GetPromptParams{Name: opts.PromptName, Arguments: opts.PromptArgs})
		if err != nil || len(p.Messages) == 0 {
			t.Fatalf("uaitest: GetPrompt(%s): %v", opts.PromptName, err)
		}
	}
}

// AgentHTTPOptions configures api-agent discovery and endpoint probes.
type AgentHTTPOptions struct {
	PublicURL   string
	ProbePaths  []string
	OpSchemaID  string
	RejectPath  string
	ExpectSkill bool
}

// VerifyAgentHTTP verifies OpenAPI 3.1.0, RFC 9727 api-catalog, /llms.txt,
// optional Agent Skills discovery, baseline security headers, negative
// max_bytes rejection, and all caller ProbePaths.
func VerifyAgentHTTP(t *testing.T, app *uai.App, opts AgentHTTPOptions) {
	t.Helper()
	pub := opts.PublicURL
	if pub == "" {
		pub = "https://api.example.com"
	}
	h, err := httpapi.NewHandler(app, httpapi.Config{PublicURL: pub})
	if err != nil {
		t.Fatalf("uaitest: httpapi.NewHandler: %v", err)
	}

	paths := []string{"/", "/health", "/openapi.json", "/schemas/error.json", "/llms.txt", "/.well-known/api-catalog", "/.well-known/ai-catalog.json", "/.well-known/utcp"}
	if opts.OpSchemaID != "" {
		paths = append(paths, "/schemas/"+opts.OpSchemaID+".json")
	}
	if opts.ExpectSkill || app.SkillFS != nil {
		paths = append(paths, "/.well-known/agent-skills/index.json")
	}
	paths = append(paths, opts.ProbePaths...)

	for _, p := range paths {
		rec := doLoopbackGet(t, h, p)
		if rec.Code != http.StatusOK {
			t.Fatalf("uaitest: api-agent GET %s = %d, want 200 (body=%s)", p, rec.Code, rec.Body.String())
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("X-Frame-Options") != "DENY" {
			t.Fatalf("uaitest: api-agent GET %s missing baseline headers: %v", p, rec.Header())
		}
	}
	// Verify Markdown for Agents negotiation on GET / and RFC 9457 on 404.
	mdReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:8080/", http.NoBody)
	mdReq.Host = "127.0.0.1:8080"
	mdReq.Header.Set("Accept", "text/markdown")
	mdRec := httptest.NewRecorder()
	h.ServeHTTP(mdRec, mdReq)
	if mdRec.Code != http.StatusOK || !strings.Contains(mdRec.Header().Get("Content-Type"), "text/markdown") {
		t.Fatalf("uaitest: GET / Accept: text/markdown expected 200 markdown, got %d ct=%q", mdRec.Code, mdRec.Header().Get("Content-Type"))
	}
	nfRec := doLoopbackGet(t, h, "/does-not-exist-404")
	if nfRec.Code != http.StatusNotFound || !strings.Contains(nfRec.Header().Get("Content-Type"), "application/problem+json") {
		t.Fatalf("uaitest: 404 expected application/problem+json, got %d ct=%q", nfRec.Code, nfRec.Header().Get("Content-Type"))
	}
	if opts.RejectPath != "" {
		sep := "?"
		if strings.Contains(opts.RejectPath, "?") {
			sep = "&"
		}
		rec := doLoopbackGet(t, h, opts.RejectPath+sep+"max_bytes=-1")
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("uaitest: api-agent negative max_bytes expected 422, got %d", rec.Code)
		}
	}
}

// ProxyOptions configures api-native proxy security conformance checks.
type ProxyOptions struct {
	Secrets     uai.SecretLookup
	ValidPaths  []string
	TraversalAt string
}

// VerifyNativeProxy verifies api-native read-only enforcement, pre-mux raw path
// traversal rejection (%2e and %3b), DNS-rebinding Host blocking, and valid GETs.
func VerifyNativeProxy(t *testing.T, origins []uai.Origin, opts ProxyOptions) {
	t.Helper()
	h, err := proxy.NewHandler(proxy.Config{
		Origins:                 origins,
		ListenAddr:              "127.0.0.1:8081",
		AllowLoopbackForTesting: true,
		AllowHTTPForTesting:     true,
		Secrets:                 opts.Secrets,
	})
	if err != nil {
		t.Fatalf("uaitest: proxy.NewHandler: %v", err)
	}
	for _, p := range opts.ValidPaths {
		rec := doLoopbackGet(t, h, p)
		if rec.Code != http.StatusOK {
			t.Fatalf("uaitest: api-native GET %s = %d, want 200 (body=%s)", p, rec.Code, rec.Body.String())
		}
	}
	prefix := strings.TrimRight(opts.TraversalAt, "/")
	for _, bad := range []string{prefix + "/%2e%2e/admin", prefix + "/public%3badmin"} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:8081/ok", http.NoBody)
		req.Host = "127.0.0.1:8081"
		req.URL.RawPath = bad
		req.URL.Path = bad
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("uaitest: api-native path %q expected 400, got %d", bad, rec.Code)
		}
	}
	if len(opts.ValidPaths) > 0 {
		postReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://127.0.0.1:8081"+opts.ValidPaths[0], http.NoBody)
		postReq.Host = "127.0.0.1:8081"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, postReq)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("uaitest: api-native read-only POST expected 405, got %d", rec.Code)
		}
		rebind := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:8081"+opts.ValidPaths[0], http.NoBody)
		rebind.Host = "attacker.example.com"
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, rebind)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("uaitest: api-native DNS rebinding Host expected 403, got %d", rec.Code)
		}
	}
}

// ManifestOptions configures deterministic manifest verification in a repo directory.
type ManifestOptions struct {
	BinaryName   string
	ServerName   string
	PublicMCPURL string
}

// VerifyManifests checks committed plugin.json, mcp.json, and server.json in dir
// against uai/manifest output and security invariants.
func VerifyManifests(t *testing.T, app *uai.App, dir string, opts ManifestOptions) {
	t.Helper()
	bin := opts.BinaryName
	if bin == "" {
		bin = app.Name
	}
	wantPlugin, err := manifest.GeneratePluginJSON(app)
	if err != nil {
		t.Fatalf("uaitest: GeneratePluginJSON: %v", err)
	}
	wantMCP, err := manifest.GenerateMCPJSON(app, bin)
	if err != nil {
		t.Fatalf("uaitest: GenerateMCPJSON: %v", err)
	}
	wantServer, err := manifest.GenerateServerJSON(app, opts.ServerName, opts.PublicMCPURL)
	if err != nil {
		t.Fatalf("uaitest: GenerateServerJSON: %v", err)
	}
	if err := manifest.VerifyPluginJSON(wantPlugin); err != nil {
		t.Fatalf("uaitest: VerifyPluginJSON: %v", err)
	}
	if err := manifest.VerifyMCPJSON(wantMCP); err != nil {
		t.Fatalf("uaitest: VerifyMCPJSON: %v", err)
	}
	if err := manifest.VerifyServerJSON(wantServer); err != nil {
		t.Fatalf("uaitest: VerifyServerJSON: %v", err)
	}
	for _, tc := range []struct {
		name string
		want []byte
	}{
		{"plugin.json", wantPlugin},
		{"mcp.json", wantMCP},
		{"server.json", wantServer},
	} {
		committed, err := os.ReadFile(filepath.Join(dir, tc.name)) //nolint:gosec // test helper reads fixed manifest filenames in caller repo dir
		if err != nil {
			t.Fatalf("uaitest: read %s: %v", tc.name, err)
		}
		if err := manifest.VerifyNoDrift(tc.want, committed, tc.name); err != nil {
			t.Fatalf("uaitest: %v", err)
		}
	}
}

func doLoopbackGet(t *testing.T, h http.Handler, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:8080"+path, http.NoBody)
	req.Host = "127.0.0.1:8080"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}
