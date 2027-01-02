// Package uaitest provides reusable black-box conformance helpers for
// downstream UAI repositories, verifying pure Go SDK isolation, CLI
// contracts, live MCP 2026-07-28 and 2025-11-25 client matrices, curated
// api-agent discovery, and zero-drift manifests with minimal test boilerplate.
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
	"github.com/fmind/uai/surfaces"
	"github.com/fmind/uai/surfaces/cli"
	"github.com/fmind/uai/surfaces/httpapi"
	uaimcp "github.com/fmind/uai/surfaces/mcp"
)

var forbiddenPureSDKDeps = []string{
	"github.com/urfave/cli/v3",
	"github.com/modelcontextprotocol/go-sdk/mcp",
	"github.com/fmind/uai/surfaces/cli",
	"github.com/fmind/uai/surfaces",
	"github.com/fmind/uai/surfaces/mcp",
	"github.com/fmind/uai/surfaces/httpapi",
	"github.com/fmind/uai/surfaces/httpsec",
}

// VerifyPureSDKIsolation runs `go list` on pkgPattern (typically ".") and fails
// if the pure Go SDK package pulls any UAI cli, surface, or transport dependencies.
// The returned transitive dependency count varies by GOOS/GOARCH, so callers
// should not record the raw count in cross-platform go-claims reports.
func VerifyPureSDKIsolation(tb testing.TB, pkgPattern string) int {
	tb.Helper()
	if strings.TrimSpace(pkgPattern) == "" {
		pkgPattern = "."
	}
	out, err := exec.CommandContext(tb.Context(), "go", "list", "-f", "{{range .Deps}}{{println .}}{{end}}", pkgPattern).Output() //nolint:gosec // invokes local go toolchain on caller test package pattern
	if err != nil {
		tb.Fatalf("uaitest: go list -deps %q failed: %v", pkgPattern, err)
	}
	deps := strings.Split(strings.TrimSpace(string(out)), "\n")
	for _, forbidden := range forbiddenPureSDKDeps {
		if slices.Contains(deps, forbidden) {
			tb.Fatalf("uaitest: pure SDK package %q pulled forbidden transport dependency %q", pkgPattern, forbidden)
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

// VerifyCLI verifies UAI's CLI contract across schema introspection,
// unknown-command exit 2, optional embedded skill/prompt checks, and a
// caller-provided sample invocation.
func VerifyCLI(tb testing.TB, app *uai.App, opts CLIOptions) {
	tb.Helper()
	cfgDir := tb.TempDir()
	run := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		argv := append([]string{app.Name}, args...)
		code := surfaces.Execute(tb.Context(), app, argv, cli.IO{
			Stdin:     strings.NewReader(""),
			Stdout:    &out,
			Stderr:    &errBuf,
			ConfigDir: cfgDir,
		})
		return code, out.String(), errBuf.String()
	}

	if code, out, errOut := run("schema"); code != uai.ExitOK || !strings.Contains(out, `"operations"`) {
		tb.Fatalf("uaitest: cli schema failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if opts.SchemaOpID != "" {
		if code, out, errOut := run("schema", opts.SchemaOpID); code != uai.ExitOK || !strings.Contains(out, `"input_schema"`) {
			tb.Fatalf("uaitest: cli schema %s failed: code=%d out=%s err=%s", opts.SchemaOpID, code, out, errOut)
		}
	}
	if code, _, errOut := run("nonexistent-command-xyz"); code != uai.ExitUsage || !strings.Contains(errOut, `"usage_error"`) {
		tb.Fatalf("uaitest: unknown command expected exit 2 + usage_error, got code=%d err=%s", code, errOut)
	}
	if app.SkillFS != nil {
		if code, _, errOut := run("skill", "check"); code != uai.ExitOK {
			tb.Fatalf("uaitest: skill check failed: code=%d err=%s", code, errOut)
		}
	}
	if app.PromptFS != nil {
		if code, _, errOut := run("prompt", "check"); code != uai.ExitOK {
			tb.Fatalf("uaitest: prompt check failed: code=%d err=%s", code, errOut)
		}
	}
	if len(opts.SampleArgs) > 0 {
		code, out, errOut := run(opts.SampleArgs...)
		if code != uai.ExitOK {
			tb.Fatalf("uaitest: sample cli %v failed: code=%d err=%s", opts.SampleArgs, code, errOut)
		}
		if opts.ExpectOutputText != "" && !strings.Contains(out, opts.ExpectOutputText) {
			tb.Fatalf("uaitest: sample cli output missing %q: %s", opts.ExpectOutputText, out)
		}
	}
}

// MCPMatrixOptions configures live MCP client conformance verification across
// stateless-json and streamable-sse on both MCP 2026-07-28 and 2025-11-25.
type MCPMatrixOptions struct {
	PublicURL        string
	ToolName         string
	ToolArgs         map[string]any //allow:dynamic-map caller-supplied MCP tool arguments for conformance tests
	ExpectOutputText string
	SkillResourceURI string
	PromptName       string
	PromptArgs       map[string]string
	AllowMutations   bool
}

// VerifyMCPMatrix spins up live Streamable HTTP MCP servers in stateless-json
// and streamable-sse modes (with short WriteTimeout) and validates a real
// sdkmcp.Client across both 2026-07-28 and 2025-11-25.
func VerifyMCPMatrix(tb testing.TB, app *uai.App, opts MCPMatrixOptions) {
	tb.Helper()
	pub := opts.PublicURL
	if pub == "" {
		pub = "https://mcp.example.com"
	}
	srv, err := uaimcp.NewServer(app, uaimcp.ServerOptions{
		AllowMutations: opts.AllowMutations,
		PublicURL:      pub,
	})
	if err != nil {
		tb.Fatalf("uaitest: mcp.NewServer: %v", err)
	}
	for _, mode := range []uaimcp.HTTPMode{uaimcp.ModeStatelessJSON, uaimcp.ModeStreamableSSE} {
		h, err := srv.NewHTTPHandler(uaimcp.HTTPConfig{Mode: mode})
		if err != nil {
			tb.Fatalf("uaitest: mcp.NewHTTPHandler(%s): %v", mode, err)
		}
		ts := httptest.NewUnstartedServer(h)
		if mode == uaimcp.ModeStreamableSSE {
			ts.Config.WriteTimeout = 40 * time.Millisecond
		}
		ts.Start()
		tb.Cleanup(ts.Close)

		for _, ver := range []string{"2026-07-28", "2025-11-25"} {
			verifyMCPSession(tb, ts.URL, mode, ver, opts)
		}
	}
}

func verifyMCPSession(tb testing.TB, endpoint string, mode uaimcp.HTTPMode, ver string, opts MCPMatrixOptions) {
	tb.Helper()
	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "uaitest-client", Version: "1.0"}, nil)
	session, err := client.Connect(tb.Context(), &sdkmcp.StreamableClientTransport{Endpoint: endpoint}, &sdkmcp.ClientSessionOptions{ProtocolVersion: ver})
	if err != nil {
		tb.Fatalf("uaitest: mcp connect(%s, %s): %v", mode, ver, err)
	}
	defer func() { _ = session.Close() }()

	if opts.ToolName != "" {
		res, err := session.CallTool(tb.Context(), &sdkmcp.CallToolParams{
			Name:      opts.ToolName,
			Arguments: opts.ToolArgs,
		})
		if err != nil || res.IsError {
			tb.Fatalf("uaitest: CallTool(%s, %s, %s) failed: res=%+v err=%v", mode, ver, opts.ToolName, res, err)
		}
		if opts.ExpectOutputText != "" {
			raw, mErr := json.Marshal(res.StructuredContent)
			if mErr != nil || !strings.Contains(string(raw), opts.ExpectOutputText) {
				tb.Fatalf("uaitest: structuredContent missing %q: %s (err=%v)", opts.ExpectOutputText, raw, mErr)
			}
		}
	}
	if opts.SkillResourceURI != "" {
		r, err := session.ReadResource(tb.Context(), &sdkmcp.ReadResourceParams{URI: opts.SkillResourceURI})
		if err != nil || len(r.Contents) == 0 {
			tb.Fatalf("uaitest: ReadResource(%s): %v", opts.SkillResourceURI, err)
		}
	}
	if opts.PromptName != "" {
		p, err := session.GetPrompt(tb.Context(), &sdkmcp.GetPromptParams{Name: opts.PromptName, Arguments: opts.PromptArgs})
		if err != nil || len(p.Messages) == 0 {
			tb.Fatalf("uaitest: GetPrompt(%s): %v", opts.PromptName, err)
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
func VerifyAgentHTTP(tb testing.TB, app *uai.App, opts AgentHTTPOptions) {
	tb.Helper()
	pub := opts.PublicURL
	if pub == "" {
		pub = "https://api.example.com"
	}
	h, err := httpapi.NewHandler(app, httpapi.Config{
		PublicURL: pub,
	})
	if err != nil {
		tb.Fatalf("uaitest: httpapi.NewHandler: %v", err)
	}

	paths := []string{"/", "/health", "/openapi.json", "/schemas/error.json", "/llms.txt", "/.well-known/api-catalog"}
	if opts.OpSchemaID != "" {
		paths = append(paths, "/schemas/"+opts.OpSchemaID+".json")
	}
	if opts.ExpectSkill || app.SkillFS != nil {
		paths = append(paths, "/.well-known/agent-skills/index.json")
	}
	paths = append(paths, opts.ProbePaths...)

	for _, p := range paths {
		rec := doLoopbackGet(tb, h, p)
		if rec.Code != http.StatusOK {
			tb.Fatalf("uaitest: api-agent GET %s = %d, want 200 (body=%s)", p, rec.Code, rec.Body.String())
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("X-Frame-Options") != "DENY" {
			tb.Fatalf("uaitest: api-agent GET %s missing baseline headers: %v", p, rec.Header())
		}
	}
	mdReq := httptest.NewRequestWithContext(tb.Context(), http.MethodGet, "http://127.0.0.1:8080/", http.NoBody)
	mdReq.Host = "127.0.0.1:8080"
	mdReq.Header.Set("Accept", "text/markdown")
	mdRec := httptest.NewRecorder()
	h.ServeHTTP(mdRec, mdReq)
	if mdRec.Code != http.StatusOK || !strings.Contains(mdRec.Header().Get("Content-Type"), "text/markdown") {
		tb.Fatalf("uaitest: GET / Accept: text/markdown expected 200 markdown, got %d ct=%q", mdRec.Code, mdRec.Header().Get("Content-Type"))
	}
	nfRec := doLoopbackGet(tb, h, "/does-not-exist-404")
	if nfRec.Code != http.StatusNotFound || !strings.Contains(nfRec.Header().Get("Content-Type"), "application/problem+json") {
		tb.Fatalf("uaitest: 404 expected application/problem+json, got %d ct=%q", nfRec.Code, nfRec.Header().Get("Content-Type"))
	}
	if opts.RejectPath != "" {
		sep := "?"
		if strings.Contains(opts.RejectPath, "?") {
			sep = "&"
		}
		rec := doLoopbackGet(tb, h, opts.RejectPath+sep+"max_bytes=-1")
		if rec.Code != http.StatusUnprocessableEntity {
			tb.Fatalf("uaitest: api-agent negative max_bytes expected 422, got %d", rec.Code)
		}
	}
}

// ManifestOptions configures deterministic manifest verification in a repo directory.
type ManifestOptions struct {
	BinaryName   string
	ServerName   string
	OCIImage     string
	PublicMCPURL string
}

// VerifyManifests checks committed plugin.json, mcp.json, and optional
// server.json in dir against uai/manifest output and security invariants.
func VerifyManifests(tb testing.TB, app *uai.App, dir string, opts ManifestOptions) {
	tb.Helper()
	bin := opts.BinaryName
	if bin == "" {
		bin = app.Name
	}
	wantPlugin, err := manifest.GeneratePluginJSON(app)
	if err != nil {
		tb.Fatalf("uaitest: GeneratePluginJSON: %v", err)
	}
	wantMCP, err := manifest.GenerateMCPJSON(app, bin)
	if err != nil {
		tb.Fatalf("uaitest: GenerateMCPJSON: %v", err)
	}
	checks := []struct {
		name string
		want []byte
	}{
		{"plugin.json", wantPlugin},
		{"mcp.json", wantMCP},
	}
	if opts.OCIImage != "" || opts.PublicMCPURL != "" {
		srvName := opts.ServerName
		if srvName == "" {
			srvName = manifest.DefaultServerName(app)
		}
		wantServer, err := manifest.GenerateServerJSON(app, manifest.ServerJSONOptions{
			RegistryName: srvName,
			OCIImage:     opts.OCIImage,
			PublicMCPURL: opts.PublicMCPURL,
		})
		if err != nil {
			tb.Fatalf("uaitest: GenerateServerJSON: %v", err)
		}
		checks = append(checks, struct {
			name string
			want []byte
		}{"server.json", wantServer})
	}
	for _, tc := range checks {
		committed, err := os.ReadFile(filepath.Join(dir, tc.name)) //nolint:gosec // test helper reads fixed manifest filenames in caller repo dir
		if err != nil {
			tb.Fatalf("uaitest: read %s: %v", tc.name, err)
		}
		if err := manifest.VerifyNoDrift(tc.want, committed, tc.name); err != nil {
			tb.Fatalf("uaitest: %v", err)
		}
	}
}

func doLoopbackGet(tb testing.TB, h http.Handler, path string) *httptest.ResponseRecorder {
	tb.Helper()
	req := httptest.NewRequestWithContext(tb.Context(), http.MethodGet, "http://127.0.0.1:8080"+path, http.NoBody)
	req.Host = "127.0.0.1:8080"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}
