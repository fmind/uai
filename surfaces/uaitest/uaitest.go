// Package uaitest provides reusable black-box conformance helpers for
// downstream UAI repositories, verifying pure Go SDK isolation, CLI
// contracts, live MCP 2026-07-28 and 2025-11-25 client matrices, curated
// api-agent discovery, and zero-drift manifests with minimal test boilerplate.
package uaitest

import (
	"bytes"
	"encoding/json/v2"
	"io"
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
	SurfaceOptions   []surfaces.Option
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
		}, opts.SurfaceOptions...)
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

// MCPStdioOptions configures in-process local MCP conformance verification
// (suited for LocalOnly apps and LocalOnly operations exposed over mcp stdio).
type MCPStdioOptions struct {
	ToolName         string
	ToolArgs         map[string]any //allow:dynamic-map caller-supplied MCP tool arguments for conformance tests
	ExpectOutputText string
	SkillResourceURI string
	PromptName       string
	PromptArgs       map[string]string
	AllowMutations   bool
	AllowedGroups    []string
}

// VerifyMCPStdio verifies a live local-transport MCP session over paired
// in-memory transports, testing tool listing, optional tool invocation,
// embedded skill:// resources, and embedded prompts without HTTP exposure.
func VerifyMCPStdio(tb testing.TB, app *uai.App, opts MCPStdioOptions) {
	tb.Helper()
	srv, err := uaimcp.NewServer(app, uaimcp.ServerOptions{
		AllowMutations: opts.AllowMutations,
		LocalTransport: true,
		AllowedGroups:  opts.AllowedGroups,
	})
	if err != nil {
		tb.Fatalf("uaitest: mcp.NewServer(local): %v", err)
	}
	clientTransport, serverTransport := sdkmcp.NewInMemoryTransports()
	srvSession, err := srv.SDK.Connect(tb.Context(), serverTransport, nil)
	if err != nil {
		tb.Fatalf("uaitest: mcp server connect: %v", err)
	}
	tb.Cleanup(func() { _ = srvSession.Close() })

	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "uaitest-local-client", Version: "1.0"}, nil)
	session, err := client.Connect(tb.Context(), clientTransport, nil)
	if err != nil {
		tb.Fatalf("uaitest: mcp local client connect: %v", err)
	}
	defer func() { _ = session.Close() }()

	if _, err := session.ListTools(tb.Context(), nil); err != nil {
		tb.Fatalf("uaitest: mcp local ListTools: %v", err)
	}
	verifyMCPCalls(tb, session, "stdio", "local", opts.ToolName, opts.ToolArgs, opts.ExpectOutputText, opts.SkillResourceURI, opts.PromptName, opts.PromptArgs)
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
	AllowedGroups    []string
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
		AllowedGroups:  opts.AllowedGroups,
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

	verifyMCPCalls(tb, session, string(mode), ver, opts.ToolName, opts.ToolArgs, opts.ExpectOutputText, opts.SkillResourceURI, opts.PromptName, opts.PromptArgs)
}

func verifyMCPCalls(tb testing.TB, session *sdkmcp.ClientSession, mode, ver, toolName string, toolArgs map[string]any, expectText, skillURI, promptName string, promptArgs map[string]string) { //allow:dynamic-map caller-supplied MCP tool arguments for conformance tests
	tb.Helper()
	if toolName != "" {
		res, err := session.CallTool(tb.Context(), &sdkmcp.CallToolParams{
			Name:      toolName,
			Arguments: toolArgs,
		})
		if err != nil || res.IsError {
			tb.Fatalf("uaitest: CallTool(%s, %s, %s) failed: res=%+v err=%v", mode, ver, toolName, res, err)
		}
		if expectText != "" {
			raw, mErr := json.Marshal(res.StructuredContent)
			if mErr != nil || !strings.Contains(string(raw), expectText) {
				tb.Fatalf("uaitest: structuredContent missing %q: %s (err=%v)", expectText, raw, mErr)
			}
		}
	}
	if skillURI != "" {
		r, err := session.ReadResource(tb.Context(), &sdkmcp.ReadResourceParams{URI: skillURI})
		if err != nil || len(r.Contents) == 0 {
			tb.Fatalf("uaitest: ReadResource(%s): %v", skillURI, err)
		}
	}
	if promptName != "" {
		p, err := session.GetPrompt(tb.Context(), &sdkmcp.GetPromptParams{Name: promptName, Arguments: promptArgs})
		if err != nil || len(p.Messages) == 0 {
			tb.Fatalf("uaitest: GetPrompt(%s): %v", promptName, err)
		}
	}
}

// HTTPProbe describes one typed HTTP request probed by VerifyAgentHTTP (supporting
// GET, POST read-only searches, and custom status or substring assertions).
type HTTPProbe struct {
	Method       string
	Path         string
	Body         string
	ContentType  string
	ExpectStatus int
	ExpectText   string
}

// AgentHTTPOptions configures api-agent discovery and endpoint probes.
type AgentHTTPOptions struct {
	PublicURL    string
	ProbePaths   []string
	Probes       []HTTPProbe
	OpSchemaID   string
	RejectPath   string
	RejectMethod string
	RejectBody   string
	ExpectSkill  bool
}

// VerifyAgentHTTP verifies OpenAPI 3.1.0, RFC 9727 api-catalog, /llms.txt,
// optional Agent Skills discovery, baseline security headers, negative
// max_bytes rejection, and all caller ProbePaths and Probes.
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
		rec := doLoopbackReq(tb, h, http.MethodGet, p, "", "")
		if rec.Code != http.StatusOK {
			tb.Fatalf("uaitest: api-agent GET %s = %d, want 200 (body=%s)", p, rec.Code, rec.Body.String())
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("X-Frame-Options") != "DENY" {
			tb.Fatalf("uaitest: api-agent GET %s missing baseline headers: %v", p, rec.Header())
		}
	}
	for _, probe := range opts.Probes {
		method := probe.Method
		if method == "" {
			method = http.MethodGet
		}
		wantStatus := probe.ExpectStatus
		if wantStatus == 0 {
			wantStatus = http.StatusOK
		}
		rec := doLoopbackReq(tb, h, method, probe.Path, probe.Body, probe.ContentType)
		if rec.Code != wantStatus {
			tb.Fatalf("uaitest: api-agent %s %s = %d, want %d (body=%s)", method, probe.Path, rec.Code, wantStatus, rec.Body.String())
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("X-Frame-Options") != "DENY" {
			tb.Fatalf("uaitest: api-agent %s %s missing baseline headers: %v", method, probe.Path, rec.Header())
		}
		if probe.ExpectText != "" && !strings.Contains(rec.Body.String(), probe.ExpectText) {
			tb.Fatalf("uaitest: api-agent %s %s body missing %q: %s", method, probe.Path, probe.ExpectText, rec.Body.String())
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
	nfRec := doLoopbackReq(tb, h, http.MethodGet, "/does-not-exist-404", "", "")
	if nfRec.Code != http.StatusNotFound || !strings.Contains(nfRec.Header().Get("Content-Type"), "application/problem+json") {
		tb.Fatalf("uaitest: 404 expected application/problem+json, got %d ct=%q", nfRec.Code, nfRec.Header().Get("Content-Type"))
	}
	if opts.RejectPath != "" {
		sep := "?"
		if strings.Contains(opts.RejectPath, "?") {
			sep = "&"
		}
		rejectMethod := opts.RejectMethod
		if rejectMethod == "" {
			rejectMethod = http.MethodGet
		}
		rec := doLoopbackReq(tb, h, rejectMethod, opts.RejectPath+sep+"max_bytes=-1", opts.RejectBody, "")
		if rec.Code != http.StatusUnprocessableEntity {
			tb.Fatalf("uaitest: api-agent negative max_bytes expected 422, got %d (body=%s)", rec.Code, rec.Body.String())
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

func doLoopbackReq(tb testing.TB, h http.Handler, method, path, body, contentType string) *httptest.ResponseRecorder {
	tb.Helper()
	var rdr io.Reader = http.NoBody
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequestWithContext(tb.Context(), method, "http://127.0.0.1:8080"+path, rdr)
	req.Host = "127.0.0.1:8080"
	if body != "" {
		if contentType == "" {
			contentType = "application/json"
		}
		req.Header.Set("Content-Type", contentType)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}
