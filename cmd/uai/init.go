package main

import (
	"fmt"
	"go/format"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"

	"github.com/fmind/uai"
	"github.com/fmind/uai/internal/safefs"
)

var projectNameRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$`)

type initOptions struct {
	Name        string
	Dir         string
	Module      string
	Template    string
	FromOpenAPI string
	Tags        []string
	Include     []string
	Force       bool
}

type initReceipt struct {
	OK        bool     `json:"ok"`
	Name      string   `json:"name"`
	Module    string   `json:"module"`
	Dir       string   `json:"dir"`
	Template  string   `json:"template"`
	Files     []string `json:"files"`
	NextSteps []string `json:"next_steps"`
}

func scaffoldProject(opts initOptions) (initReceipt, error) {
	name := strings.TrimSpace(opts.Name)
	if !projectNameRe.MatchString(name) {
		return initReceipt{}, uai.UsageError("project name must be lowercase alphanumeric/hyphens (2-64 chars)")
	}
	dir := strings.TrimSpace(opts.Dir)
	if dir == "" {
		dir = name
	}
	mod := strings.TrimSpace(opts.Module)
	if mod == "" {
		mod = "github.com/example/" + name
	}
	if err := validateModulePath(mod); err != nil {
		return initReceipt{}, err
	}
	tmpl := strings.ToLower(strings.TrimSpace(opts.Template))
	if tmpl == "" {
		tmpl = "minimal"
	}
	if !slices.Contains([]string{"minimal", "sdk", "local", "portal"}, tmpl) {
		return initReceipt{}, uai.UsageError(fmt.Sprintf("unsupported --template %q (expected minimal, sdk, local, or portal)", tmpl))
	}

	var specOps []openAPIOp
	var baseURL string
	if strings.TrimSpace(opts.FromOpenAPI) != "" {
		if tmpl == "local" || tmpl == "portal" {
			return initReceipt{}, uai.UsageError("--from-openapi can only be combined with --template minimal or sdk")
		}
		parsedURL, ops, err := parseOpenAPIFile(opts.FromOpenAPI, opts.Tags, opts.Include)
		if err != nil {
			return initReceipt{}, err
		}
		baseURL = parsedURL
		specOps = ops
	} else if len(opts.Tags) > 0 || len(opts.Include) > 0 {
		return initReceipt{}, uai.UsageError("--tag and --include require --from-openapi")
	}

	files, err := renderProjectFiles(name, mod, tmpl, baseURL, specOps)
	if err != nil {
		return initReceipt{}, err
	}
	if err := writeScaffoldFiles(dir, files, opts.Force); err != nil {
		return initReceipt{}, err
	}
	names := make([]string, 0, len(files))
	for k := range files {
		names = append(names, k)
	}
	slices.Sort(names)

	runCmd := "go run . --help"
	if tmpl == "sdk" {
		runCmd = "go run ./cmd/" + name + " --help"
	}
	return initReceipt{
		OK:       true,
		Name:     name,
		Module:   mod,
		Dir:      dir,
		Template: tmpl,
		Files:    names,
		NextSteps: []string{
			"cd " + dir,
			"go mod tidy",
			"go test ./...",
			runCmd,
		},
	}, nil
}

func renderProjectFiles(name, mod, tmpl, baseURL string, specOps []openAPIOp) (map[string]string, error) {
	files := map[string]string{
		"go.mod": renderGoMod(mod),
		"skills/" + name + "/SKILL.md": fmt.Sprintf(
			"---\nname: %s\ndescription: Operate %s cleanly via CLI, MCP, or HTTP.\nlicense: MIT\n---\n\n# %s\n\nUse `%s schema` to inspect available operations and `--fields` to keep responses compact.\n",
			name, name, name, name,
		),
		"prompts/inspect.md": fmt.Sprintf(
			"---\nname: inspect\ntitle: Inspect %s\ndescription: Inspect a target record cleanly.\narguments:\n  - name: query\n    description: Search query\n    required: true\n---\nRun %#q for {{.query}} and summarize key fields.\n",
			name, name,
		),
	}
	switch {
	case len(specOps) > 0 && tmpl == "sdk":
		maps.Copy(files, renderOpenAPISDK(name, mod, baseURL, specOps))
	case len(specOps) > 0:
		mainSrc, testSrc, err := renderOpenAPIMinimal(name, baseURL, specOps)
		if err != nil {
			return nil, err
		}
		files["main.go"] = mainSrc
		files["main_test.go"] = testSrc
	case tmpl == "local":
		files["main.go"] = renderLocalMain(name)
		files["main_test.go"] = renderLocalTest(name)
	case tmpl == "portal":
		files["main.go"] = renderPortalMain(name)
		files["main_test.go"] = renderPortalTest(name)
	case tmpl == "sdk":
		files["client.go"] = renderSDKClient(name)
		files["records.go"] = renderSDKRecords(name)
		files["internal/app/app.go"] = renderSDKApp(name, mod)
		files["internal/app/records.go"] = renderSDKAppRecords(name, mod)
		files["cmd/"+name+"/main.go"] = renderSDKMain(mod)
		files["cmd/"+name+"/main_test.go"] = renderSDKTest(name, mod)
	default:
		files["main.go"] = renderMinimalMain(name)
		files["main_test.go"] = renderMinimalTest(name)
	}
	for k, src := range files {
		if strings.HasSuffix(k, ".go") {
			formatted, err := format.Source([]byte(src))
			if err != nil {
				return nil, uai.RuntimeError("format generated Go file "+k, err)
			}
			files[k] = string(formatted)
		}
	}
	return files, nil
}

func resolveUAIModuleVersion() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range bi.Deps {
			if dep.Path == "github.com/fmind/uai" && strings.HasPrefix(dep.Version, "v") && !strings.Contains(dep.Version, "devel") {
				return dep.Version
			}
		}
	}
	return "v0.6.0"
}

func renderGoMod(mod string) string {
	ver := resolveUAIModuleVersion()
	return fmt.Sprintf("module %s\n\ngo 1.27\n\nrequire (\n\tgithub.com/fmind/uai %s\n\tgithub.com/fmind/uai/surfaces %s\n)\n", mod, ver, ver)
}

func renderMinimalMain(name string) string {
	return fmt.Sprintf(`package main

import (
	"context"
	"embed"
	"os"

	"github.com/fmind/uai"
	"github.com/fmind/uai/surfaces"
)

//go:embed skills
var skillFS embed.FS

//go:embed prompts
var promptFS embed.FS

type pingIn struct {
	Query string `+"`json:\"q,omitzero\" jsonschema:\"Optional greeting message\" uai:\"default=hello\"`"+`
}

type pingOut struct {
	Service string `+"`json:\"service\"`"+`
	Echo    string `+"`json:\"echo\"`"+`
}

func buildApp() *uai.App {
	app := uai.NewApp(%q, "0.1.0", "Universal Agent Interface for %s")
	app.SkillFS = skillFS
	app.PromptFS = promptFS
	app.Groups = map[string]string{"items": "Inspect %s items"}

	uai.MustHandleRead(app, uai.OpSpec[pingIn, pingOut]{
		ID:             "items.ping",
		Summary:        "Verify service connectivity and echo input",
		HTTPPath:       "/v1/ping",
		SupportsFields: true,
		KeepRequired:   []string{"service"},
	}, func(_ context.Context, in pingIn) (pingOut, error) {
		return pingOut{Service: %q, Echo: in.Query}, nil
	})
	return app
}

func main() {
	os.Exit(surfaces.Main(buildApp()))
}
`, name, name, name, name)
}

func renderLocalMain(name string) string {
	return fmt.Sprintf(`package main

import (
	"context"
	"embed"
	"os"

	"github.com/fmind/uai"
	"github.com/fmind/uai/surfaces"
)

//go:embed skills
var skillFS embed.FS

//go:embed prompts
var promptFS embed.FS

type statusIn struct {
	Target string `+"`json:\"target,omitzero\" jsonschema:\"Local target name\" uai:\"default=default\"`"+`
}

type statusOut struct {
	Target string `+"`json:\"target\"`"+`
	Ready  bool   `+"`json:\"ready\"`"+`
}

func buildApp() *uai.App {
	app := uai.NewApp(%q, "0.1.0", "Local Universal Agent Interface for %s")
	app.SkillFS = skillFS
	app.PromptFS = promptFS

	uai.MustHandleLocalRead(app, uai.OpSpec[statusIn, statusOut]{
		ID:       "local.status",
		Summary:  "Check local tool status",
		HTTPPath: "/v1/status",
	}, func(_ context.Context, in statusIn) (statusOut, error) {
		return statusOut{Target: in.Target, Ready: true}, nil
	})
	return app
}

func main() {
	os.Exit(surfaces.Main(buildApp()))
}
`, name, name)
}

func renderPortalMain(name string) string {
	return fmt.Sprintf(`package main

import (
	"context"
	"embed"
	"net/url"
	"os"
	"strings"

	"github.com/fmind/uai"
	"github.com/fmind/uai/auth"
	"github.com/fmind/uai/httpclient"
	"github.com/fmind/uai/surfaces"
)

//go:embed skills
var skillFS embed.FS

//go:embed prompts
var promptFS embed.FS

type summaryIn struct {
	Year int `+"`json:\"year,omitzero\" jsonschema:\"Optional calendar year\" uai:\"min=2000;max=2100;default=2026\"`"+`
}

type summaryOut struct {
	Portal string `+"`json:\"portal\"`"+`
	Year   int    `+"`json:\"year\"`"+`
	Status string `+"`json:\"status\"`"+`
}

func buildApp(baseURL string, store *auth.SessionStore, allowLoopback bool) (*uai.App, error) {
	u, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil || u.Hostname() == "" {
		return nil, uai.UsageError("invalid portal base URL")
	}
	authn, err := auth.NewSessionAuthenticator(auth.SessionAuthenticatorConfig{
		Store:        store,
		AppName:      %q,
		AllowedHosts: []string{u.Hostname()},
	})
	if err != nil {
		return nil, err
	}
	hc, err := httpclient.New(httpclient.Config{
		AllowedHosts:      []string{u.Hostname()},
		AllowLoopback:     allowLoopback,
		AllowInsecureHTTP: allowLoopback,
		EnableCookieJar:   true,
		MaxRedirects:      8,
		Authenticator:     authn,
	})
	if err != nil {
		return nil, err
	}

	app := uai.NewApp(%q, "0.1.0", "Read-only LocalOnly web portal adapter for %s")
	app.LocalOnly = true
	app.SkillFS = skillFS
	app.PromptFS = promptFS
	app.Groups = map[string]string{"account": "Inspect read-only portal account state"}

	uai.MustHandleRead(app, uai.OpSpec[summaryIn, summaryOut]{
		ID:             "account.summary",
		Summary:        "Fetch authenticated portal summary JSON without browser automation",
		SupportsFields: true,
		KeepRequired:   []string{"portal"},
	}, func(ctx context.Context, in summaryIn) (summaryOut, error) {
		var wire struct {
			Status string `+"`json:\"status\"`"+`
		}
		if _, err := hc.GetJSON(ctx, strings.TrimRight(baseURL, "/")+"/api/summary", nil, &wire); err != nil {
			return summaryOut{}, err
		}
		return summaryOut{Portal: %q, Year: in.Year, Status: wire.Status}, nil
	})
	return app, nil
}

func main() {
	store := &auth.SessionStore{AppName: %q}
	app, err := buildApp("https://portal.example.com", store, false)
	if err != nil {
		_, _ = os.Stderr.WriteString(err.Error() + "\n")
		os.Exit(uai.ExitRuntime)
	}
	os.Exit(surfaces.MainLocal(app, surfaces.WithAuthSurface(surfaces.AuthSurfaceOptions{
		Store:           store,
		ProviderName:    %q,
		AllowWebSession: true,
	})))
}
`, name, name, name, name, name, name)
}

func renderSDKClient(name string) string {
	pkg := sanitizeGoPackageName(name)
	return fmt.Sprintf(`// Package %s provides a pure Go SDK free of CLI, MCP, or HTTP server dependencies.
package %s

import "embed"

// Version is the single source of truth for the adapter and manifest version.
const Version = "0.1.0"

//go:embed skills
var SkillFS embed.FS

//go:embed prompts
var PromptFS embed.FS

// Client executes typed domain calls.
type Client struct{}

// NewClient constructs a Client.
func NewClient() *Client { return &Client{} }
`, pkg, pkg)
}

func renderSDKRecords(name string) string {
	pkg := sanitizeGoPackageName(name)
	return fmt.Sprintf(`package %s

import (
	"context"

	"github.com/fmind/uai"
)

// GetRecordInput identifies a record to inspect.
type GetRecordInput struct {
	ID string `+"`json:\"id\" jsonschema:\"Record identifier\" uai:\"minlen=1;maxlen=128\"`"+`
}

// Record models one domain entity.
type Record struct {
	ID    string `+"`json:\"id\"`"+`
	Title string `+"`json:\"title\"`"+`
}

// GetRecord fetches one Record by ID.
func (*Client) GetRecord(_ context.Context, in GetRecordInput) (Record, error) {
	if err := uai.ValidateInput(in); err != nil {
		return Record{}, err
	}
	return Record{ID: in.ID, Title: "Record " + in.ID}, nil
}
`, pkg)
}

func renderSDKApp(name, mod string) string {
	return fmt.Sprintf(`// Package app wires the pure Go SDK onto a uai.App with embedded skills and prompts.
package app

import (
	sdk %q
	"github.com/fmind/uai"
)

// New constructs and validates the wired uai.App.
func New(version string) (*uai.App, error) {
	if version == "" {
		version = sdk.Version
	}
	client := sdk.NewClient()
	a := uai.NewApp(%q, version, "Universal Agent Interface for %s")
	a.SkillFS = sdk.SkillFS
	a.PromptFS = sdk.PromptFS
	if err := registerRecords(a, client); err != nil {
		return nil, err
	}
	if err := a.Validate(); err != nil {
		return nil, err
	}
	return a, nil
}
`, mod, name, name)
}

func renderSDKAppRecords(name, mod string) string {
	return fmt.Sprintf(`package app

import (
	"errors"

	sdk %q
	"github.com/fmind/uai"
)

func registerRecords(a *uai.App, client *sdk.Client) error {
	g := a.Group("records", "Inspect %s records").WithHTTPPrefix("/v1/records")
	return errors.Join(
		uai.HandleRead(g, uai.OpSpec[sdk.GetRecordInput, sdk.Record]{
			ID:             "get",
			Summary:        "Fetch one record by ID",
			HTTPPath:       "/{id}",
			SupportsFields: true,
			KeepRequired:   []string{"id"},
		}, client.GetRecord),
	)
}
`, mod, name)
}

func renderSDKMain(mod string) string {
	return fmt.Sprintf(`package main

import (
	"os"

	sdk %q
	%q
	"github.com/fmind/uai/surfaces"
)

var version = sdk.Version

func main() {
	a, err := app.New(version)
	if err != nil {
		_, _ = os.Stderr.WriteString(err.Error() + "\n")
		os.Exit(1)
	}
	os.Exit(surfaces.Main(a))
}
`, mod, mod+"/internal/app")
}

func renderMinimalTest(name string) string {
	toolPrefix := strings.ReplaceAll(name, "-", "_")
	return fmt.Sprintf(`package main

import (
	"testing"

	"github.com/fmind/uai/surfaces/uaitest"
)

func TestAllSurfaces(t *testing.T) {
	t.Parallel()
	app := buildApp()
	uaitest.VerifyCLI(t, app, uaitest.CLIOptions{
		SampleArgs:       []string{"items", "ping", "--q", "hi"},
		ExpectOutputText: "hi",
		SchemaOpID:       "items.ping",
	})
	uaitest.VerifyAgentHTTP(t, app, uaitest.AgentHTTPOptions{
		PublicURL:   "https://%s.example.com",
		OpSchemaID:  "items.ping",
		ProbePaths:  []string{"/v1/ping?q=hi"},
		RejectPath:  "/v1/ping?q=hi",
		ExpectSkill: true,
	})
	uaitest.VerifyMCPMatrix(t, app, uaitest.MCPMatrixOptions{
		PublicURL:        "https://%s.example.com",
		ToolName:         "%s_items_ping",
		ToolArgs:         map[string]any{"q": "hi"},
		ExpectOutputText: "hi",
		SkillResourceURI: "skill://%s/SKILL.md",
	})
}
`, name, name, toolPrefix, name)
}

func renderLocalTest(name string) string {
	toolPrefix := strings.ReplaceAll(name, "-", "_")
	return fmt.Sprintf(`package main

import (
	"testing"

	"github.com/fmind/uai/surfaces/uaitest"
)

func TestAllSurfaces(t *testing.T) {
	t.Parallel()
	app := buildApp()
	uaitest.VerifyCLI(t, app, uaitest.CLIOptions{
		SampleArgs:       []string{"local", "status", "--target", "demo"},
		ExpectOutputText: "demo",
		SchemaOpID:       "local.status",
	})
	uaitest.VerifyAgentHTTP(t, app, uaitest.AgentHTTPOptions{
		PublicURL:   "https://%s.example.com",
		OpSchemaID:  "local.status",
		ProbePaths:  []string{"/v1/status?target=demo"},
		ExpectSkill: true,
	})
	uaitest.VerifyMCPMatrix(t, app, uaitest.MCPMatrixOptions{
		PublicURL:        "https://%s.example.com",
		ToolName:         "%s_local_status",
		ToolArgs:         map[string]any{"target": "demo"},
		ExpectOutputText: "demo",
		SkillResourceURI: "skill://%s/SKILL.md",
	})
}
`, name, name, toolPrefix, name)
}

func renderPortalTest(name string) string {
	toolPrefix := strings.ReplaceAll(name, "-", "_")
	return fmt.Sprintf(`package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fmind/uai"
	"github.com/fmind/uai/auth"
	"github.com/fmind/uai/surfaces"
	"github.com/fmind/uai/surfaces/cli"
	"github.com/fmind/uai/surfaces/uaitest"
)

func TestLocalPortalSessionFlow(t *testing.T) {
	t.Parallel()

	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Cookie"), "SESSION=live-token") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`+"`{\"status\":\"up_to_date\"}`"+`))
	}))
	t.Cleanup(portal.Close)

	store := &auth.SessionStore{Dir: t.TempDir()}
	app, err := buildApp(portal.URL, store, true)
	if err != nil {
		t.Fatal(err)
	}
	authOpt := surfaces.WithAuthSurface(surfaces.AuthSurfaceOptions{
		Store:           store,
		ProviderName:    %q,
		AllowWebSession: true,
	})

	var out, errBuf bytes.Buffer
	cfgDir := t.TempDir()
	// Calling without a stored session fails closed with exit 3 (auth_required).
	if code := surfaces.Execute(t.Context(), app, []string{%q, "account", "summary"}, cli.IO{
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir,
	}, authOpt); code != uai.ExitAuthRequired {
		t.Fatalf("expected exit 3 without session, got %%d (%%s)", code, errBuf.String())
	}

	// Import local session via stdin and verify CLI + local MCP stdio via uaitest.
	out.Reset()
	errBuf.Reset()
	if code := surfaces.Execute(t.Context(), app, []string{%q, "auth", "login", "--cookie-stdin", "--ttl", "1h"}, cli.IO{
		Stdin: strings.NewReader("SESSION=live-token"), Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir,
	}, authOpt); code != uai.ExitOK {
		t.Fatalf("auth login failed: %%d (%%s)", code, errBuf.String())
	}

	uaitest.VerifyCLI(t, app, uaitest.CLIOptions{
		SampleArgs:       []string{"account", "summary", "--fields", "status"},
		ExpectOutputText: "up_to_date",
		SchemaOpID:       "account.summary",
		SurfaceOptions:   []surfaces.Option{authOpt},
	})
	uaitest.VerifyMCPStdio(t, app, uaitest.MCPStdioOptions{
		ToolName:         "%s_account_summary",
		ToolArgs:         map[string]any{"fields": []string{"status"}},
		ExpectOutputText: "up_to_date",
		SkillResourceURI: "skill://%s/SKILL.md",
	})
}
`, name, name, name, toolPrefix, name)
}

func renderSDKTest(name, mod string) string {
	toolPrefix := strings.ReplaceAll(name, "-", "_")
	return fmt.Sprintf(`package main

import (
	"testing"

	%q
	"github.com/fmind/uai/surfaces/uaitest"
)

func TestSDKAndSurfaces(t *testing.T) {
	t.Parallel()
	uaitest.VerifyPureSDKIsolation(t, "../..")
	a, err := app.New("0.1.0")
	if err != nil {
		t.Fatal(err)
	}
	uaitest.VerifyCLI(t, a, uaitest.CLIOptions{
		SampleArgs:       []string{"records", "get", "--id", "1"},
		ExpectOutputText: "Record 1",
		SchemaOpID:       "records.get",
	})
	uaitest.VerifyAgentHTTP(t, a, uaitest.AgentHTTPOptions{
		PublicURL:   "https://%s.example.com",
		ProbePaths:  []string{"/v1/records/1"},
		OpSchemaID:  "records.get",
		ExpectSkill: true,
	})
	uaitest.VerifyMCPMatrix(t, a, uaitest.MCPMatrixOptions{
		PublicURL:        "https://%s.example.com",
		ToolName:         "%s_records_get",
		ToolArgs:         map[string]any{"id": "1"},
		ExpectOutputText: "Record 1",
		SkillResourceURI: "skill://%s/SKILL.md",
	})
}
`, mod+"/internal/app", name, name, toolPrefix, name)
}

func writeScaffoldFiles(dir string, files map[string]string, force bool) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return uai.IOError("create target project directory", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return uai.IOError("open target project root", err)
	}
	defer func() { _ = root.Close() }()

	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	for _, rel := range keys {
		osRel := filepath.FromSlash(rel)
		if err := safefs.WriteFileAtomic(root, osRel, []byte(files[rel]), 0o644, force, "file already exists: "+osRel+" (pass --force to overwrite)"); err != nil {
			return err
		}
	}
	return nil
}

func sanitizeGoPackageName(name string) string {
	pkg := strings.ReplaceAll(strings.ToLower(name), "-", "")
	if pkg == "" || (pkg[0] >= '0' && pkg[0] <= '9') {
		pkg = "pkg" + pkg
	}
	if token.Lookup(pkg).IsKeyword() {
		pkg += "sdk"
	}
	return pkg
}

func validateModulePath(mod string) error {
	if mod == "" || len(mod) > 256 {
		return uai.UsageError("invalid --module path")
	}
	if strings.HasPrefix(mod, "/") || strings.HasSuffix(mod, "/") || strings.HasPrefix(mod, "-") {
		return uai.UsageError("invalid --module path")
	}
	for _, r := range mod {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' || r == '~' || r == '/'
		if !ok {
			return uai.UsageError("invalid character in --module path")
		}
	}
	for seg := range strings.SplitSeq(mod, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.HasPrefix(seg, "-") || strings.HasSuffix(seg, ".") {
			return uai.UsageError("invalid segment in --module path")
		}
	}
	return nil
}
