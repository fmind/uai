package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/fmind/uai"
)

var projectNameRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$`)

type initOptions struct {
	Name        string
	Dir         string
	Module      string
	Template    string
	FromOpenAPI string
	Force       bool
}

type initReceipt struct {
	OK       bool     `json:"ok"`
	Name     string   `json:"name"`
	Module   string   `json:"module"`
	Dir      string   `json:"dir"`
	Template string   `json:"template"`
	Files    []string `json:"files"`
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
	tmpl := strings.ToLower(strings.TrimSpace(opts.Template))
	if tmpl == "" {
		tmpl = "minimal"
	}
	if !slices.Contains([]string{"minimal", "sdk", "local"}, tmpl) {
		return initReceipt{}, uai.UsageError(fmt.Sprintf("unsupported --template %q (expected minimal, sdk, or local)", tmpl))
	}

	var specOps []openAPIOp
	var baseURL string
	if strings.TrimSpace(opts.FromOpenAPI) != "" {
		parsedURL, ops, err := parseOpenAPIFile(opts.FromOpenAPI)
		if err != nil {
			return initReceipt{}, err
		}
		baseURL = parsedURL
		specOps = ops
	}

	files := renderProjectFiles(name, mod, tmpl, baseURL, specOps)
	if err := writeScaffoldFiles(dir, files, opts.Force); err != nil {
		return initReceipt{}, err
	}
	names := make([]string, 0, len(files))
	for k := range files {
		names = append(names, k)
	}
	slices.Sort(names)
	return initReceipt{
		OK:       true,
		Name:     name,
		Module:   mod,
		Dir:      dir,
		Template: tmpl,
		Files:    names,
	}, nil
}

func renderProjectFiles(name, mod, tmpl, baseURL string, specOps []openAPIOp) map[string]string {
	files := map[string]string{
		"go.mod": renderGoMod(mod),
		"skills/" + name + "/SKILL.md": fmt.Sprintf(
			"---\nname: %s\ndescription: Operate %s cleanly via CLI, MCP, HTTP, or UTCP.\nlicense: MIT\n---\n\n# %s\n\nUse `%s schema` to inspect available operations and `--fields` to keep responses compact.\n",
			name, name, name, name,
		),
		"prompts/inspect.md": fmt.Sprintf(
			"---\nname: inspect\ntitle: Inspect %s\ndescription: Inspect a target record cleanly.\narguments:\n  - name: query\n    description: Search query\n    required: true\n---\nRun %#q for {{.query}} and summarize key fields.\n",
			name, name,
		),
	}
	switch {
	case len(specOps) > 0:
		files["main.go"] = renderOpenAPIMain(name, baseURL, specOps)
		files["main_test.go"] = renderMinimalTest(name)
	case tmpl == "local":
		files["main.go"] = renderLocalMain(name)
		files["main_test.go"] = renderMinimalTest(name)
	case tmpl == "sdk":
		files["client.go"] = renderSDKClient(name)
		files["cmd/"+name+"/main.go"] = renderSDKMain(name, mod)
		files["cmd/"+name+"/main_test.go"] = renderSDKTest(name)
	default:
		files["main.go"] = renderMinimalMain(name)
		files["main_test.go"] = renderMinimalTest(name)
	}
	return files
}

func renderGoMod(mod string) string {
	return fmt.Sprintf("module %s\n\ngo 1.27\n\nrequire github.com/fmind/uai v0.1.0\n", mod)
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
var promptsFS embed.FS

type pingIn struct {
	Query string `+"`json:\"q,omitzero\" jsonschema:\"Optional greeting message\" uai:\"default=hello\"`"+`
}

type pingOut struct {
	Service string `+"`json:\"service\"`"+`
	Echo    string `+"`json:\"echo\"`"+`
}

func buildApp() *uai.App {
	app := uai.NewApp(%q, "0.1.0", "Universal Agentic Interface for %s")
	app.SkillFS = skillFS
	app.PromptsFS = promptsFS
	app.Groups = map[string]string{"items": "Inspect %s items"}

	_ = uai.HandleRead(app, uai.OpSpec[pingIn, pingOut]{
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
var promptsFS embed.FS

type statusIn struct {
	Target string `+"`json:\"target,omitzero\" jsonschema:\"Local target name\" uai:\"default=default\"`"+`
}

type statusOut struct {
	Target string `+"`json:\"target\"`"+`
	Ready  bool   `+"`json:\"ready\"`"+`
}

func buildApp() *uai.App {
	app := uai.NewApp(%q, "0.1.0", "Local Universal Agentic Interface for %s")
	app.SkillFS = skillFS
	app.PromptsFS = promptsFS

	_ = uai.Handle(app, uai.OpSpec[statusIn, statusOut]{
		ID:          "local.status",
		Summary:     "Check local tool status",
		HTTPPath:    "/v1/status",
		Annotations: uai.LocalReadOnlyAnnotations(),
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

func renderSDKClient(name string) string {
	pkg := strings.ReplaceAll(name, "-", "")
	return fmt.Sprintf(`// Package %s provides a pure Go SDK free of CLI or MCP transport bloat.
package %s

import (
	"context"
	"embed"
)

//go:embed skills
var SkillFS embed.FS

//go:embed prompts
var PromptsFS embed.FS

// GetInput identifies a record to inspect.
type GetInput struct {
	ID string `+"`json:\"id\" jsonschema:\"Record identifier\"`"+`
}

// Record models one domain entity.
type Record struct {
	ID    string `+"`json:\"id\"`"+`
	Title string `+"`json:\"title\"`"+`
}

// Client executes typed domain calls.
type Client struct{}

// NewClient constructs a Client.
func NewClient() *Client { return &Client{} }

// Get fetches one Record by ID.
func (*Client) Get(_ context.Context, in GetInput) (Record, error) {
	return Record{ID: in.ID, Title: "Record " + in.ID}, nil
}
`, pkg, pkg)
}

func renderSDKMain(name, mod string) string {
	return fmt.Sprintf(`package main

import (
	"os"

	sdk %q
	"github.com/fmind/uai"
	"github.com/fmind/uai/surfaces"
)

func buildApp() *uai.App {
	client := sdk.NewClient()
	app := uai.NewApp(%q, "0.1.0", "Universal Agentic Interface for %s")
	app.SkillFS = sdk.SkillFS
	app.PromptsFS = sdk.PromptsFS
	_ = uai.HandleRead(app, uai.OpSpec[sdk.GetInput, sdk.Record]{
		ID:             "records.get",
		Summary:        "Fetch one record by ID",
		HTTPPath:       "/v1/records/{id}",
		SupportsFields: true,
		KeepRequired:   []string{"id"},
	}, client.Get)
	return app
}

func main() {
	os.Exit(surfaces.Main(buildApp()))
}
`, mod, name, name)
}

func renderMinimalTest(name string) string {
	return fmt.Sprintf(`package main

import (
	"testing"

	"github.com/fmind/uai/uaitest"
)

func TestAllSurfaces(t *testing.T) {
	t.Parallel()
	app := buildApp()
	uaitest.VerifyCLI(t, app, uaitest.CLIOptions{})
	uaitest.VerifyAgentHTTP(t, app, uaitest.AgentHTTPOptions{
		PublicURL:   "https://%s.example.com",
		ExpectSkill: true,
	})
	uaitest.VerifyMCPMatrix(t, app, uaitest.MCPMatrixOptions{
		PublicURL:        "https://%s.example.com",
		SkillResourceURI: "skill://%s/SKILL.md",
	})
}
`, name, name, name)
}

func renderSDKTest(name string) string {
	return fmt.Sprintf(`package main

import (
	"testing"

	"github.com/fmind/uai/uaitest"
)

func TestSDKAndSurfaces(t *testing.T) {
	t.Parallel()
	uaitest.VerifyPureSDKIsolation(t, "../..")
	app := buildApp()
	uaitest.VerifyCLI(t, app, uaitest.CLIOptions{
		SampleArgs:       []string{"records", "get", "--id", "1"},
		ExpectOutputText: "Record 1",
		SchemaOpID:       "records.get",
	})
	uaitest.VerifyAgentHTTP(t, app, uaitest.AgentHTTPOptions{
		PublicURL:   "https://%s.example.com",
		ProbePaths:  []string{"/v1/records/1"},
		OpSchemaID:  "records.get",
		ExpectSkill: true,
	})
}
`, name)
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
		if parent := filepath.Dir(osRel); parent != "." && parent != "" {
			if err := root.MkdirAll(parent, 0o750); err != nil {
				return uai.IOError("create project subdirectory", err)
			}
		}
		if err := writeScaffoldFile(root, osRel, []byte(files[rel]), force); err != nil {
			return err
		}
	}
	return nil
}

func writeScaffoldFile(root *os.Root, osRel string, data []byte, force bool) error {
	if !force {
		f, err := root.OpenFile(osRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			if os.IsExist(err) {
				return uai.ConflictError("file already exists: " + osRel + " (pass --force to overwrite)")
			}
			return uai.IOError("create file "+osRel, err)
		}
		_, wErr := f.Write(data)
		cErr := f.Close()
		if wErr != nil || cErr != nil {
			_ = root.Remove(osRel)
			return uai.IOError("write file "+osRel, errors.Join(wErr, cErr))
		}
		return nil
	}
	tmp := filepath.Join(filepath.Dir(osRel), ".uai-init-"+rand.Text())
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return uai.IOError("create temporary file", err)
	}
	_, wErr := f.Write(data)
	cErr := f.Close()
	if wErr != nil || cErr != nil {
		_ = root.Remove(tmp)
		return uai.IOError("write file "+osRel, errors.Join(wErr, cErr))
	}
	if err := root.Rename(tmp, osRel); err != nil {
		_ = root.Remove(tmp)
		return uai.IOError("commit file "+osRel, err)
	}
	return nil
}
