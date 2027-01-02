package cli

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
	ufcli "github.com/urfave/cli/v3"

	"github.com/fmind/uai"
	"github.com/fmind/uai/internal/safefs"
	"github.com/fmind/uai/manifest"
	"github.com/fmind/uai/prompt"
	"github.com/fmind/uai/skill"
)

type opSummaryDoc struct {
	ID          string       `json:"id"`
	CLIPath     []string     `json:"cli_path,omitempty"`
	Summary     string       `json:"summary"`
	ReadOnly    bool         `json:"read_only"`
	Destructive bool         `json:"destructive"`
	Auth        uai.AuthSpec `json:"auth"`
}

type schemaCatalogDoc struct {
	Service         string         `json:"service"`
	Version         string         `json:"version"`
	ContractVersion string         `json:"contract_version"`
	Operations      []opSummaryDoc `json:"operations"`
}

type schemaOpDoc struct {
	ID           string             `json:"id"`
	Summary      string             `json:"summary"`
	CLIPath      []string           `json:"cli_path"`
	HTTPMethod   string             `json:"http_method"`
	HTTPPath     string             `json:"http_path"`
	Annotations  uai.Annotations    `json:"annotations"`
	Auth         uai.AuthSpec       `json:"auth"`
	InputSchema  *jsonschema.Schema `json:"input_schema"`
	OutputSchema *jsonschema.Schema `json:"output_schema"`
	ErrorSchema  *jsonschema.Schema `json:"error_schema"`
	ExitCodes    map[string]int     `json:"exit_codes"`
	DryRunSchema *jsonschema.Schema `json:"dry_run_schema,omitempty"`
	Examples     []uai.Example      `json:"examples,omitempty"`
}

type skillListDoc struct {
	Slug       string            `json:"slug"`
	SingleFile bool              `json:"single_file"`
	Files      []skill.FileEntry `json:"files"`
}

type skillExportDoc struct {
	Slug  string   `json:"slug"`
	Dir   string   `json:"dir"`
	Files []string `json:"files"`
}

type skillCheckDoc struct {
	OK        bool   `json:"ok"`
	Slug      string `json:"slug"`
	FileCount int    `json:"file_count"`
}

type promptListDoc struct {
	Prompts []prompt.Frontmatter `json:"prompts"`
}

type promptSchemaDoc struct {
	Name   string             `json:"name"`
	Schema *jsonschema.Schema `json:"schema"`
}

type promptRenderDoc struct {
	Name     string `json:"name"`
	Rendered string `json:"rendered"`
}

type promptCheckDoc struct {
	OK          bool `json:"ok"`
	PromptCount int  `json:"prompt_count"`
}

type manifestResultDoc struct {
	OK    bool     `json:"ok"`
	Dir   string   `json:"dir"`
	Files []string `json:"files"`
}

type versionDoc struct {
	Service         string `json:"service"`
	Version         string `json:"version"`
	ContractVersion string `json:"contract_version"`
}

func buildVersionCommand(rt *Runtime) *ufcli.Command {
	return &ufcli.Command{
		Name:  "version",
		Usage: "Print service, version, and UAI contract version metadata",
		Action: func(_ context.Context, c *ufcli.Command) error {
			if c.Args().Len() != 0 {
				return uai.UsageError("version takes no arguments")
			}
			return WriteOutput(rt, c, versionDoc{
				Service:         rt.App.Name,
				Version:         rt.App.Version,
				ContractVersion: uai.ContractVersion,
			})
		},
	}
}

func buildSchemaCommand(rt *Runtime) *ufcli.Command {
	return &ufcli.Command{
		Name:      "schema",
		Usage:     "Inspect JSON Schema 2020-12 operation contracts at runtime",
		ArgsUsage: "[op-id]",
		Flags: []ufcli.Flag{
			&ufcli.StringFlag{Name: "group", Usage: "Filter catalog operations by dotted group prefix (e.g. datasets)"},
		},
		Action: func(_ context.Context, c *ufcli.Command) error {
			if c.Args().Len() == 0 {
				groupFilter := strings.Trim(strings.TrimSpace(c.String("group")), ".")
				ops := rt.App.Operations()
				list := make([]opSummaryDoc, 0, len(ops))
				for _, op := range ops {
					if groupFilter != "" && op.ID() != groupFilter && !strings.HasPrefix(op.ID(), groupFilter+".") {
						continue
					}
					ann := op.Annotations()
					list = append(list, opSummaryDoc{
						ID:          op.ID(),
						CLIPath:     op.CLIPath(),
						Summary:     op.Summary(),
						ReadOnly:    ann.ReadOnly,
						Destructive: ann.Destructive,
						Auth:        op.Auth(),
					})
				}
				if groupFilter != "" && len(list) == 0 {
					return uai.NotFoundError("unknown operation group " + strconv.Quote(groupFilter))
				}
				return WriteOutput(rt, c, schemaCatalogDoc{
					Service:         rt.App.Name,
					Version:         rt.App.Version,
					ContractVersion: uai.ContractVersion,
					Operations:      list,
				})
			}
			opID := c.Args().First()
			op, ok := rt.App.Operation(opID)
			if !ok {
				return uai.NotFoundError("unknown operation " + strconv.Quote(opID))
			}
			errSchema, _, err := uai.ErrorSchema()
			if err != nil {
				return uai.RuntimeError("compile error schema", err)
			}
			exitCodes := make(map[string]int, len(uai.ErrorCodes()))
			for _, code := range uai.ErrorCodes() {
				exitCodes[string(code)] = code.ExitCode()
			}
			return WriteOutput(rt, c, schemaOpDoc{
				ID:           op.ID(),
				Summary:      op.Summary(),
				CLIPath:      op.CLIPath(),
				HTTPMethod:   op.HTTPMethod(),
				HTTPPath:     op.HTTPPath(),
				Annotations:  op.Annotations(),
				Auth:         op.Auth(),
				InputSchema:  op.InputSchema(),
				OutputSchema: op.OutputSchema(),
				ErrorSchema:  errSchema,
				ExitCodes:    exitCodes,
				DryRunSchema: op.DryRunSchema(),
				Examples:     op.Examples(),
			})
		},
	}
}

func buildSkillCommand(rt *Runtime) *ufcli.Command {
	return &ufcli.Command{
		Name:  "skill",
		Usage: "Inspect, check, or export the embedded Agent Skill",
		Commands: []*ufcli.Command{
			{
				Name:  "show",
				Usage: "Print SKILL.md (or --file references/...) to stdout",
				Flags: []ufcli.Flag{
					&ufcli.StringFlag{Name: "file", Value: "SKILL.md", Usage: "Relative file path inside the skill bundle"},
				},
				Action: func(_ context.Context, c *ufcli.Command) error {
					b, err := skill.Load(rt.App.SkillFS, rt.App.EffectiveSkillSlug())
					if err != nil {
						return err
					}
					entry, err := b.File(c.String("file"))
					if err != nil {
						return err
					}
					_, err = rt.Stdout.Write(entry.Content)
					return err
				},
			},
			{
				Name:  "list",
				Usage: "List embedded skill files and SHA-256 digests",
				Action: func(_ context.Context, c *ufcli.Command) error {
					b, err := skill.Load(rt.App.SkillFS, rt.App.EffectiveSkillSlug())
					if err != nil {
						return err
					}
					return WriteOutput(rt, c, skillListDoc{
						Slug:       b.Slug,
						SingleFile: b.SingleFile,
						Files:      b.Files,
					})
				},
			},
			{
				Name:  "export",
				Usage: "Export the embedded skill directory safely via os.Root",
				Flags: []ufcli.Flag{
					&ufcli.StringFlag{Name: "dir", Required: true, Usage: "Destination directory"},
					&ufcli.BoolFlag{Name: "force", Usage: "Overwrite existing files"},
				},
				Action: func(_ context.Context, c *ufcli.Command) error {
					b, err := skill.Load(rt.App.SkillFS, rt.App.EffectiveSkillSlug())
					if err != nil {
						return err
					}
					files, err := b.Export(c.String("dir"), c.Bool("force"))
					if err != nil {
						return err
					}
					return WriteOutput(rt, c, skillExportDoc{
						Slug:  b.Slug,
						Dir:   c.String("dir"),
						Files: files,
					})
				},
			},
			{
				Name:  "check",
				Usage: "Validate embedded skill frontmatter, budgets, links, and hygiene",
				Action: func(_ context.Context, c *ufcli.Command) error {
					b, err := skill.Load(rt.App.SkillFS, rt.App.EffectiveSkillSlug())
					if err != nil {
						return err
					}
					return WriteOutput(rt, c, skillCheckDoc{
						OK:        true,
						Slug:      b.Slug,
						FileCount: len(b.Files),
					})
				},
			},
		},
	}
}

func buildPromptCommand(rt *Runtime) *ufcli.Command {
	return &ufcli.Command{
		Name:  "prompt",
		Usage: "List, inspect, check, or render embedded prompt templates",
		Commands: []*ufcli.Command{
			buildPromptListCommand(rt),
			buildPromptSchemaCommand(rt),
			buildPromptRenderCommand(rt),
			buildPromptCheckCommand(rt),
		},
	}
}

func buildPromptListCommand(rt *Runtime) *ufcli.Command {
	return &ufcli.Command{
		Name:  "list",
		Usage: "List available prompts and argument metadata",
		Action: func(_ context.Context, c *ufcli.Command) error {
			cat, err := prompt.Load(rt.App.PromptFS)
			if err != nil {
				return err
			}
			items := make([]prompt.Frontmatter, 0, len(cat.Prompts()))
			for _, p := range cat.Prompts() {
				items = append(items, p.Meta)
			}
			return WriteOutput(rt, c, promptListDoc{Prompts: items})
		},
	}
}

func buildPromptSchemaCommand(rt *Runtime) *ufcli.Command {
	return &ufcli.Command{
		Name:      "schema",
		Usage:     "Print JSON Schema 2020-12 for a prompt's arguments",
		ArgsUsage: "<name>",
		Action: func(_ context.Context, c *ufcli.Command) error {
			if c.Args().Len() != 1 {
				return uai.UsageError("prompt schema requires exactly one prompt name")
			}
			cat, err := prompt.Load(rt.App.PromptFS)
			if err != nil {
				return err
			}
			p, ok := cat.Get(c.Args().First())
			if !ok {
				return uai.NotFoundError("unknown prompt")
			}
			return WriteOutput(rt, c, promptSchemaDoc{Name: p.Meta.Name, Schema: p.Schema})
		},
	}
}

func buildPromptRenderCommand(rt *Runtime) *ufcli.Command {
	return &ufcli.Command{
		Name:      "render",
		Usage:     "Validate arguments and render a prompt template",
		ArgsUsage: "<name>",
		Flags: []ufcli.Flag{
			&ufcli.StringSliceFlag{Name: "arg", Usage: "Key=value argument (repeatable)"},
			&ufcli.StringFlag{Name: "input", Usage: "JSON object of string arguments or '-' for stdin"},
			&ufcli.BoolFlag{Name: "raw", Usage: "Write raw Markdown to stdout instead of JSON"},
		},
		Action: func(_ context.Context, c *ufcli.Command) error {
			if c.Args().Len() != 1 {
				return uai.UsageError("prompt render requires exactly one prompt name")
			}
			cat, err := prompt.Load(rt.App.PromptFS)
			if err != nil {
				return err
			}
			p, ok := cat.Get(c.Args().First())
			if !ok {
				return uai.NotFoundError("unknown prompt")
			}
			args, err := parsePromptArgs(rt, c)
			if err != nil {
				return err
			}
			rendered, err := p.Render(args)
			if err != nil {
				return err
			}
			if c.Bool("raw") {
				_, err = io.WriteString(rt.Stdout, rendered)
				return err
			}
			return WriteOutput(rt, c, promptRenderDoc{Name: p.Meta.Name, Rendered: rendered})
		},
	}
}

func buildPromptCheckCommand(rt *Runtime) *ufcli.Command {
	return &ufcli.Command{
		Name:  "check",
		Usage: "Dry-render all embedded prompts and verify operation references",
		Action: func(_ context.Context, c *ufcli.Command) error {
			cat, err := prompt.Load(rt.App.PromptFS)
			if err != nil {
				return err
			}
			if err := cat.Check(rt.App); err != nil {
				return err
			}
			return WriteOutput(rt, c, promptCheckDoc{OK: true, PromptCount: len(cat.Prompts())})
		},
	}
}

func parsePromptArgs(rt *Runtime, c *ufcli.Command) (map[string]string, error) {
	args := make(map[string]string)
	rawBytes, err := readBoundedInputBytes(rt, c)
	if err != nil {
		return nil, err
	}
	if len(rawBytes) > 0 {
		if err := json.Unmarshal(rawBytes, &args); err != nil || args == nil {
			return nil, uai.UsageError("invalid JSON string map in --input")
		}
	}
	for _, kv := range c.StringSlice("arg") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return nil, uai.UsageError(fmt.Sprintf("invalid --arg %q (expected key=value)", kv))
		}
		args[strings.TrimSpace(k)] = v
	}
	return args, nil
}

func buildManifestCommand(rt *Runtime) *ufcli.Command {
	commonFlags := []ufcli.Flag{
		&ufcli.StringFlag{Name: "dir", Value: ".", Usage: "Target directory containing plugin.json, mcp.json, and optional server.json"},
		&ufcli.StringFlag{Name: "binary", Usage: "Binary name invoked by mcp.json (defaults to app name)"},
		&ufcli.StringFlag{Name: "server-name", Usage: "MCP Registry reverse-DNS server name (e.g. io.github.owner/repo)"},
		&ufcli.StringFlag{Name: "oci-image", Usage: "Explicit OCI container image reference for server.json"},
		&ufcli.StringFlag{Name: "public-mcp-url", Usage: "Optional public Streamable HTTP MCP remote URL for server.json"},
	}
	return &ufcli.Command{
		Name:  "manifest",
		Usage: "Generate or verify Agent Plugins 1.1.0 (plugin.json, mcp.json) and optional MCP Registry (server.json) manifests",
		Commands: []*ufcli.Command{
			{
				Name:  "generate",
				Usage: "Deterministically write plugin.json, mcp.json, and optional server.json via os.Root",
				Flags: commonFlags,
				Action: func(_ context.Context, c *ufcli.Command) error {
					files, err := renderManifestFiles(rt.App, c)
					if err != nil {
						return err
					}
					dir := c.String("dir")
					if err := writeManifestFiles(dir, files); err != nil {
						return err
					}
					names := make([]string, 0, len(files))
					for _, f := range files {
						names = append(names, f.name)
					}
					return WriteOutput(rt, c, manifestResultDoc{
						OK:    true,
						Dir:   dir,
						Files: names,
					})
				},
			},
			{
				Name:  "check",
				Usage: "Verify plugin.json, mcp.json, and optional server.json security rules and zero drift",
				Flags: append(append([]ufcli.Flag(nil), commonFlags...),
					&ufcli.StringFlag{Name: "expect-version", Usage: "Fail if app.Version does not match this expected release version"},
				),
				Action: func(_ context.Context, c *ufcli.Command) error {
					if wantVer := strings.TrimSpace(c.String("expect-version")); wantVer != "" && strings.TrimSpace(rt.App.Version) != wantVer {
						return uai.ConflictError(fmt.Sprintf("app version %q does not match --expect-version %q", rt.App.Version, wantVer))
					}
					files, err := renderManifestFiles(rt.App, c)
					if err != nil {
						return err
					}
					dir := c.String("dir")
					if err := verifyManifestFiles(dir, files); err != nil {
						return err
					}
					names := make([]string, 0, len(files))
					for _, f := range files {
						names = append(names, f.name)
					}
					return WriteOutput(rt, c, manifestResultDoc{
						OK:    true,
						Dir:   dir,
						Files: names,
					})
				},
			},
		},
	}
}

type manifestFile struct {
	name string
	data []byte
}

func renderManifestFiles(app *uai.App, c *ufcli.Command) ([]manifestFile, error) {
	bin := strings.TrimSpace(c.String("binary"))
	if bin == "" {
		bin = app.Name
	}
	pJSON, err := manifest.GeneratePluginJSON(app)
	if err != nil {
		return nil, err
	}
	mJSON, err := manifest.GenerateMCPJSON(app, bin)
	if err != nil {
		return nil, err
	}
	files := []manifestFile{
		{name: "plugin.json", data: pJSON},
		{name: "mcp.json", data: mJSON},
	}
	ociImage := strings.TrimSpace(c.String("oci-image"))
	publicURL := strings.TrimSpace(c.String("public-mcp-url"))
	if ociImage != "" || publicURL != "" {
		srvName := strings.TrimSpace(c.String("server-name"))
		if srvName == "" {
			srvName = manifest.DefaultServerName(app)
		}
		sJSON, err := manifest.GenerateServerJSON(app, manifest.ServerJSONOptions{
			RegistryName: srvName,
			OCIImage:     ociImage,
			PublicMCPURL: publicURL,
		})
		if err != nil {
			return nil, err
		}
		files = append(files, manifestFile{name: "server.json", data: sJSON})
	}
	return files, nil
}

func writeManifestFiles(dir string, files []manifestFile) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return uai.IOError("prepare manifest directory", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return uai.IOError("open manifest directory root", err)
	}
	defer func() { _ = root.Close() }()

	for _, f := range files {
		if err := safefs.WriteFileAtomic(root, f.name, f.data, 0o644, true, ""); err != nil {
			return err
		}
	}
	return nil
}

func verifyManifestFiles(dir string, files []manifestFile) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return uai.IOError("open manifest directory root", err)
	}
	defer func() { _ = root.Close() }()

	for _, f := range files {
		committed, err := root.ReadFile(filepath.Base(f.name))
		if err != nil {
			return uai.NotFoundError("missing manifest file " + f.name)
		}
		if err := manifest.VerifyNoDrift(f.data, committed, f.name); err != nil {
			return err
		}
	}
	return nil
}
