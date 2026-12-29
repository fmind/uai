package cli

import (
	"context"
	"crypto/rand"
	"encoding/json/v2"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	ufcli "github.com/urfave/cli/v3"

	"github.com/fmind/uai"
	"github.com/fmind/uai/manifest"
	"github.com/fmind/uai/prompt"
	"github.com/fmind/uai/runner"
	"github.com/fmind/uai/skill"
)

func buildSchemaCommand(rt *runner.Runtime) *ufcli.Command {
	return &ufcli.Command{
		Name:      "schema",
		Usage:     "Inspect JSON Schema 2020-12 operation contracts at runtime",
		ArgsUsage: "[op-id]",
		Action: func(_ context.Context, c *ufcli.Command) error {
			if c.Args().Len() == 0 {
				type summary struct {
					ID          string       `json:"id"`
					CLIPath     []string     `json:"cli_path,omitempty"`
					Summary     string       `json:"summary"`
					ReadOnly    bool         `json:"read_only"`
					Destructive bool         `json:"destructive"`
					Auth        uai.AuthSpec `json:"auth"`
				}
				ops := rt.App.Operations()
				list := make([]summary, 0, len(ops))
				for _, op := range ops {
					list = append(list, summary{
						ID:          op.ID,
						CLIPath:     op.CLIPath,
						Summary:     op.Summary,
						ReadOnly:    op.Annotations.ReadOnly,
						Destructive: op.Annotations.Destructive,
						Auth:        op.Auth,
					})
				}
				return writeOutput(rt, c, map[string]any{
					"service":          rt.App.Name,
					"version":          rt.App.Version,
					"contract_version": uai.ContractVersion,
					"operations":       list,
				})
			}
			opID := c.Args().First()
			op, ok := rt.App.Operation(opID)
			if !ok {
				return uai.NotFoundError("unknown operation " + coerceCLIArg(opID))
			}
			errSchema, _, err := uai.ErrorSchema()
			if err != nil {
				return uai.RuntimeError("compile error schema", err)
			}
			exitCodes := make(map[string]int, len(uai.ErrorCodes()))
			for _, code := range uai.ErrorCodes() {
				exitCodes[string(code)] = code.ExitCode()
			}
			payload := map[string]any{
				"id":            op.ID,
				"summary":       op.Summary,
				"cli_path":      op.CLIPath,
				"http_method":   op.HTTPMethod,
				"http_path":     op.HTTPPath,
				"annotations":   op.Annotations,
				"auth":          op.Auth,
				"input_schema":  op.InputSchema,
				"output_schema": op.OutputSchema,
				"error_schema":  errSchema,
				"exit_codes":    exitCodes,
			}
			if op.DryRunSchema != nil {
				payload["dry_run_schema"] = op.DryRunSchema
			}
			if len(op.Examples) > 0 {
				payload["examples"] = op.Examples
			}
			return writeOutput(rt, c, payload)
		},
	}
}

func buildSkillCommand(rt *runner.Runtime) *ufcli.Command {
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
					b, err := skill.Load(rt.App.SkillFS, rt.App.Name)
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
					b, err := skill.Load(rt.App.SkillFS, rt.App.Name)
					if err != nil {
						return err
					}
					return writeOutput(rt, c, map[string]any{
						"slug":        b.Slug,
						"single_file": b.SingleFile,
						"files":       b.Files,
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
					b, err := skill.Load(rt.App.SkillFS, rt.App.Name)
					if err != nil {
						return err
					}
					files, err := b.Export(c.String("dir"), c.Bool("force"))
					if err != nil {
						return err
					}
					return writeOutput(rt, c, map[string]any{
						"slug":  b.Slug,
						"dir":   c.String("dir"),
						"files": files,
					})
				},
			},
			{
				Name:  "check",
				Usage: "Validate embedded skill frontmatter, budgets, links, and hygiene",
				Action: func(_ context.Context, c *ufcli.Command) error {
					b, err := skill.Load(rt.App.SkillFS, rt.App.Name)
					if err != nil {
						return err
					}
					return writeOutput(rt, c, map[string]any{
						"ok":         true,
						"slug":       b.Slug,
						"file_count": len(b.Files),
					})
				},
			},
		},
	}
}

func buildPromptCommand(rt *runner.Runtime) *ufcli.Command {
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

func buildPromptListCommand(rt *runner.Runtime) *ufcli.Command {
	return &ufcli.Command{
		Name:  "list",
		Usage: "List available prompts and argument metadata",
		Action: func(_ context.Context, c *ufcli.Command) error {
			cat, err := prompt.Load(rt.App.PromptsFS)
			if err != nil {
				return err
			}
			items := make([]prompt.Frontmatter, 0, len(cat.Prompts()))
			for _, p := range cat.Prompts() {
				items = append(items, p.Meta)
			}
			return writeOutput(rt, c, map[string]any{"prompts": items})
		},
	}
}

func buildPromptSchemaCommand(rt *runner.Runtime) *ufcli.Command {
	return &ufcli.Command{
		Name:      "schema",
		Usage:     "Print JSON Schema 2020-12 for a prompt's arguments",
		ArgsUsage: "<name>",
		Action: func(_ context.Context, c *ufcli.Command) error {
			if c.Args().Len() != 1 {
				return uai.UsageError("prompt schema requires exactly one prompt name")
			}
			cat, err := prompt.Load(rt.App.PromptsFS)
			if err != nil {
				return err
			}
			p, ok := cat.Get(c.Args().First())
			if !ok {
				return uai.NotFoundError("unknown prompt")
			}
			return writeOutput(rt, c, map[string]any{"name": p.Meta.Name, "schema": p.Schema})
		},
	}
}

func buildPromptRenderCommand(rt *runner.Runtime) *ufcli.Command {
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
			cat, err := prompt.Load(rt.App.PromptsFS)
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
			return writeOutput(rt, c, map[string]any{"name": p.Meta.Name, "rendered": rendered})
		},
	}
}

func buildPromptCheckCommand(rt *runner.Runtime) *ufcli.Command {
	return &ufcli.Command{
		Name:  "check",
		Usage: "Dry-render all embedded prompts and verify operation references",
		Action: func(_ context.Context, c *ufcli.Command) error {
			cat, err := prompt.Load(rt.App.PromptsFS)
			if err != nil {
				return err
			}
			if err := cat.Check(rt.App); err != nil {
				return err
			}
			return writeOutput(rt, c, map[string]any{"ok": true, "prompt_count": len(cat.Prompts())})
		},
	}
}

func parsePromptArgs(rt *runner.Runtime, c *ufcli.Command) (map[string]string, error) {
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

func buildManifestCommand(rt *runner.Runtime) *ufcli.Command {
	commonFlags := []ufcli.Flag{
		&ufcli.StringFlag{Name: "dir", Value: ".", Usage: "Target directory containing plugin.json, mcp.json, and server.json"},
		&ufcli.StringFlag{Name: "binary", Usage: "Binary name invoked by mcp.json (defaults to app name)"},
		&ufcli.StringFlag{Name: "server-name", Usage: "MCP Registry reverse-DNS server name (e.g. io.github.owner/repo)"},
		&ufcli.StringFlag{Name: "public-mcp-url", Usage: "Optional public Streamable HTTP MCP remote URL for server.json"},
	}
	return &ufcli.Command{
		Name:  "manifest",
		Usage: "Generate or verify Agent Plugins 1.1.0 (plugin.json, mcp.json) and MCP Registry (server.json) manifests",
		Commands: []*ufcli.Command{
			{
				Name:  "generate",
				Usage: "Deterministically write plugin.json, mcp.json, and server.json via os.Root",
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
					return writeOutput(rt, c, map[string]any{
						"ok":    true,
						"dir":   dir,
						"files": []string{"plugin.json", "mcp.json", "server.json"},
					})
				},
			},
			{
				Name:  "check",
				Usage: "Verify plugin.json, mcp.json, and server.json security rules and zero drift",
				Flags: commonFlags,
				Action: func(_ context.Context, c *ufcli.Command) error {
					files, err := renderManifestFiles(rt.App, c)
					if err != nil {
						return err
					}
					dir := c.String("dir")
					if err := verifyManifestFiles(dir, files); err != nil {
						return err
					}
					return writeOutput(rt, c, map[string]any{
						"ok":    true,
						"dir":   dir,
						"files": []string{"plugin.json", "mcp.json", "server.json"},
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
	srvName := strings.TrimSpace(c.String("server-name"))
	if srvName == "" {
		srvName = defaultRegistryServerName(app)
	}
	pJSON, err := manifest.GeneratePluginJSON(app)
	if err != nil {
		return nil, err
	}
	mJSON, err := manifest.GenerateMCPJSON(app, bin)
	if err != nil {
		return nil, err
	}
	sJSON, err := manifest.GenerateServerJSON(app, srvName, c.String("public-mcp-url"))
	if err != nil {
		return nil, err
	}
	if err := manifest.VerifyPluginJSON(pJSON); err != nil {
		return nil, err
	}
	if err := manifest.VerifyMCPJSON(mJSON); err != nil {
		return nil, err
	}
	if err := manifest.VerifyServerJSON(sJSON); err != nil {
		return nil, err
	}
	return []manifestFile{
		{name: "plugin.json", data: pJSON},
		{name: "mcp.json", data: mJSON},
		{name: "server.json", data: sJSON},
	}, nil
}

func defaultRegistryServerName(app *uai.App) string {
	repo := strings.TrimRight(strings.TrimSpace(app.Repository), "/")
	if after, ok := strings.CutPrefix(repo, "https://github.com/"); ok {
		if owner, name, found := strings.Cut(after, "/"); found && owner != "" && name != "" {
			return "io.github." + strings.ToLower(owner) + "/" + name
		}
	}
	return "io.github.local/" + app.Name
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
		if info, statErr := root.Lstat(f.name); statErr == nil && info.Mode()&os.ModeSymlink != 0 {
			return uai.UsageError("manifest target must not be a symlink: " + f.name)
		}
		tmp := ".uai-manifest-" + rand.Text()
		fh, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			return uai.IOError("create temporary manifest file", err)
		}
		_, wErr := fh.Write(f.data)
		cErr := fh.Close()
		if wErr != nil || cErr != nil {
			_ = root.Remove(tmp)
			return uai.IOError("write manifest file "+f.name, wErr)
		}
		if err := root.Rename(tmp, f.name); err != nil {
			_ = root.Remove(tmp)
			return uai.IOError("commit manifest file "+f.name, err)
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
