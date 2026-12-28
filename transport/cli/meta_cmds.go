package cli

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"strings"

	ufcli "github.com/urfave/cli/v3"

	"github.com/fmind/uai"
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
		if err := json.Unmarshal(rawBytes, &args); err != nil {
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
