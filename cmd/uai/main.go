// Command uai scaffolds and verifies Universal Agent Interface (UAI)
// projects targeting pure Go SDKs, agent-first CLIs, stateless MCP, curated
// HTTP api-agent, Agent Skills, Prompts, and Agent Plugins 1.1.0.
package main

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	ufcli "github.com/urfave/cli/v3"

	"github.com/fmind/uai"
)

var version = "0.8.0-dev"

func main() {
	os.Exit(executeMain())
}

func executeMain() int {
	sigPipe := make(chan os.Signal, 1)
	signal.Notify(sigPipe, syscall.SIGPIPE)
	defer signal.Stop(sigPipe)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return run(ctx, os.Args, os.Stdout, os.Stderr)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	root := buildCommand(stdout, stderr)
	if err := root.Run(ctx, args); err != nil {
		uerr := uai.NormalizeError(err)
		raw, mErr := json.Marshal(uerr.Envelope(nil), json.Deterministic(true))
		if mErr != nil {
			_, _ = io.WriteString(stderr, `{"error_code":"runtime_error","message":"failed to encode error","retryable":false}`+"\n")
			return uai.ExitRuntime
		}
		_, _ = stderr.Write(append(raw, '\n'))
		return uerr.Code.ExitCode()
	}
	return uai.ExitOK
}

func buildCommand(stdout, stderr io.Writer) *ufcli.Command {
	return &ufcli.Command{
		Name:           "uai",
		Version:        version,
		Usage:          "Scaffold and verify Universal Agent Interface (UAI) adapters",
		Writer:         stdout,
		ErrWriter:      stderr,
		ExitErrHandler: func(_ context.Context, _ *ufcli.Command, _ error) {},
		OnUsageError: func(_ context.Context, _ *ufcli.Command, err error, _ bool) error {
			return uai.UsageError(err.Error())
		},
		Commands: []*ufcli.Command{
			buildInitCommand(stdout),
			buildCheckCommand(stdout),
		},
	}
}

func buildInitCommand(stdout io.Writer) *ufcli.Command {
	return &ufcli.Command{
		Name:      "init",
		Usage:     "Create a runnable UAI project (minimal, sdk, local, portal, or from an OpenAPI 3.0/3.1 spec)",
		ArgsUsage: "<name>",
		Flags: []ufcli.Flag{
			&ufcli.StringFlag{Name: "dir", Usage: "Target directory (defaults to ./<name>)"},
			&ufcli.StringFlag{Name: "module", Usage: "Go module path (defaults to github.com/example/<name>)"},
			&ufcli.StringFlag{Name: "template", Value: "minimal", Usage: "Project layout: minimal, sdk, local, or portal"},
			&ufcli.StringFlag{Name: "from-openapi", Usage: "Optional local OpenAPI 3.0/3.1 JSON or YAML file to scaffold typed operations from"},
			&ufcli.StringSliceFlag{Name: "tag", Usage: "Filter --from-openapi operations by OpenAPI tag (repeatable or comma-separated)"},
			&ufcli.StringSliceFlag{Name: "include", Usage: "Filter --from-openapi operations by ID or path prefix (repeatable or comma-separated)"},
			&ufcli.BoolFlag{Name: "force", Usage: "Overwrite existing files in target directory"},
		},
		Action: func(_ context.Context, c *ufcli.Command) error {
			if c.Args().Len() != 1 {
				return uai.UsageError("uai init requires exactly one project name (e.g. uai init my-tool)")
			}
			opts := initOptions{
				Name:        c.Args().First(),
				Dir:         c.String("dir"),
				Module:      c.String("module"),
				Template:    c.String("template"),
				FromOpenAPI: c.String("from-openapi"),
				Tags:        c.StringSlice("tag"),
				Include:     c.StringSlice("include"),
				Force:       c.Bool("force"),
			}
			res, err := scaffoldProject(opts)
			if err != nil {
				return err
			}
			raw, err := json.Marshal(res, json.Deterministic(true))
			if err != nil {
				return uai.RuntimeError("marshal init receipt", err)
			}
			_, err = fmt.Fprintln(stdout, string(raw))
			return err
		},
	}
}
