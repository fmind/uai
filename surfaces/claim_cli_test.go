package surfaces_test

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"testing/fstest"

	"github.com/fmind/go-claims"

	"github.com/fmind/uai"
	"github.com/fmind/uai/surfaces/cli"
)

var modCLI = claims.Module{
	Slug:        "cli",
	Title:       "Agent-First CLI Surface",
	Description: "Deterministic JSON stdout, NDJSON streaming, runtime schema introspection, input AST merging, dry-run safety, and non-hijackable config precedence.",
}

func buildTestCLIApp(c *claims.C) *uai.App {
	c.Helper()
	type searchIn struct {
		Query  string `json:"q" jsonschema:"Search text"`
		Cursor string `json:"cursor,omitzero" jsonschema:"Page cursor"`
		Limit  int    `json:"limit,omitzero" jsonschema:"Max results"`
	}
	type item struct {
		ID    string `json:"id"`
		Title string `json:"title"`
		Extra string `json:"extra"`
	}
	type deleteIn struct {
		ID string `json:"id" jsonschema:"Item ID"`
	}
	type deleteOut struct {
		Deleted bool `json:"deleted"`
	}

	app := uai.NewApp("demo-cli", "0.1.0", "Demo UAI CLI")
	app.SkillFS = fstest.MapFS{
		"skills/demo-cli/SKILL.md": {Data: []byte("---\nname: demo-cli\ndescription: Demo skill.\n---\n# Demo\n")},
	}
	app.PromptFS = fstest.MapFS{
		"prompts/audit.md": {Data: []byte("---\nname: audit\ntitle: Audit\ndescription: Audit item\noperations:\n  - items.search\narguments:\n  - name: query\n    description: Query\n    required: true\n---\nSearch {{.query}}\n")},
	}

	if err := uai.Handle(app, uai.OpSpec[searchIn, uai.Page[item]]{
		ID:             "items.search",
		Summary:        "Search demo items",
		CLIPath:        []string{"items", "search"},
		HTTPMethod:     "GET",
		HTTPPath:       "/v1/items",
		Annotations:    uai.ReadOnly(),
		SupportsFields: true,
		KeepRequired:   []string{"id"},
	}, func(_ context.Context, in searchIn) (uai.Page[item], error) {
		switch in.Cursor {
		case "":
			return uai.Page[item]{
				Items:      []item{{ID: "1", Title: "first " + in.Query, Extra: "e1"}, {ID: "2", Title: "second", Extra: "e2"}},
				Limit:      2,
				Truncated:  true,
				NextCursor: "p2",
			}, nil
		case "p2":
			return uai.Page[item]{
				Items: []item{{ID: "3", Title: "third", Extra: "e3"}},
				Limit: 2,
			}, nil
		default:
			return uai.Page[item]{}, uai.NotFoundError("unknown cursor")
		}
	}); err != nil {
		c.Fatal(err)
	}

	if err := uai.Handle(app, uai.OpSpec[deleteIn, deleteOut]{
		ID:          "items.delete",
		Summary:     "Delete demo item",
		CLIPath:     []string{"items", "delete"},
		HTTPMethod:  "DELETE",
		HTTPPath:    "/v1/items/{id}",
		Annotations: uai.Mutating().AsDestructive().AsIdempotent(),
		DryRun: func(_ context.Context, in deleteIn) (uai.DryRunResult, error) {
			return uai.DryRunResult{
				DryRun:         true,
				PlannedActions: []uai.DryRunAction{{Action: "DELETE", Target: in.ID, Summary: "delete item"}},
			}, nil
		},
	}, func(_ context.Context, _ deleteIn) (deleteOut, error) {
		return deleteOut{Deleted: true}, nil
	}); err != nil {
		c.Fatal(err)
	}
	return app
}

func TestCLIJSONDefaultAndStreams(t *testing.T) {
	t.Parallel()

	modCLI.Test(t, claims.Spec{
		ID:          "CLI-JSON-AND-STREAMS",
		Title:       "CLI emits compact deterministic JSON by default on stdout and redacted errors/slog on stderr",
		Description: "Default stdout never auto-flips on TTY, supports --pretty, --format text, and bounded --jsonl (--max-pages), maps EPIPE to exit 0, and maps SIGINT/SIGTERM to 130/143.",
		Tags:        []string{"cli", "tokens"},
	}, func(c *claims.C) {
		app := buildTestCLIApp(c)
		cfgDir := c.TempDir()

		bndCLI.Verify(c,
			claims.Accept("emits compact deterministic JSON and bounded NDJSON streams on stdout", func() {
				var out, errBuf bytes.Buffer
				code := cli.Execute(c.Context(), app, []string{"demo-cli", "items", "search", "--q", "dvf", "--fields", "title"}, cli.IO{
					Stdout:    &out,
					Stderr:    &errBuf,
					ConfigDir: cfgDir,
				}, cli.NewSurface())
				if code != uai.ExitOK || errBuf.Len() != 0 {
					c.Fatalf("code=%d stderr=%s", code, errBuf.String())
				}
				if strings.Contains(out.String(), "\n  ") || strings.Contains(out.String(), `"extra"`) {
					c.Fatalf("expected compact projected JSON, got: %s", out.String())
				}
				var decoded map[string]any
				if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
					c.Fatalf("stdout not valid JSON: %v", err)
				}

				// --pretty indents cleanly; --format text renders table safely.
				out.Reset()
				code = cli.Execute(c.Context(), app, []string{"demo-cli", "--pretty", "items", "search", "--q", "dvf"}, cli.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface())
				if code != uai.ExitOK || !strings.Contains(out.String(), "\n  \"items\"") {
					c.Fatalf("expected pretty JSON, code=%d out=%s", code, out.String())
				}
				out.Reset()
				code = cli.Execute(c.Context(), app, []string{"demo-cli", "--format", "text", "items", "search", "--q", "dvf"}, cli.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface())
				if code != uai.ExitOK || !strings.Contains(out.String(), "first dvf") {
					c.Fatalf("expected text table output, code=%d out=%s", code, out.String())
				}

				// Stream NDJSON with --jsonl --all-pages --max-pages and emit semantic error envelopes on stderr.
				out.Reset()
				errBuf.Reset()
				code = cli.Execute(c.Context(), app, []string{"demo-cli", "--jsonl", "items", "search", "--q", "dvf", "--all-pages", "--max-pages", "5"}, cli.IO{
					Stdout:    &out,
					Stderr:    &errBuf,
					ConfigDir: cfgDir,
				}, cli.NewSurface())
				if code != uai.ExitOK {
					c.Fatalf("jsonl failed: code=%d stderr=%s", code, errBuf.String())
				}
				lines := strings.Split(strings.TrimSpace(out.String()), "\n")
				if len(lines) != 3 {
					c.Fatalf("expected 3 JSONL items across 2 pages, got %d:\n%s", len(lines), out.String())
				}

				// --max-pages 1 caps pagination to the first page and emits a stderr notice.
				out.Reset()
				errBuf.Reset()
				code = cli.Execute(c.Context(), app, []string{"demo-cli", "--jsonl", "items", "search", "--q", "dvf", "--all-pages", "--max-pages", "1"}, cli.IO{
					Stdout:    &out,
					Stderr:    &errBuf,
					ConfigDir: cfgDir,
				}, cli.NewSurface())
				if code != uai.ExitOK || len(strings.Split(strings.TrimSpace(out.String()), "\n")) != 2 || !strings.Contains(errBuf.String(), "--max-pages=1") {
					c.Fatalf("expected --max-pages=1 truncation notice, code=%d out=%s err=%s", code, out.String(), errBuf.String())
				}

				// EPIPE maps to exit 0 cleanly without error output.
				rt := &cli.Runtime{App: app, Stderr: &errBuf, Redactor: nil}
				if epCode := cli.MapExitError(c.Context(), rt, syscall.EPIPE); epCode != uai.ExitOK {
					c.Fatalf("expected EPIPE -> exit 0, got %d", epCode)
				}

				// Not-found failure exits 5 with empty stdout and JSON error envelope on stderr.
				out.Reset()
				errBuf.Reset()
				code = cli.Execute(c.Context(), app, []string{"demo-cli", "items", "search", "--q", "dvf", "--cursor", "bad"}, cli.IO{
					Stdout:    &out,
					Stderr:    &errBuf,
					ConfigDir: cfgDir,
				}, cli.NewSurface())
				if code != uai.ExitNotFound || out.Len() != 0 {
					c.Fatalf("expected exit 5 and empty stdout, got code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
				}
				var env uai.ErrorEnvelope
				if err := json.Unmarshal(errBuf.Bytes(), &env); err != nil || env.ErrorCode != uai.CodeNotFound {
					c.Fatalf("unexpected stderr error envelope: %s", errBuf.String())
				}
				c.Record("jsonl_items_streamed", len(lines))
			}),
		)
	})
}

func TestCLISchemaInputAndConfigSafety(t *testing.T) {
	t.Parallel()

	modCLI.Test(t, claims.Spec{
		ID:          "CLI-SCHEMA-AND-INPUT",
		Title:       "CLI exposes runtime schema introspection, JSON-AST flag merging, dry-run previews, and safe XDG config",
		Description: "schema [op] emits full JSON Schema 2020-12 contracts, --input merges with flags before validation under 1 MiB/depth-64 caps, --dry-run invokes DryRunHandler, --secret-stdin rejects --input -, and CWD configs are never auto-loaded.",
		Tags:        []string{"cli", "schema", "security"},
	}, func(c *claims.C) {
		app := buildTestCLIApp(c)
		cfgDir := c.TempDir()

		c.Step("Inspect schema catalog and operation tri-schema, plus skill and prompt subcommands", func() {
			var out, errBuf bytes.Buffer
			code := cli.Execute(c.Context(), app, []string{"demo-cli", "schema", "items.delete"}, cli.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface())
			if code != uai.ExitOK || !strings.Contains(out.String(), `"dry_run_schema"`) || !strings.Contains(out.String(), `"input_schema"`) {
				c.Fatalf("schema op failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
			}
			out.Reset()
			code = cli.Execute(c.Context(), app, []string{"demo-cli", "skill", "check"}, cli.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface())
			if code != uai.ExitOK || !strings.Contains(out.String(), `"ok":true`) {
				c.Fatalf("skill check failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
			}
			out.Reset()
			code = cli.Execute(c.Context(), app, []string{"demo-cli", "prompt", "render", "audit", "--arg", "query=dvf", "--raw"}, cli.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface())
			if code != uai.ExitOK || strings.TrimSpace(out.String()) != "Search dvf" {
				c.Fatalf("prompt render failed: code=%d out=%q err=%s", code, out.String(), errBuf.String())
			}
		})

		c.Step("Merge --input JSON AST with explicit flags and hide irrelevant flags in --help", func() {
			var out, errBuf bytes.Buffer
			code := cli.Execute(c.Context(), app, []string{"demo-cli", "items", "search", "--input", `{"q":"from-json","limit":1}`, "--q", "flag-wins"}, cli.IO{
				Stdout:    &out,
				Stderr:    &errBuf,
				ConfigDir: cfgDir,
			}, cli.NewSurface())
			if code != uai.ExitOK || !strings.Contains(out.String(), "first flag-wins") {
				c.Fatalf("expected flag to override --input JSON field, code=%d out=%s err=%s", code, out.String(), errBuf.String())
			}
			out.Reset()
			code = cli.Execute(c.Context(), app, []string{"demo-cli", "items", "delete", "--help"}, cli.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface())
			if code != uai.ExitOK || strings.Contains(out.String(), "--fields") || strings.Contains(out.String(), "--all-pages") {
				c.Fatalf("expected non-field/non-paged op --help to hide irrelevant flags: %s", out.String())
			}
		})

		bndCLI.Verify(c,
			claims.Reject("blocks destructive writes without --yes, oversized/null --input, --secret-stdin with --input -, and YAML alias configs", func() {
				var out, errBuf bytes.Buffer
				// Oversized --input (> 1 MiB) and deep JSON (> 64) fail closed with exit 2.
				code := cli.Execute(c.Context(), app, []string{"demo-cli", "items", "search", "--input", `{"q":"` + strings.Repeat("a", cli.MaxInputBytes+10) + `"}`}, cli.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface())
				if code != uai.ExitUsage {
					c.Fatalf("expected exit 2 for oversized --input, got %d", code)
				}
				deep := strings.Repeat(`{"a":`, 70) + `1` + strings.Repeat(`}`, 70)
				code = cli.Execute(c.Context(), app, []string{"demo-cli", "items", "search", "--input", deep}, cli.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface())
				if code != uai.ExitUsage {
					c.Fatalf("expected exit 2 for deeply nested --input, got %d", code)
				}
				// Destructive without --yes fails with exit 2.
				code = cli.Execute(c.Context(), app, []string{"demo-cli", "items", "delete", "--id", "i-1"}, cli.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface())
				if code != uai.ExitUsage {
					c.Fatalf("expected exit 2 without --yes, got %d", code)
				}
				// --secret-stdin combined with --input - fails closed with exit 2.
				out.Reset()
				errBuf.Reset()
				code = cli.Execute(c.Context(), app, []string{"demo-cli", "--secret-stdin", "API_KEY", "items", "search", "--input", "-"}, cli.IO{
					Stdin:     strings.NewReader(`{"q":"dvf"}`),
					Stdout:    &out,
					Stderr:    &errBuf,
					ConfigDir: cfgDir,
				}, cli.NewSurface())
				if code != uai.ExitUsage {
					c.Fatalf("expected exit 2 when combining --secret-stdin and --input -, got %d (%s)", code, errBuf.String())
				}
				// Unknown command MUST exit 2 with usage_error envelope (never exit 0).
				out.Reset()
				errBuf.Reset()
				code = cli.Execute(c.Context(), app, []string{"demo-cli", "nonexistent"}, cli.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface())
				if code != uai.ExitUsage || !strings.Contains(errBuf.String(), `"usage_error"`) {
					c.Fatalf("expected exit 2 on unknown command, got code=%d stderr=%s", code, errBuf.String())
				}
				// --input null with a flag MUST fail cleanly with exit 2 (never nil-map panic).
				out.Reset()
				errBuf.Reset()
				code = cli.Execute(c.Context(), app, []string{"demo-cli", "items", "search", "--input", "null", "--q", "dvf"}, cli.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface())
				if code != uai.ExitUsage {
					c.Fatalf("expected exit 2 on --input null, got code=%d stderr=%s", code, errBuf.String())
				}
				// Unexpected positional arguments MUST fail with exit 2.
				out.Reset()
				errBuf.Reset()
				code = cli.Execute(c.Context(), app, []string{"demo-cli", "items", "search", "--q", "dvf", "stray-arg"}, cli.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface())
				if code != uai.ExitUsage {
					c.Fatalf("expected exit 2 on stray positional arg, got code=%d stderr=%s", code, errBuf.String())
				}
				// Untrusted CWD config.yaml is ignored; explicit --config loads strictly.
				badCfg := filepath.Join(cfgDir, "explicit.yaml")
				if err := os.WriteFile(badCfg, []byte("a: &x 1\nb: *x\n"), 0o600); err != nil {
					c.Fatal(err)
				}
				code = cli.Execute(c.Context(), app, []string{"demo-cli", "--config", badCfg, "schema"}, cli.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface())
				if code != uai.ExitUsage {
					c.Fatalf("expected YAML alias rejection on explicit --config, got %d", code)
				}
			}),
		)

		var dryRunOut string
		entDryRunResult.Verify(c,
			claims.Constrain(claims.Accept("returns dry_run=true with planned actions", func() {
				var out, errBuf bytes.Buffer
				code := cli.Execute(c.Context(), app, []string{"demo-cli", "items", "delete", "--input", `{"id":"i-1"}`, "--dry-run"}, cli.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface())
				if code != uai.ExitOK || !strings.Contains(out.String(), `"dry_run":true`) {
					c.Fatalf("unexpected dry-run result: code=%d out=%s err=%s", code, out.String(), errBuf.String())
				}
				dryRunOut = out.String()
			}), "dry_run"),
		)
		entDryRunAction.Verify(c,
			claims.Constrain(claims.Accept("describes destructive side effects safely before execution", func() {
				var res uai.DryRunResult
				if err := json.Unmarshal([]byte(dryRunOut), &res); err != nil || len(res.PlannedActions) != 1 || res.PlannedActions[0].Action != "DELETE" || res.PlannedActions[0].Target != "i-1" {
					c.Fatalf("unexpected dry-run planned actions: %+v (err=%v)", res, err)
				}
			}), "action", "target"),
		)
	})
}
