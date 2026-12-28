package cli_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/fmind/uai"
	"github.com/fmind/uai/runner"
	"github.com/fmind/uai/transport/cli"
)

func TestMetaSubcommandsAndSchemaCatalog(t *testing.T) {
	t.Parallel()

	type pingIn struct {
		Count int  `json:"count,omitzero"`
		Loud  bool `json:"loud,omitzero"`
	}
	type pingOut struct {
		OK bool `json:"ok"`
	}
	app := uai.NewApp("meta-demo", "0.1.0", "Meta demo")
	app.SkillFS = fstest.MapFS{
		"skills/meta-demo/SKILL.md": {Data: []byte("---\nname: meta-demo\ndescription: Meta skill.\n---\n# Meta\n")},
	}
	app.PromptsFS = fstest.MapFS{
		"prompts/hello.md": {Data: []byte("---\nname: hello\ntitle: Hello\ndescription: Say hello\narguments:\n  - name: who\n    description: Name\n    required: true\n---\nHello {{.who}}\n")},
	}
	if err := uai.Handle(app, uai.OpSpec[pingIn, pingOut]{
		ID:          "ping",
		Summary:     "Ping service",
		CLIPath:     []string{"ping"},
		Annotations: uai.ReadOnlyAnnotations(),
	}, func(_ context.Context, _ pingIn) (pingOut, error) { return pingOut{OK: true}, nil }); err != nil {
		t.Fatal(err)
	}

	cfgDir := t.TempDir()
	exportDir := t.TempDir()
	commands := [][]string{
		{"meta-demo", "ping", "--count", "2", "--loud"},
		{"meta-demo", "schema"},
		{"meta-demo", "skill", "show"},
		{"meta-demo", "skill", "list"},
		{"meta-demo", "skill", "export", "--dir", exportDir},
		{"meta-demo", "prompt", "list"},
		{"meta-demo", "prompt", "schema", "hello"},
		{"meta-demo", "prompt", "render", "hello", "--input", `{"who":"world"}`},
		{"meta-demo", "prompt", "check"},
	}
	for _, argv := range commands {
		var out, errBuf bytes.Buffer
		code := runner.Execute(t.Context(), app, argv, runner.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface())
		if code != uai.ExitOK {
			t.Fatalf("cmd %v failed: code=%d stderr=%s", argv, code, errBuf.String())
		}
	}

	// Verify bad --format, bad --color, bad --log-level, unknown op/prompt, and stdin --input.
	var out, errBuf bytes.Buffer
	if code := runner.Execute(t.Context(), app, []string{"meta-demo", "ping", "--input", "-"}, runner.IO{
		Stdin: strings.NewReader(`{"count":3,"loud":true}`), Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir,
	}, cli.NewSurface()); code != uai.ExitOK {
		t.Fatalf("expected stdin --input success, got %d (%s)", code, errBuf.String())
	}
	if code := runner.Execute(t.Context(), app, []string{"meta-demo", "--format", "xml", "schema"}, runner.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface()); code != uai.ExitUsage {
		t.Fatalf("expected exit 2 on bad --format, got %d", code)
	}
	if code := runner.Execute(t.Context(), app, []string{"meta-demo", "--color", "rainbow", "schema"}, runner.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface()); code != uai.ExitUsage {
		t.Fatalf("expected exit 2 on bad --color, got %d", code)
	}
	if code := runner.Execute(t.Context(), app, []string{"meta-demo", "--log-level", "bogus", "schema"}, runner.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface()); code != uai.ExitUsage {
		t.Fatalf("expected exit 2 on bad --log-level, got %d", code)
	}
	if code := runner.Execute(t.Context(), app, []string{"meta-demo", "schema", "missing.op"}, runner.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface()); code != uai.ExitNotFound {
		t.Fatalf("expected exit 5 on unknown schema op, got %d", code)
	}
	if code := runner.Execute(t.Context(), app, []string{"meta-demo", "prompt", "render", "hello", "--arg", "badarg"}, runner.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface()); code != uai.ExitUsage {
		t.Fatalf("expected exit 2 on bad --arg, got %d", code)
	}
	if !strings.Contains(errBuf.String(), "usage_error") {
		t.Fatalf("expected usage_error JSON envelope on stderr, got %s", errBuf.String())
	}
}

func TestJSONLIntegerPagePagination(t *testing.T) {
	t.Parallel()

	type pageIn struct {
		Page int `json:"page,omitzero"`
	}
	type row struct {
		ID string `json:"id"`
	}
	app := uai.NewApp("paged-demo", "0.1.0", "Integer page pagination test")
	if err := uai.Handle(app, uai.OpSpec[pageIn, uai.Page[row]]{
		ID:          "rows.list",
		Summary:     "List rows by integer page",
		CLIPath:     []string{"rows", "list"},
		Annotations: uai.ReadOnlyAnnotations(),
	}, func(_ context.Context, in pageIn) (uai.Page[row], error) {
		if in.Page <= 1 {
			return uai.Page[row]{Items: []row{{ID: "r1"}}, Limit: 1, Truncated: true, NextCursor: "2"}, nil
		}
		return uai.Page[row]{Items: []row{{ID: "r2"}}, Limit: 1}, nil
	}); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	code := runner.Execute(t.Context(), app, []string{"paged-demo", "--jsonl", "rows", "list", "--all-pages", "--max-pages", "3"}, runner.IO{
		Stdout:    &out,
		Stderr:    &errBuf,
		ConfigDir: t.TempDir(),
	}, cli.NewSurface())
	if code != uai.ExitOK {
		t.Fatalf("integer page --jsonl failed: code=%d err=%s", code, errBuf.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 JSONL items across 2 integer pages, got %d:\n%s", len(lines), out.String())
	}
}

func TestManifestCommandsKVFiltersExamplesAndContextSecrets(t *testing.T) {
	t.Parallel()

	type queryIn struct {
		Filters map[string]string `json:"filters,omitempty" jsonschema:"Column filters"`
	}
	type queryOut struct {
		SecretSaw string            `json:"secret_saw"`
		HasLogger bool              `json:"has_logger"`
		Filters   map[string]string `json:"filters"`
	}
	app := uai.NewApp("ergo-demo", "0.1.0", "Ergonomics demo")
	app.Repository = "https://github.com/fmind/ergo-demo"
	if err := uai.Handle(app, uai.OpSpec[queryIn, queryOut]{
		ID:          "rows.query",
		Summary:     "Query filtered rows",
		Description: "Filter structured rows.",
		CLIPath:     []string{"rows", "query"},
		Annotations: uai.ReadOnlyAnnotations(),
		Examples:    []uai.Example{{Name: "by-commune", Input: map[string]any{"filters": map[string]string{"commune": "Yutz"}}}},
	}, func(ctx context.Context, in queryIn) (queryOut, error) {
		sec := ""
		if lookup := uai.SecretsFromContext(ctx); lookup != nil {
			sec, _, _ = lookup.Get(ctx, "API_KEY")
		}
		return queryOut{
			SecretSaw: sec,
			HasLogger: uai.LoggerFromContext(ctx) != nil,
			Filters:   in.Filters,
		}, nil
	}); err != nil {
		t.Fatal(err)
	}

	cfgDir := t.TempDir()
	// Repeatable key=value --filters and --secret-stdin propagation through context.
	var out, errBuf bytes.Buffer
	code := runner.Execute(t.Context(), app, []string{
		"ergo-demo", "--secret-stdin", "API_KEY", "rows", "query",
		"--filters", "commune=Yutz", "--filters", "dept=57",
	}, runner.IO{
		Stdin:     strings.NewReader("stdin-token-value\n"),
		Stdout:    &out,
		Stderr:    &errBuf,
		ConfigDir: cfgDir,
	}, cli.NewSurface())
	if code != uai.ExitOK || !strings.Contains(out.String(), `"commune":"Yutz"`) || !strings.Contains(out.String(), `"dept":"57"`) || !strings.Contains(out.String(), `"secret_saw":"stdin-token-value"`) || !strings.Contains(out.String(), `"has_logger":true`) {
		t.Fatalf("k=v filters + context secrets failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// JSON object form on --filters still works too.
	out.Reset()
	errBuf.Reset()
	code = runner.Execute(t.Context(), app, []string{"ergo-demo", "rows", "query", "--filters", `{"commune":"Metz"}`}, runner.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface())
	if code != uai.ExitOK || !strings.Contains(out.String(), `"commune":"Metz"`) {
		t.Fatalf("JSON object --filters failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// --help renders OpSpec.Examples.
	out.Reset()
	code = runner.Execute(t.Context(), app, []string{"ergo-demo", "rows", "query", "--help"}, runner.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface())
	if code != uai.ExitOK || !strings.Contains(out.String(), "Examples:") || !strings.Contains(out.String(), "by-commune") {
		t.Fatalf("expected Examples in --help, code=%d out=%s", code, out.String())
	}

	// manifest generate + manifest check + drift detection.
	manDir := t.TempDir()
	out.Reset()
	errBuf.Reset()
	code = runner.Execute(t.Context(), app, []string{"ergo-demo", "manifest", "generate", "--dir", manDir}, runner.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface())
	if code != uai.ExitOK || !strings.Contains(out.String(), `"ok":true`) {
		t.Fatalf("manifest generate failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	out.Reset()
	code = runner.Execute(t.Context(), app, []string{"ergo-demo", "manifest", "check", "--dir", manDir}, runner.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface())
	if code != uai.ExitOK || !strings.Contains(out.String(), `"ok":true`) {
		t.Fatalf("manifest check failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	if err := os.WriteFile(filepath.Join(manDir, "plugin.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code = runner.Execute(t.Context(), app, []string{"ergo-demo", "manifest", "check", "--dir", manDir}, runner.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface())
	if code == uai.ExitOK {
		t.Fatal("expected manifest check to fail on drifted plugin.json")
	}
}
