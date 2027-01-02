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
	"github.com/fmind/uai/surfaces/cli"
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
	app.PromptFS = fstest.MapFS{
		"prompts/hello.md": {Data: []byte("---\nname: hello\ntitle: Hello\ndescription: Say hello\narguments:\n  - name: who\n    description: Name\n    required: true\n---\nHello {{.who}}\n")},
	}
	if err := uai.HandleRead(app, uai.OpSpec[pingIn, pingOut]{
		ID:      "ping",
		Summary: "Ping service",
		CLIPath: []string{"ping"},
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
		code := cli.Execute(t.Context(), app, argv, cli.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface())
		if code != uai.ExitOK {
			t.Fatalf("cmd %v failed: code=%d stderr=%s", argv, code, errBuf.String())
		}
	}

	var out, errBuf bytes.Buffer
	if code := cli.Execute(t.Context(), app, []string{"meta-demo", "ping", "--input", "-"}, cli.IO{
		Stdin: strings.NewReader(`{"count":3,"loud":true}`), Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir,
	}, cli.NewSurface()); code != uai.ExitOK {
		t.Fatalf("expected stdin --input success, got %d (%s)", code, errBuf.String())
	}
	if code := cli.Execute(t.Context(), app, []string{"meta-demo", "--format", "xml", "schema"}, cli.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface()); code != uai.ExitUsage {
		t.Fatalf("expected exit 2 on bad --format, got %d", code)
	}
	if code := cli.Execute(t.Context(), app, []string{"meta-demo", "--color", "rainbow", "schema"}, cli.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface()); code != uai.ExitUsage {
		t.Fatalf("expected exit 2 on bad --color, got %d", code)
	}
	if code := cli.Execute(t.Context(), app, []string{"meta-demo", "--log-level", "bogus", "schema"}, cli.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface()); code != uai.ExitUsage {
		t.Fatalf("expected exit 2 on bad --log-level, got %d", code)
	}
	if code := cli.Execute(t.Context(), app, []string{"meta-demo", "schema", "missing.op"}, cli.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface()); code != uai.ExitNotFound {
		t.Fatalf("expected exit 5 on unknown schema op, got %d", code)
	}
	if code := cli.Execute(t.Context(), app, []string{"meta-demo", "prompt", "render", "hello", "--arg", "badarg"}, cli.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface()); code != uai.ExitUsage {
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
	if err := uai.HandleRead(app, uai.OpSpec[pageIn, uai.Page[row]]{
		ID:      "rows.list",
		Summary: "List rows by integer page",
		CLIPath: []string{"rows", "list"},
	}, func(_ context.Context, in pageIn) (uai.Page[row], error) {
		if in.Page <= 1 {
			return uai.Page[row]{Items: []row{{ID: "r1"}}, Limit: 1, Truncated: true, NextCursor: "2"}, nil
		}
		return uai.Page[row]{Items: []row{{ID: "r2"}}, Limit: 1}, nil
	}); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	code := cli.Execute(t.Context(), app, []string{"paged-demo", "--jsonl", "rows", "list", "--all-pages", "--max-pages", "3"}, cli.IO{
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
	if err := uai.HandleRead(app, uai.OpSpec[queryIn, queryOut]{
		ID:          "rows.query",
		Summary:     "Query filtered rows",
		Description: "Filter structured rows.",
		CLIPath:     []string{"rows", "query"},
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
	var out, errBuf bytes.Buffer
	code := cli.Execute(t.Context(), app, []string{
		"ergo-demo", "--secret-stdin", "API_KEY", "rows", "query",
		"--filters", "commune=Yutz", "--filters", "dept=57",
	}, cli.IO{
		Stdin:     strings.NewReader("stdin-token-value\n"),
		Stdout:    &out,
		Stderr:    &errBuf,
		ConfigDir: cfgDir,
	}, cli.NewSurface())
	if code != uai.ExitOK || !strings.Contains(out.String(), `"commune":"Yutz"`) || !strings.Contains(out.String(), `"dept":"57"`) || !strings.Contains(out.String(), `"secret_saw":"stdin-token-value"`) || !strings.Contains(out.String(), `"has_logger":true`) {
		t.Fatalf("k=v filters + context secrets failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = cli.Execute(t.Context(), app, []string{"ergo-demo", "rows", "query", "--filters", `{"commune":"Metz"}`}, cli.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface())
	if code != uai.ExitOK || !strings.Contains(out.String(), `"commune":"Metz"`) {
		t.Fatalf("JSON object --filters failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	out.Reset()
	code = cli.Execute(t.Context(), app, []string{"ergo-demo", "rows", "query", "--help"}, cli.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface())
	if code != uai.ExitOK || !strings.Contains(out.String(), "Examples:") || !strings.Contains(out.String(), "by-commune") {
		t.Fatalf("expected Examples in --help, code=%d out=%s", code, out.String())
	}

	manDir := t.TempDir()
	out.Reset()
	errBuf.Reset()
	code = cli.Execute(t.Context(), app, []string{"ergo-demo", "manifest", "generate", "--dir", manDir}, cli.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface())
	if code != uai.ExitOK || !strings.Contains(out.String(), `"ok":true`) {
		t.Fatalf("manifest generate failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	out.Reset()
	code = cli.Execute(t.Context(), app, []string{"ergo-demo", "manifest", "check", "--dir", manDir}, cli.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface())
	if code != uai.ExitOK || !strings.Contains(out.String(), `"ok":true`) {
		t.Fatalf("manifest check failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	if err := os.WriteFile(filepath.Join(manDir, "plugin.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code = cli.Execute(t.Context(), app, []string{"ergo-demo", "manifest", "check", "--dir", manDir}, cli.IO{Stdout: &out, Stderr: &errBuf, ConfigDir: cfgDir}, cli.NewSurface())
	if code == uai.ExitOK {
		t.Fatal("expected manifest check to fail on drifted plugin.json")
	}
}

func TestJSONLTruncationWarningsAndObjectFlagPrecision(t *testing.T) {
	t.Parallel()

	type objIn struct {
		Meta struct {
			Snowflake int64 `json:"snowflake"`
		} `json:"meta"`
	}
	type row struct {
		ID   string `json:"id"`
		Body string `json:"body"`
	}
	app := uai.NewApp("jsonl-warn", "0.1.0", "JSONL warnings and exact int64 object flags")
	if err := uai.HandleRead(app, uai.OpSpec[objIn, uai.Page[row]]{
		ID:               "rows.list",
		Summary:          "List rows",
		MaxResponseBytes: 220,
	}, func(_ context.Context, in objIn) (uai.Page[row], error) {
		if in.Meta.Snowflake != 9007199254740993 {
			return uai.Page[row]{}, uai.UsageError("lost int64 precision")
		}
		return uai.Page[row]{
			Items: []row{
				{ID: "1", Body: strings.Repeat("a", 80)},
				{ID: "2", Body: strings.Repeat("b", 80)},
				{ID: "3", Body: strings.Repeat("c", 80)},
			},
			Limit: 3,
		}, nil
	}); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	code := cli.Execute(t.Context(), app, []string{"jsonl-warn", "--jsonl", "rows", "list", "--meta", `{"snowflake":9007199254740993}`}, cli.IO{
		Stdout:    &out,
		Stderr:    &errBuf,
		ConfigDir: t.TempDir(),
	}, cli.NewSurface())
	if code != uai.ExitOK || !strings.Contains(errBuf.String(), "warning: response truncated to byte budget") {
		t.Fatalf("expected --jsonl truncation warning on stderr and exact int64 object decode, code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := cli.Execute(t.Context(), app, []string{"jsonl-warn", "rows", "list", "--meta", "null"}, cli.IO{
		Stdout:    &out,
		Stderr:    &errBuf,
		ConfigDir: t.TempDir(),
	}, cli.NewSurface()); code != uai.ExitUsage {
		t.Fatalf("expected exit 2 on --meta null, got %d", code)
	}
}

func TestUntrustedCWDConfigIsIgnored(t *testing.T) {
	cwd := t.TempDir()
	if err := os.WriteFile(filepath.Join(cwd, "config.yaml"), []byte("a: &x 1\nb: *x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(cwd)

	app := uai.NewApp("cwd-safe", "0.1.0", "CWD safety")
	var out, errBuf bytes.Buffer
	if code := cli.Execute(t.Context(), app, []string{"cwd-safe", "schema"}, cli.IO{
		Stdout:    &out,
		Stderr:    &errBuf,
		ConfigDir: t.TempDir(),
	}, cli.NewSurface()); code != uai.ExitOK {
		t.Fatalf("expected CWD config.yaml to be ignored, got code=%d err=%s", code, errBuf.String())
	}
}

func TestSchemaGroupFilterManifestExpectVersionNestedCursorAndMapMerge(t *testing.T) {
	t.Parallel()

	type nestedCursor struct {
		Page int `json:"page,omitzero"`
	}
	type searchIn struct {
		Filters map[string]string `json:"filters,omitempty"`
		Paging  nestedCursor      `json:"paging,omitzero"`
	}
	type item struct {
		ID string `json:"id"`
	}

	app := uai.NewApp("scale-cli", "0.4.0", "Scalable CLI tests")
	org := app.Group("org", "Org ops")
	orgMembers := org.Group("members", "Org member tools")
	team := app.Group("team", "Team ops")
	teamMembers := team.Group("members", "Team member tools")

	var seenFilters map[string]string
	if err := uai.HandleRead(orgMembers, uai.OpSpec[searchIn, uai.Page[item]]{
		ID:          "list",
		Summary:     "List org members",
		CursorParam: "paging.page",
	}, func(_ context.Context, in searchIn) (uai.Page[item], error) {
		seenFilters = in.Filters
		if in.Paging.Page < 2 {
			return uai.Page[item]{Items: []item{{ID: "p1"}}, Limit: 1, NextCursor: "2"}, nil
		}
		return uai.Page[item]{Items: []item{{ID: "p2"}}, Limit: 1}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := uai.HandleRead(teamMembers, uai.OpSpec[searchIn, item]{
		ID:      "list",
		Summary: "List team members",
	}, func(_ context.Context, _ searchIn) (item, error) {
		return item{ID: "t1"}, nil
	}); err != nil {
		t.Fatal(err)
	}

	run := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := cli.Execute(t.Context(), app, append([]string{"scale-cli"}, args...), cli.IO{
			Stdin:     strings.NewReader(""),
			Stdout:    &out,
			Stderr:    &errBuf,
			ConfigDir: t.TempDir(),
		}, cli.NewSurface())
		return code, out.String(), errBuf.String()
	}

	// Dotted app.Groups keeps distinct help descriptions for org.members vs team.members.
	if code, out, errOut := run("org", "--help"); code != uai.ExitOK || !strings.Contains(out, "Org member tools") {
		t.Fatalf("expected org.members description in help, code=%d out=%s err=%s", code, out, errOut)
	}
	if code, out, errOut := run("team", "--help"); code != uai.ExitOK || !strings.Contains(out, "Team member tools") {
		t.Fatalf("expected team.members description in help, code=%d out=%s err=%s", code, out, errOut)
	}

	// schema --group filters catalog and fails closed on unknown groups.
	if code, out, errOut := run("schema", "--group", "org"); code != uai.ExitOK || !strings.Contains(out, "org.members.list") || strings.Contains(out, "team.members.list") {
		t.Fatalf("schema --group org failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if code, _, _ := run("schema", "--group", "does-not-exist"); code != uai.ExitNotFound {
		t.Fatalf("expected exit 5 for unknown schema --group, got %d", code)
	}

	// Dotted CursorParam ("paging.page") + --input merged with --filters k=v.
	code, out, errOut := run("org", "members", "list", "--jsonl", "--all-pages", "--input", `{"filters":{"a":"1"}}`, "--filters", "b=2")
	if code != uai.ExitOK || !strings.Contains(out, `"id":"p1"`) || !strings.Contains(out, `"id":"p2"`) {
		t.Fatalf("dotted CursorParam --all-pages failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if seenFilters["a"] != "1" || seenFilters["b"] != "2" {
		t.Fatalf("expected --filters to merge onto --input map, got %v", seenFilters)
	}

	// manifest check --expect-version verifies exact version parity.
	dir := t.TempDir()
	if code, _, errOut := run("manifest", "generate", "--dir", dir); code != uai.ExitOK {
		t.Fatalf("manifest generate failed: code=%d err=%s", code, errOut)
	}
	if code, _, errOut := run("manifest", "check", "--dir", dir, "--expect-version", "0.4.0"); code != uai.ExitOK {
		t.Fatalf("manifest check --expect-version 0.4.0 failed: code=%d err=%s", code, errOut)
	}
	if code, _, _ := run("manifest", "check", "--dir", dir, "--expect-version", "9.9.9"); code != uai.ExitConflict {
		t.Fatalf("expected exit 6 on --expect-version mismatch, got %d", code)
	}
}
