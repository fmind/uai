package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/fmind/uai"
	"github.com/fmind/uai/surfaces"
	"github.com/fmind/uai/surfaces/cli"
	"github.com/fmind/uai/surfaces/uaitest"
)

func TestLocalNonHTTPAdapter(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	app := buildApp(dir)

	// Verify closed-world annotations (OpenWorld: false) and UTCP CLI templates.
	op, ok := app.Operation("notes.list")
	if !ok || op.Annotations().OpenWorld {
		t.Fatalf("expected closed-world OpenWorld=false annotation, got %+v", op)
	}

	var out, errBuf bytes.Buffer
	cfgDir := t.TempDir()
	runCLI := func(args ...string) int {
		out.Reset()
		errBuf.Reset()
		return surfaces.Execute(t.Context(), app, append([]string{"notes"}, args...), cli.IO{
			Stdin:     strings.NewReader(""),
			Stdout:    &out,
			Stderr:    &errBuf,
			ConfigDir: cfgDir,
		})
	}

	if code := runCLI("notes", "save", "--id", "todo", "--body", "ship uai", "--dry-run"); code != uai.ExitOK || !strings.Contains(out.String(), `"dry_run":true`) {
		t.Fatalf("save dry-run failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	if code := runCLI("notes", "save", "--id", "todo", "--body", "ship uai"); code != uai.ExitOK {
		t.Fatalf("save failed: code=%d err=%s", code, errBuf.String())
	}
	if code := runCLI("notes", "list", "--prefix", "other"); code != uai.ExitOK || !strings.Contains(out.String(), `"items":[]`) {
		t.Fatalf("list prefix filter failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	if defaultStoreDir() == "" {
		t.Fatal("expected non-empty defaultStoreDir")
	}
	uaitest.VerifyCLI(t, app, uaitest.CLIOptions{
		SampleArgs:       []string{"notes", "list", "--fields", "body"},
		ExpectOutputText: "ship uai",
		SchemaOpID:       "notes.list",
	})
	if code := runCLI("notes", "delete", "--id", "todo", "--dry-run"); code != uai.ExitOK || !strings.Contains(out.String(), `"dry_run":true`) {
		t.Fatalf("dry-run delete failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	if code := runCLI("notes", "delete", "--id", "todo", "--yes"); code != uai.ExitOK {
		t.Fatalf("delete --yes failed: code=%d err=%s", code, errBuf.String())
	}
	if code := runCLI("notes", "delete", "--id", "missing", "--yes"); code != uai.ExitNotFound {
		t.Fatalf("expected exit 5 on missing note, got %d", code)
	}

	// Read-only MCP still exposes notes_notes_delete_dry_run preview tool!
	uaitest.VerifyMCPMatrix(t, app, uaitest.MCPMatrixOptions{
		PublicURL:        "https://notes.local",
		ToolName:         "notes_notes_delete_dry_run",
		ToolArgs:         map[string]any{"id": "todo"},
		ExpectOutputText: `"dry_run":true`,
		SkillResourceURI: "skill://notes/SKILL.md",
	})
}
