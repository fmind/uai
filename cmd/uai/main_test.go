package main

import (
	"bytes"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fmind/uai"
)

func TestInitMinimalSDKLocalAndOpenAPI(t *testing.T) {
	t.Parallel()

	for _, tmpl := range []string{"minimal", "sdk", "local"} {
		dir := filepath.Join(t.TempDir(), "proj-"+tmpl)
		var out, errBuf bytes.Buffer
		code := run(t.Context(), []string{
			"uai", "init", "demo-" + tmpl,
			"--dir", dir,
			"--module", "github.com/example/demo-" + tmpl,
			"--template", tmpl,
		}, &out, &errBuf)
		if code != uai.ExitOK || !strings.Contains(out.String(), `"ok":true`) {
			t.Fatalf("init %s failed: code=%d out=%s err=%s", tmpl, code, out.String(), errBuf.String())
		}
		if _, err := os.Stat(filepath.Join(dir, "skills", "demo-"+tmpl, "SKILL.md")); err != nil {
			t.Fatalf("missing SKILL.md for %s: %v", tmpl, err)
		}
		// Second init without --force fails with conflict exit 6; --force overwrites cleanly.
		out.Reset()
		errBuf.Reset()
		if code := run(t.Context(), []string{"uai", "init", "demo-" + tmpl, "--dir", dir, "--template", tmpl}, &out, &errBuf); code != uai.ExitConflict {
			t.Fatalf("expected conflict exit 6 without --force, got %d (%s)", code, errBuf.String())
		}
		if code := run(t.Context(), []string{"uai", "init", "demo-" + tmpl, "--dir", dir, "--template", tmpl, "--force"}, &out, &errBuf); code != uai.ExitOK {
			t.Fatalf("expected --force overwrite exit 0, got %d (%s)", code, errBuf.String())
		}
	}

	// OpenAPI JSON scaffolding: verify backtick code-injection neutralization, duplicate opID resolution, and valid Go AST.
	specFile := filepath.Join(t.TempDir(), "openapi.json")
	spec := `{
		"openapi": "3.1.0",
		"servers": [{"url": "https://petstore.example.com"}],
		"paths": {
			"/v1/pets": {
				"get": {
					"summary": "List pets",
					"parameters": [{"name": "2fa_filter", "in": "query", "description": "evil ` + "`" + `; os.Exit(99) // ` + "`" + `"}]
				}
			},
			"/v1/pets/{id}": {
				"get": {
					"summary": "Get pet by ID",
					"parameters": [{"name": "id", "in": "path", "required": true, "description": "Pet ID"}]
				},
				"delete": {
					"operationId": "pets.delete",
					"summary": "Delete pet",
					"parameters": [{"name": "id", "in": "path", "required": true}]
				}
			}
		}
	}`
	if err := os.WriteFile(specFile, []byte(spec), 0o600); err != nil {
		t.Fatal(err)
	}
	oaDir := filepath.Join(t.TempDir(), "petstore")
	var out, errBuf bytes.Buffer
	code := run(t.Context(), []string{"uai", "init", "petstore", "--dir", oaDir, "--from-openapi", specFile}, &out, &errBuf)
	if code != uai.ExitOK {
		t.Fatalf("init --from-openapi failed: code=%d err=%s", code, errBuf.String())
	}
	mainSrc, err := os.ReadFile(filepath.Join(oaDir, "main.go"))
	if err != nil || !strings.Contains(string(mainSrc), `"v1.pets.get"`) || !strings.Contains(string(mainSrc), `"v1.pets.get.by.id"`) || !strings.Contains(string(mainSrc), `"pets.delete"`) {
		t.Fatalf("unexpected OpenAPI-generated main.go: err=%v src=%s", err, mainSrc)
	}
	if _, err := parser.ParseFile(token.NewFileSet(), "main.go", mainSrc, parser.AllErrors); err != nil {
		t.Fatalf("generated OpenAPI main.go failed Go parser validation: %v\n%s", err, mainSrc)
	}

	// Digit-prefixed project name in SDK template produces valid Go package declaration.
	numDir := filepath.Join(t.TempDir(), "2fa-tool")
	out.Reset()
	errBuf.Reset()
	if code := run(t.Context(), []string{"uai", "init", "2fa-tool", "--dir", numDir, "--template", "sdk"}, &out, &errBuf); code != uai.ExitOK {
		t.Fatalf("init 2fa-tool sdk failed: code=%d err=%s", code, errBuf.String())
	}
	clientSrc, err := os.ReadFile(filepath.Join(numDir, "client.go"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parser.ParseFile(token.NewFileSet(), "client.go", clientSrc, parser.AllErrors); err != nil {
		t.Fatalf("generated digit-prefixed SDK client.go failed Go parser validation: %v\n%s", err, clientSrc)
	}

	// Invalid inputs fail with usage_error exit 2.
	for _, bad := range [][]string{
		{"uai", "init"},
		{"uai", "init", "BAD_NAME"},
		{"uai", "init", "good-name", "--template", "unknown"},
		{"uai", "init", "good-name", "--from-openapi", "/nonexistent/spec.json"},
	} {
		out.Reset()
		errBuf.Reset()
		if code := run(t.Context(), bad, &out, &errBuf); code != uai.ExitUsage {
			t.Fatalf("expected exit 2 for %v, got %d (%s)", bad, code, errBuf.String())
		}
	}

	// Verify covcheck subcommand is mounted and exposes --claims flag.
	out.Reset()
	errBuf.Reset()
	if code := run(t.Context(), []string{"uai", "covcheck", "--help"}, &out, &errBuf); code != uai.ExitOK || !strings.Contains(out.String(), "--claims") {
		t.Fatalf("expected covcheck --help to expose --claims, code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
}
