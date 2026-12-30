package main

import (
	"bytes"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fmind/uai"
)

func TestInitMinimalSDKLocalAndOpenAPI(t *testing.T) {
	t.Parallel()

	for _, tmpl := range []string{"minimal", "sdk", "local", "portal"} {
		dir := filepath.Join(t.TempDir(), "proj-"+tmpl)
		var out, errBuf bytes.Buffer
		code := run(t.Context(), []string{
			"uai", "init", "demo-" + tmpl,
			"--dir", dir,
			"--module", "github.com/example/demo-" + tmpl,
			"--template", tmpl,
		}, &out, &errBuf)
		if code != uai.ExitOK || !strings.Contains(out.String(), `"ok":true`) || !strings.Contains(out.String(), `"go mod tidy"`) {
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

	// OpenAPI YAML scaffolding: verify $ref resolution (including $ref array items),
	// path-level params, query/path param collision precedence, unquoted numeric YAML
	// keys (responses: 200), DELETE-before-GET ordering, typed scalars, requestBody,
	// httpclient wiring, path traversal rejection, AND real offline go test execution.
	yamlSpecFile := filepath.Join(t.TempDir(), "openapi.yaml")
	yamlSpec := `openapi: "3.1.0"
servers:
  - url: https://petstore.example.com
components:
  parameters:
    PetID:
      name: id
      in: path
      required: true
      schema:
        type: integer
  schemas:
    TagID:
      type: integer
    Tree:
      type: array
      items:
        $ref: "#/components/schemas/Tree"
    CreatePet:
      type: object
      required: [name]
      properties:
        name:
          type: string
          description: Pet name
        age:
          type: integer
          description: Pet age
        tag_ids:
          type: array
          items:
            $ref: "#/components/schemas/TagID"
        tree:
          $ref: "#/components/schemas/Tree"
paths:
  /v1/pets:
    delete:
      operationId: pets_purge
      summary: Purge pets
      responses:
        200:
          description: ok
    post:
      operationId: pets_create
      summary: Create a pet
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/CreatePet"
      responses:
        201:
          description: created
  /v1/pets/get:
    get:
      summary: Trigger long-before-short prefix collision with /v1/pets/{id}
      responses:
        200:
          description: ok
  /v1/pets/{id}:
    parameters:
      - name: id
        in: query
        schema:
          type: string
      - $ref: "#/components/parameters/PetID"
    get:
      summary: Get pet by ID
      responses:
        200:
          description: ok
`
	if err := os.WriteFile(yamlSpecFile, []byte(yamlSpec), 0o600); err != nil {
		t.Fatal(err)
	}
	oaSDKDir := filepath.Join(t.TempDir(), "petstore-sdk")
	var out, errBuf bytes.Buffer
	if code := run(t.Context(), []string{"uai", "init", "petstore-sdk", "--dir", oaSDKDir, "--template", "sdk", "--from-openapi", yamlSpecFile}, &out, &errBuf); code != uai.ExitOK {
		t.Fatalf("init --template sdk --from-openapi YAML failed: code=%d err=%s", code, errBuf.String())
	}
	appSrc, err := os.ReadFile(filepath.Join(oaSDKDir, "internal", "app", "app.go"))
	if err != nil {
		t.Fatalf("missing internal/app/app.go for OpenAPI SDK: %v", err)
	}
	if !strings.Contains(string(appSrc), "Age") || !strings.Contains(string(appSrc), "Id int") || !strings.Contains(string(appSrc), "TagIds []int") || !strings.Contains(string(appSrc), "escapePathSegment(") || !strings.Contains(string(appSrc), `reqBodyMap["name"]`) || !strings.Contains(string(appSrc), "client.Call(") {
		t.Fatalf("OpenAPI SDK missing typed $ref/array/path-guard/body/httpclient wiring:\n%s", appSrc)
	}
	if _, err := parser.ParseFile(token.NewFileSet(), "app.go", appSrc, parser.AllErrors); err != nil {
		t.Fatalf("generated OpenAPI SDK app.go failed Go parser: %v\n%s", err, appSrc)
	}
	verifyGeneratedProjectCompiles(t, oaSDKDir)

	// OpenAPI JSON scaffolding: verify backtick code-injection neutralization, duplicate opID resolution, httpclient wiring, and valid Go AST.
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
	out.Reset()
	errBuf.Reset()
	code := run(t.Context(), []string{"uai", "init", "petstore", "--dir", oaDir, "--from-openapi", specFile}, &out, &errBuf)
	if code != uai.ExitOK {
		t.Fatalf("init --from-openapi failed: code=%d err=%s", code, errBuf.String())
	}
	mainSrc, err := os.ReadFile(filepath.Join(oaDir, "main.go"))
	if err != nil || !strings.Contains(string(mainSrc), `"v1.pets.list"`) || !strings.Contains(string(mainSrc), `"v1.pets.get"`) || !strings.Contains(string(mainSrc), `"pets.delete"`) {
		t.Fatalf("unexpected OpenAPI-generated main.go: err=%v src=%s", err, mainSrc)
	}
	if _, err := parser.ParseFile(token.NewFileSet(), "main.go", mainSrc, parser.AllErrors); err != nil {
		t.Fatalf("generated OpenAPI main.go failed Go parser validation: %v\n%s", err, mainSrc)
	}
	verifyGeneratedProjectCompiles(t, oaDir)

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

	// Invalid inputs (including malicious --module code injection) fail with usage_error exit 2.
	for _, bad := range [][]string{
		{"uai", "init"},
		{"uai", "init", "BAD_NAME"},
		{"uai", "init", "good-name", "--template", "unknown"},
		{"uai", "init", "good-name", "--module", "evil\"\nimport \"os/exec\""},
		{"uai", "init", "good-name", "--module", "github.com/a/../b"},
		{"uai", "init", "good-name", "--from-openapi", "/nonexistent/spec.json"},
	} {
		out.Reset()
		errBuf.Reset()
		if code := run(t.Context(), bad, &out, &errBuf); code != uai.ExitUsage {
			t.Fatalf("expected exit 2 for %v, got %d (%s)", bad, code, errBuf.String())
		}
	}
}

func verifyGeneratedProjectCompiles(t *testing.T, projDir string) {
	t.Helper()
	resolvedProj, err := filepath.EvalSymlinks(projDir)
	if err != nil {
		t.Fatal(err)
	}
	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	if resolvedRoot, sErr := filepath.EvalSymlinks(repoRoot); sErr == nil {
		repoRoot = resolvedRoot
	}
	workPath := filepath.Join(resolvedProj, "go.work")
	workContent := "go 1.27\n\nuse (\n\t.\n\t" + filepath.ToSlash(repoRoot) + "\n\t" + filepath.ToSlash(filepath.Join(repoRoot, "surfaces")) + "\n)\n\nreplace (\n\tgithub.com/fmind/uai v0.2.0 => " + filepath.ToSlash(repoRoot) + "\n\tgithub.com/fmind/uai/surfaces v0.2.0 => " + filepath.ToSlash(filepath.Join(repoRoot, "surfaces")) + "\n)\n"
	if err := os.WriteFile(workPath, []byte(workContent), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "go", "test", "-count=1", "./...")
	cmd.Dir = resolvedProj
	cmd.Env = append(os.Environ(), "GOWORK="+workPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("generated project in %s failed go test ./...: %v\n%s", resolvedProj, err, out)
	}
}
