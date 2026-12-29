package main

import (
	"encoding/json/v2"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"

	"github.com/fmind/uai"
)

const maxOpenAPISpecBytes = 4 << 20

type openAPIDoc struct {
	Servers []struct {
		URL string `json:"url"`
	} `json:"servers"`
	Paths map[string]map[string]openAPIOpDoc `json:"paths"`
}

type openAPIOpDoc struct {
	OperationID string            `json:"operationId"`
	Summary     string            `json:"summary"`
	Parameters  []openAPIParamDoc `json:"parameters"`
}

type openAPIParamDoc struct {
	Name        string `json:"name"`
	In          string `json:"in"`
	Description string `json:"description"`
	Required    bool   `json:"required"`
}

type openAPIOp struct {
	ID      string
	Method  string
	Path    string
	Summary string
	Params  []openAPIParamDoc
}

func parseOpenAPIFile(specPath string) (string, []openAPIOp, error) {
	info, err := os.Stat(specPath)
	if err != nil || !info.Mode().IsRegular() {
		return "", nil, uai.UsageError("cannot read --from-openapi file")
	}
	if info.Size() > maxOpenAPISpecBytes {
		return "", nil, uai.UsageError("OpenAPI spec exceeds 4 MiB limit")
	}
	raw, err := os.ReadFile(specPath) //nolint:gosec // explicit CLI --from-openapi file path
	if err != nil {
		return "", nil, uai.IOError("read OpenAPI spec", err)
	}
	var doc openAPIDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", nil, uai.UsageError("invalid OpenAPI JSON document")
	}
	baseURL := "https://api.example.com"
	if len(doc.Servers) > 0 && strings.TrimSpace(doc.Servers[0].URL) != "" {
		baseURL = strings.TrimRight(strings.TrimSpace(doc.Servers[0].URL), "/")
	}

	pathKeys := make([]string, 0, len(doc.Paths))
	for p := range doc.Paths {
		pathKeys = append(pathKeys, p)
	}
	slices.Sort(pathKeys)

	var ops []openAPIOp
	for _, p := range pathKeys {
		methods := doc.Paths[p]
		methodKeys := make([]string, 0, len(methods))
		for m := range methods {
			methodKeys = append(methodKeys, m)
		}
		slices.Sort(methodKeys)
		for _, m := range methodKeys {
			upper := strings.ToUpper(m)
			if !slices.Contains([]string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}, upper) {
				continue
			}
			opDoc := methods[m]
			opID := sanitizeOpID(opDoc.OperationID, upper, p)
			summary := strings.TrimSpace(opDoc.Summary)
			if summary == "" {
				summary = upper + " " + p
			}
			if len(summary) > 110 {
				summary = summary[:110]
			}
			ops = append(ops, openAPIOp{
				ID:      opID,
				Method:  upper,
				Path:    p,
				Summary: summary,
				Params:  opDoc.Parameters,
			})
		}
	}
	if len(ops) == 0 {
		return "", nil, uai.UsageError("OpenAPI spec contains no HTTP operations")
	}
	return baseURL, ops, nil
}

func sanitizeOpID(rawID, method, httpPath string) string {
	candidate := strings.ToLower(strings.TrimSpace(rawID))
	if candidate == "" {
		segs := []string{}
		for s := range strings.SplitSeq(strings.Trim(httpPath, "/"), "/") {
			if s == "" || strings.HasPrefix(s, "{") {
				continue
			}
			segs = append(segs, strings.ToLower(s))
		}
		if len(segs) == 0 {
			segs = []string{"root"}
		}
		candidate = strings.Join(segs, ".") + "." + strings.ToLower(method)
	}
	candidate = strings.NewReplacer("_", ".", "/", ".", " ", ".").Replace(candidate)
	first, _, _ := strings.Cut(candidate, ".")
	if uai.IsReservedRootCommand(first) {
		candidate = "ops." + candidate
	}
	return candidate
}

func renderOpenAPIMain(name, baseURL string, ops []openAPIOp) string {
	var b strings.Builder
	fmt.Fprintf(&b, `package main

import (
	"context"
	"embed"
	"net/http"
	"os"

	"github.com/fmind/uai"
	"github.com/fmind/uai/surfaces"
)

//go:embed skills
var skillFS embed.FS

//go:embed prompts
var promptsFS embed.FS

type genericOut struct {
	Operation string         `+"`json:\"operation\"`"+`
	Params    map[string]any `+"`json:\"params,omitempty\"`"+`
}

func buildApp() *uai.App {
	app := uai.NewApp(%q, "0.1.0", "OpenAPI-scaffolded UAI adapter for %s")
	app.SkillFS = skillFS
	app.PromptsFS = promptsFS
	app.Origins = []uai.Origin{{Name: "upstream", BaseURL: %q}}

`, name, name, baseURL)

	for i, op := range ops {
		inName := fmt.Sprintf("op%dIn", i+1)
		fmt.Fprintf(&b, "\ttype %s struct {\n", inName)
		for _, p := range op.Params {
			if p.In != "path" && p.In != "query" {
				continue
			}
			fieldName := toExportedGoName(p.Name)
			jsonTag := p.Name
			if !p.Required {
				jsonTag += ",omitzero"
			}
			desc := strings.ReplaceAll(strings.TrimSpace(p.Description), `"`, `'`)
			if desc == "" {
				desc = p.Name
			}
			fmt.Fprintf(&b, "\t\t%s string `json:%q jsonschema:%q`\n", fieldName, jsonTag, desc)
		}
		b.WriteString("\t}\n")
		if op.Method == http.MethodGet {
			fmt.Fprintf(&b, "\t_ = uai.HandleRead(app, uai.OpSpec[%s, genericOut]{\n", inName)
		} else {
			destructive := op.Method == http.MethodDelete
			idempotent := op.Method == http.MethodPut || op.Method == http.MethodDelete
			fmt.Fprintf(&b, "\t_ = uai.HandleWrite(app, %t, %t, uai.OpSpec[%s, genericOut]{\n", destructive, idempotent, inName)
		}
		fmt.Fprintf(&b, "\t\tID:         %q,\n\t\tSummary:    %q,\n\t\tHTTPMethod: %q,\n\t\tHTTPPath:   %q,\n", op.ID, op.Summary, op.Method, op.Path)
		fmt.Fprintf(&b, "\t}, func(_ context.Context, _ %s) (genericOut, error) {\n\t\treturn genericOut{Operation: %q}, nil\n\t})\n\n", inName, op.ID)
	}

	b.WriteString("\treturn app\n}\n\nfunc main() {\n\tos.Exit(surfaces.Main(buildApp()))\n}\n")
	return b.String()
}

func toExportedGoName(s string) string {
	parts := strings.FieldsFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9')
	})
	var b strings.Builder
	for _, p := range parts {
		if p == "" {
			continue
		}
		b.WriteString(strings.ToUpper(p[:1]))
		if len(p) > 1 {
			b.WriteString(p[1:])
		}
	}
	if b.Len() == 0 {
		return "Param"
	}
	return b.String()
}
