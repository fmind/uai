package main

import (
	"encoding/json/v2"
	"fmt"
	"go/format"
	"go/token"
	"net/http"
	"os"
	"slices"
	"strconv"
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
	seenIDs := make(map[string]int)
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
			opID := deduplicateOpID(sanitizeOpID(opDoc.OperationID, upper, p), seenIDs)
			summary := sanitizeSingleLine(opDoc.Summary, 110)
			if summary == "" {
				summary = sanitizeSingleLine(upper+" "+p, 110)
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

func deduplicateOpID(base string, seen map[string]int) string {
	n := seen[base]
	seen[base] = n + 1
	if n == 0 {
		return base
	}
	return base + strconv.Itoa(n+1)
}

func sanitizeOpID(rawID, method, httpPath string) string {
	candidate := strings.ToLower(strings.TrimSpace(rawID))
	if candidate == "" {
		segs := []string{}
		hasParam := false
		for s := range strings.SplitSeq(strings.Trim(httpPath, "/"), "/") {
			if s == "" {
				continue
			}
			if strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") {
				hasParam = true
				continue
			}
			segs = append(segs, strings.ToLower(s))
		}
		if len(segs) == 0 {
			segs = []string{"root"}
		}
		verb := strings.ToLower(method)
		if verb == "get" && hasParam {
			verb = "get_by_id"
		}
		candidate = strings.Join(segs, ".") + "." + verb
	}
	candidate = strings.NewReplacer("_", ".", "/", ".", " ", ".").Replace(candidate)
	first, _, _ := strings.Cut(candidate, ".")
	if uai.IsReservedRootCommand(first) {
		candidate = "ops." + candidate
	}
	return candidate
}

func renderOpenAPIMain(name, baseURL string, ops []openAPIOp) (string, error) {
	var b strings.Builder
	fmt.Fprintf(&b, `package main

import (
	"context"
	"embed"
	"encoding/json/jsontext"
	"net/http"
	"os"

	"github.com/fmind/uai"
	"github.com/fmind/uai/surfaces"
)

//go:embed skills
var skillFS embed.FS

//go:embed prompts
var promptFS embed.FS

type genericOut struct {
	Operation string         `+"`json:\"operation\"`"+`
	Params    jsontext.Value `+"`json:\"params,omitempty\"`"+`
}

func buildApp() *uai.App {
	app := uai.NewApp(%q, "0.1.0", %q)
	app.SkillFS = skillFS
	app.PromptFS = promptFS
	app.Origins = []uai.Origin{{Name: "upstream", BaseURL: %q}}

`, name, "OpenAPI-scaffolded UAI adapter for "+name, baseURL)

	for i, op := range ops {
		inName := fmt.Sprintf("op%dIn", i+1)
		fmt.Fprintf(&b, "\ttype %s struct {\n", inName)
		seenFields := make(map[string]int)
		for _, p := range op.Params {
			if p.In != "path" && p.In != "query" {
				continue
			}
			cleanName := sanitizeTagValue(p.Name)
			if cleanName == "" {
				continue
			}
			fieldName := deduplicateFieldName(toExportedGoName(cleanName), seenFields)
			jsonTag := cleanName
			if !p.Required {
				jsonTag += ",omitzero"
			}
			desc := sanitizeTagValue(p.Description)
			if desc == "" {
				desc = cleanName
			}
			// Emit the struct tag as an escaped Go double-quoted literal so
			// untrusted OpenAPI text can never break out of a raw backtick tag.
			tagLiteral := fmt.Sprintf("json:%q jsonschema:%q", jsonTag, desc)
			fmt.Fprintf(&b, "\t\t%s string %q\n", fieldName, tagLiteral)
		}
		b.WriteString("\t}\n")
		if op.Method == http.MethodGet {
			fmt.Fprintf(&b, "\tuai.MustHandleRead(app, uai.OpSpec[%s, genericOut]{\n", inName)
			fmt.Fprintf(&b, "\t\tID:         %q,\n\t\tSummary:    %q,\n\t\tHTTPMethod: %q,\n\t\tHTTPPath:   %q,\n", op.ID, op.Summary, op.Method, op.Path)
		} else {
			annExpr := "uai.Mutating()"
			switch op.Method {
			case http.MethodDelete:
				annExpr += ".AsDestructive().AsIdempotent()"
			case http.MethodPut:
				annExpr += ".AsIdempotent()"
			}
			fmt.Fprintf(&b, "\tuai.MustHandleWrite(app, uai.OpSpec[%s, genericOut]{\n", inName)
			fmt.Fprintf(&b, "\t\tID:          %q,\n\t\tSummary:     %q,\n\t\tHTTPMethod:  %q,\n\t\tHTTPPath:    %q,\n\t\tAnnotations: %s,\n", op.ID, op.Summary, op.Method, op.Path, annExpr)
		}
		fmt.Fprintf(&b, "\t}, func(_ context.Context, _ %s) (genericOut, error) {\n\t\treturn genericOut{Operation: %q}, nil\n\t})\n\n", inName, op.ID)
	}

	b.WriteString("\treturn app\n}\n\nfunc main() {\n\tos.Exit(surfaces.Main(buildApp()))\n}\n")
	formatted, err := format.Source([]byte(b.String()))
	if err != nil {
		return "", uai.RuntimeError("format generated OpenAPI Go source", err)
	}
	return string(formatted), nil
}

func deduplicateFieldName(base string, seen map[string]int) string {
	n := seen[base]
	seen[base] = n + 1
	if n == 0 {
		return base
	}
	return base + strconv.Itoa(n+1)
}

func sanitizeSingleLine(s string, maxRunes int) string {
	clean := sanitizeTagValue(s)
	runes := []rune(clean)
	if len(runes) > maxRunes {
		return strings.TrimSpace(string(runes[:maxRunes]))
	}
	return clean
}

func sanitizeTagValue(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range strings.TrimSpace(s) {
		if r < 0x20 || r == 0x7F || r == '`' || uai.IsUnsafeUnicodeRune(r) {
			b.WriteByte(' ')
			continue
		}
		if r == '"' {
			b.WriteByte('\'')
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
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
	name := b.String()
	if name == "" || (name[0] >= '0' && name[0] <= '9') {
		name = "Param" + name
	}
	if token.Lookup(name).IsKeyword() {
		name += "Field"
	}
	return name
}
