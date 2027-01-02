package main

import (
	"bytes"
	"encoding/json/v2"
	"fmt"
	"go/format"
	"go/token"
	"math"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/fmind/uai"
	"github.com/fmind/uai/internal/safeyaml"
)

const maxOpenAPISpecBytes = 4 << 20

type openAPIDoc struct {
	Servers []struct {
		URL string `json:"url" yaml:"url"`
	} `json:"servers" yaml:"servers"`
	Paths      map[string]openAPIPathItem `json:"paths" yaml:"paths"`
	Components openAPIComponents          `json:"components" yaml:"components"`
}

type openAPIComponents struct {
	Schemas       map[string]openAPISchema      `json:"schemas" yaml:"schemas"`
	Parameters    map[string]openAPIParamDoc    `json:"parameters" yaml:"parameters"`
	RequestBodies map[string]openAPIRequestBody `json:"requestBodies" yaml:"requestBodies"`
}

type openAPIPathItem struct {
	Parameters []openAPIParamDoc `json:"parameters" yaml:"parameters"`
	Get        *openAPIOpDoc     `json:"get" yaml:"get"`
	Post       *openAPIOpDoc     `json:"post" yaml:"post"`
	Put        *openAPIOpDoc     `json:"put" yaml:"put"`
	Patch      *openAPIOpDoc     `json:"patch" yaml:"patch"`
	Delete     *openAPIOpDoc     `json:"delete" yaml:"delete"`
}

type openAPIOpDoc struct {
	OperationID string              `json:"operationId" yaml:"operationId"`
	Summary     string              `json:"summary" yaml:"summary"`
	Tags        []string            `json:"tags" yaml:"tags"`
	Parameters  []openAPIParamDoc   `json:"parameters" yaml:"parameters"`
	RequestBody *openAPIRequestBody `json:"requestBody" yaml:"requestBody"`
}

type openAPIParamDoc struct {
	Ref         string        `json:"$ref" yaml:"$ref"`
	Name        string        `json:"name" yaml:"name"`
	In          string        `json:"in" yaml:"in"`
	Description string        `json:"description" yaml:"description"`
	Required    bool          `json:"required" yaml:"required"`
	Schema      openAPISchema `json:"schema" yaml:"schema"`
}

type openAPIRequestBody struct {
	Ref      string                      `json:"$ref" yaml:"$ref"`
	Required bool                        `json:"required" yaml:"required"`
	Content  map[string]openAPIMediaType `json:"content" yaml:"content"`
}

type openAPIMediaType struct {
	Schema openAPISchema `json:"schema" yaml:"schema"`
}

type openAPISchema struct {
	Ref         string                   `json:"$ref" yaml:"$ref"`
	Type        any                      `json:"type" yaml:"type"`
	Description string                   `json:"description" yaml:"description"`
	Format      string                   `json:"format" yaml:"format"`
	Pattern     string                   `json:"pattern" yaml:"pattern"`
	Enum        []any                    `json:"enum" yaml:"enum"`
	Minimum     *float64                 `json:"minimum" yaml:"minimum"`
	Maximum     *float64                 `json:"maximum" yaml:"maximum"`
	MinLength   *int                     `json:"minLength" yaml:"minLength"`
	MaxLength   *int                     `json:"maxLength" yaml:"maxLength"`
	Properties  map[string]openAPISchema `json:"properties" yaml:"properties"`
	Required    []string                 `json:"required" yaml:"required"`
	Items       *openAPISchema           `json:"items" yaml:"items"`
}

type openAPIField struct {
	JSONName    string
	GoName      string
	GoType      string
	Location    string // "path", "query", or "body"
	Description string
	UAITag      string
	Required    bool
}

type openAPIOp struct {
	ID         string
	Group      string
	MethodName string
	Method     string
	Path       string
	Summary    string
	Tags       []string
	Fields     []openAPIField
}

func parseOpenAPIFile(specPath string, rawTags, rawInclude []string) (string, []openAPIOp, error) {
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
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		if err := json.Unmarshal(trimmed, &doc); err != nil {
			return "", nil, uai.UsageError("invalid OpenAPI JSON document")
		}
	} else {
		if err := safeyaml.UnmarshalBounded(raw, &doc, safeyaml.Limits{
			MaxBytes:           maxOpenAPISpecBytes,
			MaxDepth:           32,
			MaxNodes:           65536,
			AllowUnknownFields: true,
		}); err != nil {
			return "", nil, uai.UsageError("invalid OpenAPI YAML document")
		}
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

	tagFilter := normalizeCSVFilter(rawTags)
	includeFilter := normalizeCSVFilter(rawInclude)

	var ops []openAPIOp
	seenIDs := make(map[string]int)
	for _, p := range pathKeys {
		if hasControlRune(p) {
			return "", nil, uai.UsageError("OpenAPI path contains disallowed control characters")
		}
		item := doc.Paths[p]
		methodOps := []struct {
			method string
			opDoc  *openAPIOpDoc
		}{
			{http.MethodGet, item.Get},
			{http.MethodPost, item.Post},
			{http.MethodPut, item.Put},
			{http.MethodPatch, item.Patch},
			{http.MethodDelete, item.Delete},
		}
		for _, entry := range methodOps {
			if entry.opDoc == nil {
				continue
			}
			opID := deduplicateOpID(sanitizeOpID(entry.opDoc.OperationID, entry.method, p), seenIDs)
			if !matchesOpenAPIFilters(opID, p, entry.opDoc.Tags, tagFilter, includeFilter) {
				continue
			}
			summary := sanitizeSingleLine(entry.opDoc.Summary, 110)
			if summary == "" {
				summary = sanitizeSingleLine(entry.method+" "+p, 110)
			}
			fields := collectOpenAPIFields(&doc, item.Parameters, entry.opDoc.Parameters, entry.opDoc.RequestBody)
			ops = append(ops, openAPIOp{
				ID:      opID,
				Group:   deriveOpenAPIGroup(entry.opDoc.Tags, opID),
				Method:  entry.method,
				Path:    p,
				Summary: summary,
				Tags:    slices.Clone(entry.opDoc.Tags),
				Fields:  fields,
			})
		}
	}
	if len(ops) == 0 {
		if len(tagFilter) > 0 || len(includeFilter) > 0 {
			return "", nil, uai.UsageError("no OpenAPI operations matched --tag / --include filters")
		}
		return "", nil, uai.UsageError("OpenAPI spec contains no HTTP operations")
	}
	resolveOpenAPIPrefixCollisions(ops)
	assignOpenAPIMethodNames(ops)
	return baseURL, ops, nil
}

func normalizeCSVFilter(raw []string) []string {
	var out []string
	for _, item := range raw {
		for part := range strings.SplitSeq(item, ",") {
			if clean := strings.ToLower(strings.TrimSpace(part)); clean != "" {
				out = append(out, clean)
			}
		}
	}
	return out
}

func matchesOpenAPIFilters(opID, httpPath string, opTags, tagFilter, includeFilter []string) bool {
	if len(tagFilter) > 0 {
		matchedTag := false
		for _, t := range opTags {
			if slices.Contains(tagFilter, strings.ToLower(strings.TrimSpace(t))) {
				matchedTag = true
				break
			}
		}
		if !matchedTag {
			return false
		}
	}
	if len(includeFilter) > 0 {
		lowerID := strings.ToLower(opID)
		lowerPath := strings.ToLower(httpPath)
		matchedInc := false
		for _, inc := range includeFilter {
			if lowerID == inc || strings.HasPrefix(lowerID, inc+".") || lowerPath == inc || strings.HasPrefix(lowerPath, inc+"/") || (strings.HasPrefix(inc, "/") && strings.HasPrefix(lowerPath, inc)) {
				matchedInc = true
				break
			}
		}
		if !matchedInc {
			return false
		}
	}
	return true
}

func deriveOpenAPIGroup(tags []string, opID string) string {
	for _, t := range tags {
		if slug := sanitizeGroupSlug(t); slug != "" {
			return slug
		}
	}
	parts := strings.Split(opID, ".")
	for i, part := range parts {
		if i == 0 && len(parts) > 1 && isVersionSegment(part) {
			continue
		}
		if slug := sanitizeGroupSlug(part); slug != "" {
			return slug
		}
	}
	return "ops"
}

func isVersionSegment(seg string) bool {
	if len(seg) < 2 || seg[0] != 'v' {
		return false
	}
	for _, r := range seg[1:] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func sanitizeGroupSlug(raw string) string {
	var b strings.Builder
	prevSep := false
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			prevSep = false
		case r == '-' || r == '_' || r == ' ' || r == '/':
			if b.Len() > 0 && !prevSep {
				b.WriteByte('-')
				prevSep = true
			}
		}
	}
	return strings.Trim(b.String(), "-")
}

func assignOpenAPIMethodNames(ops []openAPIOp) {
	seen := map[string]int{
		"BaseURL":   1,
		"HTTP":      1,
		"Origin":    1,
		"Call":      1,
		"NewClient": 1,
	}
	for i := range ops {
		base := toExportedGoName(ops[i].ID)
		if _, reserved := seen[base]; reserved {
			base = "Do" + base
		}
		ops[i].MethodName = deduplicateFieldName(base, seen)
	}
}

func resolveOpenAPIPrefixCollisions(ops []openAPIOp) {
	hasCollision := func(idx int, parts []string) bool {
		for j, other := range ops {
			if j == idx {
				continue
			}
			oparts := strings.Split(other.ID, ".")
			if len(parts) == len(oparts) {
				if slices.Equal(parts, oparts) {
					return true
				}
				continue
			}
			short, long := parts, oparts
			if len(short) > len(long) {
				short, long = oparts, parts
			}
			if slices.Equal(short, long[:len(short)]) {
				return true
			}
		}
		return false
	}
	// Process operations in ascending order of CLI segment count so any shorter
	// prefix ID is disambiguated before longer descendants, guaranteeing
	// termination in <= len(ops)+1 steps.
	order := make([]int, len(ops))
	for i := range ops {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int {
		return strings.Count(ops[a].ID, ".") - strings.Count(ops[b].ID, ".")
	})
	for _, i := range order {
		parts := strings.Split(ops[i].ID, ".")
		if !hasCollision(i, parts) {
			continue
		}
		base := ops[i].ID
		for n := 2; ; n++ {
			cand := base + "-" + strconv.Itoa(n)
			if !hasCollision(i, strings.Split(cand, ".")) {
				ops[i].ID = cand
				break
			}
		}
	}
}

func collectOpenAPIFields(doc *openAPIDoc, pathParams, opParams []openAPIParamDoc, body *openAPIRequestBody) []openAPIField {
	byParamKey := make(map[string]openAPIParamDoc)
	var paramOrder []string
	addParam := func(raw openAPIParamDoc) {
		p := resolveParamRef(doc, raw, 0)
		if p.In != "path" && p.In != "query" {
			return
		}
		clean := sanitizeJSONFieldName(p.Name)
		if clean == "" {
			return
		}
		key := p.In + ":" + clean
		if _, exists := byParamKey[key]; !exists {
			paramOrder = append(paramOrder, key)
		}
		p.Name = clean
		byParamKey[key] = p
	}
	for _, p := range pathParams {
		addParam(p)
	}
	for _, p := range opParams {
		addParam(p)
	}

	var fields []openAPIField
	seenGo := make(map[string]int)
	seenJSON := make(map[string]struct{})
	// Process path parameters before query parameters so a query parameter with
	// the same name never drops a required path substitution.
	orderedKeys := make([]string, 0, len(paramOrder))
	for _, key := range paramOrder {
		if strings.HasPrefix(key, "path:") {
			orderedKeys = append(orderedKeys, key)
		}
	}
	for _, key := range paramOrder {
		if !strings.HasPrefix(key, "path:") {
			orderedKeys = append(orderedKeys, key)
		}
	}
	for _, key := range orderedKeys {
		p := byParamKey[key]
		if _, dup := seenJSON[p.Name]; dup {
			continue
		}
		seenJSON[p.Name] = struct{}{}
		s := resolveSchemaRef(doc, p.Schema, 0)
		desc := sanitizeTagValue(p.Description)
		if desc == "" {
			desc = sanitizeTagValue(s.Description)
		}
		if desc == "" {
			desc = p.Name
		}
		fields = append(fields, openAPIField{
			JSONName:    p.Name,
			GoName:      deduplicateFieldName(toExportedGoName(p.Name), seenGo),
			GoType:      openAPISchemaToGoType(doc, s),
			Location:    p.In,
			Description: desc,
			UAITag:      buildUAITagFromSchema(s),
			Required:    p.Required || p.In == "path",
		})
	}

	if body != nil {
		rb := resolveRequestBodyRef(doc, *body, 0)
		if mt, ok := rb.Content["application/json"]; ok {
			bs := resolveSchemaRef(doc, mt.Schema, 0)
			propNames := make([]string, 0, len(bs.Properties))
			for name := range bs.Properties {
				propNames = append(propNames, name)
			}
			slices.Sort(propNames)
			for _, propName := range propNames {
				clean := sanitizeJSONFieldName(propName)
				if clean == "" {
					continue
				}
				if _, dup := seenJSON[clean]; dup {
					continue
				}
				seenJSON[clean] = struct{}{}
				ps := resolveSchemaRef(doc, bs.Properties[propName], 0)
				desc := sanitizeTagValue(ps.Description)
				if desc == "" {
					desc = clean
				}
				fields = append(fields, openAPIField{
					JSONName:    clean,
					GoName:      deduplicateFieldName(toExportedGoName(clean), seenGo),
					GoType:      openAPISchemaToGoType(doc, ps),
					Location:    "body",
					Description: desc,
					UAITag:      buildUAITagFromSchema(ps),
					Required:    slices.Contains(bs.Required, propName),
				})
			}
		}
	}
	return fields
}

func buildUAITagFromSchema(s openAPISchema) string {
	typ := extractSchemaType(s.Type)
	var parts []string
	switch typ {
	case "string":
		if s.MinLength != nil && *s.MinLength > 0 {
			parts = append(parts, "minlen="+strconv.Itoa(*s.MinLength))
		}
		if s.MaxLength != nil && *s.MaxLength > 0 {
			parts = append(parts, "maxlen="+strconv.Itoa(*s.MaxLength))
		}
		switch strings.TrimSpace(s.Format) {
		case "date-time", "date", "uuid", "uri", "email":
			parts = append(parts, "format="+strings.TrimSpace(s.Format))
		}
		if pat := sanitizeTagValue(s.Pattern); pat != "" && !strings.ContainsAny(pat, ";\"`") {
			if _, err := regexp.Compile(pat); err == nil {
				parts = append(parts, "pattern="+pat)
			}
		}
	case "integer", "number":
		if s.Minimum != nil && !math.IsNaN(*s.Minimum) && !math.IsInf(*s.Minimum, 0) {
			parts = append(parts, "min="+strconv.FormatFloat(*s.Minimum, 'f', -1, 64))
		}
		if s.Maximum != nil && !math.IsNaN(*s.Maximum) && !math.IsInf(*s.Maximum, 0) {
			parts = append(parts, "max="+strconv.FormatFloat(*s.Maximum, 'f', -1, 64))
		}
	}
	if len(s.Enum) > 0 && typ != "array" {
		var vals []string
		valid := true
		for _, elem := range s.Enum {
			sv, ok := formatScalarEnumValue(elem)
			if !ok || sv == "" || strings.ContainsAny(sv, "|;\"`") {
				valid = false
				break
			}
			vals = append(vals, sv)
		}
		if valid && len(vals) > 0 {
			parts = append(parts, "enum="+strings.Join(vals, "|"))
		}
	}
	return strings.Join(parts, ";")
}

func formatScalarEnumValue(elem any) (string, bool) {
	switch v := elem.(type) {
	case string:
		return sanitizeTagValue(v), true
	case int:
		return strconv.Itoa(v), true
	case int64:
		return strconv.FormatInt(v, 10), true
	case uint64:
		return strconv.FormatUint(v, 10), true
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return "", false
		}
		return strconv.FormatFloat(v, 'f', -1, 64), true
	case bool:
		return strconv.FormatBool(v), true
	default:
		return "", false
	}
}

func resolveParamRef(doc *openAPIDoc, p openAPIParamDoc, depth int) openAPIParamDoc {
	if p.Ref == "" || depth > 8 {
		return p
	}
	if name, ok := strings.CutPrefix(p.Ref, "#/components/parameters/"); ok {
		if target, found := doc.Components.Parameters[name]; found {
			return resolveParamRef(doc, target, depth+1)
		}
	}
	return p
}

func resolveRequestBodyRef(doc *openAPIDoc, rb openAPIRequestBody, depth int) openAPIRequestBody {
	if rb.Ref == "" || depth > 8 {
		return rb
	}
	if name, ok := strings.CutPrefix(rb.Ref, "#/components/requestBodies/"); ok {
		if target, found := doc.Components.RequestBodies[name]; found {
			return resolveRequestBodyRef(doc, target, depth+1)
		}
	}
	return rb
}

func resolveSchemaRef(doc *openAPIDoc, s openAPISchema, depth int) openAPISchema {
	if s.Ref == "" || depth > 8 {
		return s
	}
	if name, ok := strings.CutPrefix(s.Ref, "#/components/schemas/"); ok {
		if target, found := doc.Components.Schemas[name]; found {
			return resolveSchemaRef(doc, target, depth+1)
		}
	}
	return s
}

func openAPISchemaToGoType(doc *openAPIDoc, s openAPISchema) string {
	typ := extractSchemaType(s.Type)
	switch typ {
	case "integer":
		return "int"
	case "number":
		return "float64"
	case "boolean":
		return "bool"
	case "array":
		if s.Items != nil {
			itemSchema := resolveSchemaRef(doc, *s.Items, 0)
			switch extractSchemaType(itemSchema.Type) {
			case "integer":
				return "[]int"
			case "number":
				return "[]float64"
			case "boolean":
				return "[]bool"
			}
		}
		return "[]string"
	default:
		return "string"
	}
}

func extractSchemaType(raw any) string {
	switch x := raw.(type) {
	case string:
		return strings.ToLower(strings.TrimSpace(x))
	case []any:
		for _, elem := range x {
			if s, ok := elem.(string); ok && !strings.EqualFold(s, "null") {
				return strings.ToLower(strings.TrimSpace(s))
			}
		}
	}
	return "string"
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
	candidate := strings.ToLower(sanitizeTagValue(rawID))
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
			segs = append(segs, strings.ToLower(sanitizeTagValue(s)))
		}
		if len(segs) == 0 {
			segs = []string{"root"}
		}
		verb := strings.ToLower(method)
		if verb == "get" && !hasParam {
			verb = "list"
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

func renderOpenAPIMinimal(name, baseURL string, ops []openAPIOp) (mainSrc, testSrc string, err error) {
	var b strings.Builder
	fmt.Fprintf(&b, `package main

import (
	"context"
	"embed"
	"encoding/json/jsontext"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/fmind/uai"
	"github.com/fmind/uai/httpclient"
	"github.com/fmind/uai/surfaces"
)

//go:embed skills
var skillFS embed.FS

//go:embed prompts
var promptFS embed.FS

// ResponseOut wraps the raw JSON payload returned by an OpenAPI upstream call.
type ResponseOut struct {
	Operation string         `+"`json:\"operation\"`"+`
	Data      jsontext.Value `+"`json:\"data,omitempty\"`"+`
}

func buildApp(baseURL string, allowLoopback bool) (*uai.App, error) {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		base = %q
	}
	origin := uai.Origin{Name: "upstream", BaseURL: base}
	hc, err := httpclient.NewForOrigin(origin, func(cfg *httpclient.Config) {
		cfg.AllowLoopback = allowLoopback
		cfg.AllowInsecureHTTP = allowLoopback
	})
	if err != nil {
		return nil, err
	}

	app := uai.NewApp(%q, "0.1.0", %q)
	app.SkillFS = skillFS
	app.PromptFS = promptFS
	app.Origins = []uai.Origin{origin}

`, baseURL, name, "OpenAPI-wired UAI adapter for "+name)

	writeOpenAPIOpRegistrations(&b, "app", "hc", "base", ops)

	b.WriteString(`	return app, nil
}

func escapePathSegment(raw string) (string, error) {
	if raw == "" || raw == "." || raw == ".." || strings.ContainsAny(raw, "/\\") {
		return "", uai.UsageError("invalid path parameter")
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return "", uai.UsageError("invalid path parameter")
		}
	}
	return url.PathEscape(raw), nil
}

func main() {
	app, err := buildApp("", false)
	if err != nil {
		_, _ = os.Stderr.WriteString(err.Error() + "\n")
		os.Exit(uai.ExitRuntime)
	}
	os.Exit(surfaces.Main(app))
}
`)
	formatted, err := format.Source([]byte(b.String()))
	if err != nil {
		return "", "", uai.RuntimeError("format generated OpenAPI Go source", err)
	}
	testSrc = renderOpenAPIMinimalTest(name, ops[0].ID, firstReadOnlyOpID(ops))
	return string(formatted), testSrc, nil
}

func renderOpenAPISDK(name, mod, baseURL string, ops []openAPIOp) map[string]string {
	pkg := sanitizeGoPackageName(name)
	files := make(map[string]string)

	files["client.go"] = fmt.Sprintf(`// Package %s provides a pure Go SDK for %s free of CLI or MCP dependencies.
package %s

import (
	"context"
	"embed"
	"encoding/json/jsontext"
	"net/url"
	"strings"

	"github.com/fmind/uai"
	"github.com/fmind/uai/httpclient"
)

// Version is the single source of truth for the adapter and manifest version.
const Version = "0.1.0"

// DefaultBaseURL is the upstream OpenAPI server URL.
const DefaultBaseURL = %q

//go:embed skills
var SkillFS embed.FS

//go:embed prompts
var PromptFS embed.FS

// Options configures a pure Go SDK Client.
type Options struct {
	BaseURL           string
	AllowLoopback     bool
	AllowInsecureHTTP bool
	Secrets           uai.SecretLookup
}

// ResponseOut holds the normalized JSON response returned by an upstream endpoint.
type ResponseOut struct {
	Operation string         `+"`json:\"operation\"`"+`
	Data      jsontext.Value `+"`json:\"data,omitempty\"`"+`
}

// Client executes SSRF-hardened upstream HTTP calls.
type Client struct {
	BaseURL string
	HTTP    *httpclient.Client
	Origin  uai.Origin
}

// NewClient creates a host-pinned SDK Client.
func NewClient(opts Options) (*Client, error) {
	base := strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")
	if base == "" {
		base = DefaultBaseURL
	}
	origin := uai.Origin{Name: "upstream", BaseURL: base}
	hc, err := httpclient.NewForOrigin(origin, func(cfg *httpclient.Config) {
		cfg.AllowLoopback = opts.AllowLoopback
		cfg.AllowInsecureHTTP = opts.AllowInsecureHTTP
		cfg.Secrets = opts.Secrets
		cfg.UserAgent = %q + "/" + Version
	})
	if err != nil {
		return nil, err
	}
	return &Client{BaseURL: base, HTTP: hc, Origin: origin}, nil
}

// Call executes one upstream JSON HTTP operation.
func (c *Client) Call(ctx context.Context, opID, method, rawURL string, body any) (ResponseOut, error) {
	var raw jsontext.Value
	if _, err := c.HTTP.DoJSON(ctx, method, rawURL, nil, body, &raw); err != nil {
		return ResponseOut{}, err
	}
	return ResponseOut{Operation: opID, Data: raw}, nil
}

func escapePathSegment(raw string) (string, error) {
	if raw == "" || raw == "." || raw == ".." || strings.ContainsAny(raw, "/\\") {
		return "", uai.UsageError("invalid path parameter")
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return "", uai.UsageError("invalid path parameter")
		}
	}
	return url.PathEscape(raw), nil
}
`, pkg, name, pkg, baseURL, name)

	groups := partitionOpenAPIOpsByGroup(ops)
	seenRegFuncs := make(map[string]int, len(groups))
	seenSDKFiles := make(map[string]int, len(groups))
	seenAppFiles := make(map[string]int, len(groups))
	regFuncNames := make([]string, 0, len(groups))

	for _, grp := range groups {
		regName := deduplicateFieldName("register"+toExportedGoName(grp.name)+"Ops", seenRegFuncs)
		regFuncNames = append(regFuncNames, regName)
		files[sdkGroupFilePath(grp.name, seenSDKFiles)] = renderOpenAPISDKGroupClient(pkg, grp.ops)
		files[appGroupFilePath(grp.name, seenAppFiles)] = renderOpenAPISDKGroupApp(mod, grp.name, regName, grp.ops)
	}

	var ab strings.Builder
	fmt.Fprintf(&ab, `// Package app wires the pure Go SDK onto a uai.App.
package app

import (
	"errors"

	sdk %q
	"github.com/fmind/uai"
)

// New constructs and validates the OpenAPI-wired uai.App.
func New(version string, opts sdk.Options) (*uai.App, error) {
	if version == "" {
		version = sdk.Version
	}
	client, err := sdk.NewClient(opts)
	if err != nil {
		return nil, err
	}
	a := uai.NewApp(%q, version, %q)
	a.SkillFS = sdk.SkillFS
	a.PromptFS = sdk.PromptFS
	a.Origins = []uai.Origin{client.Origin}

	if err := errors.Join(
`, mod, name, "OpenAPI-wired UAI adapter for "+name)
	for _, fn := range regFuncNames {
		fmt.Fprintf(&ab, "\t\t%s(a, client),\n", fn)
	}
	ab.WriteString(`	); err != nil {
		return nil, err
	}
	if err := a.Validate(); err != nil {
		return nil, err
	}
	return a, nil
}
`)
	files["internal/app/app.go"] = ab.String()

	files["cmd/"+name+"/main.go"] = fmt.Sprintf(`package main

import (
	"os"

	sdk %q
	%q
	"github.com/fmind/uai/surfaces"
)

var version = sdk.Version

func main() {
	a, err := app.New(version, sdk.Options{})
	if err != nil {
		_, _ = os.Stderr.WriteString(err.Error() + "\n")
		os.Exit(1)
	}
	os.Exit(surfaces.Main(a))
}
`, mod, mod+"/internal/app")

	httpSchemaOpID := firstReadOnlyOpID(ops)
	files["cmd/"+name+"/main_test.go"] = fmt.Sprintf(`package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	sdk %q
	%q
	"github.com/fmind/uai/surfaces/uaitest"
)

func TestOpenAPISDKAndSurfaces(t *testing.T) {
	t.Parallel()
	uaitest.VerifyPureSDKIsolation(t, "../..")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`+"`{\"ok\":true}`"+`))
	}))
	t.Cleanup(upstream.Close)

	a, err := app.New(sdk.Version, sdk.Options{BaseURL: upstream.URL, AllowLoopback: true, AllowInsecureHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	uaitest.VerifyCLI(t, a, uaitest.CLIOptions{SchemaOpID: %q})
	uaitest.VerifyAgentHTTP(t, a, uaitest.AgentHTTPOptions{
		PublicURL:   "https://%s.example.com",
		OpSchemaID:  %q,
		ExpectSkill: true,
	})
}
`, mod, mod+"/internal/app", ops[0].ID, name, httpSchemaOpID)

	return files
}

type openAPIOpGroup struct {
	name string
	ops  []openAPIOp
}

func partitionOpenAPIOpsByGroup(ops []openAPIOp) []openAPIOpGroup {
	byName := make(map[string][]openAPIOp)
	var names []string
	for _, op := range ops {
		g := op.Group
		if g == "" {
			g = "ops"
		}
		if _, exists := byName[g]; !exists {
			names = append(names, g)
		}
		byName[g] = append(byName[g], op)
	}
	slices.Sort(names)
	groups := make([]openAPIOpGroup, 0, len(names))
	for _, n := range names {
		groups = append(groups, openAPIOpGroup{name: n, ops: byName[n]})
	}
	return groups
}

func sdkGroupFilePath(group string, seen map[string]int) string {
	stem := sanitizeFileStem(group)
	unique := deduplicateFieldName(stem, seen)
	return unique + "_ops.go"
}

func appGroupFilePath(group string, seen map[string]int) string {
	stem := sanitizeFileStem(group)
	unique := deduplicateFieldName(stem, seen)
	return "internal/app/" + unique + "_ops.go"
}

func sanitizeFileStem(group string) string {
	clean := strings.Trim(strings.ReplaceAll(group, "-", "_"), "_")
	if clean == "" {
		return "group"
	}
	return clean
}

func renderOpenAPISDKGroupClient(pkg string, ops []openAPIOp) string {
	needsFmt, needsURL, needsStrings := false, false, false
	for _, op := range ops {
		for _, f := range op.Fields {
			switch f.Location {
			case "path":
				needsFmt = true
				needsStrings = true
			case "query":
				needsURL = true
				if f.GoType != "string" && f.GoType != "bool" {
					needsFmt = true
				}
			}
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "package %s\n\nimport (\n\t\"context\"\n", pkg)
	if needsFmt {
		b.WriteString("\t\"fmt\"\n")
	}
	if needsURL {
		b.WriteString("\t\"net/url\"\n")
	}
	if needsStrings {
		b.WriteString("\t\"strings\"\n")
	}
	b.WriteString("\n\t\"github.com/fmind/uai\"\n)\n\n")

	for _, op := range ops {
		inName := op.MethodName + "Input"
		safeID := sanitizeSingleLine(op.ID, 120)
		safePath := sanitizeSingleLine(op.Path, 160)
		fmt.Fprintf(&b, "// %s holds typed inputs for %s (%s %s).\n", inName, safeID, op.Method, safePath)
		writeExportedOpenAPIInputStruct(&b, inName, op.Fields)
		fmt.Fprintf(&b, "\n// %s invokes %s %s (%s).\n", op.MethodName, op.Method, safePath, safeID)
		fmt.Fprintf(&b, "func (c *Client) %s(ctx context.Context, in %s) (ResponseOut, error) {\n", op.MethodName, inName)
		b.WriteString("\tif err := uai.ValidateInput(in); err != nil {\n\t\treturn ResponseOut{}, err\n\t}\n")
		writeOpenAPISDKRequestCode(&b, op)
		fmt.Fprintf(&b, "\treturn c.Call(ctx, %q, %q, reqURL, reqBody)\n}\n\n", op.ID, op.Method)
	}
	return b.String()
}

func renderOpenAPISDKGroupApp(mod, groupName, regFuncName string, ops []openAPIOp) string {
	allPrefixed := groupName != ""
	for _, op := range ops {
		if op.ID != groupName && !strings.HasPrefix(op.ID, groupName+".") {
			allPrefixed = false
			break
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, `package app

import (
	"errors"
	"net/http"

	sdk %q
	"github.com/fmind/uai"
)

func %s(a *uai.App, client *sdk.Client) error {
`, mod, regFuncName)
	targetVar := "a"
	if allPrefixed {
		fmt.Fprintf(&b, "\tg := a.Group(%q, %q)\n", groupName, groupName+" operations")
		targetVar = "g"
	}
	b.WriteString("\treturn errors.Join(\n")
	for _, op := range ops {
		inType := "sdk." + op.MethodName + "Input"
		methodExpr := openAPIMethodExpr(op.Method)
		if op.Method == http.MethodGet {
			fmt.Fprintf(&b, "\t\tuai.HandleRead(%s, uai.OpSpec[%s, sdk.ResponseOut]{\n", targetVar, inType)
			fmt.Fprintf(&b, "\t\t\tID:         %q,\n\t\t\tSummary:    %q,\n\t\t\tHTTPMethod: %s,\n\t\t\tHTTPPath:   %q,\n\t\t}, client.%s),\n", op.ID, op.Summary, methodExpr, op.Path, op.MethodName)
			continue
		}
		annExpr := "uai.Mutating()"
		switch op.Method {
		case http.MethodDelete:
			annExpr += ".AsDestructive().AsIdempotent()"
		case http.MethodPut:
			annExpr += ".AsIdempotent()"
		}
		fmt.Fprintf(&b, "\t\tuai.HandleWrite(%s, uai.OpSpec[%s, sdk.ResponseOut]{\n", targetVar, inType)
		fmt.Fprintf(&b, "\t\t\tID:          %q,\n\t\t\tSummary:     %q,\n\t\t\tHTTPMethod:  %s,\n\t\t\tHTTPPath:    %q,\n\t\t\tAnnotations: %s,\n\t\t}, client.%s),\n", op.ID, op.Summary, methodExpr, op.Path, annExpr, op.MethodName)
	}
	b.WriteString("\t)\n}\n")
	return b.String()
}

func openAPIMethodExpr(method string) string {
	switch method {
	case http.MethodGet:
		return "http.MethodGet"
	case http.MethodPost:
		return "http.MethodPost"
	case http.MethodPut:
		return "http.MethodPut"
	case http.MethodPatch:
		return "http.MethodPatch"
	case http.MethodDelete:
		return "http.MethodDelete"
	default:
		return strconv.Quote(method)
	}
}

func formatStructTagLiteral(tag string) string {
	if !strings.ContainsAny(tag, "`\r\n") {
		return "`" + tag + "`"
	}
	return strconv.Quote(tag)
}

func writeExportedOpenAPIInputStruct(b *strings.Builder, inName string, fields []openAPIField) {
	fmt.Fprintf(b, "type %s struct {\n", inName)
	for _, f := range fields {
		jsonTag := f.JSONName
		if !f.Required {
			if strings.HasPrefix(f.GoType, "[]") {
				jsonTag += ",omitempty"
			} else {
				jsonTag += ",omitzero"
			}
		}
		tagLiteral := fmt.Sprintf("json:%q jsonschema:%q", jsonTag, f.Description)
		if f.UAITag != "" {
			tagLiteral += fmt.Sprintf(" uai:%q", f.UAITag)
		}
		fmt.Fprintf(b, "\t%s %s %s\n", f.GoName, f.GoType, formatStructTagLiteral(tagLiteral))
	}
	b.WriteString("}\n")
}

func writeOpenAPISDKRequestCode(b *strings.Builder, op openAPIOp) {
	fmt.Fprintf(b, "\treqPath := %q\n", op.Path)
	hasQuery := false
	hasBody := false
	for _, f := range op.Fields {
		switch f.Location {
		case "path":
			fmt.Fprintf(b, "\tseg%s, err := escapePathSegment(fmt.Sprint(in.%s))\n", f.GoName, f.GoName)
			b.WriteString("\tif err != nil {\n\t\treturn ResponseOut{}, err\n\t}\n")
			fmt.Fprintf(b, "\treqPath = strings.ReplaceAll(reqPath, %q, seg%s)\n", "{"+f.JSONName+"}", f.GoName)
		case "query":
			hasQuery = true
		case "body":
			hasBody = true
		}
	}
	b.WriteString("\treqURL := c.BaseURL + reqPath\n")
	if hasQuery {
		b.WriteString("\tq := url.Values{}\n")
		for _, f := range op.Fields {
			if f.Location != "query" {
				continue
			}
			switch f.GoType {
			case "string":
				fmt.Fprintf(b, "\tif in.%s != \"\" {\n\t\tq.Set(%q, in.%s)\n\t}\n", f.GoName, f.JSONName, f.GoName)
			case "int", "float64":
				fmt.Fprintf(b, "\tif in.%s != 0 {\n\t\tq.Set(%q, fmt.Sprint(in.%s))\n\t}\n", f.GoName, f.JSONName, f.GoName)
			case "bool":
				fmt.Fprintf(b, "\tif in.%s {\n\t\tq.Set(%q, \"true\")\n\t}\n", f.GoName, f.JSONName)
			default:
				fmt.Fprintf(b, "\tfor _, v := range in.%s {\n\t\tq.Add(%q, fmt.Sprint(v))\n\t}\n", f.GoName, f.JSONName)
			}
		}
		b.WriteString("\tif enc := q.Encode(); enc != \"\" {\n\t\treqURL += \"?\" + enc\n\t}\n")
	}
	if hasBody {
		b.WriteString("\treqBodyMap := map[string]any{}\n")
		for _, f := range op.Fields {
			if f.Location != "body" {
				continue
			}
			fmt.Fprintf(b, "\treqBodyMap[%q] = in.%s\n", f.JSONName, f.GoName)
		}
		b.WriteString("\tvar reqBody any = reqBodyMap\n")
	} else {
		b.WriteString("\tvar reqBody any\n")
	}
}

func writeOpenAPIOpRegistrations(b *strings.Builder, appVar, hcVar, baseVar string, ops []openAPIOp) {
	for i, op := range ops {
		inName := fmt.Sprintf("op%dIn", i+1)
		writeOpenAPIInputStruct(b, inName, op.Fields)
		writeHandleHeader(b, appVar, inName, "ResponseOut", op)
		fmt.Fprintf(b, "\t}, func(ctx context.Context, in %s) (ResponseOut, error) {\n", inName)
		writeOpenAPIRequestCode(b, baseVar, "ResponseOut", op)
		fmt.Fprintf(b, "\t\tvar raw jsontext.Value\n")
		fmt.Fprintf(b, "\t\tif _, err := %s.DoJSON(ctx, %q, reqURL, nil, reqBody, &raw); err != nil {\n\t\t\treturn ResponseOut{}, err\n\t\t}\n", hcVar, op.Method)
		fmt.Fprintf(b, "\t\treturn ResponseOut{Operation: %q, Data: raw}, nil\n\t})\n\n", op.ID)
	}
}

func writeOpenAPIInputStruct(b *strings.Builder, inName string, fields []openAPIField) {
	fmt.Fprintf(b, "\ttype %s struct {\n", inName)
	for _, f := range fields {
		jsonTag := f.JSONName
		if !f.Required {
			if strings.HasPrefix(f.GoType, "[]") {
				jsonTag += ",omitempty"
			} else {
				jsonTag += ",omitzero"
			}
		}
		tagLiteral := fmt.Sprintf("json:%q jsonschema:%q", jsonTag, f.Description)
		if f.UAITag != "" {
			tagLiteral += fmt.Sprintf(" uai:%q", f.UAITag)
		}
		fmt.Fprintf(b, "\t\t%s %s %s\n", f.GoName, f.GoType, formatStructTagLiteral(tagLiteral))
	}
	b.WriteString("\t}\n")
}

func writeHandleHeader(b *strings.Builder, appVar, inName, outName string, op openAPIOp) {
	if op.Method == http.MethodGet {
		fmt.Fprintf(b, "\tuai.MustHandleRead(%s, uai.OpSpec[%s, %s]{\n", appVar, inName, outName)
		fmt.Fprintf(b, "\t\tID:         %q,\n\t\tSummary:    %q,\n\t\tHTTPMethod: %q,\n\t\tHTTPPath:   %q,\n", op.ID, op.Summary, op.Method, op.Path)
		return
	}
	annExpr := "uai.Mutating()"
	switch op.Method {
	case http.MethodDelete:
		annExpr += ".AsDestructive().AsIdempotent()"
	case http.MethodPut:
		annExpr += ".AsIdempotent()"
	}
	fmt.Fprintf(b, "\tuai.MustHandleWrite(%s, uai.OpSpec[%s, %s]{\n", appVar, inName, outName)
	fmt.Fprintf(b, "\t\tID:          %q,\n\t\tSummary:     %q,\n\t\tHTTPMethod:  %q,\n\t\tHTTPPath:    %q,\n\t\tAnnotations: %s,\n", op.ID, op.Summary, op.Method, op.Path, annExpr)
}

func writeOpenAPIRequestCode(b *strings.Builder, baseVar, outType string, op openAPIOp) {
	fmt.Fprintf(b, "\t\t_ = in\n")
	fmt.Fprintf(b, "\t\t_ = escapePathSegment\n")
	fmt.Fprintf(b, "\t\treqPath := %q\n", op.Path)
	hasQuery := false
	hasBody := false
	for _, f := range op.Fields {
		switch f.Location {
		case "path":
			fmt.Fprintf(b, "\t\tseg%s, err := escapePathSegment(fmt.Sprint(in.%s))\n", f.GoName, f.GoName)
			fmt.Fprintf(b, "\t\tif err != nil { return %s{}, err }\n", outType)
			fmt.Fprintf(b, "\t\treqPath = strings.ReplaceAll(reqPath, %q, seg%s)\n", "{"+f.JSONName+"}", f.GoName)
		case "query":
			hasQuery = true
		case "body":
			hasBody = true
		}
	}
	fmt.Fprintf(b, "\t\treqURL := %s + reqPath\n", baseVar)
	if hasQuery {
		b.WriteString("\t\tq := url.Values{}\n")
		for _, f := range op.Fields {
			if f.Location != "query" {
				continue
			}
			switch f.GoType {
			case "string":
				fmt.Fprintf(b, "\t\tif in.%s != \"\" { q.Set(%q, in.%s) }\n", f.GoName, f.JSONName, f.GoName)
			case "int", "float64":
				fmt.Fprintf(b, "\t\tif in.%s != 0 { q.Set(%q, fmt.Sprint(in.%s)) }\n", f.GoName, f.JSONName, f.GoName)
			case "bool":
				fmt.Fprintf(b, "\t\tif in.%s { q.Set(%q, \"true\") }\n", f.GoName, f.JSONName)
			default:
				fmt.Fprintf(b, "\t\tfor _, v := range in.%s { q.Add(%q, fmt.Sprint(v)) }\n", f.GoName, f.JSONName)
			}
		}
		b.WriteString("\t\tif enc := q.Encode(); enc != \"\" { reqURL += \"?\" + enc }\n")
	} else {
		b.WriteString("\t\t_ = url.Values{}\n")
	}
	if hasBody {
		b.WriteString("\t\treqBodyMap := map[string]any{}\n")
		for _, f := range op.Fields {
			if f.Location != "body" {
				continue
			}
			fmt.Fprintf(b, "\t\treqBodyMap[%q] = in.%s\n", f.JSONName, f.GoName)
		}
		b.WriteString("\t\tvar reqBody any = reqBodyMap\n")
	} else {
		b.WriteString("\t\tvar reqBody any\n")
	}
	b.WriteString("\t\t_ = fmt.Sprint\n\t\t_ = strings.ReplaceAll\n")
}

func firstReadOnlyOpID(ops []openAPIOp) string {
	for _, op := range ops {
		if op.Method == http.MethodGet {
			return op.ID
		}
	}
	return ""
}

func renderOpenAPIMinimalTest(name, cliSchemaOpID, httpSchemaOpID string) string {
	return fmt.Sprintf(`package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/fmind/uai/surfaces/uaitest"
)

func TestOpenAPIAdapterSurfaces(t *testing.T) {
	t.Parallel()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`+"`{\"ok\":true}`"+`))
	}))
	t.Cleanup(upstream.Close)

	app, err := buildApp(upstream.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	uaitest.VerifyCLI(t, app, uaitest.CLIOptions{SchemaOpID: %q})
	uaitest.VerifyAgentHTTP(t, app, uaitest.AgentHTTPOptions{
		PublicURL:   "https://%s.example.com",
		OpSchemaID:  %q,
		ExpectSkill: true,
	})
	uaitest.VerifyMCPMatrix(t, app, uaitest.MCPMatrixOptions{
		PublicURL:        "https://%s.example.com",
		SkillResourceURI: "skill://%s/SKILL.md",
	})
}
`, cliSchemaOpID, name, httpSchemaOpID, name, name)
}

func deduplicateFieldName(base string, seen map[string]int) string {
	if _, exists := seen[base]; !exists {
		seen[base] = 1
		return base
	}
	for n := max(2, seen[base]+1); ; n++ {
		cand := base + strconv.Itoa(n)
		if _, exists := seen[cand]; !exists {
			seen[base] = n
			seen[cand] = 1
			return cand
		}
	}
}

func hasControlRune(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7F {
			return true
		}
	}
	return false
}

func sanitizeJSONFieldName(s string) string {
	clean := sanitizeTagValue(s)
	return strings.ReplaceAll(clean, ",", "")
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
	clean := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7F {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(clean), " ")
}

func toExportedGoName(raw string) string {
	var b strings.Builder
	upperNext := true
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			if upperNext && r >= 'a' && r <= 'z' {
				r -= 'a' - 'A'
			}
			b.WriteRune(r)
			upperNext = false
		} else {
			upperNext = true
		}
	}
	out := b.String()
	if out == "" || (out[0] >= '0' && out[0] <= '9') {
		out = "Field" + out
	}
	if token.Lookup(strings.ToLower(out)).IsKeyword() {
		out += "Val"
	}
	return out
}
