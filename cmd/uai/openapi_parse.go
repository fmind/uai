package main

import (
	"bytes"
	"encoding/json/v2"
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
