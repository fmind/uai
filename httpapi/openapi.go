package httpapi

import (
	"encoding/json/v2"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/fmind/uai"
)

type openAPIDocument struct {
	OpenAPI           string                          `json:"openapi"`
	JSONSchemaDialect string                          `json:"jsonSchemaDialect"`
	Info              openAPIInfo                     `json:"info"`
	Servers           []openAPIServer                 `json:"servers,omitempty"`
	Security          []map[string][]string           `json:"security,omitempty"`
	Paths             map[string]map[string]openAPIOp `json:"paths"`
	Components        openAPIComponents               `json:"components"`
}

type openAPIInfo struct {
	Title       string `json:"title"`
	Version     string `json:"version"`
	Description string `json:"description,omitzero"`
}

type openAPIServer struct {
	URL string `json:"url"`
}

type openAPIComponents struct {
	Schemas         map[string]*jsonschema.Schema   `json:"schemas"`
	SecuritySchemes map[string]openAPISecurityEntry `json:"securitySchemes,omitempty"`
}

type openAPISecurityEntry struct {
	Type         string `json:"type"`
	Scheme       string `json:"scheme"`
	BearerFormat string `json:"bearerFormat,omitzero"`
}

type openAPIOp struct {
	OperationID string                     `json:"operationId"`
	Summary     string                     `json:"summary"`
	Description string                     `json:"description,omitzero"`
	Parameters  []openAPIParam             `json:"parameters,omitempty"`
	RequestBody *openAPIRequestBody        `json:"requestBody,omitempty"`
	Security    []map[string][]string      `json:"security,omitempty"`
	Responses   map[string]openAPIResponse `json:"responses"`
}

type openAPIParam struct {
	Name     string             `json:"name"`
	In       string             `json:"in"`
	Required bool               `json:"required,omitempty"`
	Schema   *jsonschema.Schema `json:"schema"`
}

type openAPIRequestBody struct {
	Required bool                        `json:"required"`
	Content  map[string]openAPIMediaType `json:"content"`
}

type openAPIResponse struct {
	Description string                      `json:"description"`
	Content     map[string]openAPIMediaType `json:"content,omitempty"`
}

type openAPIMediaType struct {
	Schema   *jsonschema.Schema        `json:"schema"`
	Examples map[string]openAPIExample `json:"examples,omitempty"`
}

type openAPIExample struct {
	Value any `json:"value"`
}

// buildOpenAPI310 emits a deterministic OpenAPI 3.1.0 document directly from
// uai.App and google/jsonschema-go, auto-partitioning path/query parameters
// from body schemas and hoisting/rewriting #/$defs/ references cleanly.
func buildOpenAPI310(app *uai.App, cfg Config, hasPrompts bool) ([]byte, error) {
	title := app.Title
	if title == "" {
		title = app.Name
	}
	errSchema, _, err := uai.ErrorSchema()
	if err != nil {
		return nil, err
	}
	components := map[string]*jsonschema.Schema{
		"ErrorEnvelope": errSchema,
	}
	paths := map[string]map[string]openAPIOp{
		"/health": {
			"get": {
				OperationID: "health",
				Summary:     "Service liveness check",
				Responses: map[string]openAPIResponse{
					"200": {
						Description: "Service is healthy",
						Content: map[string]openAPIMediaType{
							"application/json": {Schema: &jsonschema.Schema{Type: "object"}},
						},
					},
				},
			},
		},
	}

	needsBearer := cfg.AuthVerifier != nil
	for _, op := range app.Operations() {
		httpPath := op.HTTPPath()
		if httpPath == "" || (!op.Annotations().ReadOnly && !cfg.AllowMutations) {
			continue
		}
		authSpec := op.Auth()
		if authSpec.Mode == uai.AuthRequired || len(authSpec.Scopes) > 0 {
			needsBearer = true
		}
		opDoc := buildOpenAPIOperation(op, components, cfg.IdempotencyStore != nil)
		if paths[httpPath] == nil {
			paths[httpPath] = make(map[string]openAPIOp)
		}
		paths[httpPath][strings.ToLower(op.HTTPMethod())] = opDoc
	}
	if hasPrompts {
		addOpenAPIPromptPaths(paths)
	}

	compObj := openAPIComponents{Schemas: components}
	if needsBearer {
		compObj.SecuritySchemes = map[string]openAPISecurityEntry{
			"bearerAuth": {
				Type:         "http",
				Scheme:       "bearer",
				BearerFormat: "JWT",
			},
		}
	}

	doc := openAPIDocument{
		OpenAPI:           "3.1.0",
		JSONSchemaDialect: uai.JSONSchema202012,
		Info: openAPIInfo{
			Title:       title,
			Version:     app.Version,
			Description: app.Description,
		},
		Paths:      paths,
		Components: compObj,
	}
	if cfg.PublicURL != "" {
		doc.Servers = []openAPIServer{{URL: cfg.PublicURL}}
	}
	if needsBearer {
		doc.Security = []map[string][]string{{"bearerAuth": {}}}
	}
	return marshalPretty(doc)
}

func addOpenAPIPromptPaths(paths map[string]map[string]openAPIOp) {
	paths["/v1/prompts"] = map[string]openAPIOp{
		"get": {
			OperationID: "prompts.list",
			Summary:     "List embedded prompt templates",
			Parameters: []openAPIParam{
				{Name: "limit", In: "query", Schema: &jsonschema.Schema{Type: "integer", Minimum: new(1.0)}},
				{Name: "cursor", In: "query", Schema: &jsonschema.Schema{Type: "string"}},
			},
			Responses: map[string]openAPIResponse{
				"200": {Description: "Prompt list"},
			},
		},
	}
	paths["/v1/prompts/{name}"] = map[string]openAPIOp{
		"get": {
			OperationID: "prompts.get",
			Summary:     "Inspect a prompt template and its argument schema",
			Parameters: []openAPIParam{
				{Name: "name", In: "path", Required: true, Schema: &jsonschema.Schema{Type: "string"}},
			},
			Responses: map[string]openAPIResponse{
				"200": {Description: "Prompt template details"},
			},
		},
	}
	paths["/v1/prompts/{name}/render"] = map[string]openAPIOp{
		"post": {
			OperationID: "prompts.render",
			Summary:     "Validate arguments and render a prompt template",
			Parameters: []openAPIParam{
				{Name: "name", In: "path", Required: true, Schema: &jsonschema.Schema{Type: "string"}},
			},
			RequestBody: &openAPIRequestBody{
				Required: true,
				Content: map[string]openAPIMediaType{
					"application/json": {
						Schema: &jsonschema.Schema{
							Type:                 "object",
							AdditionalProperties: &jsonschema.Schema{Type: "string"},
						},
					},
				},
			},
			Responses: map[string]openAPIResponse{
				"200": {Description: "Rendered prompt text"},
			},
		},
	}
}

func buildOpenAPIOperation(op *uai.Operation, components map[string]*jsonschema.Schema, idempotencyEnabled bool) openAPIOp {
	opID := op.ID()
	outRefName := schemaComponentName(opID, "Output")
	components[outRefName] = hoistAndRewriteDefs(op.OutputSchema(), outRefName, components)

	inPrefix := schemaComponentName(opID, "Input")
	hoistedInput := hoistAndRewriteDefs(op.InputSchema(), inPrefix, components)
	params, bodySchema := partitionInputSchema(op, hoistedInput, idempotencyEnabled)
	examples := op.Examples()
	respMedia := openAPIMediaType{
		Schema:   &jsonschema.Schema{Ref: "#/components/schemas/" + outRefName},
		Examples: buildOpenAPIExamples(examples, false),
	}

	opDoc := openAPIOp{
		OperationID: opID,
		Summary:     op.Summary(),
		Description: op.Description(),
		Parameters:  params,
		Responses: map[string]openAPIResponse{
			"200": {
				Description: "Success",
				Content: map[string]openAPIMediaType{
					"application/json": respMedia,
				},
			},
			"default": {
				Description: "RFC 9457 Problem Details error",
				Content: map[string]openAPIMediaType{
					"application/problem+json": {
						Schema: &jsonschema.Schema{Ref: "#/components/schemas/ErrorEnvelope"},
					},
				},
			},
		},
	}
	if scopes := op.Auth().Scopes; len(scopes) > 0 {
		opDoc.Security = []map[string][]string{{"bearerAuth": scopes}}
	}
	if bodySchema != nil {
		components[inPrefix] = bodySchema
		opDoc.RequestBody = &openAPIRequestBody{
			Required: len(bodySchema.Required) > 0,
			Content: map[string]openAPIMediaType{
				"application/json": {
					Schema:   &jsonschema.Schema{Ref: "#/components/schemas/" + inPrefix},
					Examples: buildOpenAPIExamples(examples, true),
				},
			},
		}
	}
	return opDoc
}

func buildOpenAPIExamples(examples []uai.Example, wantInput bool) map[string]openAPIExample {
	out := make(map[string]openAPIExample)
	for _, ex := range examples {
		if ex.Name == "" {
			continue
		}
		if wantInput && ex.Input != nil {
			out[ex.Name] = openAPIExample{Value: ex.Input}
		} else if !wantInput && ex.Output != nil {
			out[ex.Name] = openAPIExample{Value: ex.Output}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func hoistAndRewriteDefs(s *jsonschema.Schema, scopePrefix string, components map[string]*jsonschema.Schema) *jsonschema.Schema {
	if s == nil {
		return nil
	}
	cloned := cloneSchema(s)
	var renames map[string]string
	if len(cloned.Defs) > 0 {
		renames = make(map[string]string, len(cloned.Defs))
		defKeys := make([]string, 0, len(cloned.Defs))
		for k := range cloned.Defs {
			defKeys = append(defKeys, k)
		}
		slices.Sort(defKeys)
		for _, k := range defKeys {
			renames[k] = scopePrefix + "_" + k
		}
		for _, k := range defKeys {
			components[renames[k]] = rewriteSchemaRefs(cloned.Defs[k], renames)
		}
		cloned.Defs = nil
	}
	return rewriteSchemaRefs(cloned, renames)
}

func cloneSchema(s *jsonschema.Schema) *jsonschema.Schema {
	if s == nil {
		return nil
	}
	raw, err := json.Marshal(s)
	if err != nil {
		cp := *s
		return &cp
	}
	var cp jsonschema.Schema
	if err := json.Unmarshal(raw, &cp); err != nil {
		fallback := *s
		return &fallback
	}
	return &cp
}

func rewriteSchemaRefs(s *jsonschema.Schema, renames map[string]string) *jsonschema.Schema {
	if s == nil {
		return nil
	}
	if after, ok := strings.CutPrefix(s.Ref, "#/$defs/"); ok {
		if scoped, mapped := renames[after]; mapped {
			s.Ref = "#/components/schemas/" + scoped
		} else {
			s.Ref = "#/components/schemas/" + after
		}
	}
	for _, prop := range s.Properties {
		rewriteSchemaRefs(prop, renames)
	}
	for _, prop := range s.PatternProperties {
		rewriteSchemaRefs(prop, renames)
	}
	rewriteSchemaRefs(s.AdditionalProperties, renames)
	rewriteSchemaRefs(s.Items, renames)
	for _, item := range s.PrefixItems {
		rewriteSchemaRefs(item, renames)
	}
	for _, sub := range s.AllOf {
		rewriteSchemaRefs(sub, renames)
	}
	for _, sub := range s.AnyOf {
		rewriteSchemaRefs(sub, renames)
	}
	for _, sub := range s.OneOf {
		rewriteSchemaRefs(sub, renames)
	}
	rewriteSchemaRefs(s.Not, renames)
	return s
}

func partitionInputSchema(op *uai.Operation, inputSchema *jsonschema.Schema, idempotencyEnabled bool) ([]openAPIParam, *jsonschema.Schema) {
	if inputSchema == nil {
		return nil, nil
	}
	pathParams := op.PathParams()
	pathSet := make(map[string]struct{}, len(pathParams))
	var params []openAPIParam
	for _, name := range pathParams {
		pathSet[name] = struct{}{}
		ps := inputSchema.Properties[name]
		params = append(params, openAPIParam{
			Name:     name,
			In:       "path",
			Required: true,
			Schema:   ps,
		})
	}
	if method := op.HTTPMethod(); method == http.MethodGet || method == http.MethodHead {
		propNames := make([]string, 0, len(inputSchema.Properties))
		for name := range inputSchema.Properties {
			if _, isPath := pathSet[name]; !isPath {
				propNames = append(propNames, name)
			}
		}
		slices.Sort(propNames)
		for _, name := range propNames {
			params = append(params, openAPIParam{
				Name:     name,
				In:       "query",
				Required: slices.Contains(inputSchema.Required, name),
				Schema:   inputSchema.Properties[name],
			})
		}
		params = appendCommonQueryParams(params, op, false)
		return params, nil
	}

	params = appendCommonQueryParams(params, op, idempotencyEnabled)
	bodyProps := make(map[string]*jsonschema.Schema, len(inputSchema.Properties))
	maps.Copy(bodyProps, inputSchema.Properties)
	for p := range pathSet {
		delete(bodyProps, p)
	}
	if len(bodyProps) == 0 {
		return params, nil
	}
	var bodyReq []string
	for _, req := range inputSchema.Required {
		if _, isPath := pathSet[req]; !isPath {
			bodyReq = append(bodyReq, req)
		}
	}
	cp := *inputSchema
	cp.Properties = bodyProps
	cp.Required = bodyReq
	return params, &cp
}

func appendCommonQueryParams(params []openAPIParam, op *uai.Operation, idempotencyEnabled bool) []openAPIParam {
	if op.SupportsFields() {
		params = append(params, openAPIParam{
			Name:   "fields",
			In:     "query",
			Schema: &jsonschema.Schema{Type: "string", Description: "Comma-separated allowlisted output fields"},
		})
	}
	params = append(params, openAPIParam{
		Name:   "max_bytes",
		In:     "query",
		Schema: &jsonschema.Schema{Type: "integer", Minimum: new(1.0), Description: "Optional serialized response byte ceiling"},
	})
	if op.HasDryRun() {
		params = append(params, openAPIParam{
			Name:   "dry_run",
			In:     "query",
			Schema: &jsonschema.Schema{Type: "boolean", Description: "Preview planned mutations without side effects"},
		})
	}
	if idempotencyEnabled && op.HTTPMethod() == http.MethodPost && !op.Annotations().ReadOnly {
		params = append(params, openAPIParam{
			Name:     "Idempotency-Key",
			In:       "header",
			Required: true,
			Schema:   &jsonschema.Schema{Type: "string", MaxLength: new(MaxIdempotencyKeyBytes)},
		})
	}
	return params
}

func schemaComponentName(opID, suffix string) string {
	clean := strings.NewReplacer(".", "_", "-", "_", "/", "_").Replace(opID)
	return clean + "_" + suffix
}
