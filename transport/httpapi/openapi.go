package httpapi

import (
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/fmind/uai"
)

// buildOpenAPI310 emits a deterministic OpenAPI 3.1.0 document directly from
// uai.App and google/jsonschema-go, auto-partitioning path/query parameters
// from body schemas with zero dual-engine drift.
func buildOpenAPI310(app *uai.App, cfg Config, hasPrompts bool) ([]byte, error) {
	title := app.Title
	if title == "" {
		title = app.Name
	}
	errSchema, _, err := uai.ErrorSchema()
	if err != nil {
		return nil, err
	}
	components := map[string]any{
		"ErrorEnvelope": errSchema,
	}
	paths := map[string]map[string]any{
		"/health": {
			"get": map[string]any{
				"operationId": "health",
				"summary":     "Service liveness check",
				"responses": map[string]any{
					"200": map[string]any{
						"description": "Service is healthy",
						"content": map[string]any{
							"application/json": map[string]any{
								"schema": map[string]any{"type": "object"},
							},
						},
					},
				},
			},
		},
	}

	needsBearer := cfg.AuthVerifier != nil
	for _, op := range app.Operations() {
		if op.HTTPPath == "" || (!op.Annotations.ReadOnly && !cfg.AllowMutations) {
			continue
		}
		if op.Auth.Mode == uai.AuthRequired || len(op.Auth.Scopes) > 0 {
			needsBearer = true
		}
		opDoc := buildOpenAPIOperation(op, components, cfg.IdempotencyStore != nil)
		if paths[op.HTTPPath] == nil {
			paths[op.HTTPPath] = make(map[string]any)
		}
		paths[op.HTTPPath][strings.ToLower(op.HTTPMethod)] = opDoc
	}
	if hasPrompts {
		addOpenAPIPromptPaths(paths)
	}

	compObj := map[string]any{"schemas": components}
	if needsBearer {
		compObj["securitySchemes"] = map[string]any{
			"bearerAuth": map[string]any{
				"type":         "http",
				"scheme":       "bearer",
				"bearerFormat": "JWT",
			},
		}
	}

	doc := map[string]any{
		"openapi":           "3.1.0",
		"jsonSchemaDialect": uai.JSONSchema202012,
		"info": map[string]any{
			"title":       title,
			"version":     app.Version,
			"description": app.Description,
		},
		"paths":      paths,
		"components": compObj,
	}
	if cfg.PublicURL != "" {
		doc["servers"] = []map[string]any{{"url": cfg.PublicURL}}
	}
	if needsBearer {
		doc["security"] = []map[string]any{{"bearerAuth": []string{}}}
	}
	return marshalPretty(doc)
}

func addOpenAPIPromptPaths(paths map[string]map[string]any) {
	paths["/v1/prompts"] = map[string]any{
		"get": map[string]any{
			"operationId": "prompts.list",
			"summary":     "List embedded prompt templates",
			"parameters": []map[string]any{
				{"name": "limit", "in": "query", "schema": map[string]any{"type": "integer", "minimum": 1}},
				{"name": "cursor", "in": "query", "schema": map[string]any{"type": "string"}},
			},
			"responses": map[string]any{
				"200": map[string]any{"description": "Prompt list"},
			},
		},
	}
	paths["/v1/prompts/{name}"] = map[string]any{
		"get": map[string]any{
			"operationId": "prompts.get",
			"summary":     "Inspect a prompt template and its argument schema",
			"parameters": []map[string]any{
				{"name": "name", "in": "path", "required": true, "schema": map[string]any{"type": "string"}},
			},
			"responses": map[string]any{
				"200": map[string]any{"description": "Prompt template details"},
			},
		},
	}
	paths["/v1/prompts/{name}/render"] = map[string]any{
		"post": map[string]any{
			"operationId": "prompts.render",
			"summary":     "Validate arguments and render a prompt template",
			"parameters": []map[string]any{
				{"name": "name", "in": "path", "required": true, "schema": map[string]any{"type": "string"}},
			},
			"requestBody": map[string]any{
				"required": true,
				"content": map[string]any{
					"application/json": map[string]any{
						"schema": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
					},
				},
			},
			"responses": map[string]any{
				"200": map[string]any{"description": "Rendered prompt text"},
			},
		},
	}
}

func buildOpenAPIOperation(op *uai.Operation, components map[string]any, idempotencyEnabled bool) map[string]any {
	outRefName := schemaComponentName(op.ID, "Output")
	components[outRefName] = op.OutputSchema

	params, bodySchema := partitionInputSchema(op, idempotencyEnabled)
	respMedia := map[string]any{
		"schema": map[string]any{"$ref": "#/components/schemas/" + outRefName},
	}
	if outExamples := buildOpenAPIExamples(op.Examples, false); len(outExamples) > 0 {
		respMedia["examples"] = outExamples
	}

	opDoc := map[string]any{
		"operationId": op.ID,
		"summary":     op.Summary,
		"responses": map[string]any{
			"200": map[string]any{
				"description": "Success",
				"content": map[string]any{
					"application/json": respMedia,
				},
			},
			"default": map[string]any{
				"description": "RFC 9457 Problem Details error",
				"content": map[string]any{
					"application/problem+json": map[string]any{
						"schema": map[string]any{"$ref": "#/components/schemas/ErrorEnvelope"},
					},
				},
			},
		},
	}
	if op.Description != "" {
		opDoc["description"] = op.Description
	}
	if len(params) > 0 {
		opDoc["parameters"] = params
	}
	if len(op.Auth.Scopes) > 0 {
		opDoc["security"] = []map[string]any{{"bearerAuth": op.Auth.Scopes}}
	}
	if bodySchema != nil {
		inRefName := schemaComponentName(op.ID, "Input")
		components[inRefName] = bodySchema
		reqMedia := map[string]any{
			"schema": map[string]any{"$ref": "#/components/schemas/" + inRefName},
		}
		if inExamples := buildOpenAPIExamples(op.Examples, true); len(inExamples) > 0 {
			reqMedia["examples"] = inExamples
		}
		opDoc["requestBody"] = map[string]any{
			"required": len(bodySchema.Required) > 0,
			"content": map[string]any{
				"application/json": reqMedia,
			},
		}
	}
	hoistDefs(op.OutputSchema, components)
	hoistDefs(bodySchema, components)
	return opDoc
}

func buildOpenAPIExamples(examples []uai.Example, wantInput bool) map[string]any {
	out := make(map[string]any)
	for _, ex := range examples {
		if ex.Name == "" {
			continue
		}
		if wantInput && ex.Input != nil {
			out[ex.Name] = map[string]any{"value": ex.Input}
		} else if !wantInput && ex.Output != nil {
			out[ex.Name] = map[string]any{"value": ex.Output}
		}
	}
	return out
}

func hoistDefs(s *jsonschema.Schema, components map[string]any) {
	if s == nil || len(s.Defs) == 0 {
		return
	}
	for k, v := range s.Defs {
		if _, exists := components[k]; !exists {
			components[k] = v
		}
	}
}

func partitionInputSchema(op *uai.Operation, idempotencyEnabled bool) ([]map[string]any, *jsonschema.Schema) {
	if op.InputSchema == nil {
		return nil, nil
	}
	pathSet := make(map[string]struct{}, len(op.PathParams))
	var params []map[string]any
	for _, name := range op.PathParams {
		pathSet[name] = struct{}{}
		ps := op.InputSchema.Properties[name]
		params = append(params, map[string]any{
			"name":     name,
			"in":       "path",
			"required": true,
			"schema":   ps,
		})
	}
	if op.HTTPMethod == http.MethodGet || op.HTTPMethod == http.MethodHead {
		propNames := make([]string, 0, len(op.InputSchema.Properties))
		for name := range op.InputSchema.Properties {
			if _, isPath := pathSet[name]; !isPath {
				propNames = append(propNames, name)
			}
		}
		slices.Sort(propNames)
		for _, name := range propNames {
			params = append(params, map[string]any{
				"name":     name,
				"in":       "query",
				"required": slices.Contains(op.InputSchema.Required, name),
				"schema":   op.InputSchema.Properties[name],
			})
		}
		params = appendCommonQueryParams(params, op, false)
		return params, nil
	}

	params = appendCommonQueryParams(params, op, idempotencyEnabled)
	bodyProps := make(map[string]*jsonschema.Schema, len(op.InputSchema.Properties))
	maps.Copy(bodyProps, op.InputSchema.Properties)
	for p := range pathSet {
		delete(bodyProps, p)
	}
	if len(bodyProps) == 0 {
		return params, nil
	}
	var bodyReq []string
	for _, req := range op.InputSchema.Required {
		if _, isPath := pathSet[req]; !isPath {
			bodyReq = append(bodyReq, req)
		}
	}
	cp := *op.InputSchema
	cp.Properties = bodyProps
	cp.Required = bodyReq
	return params, &cp
}

func appendCommonQueryParams(params []map[string]any, op *uai.Operation, idempotencyEnabled bool) []map[string]any {
	if op.SupportsFields {
		params = append(params, map[string]any{
			"name":   "fields",
			"in":     "query",
			"schema": map[string]any{"type": "string", "description": "Comma-separated allowlisted output fields"},
		})
	}
	params = append(params, map[string]any{
		"name":   "max_bytes",
		"in":     "query",
		"schema": map[string]any{"type": "integer", "minimum": 1, "description": "Optional serialized response byte ceiling"},
	})
	if op.HasDryRun {
		params = append(params, map[string]any{
			"name":   "dry_run",
			"in":     "query",
			"schema": map[string]any{"type": "boolean", "description": "Preview planned mutations without side effects"},
		})
	}
	if idempotencyEnabled && op.HTTPMethod == http.MethodPost && !op.Annotations.ReadOnly {
		params = append(params, map[string]any{
			"name":     "Idempotency-Key",
			"in":       "header",
			"required": true,
			"schema":   map[string]any{"type": "string", "maxLength": MaxIdempotencyKeyBytes},
		})
	}
	return params
}

func schemaComponentName(opID, suffix string) string {
	clean := strings.NewReplacer(".", "_", "-", "_", "/", "_").Replace(opID)
	return clean + "_" + suffix
}
