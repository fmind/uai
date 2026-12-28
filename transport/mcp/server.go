// Package mcp projects a uai.App into a standards-compliant Model Context
// Protocol (MCP) server using github.com/modelcontextprotocol/go-sdk, tracking
// MCP 2026-07-28 alongside 2025-11-25 negotiation across stdio and Streamable
// HTTP modes with zero urfave/cli/v3 dependency.
package mcp

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/fmind/uai"
	"github.com/fmind/uai/logx"
	"github.com/fmind/uai/prompt"
	"github.com/fmind/uai/skill"
)

// ServerCardSchema is the SEP-2127 MCP Server Card JSON Schema URI.
const ServerCardSchema = "https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json"

// ServerOptions configures an MCP Server projected from a uai.App.
type ServerOptions struct {
	AllowMutations bool
	PublicURL      string
	Logger         *slog.Logger
	Redactor       *logx.Redactor
	Secrets        uai.SecretLookup
}

// Server wraps the configured official SDK *mcp.Server alongside metadata for
// pre-auth Server Cards and HTTP mounting.
type Server struct {
	App            *uai.App
	SDK            *sdkmcp.Server
	AllowMutations bool
	PublicURL      string
	Logger         *slog.Logger
	Redactor       *logx.Redactor
	Secrets        uai.SecretLookup

	knownTools   map[string]*uai.Operation
	knownPrompts map[string]*prompt.Prompt
	toolNames    []string
	promptNames  []string
	resourceURIs []string
}

// NewServer compiles a uai.App into an MCP server exposing typed tools
// (inputSchema + outputSchema + ToolAnnotations), embedded skill:// resources,
// and embedded MCP prompts.
func NewServer(app *uai.App, opts ServerOptions) (*Server, error) {
	if err := app.Validate(); err != nil {
		return nil, err
	}
	title := app.Title
	if title == "" {
		title = app.Name
	}
	instructions := fmt.Sprintf("Query %s tools cleanly with bounded limits and explicit fields.", title)
	if app.SkillFS != nil {
		instructions += fmt.Sprintf(" Read skill://%s/SKILL.md for workflows, auth rules, and domain quirks.", app.Name)
	}

	caps := &sdkmcp.ServerCapabilities{Tools: &sdkmcp.ToolCapabilities{}}
	if app.SkillFS != nil {
		caps.Resources = &sdkmcp.ResourceCapabilities{}
	}
	if app.PromptsFS != nil {
		caps.Prompts = &sdkmcp.PromptCapabilities{}
	}

	sdkSrv := sdkmcp.NewServer(
		&sdkmcp.Implementation{
			Name:        app.Name,
			Title:       title,
			Description: app.Description,
			Version:     app.Version,
			WebsiteURL:  app.Homepage,
		},
		&sdkmcp.ServerOptions{
			Instructions: instructions,
			Capabilities: caps,
			Logger:       opts.Logger,
		},
	)

	s := &Server{
		App:            app,
		SDK:            sdkSrv,
		AllowMutations: opts.AllowMutations,
		PublicURL:      strings.TrimRight(strings.TrimSpace(opts.PublicURL), "/"),
		Logger:         opts.Logger,
		Redactor:       opts.Redactor,
		Secrets:        opts.Secrets,
		knownTools:     make(map[string]*uai.Operation),
		knownPrompts:   make(map[string]*prompt.Prompt),
	}

	s.registerTools()
	if err := s.registerSkillResources(); err != nil {
		return nil, err
	}
	if err := s.registerPrompts(); err != nil {
		return nil, err
	}
	sdkSrv.AddReceivingMiddleware(s.dispatchGuardMiddleware())
	return s, nil
}

// RunStdio serves the MCP protocol over stdin/stdout (stdout is strictly protocol-only).
func (s *Server) RunStdio(ctx context.Context) error {
	return s.SDK.Run(ctx, &sdkmcp.StdioTransport{})
}

// RenderServerCard renders static pre-auth metadata for /mcp/server-card
// (SEP-2127) and /.well-known/mcp/server-card.json (SEP-1649) using an
// explicitly configured publicBaseURL (never r.Host).
func (s *Server) RenderServerCard(publicBaseURL string) ([]byte, error) {
	base := strings.TrimRight(strings.TrimSpace(publicBaseURL), "/")
	if base == "" {
		base = s.PublicURL
	}
	if base == "" {
		return nil, uai.UsageError("explicit --public-url is required for MCP Server Card")
	}
	versions := sdkmcp.SupportedProtocolVersions()
	latest := "2026-07-28"
	if len(versions) > 0 {
		latest = versions[0]
	}
	title := s.App.Title
	if title == "" {
		title = s.App.Name
	}
	card := map[string]any{
		"$schema":         ServerCardSchema,
		"version":         "1.0",
		"protocolVersion": latest,
		"supported":       versions,
		"serverInfo":      map[string]any{"name": s.App.Name, "title": title, "version": s.App.Version, "websiteUrl": s.App.Homepage},
		"description":     s.App.Description,
		"transport":       map[string]any{"type": "streamable-http", "endpoint": base + "/mcp"},
		"capabilities":    map[string]any{"tools": len(s.toolNames) > 0, "resources": len(s.resourceURIs) > 0, "prompts": len(s.promptNames) > 0},
		"authentication":  map[string]any{"oauthProtectedResource": base + "/.well-known/oauth-protected-resource"},
		"toolsCount":      len(s.toolNames),
		"resourcesCount":  len(s.resourceURIs),
		"promptsCount":    len(s.promptNames),
	}
	raw, err := json.Marshal(card, json.Deterministic(true), jsontext.WithIndent("  "))
	if err != nil {
		return nil, uai.RuntimeError("marshal MCP server card", err)
	}
	return append(raw, '\n'), nil
}

func (s *Server) registerTools() {
	for _, op := range s.App.Operations() {
		if !op.Annotations.ReadOnly && !s.AllowMutations {
			continue
		}
		toolName := formatToolName(s.App.Name, op.ID)
		inSchema := cloneInputSchemaForMCP(op)
		tool := &sdkmcp.Tool{
			Name:         toolName,
			Description:  op.Summary,
			InputSchema:  inSchema,
			OutputSchema: op.OutputSchema,
			Annotations: &sdkmcp.ToolAnnotations{
				ReadOnlyHint:    op.Annotations.ReadOnly,
				DestructiveHint: new(op.Annotations.Destructive),
				IdempotentHint:  op.Annotations.Idempotent,
				OpenWorldHint:   new(op.Annotations.OpenWorld),
			},
		}
		s.knownTools[toolName] = op
		s.toolNames = append(s.toolNames, toolName)
		s.SDK.AddTool(tool, s.makeToolHandler(op))
	}
}

func (s *Server) makeToolHandler(op *uai.Operation) sdkmcp.ToolHandler {
	return func(ctx context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		if !op.Annotations.ReadOnly && !s.AllowMutations {
			return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "mutating tool is disabled on this server"}
		}
		if err := checkTokenScopes(ctx, op.Auth.Scopes); err != nil {
			return s.errorToolResult(err), nil
		}
		args, fields, rpcErr := decodeMCPToolArgs(op, req)
		if rpcErr != nil {
			return nil, rpcErr
		}
		callCtx := uai.WithLogger(uai.WithSecrets(ctx, s.Secrets), s.Logger)
		res, _, err := op.Invoke(callCtx, args, uai.InvokeOptions{Fields: fields})
		if err != nil {
			if uerr, ok := errors.AsType[*uai.Error](err); ok && uerr.Code == uai.CodeUsage {
				return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: formatInvalidParams(uerr.Envelope(s.redact))}
			}
			return s.errorToolResult(err), nil
		}
		compact, mErr := json.Marshal(res, json.Deterministic(true))
		if mErr != nil {
			return s.errorToolResult(uai.RuntimeError("marshal tool result", mErr)), nil
		}
		return &sdkmcp.CallToolResult{
			Content:           []sdkmcp.Content{&sdkmcp.TextContent{Text: string(compact)}},
			StructuredContent: res,
		}, nil
	}
}

func decodeMCPToolArgs(op *uai.Operation, req *sdkmcp.CallToolRequest) (map[string]any, []string, error) {
	args := map[string]any{}
	if req.Params != nil && len(req.Params.Arguments) > 0 {
		if err := json.Unmarshal(req.Params.Arguments, &args); err != nil {
			return nil, nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "invalid JSON arguments"}
		}
	}
	if !op.SupportsFields {
		return args, nil, nil
	}
	rawFields, exists := args["fields"]
	if !exists {
		return args, nil, nil
	}
	delete(args, "fields")
	fields, err := extractStringSlice(rawFields)
	if err != nil {
		return nil, nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "fields must be an array of strings"}
	}
	return args, fields, nil
}

func (s *Server) registerSkillResources() error {
	if s.App.SkillFS == nil {
		return nil
	}
	bundle, err := skill.Load(s.App.SkillFS, s.App.Name)
	if err != nil {
		return err
	}
	for _, f := range bundle.Files {
		uri := fmt.Sprintf("skill://%s/%s", bundle.Slug, f.Path)
		content := string(f.Content)
		res := &sdkmcp.Resource{
			URI:         uri,
			Name:        f.Path,
			Description: bundle.Frontmatter.Description,
			MIMEType:    "text/markdown",
		}
		s.resourceURIs = append(s.resourceURIs, uri)
		s.SDK.AddResource(res, func(_ context.Context, _ *sdkmcp.ReadResourceRequest) (*sdkmcp.ReadResourceResult, error) {
			return &sdkmcp.ReadResourceResult{
				Contents: []*sdkmcp.ResourceContents{{
					URI:      uri,
					MIMEType: "text/markdown",
					Text:     content,
				}},
			}, nil
		})
	}
	return nil
}

func (s *Server) registerPrompts() error {
	if s.App.PromptsFS == nil {
		return nil
	}
	cat, err := prompt.Load(s.App.PromptsFS)
	if err != nil {
		return err
	}
	for _, pr := range cat.Prompts() {
		pArgs := make([]*sdkmcp.PromptArgument, 0, len(pr.Meta.Arguments))
		for _, a := range pr.Meta.Arguments {
			pArgs = append(pArgs, &sdkmcp.PromptArgument{
				Name:        a.Name,
				Description: a.Description,
				Required:    a.Required,
			})
		}
		s.knownPrompts[pr.Meta.Name] = pr
		s.promptNames = append(s.promptNames, pr.Meta.Name)
		s.SDK.AddPrompt(&sdkmcp.Prompt{
			Name:        pr.Meta.Name,
			Title:       pr.Meta.Title,
			Description: pr.Meta.Description,
			Arguments:   pArgs,
		}, func(_ context.Context, req *sdkmcp.GetPromptRequest) (*sdkmcp.GetPromptResult, error) {
			var args map[string]string
			if req.Params != nil {
				args = req.Params.Arguments
			}
			rendered, rErr := pr.Render(args)
			if rErr != nil {
				uerr := uai.NormalizeError(rErr)
				env := uerr.Envelope(s.redact)
				if uerr.Code == uai.CodeUsage {
					return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: formatInvalidParams(env)}
				}
				return nil, &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: uai.SanitizeUntrustedText(env.Message)}
			}
			return &sdkmcp.GetPromptResult{
				Description: pr.Meta.Description,
				Messages: []*sdkmcp.PromptMessage{{
					Role:    "user",
					Content: &sdkmcp.TextContent{Text: rendered},
				}},
			}, nil
		})
	}
	return nil
}

func (s *Server) dispatchGuardMiddleware() sdkmcp.Middleware {
	return func(next sdkmcp.MethodHandler) sdkmcp.MethodHandler {
		return func(ctx context.Context, method string, req sdkmcp.Request) (sdkmcp.Result, error) {
			if err := s.checkMethodTarget(method, req); err != nil {
				return nil, err
			}
			return next(ctx, method, req)
		}
	}
}

func (s *Server) checkMethodTarget(method string, req sdkmcp.Request) error {
	switch method {
	case "tools/call":
		callReq, ok := req.(*sdkmcp.CallToolRequest)
		if !ok || callReq.Params == nil {
			return nil
		}
		op, exists := s.knownTools[callReq.Params.Name]
		if !exists {
			return &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "unknown tool: " + callReq.Params.Name}
		}
		if !op.Annotations.ReadOnly && !s.AllowMutations {
			return &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "mutating tool is disabled"}
		}
	case "prompts/get":
		pReq, ok := req.(*sdkmcp.GetPromptRequest)
		if !ok || pReq.Params == nil {
			return nil
		}
		if _, exists := s.knownPrompts[pReq.Params.Name]; !exists {
			return &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "unknown prompt: " + pReq.Params.Name}
		}
	}
	return nil
}

func (s *Server) errorToolResult(err error) *sdkmcp.CallToolResult {
	uerr := uai.NormalizeError(err)
	env := uerr.Envelope(s.redact)
	raw, mErr := json.Marshal(env, json.Deterministic(true))
	if mErr != nil {
		raw = []byte(`{"error_code":"runtime_error","message":"marshal error failed","retryable":false}`)
	}
	return &sdkmcp.CallToolResult{
		IsError: true,
		Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: string(raw)}},
	}
}

func (s *Server) redact(val string) string {
	if s.Redactor == nil {
		return val
	}
	return s.Redactor.RedactString(val)
}

func formatInvalidParams(env uai.ErrorEnvelope) string {
	if len(env.FieldErrors) == 0 {
		return uai.SanitizeUntrustedText(env.Message)
	}
	parts := make([]string, 0, len(env.FieldErrors))
	for _, fe := range env.FieldErrors {
		msg := uai.SanitizeUntrustedText(fe.Message)
		if fe.Pointer != "" {
			parts = append(parts, fe.Pointer+": "+msg)
		} else {
			parts = append(parts, msg)
		}
	}
	return uai.SanitizeUntrustedText(env.Message) + " (" + strings.Join(parts, "; ") + ")"
}

type authActiveCtxKey struct{}

func withAuthActive(ctx context.Context) context.Context {
	return context.WithValue(ctx, authActiveCtxKey{}, true)
}

func isAuthActive(ctx context.Context) bool {
	v, _ := ctx.Value(authActiveCtxKey{}).(bool)
	return v
}

func checkTokenScopes(ctx context.Context, required []string) error {
	if len(required) == 0 {
		return nil
	}
	ti := auth.TokenInfoFromContext(ctx)
	if ti == nil {
		if isAuthActive(ctx) {
			return uai.AuthError("missing authenticated token info", "")
		}
		return nil
	}
	for _, scope := range required {
		if !slices.Contains(ti.Scopes, scope) {
			return uai.ForbiddenError("insufficient OAuth scope for operation")
		}
	}
	return nil
}

func cloneInputSchemaForMCP(op *uai.Operation) *jsonschema.Schema {
	if !op.SupportsFields || op.InputSchema == nil {
		return op.InputSchema
	}
	cp := *op.InputSchema
	props := make(map[string]*jsonschema.Schema, len(op.InputSchema.Properties)+1)
	maps.Copy(props, op.InputSchema.Properties)
	props["fields"] = &jsonschema.Schema{
		Type:        "array",
		Description: "Optional list of allowlisted output field names to return",
		Items:       &jsonschema.Schema{Type: "string"},
	}
	cp.Properties = props
	return &cp
}

func formatToolName(service, opID string) string {
	rep := strings.NewReplacer("-", "_", ".", "_", "/", "_", " ", "_")
	return strings.ToLower(rep.Replace(service) + "_" + rep.Replace(opID))
}

func extractStringSlice(v any) ([]string, error) {
	arr, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("expected array, got %T", v)
	}
	out := make([]string, 0, len(arr))
	for _, elem := range arr {
		s, ok := elem.(string)
		if !ok {
			return nil, fmt.Errorf("expected string element, got %T", elem)
		}
		out = append(out, s)
	}
	return out, nil
}
