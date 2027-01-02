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
	"github.com/fmind/uai/manifest"
	"github.com/fmind/uai/prompt"
	"github.com/fmind/uai/skill"
	"github.com/fmind/uai/surfaces/httpsec"
)

// ServerCardSchema is the SEP-2127 Final MCP Server Card JSON Schema URI.
const ServerCardSchema = "https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json"

// SkillsExtensionID is the SEP-2640 MCP Skills extension identifier.
const SkillsExtensionID = "io.modelcontextprotocol/skills"

// SupportedProtocolVersions returns the MCP protocol versions advertised and
// accepted by UAI (excluding deprecated 2024-11-05).
func SupportedProtocolVersions() []string {
	var out []string
	for _, v := range sdkmcp.SupportedProtocolVersions() {
		if v != "2024-11-05" {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		return []string{"2026-07-28", "2025-11-25"}
	}
	return out
}

// ServerOptions configures an MCP Server projected from a uai.App.
type ServerOptions struct {
	AllowMutations bool
	LocalTransport bool
	AllowedGroups  []string
	PublicURL      string
	ServerName     string
	AuthEnabled    bool
	Logger         *slog.Logger
	Redactor       *logx.Redactor
	Secrets        uai.SecretLookup
}

// Server wraps the configured official SDK *mcp.Server alongside metadata for
// pre-auth Server Cards, SEP-2640 skills, and HTTP mounting.
type Server struct {
	App            *uai.App
	SDK            *sdkmcp.Server
	AllowMutations bool
	LocalTransport bool
	AllowedGroups  []string
	PublicURL      string
	ServerName     string
	AuthEnabled    bool
	Logger         *slog.Logger
	Redactor       *logx.Redactor
	Secrets        uai.SecretLookup

	knownTools   map[string]*uai.Operation
	dryRunTools  map[string]*uai.Operation
	knownPrompts map[string]*prompt.Prompt
	skillBundle  *skill.Bundle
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
	allowedGroups, err := normalizeAndValidateGroups(app, opts.AllowedGroups, opts.LocalTransport)
	if err != nil {
		return nil, err
	}
	title := app.Title
	if title == "" {
		title = app.Name
	}
	instructions := fmt.Sprintf("Query %s tools cleanly with bounded limits and explicit fields.", title)
	if app.SkillFS != nil {
		instructions += fmt.Sprintf(" Read skill://%s/SKILL.md for workflows, auth rules, and domain quirks.", app.EffectiveSkillSlug())
	}

	caps := &sdkmcp.ServerCapabilities{Tools: &sdkmcp.ToolCapabilities{}}
	if app.SkillFS != nil {
		caps.Resources = &sdkmcp.ResourceCapabilities{}
		caps.AddExtension(SkillsExtensionID, map[string]any{}) //allow:dynamic-map MCP SDK AddExtension expects map[string]any
	}
	if app.PromptFS != nil {
		caps.Prompts = &sdkmcp.PromptCapabilities{}
	}
	privateDefault := opts.AuthEnabled || app.HasDeclaredSecrets()

	sdkSrv := sdkmcp.NewServer(
		&sdkmcp.Implementation{
			Name:        app.Name,
			Title:       title,
			Description: app.Description,
			Version:     app.Version,
			WebsiteURL:  app.Homepage,
		},
		&sdkmcp.ServerOptions{
			Instructions:              instructions,
			Capabilities:              caps,
			Logger:                    opts.Logger,
			SupportedProtocolVersions: SupportedProtocolVersions(),
			SetCacheable: func(ctx context.Context, _ sdkmcp.Request, c *sdkmcp.Cacheable) {
				c.TTLMs = 300_000
				if privateDefault || isAuthActive(ctx) {
					c.CacheScope = "private"
				} else {
					c.CacheScope = "public"
				}
			},
		},
	)

	srvName := strings.TrimSpace(opts.ServerName)
	if srvName == "" {
		srvName = manifest.DefaultServerName(app)
	}
	s := &Server{
		App:            app,
		SDK:            sdkSrv,
		AllowMutations: opts.AllowMutations,
		LocalTransport: opts.LocalTransport,
		AllowedGroups:  allowedGroups,
		PublicURL:      strings.TrimRight(strings.TrimSpace(opts.PublicURL), "/"),
		ServerName:     srvName,
		AuthEnabled:    opts.AuthEnabled,
		Logger:         opts.Logger,
		Redactor:       opts.Redactor,
		Secrets:        opts.Secrets,
		knownTools:     make(map[string]*uai.Operation),
		dryRunTools:    make(map[string]*uai.Operation),
		knownPrompts:   make(map[string]*prompt.Prompt),
	}

	s.registerTools()
	if err := s.registerSkillResources(); err != nil {
		return nil, err
	}
	if err := s.registerSkillsExtension(); err != nil {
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

type serverCardAuth struct {
	Type                   string `json:"type"`
	OAuthProtectedResource string `json:"oauthProtectedResource"`
}

type serverCardRemote struct {
	Type                      string          `json:"type"`
	URL                       string          `json:"url"`
	SupportedProtocolVersions []string        `json:"supportedProtocolVersions"`
	Authentication            *serverCardAuth `json:"authentication,omitempty"`
}

type serverCardCapabilities struct {
	Tools     bool `json:"tools"`
	Resources bool `json:"resources"`
	Prompts   bool `json:"prompts"`
	Skills    bool `json:"skills"`
}

type serverCardRepository struct {
	URL    string `json:"url"`
	Source string `json:"source"`
}

type serverCardDoc struct {
	Schema       string                 `json:"$schema"`
	Name         string                 `json:"name"`
	Title        string                 `json:"title"`
	Version      string                 `json:"version"`
	Description  string                 `json:"description"`
	WebsiteURL   string                 `json:"websiteUrl,omitzero"`
	Repository   *serverCardRepository  `json:"repository,omitempty"`
	Remotes      []serverCardRemote     `json:"remotes"`
	Capabilities serverCardCapabilities `json:"capabilities"`
}

// RenderServerCard renders static SEP-2127 Final pre-auth metadata for
// /mcp/server-card and /.well-known/mcp/server-card.json using an explicitly
// configured publicBaseURL (never r.Host).
func (s *Server) RenderServerCard(publicBaseURL string) ([]byte, error) {
	base := strings.TrimRight(strings.TrimSpace(publicBaseURL), "/")
	if base == "" {
		base = s.PublicURL
	}
	if base == "" {
		return nil, uai.UsageError("explicit --public-url is required for MCP Server Card")
	}
	versions := SupportedProtocolVersions()
	title := s.App.Title
	if title == "" {
		title = s.App.Name
	}
	remote := serverCardRemote{
		Type:                      "streamable-http",
		URL:                       base + "/mcp",
		SupportedProtocolVersions: versions,
	}
	if s.AuthEnabled {
		remote.Authentication = &serverCardAuth{
			Type:                   "oauth2",
			OAuthProtectedResource: base + "/.well-known/oauth-protected-resource",
		}
	}
	card := serverCardDoc{
		Schema:      ServerCardSchema,
		Name:        s.ServerName,
		Title:       title,
		Version:     s.App.Version,
		Description: s.App.Description,
		WebsiteURL:  s.App.Homepage,
		Remotes:     []serverCardRemote{remote},
		Capabilities: serverCardCapabilities{
			Tools:     len(s.toolNames) > 0,
			Resources: len(s.resourceURIs) > 0,
			Prompts:   len(s.promptNames) > 0,
			Skills:    s.skillBundle != nil,
		},
	}
	if s.App.Repository != "" {
		card.Repository = &serverCardRepository{URL: s.App.Repository, Source: "github"}
	}
	raw, err := json.Marshal(card, json.Deterministic(true), jsontext.WithIndent("  "))
	if err != nil {
		return nil, uai.RuntimeError("marshal MCP server card", err)
	}
	return append(raw, '\n'), nil
}

func (s *Server) registerTools() {
	for _, op := range s.App.Operations() {
		if op.LocalOnly() && !s.LocalTransport {
			continue
		}
		if len(s.AllowedGroups) > 0 && !opMatchesAllowedGroups(op.ID(), s.AllowedGroups) {
			continue
		}
		ann := op.Annotations()
		toolName := formatToolName(s.App.Name, op.ID())
		if ann.ReadOnly || s.AllowMutations {
			inSchema := cloneInputSchemaForMCP(op)
			tool := &sdkmcp.Tool{
				Name:         toolName,
				Title:        op.Summary(),
				Description:  op.Summary(),
				InputSchema:  inSchema,
				OutputSchema: op.OutputSchema(),
				Annotations: &sdkmcp.ToolAnnotations{
					ReadOnlyHint:    ann.ReadOnly,
					DestructiveHint: new(ann.Destructive),
					IdempotentHint:  ann.Idempotent,
					OpenWorldHint:   new(ann.OpenWorld),
				},
			}
			s.knownTools[toolName] = op
			s.toolNames = append(s.toolNames, toolName)
			s.SDK.AddTool(tool, s.makeToolHandler(op, false))
		}
		if op.HasDryRun() && op.DryRunSchema() != nil {
			dryName := toolName + "_dry_run"
			dryTool := &sdkmcp.Tool{
				Name:         dryName,
				Title:        "Dry-run preview: " + op.Summary(),
				Description:  "Preview planned side effects without mutating state: " + op.Summary(),
				InputSchema:  op.InputSchema(),
				OutputSchema: op.DryRunSchema(),
				Annotations: &sdkmcp.ToolAnnotations{
					ReadOnlyHint:    true,
					DestructiveHint: new(false),
					IdempotentHint:  true,
					OpenWorldHint:   new(ann.OpenWorld),
				},
			}
			s.dryRunTools[dryName] = op
			s.toolNames = append(s.toolNames, dryName)
			s.SDK.AddTool(dryTool, s.makeToolHandler(op, true))
		}
	}
}

func (s *Server) makeToolHandler(op *uai.Operation, dryRun bool) sdkmcp.ToolHandler {
	return func(ctx context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		if !dryRun && !op.Annotations().ReadOnly && !s.AllowMutations {
			return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "mutating tool is disabled on this server"}
		}
		if err := checkTokenScopes(ctx, op.Auth().Scopes); err != nil {
			return s.errorToolResult(err), nil
		}
		args, fields, rpcErr := decodeMCPToolArgs(op, req, dryRun)
		if rpcErr != nil {
			return nil, rpcErr
		}
		callCtx := uai.WithLogger(uai.WithSecrets(ctx, s.Secrets), s.Logger)
		if req.Session != nil && req.Params != nil {
			if tok := req.Params.GetProgressToken(); tok != nil {
				callCtx = uai.WithProgress(callCtx, func(current, total float64, message string) {
					_ = req.Session.NotifyProgress(ctx, &sdkmcp.ProgressNotificationParams{
						ProgressToken: tok,
						Progress:      current,
						Total:         total,
						Message:       uai.SanitizeUntrustedText(message),
					})
				})
			}
		}
		res, err := op.Invoke(callCtx, args, uai.InvokeOptions{DryRun: dryRun, Fields: fields})
		if err != nil {
			if uerr, ok := errors.AsType[*uai.Error](err); ok && uerr.Code == uai.CodeUsage && !uerr.OutputBudget {
				return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: formatInvalidParams(uerr.Envelope(s.redact))}
			}
			return s.errorToolResult(err), nil
		}
		compact, mErr := res.MarshalJSONBytes()
		if mErr != nil {
			return s.errorToolResult(mErr), nil
		}
		return &sdkmcp.CallToolResult{
			Content:           []sdkmcp.Content{&sdkmcp.TextContent{Text: string(compact)}},
			StructuredContent: res.Value,
		}, nil
	}
}

func decodeMCPToolArgs(op *uai.Operation, req *sdkmcp.CallToolRequest, dryRun bool) (map[string]any, []string, error) { //allow:dynamic-map schema-less MCP JSON-RPC tool arguments
	args := map[string]any{} //allow:dynamic-map schema-less MCP JSON-RPC tool arguments
	if req.Params != nil && len(req.Params.Arguments) > 0 {
		decoded, err := uai.DecodeExactJSONObject(req.Params.Arguments)
		if err != nil {
			return nil, nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "invalid JSON arguments"}
		}
		args = decoded
	}
	if dryRun || !op.SupportsFields() {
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
	bundle, err := skill.Load(s.App.SkillFS, s.App.EffectiveSkillSlug())
	if err != nil {
		return err
	}
	s.skillBundle = bundle
	for _, f := range bundle.Files {
		uri := fmt.Sprintf("skill://%s/%s", bundle.Slug, f.Path)
		mimeType := skill.MIMETypeForPath(f.Path)
		content := string(f.Content)
		res := &sdkmcp.Resource{
			URI:         uri,
			Name:        f.Path,
			Description: bundle.Frontmatter.Description,
			MIMEType:    mimeType,
			Size:        f.Size,
		}
		s.resourceURIs = append(s.resourceURIs, uri)
		s.SDK.AddResource(res, func(_ context.Context, _ *sdkmcp.ReadResourceRequest) (*sdkmcp.ReadResourceResult, error) {
			return &sdkmcp.ReadResourceResult{
				Contents: []*sdkmcp.ResourceContents{{
					URI:      uri,
					MIMEType: mimeType,
					Text:     content,
				}},
			}, nil
		})
	}
	return nil
}

// SkillResourceMeta models one file resource in SEP-2640 skills/list and skills/get.
type SkillResourceMeta struct {
	URI      string `json:"uri"`
	Digest   string `json:"digest"`
	Size     int64  `json:"size"`
	MIMEType string `json:"mimeType"`
}

// SkillEntry models one skill record returned by SEP-2640 skills/list and skills/get.
type SkillEntry struct {
	URI         string              `json:"uri"`
	Frontmatter skill.Frontmatter   `json:"frontmatter"`
	Resources   []SkillResourceMeta `json:"resources"`
}

// ListSkillsParams defines parameters for SEP-2640 skills/list.
type ListSkillsParams struct {
	sdkmcp.ParamsBase
}

// ListSkillsResult defines the result payload for SEP-2640 skills/list.
type ListSkillsResult struct {
	sdkmcp.ResultBase

	ResultType string       `json:"resultType"`
	Skills     []SkillEntry `json:"skills"`
}

// GetSkillParams defines parameters for SEP-2640 skills/get.
type GetSkillParams struct {
	sdkmcp.ParamsBase

	URI string `json:"uri"`
}

// GetSkillResult defines the result payload for SEP-2640 skills/get.
type GetSkillResult struct {
	sdkmcp.ResultBase

	SkillEntry
}

func (s *Server) registerSkillsExtension() error {
	if s.skillBundle == nil {
		return nil
	}
	entry := s.buildSkillEntry()
	if err := sdkmcp.AddReceivingCustomMethod(s.SDK, "skills/list", func(_ context.Context, _ *sdkmcp.ServerSession, _ *ListSkillsParams) (*ListSkillsResult, error) {
		return &ListSkillsResult{
			ResultType: "complete",
			Skills:     []SkillEntry{entry},
		}, nil
	}); err != nil {
		return err
	}
	return sdkmcp.AddReceivingCustomMethod(s.SDK, "skills/get", func(_ context.Context, _ *sdkmcp.ServerSession, params *GetSkillParams) (*GetSkillResult, error) {
		if params == nil || (params.URI != entry.URI && params.URI != entry.URI+"/SKILL.md") {
			return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "unknown skill URI"}
		}
		return &GetSkillResult{SkillEntry: entry}, nil
	})
}

func (s *Server) buildSkillEntry() SkillEntry {
	b := s.skillBundle
	resources := make([]SkillResourceMeta, 0, len(b.Files))
	for _, f := range b.Files {
		resources = append(resources, SkillResourceMeta{
			URI:      fmt.Sprintf("skill://%s/%s", b.Slug, f.Path),
			Digest:   f.SHA256,
			Size:     f.Size,
			MIMEType: skill.MIMETypeForPath(f.Path),
		})
	}
	return SkillEntry{
		URI:         "skill://" + b.Slug,
		Frontmatter: b.Frontmatter,
		Resources:   resources,
	}
}

func (s *Server) registerPrompts() error {
	if s.App.PromptFS == nil {
		return nil
	}
	cat, err := prompt.Load(s.App.PromptFS)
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
		if _, isDry := s.dryRunTools[callReq.Params.Name]; isDry {
			return nil
		}
		op, exists := s.knownTools[callReq.Params.Name]
		if !exists {
			return &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "unknown tool: " + callReq.Params.Name}
		}
		if !op.Annotations().ReadOnly && !s.AllowMutations {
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
	p, ok := contextPrincipal(ctx)
	if !ok {
		if isAuthActive(ctx) {
			return uai.AuthError("missing authenticated token info", "")
		}
		return nil
	}
	for _, scope := range required {
		if !slices.Contains(p.Scopes, scope) {
			return uai.ForbiddenError("insufficient OAuth scope for operation")
		}
	}
	return nil
}

func contextPrincipal(ctx context.Context) (httpsec.Principal, bool) {
	if p, ok := httpsec.PrincipalFromContext(ctx); ok {
		return p, true
	}
	if ti := auth.TokenInfoFromContext(ctx); ti != nil {
		return httpsec.Principal{
			ID:         ti.UserID,
			Scopes:     ti.Scopes,
			Expiration: ti.Expiration,
		}, true
	}
	return httpsec.Principal{}, false
}

func cloneInputSchemaForMCP(op *uai.Operation) *jsonschema.Schema {
	inSchema := op.InputSchema()
	if !op.SupportsFields() || inSchema == nil {
		return inSchema
	}
	cp := *inSchema
	props := make(map[string]*jsonschema.Schema, len(inSchema.Properties)+1)
	maps.Copy(props, inSchema.Properties)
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

func normalizeAndValidateGroups(app *uai.App, raw []string, localTransport bool) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var groups []string
	seen := make(map[string]struct{}, len(raw))
	for _, entry := range raw {
		for part := range strings.SplitSeq(entry, ",") {
			clean := strings.Trim(strings.TrimSpace(part), ".")
			if clean == "" {
				continue
			}
			if _, dup := seen[clean]; dup {
				continue
			}
			seen[clean] = struct{}{}
			groups = append(groups, clean)
		}
	}
	if len(groups) == 0 {
		return nil, nil
	}
	ops := app.Operations()
	for _, g := range groups {
		matched := false
		for _, op := range ops {
			if op.LocalOnly() && !localTransport {
				continue
			}
			if op.ID() == g || strings.HasPrefix(op.ID(), g+".") {
				matched = true
				break
			}
		}
		if !matched {
			return nil, uai.UsageError(fmt.Sprintf("unknown MCP group %q", g))
		}
	}
	return groups, nil
}

func opMatchesAllowedGroups(opID string, groups []string) bool {
	for _, g := range groups {
		if opID == g || strings.HasPrefix(opID, g+".") {
			return true
		}
	}
	return false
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
