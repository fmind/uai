// Package httpapi implements the curated api-agent HTTP surface directly on
// Go stdlib net/http.ServeMux and google/jsonschema-go, emitting OpenAPI 3.1.0,
// RFC 9457 Problem Details, /llms.txt, and auth-aware .well-known discovery
// with zero urfave/cli/v3 or cross-transport imports.
package httpapi

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/fmind/uai"
	"github.com/fmind/uai/httpsec"
	"github.com/fmind/uai/logx"
	"github.com/fmind/uai/prompt"
	"github.com/fmind/uai/skill"
	"github.com/fmind/uai/transport/utcp"
)

// DefaultMaxRequestBodyBytes caps inbound HTTP JSON bodies at 1 MiB.
const DefaultMaxRequestBodyBytes int64 = 1 << 20

// Principal identifies an authenticated HTTP caller returned by AuthVerifier.
type Principal struct {
	ID     string
	Scopes []string
}

// AuthVerifier validates inbound HTTP credentials and returns caller Principal.
type AuthVerifier func(ctx context.Context, r *http.Request) (Principal, error)

// HTTPMount allows external protocol handlers (such as transport/mcp and its
// Server Card or RFC 9728 metadata) to co-mount on api-agent without import cycles.
type HTTPMount struct {
	Pattern                string
	Handler                http.Handler
	PreAuth                bool
	SkipRateLimit          bool
	CatalogAnchor          string
	CatalogServiceDesc     string
	CatalogServiceDescType string
	LLMsTitle              string
	LLMsHref               string
}

// Config configures the api-agent HTTP handler.
type Config struct {
	ListenAddr          string
	AllowedHosts        []string
	AllowedOrigins      []string
	PublicURL           string
	AllowMutations      bool
	MaxRequestBodyBytes int64
	AuthVerifier        AuthVerifier
	AuthServers         []string
	RequiredScopes      []string
	TrustedProxies      []netip.Prefix
	IdempotencyStore    IdempotencyStore
	RateLimiter         RateLimiter
	ExternalMiddleware  func(http.Handler) http.Handler
	Mounts              []HTTPMount
	Logger              *slog.Logger
	Redactor            *logx.Redactor
	Secrets             uai.SecretLookup
}

type server struct {
	app           *uai.App
	cfg           Config
	skillBundle   *skill.Bundle
	promptCatalog *prompt.Catalog
	openAPIBytes  []byte
	utcpBytes     []byte
	errorSchema   []byte
	inFlightMu    sync.Mutex
	inFlight      map[string]struct{}
}

// NewHandler constructs the hardened api-agent http.Handler from app and cfg.
func NewHandler(app *uai.App, cfg Config) (http.Handler, error) {
	if err := app.Validate(); err != nil {
		return nil, err
	}
	if err := validateConfig(app, &cfg); err != nil {
		return nil, err
	}
	s := &server{app: app, cfg: cfg, inFlight: make(map[string]struct{})}
	if app.SkillFS != nil {
		b, err := skill.Load(app.SkillFS, app.Name)
		if err != nil {
			return nil, err
		}
		s.skillBundle = b
	}
	if app.PromptsFS != nil {
		cat, err := prompt.Load(app.PromptsFS)
		if err != nil {
			return nil, err
		}
		s.promptCatalog = cat
	}
	oaBytes, err := buildOpenAPI310(app, cfg, s.promptCatalog != nil)
	if err != nil {
		return nil, err
	}
	s.openAPIBytes = oaBytes

	utcpBytes, err := utcp.GenerateManual(app, s.effectivePublicBase(), cfg.AllowMutations)
	if err != nil {
		return nil, err
	}
	s.utcpBytes = utcpBytes

	errSchema, _, err := uai.ErrorSchema()
	if err != nil {
		return nil, err
	}
	errBytes, err := marshalPretty(errSchema)
	if err != nil {
		return nil, err
	}
	s.errorSchema = errBytes

	mux := http.NewServeMux()
	s.registerRoutes(mux)

	handler := s.wrapProblemFallback(mux)
	if cfg.ExternalMiddleware != nil {
		handler = cfg.ExternalMiddleware(handler)
	}
	effectiveHosts := httpsec.AutoAllowPublicHost(cfg.AllowedHosts, cfg.PublicURL)
	handler = httpsec.RejectCompressed(handler)
	handler = httpsec.GuardHostAndOriginWithOptions(httpsec.GuardOptions{
		AllowedHosts:   effectiveHosts,
		AllowedOrigins: cfg.AllowedOrigins,
	}, handler)
	handler = httpsec.PropagateTraceparent(handler)
	handler = httpsec.BaselineHeadersMiddleware(handler)
	return handler, nil
}

func validateConfig(app *uai.App, cfg *Config) error {
	if cfg.MaxRequestBodyBytes <= 0 {
		cfg.MaxRequestBodyBytes = DefaultMaxRequestBodyBytes
	}
	cfg.PublicURL = strings.TrimRight(strings.TrimSpace(cfg.PublicURL), "/")
	if cfg.ListenAddr != "" && !httpsec.IsLoopbackListen(cfg.ListenAddr) && cfg.AuthVerifier == nil {
		if nonLoopbackRequiresAuth(app, cfg) {
			return uai.AuthError("non-loopback api-agent with secrets, mutations, or gated mounts requires AuthVerifier", "bind to 127.0.0.1 or configure AuthVerifier")
		}
	}
	return nil
}

func nonLoopbackRequiresAuth(app *uai.App, cfg *Config) bool {
	if cfg.AllowMutations {
		return true
	}
	for _, orig := range app.Origins {
		if orig.SecretName != "" {
			return true
		}
	}
	for _, op := range app.Operations() {
		if op.Auth.Mode == uai.AuthRequired || len(op.Auth.Secrets) > 0 {
			return true
		}
	}
	for _, m := range cfg.Mounts {
		if !m.PreAuth && m.Handler != nil {
			return true
		}
	}
	return false
}

func (s *server) registerRoutes(mux *http.ServeMux) {
	// Pre-auth liveness endpoint (never calls upstream dependencies).
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		writeOKJSON(w, map[string]any{
			"status":  "ok",
			"service": s.app.Name,
			"version": s.app.Version,
		})
	})

	// Discovery, schema, prompt, and operation routes are auth-gated when AuthVerifier is set.
	mux.Handle("GET /{$}", s.gated(http.HandlerFunc(s.handleRoot)))
	mux.Handle("GET /openapi.json", s.gated(http.HandlerFunc(s.handleOpenAPI)))
	mux.Handle("GET /schemas/error.json", s.gated(http.HandlerFunc(s.handleErrorSchema)))
	mux.Handle("GET /schemas/{op}", s.gated(http.HandlerFunc(s.handleOpSchema)))
	mux.Handle("GET /llms.txt", s.gated(http.HandlerFunc(s.handleLLMsTxt)))
	mux.Handle("GET /.well-known/api-catalog", s.gated(http.HandlerFunc(s.handleAPICatalog)))
	mux.Handle("GET /.well-known/ai-catalog.json", s.gated(http.HandlerFunc(s.handleAICatalog)))
	mux.Handle("GET /.well-known/utcp", s.gated(http.HandlerFunc(s.handleUTCP)))

	if s.skillBundle != nil {
		slug := s.skillBundle.Slug
		mux.Handle("GET /.well-known/agent-skills/index.json", s.gated(http.HandlerFunc(s.handleSkillIndex)))
		mux.Handle("GET /.well-known/agent-skills/"+slug+"/SKILL.md", s.gated(http.HandlerFunc(s.handleSkillMD)))
		mux.Handle("GET /.well-known/agent-skills/"+slug+"/skill.tar.gz", s.gated(http.HandlerFunc(s.handleSkillArchive)))
	}
	if s.promptCatalog != nil {
		mux.Handle("GET /v1/prompts", s.gated(http.HandlerFunc(s.handlePromptList)))
		mux.Handle("GET /v1/prompts/{name}", s.gated(http.HandlerFunc(s.handlePromptGet)))
		mux.Handle("POST /v1/prompts/{name}/render", s.gated(http.HandlerFunc(s.handlePromptRender)))
	}
	for _, op := range s.app.Operations() {
		if op.HTTPPath == "" {
			continue
		}
		if !op.Annotations.ReadOnly && !s.cfg.AllowMutations {
			continue
		}
		pattern := op.HTTPMethod + " " + op.HTTPPath
		mux.Handle(pattern, s.gated(s.makeOpHandler(op)))
	}
	hasPRM := false
	for _, m := range s.cfg.Mounts {
		if m.Pattern == "" || m.Handler == nil {
			continue
		}
		if strings.Contains(m.Pattern, "/.well-known/oauth-protected-resource") {
			hasPRM = true
		}
		h := m.Handler
		if !m.SkipRateLimit && s.cfg.RateLimiter != nil {
			h = s.rateLimitMiddleware(h)
		}
		if !m.PreAuth && s.cfg.AuthVerifier != nil {
			h = s.authMiddleware(h)
		}
		mux.Handle(m.Pattern, h)
	}
	if !hasPRM && s.cfg.AuthVerifier != nil && s.cfg.PublicURL != "" && len(s.cfg.AuthServers) > 0 {
		mux.HandleFunc("GET /.well-known/oauth-protected-resource", s.handleOAuthProtectedResource)
	}
}

func (s *server) gated(next http.Handler) http.Handler {
	h := next
	if s.cfg.RateLimiter != nil {
		h = s.rateLimitMiddleware(h)
	}
	if s.cfg.AuthVerifier != nil {
		h = s.authMiddleware(h)
	}
	return h
}

func (s *server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, err := s.cfg.AuthVerifier(r.Context(), r)
		if err != nil {
			if s.cfg.PublicURL != "" {
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s/.well-known/oauth-protected-resource"`, s.cfg.PublicURL))
			}
			s.writeProblem(w, uai.AuthError("authentication required", "provide a valid Bearer token"))
			return
		}
		httpsec.SetPrivateNoStore(w)
		ctx := withPrincipal(r.Context(), principal)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *server) makeOpHandler(op *uai.Operation) http.Handler {
	core := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawInput, err := s.extractOpInput(w, r, op)
		if err != nil {
			s.writeProblem(w, err)
			return
		}
		dryRun := strings.EqualFold(r.URL.Query().Get("dry_run"), "true")
		fields := splitCSV(r.URL.Query().Get("fields"))
		maxBytes, err := parseMaxBytesQuery(r.URL.Query().Get("max_bytes"))
		if err != nil {
			s.writeProblem(w, err)
			return
		}

		callCtx := uai.WithLogger(uai.WithSecrets(r.Context(), s.cfg.Secrets), s.cfg.Logger)
		res, meta, err := op.Invoke(callCtx, rawInput, uai.InvokeOptions{
			DryRun:           dryRun,
			Fields:           fields,
			MaxResponseBytes: maxBytes,
		})
		if err != nil {
			s.writeProblem(w, err)
			return
		}
		authenticated := s.cfg.AuthVerifier != nil || op.Auth.Mode == uai.AuthRequired || meta.Authenticated
		applyResponseMetaHeaders(w, meta, authenticated, s.cfg.AuthVerifier != nil)
		writeOKJSON(w, res)
	})

	handler := http.Handler(core)
	if op.HTTPMethod == http.MethodPost && !op.Annotations.ReadOnly && s.cfg.IdempotencyStore != nil {
		handler = s.idempotencyMiddleware(handler)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !op.Annotations.ReadOnly && !s.cfg.AllowMutations {
			s.writeProblem(w, uai.ForbiddenError("mutating operations are disabled on this server"))
			return
		}
		if err := s.checkScopes(r.Context(), op.Auth.Scopes); err != nil {
			s.writeProblem(w, err)
			return
		}
		handler.ServeHTTP(w, r)
	})
}

func parseMaxBytesQuery(raw string) (int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, nil
	}
	v, err := strconv.Atoi(trimmed)
	if err != nil || v <= 0 {
		return 0, uai.UsageError("max_bytes query parameter must be a positive integer",
			uai.FieldError{Pointer: "/max_bytes", Message: "must be a positive integer"})
	}
	return v, nil
}

func (s *server) extractOpInput(w http.ResponseWriter, r *http.Request, op *uai.Operation) (map[string]any, error) {
	in := make(map[string]any)
	pathSet := make(map[string]struct{}, len(op.PathParams))
	for _, p := range op.PathParams {
		pathSet[p] = struct{}{}
		var prop *jsonschema.Schema
		if op.InputSchema != nil {
			prop = op.InputSchema.Properties[p]
		}
		coerced, err := coerceQueryValue(prop, []string{r.PathValue(p)})
		if err != nil {
			return nil, uai.UsageError("invalid path parameter", uai.FieldError{Pointer: "/" + p, Message: err.Error()})
		}
		in[p] = coerced
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		if err := bindQueryParams(in, r, op.InputSchema, pathSet); err != nil {
			return nil, err
		}
		return in, nil
	}
	if err := requireJSONContentType(r, r.ContentLength != 0); err != nil {
		return nil, err
	}
	raw, err := readBoundedBody(w, r.Body, s.cfg.MaxRequestBodyBytes)
	if err != nil {
		return nil, err
	}
	if len(bytesTrimSpace(raw)) > 0 {
		bodyObj, err := uai.DecodeExactJSONObject(raw)
		if err != nil {
			return nil, uai.UsageError("invalid JSON request body")
		}
		for k, v := range bodyObj {
			if _, isPath := pathSet[k]; !isPath {
				in[k] = v
			}
		}
	}
	return in, nil
}

func requireJSONContentType(r *http.Request, requireHeader bool) error {
	rawCT := strings.TrimSpace(r.Header.Get("Content-Type"))
	if rawCT == "" {
		if requireHeader {
			return uai.UsageError("Content-Type: application/json is required").WithHTTPStatus(http.StatusUnsupportedMediaType)
		}
		return nil
	}
	media, _, err := mime.ParseMediaType(rawCT)
	if err != nil || !strings.EqualFold(media, "application/json") {
		return uai.UsageError("Content-Type must be application/json").WithHTTPStatus(http.StatusUnsupportedMediaType)
	}
	return nil
}

func readBoundedBody(w http.ResponseWriter, body io.ReadCloser, maxBytes int64) ([]byte, error) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, body, maxBytes))
	if err != nil {
		if _, isMax := errors.AsType[*http.MaxBytesError](err); isMax {
			return nil, uai.UsageError("request body exceeds maximum byte limit").WithHTTPStatus(http.StatusRequestEntityTooLarge)
		}
		return nil, uai.IOError("read request body", err)
	}
	return raw, nil
}

func bindQueryParams(dst map[string]any, r *http.Request, schema *jsonschema.Schema, pathSet map[string]struct{}) error {
	q := r.URL.Query()
	for key, vals := range q {
		if key == "fields" || key == "dry_run" || key == "max_bytes" {
			continue
		}
		if _, isPath := pathSet[key]; isPath {
			continue
		}
		if bindBracketQueryParam(dst, key, vals, schema) {
			continue
		}
		var prop *jsonschema.Schema
		if schema != nil {
			prop = schema.Properties[key]
		}
		coerced, err := coerceQueryValue(prop, vals)
		if err != nil {
			return uai.UsageError("invalid query parameter", uai.FieldError{Pointer: "/" + key, Message: err.Error()})
		}
		dst[key] = coerced
	}
	return nil
}

func bindBracketQueryParam(dst map[string]any, key string, vals []string, schema *jsonschema.Schema) bool {
	if schema == nil {
		return false
	}
	base, subKey, ok := parseBracketQueryKey(key)
	if !ok {
		return false
	}
	prop := schema.Properties[base]
	if prop == nil || schemaEffectiveType(prop) != "object" {
		return false
	}
	obj, _ := dst[base].(map[string]any)
	if obj == nil {
		obj = make(map[string]any)
		dst[base] = obj
	}
	if len(vals) > 0 {
		obj[subKey] = vals[len(vals)-1]
	}
	return true
}

func parseBracketQueryKey(key string) (base, sub string, ok bool) {
	openIdx := strings.IndexByte(key, '[')
	if openIdx <= 0 || !strings.HasSuffix(key, "]") {
		return "", "", false
	}
	sub = key[openIdx+1 : len(key)-1]
	if sub == "" {
		return "", "", false
	}
	return key[:openIdx], sub, true
}

func schemaEffectiveType(prop *jsonschema.Schema) string {
	if prop == nil {
		return "string"
	}
	if prop.Type != "" {
		return prop.Type
	}
	for _, t := range prop.Types {
		if t != "null" {
			return t
		}
	}
	return "string"
}

func coerceQueryValue(prop *jsonschema.Schema, vals []string) (any, error) {
	if len(vals) == 0 {
		return "", nil
	}
	switch schemaEffectiveType(prop) {
	case "integer":
		return strconv.ParseInt(vals[0], 10, 64)
	case "number":
		return strconv.ParseFloat(vals[0], 64)
	case "boolean":
		return strconv.ParseBool(vals[0])
	case "array":
		var itemSchema *jsonschema.Schema
		if prop != nil {
			itemSchema = prop.Items
		}
		out := make([]any, 0, len(vals))
		for _, v := range vals {
			elem, err := coerceQueryValue(itemSchema, []string{v})
			if err != nil {
				return nil, err
			}
			out = append(out, elem)
		}
		return out, nil
	case "object":
		return coerceObjectQueryValues(vals)
	default:
		return vals[0], nil
	}
}

func coerceObjectQueryValues(vals []string) (map[string]any, error) {
	if len(vals) == 1 && strings.HasPrefix(strings.TrimSpace(vals[0]), "{") {
		obj, err := uai.DecodeExactJSONObject([]byte(vals[0]))
		if err != nil {
			return nil, errors.New("must be a JSON object or key=value pairs")
		}
		return obj, nil
	}
	out := make(map[string]any, len(vals))
	for _, raw := range vals {
		k, v, ok := strings.Cut(raw, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return nil, errors.New("must be a JSON object or key=value pairs")
		}
		out[strings.TrimSpace(k)] = v
	}
	return out, nil
}

func (s *server) handleOpenAPI(w http.ResponseWriter, _ *http.Request) {
	s.setDiscoveryLinks(w)
	w.Header().Set("Content-Type", "application/openapi+json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(s.openAPIBytes)
}

func (s *server) handleErrorSchema(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/schema+json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(s.errorSchema)
}

func (s *server) handleRoot(w http.ResponseWriter, r *http.Request) {
	w.Header().Add("Vary", "Accept")
	s.setDiscoveryLinks(w)
	if acceptsMarkdown(r.Header.Get("Accept")) {
		s.handleLLMsTxt(w, r)
		return
	}
	base := s.effectivePublicBase()
	links := map[string]string{
		"openapi":     base + "/openapi.json",
		"llms":        base + "/llms.txt",
		"api_catalog": base + "/.well-known/api-catalog",
		"ai_catalog":  base + "/.well-known/ai-catalog.json",
		"utcp":        base + "/.well-known/utcp",
		"health":      base + "/health",
	}
	if s.skillBundle != nil {
		links["agent_skills"] = base + "/.well-known/agent-skills/index.json"
	}
	for _, m := range s.cfg.Mounts {
		if m.CatalogAnchor != "" && m.CatalogServiceDesc != "" {
			key := strings.Trim(strings.ReplaceAll(m.CatalogAnchor, "/", "_"), "_")
			links[key] = base + m.CatalogServiceDesc
		}
	}
	writeOKJSON(w, map[string]any{
		"service":     s.app.Name,
		"version":     s.app.Version,
		"description": s.app.Description,
		"links":       links,
	})
}

func acceptsMarkdown(accept string) bool {
	for part := range strings.SplitSeq(accept, ",") {
		media, _, _ := strings.Cut(part, ";")
		if strings.EqualFold(strings.TrimSpace(media), "text/markdown") {
			return true
		}
	}
	return false
}

func (s *server) handleOpSchema(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSuffix(r.PathValue("op"), ".json")
	op, ok := s.app.Operation(id)
	if !ok || (!op.Annotations.ReadOnly && !s.cfg.AllowMutations) {
		s.writeProblem(w, uai.NotFoundError("operation schema not found"))
		return
	}
	doc := map[string]any{
		"$schema":       uai.JSONSchema202012,
		"id":            op.ID,
		"input_schema":  op.InputSchema,
		"output_schema": op.OutputSchema,
	}
	if op.DryRunSchema != nil {
		doc["dry_run_schema"] = op.DryRunSchema
	}
	w.Header().Set("Content-Type", "application/schema+json; charset=utf-8")
	writeOKJSON(w, doc)
}

func (s *server) handleLLMsTxt(w http.ResponseWriter, _ *http.Request) {
	s.setDiscoveryLinks(w)
	var b strings.Builder
	title := s.app.Title
	if title == "" {
		title = s.app.Name
	}
	fmt.Fprintf(&b, "# %s\n\n> %s\n\n## Discovery\n\n", title, s.app.Description)
	fmt.Fprintf(&b, "- [OpenAPI 3.1.0](/openapi.json)\n")
	fmt.Fprintf(&b, "- [API Catalog (RFC 9727)](/.well-known/api-catalog)\n")
	fmt.Fprintf(&b, "- [AI Catalog](/.well-known/ai-catalog.json)\n")
	fmt.Fprintf(&b, "- [UTCP Manual](/.well-known/utcp)\n")
	if s.skillBundle != nil {
		fmt.Fprintf(&b, "- [Agent Skills Index](/.well-known/agent-skills/index.json)\n")
	}
	for _, m := range s.cfg.Mounts {
		if m.LLMsTitle != "" && m.LLMsHref != "" {
			fmt.Fprintf(&b, "- [%s](%s)\n", m.LLMsTitle, m.LLMsHref)
		}
	}
	fmt.Fprintf(&b, "\n## Operations\n\n")
	for _, op := range s.app.Operations() {
		if !op.Annotations.ReadOnly && !s.cfg.AllowMutations {
			continue
		}
		fmt.Fprintf(&b, "- `%s %s` (`%s`): %s\n", op.HTTPMethod, op.HTTPPath, op.ID, op.Summary)
	}
	if s.promptCatalog != nil && len(s.promptCatalog.Prompts()) > 0 {
		fmt.Fprintf(&b, "\n## Prompts\n\n")
		for _, p := range s.promptCatalog.Prompts() {
			fmt.Fprintf(&b, "- `%s`: %s\n", p.Meta.Name, p.Meta.Description)
		}
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, b.String())
}

func (s *server) handleAICatalog(w http.ResponseWriter, _ *http.Request) {
	base := s.effectivePublicBase()
	type resource struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	}
	resources := []resource{
		{Type: "application/openapi+json", URL: base + "/openapi.json"},
		{Type: "application/utcp+json", URL: base + "/.well-known/utcp"},
	}
	if s.skillBundle != nil {
		resources = append(resources, resource{Type: "application/agent-skills-index+json", URL: base + "/.well-known/agent-skills/index.json"})
	}
	for _, m := range s.cfg.Mounts {
		if m.CatalogServiceDesc != "" {
			typ := m.CatalogServiceDescType
			if typ == "" {
				typ = "application/json"
			}
			resources = append(resources, resource{Type: typ, URL: base + m.CatalogServiceDesc})
		}
	}
	raw, err := marshalPretty(map[string]any{
		"service":     s.app.Name,
		"version":     s.app.Version,
		"description": s.app.Description,
		"resources":   resources,
	})
	if err != nil {
		s.writeProblem(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *server) handleUTCP(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(s.utcpBytes)
}

func (s *server) handleOAuthProtectedResource(w http.ResponseWriter, _ *http.Request) {
	doc := map[string]any{
		"resource":              s.cfg.PublicURL,
		"authorization_servers": slices.Clone(s.cfg.AuthServers),
	}
	if len(s.cfg.RequiredScopes) > 0 {
		doc["scopes_supported"] = slices.Clone(s.cfg.RequiredScopes)
	}
	raw, err := marshalPretty(doc)
	if err != nil {
		s.writeProblem(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *server) handleAPICatalog(w http.ResponseWriter, _ *http.Request) {
	base := s.effectivePublicBase()
	type href struct {
		Href string `json:"href"`
		Type string `json:"type,omitempty"`
	}
	type entry struct {
		Anchor      string `json:"anchor"`
		Item        []href `json:"item,omitempty"`
		ServiceDesc []href `json:"service-desc,omitempty"`
		DescribedBy []href `json:"describedby,omitempty"`
		Status      []href `json:"status,omitempty"`
	}
	items := []href{{Href: base + "/v1"}}
	entries := []entry{
		{
			Anchor:      base + "/.well-known/api-catalog",
			Item:        items,
			ServiceDesc: []href{{Href: base + "/openapi.json", Type: "application/openapi+json"}},
			DescribedBy: []href{{Href: base + "/llms.txt", Type: "text/markdown"}},
			Status:      []href{{Href: base + "/health", Type: "application/json"}},
		},
	}
	for _, m := range s.cfg.Mounts {
		if m.CatalogAnchor == "" {
			continue
		}
		entries[0].Item = append(entries[0].Item, href{Href: base + m.CatalogAnchor})
		if m.CatalogServiceDesc != "" {
			entries = append(entries, entry{
				Anchor:      base + m.CatalogAnchor,
				ServiceDesc: []href{{Href: base + m.CatalogServiceDesc, Type: m.CatalogServiceDescType}},
				Status:      []href{{Href: base + "/health", Type: "application/json"}},
			})
		}
	}
	raw, err := marshalPretty(map[string]any{"linkset": entries})
	if err != nil {
		s.writeProblem(w, err)
		return
	}
	w.Header().Set("Content-Type", `application/linkset+json; profile="https://www.rfc-editor.org/info/rfc9727"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *server) handleSkillIndex(w http.ResponseWriter, _ *http.Request) {
	idx, err := s.skillBundle.DiscoveryIndex(s.effectivePublicBase())
	if err != nil {
		s.writeProblem(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(idx)
}

func (s *server) handleSkillMD(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(s.skillBundle.SkillMD)
}

func (s *server) handleSkillArchive(w http.ResponseWriter, _ *http.Request) {
	arch, _, err := s.skillBundle.DeterministicArchive()
	if err != nil {
		s.writeProblem(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.tar.gz"`, s.skillBundle.Slug))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(arch)
}

func (s *server) handlePromptList(w http.ResponseWriter, r *http.Request) {
	all := s.promptCatalog.Prompts()
	offset := 0
	if rawCursor := strings.TrimSpace(r.URL.Query().Get("cursor")); rawCursor != "" {
		n, err := strconv.Atoi(rawCursor)
		if err != nil || n < 0 || n > len(all) {
			s.writeProblem(w, uai.UsageError("invalid prompt pagination cursor", uai.FieldError{Pointer: "/cursor", Message: "must be a valid non-negative offset"}))
			return
		}
		offset = n
	}
	limit := len(all)
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		n, err := strconv.Atoi(rawLimit)
		if err != nil || n <= 0 {
			s.writeProblem(w, uai.UsageError("invalid prompt pagination limit", uai.FieldError{Pointer: "/limit", Message: "must be a positive integer"}))
			return
		}
		limit = n
	}
	end := min(offset+limit, len(all))
	list := make([]prompt.Frontmatter, 0, end-offset)
	for _, p := range all[offset:end] {
		list = append(list, p.Meta)
	}
	resp := map[string]any{
		"prompts":   list,
		"limit":     limit,
		"truncated": end < len(all),
	}
	if end < len(all) {
		resp["next_cursor"] = strconv.Itoa(end)
	}
	writeOKJSON(w, resp)
}

func (s *server) handlePromptGet(w http.ResponseWriter, r *http.Request) {
	p, ok := s.promptCatalog.Get(r.PathValue("name"))
	if !ok {
		s.writeProblem(w, uai.NotFoundError("prompt not found"))
		return
	}
	writeOKJSON(w, map[string]any{
		"meta":   p.Meta,
		"body":   p.Body,
		"schema": p.Schema,
	})
}

func (s *server) handlePromptRender(w http.ResponseWriter, r *http.Request) {
	if err := requireJSONContentType(r, true); err != nil {
		s.writeProblem(w, err)
		return
	}
	p, ok := s.promptCatalog.Get(r.PathValue("name"))
	if !ok {
		s.writeProblem(w, uai.NotFoundError("prompt not found"))
		return
	}
	raw, err := readBoundedBody(w, r.Body, s.cfg.MaxRequestBodyBytes)
	if err != nil {
		s.writeProblem(w, err)
		return
	}
	args := map[string]string{}
	if len(bytesTrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &args); err != nil {
			s.writeProblem(w, uai.UsageError("invalid JSON argument map"))
			return
		}
	}
	rendered, err := p.Render(args)
	if err != nil {
		s.writeProblem(w, err)
		return
	}
	writeOKJSON(w, map[string]any{"name": p.Meta.Name, "rendered": rendered})
}

func (s *server) setDiscoveryLinks(w http.ResponseWriter) {
	w.Header().Set("Link", `</.well-known/api-catalog>; rel="api-catalog"; type="application/linkset+json", </.well-known/ai-catalog.json>; rel="describedby"; type="application/json", </llms.txt>; rel="describedby"; type="text/markdown", </openapi.json>; rel="service-desc"; type="application/openapi+json"`)
}

func (s *server) effectivePublicBase() string {
	if s.cfg.PublicURL != "" {
		return s.cfg.PublicURL
	}
	addr := strings.TrimSpace(s.cfg.ListenAddr)
	if addr == "" {
		return "http://127.0.0.1:8080"
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "http://" + addr
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	if port == "" || port == "0" {
		port = "8080"
	}
	return "http://" + net.JoinHostPort(host, port)
}

func (s *server) wrapProblemFallback(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pw := &problemFallbackWriter{ResponseWriter: w, srv: s}
		next.ServeHTTP(pw, r)
	})
}

type problemFallbackWriter struct {
	http.ResponseWriter

	srv         *server
	intercepted bool
}

func (p *problemFallbackWriter) WriteHeader(status int) {
	ct := strings.ToLower(p.Header().Get("Content-Type"))
	if (status == http.StatusNotFound || status == http.StatusMethodNotAllowed) && (ct == "" || strings.HasPrefix(ct, "text/plain")) {
		p.intercepted = true
		p.Header().Del("Content-Length")
		if status == http.StatusMethodNotAllowed {
			p.srv.writeProblem(p.ResponseWriter, uai.UsageError("method not allowed").WithHTTPStatus(http.StatusMethodNotAllowed))
			return
		}
		p.srv.writeProblem(p.ResponseWriter, uai.NotFoundError("route not found"))
		return
	}
	p.ResponseWriter.WriteHeader(status)
}

func (p *problemFallbackWriter) Write(b []byte) (int, error) {
	if p.intercepted {
		return len(b), nil
	}
	return p.ResponseWriter.Write(b)
}

func (p *problemFallbackWriter) Unwrap() http.ResponseWriter {
	return p.ResponseWriter
}

// WriteProblem writes a redacted RFC 9457 application/problem+json response
// for err so custom external surfaces share UAI's canonical HTTP error format.
func WriteProblem(w http.ResponseWriter, err error, logger *slog.Logger, redactor *logx.Redactor) {
	uerr := uai.NormalizeError(err)
	status := uerr.Code.HTTPStatus()
	switch {
	case uerr.HTTPStatus > 0:
		status = uerr.HTTPStatus
	case uerr.Code == uai.CodeUsage && len(uerr.FieldErrors) > 0:
		status = http.StatusUnprocessableEntity
	}
	if status >= 500 && logger != nil {
		logger.Error("api-agent server error", "status", status, "error_code", uerr.Code, "err", uerr.Cause)
	}
	var redactFn func(string) string
	if redactor != nil {
		redactFn = redactor.RedactString
	}
	env := uerr.Envelope(redactFn)
	if env.RetryAfterMS > 0 {
		secs := max(1, (env.RetryAfterMS+999)/1000)
		w.Header().Set("Retry-After", strconv.FormatInt(secs, 10))
	}
	prob := map[string]any{
		"type":       "urn:uai:error:" + string(env.ErrorCode),
		"title":      http.StatusText(status),
		"status":     status,
		"detail":     env.Message,
		"error_code": env.ErrorCode,
		"retryable":  env.Retryable,
	}
	if env.Hint != "" {
		prob["hint"] = env.Hint
	}
	if len(env.FieldErrors) > 0 {
		prob["field_errors"] = env.FieldErrors
	}
	raw, mErr := json.Marshal(prob, json.Deterministic(true))
	if mErr != nil {
		raw = []byte(`{"status":500,"error_code":"runtime_error","detail":"internal error"}`)
	}
	w.Header().Set("Content-Type", "application/problem+json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(append(raw, '\n'))
}

func (s *server) writeProblem(w http.ResponseWriter, err error) {
	WriteProblem(w, err, s.cfg.Logger, s.cfg.Redactor)
}

func (s *server) checkScopes(ctx context.Context, required []string) error {
	if len(required) == 0 || s.cfg.AuthVerifier == nil {
		return nil
	}
	p, ok := principalFromContext(ctx)
	if !ok {
		return uai.AuthError("authentication required", "")
	}
	for _, sc := range required {
		if !slices.Contains(p.Scopes, sc) {
			return uai.ForbiddenError("insufficient OAuth scope")
		}
	}
	return nil
}

func applyResponseMetaHeaders(w http.ResponseWriter, meta uai.ResponseMeta, authenticated, authMiddlewareSet bool) {
	if meta.UpstreamRateLimit != "" {
		w.Header().Set("Ratelimit", meta.UpstreamRateLimit)
	}
	if authenticated {
		if !authMiddlewareSet {
			httpsec.SetPrivateNoStore(w)
		}
		return
	}
	if meta.ETag != "" {
		w.Header().Set("ETag", meta.ETag)
	}
	if meta.CacheMaxAge > 0 {
		w.Header().Set("Cache-Control", fmt.Sprintf("public, max-age=%d", int(meta.CacheMaxAge.Seconds())))
	}
}

func writeOKJSON(w http.ResponseWriter, v any) {
	raw, err := json.Marshal(v, json.Deterministic(true))
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if w.Header().Get("Content-Type") == "" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(append(raw, '\n')) //nolint:gosec // G705: JSON-encoded payload with explicit application/json and X-Content-Type-Options: nosniff
}

func marshalPretty(v any) ([]byte, error) {
	raw, err := json.Marshal(v, json.Deterministic(true), jsontext.WithIndent("  "))
	if err != nil {
		return nil, uai.RuntimeError("marshal JSON document", err)
	}
	return append(raw, '\n'), nil
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for p := range strings.SplitSeq(raw, ",") {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func bytesTrimSpace(b []byte) []byte {
	return []byte(strings.TrimSpace(string(b)))
}

type principalCtxKey struct{}

func withPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalCtxKey{}, p)
}

func principalFromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalCtxKey{}).(Principal)
	return p, ok
}

// ErrInvalidPrincipal signals authentication failure from AuthVerifier.
var ErrInvalidPrincipal = errors.New("invalid credentials")
