// Package httpapi implements UAI's curated agent HTTP surface directly on Go
// stdlib net/http.ServeMux and google/jsonschema-go (OpenAPI 3.1.0, RFC 9457
// Problem Details, /llms.txt, .well-known discovery, and pluggable HTTPMount)
// with zero urfave/cli/v3 dependency.
package httpapi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/fmind/uai"
	"github.com/fmind/uai/logx"
	"github.com/fmind/uai/prompt"
	"github.com/fmind/uai/skill"
	"github.com/fmind/uai/surfaces/httpsec"
)

// DefaultMaxRequestBodyBytes caps inbound HTTP JSON bodies at 1 MiB.
const DefaultMaxRequestBodyBytes int64 = 1 << 20

// HTTPMount allows external protocol handlers (such as mcp and its Server Card
// or RFC 9728 metadata) to co-mount on api-agent without import cycles.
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
	httpsec.ServerConfig

	PreAuthRateLimiter RateLimiter
	RateLimiter        RateLimiter
	IdempotencyStore   IdempotencyStore
	ExternalMiddleware func(http.Handler) http.Handler
	Mounts             []HTTPMount
	Redactor           *logx.Redactor
	Secrets            uai.SecretLookup
}

type server struct {
	app           *uai.App
	cfg           Config
	skillBundle   *skill.Bundle
	promptCatalog *prompt.Catalog
	openAPIBytes  []byte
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
		b, err := skill.Load(app.SkillFS, app.EffectiveSkillSlug())
		if err != nil {
			return nil, err
		}
		s.skillBundle = b
	}
	if app.PromptFS != nil {
		cat, err := prompt.Load(app.PromptFS)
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
	if err := s.registerRoutes(mux); err != nil {
		return nil, err
	}

	handler := s.wrapProblemFallback(mux)
	if cfg.ExternalMiddleware != nil {
		handler = cfg.ExternalMiddleware(handler)
	}
	if cfg.PreGuarded {
		return handler, nil
	}
	return httpsec.Harden(httpsec.GuardOptions{
		AllowedHosts:   cfg.AllowedHosts,
		AllowedOrigins: cfg.AllowedOrigins,
		PublicURL:      cfg.PublicURL,
	}, handler), nil
}

func validateConfig(app *uai.App, cfg *Config) error {
	if app.LocalOnly {
		return uai.ForbiddenError("LocalOnly app cannot be exposed over HTTP api-agent")
	}
	if cfg.MaxRequestBodyBytes <= 0 {
		cfg.MaxRequestBodyBytes = DefaultMaxRequestBodyBytes
	}
	cfg.PublicURL = strings.TrimRight(strings.TrimSpace(cfg.PublicURL), "/")
	if len(cfg.RequiredScopes) > 0 && cfg.AuthVerifier == nil {
		return uai.UsageError("api-agent RequiredScopes requires an AuthVerifier")
	}
	if cfg.ListenAddr != "" && !httpsec.IsLoopbackListen(cfg.ListenAddr) && cfg.AuthVerifier == nil {
		if nonLoopbackRequiresAuth(app, cfg) {
			return uai.AuthError("non-loopback api-agent with secrets, mutations, or gated mounts requires AuthVerifier", "bind to 127.0.0.1 or configure AuthVerifier")
		}
	}
	return nil
}

func nonLoopbackRequiresAuth(app *uai.App, cfg *Config) bool {
	if cfg.AllowMutations || app.HasDeclaredSecrets() || app.HasAuthRequiredOps() {
		return true
	}
	for _, m := range cfg.Mounts {
		if !m.PreAuth && m.Handler != nil {
			return true
		}
	}
	return false
}

type healthDoc struct {
	Status  string `json:"status"`
	Service string `json:"service"`
	Version string `json:"version"`
}

func (s *server) registerRoutes(mux *http.ServeMux) error {
	// Pre-auth liveness endpoint (never calls upstream dependencies).
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		writeOKJSON(w, healthDoc{
			Status:  "ok",
			Service: s.app.Name,
			Version: s.app.Version,
		})
	})

	// Discovery, schema, prompt, and operation routes are auth-gated when AuthVerifier is set.
	mux.Handle("GET /{$}", s.gated(http.HandlerFunc(s.handleRoot)))
	mux.Handle("GET /openapi.json", s.gated(http.HandlerFunc(s.handleOpenAPI)))
	mux.Handle("GET /schemas/error.json", s.gated(http.HandlerFunc(s.handleErrorSchema)))
	mux.Handle("GET /schemas/{op}", s.gated(http.HandlerFunc(s.handleOpSchema)))
	mux.Handle("GET /llms.txt", s.gated(http.HandlerFunc(s.handleLLMsTxt)))
	mux.Handle("GET /.well-known/api-catalog", s.gated(http.HandlerFunc(s.handleAPICatalog)))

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
		if op.HTTPPath() == "" || op.LocalOnly() {
			continue
		}
		if !op.Annotations().ReadOnly && !s.cfg.AllowMutations {
			continue
		}
		pattern := op.HTTPMethod() + " " + op.HTTPPath()
		mux.Handle(pattern, s.gated(s.makeOpHandler(op)))
	}
	return s.registerMounts(mux)
}

func (s *server) registerMounts(mux *http.ServeMux) error {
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
		if !m.SkipRateLimit && s.cfg.PreAuthRateLimiter != nil {
			h = s.preAuthRateLimitMiddleware(h)
		}
		mux.Handle(m.Pattern, h)
	}
	if !hasPRM && s.cfg.AuthVerifier != nil && s.cfg.PublicURL != "" && len(s.cfg.AuthServers) > 0 {
		prm, err := httpsec.ProtectedResourceMetadataHandler(s.cfg.PublicURL, "", s.cfg.AuthServers, s.cfg.RequiredScopes)
		if err != nil {
			return err
		}
		mux.Handle("GET /.well-known/oauth-protected-resource", prm)
	}
	return nil
}

func (s *server) gated(next http.Handler) http.Handler {
	h := next
	if s.cfg.RateLimiter != nil {
		h = s.rateLimitMiddleware(h)
	}
	if s.cfg.AuthVerifier != nil {
		h = s.authMiddleware(h)
	}
	if s.cfg.PreAuthRateLimiter != nil {
		h = s.preAuthRateLimitMiddleware(h)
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
		if err := httpsec.RequireScopes(principal, s.cfg.RequiredScopes); err != nil {
			s.writeProblem(w, err)
			return
		}
		ctx := httpsec.WithPrincipal(r.Context(), principal)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *server) makeOpHandler(op *uai.Operation) http.Handler {
	ann := op.Annotations()
	authSpec := op.Auth()
	core := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawInput, err := s.extractOpInput(w, r, op)
		if err != nil {
			s.writeProblem(w, err)
			return
		}
		dryRun := op.HasDryRun() && strings.EqualFold(r.URL.Query().Get("dry_run"), "true")
		var fields []string
		if op.SupportsFields() {
			fields = splitCSV(r.URL.Query().Get("fields"))
		}
		maxBytes, err := parseMaxBytesQuery(r.URL.Query().Get("max_bytes"))
		if err != nil {
			s.writeProblem(w, err)
			return
		}

		callCtx := uai.WithLogger(uai.WithSecrets(r.Context(), s.cfg.Secrets), s.cfg.Logger)
		res, err := op.Invoke(callCtx, rawInput, uai.InvokeOptions{
			DryRun:           dryRun,
			Fields:           fields,
			MaxResponseBytes: maxBytes,
		})
		if err != nil {
			s.writeProblem(w, err)
			return
		}
		authenticated := s.cfg.AuthVerifier != nil || authSpec.Mode == uai.AuthRequired || res.Meta.Authenticated
		applyResponseMetaHeaders(w, res.Meta, authenticated, s.cfg.AuthVerifier != nil)
		status := http.StatusOK
		if res.Meta.StatusCode >= 200 && res.Meta.StatusCode < 300 {
			status = res.Meta.StatusCode
		}
		if status == http.StatusNoContent {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if raw, mErr := res.MarshalJSONBytes(); mErr == nil {
			writeRawStatusJSON(w, status, raw)
			return
		}
		writeStatusJSON(w, status, res.Value)
	})

	handler := http.Handler(core)
	if op.HTTPMethod() == http.MethodPost && !ann.ReadOnly && s.cfg.IdempotencyStore != nil {
		handler = s.idempotencyMiddleware(handler)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !ann.ReadOnly && !s.cfg.AllowMutations {
			s.writeProblem(w, uai.ForbiddenError("mutating operations are disabled on this server"))
			return
		}
		if s.cfg.AuthVerifier == nil && ((authSpec.Mode == uai.AuthRequired && len(authSpec.Secrets) == 0) || len(authSpec.Scopes) > 0) {
			s.writeProblem(w, uai.AuthError("authentication required", "configure inbound AuthVerifier"))
			return
		}
		if err := s.checkScopes(r.Context(), authSpec.Scopes); err != nil {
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

func (s *server) extractOpInput(w http.ResponseWriter, r *http.Request, op *uai.Operation) (map[string]any, error) { //allow:dynamic-map schema-less HTTP operation input AST
	in := make(map[string]any) //allow:dynamic-map schema-less HTTP operation input AST
	pathParams := op.PathParams()
	inSchema := op.InputSchema()
	pathSet := make(map[string]struct{}, len(pathParams))
	for _, p := range pathParams {
		pathSet[p] = struct{}{}
		var prop *jsonschema.Schema
		if inSchema != nil {
			prop = inSchema.Properties[p]
		}
		coerced, err := coerceQueryValue(prop, []string{r.PathValue(p)})
		if err != nil {
			return nil, uai.UsageError("invalid path parameter", uai.FieldError{Pointer: "/" + p, Message: err.Error()})
		}
		in[p] = coerced
	}
	if err := bindQueryParams(in, r, op, pathSet); err != nil {
		return nil, err
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return in, nil
	}
	if err := requireJSONContentType(r, r.ContentLength != 0); err != nil {
		return nil, err
	}
	raw, err := readBoundedBody(w, r.Body, s.cfg.MaxRequestBodyBytes)
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(raw)) > 0 {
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

func bindQueryParams(dst map[string]any, r *http.Request, op *uai.Operation, pathSet map[string]struct{}) error { //allow:dynamic-map schema-less HTTP query parameter AST
	schema := op.InputSchema()
	q := r.URL.Query()
	for key, vals := range q {
		if key == "max_bytes" || (key == "fields" && op.SupportsFields()) || (key == "dry_run" && op.HasDryRun()) {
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

func bindBracketQueryParam(dst map[string]any, key string, vals []string, schema *jsonschema.Schema) bool { //allow:dynamic-map schema-less HTTP bracket query parameter AST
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
	obj, _ := dst[base].(map[string]any) //allow:dynamic-map schema-less nested object query parameter
	if obj == nil {
		obj = make(map[string]any) //allow:dynamic-map schema-less nested object query parameter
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

func coerceObjectQueryValues(vals []string) (map[string]any, error) { //allow:dynamic-map schema-less JSON/kv object query value
	if len(vals) == 1 && strings.HasPrefix(strings.TrimSpace(vals[0]), "{") {
		obj, err := uai.DecodeExactJSONObject([]byte(vals[0]))
		if err != nil {
			return nil, errors.New("must be a JSON object or key=value pairs")
		}
		return obj, nil
	}
	out := make(map[string]any, len(vals)) //allow:dynamic-map schema-less kv object query value
	for _, raw := range vals {
		k, v, ok := strings.Cut(raw, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return nil, errors.New("must be a JSON object or key=value pairs")
		}
		out[strings.TrimSpace(k)] = v
	}
	return out, nil
}

func (s *server) checkScopes(ctx context.Context, required []string) error {
	if len(required) == 0 || s.cfg.AuthVerifier == nil {
		return nil
	}
	p, ok := httpsec.PrincipalFromContext(ctx)
	if !ok {
		return uai.AuthError("authentication required", "")
	}
	return httpsec.RequireScopes(p, required)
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
