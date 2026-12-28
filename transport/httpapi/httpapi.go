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
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/fmind/uai"
	"github.com/fmind/uai/internal/httpsec"
	"github.com/fmind/uai/logx"
	"github.com/fmind/uai/prompt"
	"github.com/fmind/uai/skill"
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
	CatalogAnchor          string
	CatalogServiceDesc     string
	CatalogServiceDescType string
}

// Config configures the api-agent HTTP handler.
type Config struct {
	ListenAddr          string
	AllowedHosts        []string
	PublicURL           string
	AllowMutations      bool
	MaxRequestBodyBytes int64
	AuthVerifier        AuthVerifier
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
	oaBytes, err := buildOpenAPI310(app, cfg.PublicURL, cfg.AllowMutations)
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
	s.registerRoutes(mux)

	var handler http.Handler = mux
	if cfg.ExternalMiddleware != nil {
		handler = cfg.ExternalMiddleware(handler)
	}
	handler = httpsec.RejectCompressed(handler)
	handler = httpsec.GuardHostAndOrigin(cfg.AllowedHosts, handler)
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
		if op.HTTPPath == "" {
			continue
		}
		if !op.Annotations.ReadOnly && !s.cfg.AllowMutations {
			continue
		}
		pattern := op.HTTPMethod + " " + op.HTTPPath
		mux.Handle(pattern, s.gated(s.makeOpHandler(op)))
	}
	for _, m := range s.cfg.Mounts {
		if m.Pattern == "" || m.Handler == nil {
			continue
		}
		if m.PreAuth {
			mux.Handle(m.Pattern, m.Handler)
		} else {
			mux.Handle(m.Pattern, s.gated(m.Handler))
		}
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
		maxBytes, err := parseMaxBytesQuery(r.URL.Query().Get("max_bytes"), op.MaxResponseBytes)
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
		applyResponseMetaHeaders(w, meta, s.cfg.AuthVerifier != nil || op.Auth.Mode != uai.AuthNone, s.cfg.AuthVerifier != nil)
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

func parseMaxBytesQuery(raw string, opCeiling int) (int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, nil
	}
	v, err := strconv.Atoi(trimmed)
	if err != nil || v <= 0 {
		return 0, uai.UsageError("max_bytes query parameter must be a positive integer",
			uai.FieldError{Pointer: "/max_bytes", Message: "must be a positive integer"})
	}
	if opCeiling > 0 && v > opCeiling {
		v = opCeiling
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
		var bodyObj map[string]any
		if err := json.Unmarshal(raw, &bodyObj); err != nil {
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
			return &uai.Error{Code: uai.CodeUsage, Message: "Content-Type: application/json is required", Hint: "415"}
		}
		return nil
	}
	media, _, err := mime.ParseMediaType(rawCT)
	if err != nil || !strings.EqualFold(media, "application/json") {
		return &uai.Error{Code: uai.CodeUsage, Message: "Content-Type must be application/json", Hint: "415"}
	}
	return nil
}

func readBoundedBody(w http.ResponseWriter, body io.ReadCloser, maxBytes int64) ([]byte, error) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, body, maxBytes))
	if err != nil {
		if _, isMax := errors.AsType[*http.MaxBytesError](err); isMax {
			return nil, &uai.Error{Code: uai.CodeUsage, Message: "request body exceeds maximum byte limit", Hint: "413"}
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

func coerceQueryValue(prop *jsonschema.Schema, vals []string) (any, error) {
	if len(vals) == 0 {
		return "", nil
	}
	typ := "string"
	if prop != nil {
		if prop.Type != "" {
			typ = prop.Type
		} else {
			for _, t := range prop.Types {
				if t != "null" {
					typ = t
					break
				}
			}
		}
	}
	switch typ {
	case "integer":
		return strconv.Atoi(vals[0])
	case "number":
		return strconv.ParseFloat(vals[0], 64)
	case "boolean":
		return strconv.ParseBool(vals[0])
	case "array":
		out := make([]any, 0, len(vals))
		for _, v := range vals {
			out = append(out, v)
		}
		return out, nil
	default:
		return vals[0], nil
	}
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

func (s *server) handleOpSchema(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSuffix(r.PathValue("op"), ".json")
	op, ok := s.app.Operation(id)
	if !ok {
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
	if s.skillBundle != nil {
		fmt.Fprintf(&b, "- [Agent Skills Index](/.well-known/agent-skills/index.json)\n")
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

func (s *server) handlePromptList(w http.ResponseWriter, _ *http.Request) {
	list := make([]prompt.Frontmatter, 0, len(s.promptCatalog.Prompts()))
	for _, p := range s.promptCatalog.Prompts() {
		list = append(list, p.Meta)
	}
	writeOKJSON(w, map[string]any{"prompts": list})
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
	w.Header().Set("Link", `</.well-known/api-catalog>; rel="api-catalog"; type="application/linkset+json", </llms.txt>; rel="describedby"; type="text/markdown", </openapi.json>; rel="service-desc"; type="application/openapi+json"`)
}

func (s *server) effectivePublicBase() string {
	if s.cfg.PublicURL != "" {
		return s.cfg.PublicURL
	}
	if addr := strings.TrimSpace(s.cfg.ListenAddr); addr != "" {
		return "http://" + addr
	}
	return "http://127.0.0.1:8080"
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

func (s *server) writeProblem(w http.ResponseWriter, err error) {
	uerr := uai.NormalizeError(err)
	status := uerr.Code.HTTPStatus()
	switch {
	case uerr.Code == uai.CodeUsage && uerr.Hint == "415":
		status = http.StatusUnsupportedMediaType
		uerr = uerr.WithHint("")
	case uerr.Code == uai.CodeUsage && uerr.Hint == "413":
		status = http.StatusRequestEntityTooLarge
		uerr = uerr.WithHint("")
	case uerr.Code == uai.CodeUsage && len(uerr.FieldErrors) > 0:
		status = http.StatusUnprocessableEntity
	}
	if status >= 500 && s.cfg.Logger != nil {
		s.cfg.Logger.Error("api-agent server error", "status", status, "error_code", uerr.Code, "err", uerr.Cause)
	}
	var redactFn func(string) string
	if s.cfg.Redactor != nil {
		redactFn = s.cfg.Redactor.RedactString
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
