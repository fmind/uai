package uai

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
)

// DefaultOpTimeout is applied when an operation does not specify a custom Timeout.
const DefaultOpTimeout = 30 * time.Second

// Handler executes a typed operation.
type Handler[In, Out any] func(ctx context.Context, in In) (Out, error)

// DryRunHandler previews a mutating operation without altering remote state.
type DryRunHandler[In any] func(ctx context.Context, in In) (DryRunResult, error)

// DryRunAction describes one planned side effect returned by a dry-run preview.
type DryRunAction struct {
	Action  string `json:"action"`
	Target  string `json:"target"`
	Summary string `json:"summary"`
	Impact  string `json:"impact,omitzero"`
}

// DryRunResult is the canonical response schema for dry-run previews.
type DryRunResult struct {
	DryRun         bool           `json:"dry_run"`
	PlannedActions []DryRunAction `json:"planned_actions" uai:"nonnull"`
	Warnings       []string       `json:"warnings,omitempty"`
}

// Annotations declares explicit operation safety semantics projected to CLI,
// MCP ToolAnnotations, and HTTP authorization/mutation gates.
type Annotations struct {
	Explicit    bool `json:"-"`
	ReadOnly    bool `json:"read_only"`
	Destructive bool `json:"destructive"`
	Idempotent  bool `json:"idempotent"`
	OpenWorld   bool `json:"open_world"`
}

// InvokeResult holds the validated, sanitized operation output alongside
// its canonical deterministic JSON encoding and out-of-band response metadata.
type InvokeResult struct {
	Value any
	JSON  []byte
	Meta  ResponseMeta
}

// MarshalJSONBytes returns compact deterministic JSON for r, reusing pre-encoded
// r.JSON when populated.
func (r InvokeResult) MarshalJSONBytes() ([]byte, error) {
	if len(r.JSON) > 0 {
		return slices.Clone(r.JSON), nil
	}
	raw, err := json.Marshal(r.Value, json.Deterministic(true))
	if err != nil {
		return nil, RuntimeError("marshal operation result", err)
	}
	return raw, nil
}

// OpInvoker executes an operation after validation, allowing OpMiddleware to
// wrap telemetry, caching, auditing, or billing uniformly across all surfaces.
type OpInvoker func(ctx context.Context, op *Operation, rawInput any, opts InvokeOptions) (InvokeResult, error)

// OpMiddleware intercepts operation invocations across CLI, MCP, and HTTP.
type OpMiddleware func(next OpInvoker) OpInvoker

// ReadOnly returns explicit annotations for a side-effect-free open-world operation.
func ReadOnly() Annotations {
	return Annotations{
		Explicit:    true,
		ReadOnly:    true,
		Destructive: false,
		Idempotent:  true,
		OpenWorld:   true,
	}
}

// LocalReadOnly returns explicit annotations for a side-effect-free
// closed-world local operation (for example SQLite, Git, or local files).
func LocalReadOnly() Annotations {
	return Annotations{
		Explicit:    true,
		ReadOnly:    true,
		Destructive: false,
		Idempotent:  true,
		OpenWorld:   false,
	}
}

// Mutating returns explicit annotations for a state-changing open-world operation.
// Chain AsDestructive() or AsIdempotent() to declare destructive or idempotent writes.
func Mutating() Annotations {
	return Annotations{
		Explicit:    true,
		ReadOnly:    false,
		Destructive: false,
		Idempotent:  false,
		OpenWorld:   true,
	}
}

// LocalMutating returns explicit annotations for a state-changing closed-world
// local operation (for example SQLite, Git, or local files).
// Chain AsDestructive() or AsIdempotent() as needed.
func LocalMutating() Annotations {
	return Annotations{
		Explicit:    true,
		ReadOnly:    false,
		Destructive: false,
		Idempotent:  false,
		OpenWorld:   false,
	}
}

// AsDestructive returns a copy of a marked destructive.
func (a Annotations) AsDestructive() Annotations {
	a.Destructive = true
	return a
}

// AsIdempotent returns a copy of a marked idempotent.
func (a Annotations) AsIdempotent() Annotations {
	a.Idempotent = true
	return a
}

// ClosedWorld returns a copy of a with OpenWorld set to false.
func (a Annotations) ClosedWorld() Annotations {
	a.OpenWorld = false
	return a
}

// AuthMode specifies whether an operation requires upstream or inbound credentials.
type AuthMode string

// Supported AuthMode values.
const (
	AuthNone     AuthMode = "none"
	AuthOptional AuthMode = "optional"
	AuthRequired AuthMode = "required"
)

// AuthSpec describes the credential and scope requirements of an operation.
type AuthSpec struct {
	Mode    AuthMode `json:"mode"`
	Secrets []string `json:"secrets,omitempty"`
	Scopes  []string `json:"scopes,omitempty"`
}

// Origin declares a pinned upstream API origin with per-origin credential scope.
type Origin struct {
	Name           string   `json:"name"`
	BaseURL        string   `json:"base_url"`
	SecretName     string   `json:"secret_name,omitzero"`
	Secrets        []string `json:"secrets,omitempty"`
	SecretRequired bool     `json:"secret_required,omitzero"`
	AuthHeader     string   `json:"auth_header,omitzero"`
	AuthPrefix     string   `json:"auth_prefix,omitzero"`
}

// Example records one typed input/output example compiled into schema introspection and OpenAPI.
type Example struct {
	Name   string `json:"name"`
	Input  any    `json:"input"`
	Output any    `json:"output,omitempty"`
}

// ResponseMeta carries optional out-of-band HTTP status, cache, rate-limit,
// auth, and warning metadata attached by handlers without polluting pure domain
// SDK Out structs.
type ResponseMeta struct {
	StatusCode        int
	ETag              string
	CacheMaxAge       time.Duration
	UpstreamRateLimit string
	Warnings          []string
	Authenticated     bool
}

type responseMetaKey struct{}

type responseMetaSlot struct {
	mu   sync.Mutex
	meta ResponseMeta
}

func (s *responseMetaSlot) set(meta ResponseMeta) {
	s.mu.Lock()
	defer s.mu.Unlock()
	wasAuth := s.meta.Authenticated
	s.meta = meta
	if wasAuth {
		s.meta.Authenticated = true
	}
}

func (s *responseMetaSlot) markAuthenticated() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.meta.Authenticated = true
}

func (s *responseMetaSlot) snapshot() ResponseMeta {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := s.meta
	cp.Warnings = slices.Clone(s.meta.Warnings)
	return cp
}

// WithResponseMeta returns a child context holding a synchronized ResponseMeta slot.
func WithResponseMeta(ctx context.Context) (context.Context, *ResponseMeta) {
	slot := &responseMetaSlot{}
	return context.WithValue(ctx, responseMetaKey{}, slot), &slot.meta
}

func withResponseMetaSlot(ctx context.Context) (context.Context, *responseMetaSlot) {
	slot := &responseMetaSlot{}
	return context.WithValue(ctx, responseMetaKey{}, slot), slot
}

// SetResponseMeta writes meta into the context slot if present, preserving any
// Authenticated signal already recorded by secret resolution.
func SetResponseMeta(ctx context.Context, meta ResponseMeta) {
	if slot, ok := ctx.Value(responseMetaKey{}).(*responseMetaSlot); ok && slot != nil {
		slot.set(meta)
	}
}

// MarkAuthenticated records that outbound credentials were attached during this
// operation invocation so HTTP surfaces emit private, no-store headers instead
// of public cache headers.
func MarkAuthenticated(ctx context.Context) {
	if slot, ok := ctx.Value(responseMetaKey{}).(*responseMetaSlot); ok && slot != nil {
		slot.markAuthenticated()
	}
}

// ResolveSecret resolves a named secret from ctx first and falls back to
// fallback when ctx has no lookup or does not define name. Whenever a non-empty
// secret is found, MarkAuthenticated(ctx) is recorded automatically.
func ResolveSecret(ctx context.Context, fallback SecretLookup, name string, required bool) (string, bool, error) {
	cleanName := strings.TrimSpace(name)
	if cleanName == "" {
		return "", false, nil
	}
	if ctxLookup := SecretsFromContext(ctx); ctxLookup != nil {
		val, ok, err := ctxLookup.Get(ctx, cleanName)
		if err != nil {
			return "", false, err
		}
		if ok && strings.TrimSpace(val) != "" {
			MarkAuthenticated(ctx)
			return strings.TrimSpace(val), true, nil
		}
	}
	if fallback != nil {
		val, ok, err := fallback.Get(ctx, cleanName)
		if err != nil {
			return "", false, err
		}
		if ok && strings.TrimSpace(val) != "" {
			MarkAuthenticated(ctx)
			return strings.TrimSpace(val), true, nil
		}
	}
	if required {
		return "", false, AuthError(
			fmt.Sprintf("credential %s is not configured", cleanName),
			fmt.Sprintf("Set %s in environment or store it in a 0600 secret file", cleanName),
		)
	}
	return "", false, nil
}

type trackingSecretLookup struct {
	inner SecretLookup
	slot  *responseMetaSlot
}

func (t *trackingSecretLookup) Get(ctx context.Context, name string) (string, bool, error) {
	val, ok, err := t.inner.Get(ctx, name)
	if ok && err == nil && t.slot != nil {
		t.slot.markAuthenticated()
	}
	return val, ok, err
}

func (t *trackingSecretLookup) Require(ctx context.Context, name string) (string, error) {
	val, err := t.inner.Require(ctx, name)
	if err == nil && t.slot != nil {
		t.slot.markAuthenticated()
	}
	return val, err
}

// OpSpec configures a typed operation registered via Handle.
type OpSpec[In, Out any] struct {
	ID                string
	Summary           string
	Description       string
	CLIPath           []string
	HTTPMethod        string
	HTTPPath          string
	Annotations       Annotations
	Auth              AuthSpec
	Timeout           time.Duration
	DryRun            DryRunHandler[In]
	LocalOnly         bool
	SupportsFields    bool
	KeepRequired      []string
	CursorParam       string
	MaxResponseBytes  int
	InputCustomizers  []SchemaCustomizer
	OutputCustomizers []SchemaCustomizer
	Examples          []Example
	TenantPrivate     bool
}

// InvokeOptions controls per-call execution guards across surfaces.
type InvokeOptions struct {
	DryRun           bool
	Fields           []string
	MaxResponseBytes int
	Timeout          time.Duration
	SkipSanitize     bool
}

// Operation is the compiled, immutable runtime descriptor for one registered UAI op.
type Operation struct {
	id               string
	summary          string
	description      string
	cliPath          []string
	httpMethod       string
	httpPath         string
	pathParams       []string
	annotations      Annotations
	auth             AuthSpec
	timeout          time.Duration
	hasDryRun        bool
	localOnly        bool
	isPaged          bool
	supportsFields   bool
	keepRequired     []string
	cursorParam      string
	allowedFields    map[string]struct{}
	maxResponseBytes int
	examples         []Example
	tenantPrivate    bool

	inputSchema    *jsonschema.Schema
	inputResolved  *jsonschema.Resolved
	outputSchema   *jsonschema.Schema
	outputResolved *jsonschema.Resolved
	dryRunSchema   *jsonschema.Schema

	app       *App
	inputType reflect.Type
	invokeFn  func(ctx context.Context, raw any, dryRun bool) (any, error)
}

// ID returns the canonical dot-separated operation identifier.
func (op *Operation) ID() string { return op.id }

// Summary returns the short imperative operation summary.
func (op *Operation) Summary() string { return op.summary }

// Description returns the optional extended operation description.
func (op *Operation) Description() string { return op.description }

// CLIPath returns a defensive copy of the operation's CLI command path.
func (op *Operation) CLIPath() []string { return slices.Clone(op.cliPath) }

// HTTPMethod returns the normalized HTTP verb for this operation, or empty for non-HTTP ops.
func (op *Operation) HTTPMethod() string { return op.httpMethod }

// HTTPPath returns the HTTP path template for this operation, or empty for non-HTTP ops.
func (op *Operation) HTTPPath() string { return op.httpPath }

// PathParams returns a defensive copy of path parameter names declared in HTTPPath.
func (op *Operation) PathParams() []string { return slices.Clone(op.pathParams) }

// Annotations returns the operation's explicit safety annotations.
func (op *Operation) Annotations() Annotations { return op.annotations }

// Auth returns a defensive copy of the operation's credential and scope spec.
func (op *Operation) Auth() AuthSpec {
	return AuthSpec{
		Mode:    op.auth.Mode,
		Secrets: slices.Clone(op.auth.Secrets),
		Scopes:  slices.Clone(op.auth.Scopes),
	}
}

// Timeout returns the operation's execution timeout.
func (op *Operation) Timeout() time.Duration { return op.timeout }

// HasDryRun reports whether this operation defines a DryRun preview handler.
func (op *Operation) HasDryRun() bool { return op.hasDryRun }

// LocalOnly reports whether this operation interacts with caller-local state
// (such as confined disk downloads) and must stay off remote HTTP/MCP servers.
func (op *Operation) LocalOnly() bool { return op.localOnly }

// IsPaged reports whether this operation returns a canonical uai.Page[T] envelope.
func (op *Operation) IsPaged() bool { return op.isPaged }

// SupportsFields reports whether this operation supports allowlisted field projection.
func (op *Operation) SupportsFields() bool { return op.supportsFields }

// KeepRequired returns a defensive copy of field names preserved during field projection.
func (op *Operation) KeepRequired() []string { return slices.Clone(op.keepRequired) }

// CursorParam returns the optional pagination cursor parameter name.
func (op *Operation) CursorParam() string { return op.cursorParam }

// AllowedFields returns a defensive copy of allowlisted field names for projection.
func (op *Operation) AllowedFields() map[string]struct{} { return maps.Clone(op.allowedFields) }

// MaxResponseBytes returns the operation's default serialized response byte cap.
func (op *Operation) MaxResponseBytes() int { return op.maxResponseBytes }

// Examples returns a defensive copy of the operation's typed examples.
func (op *Operation) Examples() []Example { return slices.Clone(op.examples) }

// TenantPrivate reports whether lookup misses should normalize 403/404 uniformly.
func (op *Operation) TenantPrivate() bool { return op.tenantPrivate }

// InputSchema returns the compiled JSON Schema 2020-12 input schema.
func (op *Operation) InputSchema() *jsonschema.Schema { return op.inputSchema }

// OutputSchema returns the compiled JSON Schema 2020-12 output schema.
func (op *Operation) OutputSchema() *jsonschema.Schema { return op.outputSchema }

// DryRunSchema returns the compiled DryRunResult schema, or nil when HasDryRun is false.
func (op *Operation) DryRunSchema() *jsonschema.Schema { return op.dryRunSchema }

// ValidateOutput validates val against the compiled output schema.
func (op *Operation) ValidateOutput(val any) error {
	if op.outputResolved == nil {
		return nil
	}
	return op.outputResolved.Validate(val)
}

// Invoke applies schema defaults, validates rawInput against InputSchema,
// runs registered App middlewares, enforces operation timeout, executes either
// DryRun or Handler, validates output, sanitizes untrusted display strings,
// applies optional field masks, and enforces MaxResponseBytes.
func (op *Operation) Invoke(ctx context.Context, rawInput any, opts InvokeOptions) (InvokeResult, error) {
	var chain OpInvoker = op.invokeCore
	if op.app != nil && len(op.app.middlewares) > 0 {
		for _, mw := range slices.Backward(op.app.middlewares) {
			if mw != nil {
				chain = mw(chain)
			}
		}
	}
	return chain(ctx, op, rawInput, opts)
}

func (op *Operation) invokeCore(ctx context.Context, _ *Operation, rawInput any, opts InvokeOptions) (InvokeResult, error) {
	input := prepareOperationInput(rawInput, op.inputResolved)
	if err := ValidateValue(op.inputSchema, op.inputResolved, input); err != nil {
		return InvokeResult{}, err
	}
	if opts.DryRun && !op.hasDryRun {
		return InvokeResult{}, UsageError("operation does not support --dry-run")
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = op.timeout
	}
	if timeout <= 0 {
		timeout = DefaultOpTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	runCtx, metaSlot := withResponseMetaSlot(runCtx)
	if SecretsFromContext(runCtx) == nil && op.app != nil && op.app.Secrets != nil {
		runCtx = WithSecrets(runCtx, op.app.Secrets)
	}
	if sec := SecretsFromContext(runCtx); sec != nil {
		runCtx = WithSecrets(runCtx, &trackingSecretLookup{inner: sec, slot: metaSlot})
	}
	if !opts.DryRun && op.auth.Mode == AuthRequired && len(op.auth.Secrets) > 0 {
		lookup := SecretsFromContext(runCtx)
		if lookup == nil {
			return InvokeResult{Meta: metaSlot.snapshot()}, AuthError(
				fmt.Sprintf("credential %s is not configured", op.auth.Secrets[0]),
				fmt.Sprintf("Set %s in environment or store it in a 0600 secret file", op.auth.Secrets[0]),
			)
		}
		for _, secName := range op.auth.Secrets {
			if _, err := lookup.Require(runCtx, secName); err != nil {
				return InvokeResult{Meta: metaSlot.snapshot()}, NormalizePrivateLookup(err, op.tenantPrivate)
			}
		}
	}

	res, err := op.invokeFn(runCtx, input, opts.DryRun)
	meta := metaSlot.snapshot()
	if err != nil {
		return InvokeResult{Meta: meta}, NormalizePrivateLookup(err, op.tenantPrivate)
	}
	return op.finalizeOutput(res, meta, opts)
}

func (op *Operation) finalizeOutput(res any, meta ResponseMeta, opts InvokeOptions) (InvokeResult, error) {
	rawOut, err := json.Marshal(res, json.Deterministic(true))
	if err != nil {
		return InvokeResult{Meta: meta}, RuntimeError("marshal operation result", err)
	}
	generic, err := DecodeExactJSON(rawOut)
	if err != nil {
		return InvokeResult{Meta: meta}, RuntimeError("normalize operation result", err)
	}
	if !opts.SkipSanitize {
		generic = SanitizeJSONValue(generic)
	}
	if !opts.DryRun && len(opts.Fields) > 0 {
		if !op.supportsFields {
			return InvokeResult{Meta: meta}, UsageError("operation does not support field projection")
		}
		generic, err = projectObjectFields(generic, op.isPaged, opts.Fields, op.allowedFields, op.keepRequired)
		if err != nil {
			return InvokeResult{Meta: meta}, err
		}
	}
	maxBytes, err := resolveMaxBytes(opts.MaxResponseBytes, op.maxResponseBytes)
	if err != nil {
		return InvokeResult{Meta: meta}, err
	}
	if !opts.DryRun && maxBytes > 0 {
		generic, err = enforceOutputByteBudget(generic, op.isPaged, maxBytes)
		if err != nil {
			return InvokeResult{Meta: meta}, err
		}
	}
	if !opts.DryRun && op.outputResolved != nil {
		if err := op.outputResolved.Validate(generic); err != nil {
			return InvokeResult{Meta: meta}, RuntimeError("operation output violated declared outputSchema", err)
		}
	}
	finalJSON, err := json.Marshal(generic, json.Deterministic(true))
	if err != nil {
		return InvokeResult{Meta: meta}, RuntimeError("marshal final operation result", err)
	}
	return InvokeResult{Value: generic, JSON: finalJSON, Meta: meta}, nil
}

func prepareOperationInput(rawInput any, res *jsonschema.Resolved) any {
	if rawInput == nil {
		rawInput = map[string]any{} //allow:dynamic-map schema-less JSON AST input object
	}
	m, ok := rawInput.(map[string]any) //allow:dynamic-map schema-less JSON AST input object
	if !ok {
		return rawInput
	}
	cloned := cloneJSONMap(m)
	if res != nil {
		_ = res.ApplyDefaults(&cloned)
	}
	return cloned
}

func resolveMaxBytes(requested, defaultBudget int) (int, error) {
	if requested < 0 {
		return 0, UsageError("max_bytes must be a positive integer")
	}
	if requested == 0 {
		return defaultBudget, nil
	}
	ceiling := max(defaultBudget, MaxResponseBytesCeiling)
	if requested > ceiling {
		return 0, UsageError(fmt.Sprintf("max_bytes exceeds maximum allowed ceiling of %d bytes", ceiling))
	}
	return requested, nil
}

// extractPathParams returns parameter names declared as {name} in httpPath.
func extractPathParams(httpPath string) []string {
	var params []string
	for seg := range strings.SplitSeq(httpPath, "/") {
		if len(seg) > 2 && seg[0] == '{' && seg[len(seg)-1] == '}' {
			name := seg[1 : len(seg)-1]
			if !slices.Contains(params, name) {
				params = append(params, name)
			}
		}
	}
	return params
}

// isMutatingHTTPMethod reports whether method is a standard state-changing verb.
func isMutatingHTTPMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func decodeTypedInput[In any](raw any) (In, error) {
	var zero In
	b, err := json.Marshal(raw)
	if err != nil {
		return zero, UsageError("encode input object")
	}
	var in In
	if err := json.Unmarshal(b, &in); err != nil {
		return zero, UsageError("input JSON failed typed decoding").WithCause(err)
	}
	return in, nil
}
