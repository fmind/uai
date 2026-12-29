package uai

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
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

// OpInvoker executes an operation after validation, allowing OpMiddleware to
// wrap telemetry, caching, auditing, or billing uniformly across all surfaces.
type OpInvoker func(ctx context.Context, op *Operation, rawInput any, opts InvokeOptions) (any, ResponseMeta, error)

// OpMiddleware intercepts operation invocations across CLI, MCP, and HTTP.
type OpMiddleware func(next OpInvoker) OpInvoker

// ReadOnlyAnnotations returns explicit annotations for a side-effect-free open-world operation.
func ReadOnlyAnnotations() Annotations {
	return Annotations{
		Explicit:    true,
		ReadOnly:    true,
		Destructive: false,
		Idempotent:  true,
		OpenWorld:   true,
	}
}

// LocalReadOnlyAnnotations returns explicit annotations for a side-effect-free
// closed-world local operation (for example SQLite, Git, or local files).
func LocalReadOnlyAnnotations() Annotations {
	return Annotations{
		Explicit:    true,
		ReadOnly:    true,
		Destructive: false,
		Idempotent:  true,
		OpenWorld:   false,
	}
}

// MutatingAnnotations returns explicit annotations for a state-changing open-world operation.
func MutatingAnnotations(destructive, idempotent bool) Annotations {
	return Annotations{
		Explicit:    true,
		ReadOnly:    false,
		Destructive: destructive,
		Idempotent:  idempotent,
		OpenWorld:   true,
	}
}

// LocalMutatingAnnotations returns explicit annotations for a state-changing
// closed-world local operation (for example SQLite, Git, or local daemons).
func LocalMutatingAnnotations(destructive, idempotent bool) Annotations {
	return Annotations{
		Explicit:    true,
		ReadOnly:    false,
		Destructive: destructive,
		Idempotent:  idempotent,
		OpenWorld:   false,
	}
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
	Name        string `json:"name"`
	BaseURL     string `json:"base_url"`
	MountPrefix string `json:"mount_prefix,omitzero"`
	SecretName  string `json:"secret_name,omitzero"`
	AuthHeader  string `json:"auth_header,omitzero"`
	AuthPrefix  string `json:"auth_prefix,omitzero"`
}

// Example records one typed input/output example compiled into schema introspection and OpenAPI.
type Example struct {
	Name   string `json:"name"`
	Input  any    `json:"input"`
	Output any    `json:"output,omitempty"`
}

// ResponseMeta carries optional out-of-band HTTP cache, rate-limit, auth, and
// warning metadata attached by handlers without polluting pure domain SDK Out structs.
type ResponseMeta struct {
	ETag              string
	CacheMaxAge       time.Duration
	UpstreamRateLimit string
	Warnings          []string
	Authenticated     bool
}

type responseMetaKey struct{}

// WithResponseMeta returns a child context holding a mutable ResponseMeta slot.
func WithResponseMeta(ctx context.Context) (context.Context, *ResponseMeta) {
	meta := &ResponseMeta{}
	return context.WithValue(ctx, responseMetaKey{}, meta), meta
}

// SetResponseMeta writes meta into the context slot if present, preserving any
// Authenticated signal already recorded by secret resolution.
func SetResponseMeta(ctx context.Context, meta ResponseMeta) {
	if slot, ok := ctx.Value(responseMetaKey{}).(*ResponseMeta); ok && slot != nil {
		wasAuth := slot.Authenticated
		*slot = meta
		if wasAuth {
			slot.Authenticated = true
		}
	}
}

type trackingSecretLookup struct {
	inner SecretLookup
	meta  *ResponseMeta
}

func (t *trackingSecretLookup) Get(ctx context.Context, name string) (string, bool, error) {
	val, ok, err := t.inner.Get(ctx, name)
	if ok && err == nil && t.meta != nil {
		t.meta.Authenticated = true
	}
	return val, ok, err
}

func (t *trackingSecretLookup) Require(ctx context.Context, name string) (string, error) {
	val, err := t.inner.Require(ctx, name)
	if err == nil && t.meta != nil {
		t.meta.Authenticated = true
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
	ID               string
	Summary          string
	Description      string
	CLIPath          []string
	HTTPMethod       string
	HTTPPath         string
	PathParams       []string
	Annotations      Annotations
	Auth             AuthSpec
	Timeout          time.Duration
	HasDryRun        bool
	SupportsFields   bool
	KeepRequired     []string
	CursorParam      string
	AllowedFields    map[string]struct{}
	MaxResponseBytes int
	Examples         []Example
	TenantPrivate    bool

	InputSchema    *jsonschema.Schema
	InputResolved  *jsonschema.Resolved
	OutputSchema   *jsonschema.Schema
	OutputResolved *jsonschema.Resolved
	DryRunSchema   *jsonschema.Schema

	app       *App
	inputType reflect.Type
	invokeFn  func(ctx context.Context, raw any, dryRun bool) (any, error)
}

// Invoke applies schema defaults, validates rawInput against InputSchema,
// runs registered App middlewares, enforces operation timeout, executes either
// DryRun or Handler, validates output, sanitizes untrusted display strings,
// applies optional field masks, and enforces MaxResponseBytes.
func (op *Operation) Invoke(ctx context.Context, rawInput any, opts InvokeOptions) (any, ResponseMeta, error) {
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

func (op *Operation) invokeCore(ctx context.Context, _ *Operation, rawInput any, opts InvokeOptions) (any, ResponseMeta, error) {
	input := prepareOperationInput(rawInput, op.InputResolved)
	if err := ValidateValue(op.InputSchema, op.InputResolved, input); err != nil {
		return nil, ResponseMeta{}, err
	}
	if opts.DryRun && !op.HasDryRun {
		return nil, ResponseMeta{}, UsageError("operation does not support --dry-run")
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = op.Timeout
	}
	if timeout <= 0 {
		timeout = DefaultOpTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	runCtx, metaSlot := WithResponseMeta(runCtx)
	if sec := SecretsFromContext(runCtx); sec != nil {
		runCtx = WithSecrets(runCtx, &trackingSecretLookup{inner: sec, meta: metaSlot})
	}

	res, err := op.invokeFn(runCtx, input, opts.DryRun)
	if err != nil {
		return nil, *metaSlot, NormalizePrivateLookup(err, op.TenantPrivate)
	}

	rawOut, err := json.Marshal(res, json.Deterministic(true))
	if err != nil {
		return nil, *metaSlot, RuntimeError("marshal operation result", err)
	}
	generic, err := DecodeExactJSON(rawOut)
	if err != nil {
		return nil, *metaSlot, RuntimeError("normalize operation result", err)
	}
	if !opts.SkipSanitize {
		generic = SanitizeJSONValue(generic)
	}
	if !opts.DryRun && len(opts.Fields) > 0 {
		if !op.SupportsFields {
			return nil, *metaSlot, UsageError("operation does not support field projection")
		}
		generic, err = ProjectFields(generic, opts.Fields, op.AllowedFields, op.KeepRequired)
		if err != nil {
			return nil, *metaSlot, err
		}
	}
	if !opts.DryRun && op.OutputResolved != nil {
		if err := op.OutputResolved.Validate(generic); err != nil {
			return nil, *metaSlot, RuntimeError("operation output violated declared outputSchema", err)
		}
	}
	maxBytes, err := resolveMaxBytes(opts.MaxResponseBytes, op.MaxResponseBytes)
	if err != nil {
		return nil, *metaSlot, err
	}
	if !opts.DryRun && maxBytes > 0 {
		generic, err = EnforceMapPageByteBudget(generic, maxBytes)
		if err != nil {
			return nil, *metaSlot, err
		}
	}
	return generic, *metaSlot, nil
}

func prepareOperationInput(rawInput any, res *jsonschema.Resolved) any {
	if rawInput == nil {
		rawInput = map[string]any{}
	}
	m, ok := rawInput.(map[string]any)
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
		return zero, UsageError(fmt.Sprintf("decode input: %v", err))
	}
	return in, nil
}
