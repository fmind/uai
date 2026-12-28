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

// ReadOnlyAnnotations returns explicit annotations for a side-effect-free operation.
func ReadOnlyAnnotations() Annotations {
	return Annotations{
		Explicit:    true,
		ReadOnly:    true,
		Destructive: false,
		Idempotent:  true,
		OpenWorld:   true,
	}
}

// MutatingAnnotations returns explicit annotations for a state-changing operation.
func MutatingAnnotations(destructive, idempotent bool) Annotations {
	return Annotations{
		Explicit:    true,
		ReadOnly:    false,
		Destructive: destructive,
		Idempotent:  idempotent,
		OpenWorld:   true,
	}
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
	Output any    `json:"output"`
}

// ResponseMeta carries optional out-of-band HTTP cache, rate-limit, and warning
// metadata attached by handlers without polluting pure domain SDK Out structs.
type ResponseMeta struct {
	ETag              string
	CacheMaxAge       time.Duration
	UpstreamRateLimit string
	Warnings          []string
}

type responseMetaKey struct{}

// WithResponseMeta returns a child context holding a mutable ResponseMeta slot.
func WithResponseMeta(ctx context.Context) (context.Context, *ResponseMeta) {
	meta := &ResponseMeta{}
	return context.WithValue(ctx, responseMetaKey{}, meta), meta
}

// SetResponseMeta writes meta into the context slot if present.
func SetResponseMeta(ctx context.Context, meta ResponseMeta) {
	if slot, ok := ctx.Value(responseMetaKey{}).(*ResponseMeta); ok && slot != nil {
		*slot = meta
	}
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

	inputType reflect.Type
	invokeFn  func(ctx context.Context, raw any, dryRun bool) (any, error)
}

// Invoke validates rawInput against InputSchema, enforces operation timeout,
// executes either DryRun or Handler, sanitizes untrusted display strings,
// applies optional field masks, and enforces MaxResponseBytes.
func (op *Operation) Invoke(ctx context.Context, rawInput any, opts InvokeOptions) (any, ResponseMeta, error) {
	if rawInput == nil {
		rawInput = map[string]any{}
	}
	if err := ValidateValue(op.InputSchema, op.InputResolved, rawInput); err != nil {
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

	res, err := op.invokeFn(runCtx, rawInput, opts.DryRun)
	if err != nil {
		return nil, *metaSlot, NormalizePrivateLookup(err, op.TenantPrivate)
	}

	rawOut, err := json.Marshal(res, json.Deterministic(true))
	if err != nil {
		return nil, *metaSlot, RuntimeError("marshal operation result", err)
	}
	var generic any
	if err := json.Unmarshal(rawOut, &generic); err != nil {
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
	if opts.MaxResponseBytes < 0 {
		return nil, *metaSlot, UsageError("max_bytes must be a positive integer")
	}
	maxBytes := opts.MaxResponseBytes
	if maxBytes == 0 || (op.MaxResponseBytes > 0 && maxBytes > op.MaxResponseBytes) {
		maxBytes = op.MaxResponseBytes
	}
	if !opts.DryRun && maxBytes > 0 {
		generic, err = EnforceMapPageByteBudget(generic, maxBytes)
		if err != nil {
			return nil, *metaSlot, err
		}
	}
	return generic, *metaSlot, nil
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
