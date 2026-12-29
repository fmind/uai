package uai

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"reflect"
	"slices"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
)

// App is the single transport-agnostic registry describing a UAI service,
// its operations, upstream origins, and embedded skills and prompts.
type App struct {
	Name        string
	Title       string
	Version     string
	Description string
	Homepage    string
	Repository  string
	License     string
	AuthorName  string
	AuthorEmail string
	AuthorURL   string
	Keywords    []string
	Groups      map[string]string
	Origins     []Origin
	SkillFS     fs.FS
	PromptsFS   fs.FS

	ops         []*Operation
	byID        map[string]*Operation
	byCLI       map[string]*Operation
	byRoute     map[string]*Operation
	middlewares []OpMiddleware
	regErrs     []error
}

// NewApp constructs a new App with initialized lookup maps.
func NewApp(name, version, description string) *App {
	return &App{
		Name:        strings.TrimSpace(name),
		Version:     strings.TrimSpace(version),
		Description: strings.TrimSpace(description),
		License:     "MIT",
		byID:        make(map[string]*Operation),
		byCLI:       make(map[string]*Operation),
		byRoute:     make(map[string]*Operation),
	}
}

// Handle compiles and registers a typed operation on app. Registration errors
// are returned immediately and also recorded so App.Validate() fails closed.
func Handle[In, Out any](app *App, spec OpSpec[In, Out], handler Handler[In, Out]) error {
	if app == nil {
		return errors.New("app must not be nil")
	}
	if handler == nil {
		err := fmt.Errorf("operation %q: handler must not be nil", spec.ID)
		app.regErrs = append(app.regErrs, err)
		return err
	}
	inType := reflect.TypeFor[In]()
	outType := reflect.TypeFor[Out]()

	if secretField := hasSecretInputField(inType); secretField != "" {
		err := fmt.Errorf("operation %q: input struct contains forbidden credential field %q", spec.ID, secretField)
		app.regErrs = append(app.regErrs, err)
		return err
	}

	inSchema, inRes, err := CompileInputSchema(inType, spec.InputCustomizers...)
	if err != nil {
		err = fmt.Errorf("operation %q: %w", spec.ID, err)
		app.regErrs = append(app.regErrs, err)
		return err
	}
	outSchema, outRes, err := CompileOutputSchema(outType, spec.SupportsFields, spec.KeepRequired, spec.OutputCustomizers...)
	if err != nil {
		err = fmt.Errorf("operation %q: %w", spec.ID, err)
		app.regErrs = append(app.regErrs, err)
		return err
	}

	var dryRunSchema *jsonschema.Schema
	if spec.DryRun != nil {
		dryRunSchema, _, err = DryRunSchema()
		if err != nil {
			app.regErrs = append(app.regErrs, err)
			return err
		}
	}

	method := strings.ToUpper(strings.TrimSpace(spec.HTTPMethod))
	if method == "" {
		method = http.MethodGet
	}
	auth := spec.Auth
	if auth.Mode == "" {
		auth.Mode = AuthNone
	}
	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = DefaultOpTimeout
	}
	maxBytes := spec.MaxResponseBytes
	if maxBytes == 0 {
		maxBytes = DefaultMaxResponseBytes
	}

	id := strings.TrimSpace(spec.ID)
	cliPath := slices.Clone(spec.CLIPath)
	if spec.CLIPath == nil && id != "" {
		cliPath = strings.Split(id, ".")
	}

	op := &Operation{
		ID:               id,
		Summary:          strings.TrimSpace(spec.Summary),
		Description:      strings.TrimSpace(spec.Description),
		CLIPath:          cliPath,
		HTTPMethod:       method,
		HTTPPath:         strings.TrimSpace(spec.HTTPPath),
		PathParams:       extractPathParams(spec.HTTPPath),
		Annotations:      spec.Annotations,
		Auth:             auth,
		Timeout:          timeout,
		HasDryRun:        spec.DryRun != nil,
		SupportsFields:   spec.SupportsFields,
		KeepRequired:     slices.Clone(spec.KeepRequired),
		CursorParam:      strings.TrimSpace(spec.CursorParam),
		AllowedFields:    AllowedFieldSet(outSchema),
		MaxResponseBytes: maxBytes,
		Examples:         slices.Clone(spec.Examples),
		TenantPrivate:    spec.TenantPrivate,
		InputSchema:      inSchema,
		InputResolved:    inRes,
		OutputSchema:     outSchema,
		OutputResolved:   outRes,
		DryRunSchema:     dryRunSchema,
		app:              app,
		inputType:        inType,
		invokeFn: func(ctx context.Context, raw any, dryRun bool) (any, error) {
			in, decErr := decodeTypedInput[In](raw)
			if decErr != nil {
				return nil, decErr
			}
			if dryRun {
				return spec.DryRun(ctx, in)
			}
			return handler(ctx, in)
		},
	}

	if err := app.addOperation(op); err != nil {
		app.regErrs = append(app.regErrs, err)
		return err
	}
	return nil
}

// HandleRead registers a read-only operation with explicit ReadOnlyAnnotations
// (and auto-derived CLIPath from ID when omitted).
func HandleRead[In, Out any](app *App, spec OpSpec[In, Out], handler Handler[In, Out]) error {
	if !spec.Annotations.Explicit {
		spec.Annotations = ReadOnlyAnnotations()
	}
	if spec.HTTPMethod == "" {
		spec.HTTPMethod = http.MethodGet
	}
	return Handle(app, spec, handler)
}

// HandleWrite registers a mutating operation with explicit destructive and
// idempotent flags (and POST default when HTTPMethod is omitted).
func HandleWrite[In, Out any](app *App, destructive, idempotent bool, spec OpSpec[In, Out], handler Handler[In, Out]) error {
	if !spec.Annotations.Explicit {
		spec.Annotations = MutatingAnnotations(destructive, idempotent)
	}
	if spec.HTTPMethod == "" {
		spec.HTTPMethod = http.MethodPost
	}
	return Handle(app, spec, handler)
}

// Use appends operation middlewares invoked in registration order across CLI,
// MCP, and HTTP without adding external dependencies to core uai.
func (a *App) Use(mw ...OpMiddleware) {
	if a == nil {
		return
	}
	a.middlewares = append(a.middlewares, mw...)
}

// Operations returns a defensive slice of all registered operations in
// registration order.
func (a *App) Operations() []*Operation {
	return slices.Clone(a.ops)
}

// Operation looks up a registered operation by ID.
func (a *App) Operation(id string) (*Operation, bool) {
	op, ok := a.byID[id]
	return op, ok
}

// Validate enforces all fail-closed service and operation registration
// invariants before any transport starts serving.
func (a *App) Validate() error {
	if a == nil {
		return errors.New("app must not be nil")
	}
	var errs []error
	errs = append(errs, a.regErrs...)
	if strings.TrimSpace(a.Name) == "" {
		errs = append(errs, errors.New("app name must not be empty"))
	}
	if strings.TrimSpace(a.Version) == "" {
		errs = append(errs, errors.New("app version must not be empty"))
	}
	seenOrigins := make(map[string]struct{}, len(a.Origins))
	for _, orig := range a.Origins {
		if orig.Name == "" || orig.BaseURL == "" {
			errs = append(errs, fmt.Errorf("origin %q must set both name and base_url", orig.Name))
			continue
		}
		if _, dup := seenOrigins[orig.Name]; dup {
			errs = append(errs, fmt.Errorf("duplicate origin name %q", orig.Name))
		}
		seenOrigins[orig.Name] = struct{}{}
	}
	for _, op := range a.ops {
		errs = append(errs, validateOperation(op)...)
	}
	return errors.Join(errs...)
}

func (a *App) addOperation(op *Operation) error {
	if a.byID == nil {
		a.byID = make(map[string]*Operation)
	}
	if a.byCLI == nil {
		a.byCLI = make(map[string]*Operation)
	}
	if a.byRoute == nil {
		a.byRoute = make(map[string]*Operation)
	}
	if op.ID == "" {
		return errors.New("operation ID must not be empty")
	}
	if _, exists := a.byID[op.ID]; exists {
		return fmt.Errorf("duplicate operation ID %q", op.ID)
	}
	if len(op.CLIPath) > 0 {
		if IsReservedRootCommand(op.CLIPath[0]) {
			return fmt.Errorf("operation %q: CLI root %q shadows a reserved UAI command", op.ID, op.CLIPath[0])
		}
		cliKey := strings.Join(op.CLIPath, " ")
		if _, exists := a.byCLI[cliKey]; exists {
			return fmt.Errorf("operation %q: duplicate CLI path %q", op.ID, cliKey)
		}
		a.byCLI[cliKey] = op
	}
	if op.HTTPPath != "" {
		routeKey := op.HTTPMethod + " " + op.HTTPPath
		if _, exists := a.byRoute[routeKey]; exists {
			return fmt.Errorf("operation %q: duplicate HTTP route %q", op.ID, routeKey)
		}
		a.byRoute[routeKey] = op
	}
	a.byID[op.ID] = op
	a.ops = append(a.ops, op)
	return nil
}

func validateOperation(op *Operation) []error {
	var errs []error
	if op.Summary == "" {
		errs = append(errs, fmt.Errorf("operation %q: summary must not be empty", op.ID))
	} else if len(op.Summary) > 120 {
		errs = append(errs, fmt.Errorf("operation %q: summary exceeds 120 characters", op.ID))
	}
	if !op.Annotations.Explicit {
		errs = append(errs, fmt.Errorf("operation %q: explicit safety Annotations are required", op.ID))
	}
	if op.Annotations.ReadOnly && op.Annotations.Destructive {
		errs = append(errs, fmt.Errorf("operation %q: Annotations cannot be both ReadOnly and Destructive", op.ID))
	}
	if isMutatingHTTPMethod(op.HTTPMethod) && op.Annotations.ReadOnly && op.HTTPMethod != http.MethodPost {
		errs = append(errs, fmt.Errorf("operation %q: HTTP %s cannot be marked ReadOnly", op.ID, op.HTTPMethod))
	}
	if len(op.CLIPath) > 0 && IsReservedRootCommand(op.CLIPath[0]) {
		errs = append(errs, fmt.Errorf("operation %q: CLI root %q shadows a reserved UAI command", op.ID, op.CLIPath[0]))
	}
	if op.SupportsFields && op.InputSchema != nil {
		if _, collides := op.InputSchema.Properties["fields"]; collides {
			errs = append(errs, fmt.Errorf("operation %q: input property %q collides with reserved projection parameter when SupportsFields is true", op.ID, "fields"))
		}
	}
	for _, param := range op.PathParams {
		if _, ok := op.InputSchema.Properties[param]; !ok {
			errs = append(errs, fmt.Errorf("operation %q: HTTP path param {%s} missing from input struct", op.ID, param))
		}
	}
	return errs
}
