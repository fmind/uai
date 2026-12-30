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
	LocalOnly   bool
	SkillFS     fs.FS
	PromptFS    fs.FS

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
	isPaged := isPageType(outType)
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

	httpPath := strings.TrimSpace(spec.HTTPPath)
	method := strings.ToUpper(strings.TrimSpace(spec.HTTPMethod))
	if method == "" && httpPath != "" {
		if spec.Annotations.Explicit && !spec.Annotations.ReadOnly {
			method = http.MethodPost
		} else {
			method = http.MethodGet
		}
	}
	auth := AuthSpec{
		Mode:    spec.Auth.Mode,
		Secrets: slices.Clone(spec.Auth.Secrets),
		Scopes:  slices.Clone(spec.Auth.Scopes),
	}
	if auth.Mode == "" {
		auth.Mode = AuthNone
	}
	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = DefaultOpTimeout
	}
	if spec.MaxResponseBytes < 0 {
		err := fmt.Errorf("operation %q: MaxResponseBytes must not be negative", spec.ID)
		app.regErrs = append(app.regErrs, err)
		return err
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
		id:               id,
		summary:          strings.TrimSpace(spec.Summary),
		description:      strings.TrimSpace(spec.Description),
		cliPath:          cliPath,
		httpMethod:       method,
		httpPath:         httpPath,
		pathParams:       extractPathParams(httpPath),
		annotations:      spec.Annotations,
		auth:             auth,
		timeout:          timeout,
		hasDryRun:        spec.DryRun != nil,
		isPaged:          isPaged,
		supportsFields:   spec.SupportsFields,
		keepRequired:     slices.Clone(spec.KeepRequired),
		cursorParam:      strings.TrimSpace(spec.CursorParam),
		allowedFields:    extractAllowedFields(outSchema, isPaged),
		maxResponseBytes: maxBytes,
		examples:         slices.Clone(spec.Examples),
		tenantPrivate:    spec.TenantPrivate,
		inputSchema:      inSchema,
		inputResolved:    inRes,
		outputSchema:     outSchema,
		outputResolved:   outRes,
		dryRunSchema:     dryRunSchema,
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

// HandleRead registers a read-only open-world operation with ReadOnly()
// annotations (and GET default when HTTPPath is set and HTTPMethod is omitted).
func HandleRead[In, Out any](app *App, spec OpSpec[In, Out], handler Handler[In, Out]) error {
	if !spec.Annotations.Explicit {
		spec.Annotations = ReadOnly()
	}
	if spec.HTTPMethod == "" && strings.TrimSpace(spec.HTTPPath) != "" {
		spec.HTTPMethod = http.MethodGet
	}
	return Handle(app, spec, handler)
}

// HandleWrite registers a mutating open-world operation with Mutating()
// annotations when unspecified (set spec.Annotations with AsDestructive() or
// AsIdempotent() to customize) and POST default when HTTPPath is set.
func HandleWrite[In, Out any](app *App, spec OpSpec[In, Out], handler Handler[In, Out]) error {
	if !spec.Annotations.Explicit {
		spec.Annotations = Mutating()
	}
	if spec.HTTPMethod == "" && strings.TrimSpace(spec.HTTPPath) != "" {
		spec.HTTPMethod = http.MethodPost
	}
	return Handle(app, spec, handler)
}

// HandleLocalRead registers a closed-world local read-only operation with
// LocalReadOnly() annotations (and GET default when HTTPPath is set).
func HandleLocalRead[In, Out any](app *App, spec OpSpec[In, Out], handler Handler[In, Out]) error {
	if !spec.Annotations.Explicit {
		spec.Annotations = LocalReadOnly()
	}
	if spec.HTTPMethod == "" && strings.TrimSpace(spec.HTTPPath) != "" {
		spec.HTTPMethod = http.MethodGet
	}
	return Handle(app, spec, handler)
}

// HandleLocalWrite registers a closed-world local mutating operation with
// LocalMutating() annotations when unspecified (and POST default when HTTPPath is set).
func HandleLocalWrite[In, Out any](app *App, spec OpSpec[In, Out], handler Handler[In, Out]) error {
	if !spec.Annotations.Explicit {
		spec.Annotations = LocalMutating()
	}
	if spec.HTTPMethod == "" && strings.TrimSpace(spec.HTTPPath) != "" {
		spec.HTTPMethod = http.MethodPost
	}
	return Handle(app, spec, handler)
}

// MustHandle calls Handle and panics if registration fails.
func MustHandle[In, Out any](app *App, spec OpSpec[In, Out], handler Handler[In, Out]) {
	if err := Handle(app, spec, handler); err != nil {
		panic(err)
	}
}

// MustHandleRead calls HandleRead and panics if registration fails.
func MustHandleRead[In, Out any](app *App, spec OpSpec[In, Out], handler Handler[In, Out]) {
	if err := HandleRead(app, spec, handler); err != nil {
		panic(err)
	}
}

// MustHandleWrite calls HandleWrite and panics if registration fails.
func MustHandleWrite[In, Out any](app *App, spec OpSpec[In, Out], handler Handler[In, Out]) {
	if err := HandleWrite(app, spec, handler); err != nil {
		panic(err)
	}
}

// MustHandleLocalRead calls HandleLocalRead and panics if registration fails.
func MustHandleLocalRead[In, Out any](app *App, spec OpSpec[In, Out], handler Handler[In, Out]) {
	if err := HandleLocalRead(app, spec, handler); err != nil {
		panic(err)
	}
}

// MustHandleLocalWrite calls HandleLocalWrite and panics if registration fails.
func MustHandleLocalWrite[In, Out any](app *App, spec OpSpec[In, Out], handler Handler[In, Out]) {
	if err := HandleLocalWrite(app, spec, handler); err != nil {
		panic(err)
	}
}

// HasDeclaredSecrets reports whether app declares any upstream origin secret,
// outbound operation credential requirement, or LocalOnly user session state.
func (a *App) HasDeclaredSecrets() bool {
	if a == nil {
		return false
	}
	if a.LocalOnly {
		return true
	}
	for _, orig := range a.Origins {
		if orig.SecretName != "" {
			return true
		}
	}
	for _, op := range a.ops {
		if len(op.auth.Secrets) > 0 {
			return true
		}
	}
	return false
}

// HasAuthRequiredOps reports whether any registered operation declares inbound
// authentication (AuthRequired) or required OAuth scopes.
func (a *App) HasAuthRequiredOps() bool {
	if a == nil {
		return false
	}
	for _, op := range a.ops {
		if op.auth.Mode == AuthRequired || len(op.auth.Scopes) > 0 {
			return true
		}
	}
	return false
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
	if op.id == "" {
		return errors.New("operation ID must not be empty")
	}
	if _, exists := a.byID[op.id]; exists {
		return fmt.Errorf("duplicate operation ID %q", op.id)
	}
	var cliKey string
	if len(op.cliPath) > 0 {
		if IsReservedRootCommand(op.cliPath[0]) {
			return fmt.Errorf("operation %q: CLI root %q shadows a reserved UAI command", op.id, op.cliPath[0])
		}
		cliKey = strings.Join(op.cliPath, " ")
		if _, exists := a.byCLI[cliKey]; exists {
			return fmt.Errorf("operation %q: duplicate CLI path %q", op.id, cliKey)
		}
		for _, prev := range a.ops {
			if cliPathPrefixCollision(op.cliPath, prev.cliPath) {
				return fmt.Errorf("operation %q: CLI path %q collides with prefix of %q (%q)", op.id, cliKey, prev.id, strings.Join(prev.cliPath, " "))
			}
		}
	}
	var routeKey string
	if op.httpPath != "" {
		routeKey = op.httpMethod + " " + op.httpPath
		if _, exists := a.byRoute[routeKey]; exists {
			return fmt.Errorf("operation %q: duplicate HTTP route %q", op.id, routeKey)
		}
	}
	if cliKey != "" {
		a.byCLI[cliKey] = op
	}
	if routeKey != "" {
		a.byRoute[routeKey] = op
	}
	a.byID[op.id] = op
	a.ops = append(a.ops, op)
	return nil
}

func validateOperation(op *Operation) []error {
	var errs []error
	if op.summary == "" {
		errs = append(errs, fmt.Errorf("operation %q: summary must not be empty", op.id))
	} else if len(op.summary) > 120 {
		errs = append(errs, fmt.Errorf("operation %q: summary exceeds 120 characters", op.id))
	}
	if !op.annotations.Explicit {
		errs = append(errs, fmt.Errorf("operation %q: explicit safety Annotations are required", op.id))
	}
	if op.annotations.ReadOnly && op.annotations.Destructive {
		errs = append(errs, fmt.Errorf("operation %q: Annotations cannot be both ReadOnly and Destructive", op.id))
	}
	if op.httpPath != "" {
		if isMutatingHTTPMethod(op.httpMethod) && op.annotations.ReadOnly && op.httpMethod != http.MethodPost {
			errs = append(errs, fmt.Errorf("operation %q: HTTP %s cannot be marked ReadOnly", op.id, op.httpMethod))
		}
		if !op.annotations.ReadOnly && (op.httpMethod == http.MethodGet || op.httpMethod == http.MethodHead) {
			errs = append(errs, fmt.Errorf("operation %q: mutating operation cannot use HTTP %s", op.id, op.httpMethod))
		}
	}
	if len(op.cliPath) > 0 && IsReservedRootCommand(op.cliPath[0]) {
		errs = append(errs, fmt.Errorf("operation %q: CLI root %q shadows a reserved UAI command", op.id, op.cliPath[0]))
	}
	if op.supportsFields && op.inputSchema != nil {
		if _, collides := op.inputSchema.Properties["fields"]; collides {
			errs = append(errs, fmt.Errorf("operation %q: input property %q collides with reserved projection parameter when SupportsFields is true", op.id, "fields"))
		}
	}
	for _, param := range op.pathParams {
		if _, ok := op.inputSchema.Properties[param]; !ok {
			errs = append(errs, fmt.Errorf("operation %q: HTTP path param {%s} missing from input struct", op.id, param))
		}
	}
	return errs
}

func cliPathPrefixCollision(a, b []string) bool {
	if len(a) == 0 || len(b) == 0 || len(a) == len(b) {
		return false
	}
	short, long := a, b
	if len(short) > len(long) {
		short, long = b, a
	}
	return slices.Equal(short, long[:len(short)])
}
