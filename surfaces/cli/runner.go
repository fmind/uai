// Package cli owns the unified urfave/cli/v3 binary entrypoint, signal and
// semantic exit-code mapping, safe XDG configuration loading (never implicit
// CWD), the pluggable Surface registry with parent-group command merging, and
// the built-in agent-first CLI domain, schema, manifest, skill, and prompt groups.
package cli

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	ufcli "github.com/urfave/cli/v3"
	"golang.org/x/term"

	"github.com/fmind/uai"
	"github.com/fmind/uai/internal/safeyaml"
	"github.com/fmind/uai/logx"
	"github.com/fmind/uai/secrets"
	"github.com/fmind/uai/surfaces/httpsec"
)

var (
	errSIGINT  = errors.New("interrupted by SIGINT")
	errSIGTERM = errors.New("terminated by SIGTERM")
)

// Surface projects a uai.App onto one or more top-level CLI commands or
// protocol groups (such as domain verbs, mcp, api, skill, prompt, or utcp).
type Surface interface {
	Name() string
	Summary() string
	Commands(rt *Runtime) ([]*ufcli.Command, error)
}

// IO configures standard streams and environment lookup for testable execution.
type IO struct {
	Stdin     io.Reader
	Stdout    io.Writer
	Stderr    io.Writer
	ConfigDir string
	LookupEnv func(string) (string, bool)
}

// Runtime carries validated app metadata, streams, logging, secrets, and
// safe configuration state shared across mounted surfaces.
type Runtime struct {
	App            *uai.App
	EnvPrefix      string
	Stdin          io.Reader
	Stdout         io.Writer
	Stderr         io.Writer
	Redactor       *logx.Redactor
	Logger         *slog.Logger
	Config         map[string]any //allow:dynamic-map open-ended user YAML configuration values
	ConfigDir      string
	LookupEnv      func(string) (string, bool)
	Secrets        *secrets.Resolver
	FormatText     bool
	NoInput        bool
	ColorEnabled   bool
	DefaultTimeout time.Duration

	unknownCmdErr *uai.Error
}

// EnableServerLogging switches rt.Logger to JSON structured logs at LevelInfo
// (unless the user explicitly configured --log-level) for long-running HTTP
// and MCP server modes.
func (rt *Runtime) EnableServerLogging(c *ufcli.Command) {
	if rt == nil {
		return
	}
	lvl := slog.LevelInfo
	if c != nil && lineageIsSet(c, "log-level") {
		if parsed, ok := parseLogLevel(lineageString(c, "log-level")); ok {
			lvl = parsed
		}
	}
	rt.Logger = logx.NewLogger(rt.Stderr, logx.Options{Level: lvl, JSON: true, Redactor: rt.Redactor})
}

// ServeHTTP serves handler on addr with UAI's hardened timeouts, h2c support,
// and graceful shutdown so custom surfaces share the exact server baseline.
func ServeHTTP(ctx context.Context, addr string, handler http.Handler) error {
	return httpsec.ServeGraceful(ctx, addr, handler)
}

// WriteOutput writes val to rt.Stdout honoring --format, --pretty, and ANSI
// color settings (never emitting ANSI escapes in JSON mode).
func WriteOutput(rt *Runtime, c *ufcli.Command, val any) error {
	if rt.FormatText || (c != nil && lineageString(c, "format") == "text") {
		return writeTextOutput(rt.Stdout, val, rt.ColorEnabled)
	}
	var raw []byte
	var err error
	if c != nil && lineageBool(c, "pretty") {
		raw, err = json.Marshal(val, json.Deterministic(true), jsontext.WithIndent("  "))
	} else {
		raw, err = json.Marshal(val, json.Deterministic(true))
	}
	if err != nil {
		return uai.RuntimeError("marshal JSON output", err)
	}
	_, err = rt.Stdout.Write(append(raw, '\n'))
	return err
}

// WriteJSONLine writes one compact deterministic JSON line to w.
func WriteJSONLine(w io.Writer, val any) error {
	raw, err := json.Marshal(val, json.Deterministic(true))
	if err != nil {
		return uai.RuntimeError("marshal JSONL item", err)
	}
	_, err = w.Write(append(raw, '\n'))
	return err
}

// SignalContext returns a context canceled on SIGINT or SIGTERM, restoring
// default OS signal handling immediately on the first signal so a second
// interrupt exits at once.
func SignalContext() (context.Context, func()) {
	ctx, cancel := context.WithCancelCause(context.Background())
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		select {
		case sig := <-sigCh:
			signal.Stop(sigCh)
			if sig == syscall.SIGTERM {
				cancel(errSIGTERM)
			} else {
				cancel(errSIGINT)
			}
		case <-ctx.Done():
		}
	}()
	return ctx, func() {
		signal.Stop(sigCh)
		cancel(nil)
	}
}

// Execute validates app, builds the unified CLI from surfaces, runs args,
// emits canonical redacted errors on stderr, and returns the semantic exit code.
func Execute(ctx context.Context, app *uai.App, args []string, ioCfg IO, surfaces ...Surface) int {
	if ioCfg.Stdout == nil {
		ioCfg.Stdout = os.Stdout
	}
	if ioCfg.Stderr == nil {
		ioCfg.Stderr = os.Stderr
	}
	if ioCfg.Stdin == nil {
		ioCfg.Stdin = os.Stdin
	}
	if ioCfg.LookupEnv == nil {
		ioCfg.LookupEnv = os.LookupEnv
	}

	redactor := logx.NewRedactor()
	appName := ""
	if app != nil {
		appName = app.Name
	}
	rt := &Runtime{
		App:       app,
		EnvPrefix: toEnvPrefix(appName),
		Stdin:     ioCfg.Stdin,
		Stdout:    ioCfg.Stdout,
		Stderr:    ioCfg.Stderr,
		Redactor:  redactor,
		Logger:    logx.NewLogger(ioCfg.Stderr, logx.Options{Level: slog.LevelWarn, Redactor: redactor}),
		Config:    map[string]any{}, //allow:dynamic-map open-ended user YAML configuration values
		ConfigDir: ioCfg.ConfigDir,
		LookupEnv: ioCfg.LookupEnv,
	}

	if err := app.Validate(); err != nil {
		writeError(rt, uai.RuntimeError("invalid app configuration", err))
		return uai.ExitRuntime
	}
	cmd, err := Build(rt, surfaces...)
	if err != nil {
		writeError(rt, uai.NormalizeError(err))
		return uai.NormalizeError(err).Code.ExitCode()
	}

	err = cmd.Run(ctx, args)
	if err == nil && rt.unknownCmdErr != nil {
		err = rt.unknownCmdErr
	}
	return MapExitError(ctx, rt, err)
}

func envSourceIfRoot(hidden bool, envName string) ufcli.ValueSourceChain {
	if hidden {
		return ufcli.ValueSourceChain{}
	}
	return ufcli.EnvVars(envName)
}

func sharedFlags(prefix string, hidden bool) []ufcli.Flag {
	return []ufcli.Flag{
		&ufcli.StringFlag{
			Name:    "format",
			Value:   "json",
			Usage:   "Output format: json (default) or text",
			Hidden:  hidden,
			Sources: envSourceIfRoot(hidden, prefix+"_FORMAT"),
			Validator: func(v string) error {
				if v != "json" && v != "text" {
					return uai.UsageError(fmt.Sprintf("invalid --format %q (expected json or text)", v))
				}
				return nil
			},
		},
		&ufcli.BoolFlag{
			Name:   "pretty",
			Usage:  "Indent JSON output for interactive reading",
			Hidden: hidden,
		},
		&ufcli.BoolFlag{
			Name:   "jsonl",
			Usage:  "Emit one compact JSON object per line for paged list items",
			Hidden: hidden,
		},
		&ufcli.StringFlag{
			Name:   "color",
			Value:  "auto",
			Usage:  "Color mode for --format text: auto, always, or never",
			Hidden: hidden,
			Validator: func(v string) error {
				if v != "auto" && v != "always" && v != "never" {
					return uai.UsageError(fmt.Sprintf("invalid --color %q (expected auto, always, or never)", v))
				}
				return nil
			},
		},
		&ufcli.BoolFlag{
			Name:   "no-color",
			Usage:  "Disable ANSI color in --format text (alias for --color=never)",
			Hidden: hidden,
		},
		&ufcli.BoolFlag{
			Name:   "no-input",
			Usage:  "Fail fast instead of prompting interactively",
			Hidden: hidden,
		},
		&ufcli.StringFlag{
			Name:    "log-level",
			Value:   "warn",
			Usage:   "Diagnostic slog level on stderr: debug, info, warn, error",
			Hidden:  hidden,
			Sources: envSourceIfRoot(hidden, prefix+"_LOG_LEVEL"),
		},
		&ufcli.DurationFlag{
			Name:    "timeout",
			Value:   uai.DefaultOpTimeout,
			Usage:   "Bounded execution timeout",
			Hidden:  hidden,
			Sources: envSourceIfRoot(hidden, prefix+"_TIMEOUT"),
		},
		&ufcli.StringFlag{
			Name:   "secret-stdin",
			Usage:  "Explicitly read the named secret from stdin (mutually exclusive with --input -)",
			Hidden: hidden,
		},
	}
}

func lineageIsSet(c *ufcli.Command, name string) bool {
	for _, cmd := range c.Lineage() {
		if cmd.IsSet(name) {
			return true
		}
	}
	return false
}

func lineageString(c *ufcli.Command, name string) string {
	for _, cmd := range c.Lineage() {
		if cmd.IsSet(name) {
			return cmd.String(name)
		}
	}
	if root := c.Root(); root != nil {
		return root.String(name)
	}
	return c.String(name)
}

func lineageBool(c *ufcli.Command, name string) bool {
	for _, cmd := range c.Lineage() {
		if cmd.IsSet(name) {
			return cmd.Bool(name)
		}
	}
	if root := c.Root(); root != nil {
		return root.Bool(name)
	}
	return c.Bool(name)
}

func lineageDuration(c *ufcli.Command, name string) time.Duration {
	for _, cmd := range c.Lineage() {
		if cmd.IsSet(name) {
			return cmd.Duration(name)
		}
	}
	if root := c.Root(); root != nil {
		return root.Duration(name)
	}
	return c.Duration(name)
}

// Build assembles the root urfave/cli/v3 Command with merged surface groups.
func Build(rt *Runtime, surfaces ...Surface) (*ufcli.Command, error) {
	prefix := rt.EnvPrefix
	usageErrHandler := func(_ context.Context, _ *ufcli.Command, err error, _ bool) error {
		return uai.UsageError(err.Error())
	}
	rootFlags := append([]ufcli.Flag{
		&ufcli.StringFlag{
			Name:    "config",
			Usage:   "Explicit YAML config file path (CWD configs are never auto-loaded)",
			Sources: ufcli.EnvVars(prefix + "_CONFIG"),
		},
	}, sharedFlags(prefix, false)...)

	root := &ufcli.Command{
		Name:                  rt.App.Name,
		Usage:                 rt.App.Description,
		Version:               rt.App.Version,
		Writer:                rt.Stdout,
		ErrWriter:             rt.Stderr,
		EnableShellCompletion: true,
		ExitErrHandler:        func(_ context.Context, _ *ufcli.Command, _ error) {},
		OnUsageError:          usageErrHandler,
		CommandNotFound: func(_ context.Context, _ *ufcli.Command, cmdName string) {
			rt.unknownCmdErr = uai.UsageError(fmt.Sprintf("unknown command %q", cmdName))
		},
		Flags: rootFlags,
		Before: func(ctx context.Context, c *ufcli.Command) (context.Context, error) {
			return initRuntime(ctx, rt, c)
		},
	}

	if err := mountSurfaces(root, rt, surfaces, prefix, usageErrHandler); err != nil {
		return nil, err
	}
	return root, nil
}

func initRuntime(ctx context.Context, rt *Runtime, c *ufcli.Command) (context.Context, error) {
	rt.FormatText = c.String("format") == "text"
	rt.NoInput = c.Bool("no-input")
	rt.ColorEnabled = resolveColorEnabled(rt, c)
	lvl, ok := parseLogLevel(c.String("log-level"))
	if !ok {
		return ctx, uai.UsageError("invalid --log-level (expected debug, info, warn, or error)")
	}
	rt.Logger = logx.NewLogger(rt.Stderr, logx.Options{Level: lvl, Redactor: rt.Redactor})

	cfgDir := rt.ConfigDir
	if cfgDir == "" {
		if base, err := os.UserConfigDir(); err == nil {
			cfgDir = filepath.Join(base, rt.App.Name)
		}
	}
	secretsDir := ""
	if cfgDir != "" {
		secretsDir = filepath.Join(cfgDir, "secrets")
	}
	rt.Secrets = &secrets.Resolver{
		EnvPrefix:     rt.EnvPrefix,
		SecretsDir:    secretsDir,
		Stdin:         rt.Stdin,
		AllowStdinFor: strings.TrimSpace(c.String("secret-stdin")),
		Redactor:      rt.Redactor,
		LookupEnv:     rt.LookupEnv,
	}
	if err := loadSafeConfig(rt, c.String("config"), cfgDir); err != nil {
		return ctx, err
	}
	applyConfigDefaults(rt, c)
	ctx = uai.WithSecrets(ctx, rt.Secrets)
	ctx = uai.WithLogger(ctx, rt.Logger)
	return ctx, nil
}

func applyConfigDefaults(rt *Runtime, c *ufcli.Command) {
	if len(rt.Config) == 0 {
		return
	}
	if !c.IsSet("format") {
		if f, ok := rt.Config["format"].(string); ok {
			if strings.EqualFold(strings.TrimSpace(f), "text") {
				rt.FormatText = true
				rt.ColorEnabled = resolveColorEnabled(rt, c)
			}
		}
	}
	if !c.IsSet("log-level") {
		if rawLvl, ok := rt.Config["log_level"].(string); ok {
			if lvl, valid := parseLogLevel(rawLvl); valid {
				rt.Logger = logx.NewLogger(rt.Stderr, logx.Options{Level: lvl, Redactor: rt.Redactor})
			}
		}
	}
	if !c.IsSet("timeout") {
		if rawDur, ok := rt.Config["timeout"].(string); ok {
			if d, err := time.ParseDuration(strings.TrimSpace(rawDur)); err == nil && d > 0 {
				rt.DefaultTimeout = d
			}
		}
	}
}

func applyLeafRuntimeOverrides(ctx context.Context, rt *Runtime, c *ufcli.Command) (context.Context, error) {
	if c.IsSet("format") {
		rt.FormatText = c.String("format") == "text"
	}
	if c.IsSet("no-input") {
		rt.NoInput = c.Bool("no-input")
	}
	if c.IsSet("color") || c.IsSet("no-color") || c.IsSet("format") {
		rt.ColorEnabled = resolveColorEnabled(rt, c)
	}
	if c.IsSet("log-level") {
		lvl, ok := parseLogLevel(c.String("log-level"))
		if !ok {
			return ctx, uai.UsageError("invalid --log-level (expected debug, info, warn, or error)")
		}
		rt.Logger = logx.NewLogger(rt.Stderr, logx.Options{Level: lvl, Redactor: rt.Redactor})
		ctx = uai.WithLogger(ctx, rt.Logger)
	}
	if c.IsSet("secret-stdin") && rt.Secrets != nil {
		rt.Secrets.AllowStdinFor = strings.TrimSpace(c.String("secret-stdin"))
	}
	return ctx, nil
}

func resolveColorEnabled(rt *Runtime, c *ufcli.Command) bool {
	if !rt.FormatText || lineageBool(c, "no-color") {
		return false
	}
	switch lineageString(c, "color") {
	case "never":
		return false
	case "always":
		return true
	}
	if v, ok := rt.LookupEnv("NO_COLOR"); ok && v != "" {
		return false
	}
	if v, ok := rt.LookupEnv("TERM"); ok && strings.EqualFold(strings.TrimSpace(v), "dumb") {
		return false
	}
	if v, ok := rt.LookupEnv("CLICOLOR"); ok && strings.TrimSpace(v) == "0" {
		return false
	}
	if v, ok := rt.LookupEnv("FORCE_COLOR"); ok && v != "" && v != "0" {
		return true
	}
	if v, ok := rt.LookupEnv("CLICOLOR_FORCE"); ok && v != "" && v != "0" {
		return true
	}
	return isTerminalWriter(rt.Stdout)
}

func isTerminalWriter(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	return term.IsTerminal(int(f.Fd()))
}

func mountSurfaces(root *ufcli.Command, rt *Runtime, surfaces []Surface, prefix string, onUsageErr ufcli.OnUsageErrorFunc) error {
	merged := make(map[string]*ufcli.Command)
	var order []string
	for _, s := range surfaces {
		if s == nil {
			continue
		}
		cmds, err := s.Commands(rt)
		if err != nil {
			return fmt.Errorf("surface %q: %w", s.Name(), err)
		}
		for _, c := range cmds {
			if existing, ok := merged[c.Name]; ok {
				existing.Commands = append(existing.Commands, c.Commands...)
				continue
			}
			merged[c.Name] = c
			order = append(order, c.Name)
		}
	}
	slices.Sort(order)
	for _, name := range order {
		cmd := merged[name]
		decorateSubcommands(cmd, rt, prefix, onUsageErr)
		root.Commands = append(root.Commands, cmd)
	}
	return nil
}

func decorateSubcommands(cmd *ufcli.Command, rt *Runtime, prefix string, onUsageErr ufcli.OnUsageErrorFunc) {
	if cmd == nil {
		return
	}
	if cmd.OnUsageError == nil {
		cmd.OnUsageError = onUsageErr
	}
	if len(cmd.Commands) > 0 {
		for _, child := range cmd.Commands {
			decorateSubcommands(child, rt, prefix, onUsageErr)
		}
		return
	}
	// Mirror shared execution/output flags onto leaf commands so placing flags
	// after `<resource> <verb>` works naturally in urfave/cli/v3.
	existing := make(map[string]struct{}, len(cmd.Flags))
	for _, f := range cmd.Flags {
		for _, n := range f.Names() {
			existing[n] = struct{}{}
		}
	}
	for _, sf := range sharedFlags(prefix, true) {
		collision := false
		for _, n := range sf.Names() {
			if _, ok := existing[n]; ok {
				collision = true
				break
			}
		}
		if !collision {
			cmd.Flags = append(cmd.Flags, sf)
		}
	}
	prevBefore := cmd.Before
	cmd.Before = func(ctx context.Context, c *ufcli.Command) (context.Context, error) {
		var err error
		ctx, err = applyLeafRuntimeOverrides(ctx, rt, c)
		if err != nil {
			return ctx, err
		}
		if prevBefore != nil {
			return prevBefore(ctx, c)
		}
		return ctx, nil
	}
}

// MapExitError converts execution errors and signal causes to semantic exit
// codes while emitting redacted stderr envelopes.
func MapExitError(ctx context.Context, rt *Runtime, err error) int {
	if err == nil && rt != nil && rt.unknownCmdErr != nil {
		err = rt.unknownCmdErr
	}
	if err == nil || errors.Is(err, syscall.EPIPE) {
		return uai.ExitOK
	}
	if errors.Is(err, context.Canceled) {
		cause := context.Cause(ctx)
		if errors.Is(cause, errSIGTERM) {
			return uai.ExitSIGTERM
		}
		if errors.Is(cause, errSIGINT) {
			return uai.ExitSIGINT
		}
	}
	if uerr, ok := errors.AsType[*uai.Error](err); ok {
		writeError(rt, uerr)
		return uerr.Code.ExitCode()
	}
	if exitErr, ok := errors.AsType[ufcli.ExitCoder](err); ok {
		if exitErr.ExitCode() != 0 {
			uerr := uai.UsageError(err.Error())
			if exitErr.ExitCode() != uai.ExitUsage {
				uerr = uai.RuntimeError(err.Error(), err)
			}
			writeError(rt, uerr)
		}
		return exitErr.ExitCode()
	}
	uerr := uai.NormalizeError(err)
	writeError(rt, uerr)
	return uerr.Code.ExitCode()
}

func writeError(rt *Runtime, uerr *uai.Error) {
	var redactFn func(string) string
	if rt.Redactor != nil {
		redactFn = rt.Redactor.RedactString
	}
	env := uerr.Envelope(redactFn)
	if rt.FormatText {
		writeTextError(rt, env)
		return
	}
	raw, err := json.Marshal(env, json.Deterministic(true))
	if err != nil {
		_, _ = fmt.Fprintf(rt.Stderr, `{"error_code":"runtime_error","message":"marshal error failed","retryable":false}`+"\n")
		return
	}
	_, _ = rt.Stderr.Write(append(raw, '\n'))
}

func writeTextError(rt *Runtime, env uai.ErrorEnvelope) {
	appName := "uai"
	if rt.App != nil && rt.App.Name != "" {
		appName = uai.EscapeTTYText(rt.App.Name)
	}
	msg := uai.EscapeTTYText(env.Message)
	if env.Hint != "" {
		_, _ = fmt.Fprintf(rt.Stderr, "%s: %s (%s)\n", appName, msg, uai.EscapeTTYText(env.Hint))
	} else {
		_, _ = fmt.Fprintf(rt.Stderr, "%s: %s\n", appName, msg)
	}
	for _, fe := range env.FieldErrors {
		if fe.Pointer != "" {
			_, _ = fmt.Fprintf(rt.Stderr, "  %s: %s\n", uai.EscapeTTYText(fe.Pointer), uai.EscapeTTYText(fe.Message))
			continue
		}
		_, _ = fmt.Fprintf(rt.Stderr, "  %s\n", uai.EscapeTTYText(fe.Message))
	}
}

func loadSafeConfig(rt *Runtime, explicitPath, xdgDir string) error {
	var data []byte
	var err error
	switch {
	case strings.TrimSpace(explicitPath) != "":
		data, err = readBoundedConfigFile(explicitPath)
		if err != nil {
			return err
		}
	case xdgDir != "":
		root, openErr := os.OpenRoot(xdgDir)
		if openErr != nil {
			if os.IsNotExist(openErr) {
				return nil
			}
			return uai.IOError("open XDG config directory", openErr)
		}
		defer func() { _ = root.Close() }()
		data, err = readBoundedRootConfig(root, "config.yaml")
		if err != nil {
			return err
		}
	default:
		return nil
	}
	if len(data) == 0 {
		return nil
	}
	var cfg map[string]any //allow:dynamic-map open-ended user YAML configuration values
	if err := safeyaml.UnmarshalStrict(data, &cfg); err != nil {
		return uai.UsageError(fmt.Sprintf("invalid config YAML: %v", err))
	}
	rt.Config = cfg
	return nil
}

func readBoundedConfigFile(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // explicit user-provided --config path
	if err != nil {
		return nil, uai.UsageError("cannot read explicit --config file")
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, uai.UsageError("--config must reference a regular file")
	}
	return readBoundedYAMLBytes(f)
}

func readBoundedRootConfig(root *os.Root, name string) ([]byte, error) {
	f, err := root.Open(name)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, uai.IOError("open XDG config.yaml", err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, uai.UsageError("XDG config.yaml must be a regular file")
	}
	return readBoundedYAMLBytes(f)
}

func readBoundedYAMLBytes(r io.Reader) ([]byte, error) {
	limited := &io.LimitedReader{R: r, N: safeyaml.MaxYAMLBytes + 1}
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, uai.IOError("read config YAML", err)
	}
	if limited.N == 0 {
		return nil, uai.UsageError(fmt.Sprintf("config YAML exceeds %d byte cap", safeyaml.MaxYAMLBytes))
	}
	return data, nil
}

func parseLogLevel(raw string) (slog.Level, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return slog.LevelDebug, true
	case "info":
		return slog.LevelInfo, true
	case "warn", "warning", "":
		return slog.LevelWarn, true
	case "error":
		return slog.LevelError, true
	default:
		return slog.LevelWarn, false
	}
}

func toEnvPrefix(name string) string {
	upper := strings.ToUpper(strings.TrimSpace(name))
	return strings.NewReplacer("-", "_", ".", "_", " ", "_").Replace(upper)
}

func writeTextOutput(w io.Writer, val any, color bool) error {
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	formatKey := func(k string) string {
		esc := uai.EscapeTTYText(k)
		if color {
			return "\x1b[1m" + esc + "\x1b[0m"
		}
		return esc
	}
	switch x := val.(type) {
	case map[string]any: //allow:dynamic-map generic JSON AST text table rendering
		_, hasLimit := x["limit"]
		_, hasTrunc := x["truncated"]
		if items, ok := x["items"].([]any); ok && hasLimit && hasTrunc {
			for i, item := range items {
				if m, ok := item.(map[string]any); ok { //allow:dynamic-map generic JSON AST item row
					writeMapRow(tw, i, m, formatKey)
				} else {
					_, _ = fmt.Fprintf(tw, "%d\t%s\n", i+1, uai.EscapeTTYText(fmt.Sprint(item)))
				}
			}
			if trunc, _ := x["truncated"].(bool); trunc {
				_, _ = fmt.Fprintln(tw, "(truncated; refine --limit or --fields)")
			}
			return tw.Flush()
		}
		for _, k := range sortedMapKeys(x) {
			_, _ = fmt.Fprintf(tw, "%s\t%s\n", formatKey(k), uai.EscapeTTYText(fmt.Sprint(x[k])))
		}
		return tw.Flush()
	default:
		_, err := fmt.Fprintln(w, uai.EscapeTTYText(fmt.Sprint(val)))
		return err
	}
}

func writeMapRow(tw *tabwriter.Writer, idx int, m map[string]any, formatKey func(string) string) { //allow:dynamic-map generic JSON AST item row
	keys := sortedMapKeys(m)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, formatKey(k)+"="+uai.EscapeTTYText(fmt.Sprint(m[k])))
	}
	_, _ = fmt.Fprintf(tw, "%d\t%s\n", idx+1, strings.Join(parts, "\t"))
}

func sortedMapKeys(m map[string]any) []string { //allow:dynamic-map generic JSON AST key sorting
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
