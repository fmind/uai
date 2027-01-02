package cli

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	ufcli "github.com/urfave/cli/v3"

	"github.com/fmind/uai"
)

// MaxInputBytes caps CLI --input JSON payloads to 1 MiB.
const MaxInputBytes = 1 << 20

// DefaultMaxPages bounds --all-pages --jsonl cursor pagination.
const DefaultMaxPages = 10

// CoreSurface implements Surface for UAI's built-in agent-first CLI domain,
// schema, manifest, skill, and prompt commands.
type CoreSurface struct{}

// NewSurface constructs UAI's built-in agent-first CLI CoreSurface.
func NewSurface() *CoreSurface { return &CoreSurface{} }

// Name returns the surface identifier.
func (*CoreSurface) Name() string { return "cli" }

// Summary describes the built-in CLI surface.
func (*CoreSurface) Summary() string {
	return "Agent-first CLI domain commands, schema, manifest, skill, and prompt groups"
}

// Commands projects domain operations at root alongside introspection groups.
func (*CoreSurface) Commands(rt *Runtime) ([]*ufcli.Command, error) {
	rootGroups := make(map[string]*ufcli.Command)
	var cmds []*ufcli.Command

	for _, op := range rt.App.Operations() {
		cliPath := op.CLIPath()
		if len(cliPath) == 0 {
			continue
		}
		leaf := buildOpCommand(rt, op, cliPath)
		if len(cliPath) == 1 {
			leaf.Category = "Operations"
			cmds = append(cmds, leaf)
			continue
		}
		attachNestedCommand(rootGroups, rt.App.Groups, cliPath, leaf)
	}
	for _, g := range rootGroups {
		g.Category = "Operations"
		cmds = append(cmds, g)
	}
	schemaCmd := buildSchemaCommand(rt)
	schemaCmd.Category = "Introspection"
	manifestCmd := buildManifestCommand(rt)
	manifestCmd.Category = "Introspection"
	versionCmd := buildVersionCommand(rt)
	versionCmd.Category = "Introspection"
	cmds = append(cmds, schemaCmd, manifestCmd, versionCmd)
	if rt.App.SkillFS != nil {
		sc := buildSkillCommand(rt)
		sc.Category = "Introspection"
		cmds = append(cmds, sc)
	}
	if rt.App.PromptFS != nil {
		pc := buildPromptCommand(rt)
		pc.Category = "Introspection"
		cmds = append(cmds, pc)
	}
	return cmds, nil
}

func attachNestedCommand(roots map[string]*ufcli.Command, groupDescs map[string]string, path []string, leaf *ufcli.Command) {
	parent, ok := roots[path[0]]
	if !ok {
		usage := path[0] + " operations"
		if custom := strings.TrimSpace(groupDescs[path[0]]); custom != "" {
			usage = custom
		}
		parent = &ufcli.Command{
			Name:  path[0],
			Usage: usage,
		}
		roots[path[0]] = parent
	}
	for i, seg := range path[1 : len(path)-1] {
		var next *ufcli.Command
		for _, child := range parent.Commands {
			if child.Name == seg {
				next = child
				break
			}
		}
		if next == nil {
			dottedPrefix := strings.Join(path[:i+2], ".")
			usage := seg + " operations"
			if custom := strings.TrimSpace(groupDescs[dottedPrefix]); custom != "" {
				usage = custom
			} else if custom := strings.TrimSpace(groupDescs[seg]); custom != "" {
				usage = custom
			}
			next = &ufcli.Command{Name: seg, Usage: usage}
			parent.Commands = append(parent.Commands, next)
		}
		parent = next
	}
	parent.Commands = append(parent.Commands, leaf)
}

func isPagedOp(op *uai.Operation) bool {
	return op.IsPaged()
}

func buildOpCommand(rt *Runtime, op *uai.Operation, cliPath []string) *ufcli.Command {
	flags := synthesizeSchemaFlags(op.InputSchema())
	flags = append(flags,
		&ufcli.StringFlag{Name: "input", Usage: "Raw JSON input object or '-' for stdin (merged with explicit flags)"},
		&ufcli.IntFlag{Name: "max-bytes", Value: op.MaxResponseBytes(), Usage: "Maximum serialized response bytes"},
	)
	if op.SupportsFields() {
		flags = append(flags, &ufcli.StringFlag{Name: "fields", Usage: "Comma-separated allowlisted output fields"})
	}
	if isPagedOp(op) {
		flags = append(flags,
			&ufcli.BoolFlag{Name: "all-pages", Usage: "Follow next_cursor automatically when combined with --jsonl"},
			&ufcli.IntFlag{Name: "max-pages", Value: DefaultMaxPages, Usage: "Maximum pages fetched under --all-pages"},
		)
	}
	if op.HasDryRun() {
		flags = append(flags, &ufcli.BoolFlag{Name: "dry-run", Aliases: []string{"n"}, Usage: "Preview planned mutations without side effects"})
	}
	if op.Annotations().Destructive {
		flags = append(flags, &ufcli.BoolFlag{Name: "yes", Aliases: []string{"y"}, Usage: "Confirm destructive operation in non-interactive mode"})
	}

	return &ufcli.Command{
		Name:        cliPath[len(cliPath)-1],
		Usage:       op.Summary(),
		Description: formatOpDescription(op),
		Flags:       flags,
		Action: func(ctx context.Context, c *ufcli.Command) error {
			return runOpAction(ctx, rt, op, c)
		},
	}
}

func runOpAction(ctx context.Context, rt *Runtime, op *uai.Operation, c *ufcli.Command) error {
	if c.Args().Len() > 0 {
		return uai.UsageError(fmt.Sprintf("unexpected positional argument %q (use named flags or --input JSON)", c.Args().First()))
	}
	dryRun := op.HasDryRun() && c.Bool("dry-run")
	if op.Annotations().Destructive && !dryRun && !c.Bool("yes") {
		if rt.NoInput {
			return uai.UsageError("destructive operation refused under --no-input without --yes (or preview with --dry-run)")
		}
		return uai.UsageError("destructive operation requires --yes (or preview with --dry-run)")
	}
	rawInput, err := buildMergedInput(rt, op.InputSchema(), c)
	if err != nil {
		return err
	}

	maxBytes := 0
	if c.IsSet("max-bytes") {
		if c.Int("max-bytes") <= 0 {
			return uai.UsageError("--max-bytes must be a positive integer")
		}
		maxBytes = c.Int("max-bytes")
	}
	var fields []string
	if op.SupportsFields() {
		fields = parseCSV(c.String("fields"))
	}
	var timeout time.Duration
	if lineageIsSet(c, "timeout") {
		timeout = lineageDuration(c, "timeout")
		if timeout <= 0 {
			return uai.UsageError("--timeout must be a positive duration")
		}
	} else if rt.DefaultTimeout > 0 {
		timeout = rt.DefaultTimeout
	}
	opts := uai.InvokeOptions{
		DryRun:           dryRun,
		Fields:           fields,
		MaxResponseBytes: maxBytes,
		Timeout:          timeout,
	}
	if lineageBool(c, "jsonl") {
		paged := isPagedOp(op)
		allPages := paged && c.Bool("all-pages")
		maxPages := DefaultMaxPages
		if paged {
			if c.IsSet("max-pages") && c.Int("max-pages") <= 0 {
				return uai.UsageError("--max-pages must be a positive integer")
			}
			maxPages = c.Int("max-pages")
		}
		return runJSONLAction(ctx, rt, op, rawInput, opts, allPages, maxPages)
	}

	res, err := op.Invoke(ctx, rawInput, opts)
	if err != nil {
		return err
	}
	if !rt.FormatText && !lineageBool(c, "pretty") && len(res.JSON) > 0 {
		_, err = rt.Stdout.Write(append(slices.Clone(res.JSON), '\n'))
		return err
	}
	return WriteOutput(rt, c, res.Value)
}

func runJSONLAction(ctx context.Context, rt *Runtime, op *uai.Operation, rawInput map[string]any, opts uai.InvokeOptions, allPages bool, maxPages int) error { //allow:dynamic-map schema-less JSON AST CLI input
	if maxPages <= 0 {
		maxPages = DefaultMaxPages
	}
	pages := 1
	if allPages {
		pages = maxPages
	}
	runCtx := ctx
	if allPages {
		outerTimeout := opts.Timeout
		if outerTimeout <= 0 {
			outerTimeout = op.Timeout()
		}
		if outerTimeout > 0 {
			var cancel context.CancelFunc
			runCtx, cancel = context.WithTimeout(ctx, outerTimeout)
			defer cancel()
		}
	}
	seenCursors := make(map[string]struct{})
	for pageNum := range pages {
		res, err := op.Invoke(runCtx, rawInput, opts)
		if err != nil {
			return err
		}
		nextCursor, truncated, done, err := writePageJSONL(rt, op.IsPaged(), res.Value, pageNum)
		if err != nil {
			return err
		}
		if allPages && truncated && nextCursor == "" {
			return uai.UsageError("page truncated to byte budget during --all-pages; pass --fields, lower --limit, or raise --max-bytes")
		}
		if done || !allPages || nextCursor == "" {
			return nil
		}
		if _, seen := seenCursors[nextCursor]; seen {
			return uai.UpstreamError("upstream pagination repeated cursor", nil)
		}
		seenCursors[nextCursor] = struct{}{}
		if err := setNextCursorParam(rawInput, op, nextCursor); err != nil {
			return err
		}
	}
	_, _ = fmt.Fprintf(rt.Stderr, "%s: notice: stopped after --max-pages=%d\n", rt.App.Name, maxPages)
	return nil
}

func setNextCursorParam(rawInput map[string]any, op *uai.Operation, nextCursor string) error { //allow:dynamic-map schema-less JSON AST CLI input
	field := resolveCursorField(op)
	segs := strings.Split(field, ".")
	prop := op.InputSchema()
	target := rawInput
	for _, seg := range segs[:len(segs)-1] {
		if prop != nil {
			prop = prop.Properties[seg]
		}
		nextMap, ok := target[seg].(map[string]any) //allow:dynamic-map nested cursor container object
		if !ok || nextMap == nil {
			nextMap = map[string]any{} //allow:dynamic-map nested cursor container object
			target[seg] = nextMap
		}
		target = nextMap
	}
	leaf := segs[len(segs)-1]
	if prop != nil {
		prop = prop.Properties[leaf]
	}
	if effectiveType(prop) == "integer" {
		v, err := strconv.Atoi(nextCursor)
		if err != nil {
			return uai.UpstreamError("upstream pagination returned non-integer page cursor", err)
		}
		target[leaf] = v
		return nil
	}
	target[leaf] = nextCursor
	return nil
}

func resolveCursorField(op *uai.Operation) string {
	if cp := op.CursorParam(); cp != "" {
		return cp
	}
	inSchema := op.InputSchema()
	if inSchema == nil {
		return "cursor"
	}
	if _, hasCursor := inSchema.Properties["cursor"]; hasCursor {
		return "cursor"
	}
	if _, hasPage := inSchema.Properties["page"]; hasPage {
		return "page"
	}
	return "cursor"
}

func writePageJSONL(rt *Runtime, isPaged bool, res any, pageNum int) (nextCursor string, truncated, done bool, err error) {
	if !isPaged {
		return "", false, true, WriteJSONLine(rt.Stdout, res)
	}
	obj, ok := res.(map[string]any) //allow:dynamic-map schema-less JSON AST page envelope
	if !ok {
		return "", false, true, WriteJSONLine(rt.Stdout, res)
	}
	items, hasItems := obj["items"].([]any)
	if !hasItems {
		return "", false, true, WriteJSONLine(rt.Stdout, obj)
	}
	for _, item := range items {
		if err := WriteJSONLine(rt.Stdout, item); err != nil {
			return "", false, true, err
		}
	}
	switch warns := obj["warnings"].(type) {
	case []any:
		for _, w := range warns {
			if ws, ok := w.(string); ok && ws != "" {
				_, _ = fmt.Fprintf(rt.Stderr, "%s: warning: %s\n", rt.App.Name, ws)
			}
		}
	case []string:
		for _, ws := range warns {
			if ws != "" {
				_, _ = fmt.Fprintf(rt.Stderr, "%s: warning: %s\n", rt.App.Name, ws)
			}
		}
	}
	truncated, _ = obj["truncated"].(bool)
	if truncated {
		_, _ = fmt.Fprintf(rt.Stderr, "%s: notice: page %d truncated\n", rt.App.Name, pageNum+1)
	}
	next, _ := obj["next_cursor"].(string)
	return next, truncated, false, nil
}

var builtInOpFlagNames = map[string]struct{}{
	"input":        {},
	"fields":       {},
	"max-bytes":    {},
	"all-pages":    {},
	"max-pages":    {},
	"dry-run":      {},
	"yes":          {},
	"format":       {},
	"pretty":       {},
	"jsonl":        {},
	"color":        {},
	"no-color":     {},
	"no-input":     {},
	"log-level":    {},
	"timeout":      {},
	"secret-stdin": {},
}

func synthesizeSchemaFlags(s *jsonschema.Schema) []ufcli.Flag {
	if s == nil || len(s.Properties) == 0 {
		return nil
	}
	names := make([]string, 0, len(s.Properties))
	for name := range s.Properties {
		names = append(names, name)
	}
	slices.Sort(names)

	flags := make([]ufcli.Flag, 0, len(names))
	for _, propName := range names {
		prop := s.Properties[propName]
		flagName := strings.ReplaceAll(propName, "_", "-")
		if _, reserved := builtInOpFlagNames[flagName]; reserved {
			flagName = "arg-" + flagName
		}
		usage := prop.Description
		if slices.Contains(s.Required, propName) {
			if usage != "" {
				usage += " (required)"
			} else {
				usage = "(required)"
			}
		}
		switch effectiveType(prop) {
		case "integer":
			flags = append(flags, &ufcli.IntFlag{Name: flagName, Usage: usage})
		case "number":
			flags = append(flags, &ufcli.Float64Flag{Name: flagName, Usage: usage})
		case "boolean":
			flags = append(flags, &ufcli.BoolFlag{Name: flagName, Usage: usage})
		case "array":
			flags = append(flags, &ufcli.StringSliceFlag{Name: flagName, Usage: usage})
		case "object":
			if isStringMapSchema(prop) {
				flags = append(flags, &ufcli.StringSliceFlag{Name: flagName, Usage: usage + " (repeatable key=value or JSON object)"})
			} else {
				flags = append(flags, &ufcli.StringFlag{Name: flagName, Usage: usage})
			}
		default:
			flags = append(flags, &ufcli.StringFlag{Name: flagName, Usage: usage})
		}
	}
	return flags
}

func effectiveType(s *jsonschema.Schema) string {
	if s == nil {
		return "string"
	}
	if s.Type != "" {
		return s.Type
	}
	for _, t := range s.Types {
		if t != "null" {
			return t
		}
	}
	return "string"
}

func buildMergedInput(rt *Runtime, s *jsonschema.Schema, c *ufcli.Command) (map[string]any, error) { //allow:dynamic-map schema-less JSON AST CLI input merge
	merged, err := readInputJSONMap(rt, c)
	if err != nil {
		return nil, err
	}
	if s == nil {
		return merged, nil
	}
	for propName, prop := range s.Properties {
		if err := overlayFlagValue(merged, propName, prop, c); err != nil {
			return nil, err
		}
	}
	return merged, nil
}

func readInputJSONMap(rt *Runtime, c *ufcli.Command) (map[string]any, error) { //allow:dynamic-map schema-less JSON AST CLI input
	rawBytes, err := readBoundedInputBytes(rt, c)
	if err != nil || len(rawBytes) == 0 {
		return map[string]any{}, err //allow:dynamic-map schema-less JSON AST CLI input
	}
	merged, err := uai.DecodeExactJSONObject(rawBytes)
	if err != nil {
		return nil, uai.UsageError("invalid JSON object in --input")
	}
	return merged, nil
}

func readBoundedInputBytes(rt *Runtime, c *ufcli.Command) ([]byte, error) {
	rawSpec := strings.TrimSpace(c.String("input"))
	if rawSpec == "" {
		return nil, nil
	}
	if rawSpec != "-" {
		if len(rawSpec) > MaxInputBytes {
			return nil, uai.UsageError("--input payload exceeds 1 MiB limit")
		}
		return []byte(rawSpec), nil
	}
	if strings.TrimSpace(lineageString(c, "secret-stdin")) != "" {
		return nil, uai.UsageError("--input - cannot be combined with --secret-stdin")
	}
	limited := &io.LimitedReader{R: rt.Stdin, N: MaxInputBytes + 1}
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, uai.IOError("read JSON payload from stdin", err)
	}
	if limited.N == 0 {
		return nil, uai.UsageError("stdin --input payload exceeds 1 MiB limit")
	}
	return data, nil
}

func overlayFlagValue(dst map[string]any, propName string, prop *jsonschema.Schema, c *ufcli.Command) error { //allow:dynamic-map schema-less JSON AST CLI input overlay
	flagName := strings.ReplaceAll(propName, "_", "-")
	if _, reserved := builtInOpFlagNames[flagName]; reserved {
		flagName = "arg-" + flagName
	}
	if !c.IsSet(flagName) {
		return nil
	}
	typ := effectiveType(prop)
	switch typ {
	case "integer":
		dst[propName] = c.Int(flagName)
	case "number":
		dst[propName] = c.Float64(flagName)
	case "boolean":
		dst[propName] = c.Bool(flagName)
	case "array":
		elems, err := coerceArrayFlagValues(c.StringSlice(flagName), prop.Items)
		if err != nil {
			return uai.UsageError(fmt.Sprintf("flag --%s: %v", flagName, err))
		}
		dst[propName] = elems
	case "object":
		if isStringMapSchema(prop) {
			parsed, err := parseKeyValueOrJSONMap(c.StringSlice(flagName), flagName)
			if err != nil {
				return err
			}
			if existing, ok := dst[propName].(map[string]any); ok && existing != nil { //allow:dynamic-map merge map flags onto --input map
				maps.Copy(existing, parsed)
			} else {
				dst[propName] = parsed
			}
		} else {
			obj, err := uai.DecodeExactJSONObject([]byte(c.String(flagName)))
			if err != nil {
				return uai.UsageError(fmt.Sprintf("flag --%s must be a JSON object", flagName))
			}
			dst[propName] = obj
		}
	default:
		dst[propName] = c.String(flagName)
	}
	return nil
}

func formatOpDescription(op *uai.Operation) string {
	examples := op.Examples()
	if len(examples) == 0 {
		return op.Description()
	}
	var b strings.Builder
	if desc := op.Description(); desc != "" {
		b.WriteString(desc)
		b.WriteString("\n\n")
	}
	b.WriteString("Examples:")
	for _, ex := range examples {
		b.WriteString("\n  ")
		if ex.Name != "" {
			b.WriteString(ex.Name)
			b.WriteString(": ")
		}
		if raw, err := json.Marshal(ex.Input, json.Deterministic(true)); err == nil {
			b.WriteString("--input '")
			b.Write(raw)
			b.WriteByte('\'')
		}
	}
	return b.String()
}

func isStringMapSchema(prop *jsonschema.Schema) bool {
	if prop == nil || prop.AdditionalProperties == nil {
		return false
	}
	return effectiveType(prop.AdditionalProperties) == "string" && len(prop.Properties) == 0
}

func parseKeyValueOrJSONMap(values []string, flagName string) (map[string]any, error) { //allow:dynamic-map schema-less JSON AST object flag
	out := make(map[string]any, len(values)) //allow:dynamic-map schema-less JSON AST object flag
	for _, raw := range values {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "{") {
			obj, err := uai.DecodeExactJSONObject([]byte(trimmed))
			if err != nil {
				return nil, uai.UsageError(fmt.Sprintf("flag --%s must be key=value or a valid JSON object", flagName))
			}
			maps.Copy(out, obj)
			continue
		}
		k, v, ok := strings.Cut(trimmed, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return nil, uai.UsageError(fmt.Sprintf("flag --%s expects key=value or JSON object", flagName))
		}
		out[strings.TrimSpace(k)] = v
	}
	return out, nil
}

func coerceArrayFlagValues(raw []string, itemSchema *jsonschema.Schema) ([]any, error) {
	itemType := effectiveType(itemSchema)
	out := make([]any, 0, len(raw))
	for _, s := range raw {
		switch itemType {
		case "integer":
			v, err := strconv.Atoi(s)
			if err != nil {
				return nil, fmt.Errorf("expected integer item: %w", err)
			}
			out = append(out, v)
		case "number":
			v, err := strconv.ParseFloat(s, 64)
			if err != nil {
				return nil, fmt.Errorf("expected number item: %w", err)
			}
			out = append(out, v)
		case "boolean":
			v, err := strconv.ParseBool(s)
			if err != nil {
				return nil, fmt.Errorf("expected boolean item: %w", err)
			}
			out = append(out, v)
		default:
			out = append(out, s)
		}
	}
	return out, nil
}

func parseCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for part := range strings.SplitSeq(raw, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
