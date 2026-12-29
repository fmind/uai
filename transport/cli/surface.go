// Package cli implements the agent-first CLI runner.Surface projecting domain
// operations directly at root alongside reserved schema, skill, and prompt groups.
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

	"github.com/google/jsonschema-go/jsonschema"
	ufcli "github.com/urfave/cli/v3"

	"github.com/fmind/uai"
	"github.com/fmind/uai/runner"
)

// MaxInputBytes caps CLI --input JSON payloads to 1 MiB.
const MaxInputBytes = 1 << 20

// DefaultMaxPages bounds --all-pages --jsonl cursor pagination.
const DefaultMaxPages = 10

// Surface implements runner.Surface for UAI's agent-first CLI.
type Surface struct{}

// NewSurface constructs the CLI Surface.
func NewSurface() *Surface { return &Surface{} }

// Name returns the surface identifier.
func (*Surface) Name() string { return "cli" }

// Summary describes the CLI surface.
func (*Surface) Summary() string {
	return "Agent-first CLI domain commands, schema, skill, and prompt groups"
}

// Commands projects all domain operations at root plus schema, skill, and prompt groups.
func (*Surface) Commands(rt *runner.Runtime) ([]*ufcli.Command, error) {
	rootGroups := make(map[string]*ufcli.Command)
	var cmds []*ufcli.Command

	for _, op := range rt.App.Operations() {
		if len(op.CLIPath) == 0 {
			continue
		}
		leaf := buildOpCommand(rt, op)
		if len(op.CLIPath) == 1 {
			leaf.Category = "Operations"
			cmds = append(cmds, leaf)
			continue
		}
		attachNestedCommand(rootGroups, rt.App.Groups, op.CLIPath, leaf)
	}
	for _, g := range rootGroups {
		g.Category = "Operations"
		cmds = append(cmds, g)
	}
	schemaCmd := buildSchemaCommand(rt)
	schemaCmd.Category = "Introspection"
	manifestCmd := buildManifestCommand(rt)
	manifestCmd.Category = "Introspection"
	cmds = append(cmds, schemaCmd, manifestCmd)
	if rt.App.SkillFS != nil {
		sc := buildSkillCommand(rt)
		sc.Category = "Introspection"
		cmds = append(cmds, sc)
	}
	if rt.App.PromptsFS != nil {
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
	for _, seg := range path[1 : len(path)-1] {
		var next *ufcli.Command
		for _, child := range parent.Commands {
			if child.Name == seg {
				next = child
				break
			}
		}
		if next == nil {
			usage := seg + " operations"
			if custom := strings.TrimSpace(groupDescs[seg]); custom != "" {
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
	if op.CursorParam != "" {
		return true
	}
	if op.OutputSchema == nil {
		return false
	}
	items, ok := op.OutputSchema.Properties["items"]
	return ok && items != nil && (items.Type == "array" || slices.Contains(items.Types, "array"))
}

func buildOpCommand(rt *runner.Runtime, op *uai.Operation) *ufcli.Command {
	flags := synthesizeSchemaFlags(op.InputSchema)
	flags = append(flags,
		&ufcli.StringFlag{Name: "input", Usage: "Raw JSON input object or '-' for stdin (merged with explicit flags)"},
		&ufcli.IntFlag{Name: "max-bytes", Value: op.MaxResponseBytes, Usage: "Maximum serialized response bytes"},
	)
	if op.SupportsFields {
		flags = append(flags, &ufcli.StringFlag{Name: "fields", Usage: "Comma-separated allowlisted output fields"})
	}
	if isPagedOp(op) {
		flags = append(flags,
			&ufcli.BoolFlag{Name: "all-pages", Usage: "Follow next_cursor automatically when combined with --jsonl"},
			&ufcli.IntFlag{Name: "max-pages", Value: DefaultMaxPages, Usage: "Maximum pages fetched under --all-pages"},
		)
	}
	if op.HasDryRun {
		flags = append(flags, &ufcli.BoolFlag{Name: "dry-run", Aliases: []string{"n"}, Usage: "Preview planned mutations without side effects"})
	}
	if op.Annotations.Destructive {
		flags = append(flags, &ufcli.BoolFlag{Name: "yes", Aliases: []string{"y"}, Usage: "Confirm destructive operation in non-interactive mode"})
	}

	return &ufcli.Command{
		Name:        op.CLIPath[len(op.CLIPath)-1],
		Usage:       op.Summary,
		Description: formatOpDescription(op),
		Flags:       flags,
		Action: func(ctx context.Context, c *ufcli.Command) error {
			return runOpAction(ctx, rt, op, c)
		},
	}
}

func runOpAction(ctx context.Context, rt *runner.Runtime, op *uai.Operation, c *ufcli.Command) error {
	if c.Args().Len() > 0 {
		return uai.UsageError(fmt.Sprintf("unexpected positional argument %q (use named flags or --input JSON)", c.Args().First()))
	}
	dryRun := op.HasDryRun && c.Bool("dry-run")
	if op.Annotations.Destructive && !dryRun && !c.Bool("yes") {
		if rt.NoInput {
			return uai.UsageError("destructive operation refused under --no-input without --yes (or preview with --dry-run)")
		}
		return uai.UsageError("destructive operation requires --yes (or preview with --dry-run)")
	}
	rawInput, err := buildMergedInput(rt, op.InputSchema, c)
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
	if op.SupportsFields {
		fields = parseCSV(c.String("fields"))
	}
	timeout := c.Root().Duration("timeout")
	if !c.Root().IsSet("timeout") && rt.DefaultTimeout > 0 {
		timeout = rt.DefaultTimeout
	}
	opts := uai.InvokeOptions{
		DryRun:           dryRun,
		Fields:           fields,
		MaxResponseBytes: maxBytes,
		Timeout:          timeout,
	}
	if c.Root().Bool("jsonl") {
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

	res, _, err := op.Invoke(ctx, rawInput, opts)
	if err != nil {
		return err
	}
	return writeOutput(rt, c, res)
}

func runJSONLAction(ctx context.Context, rt *runner.Runtime, op *uai.Operation, rawInput map[string]any, opts uai.InvokeOptions, allPages bool, maxPages int) error {
	if maxPages <= 0 {
		maxPages = DefaultMaxPages
	}
	pages := 1
	if allPages {
		pages = maxPages
	}
	seenCursors := make(map[string]struct{})
	for pageNum := range pages {
		res, _, err := op.Invoke(ctx, rawInput, opts)
		if err != nil {
			return err
		}
		nextCursor, done, err := writePageJSONL(rt, res, pageNum)
		if err != nil || done || !allPages || nextCursor == "" {
			return err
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

func setNextCursorParam(rawInput map[string]any, op *uai.Operation, nextCursor string) error {
	field := resolveCursorField(op)
	var prop *jsonschema.Schema
	if op.InputSchema != nil {
		prop = op.InputSchema.Properties[field]
	}
	if effectiveType(prop) == "integer" {
		v, err := strconv.Atoi(nextCursor)
		if err != nil {
			return uai.UpstreamError("upstream pagination returned non-integer page cursor", err)
		}
		rawInput[field] = v
		return nil
	}
	rawInput[field] = nextCursor
	return nil
}

func resolveCursorField(op *uai.Operation) string {
	if op.CursorParam != "" {
		return op.CursorParam
	}
	if op.InputSchema == nil {
		return "cursor"
	}
	if _, hasCursor := op.InputSchema.Properties["cursor"]; hasCursor {
		return "cursor"
	}
	if _, hasPage := op.InputSchema.Properties["page"]; hasPage {
		return "page"
	}
	return "cursor"
}

func writePageJSONL(rt *runner.Runtime, res any, pageNum int) (nextCursor string, done bool, err error) {
	obj, ok := res.(map[string]any)
	if !ok {
		return "", true, writeJSONLine(rt.Stdout, res)
	}
	items, hasItems := obj["items"].([]any)
	if !hasItems {
		return "", true, writeJSONLine(rt.Stdout, obj)
	}
	for _, item := range items {
		if err := writeJSONLine(rt.Stdout, item); err != nil {
			return "", true, err
		}
	}
	if warns, ok := obj["warnings"].([]any); ok {
		for _, w := range warns {
			if ws, ok := w.(string); ok && ws != "" {
				_, _ = fmt.Fprintf(rt.Stderr, "%s: warning: %s\n", rt.App.Name, ws)
			}
		}
	}
	if truncated, _ := obj["truncated"].(bool); truncated {
		_, _ = fmt.Fprintf(rt.Stderr, "%s: notice: page %d truncated\n", rt.App.Name, pageNum+1)
	}
	next, _ := obj["next_cursor"].(string)
	return next, false, nil
}

var builtInOpFlagNames = map[string]struct{}{
	"input":     {},
	"fields":    {},
	"max-bytes": {},
	"all-pages": {},
	"max-pages": {},
	"dry-run":   {},
	"yes":       {},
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

// buildMergedInput parses optional --input (or '-' stdin, rejecting collision
// with --secret-stdin) into a JSON AST map and overlays explicitly set flags
// prior to schema validation.
func buildMergedInput(rt *runner.Runtime, s *jsonschema.Schema, c *ufcli.Command) (map[string]any, error) {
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

func readInputJSONMap(rt *runner.Runtime, c *ufcli.Command) (map[string]any, error) {
	rawBytes, err := readBoundedInputBytes(rt, c)
	if err != nil || len(rawBytes) == 0 {
		return map[string]any{}, err
	}
	merged, err := uai.DecodeExactJSONObject(rawBytes)
	if err != nil {
		return nil, uai.UsageError("invalid JSON object in --input")
	}
	return merged, nil
}

func readBoundedInputBytes(rt *runner.Runtime, c *ufcli.Command) ([]byte, error) {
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
	if strings.TrimSpace(c.Root().String("secret-stdin")) != "" {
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

func overlayFlagValue(dst map[string]any, propName string, prop *jsonschema.Schema, c *ufcli.Command) error {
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
			dst[propName] = parsed
		} else {
			var obj map[string]any
			if err := json.Unmarshal([]byte(c.String(flagName)), &obj); err != nil {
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
	if len(op.Examples) == 0 {
		return op.Description
	}
	var b strings.Builder
	if op.Description != "" {
		b.WriteString(op.Description)
		b.WriteString("\n\n")
	}
	b.WriteString("Examples:")
	for _, ex := range op.Examples {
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

func parseKeyValueOrJSONMap(values []string, flagName string) (map[string]any, error) {
	out := make(map[string]any, len(values))
	for _, raw := range values {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "{") {
			var obj map[string]any
			if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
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

func coerceCLIArg(v string) string {
	return strconv.Quote(v)
}
