// Package prompt loads, validates, and safely renders embedded prompts/*.md
// templates over map[string]string data with JSON Schema 2020-12 validation.
package prompt

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
	"text/template"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/fmind/uai"
	"github.com/fmind/uai/internal/safeyaml"
)

// Prompt validation and size ceilings.
const (
	MaxSourceBytes      = 64 << 10
	MaxRenderedBytes    = 128 << 10
	DefaultArgMaxLength = 1024
	HardArgMaxLength    = 4096
)

var (
	promptNameRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$`)
	argNameRe    = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
)

// ArgSpec defines one typed string prompt argument.
type ArgSpec struct {
	Name        string   `yaml:"name" json:"name"`
	Description string   `yaml:"description" json:"description"`
	Required    bool     `yaml:"required,omitempty" json:"required"`
	Default     string   `yaml:"default,omitempty" json:"default,omitzero"`
	Enum        []string `yaml:"enum,omitempty" json:"enum,omitempty"`
	Pattern     string   `yaml:"pattern,omitempty" json:"pattern,omitzero"`
	MaxLength   int      `yaml:"max_length,omitempty" json:"max_length,omitzero"`
	Example     string   `yaml:"example,omitempty" json:"example,omitzero"`
}

// Frontmatter represents the strict YAML frontmatter of prompts/<name>.md.
type Frontmatter struct {
	Name        string    `yaml:"name" json:"name"`
	Title       string    `yaml:"title" json:"title"`
	Description string    `yaml:"description" json:"description"`
	Operations  []string  `yaml:"operations,omitempty" json:"operations,omitempty"`
	Arguments   []ArgSpec `yaml:"arguments,omitempty" json:"arguments,omitempty"`
}

// Prompt is a compiled, validated prompt template ready for CLI, MCP, and HTTP.
type Prompt struct {
	Meta     Frontmatter
	Body     string
	Schema   *jsonschema.Schema
	Resolved *jsonschema.Resolved
	tmpl     *template.Template
}

// Catalog stores all prompts loaded from an embedded prompts/ filesystem.
type Catalog struct {
	prompts []*Prompt
	byName  map[string]*Prompt
}

// Load reads, validates, and compiles all prompts/*.md files from fsys.
func Load(fsys fs.FS) (*Catalog, error) {
	if fsys == nil {
		return nil, uai.UsageError("prompts filesystem must not be nil")
	}
	sub := fsys
	if info, err := fs.Stat(fsys, "prompts"); err == nil && info.IsDir() {
		var subErr error
		sub, subErr = fs.Sub(fsys, "prompts")
		if subErr != nil {
			return nil, uai.IOError("open prompts subtree", subErr)
		}
	}

	cat := &Catalog{byName: make(map[string]*Prompt)}
	err := fs.WalkDir(sub, ".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == "." {
			return nil
		}
		if err := validatePromptPath(p, d); err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(p, ".md") {
			return uai.UsageError(fmt.Sprintf("non-markdown file %q is forbidden in prompts/", p))
		}
		raw, err := readBoundedPromptFile(sub, p, MaxSourceBytes)
		if err != nil {
			return err
		}
		pr, err := parsePrompt(strings.TrimSuffix(path.Base(p), ".md"), raw)
		if err != nil {
			return err
		}
		if _, dup := cat.byName[pr.Meta.Name]; dup {
			return uai.UsageError(fmt.Sprintf("duplicate prompt name %q", pr.Meta.Name))
		}
		cat.byName[pr.Meta.Name] = pr
		cat.prompts = append(cat.prompts, pr)
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(cat.prompts, func(a, b *Prompt) int { return strings.Compare(a.Meta.Name, b.Meta.Name) })
	return cat, nil
}

// Prompts returns a defensive sorted slice of all prompts in the catalog.
func (c *Catalog) Prompts() []*Prompt {
	if c == nil {
		return nil
	}
	return slices.Clone(c.prompts)
}

// Get looks up a prompt by name.
func (c *Catalog) Get(name string) (*Prompt, bool) {
	if c == nil {
		return nil, false
	}
	p, ok := c.byName[name]
	return p, ok
}

// Check dry-renders every prompt using default/enum/example values and verifies
// all declared Meta.Operations exist in app (when app is non-nil).
func (c *Catalog) Check(app *uai.App) error {
	if c == nil {
		return nil
	}
	for _, p := range c.prompts {
		if app != nil {
			for _, opID := range p.Meta.Operations {
				if _, ok := app.Operation(opID); !ok {
					return uai.UsageError(fmt.Sprintf("prompt %q references unknown operation %q", p.Meta.Name, opID))
				}
			}
		}
		sample := make(map[string]string, len(p.Meta.Arguments))
		for _, arg := range p.Meta.Arguments {
			switch {
			case arg.Default != "":
				sample[arg.Name] = arg.Default
			case len(arg.Enum) > 0:
				sample[arg.Name] = arg.Enum[0]
			case arg.Example != "":
				sample[arg.Name] = arg.Example
			case arg.Required:
				sample[arg.Name] = "sample"
			}
		}
		if _, err := p.Render(sample); err != nil {
			return fmt.Errorf("prompt %q dry-render failed: %w", p.Meta.Name, err)
		}
	}
	return nil
}

// Render validates args strictly against the prompt's JSON Schema 2020-12 and
// renders the Markdown template strictly over map[string]string data.
func (p *Prompt) Render(args map[string]string) (string, error) {
	merged := make(map[string]string, len(p.Meta.Arguments))
	for _, spec := range p.Meta.Arguments {
		if spec.Default != "" {
			merged[spec.Name] = spec.Default
		}
	}
	for k, v := range args {
		if hasDisallowedPromptRune(v) {
			return "", uai.UsageError("prompt argument contains forbidden control or invisible Unicode characters",
				uai.FieldError{Pointer: "/" + k, Message: "forbidden control or invisible Unicode character"})
		}
		merged[k] = v
	}

	generic := make(map[string]any, len(merged)) //allow:dynamic-map jsonschema.Resolved.Validate requires map[string]any
	for k, v := range merged {
		generic[k] = v
	}
	if err := uai.ValidateValue(p.Schema, p.Resolved, generic); err != nil {
		return "", err
	}
	// Seed omitted optional declared arguments as "" after validation so
	// {{if .opt}} works while undeclared template variable typos still error.
	for _, spec := range p.Meta.Arguments {
		if _, exists := merged[spec.Name]; !exists {
			merged[spec.Name] = ""
		}
	}

	var buf bytes.Buffer
	if err := p.tmpl.Execute(&buf, merged); err != nil {
		return "", uai.RuntimeError("render prompt template", err)
	}
	if buf.Len() > MaxRenderedBytes {
		return "", uai.UsageError(fmt.Sprintf("rendered prompt exceeds %d byte cap", MaxRenderedBytes))
	}
	return buf.String(), nil
}

func validatePromptPath(p string, d fs.DirEntry) error {
	if !fs.ValidPath(p) {
		return uai.UsageError("invalid prompt path")
	}
	if d.Type()&fs.ModeSymlink != 0 {
		return uai.UsageError(fmt.Sprintf("symlinks are forbidden in prompts/ (%q)", p))
	}
	for seg := range strings.SplitSeq(p, "/") {
		if strings.HasPrefix(seg, ".") || strings.HasPrefix(seg, "_") {
			return uai.UsageError(fmt.Sprintf("dotfiles and underscore files are forbidden in prompts/ (%q)", p))
		}
	}
	return nil
}

func readBoundedPromptFile(fsys fs.FS, name string, maxBytes int64) ([]byte, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, uai.IOError("read prompt file", err)
	}
	defer func() { _ = f.Close() }()
	limited := &io.LimitedReader{R: f, N: maxBytes + 1}
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, uai.IOError("read prompt file", err)
	}
	if limited.N == 0 {
		return nil, uai.UsageError(fmt.Sprintf("prompt %q exceeds %d byte source cap", strings.TrimSuffix(path.Base(name), ".md"), maxBytes))
	}
	return data, nil
}

func parsePrompt(stem string, raw []byte) (*Prompt, error) {
	if len(raw) > MaxSourceBytes {
		return nil, uai.UsageError(fmt.Sprintf("prompt %q exceeds %d byte source cap", stem, MaxSourceBytes))
	}
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	if uai.HasUnsafeUnicode(text) {
		return nil, uai.UsageError(fmt.Sprintf("unsafe invisible Unicode detected in prompt %q", stem))
	}
	if !strings.HasPrefix(text, "---\n") {
		return nil, uai.UsageError(fmt.Sprintf("prompt %q must start with YAML frontmatter", stem))
	}
	fmText, body, found := strings.Cut(text[4:], "\n---\n")
	if !found {
		return nil, uai.UsageError(fmt.Sprintf("prompt %q frontmatter is missing closing delimiter", stem))
	}
	var meta Frontmatter
	if err := safeyaml.UnmarshalStrict([]byte(fmText), &meta); err != nil {
		return nil, uai.UsageError(fmt.Sprintf("invalid prompt %q frontmatter: %v", stem, err))
	}
	if err := validatePromptMeta(meta, stem); err != nil {
		return nil, err
	}
	schema, resolved, err := buildPromptSchema(meta)
	if err != nil {
		return nil, err
	}
	tmpl, err := template.New(meta.Name).Option("missingkey=error").Parse(body)
	if err != nil {
		return nil, uai.UsageError(fmt.Sprintf("invalid prompt %q template: %v", meta.Name, err))
	}
	return &Prompt{
		Meta:     meta,
		Body:     body,
		Schema:   schema,
		Resolved: resolved,
		tmpl:     tmpl,
	}, nil
}

func validatePromptMeta(meta Frontmatter, stem string) error {
	if !promptNameRe.MatchString(meta.Name) || meta.Name != stem {
		return uai.UsageError(fmt.Sprintf("prompt name %q must match filename stem %q", meta.Name, stem))
	}
	if strings.TrimSpace(meta.Title) == "" || len(meta.Title) > 120 {
		return uai.UsageError("prompt title must be 1..120 bytes")
	}
	if strings.TrimSpace(meta.Description) == "" || len(meta.Description) > 512 {
		return uai.UsageError("prompt description must be 1..512 bytes")
	}
	seenArgs := make(map[string]struct{}, len(meta.Arguments))
	for _, arg := range meta.Arguments {
		if !argNameRe.MatchString(arg.Name) {
			return uai.UsageError(fmt.Sprintf("invalid prompt argument name %q", arg.Name))
		}
		if _, dup := seenArgs[arg.Name]; dup {
			return uai.UsageError(fmt.Sprintf("duplicate prompt argument %q", arg.Name))
		}
		seenArgs[arg.Name] = struct{}{}
		if arg.Required && arg.Default != "" {
			return uai.UsageError(fmt.Sprintf("prompt argument %q cannot be both required and have a default", arg.Name))
		}
		if arg.MaxLength > HardArgMaxLength {
			return uai.UsageError(fmt.Sprintf("prompt argument %q max_length exceeds hard cap %d", arg.Name, HardArgMaxLength))
		}
		if arg.Pattern != "" && arg.Default == "" && len(arg.Enum) == 0 && arg.Example == "" {
			return uai.UsageError(fmt.Sprintf("prompt argument %q with pattern requires example, default, or enum", arg.Name))
		}
	}
	return nil
}

func buildPromptSchema(meta Frontmatter) (*jsonschema.Schema, *jsonschema.Resolved, error) {
	props := make(map[string]*jsonschema.Schema, len(meta.Arguments))
	var required []string
	for _, arg := range meta.Arguments {
		maxLen := arg.MaxLength
		if maxLen <= 0 {
			maxLen = DefaultArgMaxLength
		}
		ps := &jsonschema.Schema{
			Type:        "string",
			Description: arg.Description,
			MaxLength:   new(maxLen),
			Pattern:     arg.Pattern,
		}
		if len(arg.Enum) > 0 {
			enum := make([]any, 0, len(arg.Enum))
			for _, e := range arg.Enum {
				enum = append(enum, e)
			}
			ps.Enum = enum
		}
		props[arg.Name] = ps
		if arg.Required {
			required = append(required, arg.Name)
		}
	}
	s := &jsonschema.Schema{
		Schema:               uai.JSONSchema202012,
		Title:                meta.Title,
		Type:                 "object",
		Properties:           props,
		Required:             required,
		AdditionalProperties: uai.FalseSchema(),
	}
	res, err := s.Resolve(nil)
	if err != nil {
		return nil, nil, uai.UsageError(fmt.Sprintf("resolve prompt %q schema: %v", meta.Name, err))
	}
	return s, res, nil
}

func hasDisallowedPromptRune(s string) bool {
	for _, r := range s {
		if uai.IsUnsafeUnicodeRune(r) {
			return true
		}
		if (r < 0x20 && r != '\n' && r != '\t') || r == 0x7F {
			return true
		}
	}
	return false
}
