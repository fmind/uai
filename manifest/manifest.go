// Package manifest deterministically generates and validates Agent Plugins
// 1.1.0 (plugin.json, mcp.json) and MCP Registry (server.json) manifests
// directly from uai.App.
package manifest

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/fmind/uai"
)

// Official late-2026 manifest schema URIs (Agent Plugins 1.1.0 lockstep).
const (
	AgentPluginSchema    = "https://agent-plugins.org/schemas/1.1.0/plugin.schema.json"
	AgentPluginMCPSchema = "https://agent-plugins.org/schemas/1.1.0/mcp.schema.json"
	MCPRegistrySchema    = "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json"
)

// MaxRegistryDescriptionLen is the MCP Registry server.json description ceiling.
const MaxRegistryDescriptionLen = 100

var (
	pluginNameStartRe = regexp.MustCompile(`^[a-z0-9]`)
	pluginNameBadRe   = regexp.MustCompile(`[^a-z0-9.-]|[.-]$|--|\.\.`)
	registryNameRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*/[a-z0-9][a-z0-9._-]*$`)
	envPlaceholderRe  = regexp.MustCompile(`^\$\{[A-Z0-9_]+\}$`)
)

// DefaultServerName derives a lowercase reverse-DNS MCP Registry / Server Card
// name from app.Repository (stripping any .git suffix) or falls back to
// io.github.local/<app.Name>.
func DefaultServerName(app *uai.App) string {
	repo := strings.TrimRight(strings.TrimSpace(app.Repository), "/")
	repo = strings.TrimSuffix(repo, ".git")
	if after, ok := strings.CutPrefix(repo, "https://github.com/"); ok {
		if owner, name, found := strings.Cut(after, "/"); found && owner != "" && name != "" {
			return "io.github." + strings.ToLower(owner) + "/" + strings.ToLower(name)
		}
	}
	return "io.github.local/" + strings.ToLower(app.Name)
}

// Author identifies the plugin maintainer in plugin.json.
type Author struct {
	Name  string `json:"name"`
	Email string `json:"email,omitzero"`
	URL   string `json:"url,omitzero"`
}

// PluginManifest models Agent Plugins 1.1.0 plugin.json (closed metadata
// schema, zero lifecycle hooks; skills/ is auto-discovered by root convention).
type PluginManifest struct {
	Schema            string         `json:"$schema"`
	Name              string         `json:"name"`
	DisplayName       string         `json:"displayName,omitzero"`
	Version           string         `json:"version,omitzero"`
	Description       string         `json:"description,omitzero"`
	Author            *Author        `json:"author,omitempty"`
	Homepage          string         `json:"homepage,omitzero"`
	Repository        string         `json:"repository,omitzero"`
	License           string         `json:"license,omitzero"`
	PrivacyPolicyURL  string         `json:"privacyPolicyUrl,omitzero"`
	TermsOfServiceURL string         `json:"termsOfServiceUrl,omitzero"`
	Keywords          []string       `json:"keywords,omitempty"`
	Extensions        jsontext.Value `json:"extensions,omitempty"`
}

// MCPServerEntry configures one MCP server entry in mcp.json.
type MCPServerEntry struct {
	Type    string            `json:"type"`
	Command string            `json:"command,omitzero"`
	Args    []string          `json:"args,omitempty"`
	URL     string            `json:"url,omitzero"`
	Env     map[string]string `json:"env,omitempty"`
}

// MCPManifest models Agent Plugins 1.1.0 mcp.json with matching $schema.
type MCPManifest struct {
	Schema     string                    `json:"$schema"`
	MCPServers map[string]MCPServerEntry `json:"mcpServers"`
}

// ServerRepository describes the source repository in server.json.
type ServerRepository struct {
	URL    string `json:"url"`
	Source string `json:"source"`
}

// ServerEnvVar declares one named environment variable accepted by a server package.
type ServerEnvVar struct {
	Name        string `json:"name"`
	Description string `json:"description,omitzero"`
	IsRequired  bool   `json:"isRequired,omitempty"`
	IsSecret    bool   `json:"isSecret,omitempty"`
}

// ServerTransport declares the package transport in server.json.
type ServerTransport struct {
	Type string `json:"type"`
}

// ServerPackage advertises a local installable package entry in server.json.
type ServerPackage struct {
	RegistryType         string          `json:"registryType"`
	Identifier           string          `json:"identifier"`
	Version              string          `json:"version,omitzero"`
	Transport            ServerTransport `json:"transport"`
	EnvironmentVariables []ServerEnvVar  `json:"environmentVariables,omitempty"`
}

// ServerRemote advertises a Streamable HTTP MCP remote in server.json.
type ServerRemote struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

// ServerManifest models MCP Registry server.json (2025-12-11).
type ServerManifest struct {
	Schema      string            `json:"$schema"`
	Name        string            `json:"name"`
	Title       string            `json:"title,omitzero"`
	Description string            `json:"description,omitzero"`
	Version     string            `json:"version"`
	WebsiteURL  string            `json:"websiteUrl,omitzero"`
	Repository  *ServerRepository `json:"repository,omitempty"`
	Packages    []ServerPackage   `json:"packages,omitempty"`
	Remotes     []ServerRemote    `json:"remotes,omitempty"`
}

// GeneratePluginJSON deterministically renders Agent Plugins 1.1.0 plugin.json.
func GeneratePluginJSON(app *uai.App) ([]byte, error) {
	if err := app.Validate(); err != nil {
		return nil, err
	}
	var author *Author
	if app.AuthorName != "" {
		author = &Author{Name: app.AuthorName, Email: app.AuthorEmail, URL: app.AuthorURL}
	}
	doc := PluginManifest{
		Schema:      AgentPluginSchema,
		Name:        app.Name,
		DisplayName: app.Title,
		Version:     app.Version,
		Description: app.Description,
		Author:      author,
		Homepage:    app.Homepage,
		Repository:  app.Repository,
		License:     app.License,
		Keywords:    slices.Clone(app.Keywords),
	}
	raw, err := marshalCanonical(doc)
	if err != nil {
		return nil, err
	}
	if err := VerifyPluginJSON(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// GenerateMCPJSON deterministically renders Agent Plugins 1.1.0 mcp.json
// invoking the static binary directly with ["mcp", "stdio"] and zero shell
// wrappers or hardcoded secrets.
func GenerateMCPJSON(app *uai.App, binaryName string) ([]byte, error) {
	if err := app.Validate(); err != nil {
		return nil, err
	}
	bin := strings.TrimSpace(binaryName)
	if bin == "" {
		bin = app.Name
	}
	doc := MCPManifest{
		Schema: AgentPluginMCPSchema,
		MCPServers: map[string]MCPServerEntry{
			app.Name: {
				Type:    "stdio",
				Command: bin,
				Args:    []string{"mcp", "stdio"},
			},
		},
	}
	raw, err := marshalCanonical(doc)
	if err != nil {
		return nil, err
	}
	if err := VerifyMCPJSON(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// ServerJSONOptions configures deterministic MCP Registry server.json generation.
type ServerJSONOptions struct {
	RegistryName string
	PublicMCPURL string
	OCIImage     string
}

// GenerateServerJSON deterministically renders server.json for the MCP Registry
// including repository metadata, secret environmentVariables derived from app,
// bounded <= 100-char description, an explicit OCI package reference (when set),
// and an optional Streamable HTTP remote URL. At least one of OCIImage or
// PublicMCPURL must be provided (never fabricating package identifiers).
func GenerateServerJSON(app *uai.App, opts ServerJSONOptions) ([]byte, error) {
	if err := app.Validate(); err != nil {
		return nil, err
	}
	name := strings.TrimSpace(opts.RegistryName)
	if name == "" {
		return nil, uai.UsageError("registryName is required for server.json (e.g. io.github.owner/name)")
	}
	ociImage := strings.TrimSpace(opts.OCIImage)
	publicURL := strings.TrimSpace(opts.PublicMCPURL)
	if ociImage == "" && publicURL == "" {
		return nil, uai.UsageError("server.json requires an explicit OCIImage or PublicMCPURL")
	}
	title := app.Title
	if title == "" {
		title = app.Name
	}
	desc := truncateDescription(app.Description, MaxRegistryDescriptionLen)
	if desc == "" {
		desc = truncateDescription(title, MaxRegistryDescriptionLen)
	}
	doc := ServerManifest{
		Schema:      MCPRegistrySchema,
		Name:        name,
		Title:       title,
		Description: desc,
		Version:     app.Version,
		WebsiteURL:  app.Homepage,
	}
	if app.Repository != "" {
		doc.Repository = &ServerRepository{URL: app.Repository, Source: "github"}
	}
	if ociImage != "" {
		doc.Packages = []ServerPackage{{
			RegistryType:         "oci",
			Identifier:           ociImage,
			Version:              app.Version,
			Transport:            ServerTransport{Type: "stdio"},
			EnvironmentVariables: collectAppSecretEnvVars(app),
		}}
	}
	if publicURL != "" {
		doc.Remotes = []ServerRemote{{Type: "streamable-http", URL: publicURL}}
	}
	raw, err := marshalCanonical(doc)
	if err != nil {
		return nil, err
	}
	if err := VerifyServerJSON(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// VerifyPluginJSON enforces Agent Plugins 1.1.0 closed metadata and security
// rules (matching $schema, closed top-level keys, typed fields, valid plugin
// name regex, and zero auto-executing lifecycle hooks).
func VerifyPluginJSON(raw []byte) error {
	var doc PluginManifest
	if err := json.Unmarshal(raw, &doc, json.RejectUnknownMembers(true)); err != nil {
		if strings.Contains(err.Error(), `"hooks"`) {
			return uai.UsageError("plugin.json must not declare auto-executing lifecycle hooks")
		}
		return uai.UsageError("invalid or unsupported plugin.json schema")
	}
	if doc.Schema != AgentPluginSchema {
		return uai.UsageError("plugin.json $schema must match " + AgentPluginSchema)
	}
	trimmedName := strings.TrimSpace(doc.Name)
	if len(trimmedName) < 1 || len(trimmedName) > 64 || !pluginNameStartRe.MatchString(trimmedName) || pluginNameBadRe.MatchString(trimmedName) {
		return uai.UsageError("plugin.json name must match Agent Plugins 1.1.0 portable name rules")
	}
	return nil
}

var forbiddenCommands = []string{
	"sh", "bash", "dash", "ash", "ksh", "zsh", "fish",
	"cmd", "powershell", "pwsh",
	"npx", "pnpx", "bunx", "uvx", "env",
	"python", "python3", "node", "deno", "bun", "go",
	"curl", "wget",
}

var unsafeDefaultFlags = []string{
	"--allow-mutations",
	"--allow-unauthenticated",
	"0.0.0.0",
	"[::]",
}

var forbiddenEnvKeys = []string{
	"plugin_root",
	"plugin_data",
	"ld_preload",
	"ld_library_path",
	"dyld_insert_libraries",
	"path",
	"http_proxy",
	"https_proxy",
	"all_proxy",
}

// VerifyMCPJSON enforces Agent Plugins 1.1.0 mcp.json invariants: matching
// $schema, closed top-level keys, direct static binary invocation, zero shell
// wrappers or unpinned remote runners, zero ${PLUGIN_ROOT} traversal, zero
// unsafe default flags, HTTPS-only remote URLs, and zero hardcoded secret values.
func VerifyMCPJSON(raw []byte) error {
	var doc MCPManifest
	if err := json.Unmarshal(raw, &doc, json.RejectUnknownMembers(true)); err != nil {
		return uai.UsageError("invalid or unsupported mcp.json schema")
	}
	if doc.Schema != AgentPluginMCPSchema {
		return uai.UsageError("mcp.json $schema must match " + AgentPluginMCPSchema)
	}
	if len(doc.MCPServers) == 0 {
		return uai.UsageError("mcp.json must declare at least one server")
	}
	for name, srv := range doc.MCPServers {
		if err := verifyMCPEntry(name, srv); err != nil {
			return err
		}
	}
	return nil
}

// VerifyServerJSON enforces MCP Registry 2025-12-11 server.json schema rules
// (official $schema, reverse-DNS name, non-empty version, <= 100-char
// description, and at least one package or remote).
func VerifyServerJSON(raw []byte) error {
	var doc ServerManifest
	if err := json.Unmarshal(raw, &doc); err != nil {
		return uai.UsageError("invalid server.json syntax")
	}
	if doc.Schema != MCPRegistrySchema {
		return uai.UsageError("server.json $schema must match " + MCPRegistrySchema)
	}
	if !registryNameRe.MatchString(doc.Name) {
		return uai.UsageError("server.json name must use reverse-DNS format (e.g. io.github.owner/name)")
	}
	if strings.TrimSpace(doc.Version) == "" {
		return uai.UsageError("server.json version must not be empty")
	}
	if len([]rune(doc.Description)) > MaxRegistryDescriptionLen {
		return uai.UsageError(fmt.Sprintf("server.json description exceeds %d characters", MaxRegistryDescriptionLen))
	}
	if len(doc.Packages) == 0 && len(doc.Remotes) == 0 {
		return uai.UsageError("server.json must declare at least one package or remote")
	}
	return nil
}

// VerifyNoDrift compares generated manifest bytes against committed bytes.
func VerifyNoDrift(generated, committed []byte, name string) error {
	if !bytes.Equal(bytes.TrimSpace(generated), bytes.TrimSpace(committed)) {
		return uai.ConflictError(name + " drifted from generated uai.App metadata; regenerate manifests")
	}
	return nil
}

func verifyMCPEntry(name string, srv MCPServerEntry) error {
	isRemote := srv.Type == "http" || srv.Type == "streamable-http" || strings.TrimSpace(srv.URL) != ""
	if isRemote {
		if err := verifyMCPRemoteURL(name, srv.URL); err != nil {
			return err
		}
	}
	if err := verifyMCPCommand(name, srv, isRemote); err != nil {
		return err
	}
	if err := verifyMCPArgs(name, srv.Args); err != nil {
		return err
	}
	return verifyMCPEnv(name, srv.Env)
}

func verifyMCPRemoteURL(name, rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" || u.User != nil {
		return uai.UsageError(fmt.Sprintf("mcp.json server %q remote URL must be HTTPS without userinfo", name))
	}
	return nil
}

func verifyMCPCommand(name string, srv MCPServerEntry, isRemote bool) error {
	cmdTrimmed := strings.TrimSpace(srv.Command)
	cmdLower := strings.ToLower(cmdTrimmed)
	isStdio := !isRemote || srv.Type == "stdio" || cmdLower != ""
	if !isStdio {
		return nil
	}
	if srv.Type == "stdio" && cmdLower == "" {
		return uai.UsageError(fmt.Sprintf("mcp.json server %q stdio entry requires command", name))
	}
	if strings.Contains(cmdTrimmed, "..") {
		return uai.UsageError(fmt.Sprintf("mcp.json server %q contains path traversal in command", name))
	}
	base := strings.ToLower(path.Base(strings.ReplaceAll(cmdLower, `\`, "/")))
	for _, ext := range []string{".exe", ".cmd", ".bat"} {
		base = strings.TrimSuffix(base, ext)
	}
	if slices.Contains(forbiddenCommands, base) {
		return uai.UsageError(fmt.Sprintf("mcp.json server %q forbids shell/runner command %q", name, srv.Command))
	}
	return nil
}

func verifyMCPArgs(name string, args []string) error {
	for _, arg := range args {
		lower := strings.ToLower(strings.TrimSpace(arg))
		if strings.Contains(arg, "..") {
			return uai.UsageError(fmt.Sprintf("mcp.json server %q contains path traversal in args", name))
		}
		for _, unsafe := range unsafeDefaultFlags {
			if strings.Contains(lower, unsafe) {
				return uai.UsageError(fmt.Sprintf("mcp.json server %q forbids unsafe default flag %q", name, unsafe))
			}
		}
		if isWildcardListenArg(lower) {
			return uai.UsageError(fmt.Sprintf("mcp.json server %q forbids wildcard listen address %q", name, arg))
		}
	}
	return nil
}

func verifyMCPEnv(name string, env map[string]string) error {
	for k, v := range env {
		if slices.Contains(forbiddenEnvKeys, strings.ToLower(strings.TrimSpace(k))) {
			return uai.UsageError(fmt.Sprintf("mcp.json server %q env must not override reserved variable %q", name, k))
		}
		trimmed := strings.TrimSpace(v)
		if trimmed != "" && !envPlaceholderRe.MatchString(trimmed) {
			return uai.UsageError(fmt.Sprintf("mcp.json server %q env %q must reference a single ${ENV_VAR} placeholder without hardcoded values", name, k))
		}
	}
	return nil
}

func isWildcardListenArg(lower string) bool {
	val := lower
	if after, ok := strings.CutPrefix(lower, "--listen="); ok {
		val = after
	}
	return strings.HasPrefix(val, ":") && len(val) > 1 && val[1] >= '0' && val[1] <= '9'
}

func collectAppSecretEnvVars(app *uai.App) []ServerEnvVar {
	required := make(map[string]bool)
	seen := make(map[string]struct{})
	for _, orig := range app.Origins {
		if orig.SecretName != "" {
			seen[orig.SecretName] = struct{}{}
			if orig.SecretRequired {
				required[orig.SecretName] = true
			}
		}
		for _, sec := range orig.Secrets {
			if sec == "" {
				continue
			}
			seen[sec] = struct{}{}
			if orig.SecretRequired {
				required[sec] = true
			}
		}
	}
	for _, op := range app.Operations() {
		authSpec := op.Auth()
		for _, sec := range authSpec.Secrets {
			if sec == "" {
				continue
			}
			seen[sec] = struct{}{}
			if authSpec.Mode == uai.AuthRequired {
				required[sec] = true
			}
		}
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	slices.Sort(names)
	out := make([]ServerEnvVar, 0, len(names))
	for _, name := range names {
		out = append(out, ServerEnvVar{
			Name:        name,
			Description: "Credential for " + app.Name,
			IsRequired:  required[name],
			IsSecret:    true,
		})
	}
	return out
}

func truncateDescription(s string, maxRunes int) string {
	trimmed := strings.TrimSpace(s)
	runes := []rune(trimmed)
	if len(runes) <= maxRunes {
		return trimmed
	}
	return strings.TrimSpace(string(runes[:maxRunes-3])) + "..."
}

func marshalCanonical(v any) ([]byte, error) {
	raw, err := json.Marshal(v, json.Deterministic(true), jsontext.WithIndent("  "))
	if err != nil {
		return nil, uai.RuntimeError("marshal manifest JSON", err)
	}
	return append(raw, '\n'), nil
}
