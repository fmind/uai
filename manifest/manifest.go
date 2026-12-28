// Package manifest deterministically generates and validates Agent Plugins 1.0
// (plugin.json, mcp.json) and MCP Registry (server.json) manifests from uai.App.
package manifest

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/fmind/uai"
)

// Official 2026 manifest schema URIs.
const (
	AgentPluginSchema = "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json"
	MCPRegistrySchema = "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json"
)

// Author identifies the plugin maintainer in plugin.json.
type Author struct {
	Name  string `json:"name"`
	Email string `json:"email,omitzero"`
	URL   string `json:"url,omitzero"`
}

// PluginManifest models Agent Plugins 1.0 plugin.json (closed metadata schema,
// zero lifecycle hooks; skills/ is auto-discovered by root convention).
type PluginManifest struct {
	Schema      string   `json:"$schema"`
	Name        string   `json:"name"`
	Version     string   `json:"version,omitzero"`
	Description string   `json:"description,omitzero"`
	Author      *Author  `json:"author,omitempty"`
	Homepage    string   `json:"homepage,omitzero"`
	Repository  string   `json:"repository,omitzero"`
	License     string   `json:"license,omitzero"`
	Keywords    []string `json:"keywords,omitempty"`
}

// MCPServerEntry configures one MCP server entry in mcp.json.
type MCPServerEntry struct {
	Type    string            `json:"type"`
	Command string            `json:"command,omitzero"`
	Args    []string          `json:"args,omitempty"`
	URL     string            `json:"url,omitzero"`
	Env     map[string]string `json:"env,omitempty"`
}

// MCPManifest models Agent Plugins 1.0 mcp.json.
type MCPManifest struct {
	MCPServers map[string]MCPServerEntry `json:"mcpServers"`
}

// ServerRemote advertises a Streamable HTTP MCP remote in server.json.
type ServerRemote struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

// ServerManifest models MCP Registry server.json.
type ServerManifest struct {
	Schema      string         `json:"$schema"`
	Name        string         `json:"name"`
	Title       string         `json:"title,omitzero"`
	Description string         `json:"description,omitzero"`
	Version     string         `json:"version"`
	WebsiteURL  string         `json:"websiteUrl,omitzero"`
	Remotes     []ServerRemote `json:"remotes,omitempty"`
}

// GeneratePluginJSON deterministically renders plugin.json from app metadata.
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
		Version:     app.Version,
		Description: app.Description,
		Author:      author,
		Homepage:    app.Homepage,
		Repository:  app.Repository,
		License:     app.License,
		Keywords:    slices.Clone(app.Keywords),
	}
	return marshalCanonical(doc)
}

// GenerateMCPJSON deterministically renders mcp.json invoking the static binary
// directly with ["mcp", "stdio"] and zero shell wrappers or hardcoded secrets.
func GenerateMCPJSON(app *uai.App, binaryName string) ([]byte, error) {
	if err := app.Validate(); err != nil {
		return nil, err
	}
	bin := strings.TrimSpace(binaryName)
	if bin == "" {
		bin = app.Name
	}
	doc := MCPManifest{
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

// GenerateServerJSON deterministically renders server.json for the MCP Registry.
func GenerateServerJSON(app *uai.App, registryName, publicMCPURL string) ([]byte, error) {
	if err := app.Validate(); err != nil {
		return nil, err
	}
	name := strings.TrimSpace(registryName)
	if name == "" {
		return nil, uai.UsageError("registryName is required for server.json (e.g. io.github.owner/name)")
	}
	title := app.Title
	if title == "" {
		title = app.Name
	}
	doc := ServerManifest{
		Schema:      MCPRegistrySchema,
		Name:        name,
		Title:       title,
		Description: app.Description,
		Version:     app.Version,
		WebsiteURL:  app.Homepage,
	}
	if u := strings.TrimSpace(publicMCPURL); u != "" {
		doc.Remotes = []ServerRemote{{Type: "streamable-http", URL: u}}
	}
	return marshalCanonical(doc)
}

// VerifyPluginJSON enforces Agent Plugins 1.0 closed metadata and security rules
// (requiring official $schema, non-empty name, and rejecting lifecycle hooks).
func VerifyPluginJSON(raw []byte) error {
	var generic map[string]any
	if err := json.Unmarshal(raw, &generic); err != nil {
		return uai.UsageError("invalid plugin.json syntax")
	}
	if _, hasHooks := generic["hooks"]; hasHooks {
		return uai.UsageError("plugin.json must not declare auto-executing lifecycle hooks")
	}
	if schema, _ := generic["$schema"].(string); schema != AgentPluginSchema {
		return uai.UsageError("plugin.json $schema must match " + AgentPluginSchema)
	}
	if name, _ := generic["name"].(string); strings.TrimSpace(name) == "" {
		return uai.UsageError("plugin.json name must not be empty")
	}
	return nil
}

var forbiddenCommands = []string{"sh", "bash", "zsh", "fish", "cmd", "cmd.exe", "powershell", "pwsh", "npx", "uvx", "env"}

var unsafeDefaultFlags = []string{"--allow-mutations", "0.0.0.0"}

// VerifyMCPJSON enforces mcp.json security invariants: direct static binary
// invocation, zero shell wrappers or unpinned remote runners, zero ${PLUGIN_ROOT}
// traversal, zero unsafe default flags, and zero hardcoded secret values.
func VerifyMCPJSON(raw []byte) error {
	var doc MCPManifest
	if err := json.Unmarshal(raw, &doc); err != nil {
		return uai.UsageError("invalid mcp.json syntax")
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

func verifyMCPEntry(name string, srv MCPServerEntry) error {
	cmdLower := strings.ToLower(strings.TrimSpace(srv.Command))
	isStdio := srv.Type == "" || srv.Type == "stdio" || cmdLower != ""
	if isStdio {
		if srv.Type == "stdio" && cmdLower == "" {
			return uai.UsageError(fmt.Sprintf("mcp.json server %q requires command", name))
		}
		baseCmd := path.Base(strings.ReplaceAll(cmdLower, "\\", "/"))
		if slices.Contains(forbiddenCommands, cmdLower) || slices.Contains(forbiddenCommands, baseCmd) || strings.Contains(srv.Command, "..") {
			return uai.UsageError(fmt.Sprintf("mcp.json server %q uses forbidden shell/runner or traversal command", name))
		}
	}
	for _, arg := range srv.Args {
		if strings.Contains(arg, "..") {
			return uai.UsageError(fmt.Sprintf("mcp.json server %q arg contains path traversal", name))
		}
		for _, unsafe := range unsafeDefaultFlags {
			if strings.Contains(arg, unsafe) {
				return uai.UsageError(fmt.Sprintf("mcp.json server %q arg contains unsafe default flag %q", name, unsafe))
			}
		}
	}
	for k, v := range srv.Env {
		if v != "" && !strings.HasPrefix(v, "${") {
			return uai.UsageError(fmt.Sprintf("mcp.json server %q env %q must not hardcode secret values", name, k))
		}
	}
	return nil
}

// VerifyNoDrift fails if committed does not match expected byte-for-byte.
func VerifyNoDrift(expected, committed []byte, filename string) error {
	if !bytes.Equal(expected, committed) {
		return uai.ConflictError(filename + " drifted from generated uai.App manifest; regenerate manifests")
	}
	return nil
}

func marshalCanonical(v any) ([]byte, error) {
	raw, err := json.Marshal(v, json.Deterministic(true), jsontext.WithIndent("  "))
	if err != nil {
		return nil, uai.RuntimeError("marshal manifest JSON", err)
	}
	return append(raw, '\n'), nil
}
