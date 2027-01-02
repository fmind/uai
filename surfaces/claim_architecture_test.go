package surfaces_test

import (
	"testing"

	"github.com/fmind/go-claims"
	"github.com/fmind/go-claims/packages"

	"github.com/fmind/uai"
)

var (
	modArchitecture = claims.Module{
		Slug:        "architecture",
		Title:       "Workspace Architecture",
		Description: "Multi-module acyclic package layers, strict dependency boundaries, and system context across root, surfaces, and cmd/uai.",
	}

	sysUAI      = claims.System{Group: "system", Name: "uai"}
	bndCLI      = sysUAI.Inbound("CLI", "Agent / Shell", "CLI")
	bndMCP      = sysUAI.Inbound("MCP Server", "MCP Client", "stdio / Streamable HTTP")
	bndHTTP     = sysUAI.Inbound("Curated HTTP API", "HTTP Agent / Client", "HTTP / OpenAPI 3.1")
	bndUpstream = sysUAI.Outbound("Upstream API", "External Service", "HTTPS (SSRF-pinned)")
	bndLocalFS  = sysUAI.Store("Secrets & Bundles", "Local Filesystem", "os.Root / 0600")

	entFieldError = claims.Entity[uai.FieldError]{
		Group:       "core",
		Description: "JSON Pointer validation failure without echoing untrusted values",
		Fields:      []string{"pointer", "message"},
	}
	entErrorEnvelope = claims.Entity[uai.ErrorEnvelope]{
		Group:       "core",
		Description: "Canonical wire error envelope shared across CLI, MCP, and HTTP",
		Fields:      []string{"error_code", "message", "retryable", "hint", "retry_after_ms"},
		Relationships: []claims.Relationship{
			claims.Rel[uai.FieldError](claims.Relationship{Field: "field_errors", Label: "field errors"}),
		},
	}
	entPage = claims.Entity[uai.Page[string]]{
		Group:       "core",
		Name:        "Page",
		Description: "Canonical byte-bounded paginated list envelope",
		Fields:      []string{"items", "limit", "truncated", "total", "next_cursor", "warnings"},
	}
	entDryRunAction = claims.Entity[uai.DryRunAction]{
		Group:       "core",
		Description: "One planned side effect inside a dry-run preview",
		Fields:      []string{"action", "target", "summary", "impact"},
	}
	entDryRunResult = claims.Entity[uai.DryRunResult]{
		Group:       "core",
		Description: "Canonical dry-run preview envelope for mutating operations",
		Fields:      []string{"dry_run", "warnings"},
		Relationships: []claims.Relationship{
			claims.Rel[uai.DryRunAction](claims.Relationship{Field: "planned_actions", Label: "planned actions"}),
		},
	}
)

func TestWorkspaceArchitectureLayers(t *testing.T) {
	t.Parallel()

	modArchitecture.Test(t, claims.Spec{
		ID:          "ARCH-WORKSPACE-DAG",
		Title:       "Root, surfaces, and cmd/uai form one strict acyclic layer DAG with isolated third-party dependencies",
		Description: "Verifies the complete multi-module go.work workspace in one pass: logx stays stdlib-only, external libraries remain confined to their owning layers, and httpapi stays decoupled from mcp.",
		Tags:        []string{"architecture", "core", "security"},
	}, func(c *claims.C) {
		packages.Check(c, packages.Spec{
			RootDir:        "..",
			Group:          "packages",
			Title:          "UAI Multi-Module Package Architecture",
			SkipDirs:       []string{"tools"},
			ForbidExternal: []string{"logx"},
			AllowExternal: []packages.EdgeRule{
				{From: ".", To: "github.com/google/jsonschema-go/..."},
				{From: "prompt", To: "github.com/google/jsonschema-go/..."},
				{From: "internal/safeyaml", To: "go.yaml.in/yaml/v4/..."},
				{From: "surfaces/httpsec", To: "github.com/golang-jwt/jwt/v5"},
				{From: "surfaces/cli", To: "github.com/google/jsonschema-go/..."},
				{From: "surfaces/cli", To: "github.com/urfave/cli/v3"},
				{From: "surfaces/cli", To: "golang.org/x/term"},
				{From: "surfaces/httpapi", To: "github.com/google/jsonschema-go/..."},
				{From: "surfaces/mcp", To: "github.com/google/jsonschema-go/..."},
				{From: "surfaces/mcp", To: "github.com/modelcontextprotocol/go-sdk/..."},
				{From: "surfaces", To: "github.com/urfave/cli/v3"},
				{From: "surfaces/uaitest", To: "github.com/modelcontextprotocol/go-sdk/..."},
				{From: "surfaces/uaitest", To: "github.com/urfave/cli/v3"},
				{From: "cmd/uai", To: "github.com/modelcontextprotocol/go-sdk/..."},
				{From: "cmd/uai", To: "github.com/urfave/cli/v3"},
			},
			ForbidImports: []packages.EdgeRule{
				{From: "surfaces/httpapi", To: "surfaces/mcp"},
			},
			ForbidDeps: []packages.EdgeRule{
				{From: ".", To: "go.yaml.in/yaml/v4/..."},
			},
			Layers: []packages.Layer{
				{Level: 5, Name: "Conformance & Examples", Packages: []string{"surfaces/uaitest", "surfaces/examples/..."}},
				{Level: 4, Name: "Composition & CLI Tool", Packages: []string{"surfaces", "cmd/uai"}},
				{Level: 3, Name: "Protocol Surfaces", Packages: []string{"surfaces/cli", "surfaces/httpapi", "surfaces/mcp"}},
				{Level: 2, Name: "Auth, Skills & HTTP Security", Packages: []string{"auth", "skill", "surfaces/httpsec"}},
				{Level: 1, Name: "Runtime & Manifest Primitives", Packages: []string{"cliclient", "httpclient", "internal/safefs", "manifest", "prompt", "secrets"}},
				{Level: 0, Name: "Core Contract", Packages: []string{".", "logx", "internal/safeyaml"}},
			},
		})
	})
}
