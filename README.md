# UAI: Universal Agentic Interface

**Universal Agentic Interface (`github.com/fmind/uai`)** is a lean Go framework for wrapping APIs, SDKs, and local tools once, then projecting them from one static binary across every surface AI agents and humans need:

- **Go SDK**: Plain typed Go package with zero compiled transport bloat.
- **Agent-First CLI**: Compact deterministic JSON by default, `--jsonl`, `--fields`, `--input`, `schema` introspection, categorized `--help`, semantic exit codes (`0` to `8`, `124`, `130`, `143`), `log/slog` on `stderr`, and shell completions.
- **MCP Server (`2026-07-28` & `2025-11-25`)**: Official `modelcontextprotocol/go-sdk` across `stdio`, `stateless-json`, `streamable-sse`, and opt-in principal-bound `stateful`, OAuth 2.1 RS with SSRF-pinned JWKS, SEP-2127 Server Card, SEP-2549 auth-safe caching, SEP-2640 `skills/list` & `skills/get`, and read-only `<tool>_dry_run` preview tools.
- **Dual HTTP API (`api-agent` + `api-native`)**: Stdlib `net/http.ServeMux` + `google/jsonschema-go` OpenAPI 3.1.0, Markdown for Agents on `GET /` (`Accept: text/markdown`), RFC 9457 Problem Details, `.well-known/*`, `/llms.txt`, plus hardened `api-native` reverse proxy.
- **UTCP Manual**: Deterministic Universal Tool Calling Protocol export via `<tool> utcp` and `GET /.well-known/utcp` with zero extra dependencies.
- **Skills, Prompts & Agent Plugins 1.1.0**: Embedded `skills/<slug>/` (`agentskills.io`) and `prompts/*.md` projected to CLI, MCP, HTTP `.well-known`, `npx skills add`, and generated `plugin.json`, `mcp.json`, and `server.json`.

Built for **Go 1.27** (`encoding/json/v2`, stdlib `uuid`, `os.Root`, `http.CrossOriginProtection`) with **5 direct runtime dependencies**.

## Minimal Quickstart

Define one typed Go operation and wire every surface in one line with `surfaces.Main(app)` (see [examples/quickstart/main.go](examples/quickstart/main.go) and the closed-world local example [examples/local/main.go](examples/local/main.go)):

```go
package main

import (
	"context"
	"embed"
	"os"

	"github.com/fmind/uai"
	"github.com/fmind/uai/surfaces"
)

//go:embed skills
var skillFS embed.FS

type forecastIn struct {
	City string `json:"city" jsonschema:"City name" uai:"minlen=2;example=Paris"`
	Days int    `json:"days,omitzero" jsonschema:"Forecast horizon in days" uai:"min=1;max=7;default=3"`
}

type forecastOut struct {
	City     string `json:"city"`
	Days     int    `json:"days"`
	Summary  string `json:"summary"`
	TempC    int    `json:"temp_c"`
	Advisory string `json:"advisory"`
}

func main() {
	app := uai.NewApp("weather", "0.1.0", "Minimal UAI quickstart")
	app.SkillFS = skillFS
	uai.MustHandleRead(app, uai.OpSpec[forecastIn, forecastOut]{
		ID:             "forecast.get",
		Summary:        "Get a bounded city forecast",
		HTTPPath:       "/v1/forecast/{city}",
		SupportsFields: true,
		KeepRequired:   []string{"city"},
	}, func(_ context.Context, in forecastIn) (forecastOut, error) {
		return forecastOut{City: in.City, Days: in.Days, Summary: "Partly cloudy", TempC: 18, Advisory: "None"}, nil
	})
	os.Exit(surfaces.Main(app))
}
```

Run that single binary across every surface immediately:

```bash
# 1. Agent-first CLI with field projection (compact JSON, semantic exits)
$ go run ./examples/quickstart forecast get --city Paris --fields temp_c,summary
{"city":"Paris","summary":"Partly cloudy","temp_c":18}

# 2. Runtime JSON Schema 2020-12 introspection
$ go run ./examples/quickstart schema forecast.get

# 3. Local or remote MCP server (stdio or Streamable HTTP with JWKS auth)
$ go run ./examples/quickstart mcp stdio
$ go run ./examples/quickstart mcp http --listen 127.0.0.1:8080 --allowed-origin http://localhost:6274

# 4. Discovery-ready HTTP API (OpenAPI 3.1.0, Markdown on GET /, .well-known, co-mounted /mcp)
$ go run ./examples/quickstart api agent --listen 127.0.0.1:8080 --mount-mcp

# 5. UTCP direct-calling manual and Agent Plugins 1.1.0 manifests
$ go run ./examples/quickstart utcp --base-url https://weather.example.com
$ go run ./examples/quickstart manifest generate --dir .
```

## Scaffold and Verify Any UAI

Create a runnable HTTP, SDK, local non-HTTP, or OpenAPI-backed UAI adapter, or verify any third-party UAI binary, repository, or HTTP endpoint in read-only black-box mode with `cmd/uai`:

```bash
go run github.com/fmind/uai/cmd/uai@latest init my-tool --module github.com/you/my-tool
# Or start from an existing OpenAPI 3.0/3.1 JSON spec:
go run github.com/fmind/uai/cmd/uai@latest init petstore --from-openapi openapi.json
# Or wrap a closed-world local tool / database (OpenWorld: false):
go run github.com/fmind/uai/cmd/uai@latest init notes --template local

# Verify any UAI binary (Go, Rust, Python, TypeScript), repo manifests, or HTTP URL:
go run github.com/fmind/uai/cmd/uai@latest check --bin ./my-tool --dir .
```

Then run standard Go commands with zero extra tooling required:

```bash
cd my-tool && go test ./... && go run . --help
```

## Architecture

```mermaid
flowchart LR
    Upstream["Upstream API / SDK / Local Tool"] --> Client["Domain Client (Pure Go SDK)"]
    Client --> Core["UAI Core (Typed Ops, JSON Schema 2020-12, OpMiddleware, Byte Bounds)"]
    Skill["Embedded skills/"] --> Core
    Prompt["Embedded prompts/"] --> Core

    Core --> CLI["CLI Surface (JSON-first, --fields, schema, semantic exits)"]
    Core --> MCP["MCP Surface (2026-07-28, SEP-2127/2549/2640, JWKS, dry_run)"]
    Core --> AgentAPI["HTTP api-agent (OpenAPI 3.1.0, Markdown GET /, .well-known, llms.txt)"]
    Core --> NativeAPI["HTTP api-native (Hardened Reverse Proxy)"]
    Core --> UTCP["UTCP Surface (CLI + /.well-known/utcp)"]
    Core --> Bundles["Generated Manifests (Agent Plugins 1.1.0 + server.json)"]
```

- **Why UAI instead of MCP-only or OpenAPI codegen?** Coding agents often prefer CLI + Skills for low-token pipelines, desktop hosts expect MCP, web/direct harnesses consume OpenAPI, `llms.txt`, or UTCP, and Go apps want a clean SDK. Writing typed operations once eliminates drift across all of them, including legacy, XML, multi-host, or local non-HTTP tools that lack clean OpenAPI specs.
- **Extensible by design**: `surfaces.Default()` wires every built-in surface out of the box with opt-in `Features` and CLI feature flags (`--pre-auth-rate-limit`, `--rate-limit`, `--idempotency`), while `App.Use(OpMiddleware)`, `uai.ReportProgress`, `httpsec`, `cli.Surface`, and `httpapi.HTTPMount` make adding future standards straightforward without bloating `go.mod`.

## Documentation

- **[Examples](examples/quickstart/main.go)**: Minimal HTTP wrapper ([quickstart](examples/quickstart/main.go)) and closed-world local notebook ([local](examples/local/main.go)).
- **[Vision & 2026 Standards Radar](docs/vision.md)**: Thesis, prior art, when-to-wrap matrix, and protocol verdicts.
- **[Downstream Repository Guide](docs/downstream-guide.md)**: Pure Go SDK isolation, `surfaces.Main`, `uaitest` conformance helpers, and optional release packaging.
- **[Living Specifications](claims/README.md)**: Executable `go-claims` contracts verified on every run.
- **Surface Contracts**: [Core](docs/contracts/core.md), [CLI](docs/contracts/cli.md), [MCP](docs/contracts/mcp.md), [HTTP](docs/contracts/http.md), [Skills](docs/contracts/skills.md), and [Prompts](docs/contracts/prompts.md).
- **[Security](SECURITY.md)**: Trust boundaries, hardening invariants, and vulnerability reporting.

## Contributing & Verification

Standard Go workflow:

```bash
go test -race -count=1 ./...
go build ./...
```

Full maintainer gate (requires `mise`):

```bash
mise run install   # Download Go modules and install Lefthook Git hooks
mise run format    # Format Go, Markdown, JSON, YAML, and TOML files
mise run all       # Run static checks, -race tests, claims drift check, coverage, and build
mise run claims    # Regenerate living specs under claims/
mise run secure    # Run online govulncheck, capslock, and arbitre audits
```

## License

MIT. See [LICENSE](LICENSE).
