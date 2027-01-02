<p align="center">
  <img
    src=".github/assets/banner.svg"
    alt="Universal Agent Interface: Connect your agents with modern standards, not legacy APIs"
    width="760"
  >
</p>

# UAI: Universal Agent Interface

[![CI](https://github.com/fmind/uai/actions/workflows/ci.yml/badge.svg)](https://github.com/fmind/uai/actions/workflows/ci.yml) [![Go Reference](https://pkg.go.dev/badge/github.com/fmind/uai.svg)](https://pkg.go.dev/github.com/fmind/uai) [![Release](https://img.shields.io/github/v/release/fmind/uai?color=174EA6)](https://github.com/fmind/uai/releases) [![Go](https://img.shields.io/badge/Go-1.27-174EA6?logo=go)](https://go.dev/) [![License: MIT](https://img.shields.io/badge/License-MIT-174EA6.svg)](LICENSE)

**Universal Agent Interface (`github.com/fmind/uai`)** connects your AI agents with **modern standards, not legacy APIs**, projecting **every surface** from one Go binary instead of MCP alone.

Most external APIs and institutional services ship raw HTTP or XML endpoints with no native agent tooling. **MCP covers only one transport**: terminal coding agents work faster and cheaper with a **deterministic JSON CLI and embedded Agent Skill**, desktop hosts expect **MCP**, web harnesses consume **OpenAPI and `/llms.txt`**, and Go apps want a **clean typed SDK**. Define your typed Go operations once and project every surface from **one static binary**:

- **Pure Go SDK (`github.com/fmind/uai`)**: Typed Go core for libraries and services, with SSRF-pinned `httpclient`, outbound OAuth2/session `auth`, and redacted `secrets`/`logx` on **2 direct runtime dependencies** (`google/jsonschema-go` and `go.yaml.in/yaml/v4`).
- **Agent-First CLI (`surfaces/cli`)**: Low-token surface for coding agents and shell pipelines, with compact deterministic JSON by default, trailing shared flags (`--jsonl`, `--pretty`, `--fields`, `--no-input`), `--input`, `schema` introspection, semantic exit codes (`0` to `8`, `124`, `130`, `143`), `log/slog` on `stderr`, and shell completions.
- **Stateless MCP Server (`surfaces/mcp`)**: Native protocol surface for desktop hosts and IDEs via the official `modelcontextprotocol/go-sdk` targeting `2026-07-28` and `2025-11-25` across `stdio`, `stateless-json`, and `streamable-sse`, OAuth 2.1 RS with SSRF-pinned JWKS, SEP-2127 Server Card, SEP-2549 auth-safe caching, SEP-2640 skills, and read-only `<tool>_dry_run` preview tools.
- **Curated HTTP API (`surfaces/httpapi`)**: Discovery-ready web surface built on stdlib `net/http.ServeMux` + `google/jsonschema-go` OpenAPI 3.1.0, Markdown for Agents on `GET /`, RFC 9457 Problem Details, `.well-known/api-catalog`, `/llms.txt`, co-mounted `/mcp`, and pluggable `HTTPMount` + `HTTPMiddleware`.
- **Outbound Auth & Local Portals (`auth` + `surfaces.MainLocal`)**: OAuth2 `client_credentials`, PKCE S256 loopback login with refresh, and `os.Root`-confined `0600` local session storage with `<tool> auth login|status|logout` and fail-closed `LocalOnly` network guards.
- **Skills, Prompts & Agent Plugins 1.1.0**: Embedded `skills/<slug>/` (`agentskills.io`) and `prompts/*.md` projected to CLI, MCP, HTTP `.well-known`, and deterministic `plugin.json`, `mcp.json`, and optional `server.json`.

Built for **Go 1.27** (`encoding/json/v2`, stdlib `uuid`, `os.Root`, `http.CrossOriginProtection`) across a clean 3-module workspace (`github.com/fmind/uai`, `github.com/fmind/uai/surfaces`, and `github.com/fmind/uai/cmd/uai`).

## Minimal Quickstart

Define one typed Go operation and wire every surface in one line with `surfaces.Main(app)` (see [surfaces/examples/quickstart/main.go](surfaces/examples/quickstart/main.go), [surfaces/examples/local/main.go](surfaces/examples/local/main.go), and [surfaces/examples/portal/main.go](surfaces/examples/portal/main.go)):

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
	app := uai.NewApp("weather", "0.2.0", "Minimal UAI quickstart")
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
$ go run ./surfaces/examples/quickstart forecast get --city Paris --fields temp_c,summary
{"city":"Paris","summary":"Partly cloudy","temp_c":18}

# 2. Runtime JSON Schema 2020-12 introspection
$ go run ./surfaces/examples/quickstart schema forecast.get

# 3. Local or remote MCP server (stdio or stateless Streamable HTTP with JWKS auth)
$ go run ./surfaces/examples/quickstart mcp stdio
$ go run ./surfaces/examples/quickstart mcp http --listen 127.0.0.1:8080 --allowed-origin http://localhost:6274

# 4. Curated HTTP API (OpenAPI 3.1.0, Markdown on GET /, .well-known, co-mounted /mcp)
$ go run ./surfaces/examples/quickstart api agent --listen 127.0.0.1:8080 --mount-mcp

# 5. Deterministic Agent Plugins 1.1.0 manifests (writes into a dedicated output directory)
$ go run ./surfaces/examples/quickstart manifest generate --dir /tmp/weather-manifests
```

## Scaffold and Verify Any UAI

Generate a runnable minimal, pure-SDK, closed-world local, `LocalOnly` web-portal, or OpenAPI-wired UAI adapter, or verify any third-party UAI binary, repository, or HTTP endpoint in read-only black-box mode with `cmd/uai`:

```bash
go run github.com/fmind/uai/cmd/uai@latest init my-tool --module github.com/you/my-tool
# Pure Go SDK + cmd/ layout:
go run github.com/fmind/uai/cmd/uai@latest init my-tool --template sdk --module github.com/you/my-tool
# Wired starter from an existing OpenAPI 3.0/3.1 JSON or YAML spec (curated by --tag / --include):
go run github.com/fmind/uai/cmd/uai@latest init petstore --from-openapi openapi.yaml --template sdk --tag pets
# Closed-world local tool or LocalOnly web portal adapter:
go run github.com/fmind/uai/cmd/uai@latest init notes --template local
go run github.com/fmind/uai/cmd/uai@latest init my-portal --template portal

# Verify any UAI binary (Go, Rust, Python, TypeScript), repo manifests, or HTTP URL:
go run github.com/fmind/uai/cmd/uai@latest check --bin ./my-tool --dir .
```

Resolve modules once and run standard Go commands with zero extra tooling required:

```bash
cd my-tool && go mod tidy && go test ./... && go run . --help
```

## Architecture

```mermaid
flowchart LR
    Upstream["Upstream API / SDK / Local Tool"] --> Client["Domain Client (Pure Go SDK)"]
    Client --> Core["Core Module: github.com/fmind/uai (2 deps: jsonschema-go + yaml/v4)"]
    Auth["Outbound auth (OAuth2 / 0600 Sessions)"] --> Client
    Skill["Embedded skills/ & prompts/"] --> Core

    Core --> CLI["surfaces/cli (JSON-first, --fields, schema, semantic exits)"]
    Core --> MCP["surfaces/mcp (2026-07-28 & 2025-11-25, stateless, JWKS, dry_run)"]
    Core --> AgentAPI["surfaces/httpapi (OpenAPI 3.1.0, RFC 9457, .well-known, llms.txt)"]
    Core --> AuthCLI["surfaces auth (login, status, logout, LocalOnly guard)"]
    Core --> Ext["Custom Protocols (cli.Surface + httpapi.HTTPMount)"]
```

- **Beyond MCP and future-proof by design**: Defining typed operations once eliminates schema drift across CLI, Skills, MCP, HTTP, and SDK, and lets you plug in future protocols via `cli.Surface` and `httpapi.HTTPMount` without touching domain code.
- **Clean module separation**: Downstream Go libraries that import only `github.com/fmind/uai` (plus `httpclient`, `auth`, `secrets`, `logx`) pull only `google/jsonschema-go` and `go.yaml.in/yaml/v4`, never CLI, MCP, JWT, or test harness packages.

## Documentation

- **[Real-World Showcase (`data-gouv-fr-uai`)](https://github.com/fmind/data-gouv-fr-uai)**: Production UAI wrapping France's `data.gouv.fr` open-data platform across Go SDK, CLI, MCP, HTTP, Skill, and Plugins.
- **[Examples](surfaces/examples/quickstart/main.go)**: HTTP quickstart ([quickstart](surfaces/examples/quickstart/main.go)), closed-world local notebook ([local](surfaces/examples/local/main.go)), and `LocalOnly` private-JSON web portal ([portal](surfaces/examples/portal/main.go)).
- **[Vision & Architecture](docs/vision.md)**: Thesis, prior art, outbound auth and `LocalOnly` boundary, when-to-wrap matrix, and protocol radar.
- **[Agent Skill](skills/uai/SKILL.md)**: Consume and produce UAI adapters with `surfaces.Main`, `surfaces.MainLocal`, `surfaces/uaitest`, and `cmd/uai check`.
- **[Living Specifications](surfaces/claims/README.md)**: Executable `go-claims` contracts verified on every run.
- **[Security](SECURITY.md)**: Trust boundaries, hardening invariants, and vulnerability reporting.

## AI Agents

- **Agent Skill**: Install [skills/uai/SKILL.md](skills/uai/SKILL.md) via `gh skill install fmind/uai uai` for consuming and producing adapters.
- **Scaffold and verify**: Run `go run github.com/fmind/uai/cmd/uai@latest init` or `check` before integrating any adapter.
- **Go API**: Read `go doc github.com/fmind/uai` ([pkg.go.dev](https://pkg.go.dev/github.com/fmind/uai)) and `go doc github.com/fmind/uai/surfaces` instead of copying schemas into prose.
- **Specs and contributor rules**: Browse [surfaces/claims/README.md](surfaces/claims/README.md) (`surfaces/claims/json/`) and [AGENTS.md](AGENTS.md).

## Contributing & Verification

Standard Go workflow:

```bash
go test -race -count=1 ./... ./surfaces/... ./cmd/uai/...
go build ./... ./surfaces/... ./cmd/uai/...
```

Full maintainer gate (requires `mise`):

```bash
mise run install   # Download Go modules and install Lefthook Git hooks
mise run format    # Format Go, Markdown, JSON, YAML, and TOML files
mise run all       # Run static checks, -race tests across all 3 modules, claims drift check, and build
mise run claims    # Regenerate living specs under surfaces/claims/
mise run secure    # Run online govulncheck, upstream schema, and arbitre audits
```

## License

MIT. See [LICENSE](LICENSE).
