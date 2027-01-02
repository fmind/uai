<p align="center">
  <img
    src=".github/assets/banner.svg"
    alt="Universal Agent Interface: Connect your agents with modern standards, not legacy APIs"
    width="760"
  >
</p>

# UAI: Universal Agent Interface

[![CI](https://github.com/fmind/uai/actions/workflows/ci.yml/badge.svg)](https://github.com/fmind/uai/actions/workflows/ci.yml) [![Go Reference](https://pkg.go.dev/badge/github.com/fmind/uai.svg)](https://pkg.go.dev/github.com/fmind/uai) [![Release](https://img.shields.io/github/v/release/fmind/uai?color=174EA6)](https://github.com/fmind/uai/releases) [![Go](https://img.shields.io/badge/Go-1.27-174EA6?logo=go)](https://go.dev/) [![License: MIT](https://img.shields.io/badge/License-MIT-174EA6.svg)](LICENSE)

Wrap external APIs, SDKs, and local tools once in Go and project every agent surface.

Ship a lean Go SDK, JSON CLI, MCP server, HTTP API, skill, and plugin from one binary.

```mermaid
flowchart LR
    Upstream["API / SDK / Local Tool"] --> Core["Core SDK (github.com/fmind/uai)"]
    Auth["Outbound Auth & Sessions"] --> Core
    Skill["Embedded skills/ & prompts/"] --> Core

    Core --> CLI["Agent-First CLI"]
    Core --> MCP["Stateless MCP"]
    Core --> HTTP["Curated HTTP API"]
    Core --> Ext["Custom Surfaces"]
```

## Features

- **Pure Go SDK**: Two-dependency typed core with SSRF-pinned HTTP, auth, and secret helpers.
- **Agent-first CLI**: Compact JSON output, `--fields` masks, live `schema`, and semantic exits.
- **Stateless MCP server**: Local `stdio` and Streamable HTTP with OAuth 2.1 JWKS and dry runs.
- **Curated HTTP API**: OpenAPI 3.1, `/llms.txt`, RFC 9457 errors, and optional co-mounted `/mcp`.
- **Skills & plugins**: Embedded `skills/` and `prompts/` with deterministic plugin manifests.

## Install

Scaffold a new UAI adapter or verify an existing binary with Go 1.27:

```bash
go run github.com/fmind/uai/cmd/uai@latest init my-tool --template sdk --module github.com/you/my-tool
cd my-tool && go mod tidy && go test ./... && go run ./cmd/my-tool --help
```

Pass `--from-openapi openapi.yaml`, `--template local`, or `--template portal` as needed.

## Usage

### Define one operation

Wire every surface in one line with `surfaces.Main(app)` (see [surfaces/examples/quickstart/main.go](surfaces/examples/quickstart/main.go)):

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

### Run every surface

```bash
# Agent-first CLI and runtime JSON Schema introspection:
go run ./surfaces/examples/quickstart forecast get --city Paris --fields temp_c,summary
go run ./surfaces/examples/quickstart schema forecast.get

# MCP over stdio or HTTP, plus curated HTTP API:
go run ./surfaces/examples/quickstart mcp stdio
go run ./surfaces/examples/quickstart api agent --listen 127.0.0.1:8080 --mount-mcp

# Generate manifests and verify any UAI binary or repo:
go run ./surfaces/examples/quickstart manifest generate --dir /tmp/weather-manifests
go run github.com/fmind/uai/cmd/uai@latest check --bin ./my-tool --dir .
```

See [data-gouv-fr-uai](https://github.com/fmind/data-gouv-fr-uai), [docs/vision.md](docs/vision.md), and [surfaces/claims/README.md](surfaces/claims/README.md).

## Development

| Task               | Purpose                                                     |
| :----------------- | :---------------------------------------------------------- |
| `mise run install` | Download Go modules and install Git hooks                   |
| `mise run format`  | Format Go sources, docs, and config files                   |
| `mise run all`     | Run static checks, `-race` tests, claims check, and build   |
| `mise run claims`  | Regenerate living specs under `surfaces/claims/`            |
| `mise run secure`  | Run online vulnerability, link, schema, and workflow audits |

Run `mise tasks` for the full list, or use standard `go test -race ./... ./surfaces/... ./cmd/uai/...`.

## AI Agents

- **Skill**: Install [skills/uai/SKILL.md](skills/uai/SKILL.md) via `gh skill install fmind/uai uai`.
- **Scaffold & check**: Run `cmd/uai init` or `cmd/uai check` to build or verify adapters.
- **Specs & API**: Read [surfaces/claims/README.md](surfaces/claims/README.md), [Go Reference](https://pkg.go.dev/github.com/fmind/uai), and [AGENTS.md](AGENTS.md).

## Security

Report vulnerabilities via the [security policy](https://github.com/fmind/uai/security/policy) (see [SECURITY.md](SECURITY.md) for trust boundaries).

## License

[MIT](LICENSE) © Médéric Hurier (Fmind)
