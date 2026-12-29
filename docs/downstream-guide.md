# Downstream UAI Repository Guide

Build a downstream `<service>-uai` tool once, expose a zero-bloat pure Go SDK at the module root, and project every agentic surface from one static binary with one line (`surfaces.Main(app)`).

## Quick Scaffold (`cmd/uai`)

Generate a runnable UAI project immediately without manual boilerplate:

```bash
go run github.com/fmind/uai/cmd/uai@latest init my-tool --module github.com/you/my-tool
# Pure Go SDK + cmd/ layout:
go run github.com/fmind/uai/cmd/uai@latest init my-tool --template sdk --module github.com/you/my-tool
# Closed-world local tool (OpenWorld: false):
go run github.com/fmind/uai/cmd/uai@latest init notes --template local
# Starter from an OpenAPI 3.0/3.1 JSON document:
go run github.com/fmind/uai/cmd/uai@latest init petstore --from-openapi openapi.json
```

## Recommended Layout (Pure Go SDK + Multi-Surface Binary)

Keep the pure Go SDK isolated from `cli`, `surfaces`, `mcp`, and `httpapi` so downstream Go libraries can import your module without pulling CLI or MCP dependencies:

```text
github.com/<owner>/<service>-uai/
├── client.go             # Pure Go SDK (imports ONLY stdlib, uai, uai/httpclient, uai/secrets)
├── internal/app/
│   └── app.go            # Wires uai.App operations + //go:embed skills & prompts
├── cmd/<tool>/
│   └── main.go           # One-line entrypoint calling surfaces.Main(a)
├── skills/<slug>/
│   ├── SKILL.md          # Single Agent Skill (agentskills.io)
│   └── references/       # Compact reference guides
├── prompts/
│   └── *.md              # Curated reusable prompt templates
├── plugin.json           # Generated deterministically by uai/manifest (Agent Plugins 1.1.0)
├── mcp.json              # Generated deterministically by uai/manifest (Agent Plugins 1.1.0)
└── server.json           # Generated deterministically by uai/manifest (MCP Registry 2025-12-11)
```

## One-Line Binary Entrypoint (`cmd/<tool>/main.go`)

`surfaces.Main(app)` ignores `SIGPIPE`, installs graceful `SIGINT`/`SIGTERM` cancellation, and mounts CLI, MCP (`stdio` + Streamable HTTP), HTTP `api-agent`, HTTP `api-native`, and UTCP uniformly out of the box:

```go
package main

import (
	"os"

	"github.com/<owner>/<service>-uai/internal/app"
	"github.com/fmind/uai/surfaces"
)

var version = "0.0.0-dev"

func main() {
	a, err := app.New(version)
	if err != nil {
		_, _ = os.Stderr.WriteString(err.Error() + "\n")
		os.Exit(1)
	}
	os.Exit(surfaces.Main(a))
}
```

## Self-Hosting MCP and HTTP Servers

Every binary ships built-in self-hosting flags on `mcp http`, `api agent`, and `api native`:

```bash
# Local testing with MCP Inspector:
<tool> mcp http --listen 127.0.0.1:8080 --allowed-origin http://localhost:6274

# Production OAuth 2.1 RS with SSRF-pinned cached JWKS and opt-in feature flags:
<tool> api agent --listen 0.0.0.0:8080 --mount-mcp \
  --public-url https://api.example.com \
  --jwks-url https://idp.example.com/.well-known/jwks.json \
  --jwt-issuer https://idp.example.com \
  --jwt-audience https://api.example.com \
  --pre-auth-rate-limit 120 --rate-limit 60 --idempotency

# Public read-only open-data service with opt-in public cache & RFC 9745/8594 lifecycle headers:
<tool> api agent --listen 0.0.0.0:8080 --public-url https://api.example.com \
  --public-cache-max-age 5m --deprecation-at 2026-12-01T00:00:00Z --sunset-at 2027-06-01T00:00:00Z \
  --sunset-link https://docs.example.com/v2

# Public read-only zero-secret open-data MCP server:
<tool> mcp http --listen 0.0.0.0:8080 --public-url https://mcp.example.com --allow-unauthenticated
```

Downstream services can also adopt default opt-in server features directly in Go via `surfaces.Main(app, surfaces.WithFeatures(surfaces.Features{...}))` (supporting pre-auth/post-auth rate limits, idempotency, trusted proxies, public cache profiles, RFC 9745/8594 deprecation/sunset headers, and custom `HTTPMiddleware` hooks such as OpenTelemetry).

## Deterministic Manifest Generation & Verification

Every UAI binary ships built-in `manifest generate` and `manifest check` subcommands:

```bash
go run ./cmd/<tool> manifest generate --dir .
go run ./cmd/<tool> manifest check --dir .
```

In Go tests, import `github.com/fmind/uai/uaitest` to verify pure SDK isolation, CLI conformance, live MCP `2026-07-28`/`2025-11-25` matrices, `api-agent`, `api-native`, and manifest drift in a few lines:

1. `uaitest.VerifyPureSDKIsolation(t, ".")`
2. `uaitest.VerifyCLI(t, app, ...)`
3. `uaitest.VerifyMCPMatrix(t, app, ...)`
4. `uaitest.VerifyAgentHTTP(t, app, ...)`
5. `uaitest.VerifyNativeProxy(t, app.Origins, ...)`
6. `uaitest.VerifyManifests(t, app, ".", ...)`

Run standard `go test -race -cover ./...` to verify everything offline, enforce total and per-package coverage floors with `uai covcheck`, or run the language-agnostic black-box verifier in CI:

```bash
go run github.com/fmind/uai/cmd/uai@latest covcheck --claims
go run github.com/fmind/uai/cmd/uai@latest check --bin ./<tool> --dir .
```

## Optional Production Packaging (GoReleaser v2 & Brain Framework)

When shipping static multi-platform releases (`CGO_ENABLED=0`, `-trimpath`, shell completions, Homebrew Casks, Scoop, and Linux `nfpms`), use GoReleaser v2:

```yaml
version: 2
project_name: <tool>
before:
  hooks:
    - sh -c 'set -e; rm -rf tmp/completions; mkdir -p tmp/completions; for sh in bash zsh fish; do go run ./cmd/<tool> completion "$sh" > "tmp/completions/<tool>.$sh"; done'
builds:
  - main: ./cmd/<tool>
    binary: <tool>
    env: [CGO_ENABLED=0]
    mod_timestamp: "{{ .CommitTimestamp }}"
    flags: [-trimpath]
    goos: [linux, darwin, windows]
    goarch: [amd64, arm64]
    ldflags:
      - -s -w -X main.version={{.Version}}
archives:
  - formats: [tar.gz]
    format_overrides:
      - goos: windows
        formats: [zip]
    name_template: "{{ .ProjectName }}_{{ .Version }}_{{ .Os }}_{{ .Arch }}"
checksum:
  name_template: checksums.txt
nfpms:
  - package_name: <tool>
    formats: [apk, archlinux, deb, rpm]
    license: MIT
```

Invoke UAI binaries cleanly from shell cron jobs or Brain Framework (`bf.yaml`) loops with `--fields` and `--no-input`:

```yaml
loops:
  refresh-opendata:
    when:
      - cron: "0 7 * * 1"
    run: [
      "<tool>",
      "datasets",
      "search",
      "--q",
      "dvf",
      "--fields",
      "id,title,last_modified",
      "--limit",
      "20",
      "--no-input",
    ]
```
