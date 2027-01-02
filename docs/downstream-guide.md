# Downstream UAI Repository Guide

Build a downstream `<service>-uai` adapter once, expose a 2-dependency pure Go SDK at the module root, and project every agentic surface from one static binary with one line (`surfaces.Main(app)` or `surfaces.MainLocal(app)`).

## Quick Scaffold (`cmd/uai`)

Generate a runnable UAI project immediately without manual boilerplate:

```bash
# Minimal single-package starter:
go run github.com/fmind/uai/cmd/uai@latest init my-tool --module github.com/you/my-tool
# Pure Go SDK + internal/app + cmd/ layout:
go run github.com/fmind/uai/cmd/uai@latest init my-tool --template sdk --module github.com/you/my-tool
# Wired starter from an OpenAPI 3.0/3.1 JSON or YAML document (optional curation via --tag / --include):
go run github.com/fmind/uai/cmd/uai@latest init petstore --template sdk --from-openapi openapi.yaml --tag pets
# Closed-world local tool (OpenWorld: false):
go run github.com/fmind/uai/cmd/uai@latest init notes --template local
# Single-user LocalOnly web portal adapter (with auth login|status|logout):
go run github.com/fmind/uai/cmd/uai@latest init my-portal --template portal
```

Then tidy modules and run the generated conformance tests:

```bash
cd my-tool && go mod tidy && go test ./...
```

## Recommended Layout (Pure Go SDK + Multi-Surface Binary)

Keep the pure Go SDK isolated from `github.com/fmind/uai/surfaces` so downstream Go libraries can import your module root without pulling CLI, MCP, or HTTP server dependencies:

```text
github.com/<owner>/<service>-uai/
├── client.go             # Pure Go SDK core + single const Version + //go:embed skills & prompts
├── <group>.go            # One pure Go SDK file per domain resource group (e.g. datasets.go)
├── internal/app/
│   ├── app.go            # Slim uai.App metadata, origins, and group wiring
│   └── <group>.go        # One file per group using app.Group(...) for scoped prefix/auth/cache
├── cmd/<tool>/
│   ├── main.go           # One-line entrypoint calling surfaces.Main(a) or surfaces.MainLocal(a)
│   └── main_test.go      # Conformance tests via surfaces/uaitest (no per-adapter go-claims required)
├── skills/<slug>/
│   └── SKILL.md          # Single Agent Skill (agentskills.io); keep references strictly for domain quirks
├── prompts/
│   └── *.md              # Curated reusable prompt templates
├── plugin.json           # Generated deterministically by `<tool> manifest generate`
└── mcp.json              # Generated deterministically by `<tool> manifest generate`
```

Keep one `const Version` in `client.go`, use `var version = sdk.Version` in `cmd/<tool>/main.go`, and enforce release tag parity with `<tool> manifest check --dir . --expect-version <version>`. For operations that write to the caller's local filesystem (such as confined `os.Root` downloads), set `OpSpec.LocalOnly = true` (with empty `HTTPPath`) so they stay on CLI and local `mcp stdio` without leaking onto remote `api agent` or `mcp http`.

## One-Line Binary Entrypoint (`cmd/<tool>/main.go`)

`surfaces.Main(app)` ignores `SIGPIPE`, installs graceful `SIGINT`/`SIGTERM` cancellation, and mounts agent-first CLI, MCP (`stdio` + stateless Streamable HTTP), and curated HTTP `api-agent` out of the box:

```go
package main

import (
	"os"

	sdk "github.com/<owner>/<service>-uai"
	"github.com/<owner>/<service>-uai/internal/app"
	"github.com/fmind/uai/surfaces"
)

var version = sdk.Version

func main() {
	a, err := app.New(version)
	if err != nil {
		_, _ = os.Stderr.WriteString(err.Error() + "\n")
		os.Exit(1)
	}
	os.Exit(surfaces.Main(a))
}
```

For single-user OAuth2 PKCE or private-JSON web portal adapters, use `surfaces.MainLocal` with `surfaces.WithAuthSurface(...)`. Setting `app.LocalOnly = true` disables `api agent` and non-loopback `mcp http` fail-closed while mounting `<tool> auth login|status|logout`:

```go
os.Exit(surfaces.MainLocal(a, surfaces.WithAuthSurface(surfaces.AuthSurfaceOptions{
	Store:           store,
	ProviderName:    "my-portal",
	AllowWebSession: true,
})))
```

## Extending With New Protocols or Middleware

Add custom protocols or gateway middleware without modifying UAI core:

- **New CLI / protocol transport**: Implement `cli.Surface` (`github.com/fmind/uai/surfaces/cli`) and pass `surfaces.WithExtraSurfaces(mySurface)`.
- **Co-mounted HTTP protocol**: Pass `httpapi.HTTPMount` entries in `httpapi.Config.Mounts` (`github.com/fmind/uai/surfaces/httpapi`).
- **Cross-surface telemetry or auditing**: Register `app.Use(myOpMiddleware)` for CLI/MCP/HTTP operation hooks, or pass `surfaces.WithHTTPMiddleware(mw)` for OpenTelemetry, distributed rate limiting, or custom HTTP headers.

## Self-Hosting MCP and HTTP Servers

Every non-`LocalOnly` binary ships built-in self-hosting flags on `mcp http` and `api agent`:

```bash
# Local testing with MCP Inspector (optionally scope tools with --groups):
<tool> mcp http --listen 127.0.0.1:8080 --allowed-origin http://localhost:6274 --groups datasets,tabular

# Production OAuth 2.1 RS with SSRF-pinned cached JWKS and co-mounted /mcp:
<tool> api agent --listen 0.0.0.0:8080 --mount-mcp \
  --public-url https://api.example.com \
  --jwks-url https://idp.example.com/.well-known/jwks.json \
  --jwt-issuer https://idp.example.com \
  --jwt-audience https://api.example.com

# Public read-only zero-secret open-data MCP server:
<tool> mcp http --listen 0.0.0.0:8080 --public-url https://mcp.example.com --allow-unauthenticated
```

## Deterministic Manifest Generation & Verification

Every UAI binary ships built-in `manifest generate` and `manifest check` subcommands:

```bash
go run ./cmd/<tool> manifest generate --dir .
go run ./cmd/<tool> manifest check --dir . --expect-version 0.1.0
# Optional MCP Registry server.json requires an explicit OCI image or public MCP URL:
go run ./cmd/<tool> manifest generate --dir . --oci-image ghcr.io/<owner>/<tool>:v1.0.0
```

In Go tests, import `github.com/fmind/uai/surfaces/uaitest` to verify pure SDK isolation, CLI conformance, local MCP stdio, live MCP `2026-07-28`/`2025-11-25` matrices, `api-agent` (including `POST` read-only probes), and manifest drift:

1. `uaitest.VerifyPureSDKIsolation(t, "../..")`
2. `uaitest.VerifyCLI(t, app, ...)`
3. `uaitest.VerifyMCPStdio(t, app, ...)`
4. `uaitest.VerifyMCPMatrix(t, app, ...)`
5. `uaitest.VerifyAgentHTTP(t, app, ...)`
6. `uaitest.VerifyManifests(t, app, "../..", ...)`

Run standard `go test -race -cover ./...` offline, or run the language-agnostic black-box verifier in CI (passing both `--bin` and `--dir` also runs built-in manifest drift, skill, and prompt checks):

```bash
go run github.com/fmind/uai/cmd/uai@latest check --bin ./<tool> --dir .
```
