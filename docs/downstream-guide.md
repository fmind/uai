# Downstream UAI Repository Guide

Build a downstream `github.com/fmind/<service>-uai` tool once, expose a zero-bloat pure Go SDK at the module root, and project all six agentic surfaces from one static binary.

## Recommended Layout

Keep the pure Go SDK isolated from `runner` and `transport/*` so downstream Go libraries can import `github.com/fmind/<service>-uai` without pulling CLI or MCP frameworks into their dependency tree:

```text
github.com/fmind/<service>-uai/
├── client.go             # Pure Go SDK (imports ONLY stdlib, uai, uai/httpclient, uai/secrets)
├── internal/app/
│   └── app.go            # Wires uai.App operations + //go:embed skills & prompts
├── cmd/<tool>/
│   └── main.go           # Thin entrypoint calling runner.Execute with surfaces
├── skills/<slug>/
│   ├── SKILL.md          # Single Agent Skill (agentskills.io)
│   ├── references/       # Compact reference guides
│   └── assets/           # Optional bf-loop.yaml snippet
├── prompts/
│   └── *.md              # Curated reusable prompt templates
├── plugin.json           # Generated deterministically by uai/manifest
├── mcp.json              # Generated deterministically by uai/manifest
├── server.json           # Generated deterministically by uai/manifest
├── claims/               # Generated living specs via go-claims
├── claim_*_test.go       # Black-box acceptance claims across all 6 surfaces
├── .goreleaser.yaml      # Homebrew Cask, Scoop, nfpms, checksums
└── mise.toml             # Unified install, format, check, test, coverage, claims, all
```

## Thin Binary Entrypoint (`cmd/<tool>/main.go`)

```go
package main

import (
	"os"
	"os/signal"
	"syscall"

	"github.com/fmind/<service>-uai/internal/app"
	"github.com/fmind/uai/runner"
	"github.com/fmind/uai/transport/cli"
)

var version = "0.0.0-dev"

func main() {
	signal.Ignore(syscall.SIGPIPE)
	ctx, stop := runner.SignalContext()
	defer stop()

	a, err := app.New(version)
	if err != nil {
		_, _ = os.Stderr.WriteString(err.Error() + "\n")
		os.Exit(1)
	}
	code := runner.Execute(
		ctx,
		a,
		os.Args,
		runner.IO{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr},
		cli.NewSurface(),
		cli.NewMCPSurface(cli.MCPSurfaceOptions{}),
		cli.NewHTTPAPISurface(nil),
		cli.NewProxySurface(nil),
	)
	os.Exit(code)
}
```

## Deterministic Manifest Generation & Drift Check

Every UAI binary ships built-in `manifest generate` and `manifest check` subcommands backed by `github.com/fmind/uai/manifest`:

```bash
go run ./cmd/<tool> manifest generate --dir .
go run ./cmd/<tool> manifest check --dir .
```

In Go tests, import `github.com/fmind/uai/uaitest` to verify pure SDK isolation, live MCP `2026-07-28`/`2025-11-25` matrices, `api-agent`, `api-native`, and manifest drift in a few lines, and add `tool github.com/fmind/uai/cmd/covcheck` to `go.mod` so `mise run coverage` runs `go tool covcheck` without copying coverage code.

## Distribution (`.goreleaser.yaml`)

Match the `fmind` GoReleaser v2 release baseline (`CGO_ENABLED=0`, `-trimpath`, deterministic completions, `fmind/homebrew-tap` Casks, `fmind/scoop-bucket`, and Linux `nfpms`):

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
homebrew_casks:
  - name: <tool>
    binaries: [<tool>]
    completions:
      bash: completions/<tool>.bash
      zsh: completions/<tool>.zsh
      fish: completions/<tool>.fish
    repository:
      owner: fmind
      name: homebrew-tap
    directory: Casks
    license: MIT
scoops:
  - name: <tool>
    repository:
      owner: fmind
      name: scoop-bucket
    directory: bucket
    license: MIT
```

## Brain Framework (`bf.yaml`) Loop Snippet

Invoke UAI binaries directly from Brain Framework loops with deterministic JSON output, `--fields` token savings, and `--no-input` safety:

```yaml
loops:
  - name: refresh-opendata
    schedule: "0 7 * * 1"
    command: "<tool> datasets search --q dvf --fields id,title,last_modified --limit 20 --no-input"
```

## Verification Checklist

1. **Pure SDK isolation**: Assert `go list -deps .` never pulls `github.com/urfave/cli/v3` or `github.com/modelcontextprotocol/go-sdk`.
2. **All 6 surfaces**: Verify Go SDK calls, compiled CLI binary (`--fields`, `--jsonl`, `schema`, semantic exits), live `sdkmcp.Client` across `2026-07-28` and `2025-11-25` (`stateless-json` + `streamable-sse`), `api agent` (`/openapi.json`, `/llms.txt`, `/.well-known/*`), `api native` (per-origin isolation & traversal blocks), and `skill check` / `prompt check` / manifest golden drift.
3. **Offline gates**: Pass `mise run all` (`>= 80%` total and `>= 70%` per-package coverage, zero lint/leaks/claims drift) and `goreleaser check`.
