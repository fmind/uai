# AGENTS.md

Universal Agent Interface (`github.com/fmind/uai`) wraps APIs, SDKs, and local tools once in Go and projects a Go SDK, agent-first CLI, MCP server, HTTP API, skill, prompts, and plugin manifests.

It separates a lean core module from protocol surfaces and CLI tooling across a multi-module workspace, backed by executable `go-claims` specifications.

## Principles

- **Single schema source of truth**: Compile typed Go operations once so input validation, bounded pagination, and output contracts stay identical across every surface.
- **Adapter, not rewrite**: Wrap quirky APIs, vendor SDKs, or local tools thinly, and skip ecosystems that already ship native agent stacks.
- **Keep the core module lean**: Isolate CLI, MCP, HTTP, and conformance helpers in separate modules so pure SDK callers pull only minimal dependencies without side-effect imports.
- **Extensible by design**: Keep protocol surfaces composable so new transports attach without bloating the core module.
- **Agent-first determinism**: Default to compact JSON output, semantic exit codes, byte-bounded pages, and redacted diagnostic logs on standard error.
- **Fail closed on auth and egress**: Split inbound caller auth from outbound credentials, require explicit safety annotations, enforce SSRF-pinned egress, and refuse network exposure on local-only adapters.
- **Protect secrets and local I/O**: Never accept secrets in flags or input structs, confine local files and sessions to explicit root directories, and embed only skills or prompts.
- **One owner per fact**: Keep [README.md](README.md) user-facing, [docs/vision.md](docs/vision.md) for strategy, and [surfaces/claims/](surfaces/claims/README.md) as the sole executable contract (never hand-edit generated claim files).

## Commands

- **Offline CI gate**: `mise run all` (runs `check`, `test` across all 3 modules with `-race`, coverage, and `go-claims`, then `build`).
- **Install & format**: `mise run install` (modules and Git hooks) and `mise run format` (Go, docs, and configs).
- **Focused test**: `TZ=UTC go test -race -count=1 -run TestName ./... ./surfaces/... ./cmd/uai/...`
- **Claims & online audits**: `mise run claims` to regenerate `surfaces/claims/`, or `mise run check:links`, `mise run check:schemas`, and `mise run secure`.

## Layout

- **Core module (`.`)**: Root `uai`, `auth/`, `cliclient/`, `httpclient/`, `logx/`, `manifest/`, `prompt/`, `secrets/`, `skill/`, `internal/{safefs,safeyaml}/`.
- **Surfaces module (`surfaces/`)**: `surfaces`, `cli/`, `mcp/`, `httpapi/`, `httpsec/`, `uaitest/`, `examples/{quickstart,local,portal}/`, `claim_*_test.go`, `claims/`.
- **CLI module (`cmd/uai/`)**: Project scaffolder (`init`) and black-box conformance verifier (`check`).
- **Docs & tooling**: [README.md](README.md), [docs/vision.md](docs/vision.md), [skills/uai/SKILL.md](skills/uai/SKILL.md), [surfaces/claims/](surfaces/claims/README.md), [SECURITY.md](SECURITY.md), `go.work`, `mise.toml`, `.golangci.yml`, `lefthook.yml`, `.github/`.
