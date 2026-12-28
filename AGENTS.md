# AGENTS.md

Universal Agentic Interface (`github.com/fmind/uai`) wraps APIs once in Go and projects them as a Go SDK, agent-first CLI, MCP server, dual HTTP API, Agent Skill, Prompt library, and Agent Plugin.

Phase 2/3 (`v0`) core, transports, `uaitest`, and `cmd/covcheck` are verified by `go-claims`; keep contracts, [PLAN.md](PLAN.md), and `claims/` aligned.

## Principles

### Architecture & contracts

- **Single schema source of truth**: Compile typed ops into JSON Schema 2020-12 once via `google/jsonschema-go` with UAI constraint customizers.
- **Adapter, not rewrite**: Wrap vendor SDKs thinly and skip ecosystems shipping native agent surfaces (Resend, Stripe, GitHub).
- **Minimal acyclic core**: Keep core and protocol constructors free of `urfave/cli/v3` inside one lean `go.mod`, composing via `runner.Surface` and `httpapi.HTTPMount`.
- **Agent-first determinism**: Emit compact JSON on `stdout` with semantic exit codes, byte-bounded pages, field masks, `schema`, and `manifest` introspection; send redacted `log/slog` to `stderr`.

### Security & trust boundaries

- **Fail closed**: Require explicit annotations, strict `additionalProperties: false`, YAML/compression/body caps, timeouts, and redacted errors.
- **Protect credentials**: Ban secrets in CLI flags, `In` structs, or implicit `stdin`; enforce `O_NOFOLLOW` + `0600` (Unix), ban CWD config auto-loads, and never forward inbound tokens upstream.
- **Harden network surfaces**: Default HTTP/MCP to `127.0.0.1` with unconditional `Host`/`Origin`/`Sec-Fetch-Site` guards (including `GET`), baseline headers, explicit `--public-url`, `no-store` auth caching, and OAuth 2.1 RS checks.
- **Confine local I/O and embeds**: Use `os.Root` (`0600` downloads, `0644` exports, intra-root symlink checks) and `//go:embed skills` or `prompts` (never `all:`).

### Documentation & verification

- **One owner per fact**: Keep [docs/vision.md](docs/vision.md) on strategy, [docs/contracts/](docs/contracts/core.md) on specs, [PLAN.md](PLAN.md) on phases, and `claim_*_test.go` + [claims/](claims/README.md) on executable behavior.
- **Edit sources, not generated claims**: Edit `claim_*_test.go` or [claims/CONTEXT.md](claims/CONTEXT.md) and regenerate via `mise run claims`.

## Commands

- **Install / Format**: `mise run install` / `mise run format`
- **Offline gate**: `mise run all` (`check`, `test`, `coverage`, `build`)
- **Focused test**: `TZ=UTC go test -race -count=1 -run TestName ./...`
- **Claims / Links / Security**: `mise run claims` / `mise run check:links` / `mise run secure`

## Layout

- **Core & helpers**: Root `uai`, `logx/`, `secrets/`, `httpclient/`, `skill/`, `prompt/`, `manifest/`, `runner/`, `uaitest/`, `cmd/covcheck/`, `transport/{cli,mcp,httpapi,proxy}/`, `internal/{httpsec,safeyaml}/`.
- **Specs & tooling**: [claims/](claims/README.md), [SECURITY.md](SECURITY.md), [PLAN.md](PLAN.md), [docs/downstream-guide.md](docs/downstream-guide.md), `mise.toml`, `.golangci.yml`, `lefthook.yml`, `.github/`.
