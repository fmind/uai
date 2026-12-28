# AGENTS.md

Universal Agentic Interface (`github.com/fmind/uai`) is a lean Go framework for wrapping APIs and tools once, then projecting them as a Go SDK, agent-first CLI, MCP server, dual HTTP API, Agent Skill, Prompt library, and Agent Plugin.

Phase 2 (`v0`) core and all transport surfaces are implemented and verified by `go-claims`; keep vision, contracts, [PLAN.md](PLAN.md), and `claims/` aligned as downstream tools adopt UAI.

## Principles

### Architecture & contracts

- **Single schema source of truth**: Compile typed operations into JSON Schema 2020-12 once via `google/jsonschema-go` (`inputSchema`, `outputSchema`, `errorSchema`) with UAI constraint customizers and zero dual-engine drift.
- **Adapter, not rewrite**: Wrap existing vendor SDKs or specs thinly and skip ecosystems that already ship complete native agent surfaces (such as Resend, Stripe, or GitHub).
- **Minimal acyclic core**: Keep core and protocol constructors free of `urfave/cli/v3` inside one lean `go.mod`, composing transports via `runner.Surface` and `httpapi.HTTPMount`.
- **Agent-first determinism**: Emit compact JSON on `stdout` with semantic exit codes, byte-bounded pages, field masks, and `schema` introspection, routing redacted `log/slog` to `stderr`.

### Security & trust boundaries

- **Fail closed at every boundary**: Require explicit operation annotations, strict schema validation (`additionalProperties: false`), YAML/compression/body caps, explicit timeouts, and redacted errors across all status codes.
- **Protect credentials**: Never accept secrets in CLI flags, `In` structs, or implicit `stdin`; enforce `O_NOFOLLOW` + `0600` FD checks, ban implicit CWD config loads, and never forward inbound tokens upstream.
- **Harden network surfaces**: Default HTTP/MCP to `127.0.0.1` with unconditional `Host`/`Origin`/`Sec-Fetch-Site` checks (including `GET`), security headers, explicit `--public-url`, authenticated `no-store` caching, and OAuth 2.1 RS validation.
- **Confine local I/O and embeds**: Use `os.Root` for exports/downloads/caches and `//go:embed skills` or `prompts` (never `all:`), generating `plugin.json`, `mcp.json`, and `server.json` deterministically.

### Documentation & verification

- **One owner per fact**: Keep [docs/vision.md](docs/vision.md) on strategy, [docs/contracts/](docs/contracts/core.md) on surface specs, [PLAN.md](PLAN.md) on delivery phases, and `claim_*_test.go` + [claims/](claims/README.md) on executable behavior.
- **Edit sources, not generated claims**: Edit `claim_*_test.go` or [claims/CONTEXT.md](claims/CONTEXT.md) and regenerate `claims/` via `mise run claims`.

## Commands

- **Install**: `mise run install`
- **Format**: `mise run format`
- **Offline static checks**: `mise run check`
- **Test and claims drift check**: `mise run test`
- **Focused test**: `TZ=UTC go test -race -count=1 -run TestName ./...`
- **Coverage gate**: `mise run coverage` (`>= 80%` total, `>= 70%` per package)
- **Regenerate claims**: `mise run claims`
- **Full offline gate**: `mise run all`
- **Live link check**: `mise run check:links`
- **Online security audit**: `mise run secure` (`vuln`, `caps`, `arbitre`)

## Layout

- **Core & packages**: Root `uai` (`app.go`, `op.go`, `schema.go`, `error.go`, `page.go`, `sanitize.go`, `contract.go`), `logx/`, `secrets/`, `httpclient/`, `skill/`, `prompt/`, `manifest/`, `runner/`, `transport/{cli,mcp,httpapi,proxy}/`, and `internal/{covcheck,httpsec,safeyaml}/`.
- **Specs & policies**: [claims/](claims/README.md), [SECURITY.md](SECURITY.md), [PLAN.md](PLAN.md), [README.md](README.md), [docs/vision.md](docs/vision.md), [docs/downstream-guide.md](docs/downstream-guide.md), and [docs/contracts/](docs/contracts/core.md).
- **Tooling & CI**: `mise.toml`, `mise.lock`, `.golangci.yml`, `lefthook.yml`, `dprint.jsonc`, `.betterleaks.toml`, `tools/{capslock,govulncheck}.mod`, and `.github/` (community defaults inherit from `fmind/.github`).
