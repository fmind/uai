# AGENTS.md

Universal Agentic Interface (`github.com/fmind/uai`) wraps APIs and local tools once in Go and projects them as a Go SDK, agent-first CLI, MCP server, dual HTTP API, UTCP manual, Agent Skill, Prompt library, and Agent Plugin 1.1.0.

Core, transports, `surfaces/`, `uaitest/`, `cmd/uai/`, `cmd/covcheck/`, and `examples/` are verified by `go-claims`; keep contracts, [PLAN.md](PLAN.md), and `claims/` aligned.

## Principles

### Architecture & contracts

- **Single schema source of truth**: Compile typed ops into JSON Schema 2020-12 once via `google/jsonschema-go` with UAI constraint customizers, `ValidateDefaults`, exact 64-bit integer decoding, and `OutputResolved` checks.
- **Adapter, not rewrite**: Wrap vendor SDKs or local tools thinly and skip ecosystems shipping native agent surfaces (Resend, Stripe, GitHub).
- **Minimal acyclic core**: Keep core and protocol constructors free of `urfave/cli/v3` inside one lean `go.mod`, composing all built-in surfaces out of the box via `surfaces.Main(app)` / `surfaces.Default()`, `runner.Surface`, `App.Use(OpMiddleware)`, and `httpapi.HTTPMount`.
- **Agent-first determinism**: Emit compact JSON on `stdout` with semantic exit codes, byte-bounded pages, field masks, `schema`, `utcp`, and `manifest` introspection; send redacted `log/slog` to `stderr` (JSON `LevelInfo` on server modes).

### Security & trust boundaries

- **Fail closed**: Require explicit annotations (`ReadOnly`/`LocalReadOnly`/`Mutating`/`LocalMutating`), strict `additionalProperties: false`, YAML/compression/body caps, timeouts, and fail-closed redacted errors (never reflecting raw inputs).
- **Protect credentials**: Ban secrets in CLI flags, `In` structs, or implicit `stdin`; enforce `O_NOFOLLOW` + `0600` (Unix), ban CWD config auto-loads, scrub proxy query auth overrides, and never forward inbound tokens upstream.
- **Harden network surfaces**: Default HTTP/MCP to `127.0.0.1` with unconditional `Host`/`Origin`/`Sec-Fetch-Site` guards (including `GET`), explicit `--allowed-origin` opt-in, baseline headers, explicit `--public-url`, `no-store` auth caching, SSRF-pinned cached JWKS, and OAuth 2.1 RS checks.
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

- **Core & helpers**: Root `uai`, `logx/`, `secrets/`, `httpclient/`, `httpsec/`, `skill/`, `prompt/`, `manifest/`, `runner/`, `surfaces/`, `uaitest/`, `cmd/{uai,covcheck}/`, `examples/{quickstart,local}/`, `transport/{cli,mcp,httpapi,proxy,utcp}/`, `internal/safeyaml/`.
- **Specs & tooling**: [claims/](claims/README.md), [SECURITY.md](SECURITY.md), [PLAN.md](PLAN.md), [docs/downstream-guide.md](docs/downstream-guide.md), `mise.toml`, `.golangci.yml`, `lefthook.yml`, `.github/`.
