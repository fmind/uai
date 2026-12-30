# AGENTS.md

Universal Agentic Interface (`github.com/fmind/uai`) wraps APIs and local tools once in Go and projects them as a Go SDK, agent-first CLI, MCP server, dual HTTP API, UTCP manual, Agent Skill, prompt library, and Agent Plugin 1.1.0.

It keeps one lean, transport-agnostic Go adapter core verified by `go-claims`, leaving LLM runtimes, hosted control planes, and vendors with native agent stacks out of scope.

## Principles

- **Single schema source of truth**: Compile typed ops into JSON Schema 2020-12 once via `google/jsonschema-go` with UAI customizers, `ValidateDefaults`, exact 64-bit integer decoding, and `ValidateOutput` checks.
- **Adapter, not rewrite**: Wrap vendor SDKs or local tools thinly and skip ecosystems that already ship native agent surfaces (Resend, Stripe, GitHub).
- **Minimal acyclic core**: Keep core and protocol packages free of `urfave/cli/v3`, `init()`, and library `os.Exit` in one layered `go.mod`, composing surfaces via `surfaces.Main`, `surfaces.Default`, `cli.Surface`, `App.Use(OpMiddleware)`, and `httpapi.HTTPMount`.
- **Agent-first determinism**: Emit compact JSON on `stdout` with semantic exit codes, byte-bounded pages, field masks, and `schema`, `utcp`, and `manifest` introspection. Send redacted `log/slog` to `stderr` (JSON `LevelInfo` in server modes).
- **Fail closed**: Require explicit annotations (`ReadOnly`, `LocalReadOnly`, `Mutating`, `LocalMutating`), strict `additionalProperties: false`, YAML/compression/body caps, timeouts, and redacted errors that never reflect raw inputs.
- **Protect credentials**: Ban secrets in CLI flags, `In` structs, or implicit `stdin`. Enforce `O_NOFOLLOW` and `0600` (Unix), ban CWD config auto-loads, scrub proxy query auth overrides, and never forward inbound tokens upstream.
- **Harden inbound servers**: Default HTTP/MCP to `127.0.0.1` with unconditional `Host`/`Origin`/`Sec-Fetch-Site` guards (including `GET`), explicit `--allowed-origin` and `--public-url`, baseline headers, and `no-store` auth caching.
- **Verify auth and egress**: Enforce OAuth 2.1 RS checks with SSRF-pinned cached JWKS, and keep `httpclient` egress SSRF-pinned with `Proxy: nil` and TLS 1.2+.
- **Confine local I/O and embeds**: Use `os.Root` (`0600` downloads, `0644` exports, intra-root symlink checks) and `//go:embed skills` or `prompts` (never `all:`).
- **One owner per fact**: Keep [README.md](README.md) user-facing, [docs/vision.md](docs/vision.md) on strategy, and [docs/contracts/](docs/contracts/core.md) aligned with `claim_*_test.go` and [claims/](claims/README.md).
- **Edit sources, not generated claims**: Edit `claim_*_test.go` or [claims/CONTEXT.md](claims/CONTEXT.md), never generated `claims/` outputs, and regenerate via `mise run claims`.

## Commands

- **Offline CI gate**: `mise run all` (runs `check`, `test` with `-race`/`-cover`/`go-claims`, and `build`). List tasks via `mise tasks`.
- **Install & format**: `mise run install` (modules and Lefthook hooks) and `mise run format` (Go, docs, and configs).
- **Focused test**: `TZ=UTC go test -race -count=1 -run TestName ./...`
- **Claims & online audits**: `mise run claims` to regenerate `claims/`, or `mise run check:links`, `mise run check:schemas`, and `mise run secure` (network required).

## Layout

- **Core & primitives**: Root `uai`, `logx/`, `secrets/`, `httpclient/`, `httpsec/`, `skill/`, `prompt/`, `manifest/`, `internal/{safefs,safeyaml}/`.
- **Surfaces, CLI & tests**: `cli/`, `mcp/`, `httpapi/`, `surfaces/`, `uaitest/`, `cmd/uai/`, `examples/{quickstart,local}/`, `architecture_test.go`, `claim_*_test.go`.
- **Docs & specs**: [README.md](README.md), [docs/vision.md](docs/vision.md), [docs/downstream-guide.md](docs/downstream-guide.md), [docs/contracts/](docs/contracts/core.md), [claims/](claims/README.md), and [claims/CONTEXT.md](claims/CONTEXT.md).
- **Policy & tooling**: [SECURITY.md](SECURITY.md), `fmind/.github` (shared public defaults), `mise.toml`, `.golangci.yml`, `lefthook.yml`, `tools/`, `.github/`.
