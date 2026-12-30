# AGENTS.md

Universal Agentic Interface (`github.com/fmind/uai`) wraps APIs, SDKs, and local tools once in Go and projects them as a pure Go SDK, agent-first CLI, stateless MCP server, curated HTTP API, Agent Skill, prompt library, and Agent Plugin 1.1.0.

It keeps a 2-dependency pure core module separate from transport surfaces and CLI tooling (`go.work`), verified by executable `go-claims` specifications.

## Principles

- **Single schema source of truth**: Compile typed Go operations into JSON Schema 2020-12 once, enforcing strict input validation, exact 64-bit integer decoding, explicit `Page[T]` bounds, and validated outputs.
- **Adapter, not rewrite**: Wrap vendor SDKs, quirky APIs, or local tools thinly, and skip ecosystems that already ship native agent stacks (Resend, Stripe, GitHub).
- **Lean multi-module DAG**: Keep root `github.com/fmind/uai` at 2 direct runtime dependencies (`google/jsonschema-go` and `go.yaml.in/yaml/v4`) with zero `init()` or library `os.Exit`, isolating CLI, MCP, HTTP, and conformance helpers in `surfaces/` and `cmd/uai/`.
- **Extensible by design**: Keep protocol surfaces composable so new transports attach cleanly without bloating the core module.
- **Agent-first determinism**: Emit compact JSON on `stdout` with semantic exit codes, byte-bounded pages (clearing cursors on truncation), mirrored trailing CLI flags, and redacted `log/slog` on `stderr`.
- **Fail closed on auth and egress**: Split inbound caller auth from outbound secrets, require explicit safety annotations, pin `httpclient` egress against SSRF with TLS 1.2+, and refuse network exposure on `LocalOnly` session adapters.
- **Protect credentials and local I/O**: Ban secrets in CLI flags, input structs, or implicit `stdin`. Confine secret files, `0600` OAuth2/web sessions, downloads, and exports via `os.Root` and `O_NOFOLLOW`, and embed only `skills` or `prompts` (never `all:`).
- **One owner per fact**: Keep [README.md](README.md) user-facing, [docs/vision.md](docs/vision.md) on strategy, and [surfaces/claims/](surfaces/claims/README.md) as the sole executable contract (never hand-edit generated `surfaces/claims/` files).

## Commands

- **Offline CI gate**: `mise run all` (runs `check`, `test` across all 3 modules with `-race`/`-cover`/`go-claims`, and `build`).
- **Install & format**: `mise run install` (modules and Lefthook hooks) and `mise run format` (Go, docs, and configs).
- **Focused test**: `TZ=UTC go test -race -count=1 -run TestName ./... ./surfaces/... ./cmd/uai/...`
- **Claims & online audits**: `mise run claims` to regenerate `surfaces/claims/`, or `mise run check:links`, `mise run check:schemas`, and `mise run secure` (network required).

## Layout

- **Core module (`.`)**: Root `uai`, `auth/`, `httpclient/`, `logx/`, `manifest/`, `prompt/`, `secrets/`, `skill/`, `internal/{safefs,safeyaml}/`, `architecture_test.go`.
- **Surfaces module (`surfaces/`)**: `surfaces`, `cli/`, `mcp/`, `httpapi/`, `httpsec/`, `uaitest/`, `examples/{quickstart,local,portal}/`, `claim_*_test.go`, `claims/`.
- **CLI module (`cmd/uai/`)**: Project scaffolder (`init`, including `--from-openapi`) and black-box conformance verifier (`check`).
- **Docs & tooling**: [README.md](README.md), [docs/vision.md](docs/vision.md), [docs/downstream-guide.md](docs/downstream-guide.md), [surfaces/claims/](surfaces/claims/README.md), [SECURITY.md](SECURITY.md), `go.work`, `mise.toml`, `.golangci.yml`, `lefthook.yml`, `.github/`.
