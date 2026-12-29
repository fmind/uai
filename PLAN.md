# UAI (`github.com/fmind/uai`) Plan

> **Status**: Phase 0, Phase 1, Phase 2, and Phase 3 Complete (`v0`, private repos `fmind/uai` + `fmind/data-gouv-fr-uai`, all living specs green).

## Goal

Build `github.com/fmind/uai`, a lean, modern Go framework for **Universal Agentic Interfaces (UAI)**.

Each downstream public repository (starting with `github.com/fmind/data-gouv-fr-uai`) defines its domain operations, JSON Schema 2020-12 contracts, and embedded agent docs once, then projects them cleanly from one static `CGO_ENABLED=0` binary across six surfaces:

1. **Go SDK** — plain typed Go package with zero compiled transport bloat (adapting an existing vendor SDK or OpenAPI spec whenever one exists).
2. **CLI** — agent-first Unix binary with root domain verbs, compact deterministic JSON default, `--jsonl` (`--max-pages`), `--fields`, `--input`, `--dry-run`, `schema` introspection, rich semantic exit codes (`0`–`8`, `124`, `130`, `143`), `log/slog` on stderr, and shell completions via `mise`, Homebrew Casks (`fmind/homebrew-tap`), Scoop (`fmind/scoop-bucket`), Linux `nfpms`, and GitHub Releases.
3. **MCP (`stdio` + Streamable HTTP)** — official `modelcontextprotocol/go-sdk` targeting latest MCP `2026-07-28` (plus `2025-11-25` negotiation) across `stdio`, `stateless-json`, `streamable-sse`, and opt-in `stateful` HTTP modes, OAuth 2.1 RS (RFC 9728 / RFC 9207 / RFC 8707), `ToolAnnotations`, `outputSchema`, Skills, and Prompts.
4. **HTTP `api-agent`** — Go stdlib `net/http.ServeMux` + `google/jsonschema-go` emitting OpenAPI 3.1.0, standalone `/schemas/{op}.json`, RFC 9457 Problem Details, opt-in `RateLimit` & `Idempotency-Key` middleware, `/llms.txt`, `/.well-known/api-catalog` (RFC 9727), `/.well-known/agent-skills/index.json` (v0.2.0 `skill-md`/`archive`), and `/mcp/server-card` + `/.well-known/mcp/server-card.json`.
5. **HTTP `api-native`** — opt-in hardened reverse-proxy pass-through to declared upstream origins with per-origin prefix isolation, pre-mux raw path checks, allowlist headers, read-only default, loopback DNS-rebinding guards, and zero auto-redirects.
6. **Skills, Prompts & Agent Plugins** — one `skills/<slug>/` (`agentskills.io`) and `prompts/*.md` embedded via `//go:embed`, projected across CLI, MCP, HTTP `.well-known`, `npx skills add`, and generated Agent Plugins 1.0 (`plugin.json` + `mcp.json`) + `server.json`.

Every transport exposes pure Go constructors mounted cleanly via `runner.Surface` (CLI) and `httpapi.HTTPMount` (HTTP), so adding future protocols (such as UTCP manual export) takes one adapter package without touching domain code.

---

## Phase 0: Research, Contracts & Adversarial Review Synthesis (Completed)

Phase 0 specifications live in:

- [docs/vision.md](docs/vision.md): Thesis, prior art, 2026 standards radar (Agent Plugins, `AGENTS.md`/AAIF, A2A, ACP, UTCP, Web Bot Auth, AIPREF, WebMCP, x402), when-to-wrap matrix, and Show HN strategy.
- [docs/contracts/core.md](docs/contracts/core.md): Tri-schema JSON Schema 2020-12 compiler (`google/jsonschema-go`), deterministic input binding, `uai.App`, `DryRunHandler`, `ResponseMeta`, 10-code error taxonomy, `Page[T]` + `MaxResponseBytes`, `fields`, safe downloads, `logx`, `secrets`, SSRF-safe `httpclient`, and acyclic Go module layering.
- [docs/contracts/cli.md](docs/contracts/cli.md): Root domain verbs + reserved protocol groups, compact JSON default, `--jsonl` (`--max-pages`), `--fields`, `--input`, `schema`, rich semantic exit codes, `NO_COLOR`, TTY anti-spoofing, and safe XDG config.
- [docs/contracts/mcp.md](docs/contracts/mcp.md): Latest MCP `2026-07-28` + `2025-11-25`, `stdio` + Streamable HTTP modes (`stateless-json`, `streamable-sse`, opt-in `stateful`), OAuth 2.1 RS, security `MUST` rules, Server Card (SEP-2127/1649), `skill://` resources, and `server.json`.
- [docs/contracts/http.md](docs/contracts/http.md): Stdlib `ServeMux` + `google/jsonschema-go` `api-agent` (OpenAPI 3.1.0, RFC 9457, auth-aware `.well-known`, `llms.txt`) and hardened opt-in `api-native` reverse proxy.
- [docs/contracts/skills.md](docs/contracts/skills.md): Single `skills/<slug>/` (`agentskills.io`), `//go:embed skills`, Agent Plugins 1.0 (`plugin.json` + `mcp.json`), Discovery v0.2.0 (`skill-md`/`archive`), and CI drift checks.
- [docs/contracts/prompts.md](docs/contracts/prompts.md): Curated `prompts/*.md` with JSON Schema argument validation, safe `map[string]string` `text/template` rendering, CLI/MCP/HTTP projection, and CI verification.

### Locked Decisions & Adversarial Review Hardening

| Area                             | Locked Choice                                                                                                                                                                   | Key Hardening Added From Adversarial Reviews                                                                                                                                                                                                                                                                                                                                                                  |
| :------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **1. GitHub namespace**          | `github.com/fmind/uai` + `github.com/fmind/<service>-uai`                                                                                                                       | Namespace-neutral core; no hardcoded `dot secret`                                                                                                                                                                                                                                                                                                                                                             |
| **2. CLI topology**              | Root domain verbs + reserved groups (`mcp`, `api`, `skill`, `prompt`, `schema`, `completion`)                                                                                   | `App.Validate()` blocks reserved collisions; removed implicit CWD `project config` auto-loading                                                                                                                                                                                                                                                                                                               |
| **3. CLI default output**        | Compact deterministic JSON on `stdout` (zero color, never auto-flip)                                                                                                            | Added `MaxResponseBytes` (`64 KiB`), `--jsonl` `--max-pages` ceiling, safe `--output` binary download JSON receipts                                                                                                                                                                                                                                                                                           |
| **4. Exit codes**                | Rich semantic (`0`, `1`, `2`, `3` auth, `4` forbidden, `5` not found, `6` conflict, `7` rate limited, `8` upstream, `124` timeout, `130` SIGINT, `143` SIGTERM)                 | Tenant-private existence hiding (`forbidden` -> `not_found`); never reflect raw input values in `field_errors[]`                                                                                                                                                                                                                                                                                              |
| **5. Go module & schema engine** | Single lean `go.mod` (**5** direct runtime deps, stdlib `ServeMux` + `google/jsonschema-go`, dropping `huma/v2` and its 17 direct deps incl. 9 router adapters)                 | `jsonschema:"..."` for descriptions only + UAI schema customizer for constraints/`$schema`/`format`; acyclic `runner.Surface` + `httpapi.HTTPMount`; stdlib W3C `traceparent` instead of `otelhttp`; separate `DryRunHandler` + schema-safe `fields` projection                                                                                                                                               |
| **6. MCP & HTTP hardening**      | Latest MCP `2026-07-28` (`server/discover`, `Mcp-Method`/`Mcp-Name`, `stateless-json`, `streamable-sse`, opt-in `stateful`) + OpenAPI `3.1.0` `api-agent` + opt-in `api-native` | Dropped `--legacy-sse` (`2024-11-05`), RS-side CIMD/DCR, and mixed OpenAPI 3.2 `QUERY`; added unconditional loopback `Host`/`Origin`/`Sec-Fetch-Site` defense on all methods including `GET`, baseline security headers, explicit `--public-url`, authenticated `Cache-Control: private, no-store`, principal-bound sessions/`Idempotency-Key`, pre-mux raw path checks, and zero `api-native` auto-redirects |
| **7. First pilot & embeds**      | `github.com/fmind/data-gouv-fr-uai` + separate `skills.md` & `prompts.md` + Agent Plugins 1.0                                                                                   | `//go:embed skills` & `//go:embed prompts` (never `all:`), deterministic `uai/manifest` generator (`plugin.json`, `mcp.json`, `server.json`), Discovery v0.2.0 `archive` for multi-file skills, explicit `--secret-stdin` (no implicit `stdin` fallback), `go.yaml.in/yaml/v4` limits                                                                                                                         |

---

## Phase 1: Repository Scaffold & Modern Go Baseline (Completed)

Reference: `~/fmind/dot` skills (`fmind-repositories`, `go/foundation`, `go/craft`, `go/language`, `go/testing`, `go/release`).

- **Git & repo baseline**: Initialized local Git repo (`main`), MIT [LICENSE](LICENSE), [SECURITY.md](SECURITY.md), lean [README.md](README.md), `mise.toml` + locked `mise.lock` (4 platforms), `lefthook.yml`, `.betterleaks.toml`, `.golangci.yml` (v2 with `modernize`), `dprint.jsonc`, `.gitignore`, `.gitattributes`, `.ignore`.
- **Go 1.27 toolchain**: `go.mod` (`go 1.27`, `github.com/fmind/go-claims` + `tool` directive, `ignore` for non-Go dirs), `doc.go`, `contract.go` (canonical 10-code `ErrorCode` taxonomy, semantic exit codes, HTTP status mapping, and reserved root commands), and runnable `example_test.go`.
- **Phase 2 runtime dependencies (5 direct)**: `github.com/google/jsonschema-go`, `github.com/urfave/cli/v3`, `github.com/modelcontextprotocol/go-sdk`, `go.yaml.in/yaml/v4`, and `github.com/golang-jwt/jwt/v5` (plus `github.com/fmind/go-claims` for test/tool).
- **Living specs & coverage harness**:
  - [claims/CONTEXT.md](claims/CONTEXT.md) + 15 black-box acceptance specs across `claim_{core,cli,mcp,http,skills_prompts}_test.go` (2 implemented baseline claims + 13 `claims.Todo` Phase 2 specs) generated under [claims/](claims/README.md).
  - Single-pass `mise run test` (`gotestsum` + `go tool go-claims check -test-json -race ./... -- -shuffle=on`).
  - `cmd/covcheck` enforcing `>= 80%` total and `>= 70%` per-package coverage (`mise run coverage`).
- **Security & CI**:
  - SHA-pinned GitHub Actions (`.github/workflows/{ci,cd,security}.yml`, `.github/arbitre.yaml`, `.github/dependabot.yml`) plus isolated `tools/{govulncheck,capslock}.mod` for `mise run secure`.
  - Downstream `.goreleaser.yaml` template (`CGO_ENABLED=0`, `-trimpath`, `checksums.txt`, `actions/attest`, SBOM, `fmind/homebrew-tap` Casks, `fmind/scoop-bucket`, `nfpms` with completions, optional `ko`) lands with Slice 6.

---

## Phase 2: Core Library & Pluggable Surfaces (Completed)

Implement in strict, acyclic vertical slices:

```text
github.com/fmind/uai/
├── app.go, op.go, error.go, page.go, schema.go  # Core contract + tri-schema compiler + OpMiddleware (zero transport deps)
├── logx/                 # log/slog setup + recursive Group/URL/secret redactor
├── secrets/              # Env, os.Root/O_NOFOLLOW 0600 XDG files, SecretProvider hook, opt-in --secret-stdin
├── httpclient/           # Hardened net/http client (Proxy: nil, TLS 1.2+, SSRF DialContext, NewForOrigin, streaming Download)
├── httpsec/              # Exported HTTP security middlewares (Host/Origin/CORS, traceparent, graceful serve, headers)
├── skill/                # Embedded skills/<slug>/ parser, YAML limits, SHA-256 index/archive, os.Root 0644 exporter
├── prompt/               # Embedded prompts/*.md parser, JSON Schema validator, map[string]string text/template renderer
├── manifest/             # Deterministic Agent Plugins 1.1.0 (plugin.json, mcp.json) and server.json generator + validator
├── runner/               # Unified urfave/cli/v3 entrypoint + pluggable Surface registry + shared output/serve helpers
├── surfaces/             # Out-of-the-box composition (surfaces.Main / surfaces.Default) + CLI JWKS/origin flags
├── cmd/{uai,covcheck}/   # Project scaffolder (uai init [--from-openapi]) and coverage gate helper
├── examples/             # Runnable HTTP quickstart and closed-world local non-HTTP adapter examples
└── transport/
    ├── cli/              # Agent-first CLI (JSON/JSONL, --fields, --input, schema, dry-run, semantic exits)
    ├── mcp/              # modelcontextprotocol/go-sdk (2026-07-28, SEP-2127/2549/2640, JWKS, <tool>_dry_run)
    ├── httpapi/          # Stdlib ServeMux + google/jsonschema-go (OpenAPI 3.1.0, Markdown GET /, RFC 9457, .well-known)
    ├── proxy/            # Hardened api-native reverse proxy (pre-mux path checks, per-origin prefixes, query/header scrubbing)
    └── utcp/             # Deterministic UTCP JSON manual export (CLI + /.well-known/utcp, zero extra deps)
```

### Vertical Slices

1. **Core Contract (`uai`, `logx`, `secrets`, `httpclient`)**:
   - Generic `Handle[In, Out]` + optional `DryRunHandler[In]`, `App.Validate()` fail-closed checks, `google/jsonschema-go` tri-schema compiler + UAI constraint customizer (`$schema`, `format`, non-null slices), 10-code `*uai.Error` (`field_errors[]` without raw values), `Page[T]` + `MaxResponseBytes` (`64 KiB`), schema-safe `fields` projection, `ResponseMeta`, safe `os.Root` downloads, Unicode Tag/bidi hygiene, recursive `logx` redactor, TOCTOU-safe `secrets`, and SSRF-pinned `httpclient`.
2. **Skills, Prompts & Manifests (`skill`, `prompt`, `manifest`)**:
   - Parse and validate `skills/<slug>/` (`//go:embed skills`, YAML limits, `fs.ValidPath`, byte caps, deterministic `.tar.gz` archive for Discovery v0.2.0, `0644` `O_CREATE|O_EXCL` `os.Root` export) and `prompts/*.md` (`//go:embed prompts`, JSON Schema string validation, `max_length`, `map[string]string` `text/template` dry-render).
   - Generate `plugin.json`, `mcp.json`, and `server.json` deterministically from `uai.App` with zero-drift golden tests.
3. **Runner & CLI Surface (`runner`, `transport/cli`)**:
   - `urfave/cli/v3` entrypoint with root domain verbs + reserved protocol groups (`mcp`, `api`, `skill`, `prompt`, `schema`, `completion`).
   - Deterministic compact JSON / `--jsonl` (`--max-pages`) / `--pretty` / `--format text`, `--fields`, `--limit`, `--max-bytes`, `--input` (raw JSON / `-` merged on AST), `--dry-run`, `--yes`, `--no-input`, `--timeout`, semantic exits (`0`–`8`, `124`, `130`, `143`), `SIGPIPE` -> `0`, `NO_COLOR`/TTY anti-spoofing, safe XDG config (no implicit CWD load), shell completions, and `--help` + `schema` snapshots.
4. **MCP Surface (`transport/mcp`)**:
   - `mcp stdio` (protocol-only `stdout`) and `mcp http` supporting `--mode stateless-json` (default, MCP `2026-07-28`), `--mode streamable-sse` (cleared SSE write deadline), and opt-in `--mode stateful` (`2025-11-25` principal-bound sessions & `EventStore`).
   - Strict `Host`/`Origin`/`Sec-Fetch-Site` guards (including `GET`), baseline security headers, OAuth 2.1 RS (`auth.RequireBearerToken`, pinned `alg`/`iss`/RFC 9207/`aud`/RFC 8707/scopes, `oauthex` RFC 9728), `ToolAnnotations`, validated `outputSchema`/`structuredContent`, structured `isError: true` vs `-32602`, `skill://` Resources, MCP Prompts, and `/mcp/server-card` + `/.well-known/mcp/server-card.json`.
5. **Dual HTTP Surfaces (`transport/httpapi`, `transport/proxy`)**:
   - `api agent`: `ServeMux` + `google/jsonschema-go` OpenAPI 3.1.0, `/schemas/{op}.json`, RFC 9457, auth-aware `.well-known` (`api-catalog` with RFC 9727 `profile`, `agent-skills` v0.2.0, `oauth-protected-resource`, Server Card), `/llms.txt`, `HTTPMount` co-mounting, explicit `--public-url`, authenticated `Cache-Control: private, no-store`, opt-in `Idempotency-Key` & `RateLimit` middleware, baseline security headers, `http.Server` timeouts, `h2c`, `Unwrap()` middleware, W3C `traceparent`, graceful shutdown.
   - `api native` _(opt-in)_: Pre-mux `EscapedPath` checks, per-origin prefix isolation & credential bindings, allowlist request/response headers (`httputil.ReverseProxy.Rewrite`), `ErrUseLastResponse`, HTML/SVG `Content-Disposition: attachment` + `CSP: sandbox`, loopback DNS-rebinding guards, and non-loopback auth gate.
6. **Downstream Starter & Adapter Guide**:
   - Minimal repo blueprint (`skills/<slug>/`, `prompts/`, generated `plugin.json`/`mcp.json`/`server.json`, `.goreleaser.yaml`, `bf.yaml` snippet, `go-claims` harness) keeping downstream pure SDK packages independent of `runner`/`transport/*`.

---

## Phase 3: End-to-End Validation & First Pilot (`fmind/data-gouv-fr-uai`) (Completed)

- Verify `fmind/uai` with `mise run all` (build, lint, format, `-race -shuffle=on`, coverage gates, `go-claims check` zero drift, `govulncheck`, `capslock`, `betterleaks`, `lychee`).
- Build **`github.com/fmind/data-gouv-fr-uai`** outside `fmind/uai`, migrating the `data.gouv.fr` Catalog + Tabular client from `~/med-hur` (including binary dataset resource downloads with JSON receipts).
- Verify all six surfaces end-to-end on `data-gouv-fr-uai`:
  1. Pure Go SDK import (`go get` + zero compiled transport bloat).
  2. CLI install (`mise` `github:` + GoReleaser snapshot for `homebrew-tap` Cask & `scoop-bucket`), JSON/JSONL, `--fields`, `MaxResponseBytes`, `schema`, semantic exit codes, XDG paths.
  3. Brain Framework integration: one declarative `bf.yaml` loop calling `data-gouv-fr` directly.
  4. MCP (`stdio`, `stateless-json`, `streamable-sse`, opt-in `stateful`) verified against real MCP client negotiation across both `2026-07-28` and `2025-11-25` (including streaming SSE progress past `WriteTimeout`) prior to tagging `v0.1.0`.
  5. HTTP `api-agent` (`/openapi.json` `3.1.0`, `/schemas/*`, `/llms.txt`, `/.well-known/*`, RFC 9457, `ko` dry-run) and `api-native` security gates (`/catalog/*` + `/tabular/*`).
  6. `skills/data-gouv-fr/`, `prompts/`, generated `plugin.json` + `mcp.json` + `server.json` (`npx skills add`, `<tool> skill check`, `<tool> prompt check`).
