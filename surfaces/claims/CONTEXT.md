# Claims Context

Universal Agent Interface (UAI) wraps external APIs and local tools once in typed Go and projects them across a pure Go SDK, agent-first CLI, stateless MCP server, curated HTTP API, Skills, Prompts, and Agent Plugins.

Per-claim executable reports live in [README.md](README.md).

## Boundaries

1. **Pure core module (`github.com/fmind/uai`)**: Owns typed operation metadata, single-engine JSON Schema 2020-12 compilation (`google/jsonschema-go`), canonical 10-code errors, explicitly tagged byte-bounded `Page[T]`, schema-safe field masks, fail-closed `App.Validate()`, `logx`, `secrets`, SSRF-pinned `httpclient`, outbound OAuth2 and local `0600` sessions (`auth`), `skill`, `prompt`, and `manifest` with only 2 direct runtime dependencies (`google/jsonschema-go` and `go.yaml.in/yaml/v4`).
2. **Surfaces module (`github.com/fmind/uai/surfaces`)**: Owns protocol and CLI adapters (`surfaces/cli`, `surfaces/mcp`, `surfaces/httpapi`, `surfaces/httpsec`, `surfaces/uaitest`, and `surfaces/examples`) plus pluggable extension points (`cli.Surface`, `httpapi.HTTPMount`, `WithExtraSurfaces`, `WithAuthSurface`, and `MainLocal`).
3. **Scaffolder & conformance CLI (`github.com/fmind/uai/cmd/uai`)**: Generates minimal, pure-SDK, local, portal, or OpenAPI-backed UAI adapters and verifies third-party UAI binaries, repositories, or HTTP endpoints in black-box mode.

## Assumptions & Non-Goals

- **Deterministic specifications**: All claims run offline with `TZ=UTC`, `-race`, and `-shuffle=on`, using synthetic fixtures and `httptest`/in-memory transports so diffs stay byte-identical.
- **No built-in LLM runtime, browser engine, or SaaS control plane**: UAI wraps APIs and tools into deterministic surfaces rather than hosting agent loops, headless browsers, or databases.
- **Adapter, not rewrite**: Skip ecosystems that already maintain complete native agent surfaces (such as Resend, Stripe, or GitHub).

## Durable Decisions

- **Executable claims as sole behavioral spec**: All core, CLI, MCP, HTTP, skill, prompt, and manifest invariants live in `surfaces/claim_*_test.go` and regenerate deterministically into `claims/`.
- **Fail closed across every boundary**: Explicit operation annotations, `additionalProperties: false`, outbound required-secret checks, inbound-only OpenAPI `bearerAuth`, `LocalOnly` refusal of network HTTP surfaces, unconditional loopback `Host`/`Origin`/`Sec-Fetch-Site` validation, and `os.Root` + `O_NOFOLLOW` + `0600` credential and session storage.
- **Latest stateless MCP & stdlib HTTP**: Target MCP `2026-07-28` (`stateless-json`) and `2025-11-25` (`streamable-sse`), dropping deprecated `2024-11-05` HTTP+SSE and serving curated OpenAPI 3.1.0 directly on stdlib `net/http.ServeMux`.
