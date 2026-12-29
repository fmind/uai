# Claims Context

Context for `go-claims` living specifications (preserved across `generate` pruning).

Per-claim executable reports live in [claims/README.md](README.md).

## Boundaries

1. **Core contract (`github.com/fmind/uai`)**: Owns typed operation metadata, single-engine JSON Schema 2020-12 compilation (`google/jsonschema-go`), canonical 10-code errors, byte-bounded `Page[T]`, schema-safe field masks, and fail-closed `App.Validate()`.
2. **Primitives (`logx`, `secrets`, `httpclient`, `httpsec`, `skill`, `prompt`, `manifest`)**: Enforce secret redaction, `O_NOFOLLOW` + `0600` FD credential loading, SSRF-pinned egress, unified OAuth 2.1 JWT/JWKS authentication and `ServerConfig`, `//go:embed` hygiene (never `all:`), `os.Root` confinement, YAML v4 limits, and deterministic manifest and UTCP generation.
3. **Acyclic surfaces (`cli`, `mcp`, `httpapi`, `surfaces`)**: Keep protocol constructors free of `urfave/cli/v3`, composing transports cleanly via `cli.Surface`, `surfaces.Default()`, opt-in `surfaces.Features`, and `httpapi.HTTPMount`.

## Assumptions & Non-Goals

- **Deterministic specifications**: All claims run offline with `TZ=UTC`, `-race`, and `-shuffle=on`, using synthetic fixtures and `httptest`/in-memory transports so diffs stay byte-identical.
- **No built-in LLM runtime or SaaS control plane**: UAI wraps APIs and tools into deterministic surfaces rather than hosting agent loops or databases.
- **Adapter, not rewrite**: Skip ecosystems that already maintain complete native agent surfaces (such as Resend, Stripe, or GitHub).

## Durable Decisions

- **Executable claims lifecycle**: All core, CLI, MCP, HTTP, skill, prompt, and manifest invariants are enforced by `go-claims` tests verified in CI alongside coverage floors.
- **Fail closed across every boundary**: Explicit operation `Annotations`, `additionalProperties: false`, unconditional loopback `Host`/`Origin`/`Sec-Fetch-Site` validation (including `GET`), explicit `--public-url`, authenticated `Cache-Control: private, no-store`, no implicit `stdin` secret fallback, and no implicit CWD config auto-loading.
- **Latest MCP & single schema engine**: Target MCP `2026-07-28` (`server/discover`, `stateless-json`, `streamable-sse`) alongside `2025-11-25` (opt-in principal-bound `stateful`), dropping deprecated `2024-11-05` HTTP+SSE and dropping `huma/v2` in favor of stdlib `net/http.ServeMux` + `google/jsonschema-go` OpenAPI `3.1.0`.
