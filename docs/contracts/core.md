# Core Contract (`uai`)

The core `uai` package defines the single source of truth shared across every surface (SDK, CLI, MCP, HTTP `api-agent`, HTTP `api-native`, Skills, and Prompts).

Core stays **transport-agnostic, strictly typed, fail-closed, and dependency-light** so callers get verifiable schema guarantees without framework bloat.

## 1. Schema Integrity & Structured Trust (First-Class Pillar)

Trust in an agentic tool starts with **machine-verifiable structure**. Every operation compiles once into a **tri-schema contract** using **JSON Schema 2020-12** (`$schema: "https://json-schema.org/draft/2020-12/schema"`):

1. **`inputSchema`**: Compiled from the typed Go `In` struct with `additionalProperties: false` so unknown or mistyped agent parameters fail closed before any network call.
2. **`outputSchema`**: Compiled from the typed Go `Out` struct and projected across CLI (`schema`), MCP (`Tool.OutputSchema` + `structuredContent`), and HTTP (`/openapi.json` + `/schemas/{op}.json`).
3. **`errorSchema`**: One canonical error envelope shared across every surface, including structured `field_errors[]` with `{pointer, message}` JSON Pointers that never reflect raw input values.

### Single Schema Engine (`google/jsonschema-go`) & Compiler Rules

- Use **`github.com/google/jsonschema-go`** (zero third-party runtime dependencies) as the **single JSON Schema 2020-12 compiler and validator** shared across CLI, MCP, and HTTP OpenAPI 3.1.0, for zero dual-engine drift.
- **Account for `google/jsonschema-go` inference semantics**:
  - `jsonschema:"..."` struct tags set **`Description` only** (`jsonschema.For[T]` rejects `WORD=...` prefixes).
  - Rich constraints (`Title`, `Enum`, `Pattern`, `Format`, `Minimum`/`Maximum`, `MinLength`/`MaxLength`, `Default`, `Examples`, `Deprecated`) are applied via UAI's dedicated schema customizer hook (or `uai:"..."` tag post-processor) operating on `*jsonschema.Schema`.
  - UAI's compiler explicitly stamps `$schema: "https://json-schema.org/draft/2020-12/schema"`, normalizes initialized slice fields to non-null `array` where required, and layers explicit `format` validators (`date-time`, `uri`, `uuid`) because `jsonschema-go`'s default validator treats `format` as annotation-only.
- Use `encoding/json/v2` tags (`omitzero` for optional fields, `omitempty` for empty collections), using pointer or optional wrappers whenever `0` or `false` is semantically distinct from omitted (such as `PATCH` payloads or explicit limits).
- Keep wire serialization deterministic (`json.Deterministic(true)`) and snapshot every compiled JSON Schema in CI so breaking contract drift fails immediately.

### Deterministic Cross-Surface Input Binding

To keep CLI, MCP, and HTTP 100% consistent without a second framework:

- **HTTP (OpenAPI 3.1.0)**: Auto-partition `{param}` placeholders declared in `HTTPPath` into `in: path` parameters. Bind `GET`/`HEAD` remaining fields as schema-coerced `in: query` parameters. Bind write-method (`POST`/`PUT`/`PATCH`/`DELETE`) remaining fields into a body-only `requestBody` schema (hoisting shared `$defs` into `components.schemas`).
- **CLI**: Auto-synthesize flags (`snake_case` -> `--kebab-case`) from `inputSchema`, merge `--input` JSON and explicit CLI flags on a raw JSON AST **before** `additionalProperties: false` validation, and cap `--input` at `1 MiB` and JSON nesting depth at `64`.
- **No secrets in `In` structs**: `Op` input structs MUST NOT contain credential fields (preventing secrets from entering `--input` `argv`, query strings, or logs).

## 2. Service & Operation Registry

A UAI adapter registers its identity, declared upstream origin(s) with per-origin credential bindings, embedded `skills/` and `prompts/` filesystems, and typed operations on one `uai.App`:

```go
type Handler[In, Out any] func(ctx context.Context, in In) (Out, error)
type DryRunHandler[In any] func(ctx context.Context, in In) (DryRunResult, error)
```

Every registered `Op` declares:

| Field                     | Contract                                                                                                                                  |
| :------------------------ | :---------------------------------------------------------------------------------------------------------------------------------------- |
| `ID`                      | Stable machine identifier in `resource.verb` lowercase form (for example `datasets.search`, `tabular.query`)                              |
| `Summary`                 | Single imperative line (`<= 120` chars) projected to CLI help, MCP `tools/list`, OpenAPI `summary`, and `llms.txt`                        |
| `Description`             | Optional concise behavioral note (deep docs live in `skills/<slug>/references/`)                                                          |
| `CLIPath`                 | Subcommand path at root (for example `[]string{"datasets", "search"}`)                                                                    |
| `HTTPMethod` / `HTTPPath` | REST verb (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, using `POST` + `ReadOnly: true` for complex query bodies) and `/v1/...` path template |
| `Annotations`             | **Mandatory explicit** safety hints (`ReadOnly`, `Destructive`, `Idempotent`, `OpenWorld`), with zero fail-open default                   |
| `Auth`                    | Auth mode (`None`, `Optional`, `Required`), secret names, and required scopes                                                             |
| `Timeout`                 | Bounded execution deadline (default `30s`)                                                                                                |
| `DryRun`                  | Optional separate `DryRunHandler[In]` returning typed `DryRunResult` (distinct from `Out` so `outputSchema` is never violated)            |
| `SupportsFields`          | Enables projection of `Page[T].Items` (or root object on non-paged ops)                                                                   |
| `Examples`                | Typed input/output examples compiled into CLI `schema`, OpenAPI, and tests                                                                |

### Fail-Closed Registration (`App.Validate()`)

`App.Validate()` runs at startup and in unit tests, refusing to boot if:

- Any operation omits explicit `Annotations`, marks `ReadOnly && Destructive`, or registers a non-explicit `POST`/`PUT`/`PATCH`/`DELETE` without explicit mutation/read-only intent.
- Any `CLIPath` root token shadows a reserved command (`api`, `completion`, `help`, `manifest`, `mcp`, `prompt`, `schema`, `skill`, `utcp`, `version`).
- Any `Op` schema fails compilation, contains credential-named fields, or declares an input property named `fields` when `SupportsFields` is true.

### Optional Response Metadata Channel (`ResponseMeta`)

Handlers may attach optional out-of-band response metadata (`ETag`, `CacheMaxAge`, `UpstreamRateLimit`, `Warnings`) via context/result wrapper so `httpapi` emits accurate HTTP cache/rate headers without polluting pure domain SDK `Out` structs.

## 3. Canonical Error Taxonomy & Cross-Surface Mapping

Every handler returns `*uai.Error` (with wrapped stdlib errors normalized to `timeout` or `runtime_error`). Every surface maps each code deterministically:

| `error_code`     | Meaning                                        | Retryable | CLI Exit | MCP Projection                                       | HTTP Status (RFC 9457) |
| :--------------- | :--------------------------------------------- | :-------- | :------- | :--------------------------------------------------- | :--------------------- |
| `usage_error`    | Bad flags, syntax, or input schema violation   | No        | `2`      | `-32602` (schema/unknown) or `isError: true`         | `400` / `422`          |
| `auth_required`  | Missing or expired credentials                 | No        | `3`      | `isError: true` (`401` + `WWW-Authenticate` on HTTP) | `401`                  |
| `forbidden`      | Valid identity, insufficient permissions/scope | No        | `4`      | `isError: true` (`403` on HTTP)                      | `403`                  |
| `not_found`      | Requested resource does not exist              | No        | `5`      | `isError: true`                                      | `404`                  |
| `conflict`       | State mismatch or idempotency collision        | No        | `6`      | `isError: true`                                      | `409`                  |
| `rate_limited`   | Upstream or local quota exceeded               | Yes       | `7`      | `isError: true` (`retry_after_ms`)                   | `429` (`Retry-After`)  |
| `upstream_error` | Upstream `5xx` or malformed remote payload     | Yes       | `8`      | `isError: true`                                      | `502`                  |
| `timeout`        | Execution deadline exceeded                    | Yes       | `124`    | `isError: true`                                      | `504`                  |
| `io_error`       | Local filesystem or stream I/O failure         | No        | `1`      | `isError: true`                                      | `500`                  |
| `runtime_error`  | Unexpected internal failure                    | No        | `1`      | `isError: true`                                      | `500`                  |

### Error Payload, Redaction & Existence-Oracle Invariants

```json
{
  "error_code": "usage_error",
  "message": "Invalid input parameters",
  "retryable": false,
  "hint": "Run 'data-gouv-fr schema datasets.get' to inspect required fields",
  "field_errors": [
    { "pointer": "/dataset_id", "message": "must match pattern ^[a-zA-Z0-9_-]{4,128}$" }
  ]
}
```

- Redact **all** `uai.Error` fields (`message`, `hint`, `field_errors`) across **all** status codes. Never serialize internal `Cause`, raw upstream response bodies, or raw input `value` inside `field_errors[]`.
- Never mask upstream `403`, truncated pages, or parse errors as empty result lists. Fail closed.
- **Tenant-private existence hiding**: On shared/multi-tenant servers, normalize authorization failures on private object lookups to `not_found` (`404` / exit `5`) when object existence is sensitive, and keep `auth_required`/`forbidden` hints free of account or key existence leaks.

## 4. Context-Window Discipline (Pagination, Byte Budget, Field Masks & Downloads)

1. **Top-level object envelopes (never bare arrays)**: List and search operations return `uai.Page[T]` (`items`, `limit`, `truncated`, optional `total`, optional `next_cursor`, optional `warnings`).
2. **Item-count AND serialized byte-budget guard (`MaxResponseBytes`)**: Bounding item count alone does not bound context tokens (10 wide records can still exceed 500 KiB). Core enforces both a default/max `limit` and a configurable `MaxResponseBytes` ceiling (default `64 KiB` on agent surfaces), truncating cleanly at item boundaries with `truncated: true` and an actionable `warnings[]` hint (`pass --fields or lower --limit`).
3. **Schema-safe field projection (`fields`)**:
   - `SupportsFields` projects `Page[T].Items` elements (never stripping `Page[T]` envelope keys) or root object properties on non-paged ops, validated against compiled `outputSchema` property names with bounded count/depth.
   - Projectable item schemas keep only always-projected key fields (for example `id`) in JSON Schema `required` so projected `structuredContent` always remains valid against `outputSchema`.
4. **Safe blob/file downloads**: Operations fetching binary resources (for example `data.gouv.fr` CSV, Parquet, or GeoJSON files) write via `os.Root` to an explicit `--output <path>` and emit a compact JSON receipt (`{path, bytes, sha256, content_type}`) on `stdout`, never raw binary bytes on `stdout`.
5. **Untrusted-text Unicode hygiene**: Strip or flag invisible Unicode Tag characters (`U+E0000`–`U+E007F`) and bidi overrides (`U+202A`–`U+202E`, `U+2066`–`U+2069`) across skills, prompts, and untrusted upstream display fields across all surfaces (not solely interactive TTYs).

## 5. Observability (`logx`), Secrets (`secrets`), HTTP Client (`httpclient`) & `os.Root`

- **`log/slog` strictly on `stderr` (`logx`)**: Never log to `stdout`. Default to `slog.LevelWarn` on CLI commands and JSON `slog.LevelInfo` on server modes. `logx`'s handler recursively walks `slog.Group`, strips query strings and userinfo from `*url.Error` and URL values, and scrubs both sensitive attribute keys and exact secret values registered via `uai/secrets`.
- **Opt-in tracing**: Propagate W3C Trace Context (`traceparent`) via stdlib and expose an external `func(http.Handler) http.Handler` middleware hook so OpenTelemetry stays out of `fmind/uai/go.mod`.
- **Secret resolution (`uai/secrets`)**:
  - Precedence: environment variable -> protected `0600` XDG file -> pluggable `SecretProvider` hook (for OS keyrings or external secret managers, never hard-coded to a single vendor binary).
  - **No implicit `stdin` fallback**: Never read secrets implicitly from `stdin` (avoids colliding with `--input -` or hanging headless pipelines). Support `stdin` secrets strictly via an explicit opt-in flag (`--secret-stdin <NAME>`, rejecting concurrent `--input -` with exit `2`).
  - **TOCTOU-safe file loading**: Open secret files via `os.Root` with `O_NOFOLLOW`, verify `f.Stat()` on the open descriptor (`IsRegular()`, `Perm() & 0o077 == 0`, Unix `uid == os.Geteuid()`), and cap reads at `16 KiB`.
- **Hardened HTTP client (`uai/httpclient`)**:
  - Explicit dial, TLS (`MinVersion: tls.VersionTLS12`), response header, and idle timeouts plus outer context deadline. `Proxy: nil` by default so ambient `HTTP_PROXY` cannot bypass SSRF checks.
  - HTTPS port `443` default, userinfo rejection, host allowlist, connect-time `DialContext` IP validation (`netip.Addr.Unmap()`, empty `Zone()` check, blocking RFC 6890, loopback, link-local, RFC 1918, CGNAT `100.64.0.0/10`, NAT64 `64:ff9b::/96` & `64:ff9b:1::/48`, and cloud metadata `169.254.169.254` / `fd00:ec2::254`, with loopback permitted only in explicit local tests).
  - Manual redirect policy: `<= 3` hops re-validated against both allowed origin AND allowed path prefix, zero HTTPS downgrade, and credential stripping on any origin change.
  - Bounded compressed AND decompressed response reads (failing closed on overflow rather than silently truncating). Safe retries strictly on idempotent requests with capped `Retry-After` sleep (`<= 5s` or remaining deadline, failing fast with `rate_limited` + `retry_after_ms` when upstream asks for longer waits).
- **Safe YAML & local I/O**: All `go.yaml.in/yaml/v4` parsing enforces `loaderlimits`, `aliasdata.WithDisable(true)`, duplicate-key, multi-document, and total-node-count checks. All local exports, downloads, and caches use `os.Root` with `0700`/`0600` permissions (never caching authenticated responses on disk unless keyed by principal/credential digest).

## 6. Go Module Strategy & Acyclic Transport Composition

Go has no Python-style extras syntax (`pkg[cli,api]`). Go compiles **only imported packages** while tracking module requirements per `go.mod`:

- **Single lean `go.mod` in `github.com/fmind/uai`**: Dropping `huma/v2` (whose `go.mod` lists 17 direct dependencies including 9 router/framework adapters) keeps `fmind/uai` at **5 direct runtime dependencies** (`google/jsonschema-go`, `urfave/cli/v3`, `modelcontextprotocol/go-sdk`, `go.yaml.in/yaml/v4`, `golang-jwt/jwt/v5`) with clean single-tag releases.
- **Strict acyclic layering**:
  - Core (`uai`, `logx`, `secrets`, `httpclient`, `httpsec`, `skill`, `prompt`, `manifest`) imports **zero** transport SDKs or `urfave/cli/v3`. `httpsec` owns the unified `AuthVerifier`, JWT/JWKS verification, RFC 9728 metadata, and shared `ServerConfig`. `manifest` owns Agent Plugins 1.1.0, `server.json`, and UTCP manual generation.
  - Protocol packages (`mcp`, `httpapi`) expose pure protocol constructors with **zero** CLI dependency. `httpapi` owns both `api-agent` and `api-native` (`NewProxyHandler`), accepting generic `HTTPMount` descriptors so `/mcp` + Server Card co-mount without cross-transport imports.
  - `cli/` owns the `urfave/cli/v3` root binary, the pluggable `cli.Surface` interface, and the built-in agent-first CLI surface, while `surfaces/` composes all built-in surfaces out of the box via `surfaces.Main(app)` and `surfaces.Default(opts...)` with functional options and opt-in `Features`.
- **Downstream SDK isolation**: In `fmind/<service>-uai`, keep the pure domain Go SDK package independent of `cli`, `surfaces`, `mcp`, and `httpapi` (wiring the binary in `internal/app/` + `cmd/<slug>/`). Evaluate splitting `mcp` into a companion submodule prior to `uai v1.0.0` if `modelcontextprotocol/go-sdk` continues frequent major churn, and keep heavy optional extensions (such as OTLP exporters or gRPC) in companion submodules.

## References

- [JSON Schema 2020-12](https://json-schema.org/specification)
- [Google `jsonschema-go`](https://github.com/google/jsonschema-go)
- [Go `log/slog` Package](https://pkg.go.dev/log/slog)
- [Go `os.Root`](https://pkg.go.dev/os#Root)
- [RFC 9457 Problem Details for HTTP APIs](https://www.rfc-editor.org/info/rfc9457)
- [Google API Improvement Proposals](https://google.aip.dev/)
- [W3C Trace Context](https://www.w3.org/TR/trace-context/)
