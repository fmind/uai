# MCP Contract (`transport/mcp`)

UAI projects every `uai.App` into a standards-compliant **Model Context Protocol (MCP)** server using the official Go SDK (`github.com/modelcontextprotocol/go-sdk`), delegating wire negotiation to the SDK across the **latest MCP specification (`2026-07-28`)** alongside `2025-11-25`, `2025-06-18`, and `2025-03-26`.

`transport/mcp` exposes pure Go constructors (`mcp.NewServer`, `mcp.NewHTTPHandler`) with zero `urfave/cli/v3` coupling so it can run standalone or co-mount cleanly onto `api-agent`.

## 1. Protocol Versions & Transport Matrix

UAI supports local `stdio` and modern Streamable HTTP profiles via explicit mode selection:

| Command / Mode                                      | Wire Protocol                                                                                                                                                   | Spec Alignment                          | Use Case                                                                                      |
| :-------------------------------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------- | :-------------------------------------- | :-------------------------------------------------------------------------------------------- |
| `<tool> mcp stdio`                                  | Newline-delimited JSON-RPC 2.0 over `stdin`/`stdout`                                                                                                            | `2026-07-28` & `2025-11-25`             | Local IDE / desktop / CLI hosts (Claude, Cursor, Zed)                                         |
| `<tool> mcp http --mode stateless-json` _(default)_ | Streamable HTTP `POST /mcp` -> `application/json` JSON-RPC 2.0 (`Stateless: true`, `JSONResponse: true`, `PropagateRequestCancellation: true`)                  | **`2026-07-28`** (SEP-2567 sessionless) | Serverless, Cloud Run, load-balanced replicas, reverse proxies                                |
| `<tool> mcp http --mode streamable-sse`             | Streamable HTTP `POST /mcp` -> `text/event-stream` (`Stateless: true`, `JSONResponse: false`, per-request cleared write deadline via `http.ResponseController`) | **`2026-07-28`** & `2025-11-25`         | Request-scoped streaming progress notifications (`notifications/progress`)                    |
| `<tool> mcp http --mode stateful` _(opt-in compat)_ | Streamable HTTP `POST`/`GET`/`DELETE /mcp` with principal-bound `Mcp-Session-Id`, `SessionTimeout`, and principal-partitioned `EventStore` (`Last-Event-ID`)    | `2025-11-25`                            | Single-instance or backing-store deployments needing persistent sessions or stream resumption |

- **Legacy HTTP+SSE (`2024-11-05`) excluded**: Deprecated two-endpoint `/sse` + `/message` transport is **not** shipped in v1 (avoids `?sessionid=` URL/log leakage and stateful session hazards).

### Mode-Specific Rules

- **`stdio` isolation**: Reserve `stdout` exclusively for JSON-RPC frames; route all `log/slog` diagnostics to `stderr`. Per the MCP Authorization spec, `stdio` servers **must not** implement HTTP OAuth flows and instead use local env/`0600` XDG secrets.
- **`2026-07-28` stateless profile**: Honor `server/discover` (alongside legacy `initialize` negotiation for `<= 2025-11-25` clients), inspect mirrored routing headers (`MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`), set `Cache-Control: no-cache, no-transform` on `/mcp`, and reject non-`POST` with `405` + `Allow: POST` in stateless modes. Note that `2026-07-28` deprecates server-initiated Roots/Sampling/Logging in favor of Multi Round-Trip Requests (`InputRequiredResult`).
- **SSE write-deadline handling**: In `streamable-sse` and `stateful` modes, clear the shared `http.Server.WriteTimeout` per-request via `http.ResponseController.SetWriteDeadline(time.Time{})` so streams are bounded by request context / `SessionTimeout` instead of being abruptly severed at 30s.
- **Stateful session security (`--mode stateful`)**:
  - Mint `>= 128-bit` `crypto/rand` `Mcp-Session-Id` tokens strictly bound to authenticated principal `(iss, sub, client_id)` and verify ownership on every `POST`/`GET`/`DELETE /mcp`.
  - Partition `EventStore` entries by `(owner_principal, session_id, stream_id, event_id)`.
  - Enforce hard caps (`SessionTimeout`, `MaxSessions`, `MaxSessionsPerPrincipal`, `MaxEventsPerSession`, `MaxEventStoreBytes`, `MaxConcurrentSSEStreams`) and fail closed if configured for multi-replica deployment with an in-memory `EventStore`.
- **Safe local bind**: Default `--listen` to `127.0.0.1:8080`. Require explicit `--listen 0.0.0.0:<port>` plus an inbound auth verifier before exposing over a network.

## 2. Authorization (Remote HTTP — OAuth 2.1 Resource Server Only)

UAI's `transport/mcp` acts strictly as an **OAuth 2.1 Resource Server** (never an Authorization Server), integrating `modelcontextprotocol/go-sdk`'s `auth` and `oauthex` packages:

- **Bearer token verification (`auth.RequireBearerToken`)**:
  - Pin an explicit asymmetric JWT `alg` allowlist (`RS256`, `ES256`, `EdDSA`; reject `alg=none` and `HS*` confusion).
  - Verify exact configured `iss` (**RFC 9207** issuer identification — never fetch JWKS from untrusted JWT `iss`/`jku`/`x5u`), exact **RFC 8707** `aud` / Resource Indicator matching this server's configured `--public-url`, bounded `exp`/`nbf` leeway, and per-operation `Op.Auth.Scopes`.
  - Fetch JWKS strictly via `uai/httpclient`'s SSRF-pinned HTTPS-only client with a bounded cache (`<= 300s`), failing closed with `401 Unauthorized` + `WWW-Authenticate: Bearer resource_metadata="..."` (using configured `--public-url`, never `r.Host` or `X-Forwarded-Host`) and `403 Forbidden` on insufficient scope.
- **Protected Resource Metadata (`oauthex`, RFC 9728)**: Serve `/.well-known/oauth-protected-resource` advertising the configured `--public-url` resource identifier, authorization server(s), and supported scopes.
- **CIMD / DCR boundary**: Client ID Metadata Documents (`auth.AuthorizationCodeHandlerConfig`) and deprecated RFC 7591 DCR belong to **OAuth clients and external Authorization Servers**, not UAI's Resource Server — UAI never fetches arbitrary caller-supplied `client_id` URLs.

## 3. Security `MUST` Rules

1. **DNS rebinding, `Host` & cross-origin defense**: Keep `DisableLocalhostProtection: false`, enforce an explicit `Host` allowlist (`127.0.0.1`/`localhost` by default; explicit `--allowed-hosts` otherwise), wrap handlers with `http.NewCrossOriginProtection()`, AND reject cross-site `Sec-Fetch-Site` and mismatched/`null` `Origin` on **all** methods including `GET /mcp` SSE streams.
2. **Baseline HTTP security headers**: Apply `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; base-uri 'none'`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, and `Cache-Control: private, no-store` on authenticated `/mcp` responses.
3. **No token passthrough & confused deputy defense**: Never accept unverified bearer tokens or blindly forward inbound MCP client tokens to upstream APIs; enforce explicit per-client consent and narrowly scoped upstream credentials.
4. **Strict request, compression & rate bounds**: Enforce `MaxRequestBodyBytes` (default `1 MiB`), reject compressed inbound requests (`415`) or cap decompressed bytes at `MaxRequestBodyBytes`, validate strict JSON Schema 2020-12 (`additionalProperties: false`), and apply opt-in per-principal/per-IP rate limits (ignoring `X-Forwarded-For` unless `--trusted-proxies` CIDRs are configured).
5. **Unknown primitive rejection**: Reject unknown `tools/call` or `prompts/get` names and invalid prompt arguments with JSON-RPC `-32602` (`InvalidParams`).
6. **Read-only remote default (list AND call)**: Enforce `--allow-mutations` and per-op `Scopes` inside **both** `tools/list` and `tools/call` dispatch on all HTTP modes so mutating tools cannot be invoked by direct name when disabled.
7. **Indirect prompt injection hygiene**: Treat remote upstream payloads and external skills as untrusted data; enforce `MaxResponseBytes`, strip invisible Unicode Tag/bidi control characters, avoid generic shell/SQL passthrough tools, and redact all errors and logs.

## 4. Schemas, Structured Outputs & Tool Projection

- **Naming**: Consistent `<service>_<resource>_<verb>` identifiers (for example `datagouv_datasets_search`, `datagouv_tabular_query`).
- **Lean descriptions**: One concise imperative sentence per tool; offload domain rules and examples to embedded skill resources so `tools/list` stays token-efficient.
- **Mandatory `ToolAnnotations`**: Project explicit `ReadOnlyHint`, `DestructiveHint`, `IdempotentHint`, and `OpenWorldHint` directly from `uai.Op.Annotations`.
- **Full `inputSchema` + `outputSchema` + `structuredContent`**:
  - Reuse the exact `google/jsonschema-go` schemas compiled in `uai` core (zero drift from CLI or HTTP).
  - Projectable `fields` operations guarantee projected `structuredContent` remains schema-valid against `outputSchema` (see [core.md](core.md)).
  - Return both validated `structuredContent` and a compact JSON text fallback.
- **Context controls**: Expose `limit`, `cursor`, and `fields` directly in tool input schemas and enforce `MaxResponseBytes`.
- **Clean error split**:
  - Protocol/input-schema errors (unknown tool, malformed JSON-RPC, input schema mismatch) -> JSON-RPC error (`-32602`).
  - Recoverable domain errors AND runtime output byte-budget overflow -> `CallToolResult{IsError: true}` carrying the canonical redacted `{error_code, message, retryable, hint, retry_after_ms, field_errors}` JSON envelope.
- **Dedicated dry-run preview tools (`<tool>_dry_run`)**: Every operation with a `DryRun` handler also registers a read-only `<tool>_dry_run` tool (`ReadOnlyHint: true`, `OutputSchema: DryRunSchema`), exposed even when `--allow-mutations=false` so read-only MCP agents can safely preview mutations with strict `outputSchema` compatibility.

## 5. Skills, Prompts, Discovery & Registry

- **Concise `ServerOptions.Instructions`**: Point clients to `skill://<slug>/SKILL.md` in 2–3 sentences instead of stuffing manuals into startup context.
- **Skills (SEP-2640 + `skill://` resources)**: Advertise `capabilities.extensions["io.modelcontextprotocol/skills"]`, serve `skills/list` and `skills/get` custom RPCs via `AddReceivingCustomMethod`, and expose embedded `skills/<slug>/SKILL.md` and supporting files as read-only MCP Resources with `Resource.Size` and real MIME types (see [skills.md](skills.md)).
- **Prompts**: Register every `prompts/*.md` template as a native MCP Prompt (`prompts/list`, `prompts/get`; see [prompts.md](prompts.md)).
- **Auth-safe caching (SEP-2549)**: Wire `SetCacheable` on static catalog/skill responses using `cacheScope: "private"` whenever inbound auth is active and `"public"` only for unauthenticated responses.
- **Pre-auth Server Card & AI Catalog (SEP-2127 Final)**: Serve static metadata (using configured `--public-url`, reverse-DNS `name`, `remotes[].supportedProtocolVersions`, omitting `authentication` when unconfigured) at `/mcp/server-card`, `/.well-known/mcp/server-card.json`, and `/.well-known/ai-catalog.json`.
- **Generated Registry & Plugin Manifests**: Generate `server.json` (MCP Registry `2025-12-11` with `packages` and secret `environmentVariables`) and `plugin.json`/`mcp.json` (Agent Plugins `1.1.0` with matching `$schema`) deterministically from `uai.App` via `uai/manifest` and verify zero drift in CI.

## 6. Protocol Conformance Tests

Every UAI MCP adapter must verify offline (in-memory transport + `httptest`):

- SDK protocol negotiation across `2026-07-28` (`server/discover`, `Mcp-Method`/`Mcp-Name` headers, sessionless POST) and `2025-11-25` (`initialize` handshake).
- HTTP modes: `stateless-json` (`application/json`, `405` on `GET`), `streamable-sse` (`text/event-stream` beyond `WriteTimeout`), and opt-in `stateful` (principal-bound `Mcp-Session-Id`, cross-principal `403`/`404` rejection, `DELETE`, `EventStore` isolation).
- `tools/list` snapshot determinism (names, annotations, `inputSchema`, `outputSchema`, `additionalProperties: false`).
- `tools/call` happy path (including `--fields` projected `structuredContent` validated against `outputSchema`), invalid args (`-32602`), unknown tool (`-32602`), direct call to disabled mutating tool refused, domain error (`isError: true`), indirect prompt-injection Unicode hygiene, and cancellation (`PropagateRequestCancellation`).
- `resources/list` + `resources/read` (`skill://<slug>/SKILL.md` + `references/`) and `prompts/list` + `prompts/get`.
- Security gates: invalid `Host` (`403`), cross-origin `Origin`/`Sec-Fetch-Site` rejection on both `POST` and `GET`, oversized/compressed payload (`413`/`415`), unauthenticated `401` + `alg=none`/`aud`/`iss` rejection when OAuth is enabled.

## References

- [MCP Specification (Latest)](https://modelcontextprotocol.io/specification/latest)
- [MCP Transports Specification](https://modelcontextprotocol.io/specification/latest/basic/transports)
- [MCP Authorization Specification](https://modelcontextprotocol.io/specification/latest/basic/authorization)
- [MCP Security Best Practices](https://modelcontextprotocol.io/specification/latest/basic/security_best_practices)
- [MCP Tools Specification](https://modelcontextprotocol.io/specification/latest/server/tools)
- [MCP Resources Specification](https://modelcontextprotocol.io/specification/latest/server/resources)
- [MCP Prompts Specification](https://modelcontextprotocol.io/specification/latest/server/prompts)
- [Official MCP Go SDK (`modelcontextprotocol/go-sdk`)](https://github.com/modelcontextprotocol/go-sdk)
- [RFC 9728 OAuth 2.0 Protected Resource Metadata](https://www.rfc-editor.org/info/rfc9728)
- [RFC 9207 OAuth 2.0 Authorization Server Issuer Identification](https://www.rfc-editor.org/info/rfc9207)
- [RFC 8707 Resource Indicators for OAuth 2.0](https://www.rfc-editor.org/info/rfc8707)
