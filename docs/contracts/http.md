# HTTP Contract (`httpapi`)

UAI exposes two strictly separated HTTP surfaces inside `httpapi` with pure `net/http` constructors (zero `urfave/cli/v3` coupling) sharing `httpsec.ServerConfig` and `httpsec.AuthVerifier`:

1. **`api-agent` (`httpapi.NewHandler`)**: Curated, typed, discovery-ready REST API built directly on Go stdlib **`net/http.ServeMux` + `google/jsonschema-go` + `encoding/json/v2`**, accepting generic `HTTPMount{Pattern, Handler, WellKnown}` descriptors so `/mcp` and its Server Card co-mount cleanly without cross-transport imports.
2. **`api-native` (`httpapi.NewProxyHandler`)**: Opt-in hardened pass-through reverse proxy to declared upstream origins for unwrapped endpoints.

> **Why stdlib `ServeMux` + `google/jsonschema-go` instead of `huma/v2`?** Live inspection of `huma/v2@v2.41.0` shows 17 direct dependencies in its `go.mod` (including 9 router/framework adapters like Gin, Fiber v2/v3, Echo v4/v5, Gorilla Mux, and FastHTTP) plus a separate schema reflection engine. Using `ServeMux` + `google/jsonschema-go` keeps `fmind/uai`'s `go.mod` lean and guarantees one JSON Schema 2020-12 engine across CLI, MCP, and HTTP.

## Part A — Curated `api-agent` (`<tool> api agent`)

### 1. Wire Semantics, Schemas & OpenAPI 3.1.0

- **Code-first OpenAPI 3.1.0**: Emit `/openapi.json` (`openapi: "3.1.0"`) directly from `uai.App` and `google/jsonschema-go` (native JSON Schema 2020-12, shared `$defs` hoisted into `components.schemas`, explicit `in: path` and `in: query` parameters partitioned from `In`, body-only `requestBody` schemas on write ops, typed examples).
- **OpenAPI 3.2 deferral**: Track OpenAPI 3.2 (`QUERY`, `$self`) for v1.1 once proxy/Cloud Run tooling support matures; use `POST` + `ReadOnly: true` for complex filter bodies in v1.
- **Standalone schema endpoints**: Expose `GET /schemas/{op}.json` (`inputSchema`, `outputSchema`, `dryRunSchema`) and `GET /schemas/error.json` (`application/schema+json`).
- **Strict request validation**:
  - Require `Content-Type: application/json` (`415 Unsupported Media Type` otherwise) on JSON write routes and reject compressed inbound bodies (`415`) or enforce post-decompression caps equal to `MaxRequestBodyBytes` (`1 MiB`).
  - Validate partitioned path, schema-coerced query, and JSON body inputs strictly against `inputSchema` (`additionalProperties: false`).
  - Keep `GET` and `HEAD` strictly side-effect-free with plural `/v1/...` paths and explicit units (`_ms`, `_bytes`, ISO-8601 UTC).
- **RFC 9457 Problem Details**: Emit `application/problem+json` on all errors with accurate HTTP statuses (`400`, `401`, `403`, `404`, `409`, `422`, `429`, `502`, `504`, `500`), carrying redacted `error_code`, `retryable`, `hint`, and `field_errors[]` (`{pointer, message}` only).
- **Caching, rate-limiting & idempotency**:
  - **Authenticated cache isolation**: Emit `Cache-Control: private, no-store` and `Vary: Authorization` on **all** authenticated or credential-injecting responses so shared proxies/CDNs never leak User A's data to User B. Emit `ETag`/`Cache-Control` only on explicitly public, unauthenticated read responses.
  - **Opt-in `Idempotency-Key` middleware**: Backed by a pluggable store interface (bounded in-memory default with explicit single-instance caveat), keying entries by `(principal_id, method, route_path, idempotency_key)` + canonical SHA-256 request-body fingerprint (`409`/`422` on mismatch, `<= 256` byte key cap, TTL, max entries).
  - **Opt-in `RateLimit` / `RateLimit-Policy` & lifecycle headers**: Emit IETF `RateLimit` / `RateLimit-Policy` + `Retry-After` from pluggable inbound rate-limiter middleware (both optional pre-auth per-IP `PreAuthRateLimiter` / `--pre-auth-rate-limit` and post-auth per-principal/per-IP `RateLimiter` / `--rate-limit`, ignoring `X-Forwarded-For`/`Forwarded` unless explicit `--trusted-proxy` CIDRs are set) and upstream `ResponseMeta`; opt into **RFC 9745** `Deprecation`, **RFC 8594** `Sunset` + `Link: <url>; rel="sunset"`, default public `Cache-Control` profiles (`--public-cache-max-age`), and custom `HTTPMiddleware` hooks via `surfaces.WithFeatures(...)` or CLI flags.
- **Context & safety controls**: Bounded cursor pagination (`?limit=...&cursor=...`), `MaxResponseBytes`, allowlisted `?fields=`, dry-run preview (`?dry_run=true` calling `Op.DryRun`), `GET /health` (liveness without upstream calls), `GET /v1/prompts`, and `POST /v1/prompts/{name}/render`.

### 2. Agent Discovery Stack (Auth-Aware)

All absolute URLs emitted in `.well-known/*`, `WWW-Authenticate`, `Link`, and OpenAPI `servers` MUST derive from an explicitly configured `--public-url` / `ExternalBaseURL` — **never** from untrusted `r.Host` or `X-Forwarded-Host`.

| Path                                                     | Standard                                              | Content Type                                                                  | Auth Gate When Inbound Auth Enabled                    |
| :------------------------------------------------------- | :---------------------------------------------------- | :---------------------------------------------------------------------------- | :----------------------------------------------------- |
| `/`                                                      | Markdown for Agents (`Accept: text/markdown`) + JSON  | `text/markdown` or `application/json` (`Vary: Accept`, RFC 8288 `Link`)       | **Auth-gated**                                         |
| `/health`                                                | Liveness                                              | `application/json`                                                            | Public                                                 |
| `/.well-known/oauth-protected-resource`                  | RFC 9728                                              | `application/json`                                                            | Public (when OAuth enabled)                            |
| `/mcp/server-card` & `/.well-known/mcp/server-card.json` | MCP SEP-2127 / SEP-1649                               | `application/mcp-server-card+json`                                            | Minimal pre-auth metadata (opt-in when MCP co-mounted) |
| `/openapi.json`                                          | OpenAPI 3.1.0                                         | `application/openapi+json`                                                    | **Auth-gated**                                         |
| `/schemas/{op}.json`                                     | JSON Schema 2020-12                                   | `application/schema+json`                                                     | **Auth-gated**                                         |
| `/llms.txt`                                              | `llmstxt.org`                                         | `text/markdown; charset=utf-8`                                                | **Auth-gated**                                         |
| `/.well-known/api-catalog`                               | RFC 9727                                              | `application/linkset+json; profile="https://www.rfc-editor.org/info/rfc9727"` | **Auth-gated**                                         |
| `/.well-known/ai-catalog.json`                           | SEP-2127 Domain AI Catalog                            | `application/json`                                                            | **Auth-gated**                                         |
| `/.well-known/utcp`                                      | UTCP Manual                                           | `application/json`                                                            | **Auth-gated**                                         |
| `/.well-known/agent-skills/index.json`                   | Agent Skills Discovery v0.2.0                         | `application/json`                                                            | **Auth-gated**                                         |
| `/.well-known/agent-skills/<slug>/...`                   | Agent Skills Spec (`skill-md` or `.tar.gz` `archive`) | `text/markdown` or `application/gzip`                                         | **Auth-gated**                                         |

- **Discovery v0.2.0 single-artifact rule**: Emit `type: "skill-md"` pointing to `SKILL.md` for single-file skills, or a deterministic `type: "archive"` (`.tar.gz`) with `digest: "sha256:..."` over the archive bytes whenever `references/`, `assets/`, or `scripts/` are present.
- **RFC 8288 `Link` headers**: Advertise `api-catalog`, `describedby` (`/llms.txt`), and `service-desc` (`/openapi.json`) via `Link` headers on root/discovery routes.

### 3. Server Hardening & Operations

- **Loopback default & remote auth/mutation gates**:
  - Default `--listen` to `127.0.0.1:8080`.
  - Refuse to bind any non-loopback address without an inbound auth verifier whenever upstream secrets or mutating operations are active.
  - Disable mutating operations over HTTP unless `--allow-mutations` is explicitly passed, and enforce per-op `Op.Auth.Scopes` on every route.
- **Unconditional `Host` & cross-origin defense**: Enforce an explicit `Host` allowlist (`127.0.0.1`/`localhost` by default; explicit `--allowed-hosts` otherwise), apply `http.NewCrossOriginProtection()`, AND reject cross-site `Sec-Fetch-Site` and mismatched/`null` `Origin` on **all** methods (including `GET`/`HEAD`) for loopback and credentialed servers to block DNS rebinding and CORS credential oracles.
- **Baseline HTTP security headers**: Set `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; base-uri 'none'`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `Permissions-Policy: camera=(), microphone=(), geolocation=()`, plus `Strict-Transport-Security` over HTTPS.
- **Explicit `http.Server` timeouts & bounds**: Never call bare `http.ListenAndServe`. Set `ReadHeaderTimeout` (`5s`), `ReadTimeout` (`15s`), `WriteTimeout` (`30s`), `IdleTimeout` (`60s`), `MaxHeaderBytes` (`1 << 20`), `http.MaxBytesReader` (`1 MiB`), and `http.Protocols` (HTTP/1.1 + `h2c`).
- **Middleware `Unwrap()` & graceful shutdown**: Every `http.ResponseWriter` wrapper MUST implement `Unwrap() http.ResponseWriter`. Drain gracefully on `SIGTERM`/`SIGINT` via `signal.NotifyContext` + `srv.Shutdown(shutdownCtx)`.
- **Observability**: Emit redacted JSON `log/slog` logs on `stderr`, propagate W3C `traceparent` via stdlib, and expose a `func(http.Handler) http.Handler` middleware hook for opt-in OpenTelemetry.

## Part B — Hardened `api-native` Pass-Through Proxy (`<tool> api native`)

`api-native` is an **explicitly opt-in**, standalone subcommand forwarding raw requests to an adapter's declared upstream API(s) while retaining UAI auth, retries, logging, and SSRF defense.

To prevent open SSRF proxies, XSS, and credential oracles, `api-native` MUST enforce all eight invariants:

1. **Strict per-origin isolation & SSRF pinning**: Mount multi-origin adapters (for example `data.gouv.fr` catalog + `tabular-api.data.gouv.fr`) under **distinct explicit path prefixes** (`/catalog/*`, `/tabular/*`) with strictly per-origin credential bindings so Origin A's secret can never leak to Origin B. Pin outbound dials through `uai/httpclient`'s SSRF-safe dialer (`Proxy: nil`, RFC 6890/CGNAT/NAT64/metadata blocklist).
2. **Pre-mux raw path validation**: Inspect raw `r.URL.EscapedPath()` **outside** `http.ServeMux` (before any automatic `301` path cleaning), rejecting `..`, `//`, `%2f`, `%5c`, `%2e`/`%2E`, `%25`, `\`, `;`, null bytes, and C0/DEL control bytes.
3. **Read-only by default**: Allow only `GET` and `HEAD` unless `--allow-mutations` is explicitly passed.
4. **Loopback DNS-rebinding & auth gates**: Enforce strict `Host` allowlist + cross-site `Sec-Fetch-Site`/mismatched `Origin` rejection on **all** methods (including `GET`/`HEAD`) on `127.0.0.1`, and refuse any non-loopback bind without inbound caller auth whenever upstream secrets are injected.
5. **Allowlist header & query scrubbing (`httputil.ReverseProxy.Rewrite`)**: Use an explicit **allowlist** for both forwarded request headers (stripping `Connection`-nominated headers before credential injection) and upstream response headers (unconditionally stripping `Access-Control-Allow-*`, `Set-Cookie`, `WWW-Authenticate`), and reject caller attempts to override adapter-managed auth query parameters.
6. **Zero automatic upstream redirects**: Set `CheckRedirect` to `http.ErrUseLastResponse` and strip or validate upstream `Location` headers so `302` responses cannot escape a pinned subpath while replaying injected credentials.
7. **XSS & content-type containment + no shared auth cache**: Force `Cache-Control: private, no-store` + `Vary: Authorization` on credential-injecting responses, apply baseline security headers, and reject or force `Content-Disposition: attachment` + `Content-Security-Policy: sandbox` on `text/html`, `application/xhtml+xml`, `image/svg+xml`, and script MIME types. Never co-mount `api-native` onto an origin serving browser cookies/sessions.
8. **Bounded bodies**: Cap inbound request bytes (`MaxBytesReader`) and upstream compressed/decompressed response bytes, failing closed rather than silently truncating mismatched `Content-Length` responses.

## Testing & Drift Gates

- Test every route offline via `httptest.NewRequestWithContext(t.Context(), ...)` and `httptest.NewRecorder()`.
- Snapshot `/openapi.json` (`3.1.0`), `/schemas/*.json`, and `/.well-known/*` in CI.
- Test security gates across BOTH `api-agent` and `api-native`: invalid `Host` (`403`), cross-site `GET` rejection, `Content-Type` enforcement (`415`), raw path-traversal vectors (`%2e`, `%252f`, `\`, `;`, `/../`), `302` redirect containment, HTML/SVG `Content-Disposition: attachment` + `CSP: sandbox`, `Access-Control-Allow-*` stripping, authenticated `Cache-Control: private, no-store`, non-loopback auth startup refusal, and oversized/compressed bodies (`413`/`415`).

## References

- [Go `net/http.ServeMux`](https://pkg.go.dev/net/http#ServeMux)
- [OpenAPI Specification](https://spec.openapis.org/oas/latest.html)
- [JSON Schema 2020-12](https://json-schema.org/specification)
- [RFC 9457 Problem Details for HTTP APIs](https://www.rfc-editor.org/info/rfc9457)
- [RFC 9727 `api-catalog` Well-Known URI](https://www.rfc-editor.org/info/rfc9727)
- [RFC 9745 The `Deprecation` HTTP Response Header Field](https://www.rfc-editor.org/info/rfc9745)
- [RFC 8594 The `Sunset` HTTP Response Header Field](https://www.rfc-editor.org/info/rfc8594)
- [RFC 8615 Well-Known URIs](https://www.rfc-editor.org/info/rfc8615)
- [RFC 8288 Web Linking](https://www.rfc-editor.org/info/rfc8288)
- [IETF `RateLimit` Header Fields Draft](https://datatracker.ietf.org/doc/draft-ietf-httpapi-ratelimit-headers/)
- [IETF `Idempotency-Key` Header Field Draft](https://datatracker.ietf.org/doc/draft-ietf-httpapi-idempotency-key-header/)
- [`llms.txt` Specification](https://llmstxt.org/)
- [Cloudflare Agent Skills Discovery RFC](https://github.com/cloudflare/agent-skills-discovery-rfc)
