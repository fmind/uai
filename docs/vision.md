# Vision: Universal Agent Interface (UAI)

**Universal Agent Interface (UAI)** connects AI agents with modern standards instead of legacy APIs, turning APIs, SDKs, and local tools that lack complete agent tooling into clean, multi-surface packages: **pure Go SDK, agent-first CLI, stateless MCP server, curated HTTP API, Agent Skill, Prompts, and Agent Plugin 1.1.0**, all projected from one strictly typed JSON Schema 2020-12 core.

Think of UAI as **`net/http` for agentic tool adapters**: define your domain operations, typed Go structs, schemas, safety annotations, outbound auth, error taxonomy, and embedded skill once, then ship one static `CGO_ENABLED=0` binary and a 2-dependency Go SDK that work cleanly for coding agents, desktop hosts, and self-hosted teams.

## The Problem

External APIs and institutional services fall into an awkward gap for AI agents:

1. **API-only, quirky, or legacy endpoints**: Open-data platforms (`data.gouv.fr`, INSEE Sirene/BDM XML, Légifrance, Eurostat, ECB, GéoRisques, Hub'Eau), IoT/energy APIs (Enedis, Netatmo, Viessmann), and internal services expose raw HTTP/XML endpoints with inconsistent pagination, opaque errors, and OAuth2/API-key quirks.
2. **Fragmented single-surface wrappers**: Shipping a standalone MCP server still leaves terminal agents without a deterministic JSON CLI, Go services without a typed SDK, and hosts without progressive-disclosure Agent Skills or discovery-ready HTTP endpoints.
3. **Human-first CLIs break agents**: Traditional CLIs rely on ANSI colors, interactive prompts, ASCII tables, and lossy flags that waste tokens and stall headless automation.
4. **Weak schema and auth boundaries erode trust**: Agents hallucinate parameters and lose data when tools lack verifiable `inputSchema`/`outputSchema`, byte-bounded pagination, structured `error_code` envelopes, semantic exit codes, and fail-closed credential handling.

## Multi-Module Architecture & Extensibility

UAI separates its **2-dependency core** from protocol transports so pure Go SDKs stay razor-thin while adding new protocols requires implementing a single `cli.Surface` or `httpapi.HTTPMount`:

- **`github.com/fmind/uai` (pure core, 2 runtime deps)**: Typed operations, single-engine JSON Schema 2020-12 (`google/jsonschema-go`), canonical 10-code errors, explicitly tagged `Page[T]` byte budgets, `httpclient` (SSRF-pinned egress, `StatusError`, backoff with jitter, opt-in `CookieJar`), `auth` (OAuth2 `client_credentials`, PKCE + refresh, `0600` `os.Root` `SessionStore`), `secrets`, `logx`, `skill`, `prompt`, and `manifest`.
- **`github.com/fmind/uai/surfaces` (protocol stack)**: Agent-first `cli`, stateless `mcp` (`stdio`, `stateless-json`, `streamable-sse`), curated `httpapi` (OpenAPI 3.1.0, RFC 9457, `.well-known/api-catalog`, `/llms.txt`, co-mounted `/mcp`), `httpsec` (OAuth 2.1 RS JWKS), optional `auth` CLI (`login`, `status`, `logout`), `LocalOnly` fail-closed guards, and `uaitest` conformance helpers.
- **`github.com/fmind/uai/cmd/uai` (scaffolder & black-box verifier)**: Generates minimal, pure-SDK, local, `LocalOnly` web-portal, or OpenAPI 3.0/3.1 JSON/YAML adapters and verifies any UAI binary, repository, or HTTP endpoint.

## Outbound Auth & Single-User Web Portals (`LocalOnly`)

Real-world integrations span three distinct authentication tiers:

1. **Static API keys or public APIs**: Handled via `secrets.Resolver` (`env` -> `0600` XDG file -> pluggable provider -> explicit `--secret-stdin`) and `httpclient.NewForOrigin`.
2. **Official OAuth2 APIs (`client_credentials` and PKCE + refresh)**: Handled via `auth.NewClientCredentialsSource`, `auth.OAuth2Provider`, `auth.StartLoopbackCallback`, and `surfaces.WithAuthSurface` (`<tool> auth login|status|logout`) over SSRF-pinned `httpclient` transports.
3. **Single-user web portals without public APIs**: Browser _computer use_ is slow, brittle, and token-expensive, yet headless browsers and DOM scrapers do not belong inside a lean static Go framework. UAI instead supports a clean two-layer pattern:
   - The human authenticates once (including MFA/SSO) and imports a short-lived local session via `stdin` (`<tool> auth login --cookie-stdin --ttl 4h`, persisted `0600` via `os.Root`).
   - The UAI adapter wraps the portal's private JSON endpoints directly over `httpclient` (SSRF IP-pinned, opt-in bounded `CookieJar`, configurable `MaxRedirects`, `auth.NewSessionAuthenticator`), returning exit `3` (`auth_required`) on expiry.
   - Setting `app.LocalOnly = true` (or using `surfaces.MainLocal`) fails closed against exposing single-user sessions over `api agent` or non-loopback `mcp http`, while `--dry-run` keeps sensitive submissions behind explicit human confirmation.

## Ecosystem Landscape & Prior Art

| Ecosystem Tool / Standard                       | What It Does Well                                                                   | How UAI Differs                                                                                                                         |
| :---------------------------------------------- | :---------------------------------------------------------------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------- |
| **MCP (`modelcontextprotocol.io`)**             | Standard tool/resource/prompt protocol for IDEs and desktop hosts                   | Single surface with high upfront context cost on large catalogs. UAI projects latest stateless MCP alongside CLI, SDK, HTTP, and Skills |
| **Speakeasy / Stainless / Fern**                | Commercial OpenAPI codegen for API vendors                                          | Requires clean upstream OpenAPI specs. UAI also wraps XML/SDMX, multi-host, OAuth2, local, and non-OpenAPI tools in pure Go             |
| **Google Workspace CLI (`gws`) & `resend-cli`** | Reference agent-first CLIs (JSON output, schema introspection, field masks, skills) | Single-vendor tools. UAI codifies those patterns into a reusable Go framework                                                           |
| **Composio & Arcade**                           | Hosted multi-tenant SaaS gateways with managed OAuth                                | Centralized SaaS dependency. UAI is local-first, static-binary, self-hostable OSS                                                       |

## Standards & Protocols Radar

| Standard / Protocol                                                                                                                                          | Layer                   | UAI Verdict                            | Rationale                                                                                                                                          |
| :----------------------------------------------------------------------------------------------------------------------------------------------------------- | :---------------------- | :------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------- |
| **MCP `2026-07-28` + `2025-11-25`** (`stdio`, `stateless-json`, `streamable-sse`, SEP-2127 Server Card, SEP-2549 caching, SEP-2640 skills, `<tool>_dry_run`) | Agent-to-tool           | **Core surface**                       | Powered by official `modelcontextprotocol/go-sdk` with SSRF-pinned JWKS and deprecated `2024-11-05` excluded                                       |
| **JSON Schema 2020-12 + OpenAPI 3.1.0**                                                                                                                      | Schemas & HTTP          | **Core surface**                       | Single `google/jsonschema-go` compiler guarantees zero schema drift across CLI, MCP, and HTTP                                                      |
| **Agent Skills (`agentskills.io`) + Discovery v0.2.0**                                                                                                       | Progressive context     | **Core surface**                       | Single `skills/<slug>/` embedded via `//go:embed skills` and served across CLI, MCP, and `.well-known`                                             |
| **Agent Plugins 1.1.0 (`agent-plugins.org`) + MCP Registry `server.json`**                                                                                   | Distribution            | **Core manifest**                      | Deterministic `plugin.json` + `mcp.json` (plus opt-in `server.json` with explicit OCI image or remote URL) validated against upstream JSON Schemas |
| **IETF HTTP APIs (`RFC 9457`, `RFC 9727`, `RFC 9728`, `RFC 9207`, `RFC 8707`, `RFC 8288`)**                                                                  | HTTP wire & auth        | **Core surface**                       | Proven, lightweight HTTP standards plus Markdown for Agents on `GET /`                                                                             |
| **W3C Trace Context (`traceparent`) + `HTTPMiddleware` / `OpMiddleware`**                                                                                    | Observability & gateway | **Core hook**                          | Keeps OpenTelemetry, distributed rate limits, and gateway policies pluggable without bloating `go.mod`                                             |
| **UTCP, A2A, WebMCP, x402, reverse proxies**                                                                                                                 | Adjacent protocols      | **Opt-in `cli.Surface` / `HTTPMount`** | Attach externally via UAI's surface interfaces without locking unratified drafts or gateway bloat into every binary                                |
| **Alternative wire encodings (TOON, custom binary)**                                                                                                         | Token compression       | **Reject as default**                  | Compact JSON + `--fields` + `MaxResponseBytes` cuts tokens dramatically while staying 100% compatible with JSON Schema, `jq`, MCP, and OpenAPI     |

## When to Build a UAI vs Skip

| Upstream Ecosystem Maturity                               | Example Services                                                                      | UAI Verdict      | Rationale                                                                                      |
| :-------------------------------------------------------- | :------------------------------------------------------------------------------------ | :--------------- | :--------------------------------------------------------------------------------------------- |
| **Full native agent stack**                               | Resend, Stripe, GitHub, Cloudflare                                                    | **Skip**         | Wrapping a complete native stack adds lag and maintenance debt                                 |
| **Clean Go SDK or OpenAPI, missing agent surfaces**       | Modern REST SaaS APIs without CLI, MCP, or Skill                                      | **Thin Adapter** | Wrap the SDK or scaffold via `--from-openapi` and project every surface                        |
| **API-only, quirky, XML/SDMX, OAuth2, or single-surface** | `data.gouv.fr`, INSEE Sirene/BDM, Légifrance, Enedis, Eurostat, private internal APIs | **Full UAI**     | Maximum leverage: normalize schemas, enforce SSRF/auth/byte bounds, and ship one static binary |

## Non-Goals

- **Built-in LLM inference or agent loops**: UAI builds interfaces _for_ agents, never an agent runtime.
- **Hosted multi-tenant SaaS or cloud control plane**: Runs locally or self-hosted in your own container.
- **Headless browsers, DOM scraping, or CAPTCHA automation**: Keep browser engines out of UAI core. Use bounded `LocalOnly` session adapters over private JSON endpoints when no official API exists.
- **Re-wrapping complete vendor ecosystems**: Never duplicate Resend, GitHub, or Stripe.

## Living Specifications

All executable behavioral and security contracts live in [surfaces/claims/README.md](../surfaces/claims/README.md) (generated from `surfaces/claim_*_test.go`) and API documentation on [pkg.go.dev](https://pkg.go.dev/github.com/fmind/uai).
