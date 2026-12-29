# Vision: Universal Agentic Interface (UAI)

**Universal Agentic Interface (UAI)** is a lean Go framework for turning APIs and tools that lack complete agent tooling into clean, multi-surface packages: **SDK, CLI, MCP, HTTP API, Agent Skill, Prompts, and Agent Plugin**, all projected from one strictly typed, JSON Schema 2020-12 core.

Think of UAI as **WSGI / net-http for agentic tool adapters**: define your domain operations, typed Go structs, schemas, safety annotations, error taxonomy, and embedded skill/prompts once, then ship one static `CGO_ENABLED=0` binary and Go library that works seamlessly for coding agents, local workflows, and self-hosted teams.

## The Problem

External APIs and institutional services fall into an awkward gap for AI agents:

1. **API-only or legacy endpoints**: Public open-data APIs (`data.gouv.fr` catalog + Tabular API, French INSEE Sirene/BDM XML, GéoRisques, Hub'Eau, Légifrance, Eurostat, ECB, Open Food Facts) and niche SaaS/IoT APIs expose raw HTTP/XML endpoints with inconsistent pagination, opaque errors, and bespoke auth headers.
2. **Fragmented single-surface wrappers**: Even when an upstream or community ships a Python MCP server (such as `datagouv/datagouv-mcp` or `InseeFrLab/McpDiffusion`), users still lack a static CLI for terminal agents and `bf.yaml` loops, a reusable typed Go SDK, a progressive-disclosure Agent Skill, an Agent Plugin bundle, or a self-hostable discovery-ready HTTP API.
3. **Human-first CLIs break agents**: Traditional CLIs rely on ANSI colors, interactive prompts, ASCII tables, and lossy flat flags that waste tokens and stall headless loops.
4. **Weak schema guarantees erode trust**: Agents hallucinate flags and misparse outputs when tools lack verifiable `inputSchema`, `outputSchema`, byte-bounded responses, structured `error_code` envelopes, and deterministic exit codes.

Inside personal brain repos alone, 15 public open-data APIs required custom Go clients, custom error normalization, custom secret lookups, and bespoke CLI dispatchers. UAI extracts that recurring machinery into one reusable, open-source Go foundation.

## Architecture Overview

Every downstream UAI repository (starting with `fmind/data-gouv-fr-uai`) implements a thin domain core and plugs in UAI's acyclic transport adapters. Adding a new protocol or transport means implementing one minimal `cli.Surface` (or `httpapi.HTTPMount`) without touching domain operations.

```mermaid
flowchart LR
    Upstream["Upstream API / SDK"] --> Client["Domain Client (Go SDK)"]
    Client --> Core["UAI Core App (Typed Ops, JSON Schema 2020-12, Errors, Byte Bounds)"]
    Skill["Embedded skills/"] --> Core
    Prompt["Embedded prompts/"] --> Core

    Core --> CLI["CLI Surface (JSON-first, --fields, schema, semantic exits)"]
    Core --> MCP["MCP Surface (stdio, Streamable HTTP JSON/SSE/Stateful)"]
    Core --> AgentAPI["HTTP api-agent (OpenAPI 3.1.0, RFC 9457, .well-known, llms.txt)"]
    Core --> NativeAPI["HTTP api-native (Opt-in Hardened Reverse Proxy)"]
    Core --> UTCP["UTCP Surface (CLI + /.well-known/utcp)"]
    Core --> Bundles["Generated Manifests (Agent Plugins 1.1.0 + server.json)"]
```

### One Binary, Seven Projected Surfaces

| Surface                       | Primary Consumer                              | What UAI Projects Automatically                                                                                                                                                                                     |
| :---------------------------- | :-------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Go SDK**                    | Go services, custom agents, `bf` tools        | Plain typed Go client structs and methods with zero compiled transport bloat                                                                                                                                        |
| **CLI**                       | Coding agents, shell pipes, `bf.yaml`, humans | Compact JSON default, `--jsonl`, `--fields`, `--input`, `--dry-run`, `schema`, rich semantic exit codes (`0`–`8`, `124`, `130`, `143`), `log/slog` stderr, shell completions                                        |
| **MCP (`stdio` + `http`)**    | Claude, Cursor, Zed, IDE/desktop hosts        | Latest MCP `2026-07-28` + `2025-11-25`, Streamable HTTP (`stateless-json`, `streamable-sse`, opt-in `stateful`), OAuth 2.1 RS (RFC 9728 / RFC 9207 / RFC 8707), `ToolAnnotations`, `outputSchema`, Skills + Prompts |
| **HTTP `api-agent`**          | Internal teams, remote agents, web discovery  | Stdlib `ServeMux` + `google/jsonschema-go` OpenAPI 3.1.0, `/schemas/{op}.json`, RFC 9457, opt-in `RateLimit` / `Idempotency-Key`, `/llms.txt`, `/.well-known/api-catalog`, `/.well-known/agent-skills/index.json`   |
| **HTTP `api-native`**         | Legacy SDKs, unwrapped upstream endpoints     | Opt-in hardened reverse proxy with per-origin prefix isolation, pre-mux raw path checks, allowlist headers, read-only default, loopback DNS-rebinding guards, and zero auto-redirects                               |
| **UTCP Manual**               | Direct tool-calling harnesses                 | Deterministic Universal Tool Calling Protocol JSON manual via `<tool> utcp` and `GET /.well-known/utcp` with zero extra dependencies                                                                                |
| **Skills, Prompts & Plugins** | All agents (progressive disclosure)           | Single `skills/<slug>/SKILL.md` + `prompts/*.md` via `//go:embed`, projected to CLI, MCP, `.well-known`, `npx skills add`, and generated Agent Plugins 1.1.0 (`plugin.json` + `mcp.json`) + `server.json`           |

## Ecosystem Landscape & Prior Art

UAI does not invent a proprietary wire protocol. It **synthesizes 2026 open standards** into one cohesive, low-dependency Go framework.

| Ecosystem Tool / Standard                       | What It Does Well                                                                                        | Where It Stops / How UAI Differs                                                                                                                      |
| :---------------------------------------------- | :------------------------------------------------------------------------------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------- |
| **MCP (`modelcontextprotocol.io`)**             | Standard client-server protocol for tools, resources, and prompts across IDEs and chat apps              | Single transport, high upfront context cost when catalogs grow. UAI implements latest MCP cleanly alongside CLI and Skills                            |
| **UTCP (`utcp.io`)**                            | Direct tool calling from JSON manuals extending OpenAPI with zero proxy infrastructure                   | Weak centralized secret/SSRF boundaries, awkward for XML/SDMX or quirky APIs. UAI exports a deterministic UTCP manual via CLI and `/.well-known/utcp` |
| **Speakeasy / Stainless / Fern**                | Commercial OpenAPI-to-SDK, CLI, and MCP code generation for API vendors                                  | Requires clean upstream OpenAPI specs and generator platforms, ill-suited to multi-host or XML/institutional APIs                                     |
| **CLI-Anything (`HKUDS/CLI-Anything`)**         | Wraps GUI and desktop software into structured CLI harnesses                                             | Focuses on GUI app automation rather than multi-transport Go API adapters                                                                             |
| **Google Workspace CLI (`gws`) & `resend-cli`** | Reference agent-first CLIs (structured JSON payloads, schema introspection, field masks, bundled skills) | Single-vendor tools. UAI codifies those patterns into a reusable Go framework                                                                         |
| **Cloudflare Code Mode & `mcporter`**           | Mitigate MCP schema bloat via code execution or CLI proxying over MCPs                                   | Solves MCP consumption rather than multi-surface authoring. Validates UAI's CLI + Skill progressive disclosure                                        |
| **Composio & Arcade**                           | Hosted multi-tenant SaaS gateways with managed OAuth across SaaS apps                                    | Centralized SaaS dependency and vendor lock-in. UAI is local-first, static-binary, self-hostable OSS                                                  |
| **`datagouv-mcp` & `McpDiffusion`**             | Official/lab Python MCP servers for `data.gouv.fr` and INSEE diffusion                                   | Single-surface Python MCPs, no static Go CLI, Go SDK, `bf.yaml` pipeline, Agent Skill, or `.well-known` HTTP discovery                                |

## 2026 Standards & Protocols Radar

To keep UAI future-proof without drifting into scope bloat, every adjacent standard receives an explicit architectural verdict:

| Standard / Protocol                                                                                                                                                                | Layer                                    | UAI Verdict                    | Rationale                                                                                                                                      |
| :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :--------------------------------------- | :----------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------------- |
| **MCP `2026-07-28` + `2025-11-25`** (`stdio` + Streamable HTTP JSON/SSE/Stateful, SEP-2127 Server Card, SEP-2549 caching, SEP-2640 `skills/list` & `skills/get`, `<tool>_dry_run`) | Agent-to-tool                            | **Adopt v1**                   | Core protocol surface powered by official `modelcontextprotocol/go-sdk` with SSRF-pinned JWKS and deprecated `2024-11-05` excluded             |
| **JSON Schema 2020-12 + OpenAPI 3.1.0**                                                                                                                                            | Schemas & HTTP                           | **Adopt v1**                   | Single `google/jsonschema-go` compiler guarantees zero schema drift across CLI, MCP, and HTTP. Track OpenAPI 3.2 (`QUERY`, `$self`) for v1.1   |
| **Agent Skills (`agentskills.io`) + Discovery RFC v0.2.0**                                                                                                                         | Progressive context                      | **Adopt v1**                   | One `skills/<slug>/` per repo embedded via `//go:embed skills` and served over CLI, MCP, and `.well-known` (`skill-md` or `.tar.gz` `archive`) |
| **Agent Plugins 1.1.0 (`agent-plugins.org`) + `AGENTS.md` (AAIF)**                                                                                                                 | Distribution & repo guidance             | **Adopt v1**                   | Generated `plugin.json` + `mcp.json` (lockstep 1.1.0 `$schema`) validated against official upstream JSON Schemas in CI                         |
| **IETF HTTP APIs (`RFC 9457`, `RFC 9727`, `RFC 9728`, `RFC 9207`, `RFC 8707`, `RFC 8288`, `RFC 9745`, `RFC 8594`, opt-in `RateLimit` / `Idempotency-Key`)**                        | HTTP wire & auth                         | **Adopt v1**                   | Proven, lightweight HTTP standards plus Markdown for Agents (`Accept: text/markdown` on `GET /`)                                               |
| **SLSA / Sigstore Provenance (`actions/attest`) + SBOM**                                                                                                                           | Supply-chain trust                       | **Adopt v1**                   | Built into the GoReleaser v2 downstream template so OSS users verify binary integrity                                                          |
| **W3C Trace Context (`traceparent`)**                                                                                                                                              | Observability                            | **Adopt v1 (stdlib)**          | Stdlib header propagation (`httpsec` -> `ctx` -> `httpclient`) plus `App.Use(OpMiddleware)` keeps OpenTelemetry deps out of `fmind/uai/go.mod` |
| **UTCP (`utcp.io` JSON manuals)**                                                                                                                                                  | Direct tool calling                      | **Adopt v1**                   | Zero-dependency static JSON export via `<tool> utcp` and `GET /.well-known/utcp` supporting both HTTP and local CLI call templates             |
| **Web Bot Auth (WBA / RFC 9421) & IETF AIPREF (`Content-Usage`)**                                                                                                                  | Cryptographic bot identity & preferences | **Watch / Middleware hook**    | Useful future HTTP middleware for signed agent callers and machine consumption policies without core complexity in v1                          |
| **A2A (`a2a-protocol.org`, merged with IBM ACP)**                                                                                                                                  | Agent-to-agent tasks                     | **Defer / Optional `Surface`** | Models autonomous reasoning agent delegation rather than deterministic API adapters. Keep separate unless wrapping async workflows later       |
| **ACP: Agent Client Protocol (`agentclientprotocol.com`, Zed/IDE)**                                                                                                                | Editor-to-coding-agent                   | **Do not adopt as transport**  | Wrong layer: coding agents over ACP _consume_ UAI tools via CLI/MCP/Skills rather than UAI posing as an editor coding agent                    |
| **MCP Apps / WebMCP (`document.modelContext`) / AG-UI & A2UI**                                                                                                                     | Browser & interactive UI                 | **Out of scope v1**            | Frontend/DOM streaming layer. UAI focuses on headless data, API, and tool interfaces                                                           |
| **x402 (`HTTP 402`) & AP2 (Agent Payments Protocol)**                                                                                                                              | Agent commerce                           | **Defer (middleware hook)**    | Can attach as external HTTP middleware on monetized `api-agent` deployments without adding payment complexity to core                          |
| **Alternative wire encodings (TOON, custom binary)**                                                                                                                               | Token compression                        | **Reject as default**          | Compact JSON + `--fields` + `MaxResponseBytes` saves 70–90% tokens while staying 100% compatible with JSON Schema, `jq`, MCP, and OpenAPI      |

## When to Build a UAI vs Skip

UAI follows a strict **adapter, not rewrite** discipline:

| Upstream Ecosystem Maturity                        | Example Services                                                                                                                                | UAI Verdict      | Rationale                                                                                                          |
| :------------------------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------- | :--------------- | :----------------------------------------------------------------------------------------------------------------- |
| **Full native agent stack**                        | Resend (`resend-cli`, hosted OAuth MCP, `resend-skills`, official SDKs), Stripe, GitHub, Cloudflare                                             | **Skip**         | Wrapping a complete native stack adds version lag and maintenance debt with worse auth UX                          |
| **Good Go SDK or OpenAPI, missing agent surfaces** | Clean REST SaaS APIs without CLI, MCP, or Skill                                                                                                 | **Thin Adapter** | Import the official Go SDK and let UAI project CLI, MCP, HTTP discovery, Skill, and Plugin manifests               |
| **API-only, quirky, or single-surface**            | `data.gouv.fr` (Catalog + Tabular), INSEE (Sirene + BDM XML), GéoRisques, Hub'Eau, Légifrance, Open Food Facts, Eurostat, private internal APIs | **Full UAI**     | Maximum leverage: normalize schemas, enforce SSRF/timeout/byte bounds, and ship every surface in one static binary |

## Naming, Organization & Hacker News Launch Strategy

- **Locked for v1**: **`github.com/fmind/uai`** (core framework) + **`github.com/fmind/<service>-uai`** (first pilot: **`github.com/fmind/data-gouv-fr-uai`**).
- **Why**: Zero organization overhead, inherits `fmind/.github`, reuses trusted `fmind/homebrew-tap` (Casks) and `fmind/scoop-bucket` GoReleaser pipelines, avoids `github.com/uai` collisions, clearly signals community-maintained wrappers, and fits Show HN's preference for authentic solo-authored Go tools.
- **Namespace-neutral core**: Keep all Go packages, templates, and manifests free of hard-coded `fmind` assumptions so anyone can publish `<org>/<service>-uai` or migrate to a neutral org later if community adoption warrants it.

## Distribution & Brain Framework Integration

Every downstream UAI repository ships through standard, zero-friction channels:

- **Go SDK**: `go get github.com/<owner>/<repo>` with runnable `pkg.go.dev` examples and zero compiled transport bloat.
- **Static binaries (`CGO_ENABLED=0`)**: GitHub Releases (`checksums.txt`, `actions/attest`, SBOM), `mise` (`github:` backend), Homebrew Casks (`fmind/homebrew-tap`), Scoop (`fmind/scoop-bucket`), and Linux `nfpms` (`deb`/`rpm`/`apk`/`archlinux`) with Bash/Zsh/Fish completions.
- **Containers**: Distroless images via `ko` for self-hosting `api-agent` or `mcp http` (Cloud Run scale-to-zero ready).
- **Agent ecosystems**: `npx skills add <owner>/<repo>`, generated Agent Plugins 1.1.0 (`plugin.json` + `mcp.json`), and generated MCP Registry (`server.json`).
- **Brain Framework (`bf`)**: Deterministic JSON/JSONL CLI outputs and semantic exit codes plug directly into `bf.yaml` loops with zero glue code.

## Non-Goals (v1)

- **Built-in LLM inference or agent loops**: UAI builds interfaces _for_ agents, never an agent runtime.
- **Hosted multi-tenant SaaS or cloud control plane**: Runs locally or self-hosted in your own container.
- **Persistent databases or job queues**: Adapters stay stateless beyond bounded XDG config/cache (and explicit opt-in store interfaces).
- **GUI automation or browser scraping**: Wraps structured APIs and tools, not pixels.
- **Re-wrapping complete vendor ecosystems**: Never duplicate Resend, GitHub, or Stripe.

## Contract Index

- [Core Contract](contracts/core.md): Tri-schema JSON Schema 2020-12 compiler (`google/jsonschema-go`), input binding, `uai.App`, error taxonomy, `Page[T]` + `MaxResponseBytes`, `fields`, safe downloads, `logx`, `secrets`, SSRF-safe `httpclient`, and Go module layering.
- [CLI Contract](contracts/cli.md): Root domain verbs + reserved groups, compact JSON default, `--jsonl`, `--fields`, `--input`, `schema`, rich semantic exit codes, `NO_COLOR`, and safe XDG config.
- [MCP Contract](contracts/mcp.md): Latest MCP `2026-07-28` + `2025-11-25`, `stdio` + Streamable HTTP modes (`stateless-json`, `streamable-sse`, opt-in `stateful`), OAuth 2.1 RS (RFC 9728 / RFC 9207 / RFC 8707), security `MUST` rules, and `server.json`.
- [HTTP Contract](contracts/http.md): Stdlib `ServeMux` + `google/jsonschema-go` `api-agent` (OpenAPI 3.1.0, RFC 9457, auth-aware `.well-known`, `llms.txt`) and hardened opt-in `api-native` reverse proxy.
- [Skills Contract](contracts/skills.md): Single `skills/<slug>/` (`agentskills.io`), `//go:embed skills`, Agent Plugins 1.1.0 (`plugin.json` + `mcp.json`), Discovery v0.2.0 (`skill-md`/`archive`), and CI drift checks.
- [Prompts Contract](contracts/prompts.md): Curated `prompts/*.md` with JSON Schema argument validation, safe `map[string]string` `text/template` rendering, CLI/MCP/HTTP projection, and CI verification.

## References

- [Model Context Protocol Specification](https://modelcontextprotocol.io/specification/latest)
- [Universal Tool Calling Protocol (UTCP)](https://utcp.io/)
- [Agent Skills Open Specification](https://agentskills.io/specification)
- [Agent Plugins Specification](https://agent-plugins.org/)
- [Agent2Agent (A2A) Protocol](https://a2a-protocol.org/latest/)
- [Agent Client Protocol (ACP)](https://agentclientprotocol.com/get-started/architecture)
- [Resend Integrations](https://resend.com/docs/integrations)
- [Google Workspace CLI (`gws`)](https://github.com/googleworkspace/cli)
- [CLI-Anything](https://github.com/HKUDS/CLI-Anything)
- [data.gouv.fr Official MCP Server](https://github.com/datagouv/datagouv-mcp)
- [InseeFrLab McpDiffusion](https://github.com/InseeFrLab/McpDiffusion)
