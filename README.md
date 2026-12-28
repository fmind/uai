# UAI — Universal Agentic Interface

**Universal Agentic Interface (`github.com/fmind/uai`)** is a lean Go framework for wrapping APIs and tools once, then projecting them cleanly across every surface AI agents and humans need:

- **Go SDK**: Plain typed Go package with zero compiled transport bloat.
- **Agent-First CLI**: Compact deterministic JSON default, `--jsonl`, `--fields`, `--input`, `schema` introspection, semantic exit codes (`0`–`8`, `124`, `130`, `143`), `log/slog` on `stderr`, and shell completions.
- **MCP Server**: Official `modelcontextprotocol/go-sdk` targeting MCP `2026-07-28` and `2025-11-25` (`stdio`, `stateless-json`, `streamable-sse`, and opt-in `stateful`), OAuth 2.1 RS, `ToolAnnotations`, and validated `outputSchema`.
- **Dual HTTP API**: Stdlib `net/http.ServeMux` + `google/jsonschema-go` `api-agent` (OpenAPI 3.1.0, RFC 9457, `.well-known`, `/llms.txt`) plus opt-in hardened `api-native` reverse proxy.
- **Skills, Prompts & Agent Plugins**: One `skills/<slug>/` (`agentskills.io`) and `prompts/*.md` embedded via `//go:embed`, projected across CLI, MCP, HTTP `.well-known`, `npx skills add`, and generated `plugin.json` / `mcp.json` / `server.json`.

> **Status**: Phase 2 (`v0`) implementation complete — all 15 `go-claims` living specifications passing across core, bundles, CLI, MCP (`2026-07-28` & `2025-11-25`), and dual HTTP surfaces with 5 direct runtime dependencies (see [PLAN.md](PLAN.md)).

## Architecture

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
    Core --> Bundles["Generated Manifests (plugin.json, mcp.json, server.json)"]
```

## Documentation

- **[Vision & 2026 Standards Radar](docs/vision.md)**: Thesis, prior art, when-to-wrap matrix, and distribution strategy.
- **[Delivery Plan](PLAN.md)**: Locked Phase 0 decisions, Phase 1 baseline, Phase 2 implementation, and Phase 3 pilot (`fmind/data-gouv-fr-uai`).
- **[Downstream Repository Guide](docs/downstream-guide.md)**: Pure Go SDK isolation, manifest drift checks, GoReleaser v2 Cask/Scoop template, and `bf.yaml` integration.
- **[Living Specifications](claims/README.md)**: Executable `go-claims` contract suite and [claims/CONTEXT.md](claims/CONTEXT.md).
- **Surface Contracts**: [Core](docs/contracts/core.md), [CLI](docs/contracts/cli.md), [MCP](docs/contracts/mcp.md), [HTTP](docs/contracts/http.md), [Skills](docs/contracts/skills.md), and [Prompts](docs/contracts/prompts.md).
- **[Security](SECURITY.md)**: Trust boundaries, hardening invariants, and vulnerability reporting.

## Development

```bash
mise run install   # Download Go modules and install Lefthook Git hooks
mise run format    # Format Go, Markdown, JSON, YAML, and TOML files
mise run all       # Run static checks, -race tests, claims drift check, coverage, and build
mise run claims    # Regenerate living specs under claims/
mise run secure    # Run online govulncheck, capslock, and arbitre audits
```

## License

MIT — see [LICENSE](LICENSE). Community health defaults inherit from [`fmind/.github`](https://github.com/fmind/.github).
