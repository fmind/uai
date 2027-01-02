# Claims

Universal Agent Interface (UAI) wraps external APIs and local tools once in typed Go and projects them across a pure Go SDK, agent-first CLI, stateless MCP server, curated HTTP API, Skills, Prompts, and Agent Plugins.

See [CONTEXT.md](CONTEXT.md) for background context and agreed assumptions.

| Total | Implemented | Todo | Skipped | Broken |
| ----: | ----------: | ---: | ------: | -----: |
|    16 |          16 |    0 |       0 |      0 |

## Modules

| Module | Summary | Total | Implemented | Todo | Skipped | Broken |
| --- | --- | --: | --: | --: | --: | --: |
| [Workspace Architecture](architecture.md) | Multi-module acyclic package layers, strict dependency boundaries, and system context across root, surfaces, and cmd/uai. | 1 | 1 | 0 | 0 | 0 |
| [Skills, Prompts & Generated Manifests](bundles.md) | Embedded single-skill bundles, parameterized prompt templates, and deterministic Agent Plugin and MCP Registry manifests. | 3 | 3 | 0 | 0 | 0 |
| [Agent-First CLI Surface](cli.md) | Deterministic JSON stdout, NDJSON streaming, runtime schema introspection, input AST merging, dry-run safety, and non-hijackable config p... | 2 | 2 | 0 | 0 | 0 |
| [Core Contract & Primitives](core.md) | Canonical error taxonomy, reserved CLI namespaces, tri-schema compilation, response byte budgets, secrets, and SSRF-safe HTTP egress. | 6 | 6 | 0 | 0 | 0 |
| [Curated HTTP Surface (api-agent)](http.md) | Stdlib ServeMux + google/jsonschema-go OpenAPI 3.1.0 api-agent discovery stack, RFC 9457 Problem Details, and fail-closed LocalOnly guards. | 2 | 2 | 0 | 0 | 0 |
| [MCP Surface (2026-07-28 & 2025-11-25)](mcp.md) | Official modelcontextprotocol/go-sdk projection across stdio and Streamable HTTP modes with OAuth 2.1 RS security and validated structure... | 2 | 2 | 0 | 0 | 0 |

## Diagrams

Visual diagrams compiled from verified claims and requirement links.

| Group                            | Kinds        | Summary                                               | Claims |
| -------------------------------- | ------------ | ----------------------------------------------------- | -----: |
| [Core](diagrams/core.md)         | `entities`   | 5 entities, 5 constraints                             |      3 |
| [HTTP](diagrams/http.md)         | `sequences`  | 1 sequence (10 messages)                              |      1 |
| [MCP](diagrams/mcp.md)           | `sequences`  | 1 sequence (6 messages)                               |      1 |
| [Packages](diagrams/packages.md) | `packages`   | 21 packages, 65 imports, 18 external deps, 5 policies |      1 |
| [System](diagrams/system.md)     | `boundaries` | 5 boundaries                                          |      8 |

## Tags

| Tag            | Total | Implemented | Todo | Skipped | Broken |
| -------------- | ----: | ----------: | ---: | ------: | -----: |
| `architecture` |     1 |           1 |    0 |       0 |      0 |
| `cli`          |     4 |           4 |    0 |       0 |      0 |
| `core`         |     7 |           7 |    0 |       0 |      0 |
| `errors`       |     1 |           1 |    0 |       0 |      0 |
| `http`         |     3 |           3 |    0 |       0 |      0 |
| `manifest`     |     1 |           1 |    0 |       0 |      0 |
| `mcp`          |     2 |           2 |    0 |       0 |      0 |
| `plugins`      |     1 |           1 |    0 |       0 |      0 |
| `prompts`      |     1 |           1 |    0 |       0 |      0 |
| `protocol`     |     1 |           1 |    0 |       0 |      0 |
| `schema`       |     5 |           5 |    0 |       0 |      0 |
| `security`     |    11 |          11 |    0 |       0 |      0 |
| `skills`       |     1 |           1 |    0 |       0 |      0 |
| `tokens`       |     2 |           2 |    0 |       0 |      0 |
