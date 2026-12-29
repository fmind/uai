# Claims

See [CONTEXT.md](CONTEXT.md) for background context and agreed assumptions.

| Total | Implemented | Todo | Skipped | Broken |
| ----: | ----------: | ---: | ------: | -----: |
|    15 |          15 |    0 |       0 |      0 |

## Modules

| Module                                                 | Summary                                                                                                                                      | Total | Implemented | Todo | Skipped | Broken |
| ------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------- | ----: | ----------: | ---: | ------: | -----: |
| [Skills, Prompts & Generated Manifests](bundles.md)    | Embedded single-skill bundles, parameterized prompt templates, and deterministic Agent Plugin and MCP Registry manifests.                    |     3 |           3 |    0 |       0 |      0 |
| [Agent-First CLI Surface](cli.md)                      | Deterministic JSON stdout, NDJSON streaming, runtime schema introspection, input AST merging, dry-run safety, and non-hijackable config p... |     2 |           2 |    0 |       0 |      0 |
| [Core Contract & Primitives](core.md)                  | Canonical error taxonomy, reserved CLI namespaces, tri-schema compilation, response byte budgets, secrets, and SSRF-safe HTTP egress.        |     6 |           6 |    0 |       0 |      0 |
| [Dual HTTP Surfaces (api-agent & api-native)](http.md) | Stdlib ServeMux + google/jsonschema-go OpenAPI 3.1.0 api-agent discovery stack and opt-in hardened api-native pass-through proxy.            |     2 |           2 |    0 |       0 |      0 |
| [MCP Surface (2026-07-28 & 2025-11-25)](mcp.md)        | Official modelcontextprotocol/go-sdk projection across stdio and Streamable HTTP modes with OAuth 2.1 RS security and validated structure... |     2 |           2 |    0 |       0 |      0 |

## Tags

| Tag        | Total | Implemented | Todo | Skipped | Broken |
| ---------- | ----: | ----------: | ---: | ------: | -----: |
| `cli`      |     4 |           4 |    0 |       0 |      0 |
| `core`     |     6 |           6 |    0 |       0 |      0 |
| `errors`   |     1 |           1 |    0 |       0 |      0 |
| `http`     |     3 |           3 |    0 |       0 |      0 |
| `manifest` |     1 |           1 |    0 |       0 |      0 |
| `mcp`      |     2 |           2 |    0 |       0 |      0 |
| `plugins`  |     1 |           1 |    0 |       0 |      0 |
| `prompts`  |     1 |           1 |    0 |       0 |      0 |
| `protocol` |     1 |           1 |    0 |       0 |      0 |
| `proxy`    |     1 |           1 |    0 |       0 |      0 |
| `schema`   |     5 |           5 |    0 |       0 |      0 |
| `security` |    10 |          10 |    0 |       0 |      0 |
| `skills`   |     1 |           1 |    0 |       0 |      0 |
| `tokens`   |     2 |           2 |    0 |       0 |      0 |
