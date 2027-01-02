# System

See [Claims](../README.md) and [CONTEXT.md](../CONTEXT.md).

## Boundaries

```mermaid
flowchart LR
  accTitle: System boundaries
  accDescr: Runtime-verified inbound actors, external services, and data stores grounded in passing claims.
  system["uai"]
  in_Agent_Shell(["Agent / Shell"])
  in_Agent_Shell -->|"CLI"| system
  in_HTTP_Agent_Client(["HTTP Agent / Client"])
  in_HTTP_Agent_Client -->|"Curated HTTP API (HTTP / OpenAPI 3.1)"| system
  in_MCP_Client(["MCP Client"])
  in_MCP_Client -->|"MCP Server (stdio / Streamable HTTP)"| system
  ext_External_Service["External Service"]
  system -.->|"Upstream API (HTTPS (SSRF-pinned))"| ext_External_Service
  store_Local_Filesystem[("Local Filesystem")]
  system -->|"Secrets and Bundles (os.Root / 0600)"| store_Local_Filesystem
  style ext_External_Service fill:none,stroke-dasharray:5 3
```

| Kind | Name | Peer | Transport | Proven by |
| --- | --- | --- | --- | --- |
| `inbound` | CLI | Agent / Shell | `CLI` | [CLI-JSON-AND-STREAMS](../cli.md#cli-json-and-streams-cli-emits-compact-deterministic-json-by-default-on-stdout-and-redacted-errorsslog-on-stderr), [CLI-SCHEMA-AND-INPUT](../cli.md#cli-schema-and-input-cli-exposes-runtime-schema-introspection-json-ast-flag-merging-dry-run-previews-and-safe-xdg-config) |
| `inbound` | Curated HTTP API | HTTP Agent / Client | `HTTP / OpenAPI 3.1` | [HTTP-AGENT-DISCOVERY](../http.md#http-agent-discovery-api-agent-emits-openapi-310-rfc-9457-errors-auth-aware-well-known-discovery-and-baseline-security-headers), [HTTP-LOCAL-ONLY-AND-STATUS](../http.md#http-local-only-and-status-api-agent-refuses-localonly-apps-emits-openapi-bearerauth-strictly-from-inbound-authverifier-and-honors-responsemetastatuscode) |
| `inbound` | MCP Server | MCP Client | `stdio / Streamable HTTP` | [MCP-SECURITY-AND-OUTPUT](../mcp.md#mcp-security-and-output-mcp-enforces-hostoriginget-guards-oauth-21-rs-checks-mutation-dispatch-gates-and-outputschema-validation), [MCP-TRANSPORTS-AND-MODES](../mcp.md#mcp-transports-and-modes-mcp-supports-stdio-stateless-json-streamable-sse-and-opt-in-principal-bound-stateful-http-without-legacy-2024-11-05-sse) |
| `outbound` | Upstream API | External Service | `HTTPS (SSRF-pinned)` | [CORE-SECRETS-AND-HTTP](../core.md#core-secrets-and-http-secrets-logx-redaction-and-httpclient-enforce-toctou-safe-files-ssrf-ip-pinning-and-capped-retries) |
| `store` | Secrets & Bundles | Local Filesystem | `os.Root / 0600` | [SKILL-EMBED-AND-EXPORT](../bundles.md#skill-embed-and-export-skills-embed-without-dotfiles-pass-yamlbudgetunicode-checks-build-v020-archives-and-export-safely-via-osroot), [CORE-SECRETS-AND-HTTP](../core.md#core-secrets-and-http-secrets-logx-redaction-and-httpclient-enforce-toctou-safe-files-ssrf-ip-pinning-and-capped-retries) |

### Verified Rules

| Boundary          | Kind     | Rule                                                                                                                         |
| ----------------- | -------- | ---------------------------------------------------------------------------------------------------------------------------- |
| CLI               | `accept` | emits compact deterministic JSON and bounded NDJSON streams on stdout                                                        |
| CLI               | `reject` | blocks destructive writes without --yes, oversized/null --input, --secret-stdin with --input -, and YAML alias configs       |
| Curated HTTP API  | `accept` | serves OpenAPI 3.1.0, RFC 9727 catalog, and authenticated operations                                                         |
| Curated HTTP API  | `reject` | refuses LocalOnly apps from exposing network HTTP surfaces                                                                   |
| Curated HTTP API  | `reject` | rejects unauthenticated discovery, invalid Content-Type, negative max_bytes, and mismatched idempotency with RFC 9457 errors |
| MCP Server        | `accept` | serves stateless-json and streamable-sse MCP (2026-07-28 and 2025-11-25)                                                     |
| MCP Server        | `reject` | enforces OAuth 2.1 RS checks, Host/Origin guards, and read-only mutation gates                                               |
| MCP Server        | `reject` | rejects stateful mode and non-loopback LocalOnly HTTP binds                                                                  |
| Upstream API      | `accept` | fetches bounded JSON from pinned upstream host                                                                               |
| Upstream API      | `reject` | blocks private SSRF IPs, gzip decompression bombs, and long Retry-After waits                                                |
| Secrets & Bundles | `accept` | reads 0600 regular secret files without implicit stdin fallback                                                              |
| Secrets & Bundles | `reject` | refuses path traversal and O_EXCL overwrite on skill exports                                                                 |
| Secrets & Bundles | `reject` | rejects wide-mode and symlinked secret files via O_NOFOLLOW                                                                  |
