# MCP Surface (2026-07-28 & 2025-11-25)

Official modelcontextprotocol/go-sdk projection across stdio and Streamable HTTP modes with OAuth 2.1 RS security and validated structuredContent.

| Total | Implemented | Todo | Skipped | Broken |
| ----: | ----------: | ---: | ------: | -----: |
|     2 |           2 |    0 |       0 |      0 |

## Overview

| Status        | ID                                                                                                                                                                            | Title                                                                                                                      | Source                                      |
| ------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------- |
| [implemented] | [MCP-SECURITY-AND-OUTPUT](#mcp-security-and-output-mcp-enforces-hostoriginget-guards-oauth-21-rs-checks-mutation-dispatch-gates-and-outputschema-validation)                  | MCP enforces Host/Origin/GET guards, OAuth 2.1 RS checks, mutation dispatch gates, and outputSchema validation             | [`claim_mcp_test.go`](../claim_mcp_test.go) |
| [implemented] | [MCP-TRANSPORTS-AND-MODES](#mcp-transports-and-modes-mcp-supports-stdio-stateless-json-streamable-sse-and-opt-in-principal-bound-stateful-http-without-legacy-2024-11-05-sse) | MCP supports stdio, stateless-json, streamable-sse, and opt-in principal-bound stateful HTTP without legacy 2024-11-05 SSE | [`claim_mcp_test.go`](../claim_mcp_test.go) |

## MCP-SECURITY-AND-OUTPUT: MCP enforces Host/Origin/GET guards, OAuth 2.1 RS checks, mutation dispatch gates, and outputSchema validation

Remote HTTP MCP enforces Host/Origin/Sec-Fetch-Site (including GET), pinned JWT alg/iss/RFC 9207/aud/RFC 8707/scopes, --allow-mutations in both tools/list and tools/call, validated structuredContent, skill:// resources, MCP prompts, and Server Cards.

Steps:

- [x] Verify read-only default blocks mutating tool in list and call, skill:// resources, prompts, and Server Card
- [x] Enforce OAuth 2.1 RS alg/iss/aud/scope checks, non-loopback bind gate, and Host/Origin defense

Records:

- `oauth_rs_and_guards_verified`: `true`

Status: [implemented] | Source: [`claim_mcp_test.go`](../claim_mcp_test.go) | Tags: `mcp` `schema` `security`

## MCP-TRANSPORTS-AND-MODES: MCP supports stdio, stateless-json, streamable-sse, and opt-in principal-bound stateful HTTP without legacy 2024-11-05 SSE

Live client conformance tests verify 2026-07-28 (server/discover, Mcp-Method/Mcp-Name, stateless-json, streamable-sse with cleared write deadlines) and 2025-11-25 (initialize, opt-in principal-bound Mcp-Session-Id and EventStore).

Steps:

- [x] Verify live MCP client over stateless-json HTTP (2026-07-28 & 2025-11-25) and 405 on GET
- [x] Verify live MCP client over streamable-sse HTTP (2026-07-28 & 2025-11-25) with cleared short WriteTimeout
- [x] Verify opt-in stateful HTTP mode binds Mcp-Session-Id strictly to authenticated principal

Records:

- `stateless_json_versions_verified`: `["2026-07-28","2025-11-25"]`
- `streamable_sse_verified`: `true`
- `stateful_principal_bound`: `true`

Status: [implemented] | Source: [`claim_mcp_test.go`](../claim_mcp_test.go) | Tags: `mcp` `protocol`
