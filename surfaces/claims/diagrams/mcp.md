# MCP

See [Claims](../README.md) and [CONTEXT.md](../CONTEXT.md).

## Sequences

### Stateless MCP Streamable HTTP flow

```mermaid
sequenceDiagram
  accTitle: Stateless MCP Streamable HTTP flow
  accDescr: Single-branch runtime messages captured from real execution in passing claims.
  participant MCP_Client as MCP Client
  participant UAI_MCP as UAI MCP
  MCP_Client->>+UAI_MCP: GET /mcp
  UAI_MCP--xMCP_Client: 405 text/plain
  deactivate UAI_MCP
  MCP_Client->>+UAI_MCP: MCP server/discover
  UAI_MCP-->>MCP_Client: 200 application/json
  deactivate UAI_MCP
  MCP_Client->>+UAI_MCP: MCP tools/call
  UAI_MCP-->>MCP_Client: 200 application/json
  deactivate UAI_MCP
```

Metadata:

- Participants: `MCP Client`, `UAI MCP`
- Messages: 6
- Errors observed: 1
- Proven by: [MCP-TRANSPORTS-AND-MODES](../mcp.md#mcp-transports-and-modes-mcp-supports-stdio-stateless-json-streamable-sse-and-opt-in-principal-bound-stateful-http-without-legacy-2024-11-05-sse) ([`claim_mcp_test.go`](../../claim_mcp_test.go))
