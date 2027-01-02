# HTTP

See [Claims](../README.md) and [CONTEXT.md](../CONTEXT.md).

## Sequences

### Agent HTTP discovery and invocation

```mermaid
sequenceDiagram
  accTitle: Agent HTTP discovery and invocation
  accDescr: Single-branch runtime messages captured from real execution in passing claims.
  participant Agent
  participant UAI_HTTP as UAI HTTP
  Agent->>+UAI_HTTP: GET /health
  UAI_HTTP-->>Agent: 200 application/json
  deactivate UAI_HTTP
  Agent->>+UAI_HTTP: GET /.well-known/mcp/server-card.json
  UAI_HTTP-->>Agent: 200 application/mcp-server-card+json
  deactivate UAI_HTTP
  Agent->>+UAI_HTTP: GET /openapi.json
  UAI_HTTP--xAgent: 401 application/problem+json
  deactivate UAI_HTTP
  Agent->>+UAI_HTTP: GET /openapi.json
  UAI_HTTP-->>Agent: 200 application/openapi+json
  deactivate UAI_HTTP
  Agent->>+UAI_HTTP: GET /v1/datasets
  UAI_HTTP-->>Agent: 200 application/json
  deactivate UAI_HTTP
```

Metadata:

- Participants: `Agent`, `UAI HTTP`
- Messages: 10
- Errors observed: 1
- Proven by: [HTTP-AGENT-DISCOVERY](../http.md#http-agent-discovery-api-agent-emits-openapi-310-rfc-9457-errors-auth-aware-well-known-discovery-and-baseline-security-headers) ([`claim_http_test.go`](../../claim_http_test.go))
