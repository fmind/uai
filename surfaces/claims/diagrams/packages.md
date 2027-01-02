# Packages

See [Claims](../README.md) and [CONTEXT.md](../CONTEXT.md).

## UAI Multi-Module Package Architecture

Metadata:

- Packages: 21
- Direct imports: 65 (40 shown after transitive reduction)
- External deps: 18
- Proven by: [ARCH-WORKSPACE-DAG](../architecture.md#arch-workspace-dag-root-surfaces-and-cmduai-form-one-strict-acyclic-layer-dag-with-isolated-third-party-dependencies) ([`claim_architecture_test.go`](../../claim_architecture_test.go))
- Verified policies:
  - `forbid deps . -> go.yaml.in/yaml/v4/...`
  - `forbid external in logx`
  - `forbid surfaces/httpapi -> surfaces/mcp`
  - `scoped external dependencies`
  - `strict acyclic layers`
- Skipped directories: `tools`

```mermaid
flowchart TB
  accTitle: UAI Multi-Module Package Architecture
  accDescr: Transitive reduction of the verified acyclic Go package dependency graph.
  surfaces_examples_local["L5: surfaces/examples/local"]
  surfaces_examples_portal["L5: surfaces/examples/portal"]
  surfaces_examples_quickstart["L5: surfaces/examples/quickstart"]
  surfaces_uaitest["L5: surfaces/uaitest"]
  cmd_uai["L4: cmd/uai"]
  surfaces["L4: surfaces"]
  surfaces_cli["L3: surfaces/cli"]
  surfaces_httpapi["L3: surfaces/httpapi"]
  surfaces_mcp["L3: surfaces/mcp"]
  auth["L2: auth"]
  skill["L2: skill"]
  surfaces_httpsec["L2: surfaces/httpsec"]
  cliclient["L1: cliclient"]
  httpclient["L1: httpclient"]
  internal_safefs["L1: internal/safefs"]
  manifest["L1: manifest"]
  prompt["L1: prompt"]
  secrets["L1: secrets"]
  root_pkg["L0: root (.)"]
  internal_safeyaml["L0: internal/safeyaml"]
  logx["L0: logx"]
  surfaces_examples_local --> surfaces
  surfaces_examples_portal --> surfaces
  surfaces_examples_quickstart --> surfaces
  surfaces_uaitest --> surfaces
  cmd_uai --> manifest
  cmd_uai --> prompt
  cmd_uai --> skill
  cmd_uai --> surfaces_httpsec
  surfaces --> auth
  surfaces --> surfaces_cli
  surfaces --> surfaces_httpapi
  surfaces --> surfaces_mcp
  surfaces_cli --> manifest
  surfaces_cli --> prompt
  surfaces_cli --> secrets
  surfaces_cli --> skill
  surfaces_cli --> surfaces_httpsec
  surfaces_httpapi --> logx
  surfaces_httpapi --> prompt
  surfaces_httpapi --> skill
  surfaces_httpapi --> surfaces_httpsec
  surfaces_mcp --> logx
  surfaces_mcp --> manifest
  surfaces_mcp --> prompt
  surfaces_mcp --> skill
  surfaces_mcp --> surfaces_httpsec
  auth --> httpclient
  auth --> internal_safefs
  auth --> logx
  skill --> internal_safefs
  skill --> internal_safeyaml
  surfaces_httpsec --> httpclient
  cliclient --> root_pkg
  httpclient --> root_pkg
  internal_safefs --> root_pkg
  manifest --> root_pkg
  prompt --> root_pkg
  prompt --> internal_safeyaml
  secrets --> root_pkg
  secrets --> logx
```

| Layer | Package | Description |
| --- | --- | --- |
| L5 (Conformance & Examples) | `surfaces/examples/local` | Command local demonstrates a non-HTTP, closed-world UAI adapter wrapping a local os.Root-confined JSON note store with LocalReadOnly, LocalMutating, and DryRun preview (&lt;tool>_dry_run in MCP). |
| L5 (Conformance & Examples) | `surfaces/examples/portal` | Command portal demonstrates a LocalOnly UAI adapter wrapping a private JSON web portal (modeled after an URSSAF-style declarations & attestations portal) without browser computer use: human authenticates once via `auth login --cookie-stdin`, sessions persist 0600 via os.Root, reads call private JSON XHR endpoints directly over SSRF-pinned httpclient with CookieJar, PDF attestations... \[truncated\] |
| L5 (Conformance & Examples) | `surfaces/examples/quickstart` | Command quickstart is a minimal UAI adapter projecting one typed Go operation across CLI, MCP (stdio + stateless Streamable HTTP), curated HTTP api-agent (OpenAPI 3.1.0, /llms.txt, .well-known), and embedded Skills. |
| L5 (Conformance & Examples) | `surfaces/uaitest` | Package uaitest provides reusable black-box conformance helpers for downstream UAI repositories, verifying pure Go SDK isolation, CLI contracts, live MCP 2026-07-28 and 2025-11-25 client matrices, curated api-agent discovery, and zero-drift manifests with minimal test boilerplate. |
| L4 (Composition & CLI Tool) | `cmd/uai` | Command uai scaffolds and verifies Universal Agent Interface (UAI) projects targeting pure Go SDKs, agent-first CLIs, stateless MCP, curated HTTP api-agent, Agent Skills, Prompts, and Agent Plugins 1.1.0. |
| L4 (Composition & CLI Tool) | `surfaces` | Package surfaces composes UAI's out-of-the-box surface stack (agent-first CLI, MCP stdio/stateless HTTP, curated HTTP api-agent, and optional local auth session management) while keeping core uai free of transport bloat. |
| L3 (Protocol Surfaces) | `surfaces/cli` | Package cli owns the unified urfave/cli/v3 binary entrypoint, signal and semantic exit-code mapping, safe XDG configuration loading (never implicit CWD), the pluggable Surface registry with parent-group command merging, and the built-in agent-first CLI domain, schema, manifest, skill, and prompt groups. |
| L3 (Protocol Surfaces) | `surfaces/httpapi` | Package httpapi implements UAI's curated agent HTTP surface directly on Go stdlib net/http.ServeMux and google/jsonschema-go (OpenAPI 3.1.0, RFC 9457 Problem Details, /llms.txt, .well-known discovery, and pluggable HTTPMount) with zero urfave/cli/v3 dependency. |
| L3 (Protocol Surfaces) | `surfaces/mcp` | Package mcp projects a uai.App into a standards-compliant Model Context Protocol (MCP) server using github.com/modelcontextprotocol/go-sdk, tracking MCP 2026-07-28 alongside 2025-11-25 negotiation across stdio and Streamable HTTP modes with zero urfave/cli/v3 dependency. |
| L2 (Auth, Skills & HTTP Security) | `auth` | Package auth provides SSRF-pinned outbound authentication primitives for UAI adapters: OAuth2 client_credentials, OAuth2 Authorization Code with PKCE S256 and refresh tokens, and os.Root-confined 0600 local session storage for both official OAuth2 APIs and single-user local web portal sessions. |
| L2 (Auth, Skills & HTTP Security) | `skill` | Package skill loads, validates, serves, archives, and safely exports an embedded Agent Skills bundle (skills/&lt;slug>/SKILL.md + references/assets/scripts) following agentskills.io and Agent Skills Discovery RFC v0.2.0. |
| L2 (Auth, Skills & HTTP Security) | `surfaces/httpsec` | Package httpsec provides shared fail-closed HTTP security middlewares, unified OAuth 2.1 JWT/JWKS authentication, and shared ServerConfig used across mcp, httpapi, and custom UAI protocol surfaces. |
| L1 (Runtime & Manifest Primitives) | `cliclient` | Package cliclient executes Universal Agent Interface (UAI) CLI binaries from Go hosts with an allowlisted environment, bounded stdout/stderr reads, JSON decoding, and canonical UAI exit-code and ErrorEnvelope classification. |
| L1 (Runtime & Manifest Primitives) | `httpclient` | Package httpclient provides an SSRF-hardened net/http client with explicit timeouts, Proxy: nil default, TLS 1.2+, connect-time IP pinning, manual same-origin redirect validation, bounded decompression, and capped retries. |
| L1 (Runtime & Manifest Primitives) | `internal/safefs` | Package safefs provides shared os.Root-confined, symlink-safe atomic file writes and bounded reads used across UAI core, skill export, CLI manifests, and cmd/uai scaffolding/verification. |
| L1 (Runtime & Manifest Primitives) | `manifest` | Package manifest deterministically generates and validates Agent Plugins 1.1.0 (plugin.json, mcp.json) and MCP Registry (server.json) manifests directly from uai.App. |
| L1 (Runtime & Manifest Primitives) | `prompt` | Package prompt loads, validates, and safely renders embedded prompts/*.md templates over map\[string\]string data with JSON Schema 2020-12 validation. |
| L1 (Runtime & Manifest Primitives) | `secrets` | Package secrets resolves credentials safely from environment variables, TOCTOU-checked 0600 XDG secret files, pluggable SecretProvider hooks, or explicit opt-in stdin flags — never from CLI flags or implicit stdin. |
| L0 (Core Contract) | `.` | Package uai provides the core contract primitives for Universal Agent Interfaces (UAI): a lean Go framework for wrapping external APIs and tools once and projecting them across a Go SDK, agent-first CLI, MCP server, dual HTTP API, Agent Skill, Prompt library, and Agent Plugin. |
| L0 (Core Contract) | `internal/safeyaml` | Package safeyaml provides hardened go.yaml.in/yaml/v4 parsing enforcing depth limits, disabled aliases, single-document streams, unique mapping keys, and total node caps. |
| L0 (Core Contract) | `logx` | Package logx provides stderr-only log/slog handlers with mandatory recursive redaction of sensitive attribute keys, URL credentials/queries, and registered secret values. |

### External Dependencies

| Package             | External Import                                  |
| ------------------- | ------------------------------------------------ |
| `surfaces/uaitest`  | `github.com/modelcontextprotocol/go-sdk/mcp`     |
| `cmd/uai`           | `github.com/modelcontextprotocol/go-sdk/mcp`     |
| `cmd/uai`           | `github.com/urfave/cli/v3`                       |
| `surfaces`          | `github.com/urfave/cli/v3`                       |
| `surfaces/cli`      | `github.com/google/jsonschema-go/jsonschema`     |
| `surfaces/cli`      | `github.com/urfave/cli/v3`                       |
| `surfaces/cli`      | `golang.org/x/term`                              |
| `surfaces/httpapi`  | `github.com/google/jsonschema-go/jsonschema`     |
| `surfaces/mcp`      | `github.com/google/jsonschema-go/jsonschema`     |
| `surfaces/mcp`      | `github.com/modelcontextprotocol/go-sdk/auth`    |
| `surfaces/mcp`      | `github.com/modelcontextprotocol/go-sdk/jsonrpc` |
| `surfaces/mcp`      | `github.com/modelcontextprotocol/go-sdk/mcp`     |
| `surfaces/httpsec`  | `github.com/golang-jwt/jwt/v5`                   |
| `prompt`            | `github.com/google/jsonschema-go/jsonschema`     |
| `.`                 | `github.com/google/jsonschema-go/jsonschema`     |
| `internal/safeyaml` | `go.yaml.in/yaml/v4`                             |
| `internal/safeyaml` | `go.yaml.in/yaml/v4/plugin/aliasdata`            |
| `internal/safeyaml` | `go.yaml.in/yaml/v4/plugin/loaderlimits`         |
