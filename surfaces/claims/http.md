# Curated HTTP Surface (api-agent)

Stdlib ServeMux + google/jsonschema-go OpenAPI 3.1.0 api-agent discovery stack, RFC 9457 Problem Details, and fail-closed LocalOnly guards.

| Total | Implemented | Todo | Skipped | Broken |
| ----: | ----------: | ---: | ------: | -----: |
|     2 |           2 |    0 |       0 |      0 |

## Overview

| Status | ID | Title | Source |
| --- | --- | --- | --- |
| [implemented] | [HTTP-AGENT-DISCOVERY](#http-agent-discovery-api-agent-emits-openapi-310-rfc-9457-errors-auth-aware-well-known-discovery-and-baseline-security-headers) | api-agent emits OpenAPI 3.1.0, RFC 9457 errors, auth-aware .well-known discovery, and baseline security headers | [`claim_http_test.go`](../claim_http_test.go) (`TestHTTPAgentDiscoveryAndHardening`) |
| [implemented] | [HTTP-LOCAL-ONLY-AND-STATUS](#http-local-only-and-status-api-agent-refuses-localonly-apps-emits-openapi-bearerauth-strictly-from-inbound-authverifier-and-honors-responsemetastatuscode) | api-agent refuses LocalOnly apps, emits OpenAPI bearerAuth strictly from inbound AuthVerifier, and honors ResponseMeta.StatusCode | [`claim_http_test.go`](../claim_http_test.go) (`TestHTTPLocalOnlyAndCustomStatusCode`) |

## HTTP-AGENT-DISCOVERY: api-agent emits OpenAPI 3.1.0, RFC 9457 errors, auth-aware .well-known discovery, and baseline security headers

Serves /openapi.json, /schemas/{op}.json, /llms.txt, RFC 9727 api-catalog with profile, Agent Skills Discovery v0.2.0, HTTPMount co-mounting, explicit --public-url, authenticated private no-store caching, and opt-in principal-scoped Idempotency-Key and RateLimit middleware.

Steps:

- [x] boundary: Curated HTTP API
  - [x] accept: serves OpenAPI 3.1.0, RFC 9727 catalog, and authenticated operations
  - [x] reject: rejects unauthenticated discovery, invalid Content-Type, negative max_bytes, and mismatched idempotency with RFC 9457 errors

Metadata:

- Status: [implemented]
- Source: [`claim_http_test.go`](../claim_http_test.go) (`TestHTTPAgentDiscoveryAndHardening`)
- Tags: `http` `schema` `security`
- Diagrams: [HTTP](diagrams/http.md), [System](diagrams/system.md)

## HTTP-LOCAL-ONLY-AND-STATUS: api-agent refuses LocalOnly apps, emits OpenAPI bearerAuth strictly from inbound AuthVerifier, and honors ResponseMeta.StatusCode

Prevents accidental HTTP exposure of single-user LocalOnly session adapters, keeps outbound secret specs from emitting false OpenAPI bearerAuth, and supports 201/202/204 status codes via ResponseMeta.

Steps:

- [x] boundary: Curated HTTP API
  - [x] reject: refuses LocalOnly apps from exposing network HTTP surfaces
- [x] Verify ResponseMeta.StatusCode 201 Created and inbound-only OpenAPI bearerAuth

Metadata:

- Status: [implemented]
- Source: [`claim_http_test.go`](../claim_http_test.go) (`TestHTTPLocalOnlyAndCustomStatusCode`)
- Tags: `http` `security`
- Diagrams: [System](diagrams/system.md)
