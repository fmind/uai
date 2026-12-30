# Curated HTTP Surface (api-agent)

Stdlib ServeMux + google/jsonschema-go OpenAPI 3.1.0 api-agent discovery stack, RFC 9457 Problem Details, and fail-closed LocalOnly guards.

| Total | Implemented | Todo | Skipped | Broken |
| ----: | ----------: | ---: | ------: | -----: |
|     2 |           2 |    0 |       0 |      0 |

## Overview

| Status        | ID                                                                                                                                                                                       | Title                                                                                                                             | Source                                        |
| ------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------- |
| [implemented] | [HTTP-AGENT-DISCOVERY](#http-agent-discovery-api-agent-emits-openapi-310-rfc-9457-errors-auth-aware-well-known-discovery-and-baseline-security-headers)                                  | api-agent emits OpenAPI 3.1.0, RFC 9457 errors, auth-aware .well-known discovery, and baseline security headers                   | [`claim_http_test.go`](../claim_http_test.go) |
| [implemented] | [HTTP-LOCAL-ONLY-AND-STATUS](#http-local-only-and-status-api-agent-refuses-localonly-apps-emits-openapi-bearerauth-strictly-from-inbound-authverifier-and-honors-responsemetastatuscode) | api-agent refuses LocalOnly apps, emits OpenAPI bearerAuth strictly from inbound AuthVerifier, and honors ResponseMeta.StatusCode | [`claim_http_test.go`](../claim_http_test.go) |

## HTTP-AGENT-DISCOVERY: api-agent emits OpenAPI 3.1.0, RFC 9457 errors, auth-aware .well-known discovery, and baseline security headers

Serves /openapi.json, /schemas/{op}.json, /llms.txt, RFC 9727 api-catalog with profile, Agent Skills Discovery v0.2.0, HTTPMount co-mounting, explicit --public-url, authenticated private no-store caching, and opt-in principal-scoped Idempotency-Key and RateLimit middleware.

Steps:

- [x] Verify pre-auth /health & Server Card vs auth-gated discovery (/openapi.json, RFC 9727, /llms.txt, v0.2.0 archive)
- [x] Verify field masks, RateLimit headers, principal-scoped Idempotency-Key, and Content-Type 415

Records:

- `idempotency_principal_isolated`: `true`

Status: [implemented] | Source: [`claim_http_test.go`](../claim_http_test.go) | Tags: `http` `schema` `security`

## HTTP-LOCAL-ONLY-AND-STATUS: api-agent refuses LocalOnly apps, emits OpenAPI bearerAuth strictly from inbound AuthVerifier, and honors ResponseMeta.StatusCode

Prevents accidental HTTP exposure of single-user LocalOnly session adapters, keeps outbound secret specs from emitting false OpenAPI bearerAuth, and supports 201/202/204 status codes via ResponseMeta.

Steps:

- [x] Refuse api-agent handler construction for LocalOnly apps
- [x] Verify ResponseMeta.StatusCode 201 Created and inbound-only OpenAPI bearerAuth

Records:

- `local_only_and_status_verified`: `true`

Status: [implemented] | Source: [`claim_http_test.go`](../claim_http_test.go) | Tags: `http` `security`
