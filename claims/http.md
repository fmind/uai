# Dual HTTP Surfaces (api-agent & api-native)

Stdlib ServeMux + google/jsonschema-go OpenAPI 3.1.0 api-agent discovery stack and opt-in hardened api-native pass-through proxy.

| Total | Implemented | Todo | Skipped | Broken |
| ----: | ----------: | ---: | ------: | -----: |
|     2 |           2 |    0 |       0 |      0 |

## Overview

| Status        | ID                                                                                                                                                              | Title                                                                                                                      | Source                                        |
| ------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------- |
| [implemented] | [HTTP-AGENT-DISCOVERY](#http-agent-discovery-api-agent-emits-openapi-310-rfc-9457-errors-auth-aware-well-known-discovery-and-baseline-security-headers)         | api-agent emits OpenAPI 3.1.0, RFC 9457 errors, auth-aware .well-known discovery, and baseline security headers            | [`claim_http_test.go`](../claim_http_test.go) |
| [implemented] | [HTTP-NATIVE-PROXY](#http-native-proxy-opt-in-api-native-proxy-enforces-pre-mux-raw-path-checks-per-origin-isolation-allowlist-headers-and-zero-auto-redirects) | Opt-in api-native proxy enforces pre-mux raw path checks, per-origin isolation, allowlist headers, and zero auto-redirects | [`claim_http_test.go`](../claim_http_test.go) |

## HTTP-AGENT-DISCOVERY: api-agent emits OpenAPI 3.1.0, RFC 9457 errors, auth-aware .well-known discovery, and baseline security headers

Serves /openapi.json, /schemas/{op}.json, /llms.txt, RFC 9727 api-catalog with profile, Agent Skills Discovery v0.2.0, HTTPMount co-mounting, explicit --public-url, authenticated private no-store caching, and opt-in principal-scoped Idempotency-Key and RateLimit middleware.

Steps:

- [x] Verify pre-auth /health & Server Card vs auth-gated discovery (/openapi.json, RFC 9727, /llms.txt, v0.2.0 archive)
- [x] Verify field masks, RateLimit headers, principal-scoped Idempotency-Key, and Content-Type 415

Records:

- `idempotency_principal_isolated`: `true`

Status: [implemented] | Source: [`claim_http_test.go`](../claim_http_test.go) | Tags: `http` `schema` `security`

## HTTP-NATIVE-PROXY: Opt-in api-native proxy enforces pre-mux raw path checks, per-origin isolation, allowlist headers, and zero auto-redirects

Rejects traversal encodings (%2e, %25, backslash, semicolon) outside ServeMux, isolates multi-origin credentials by prefix, strips Access-Control-Allow-* and Set-Cookie, disables automatic 3xx redirects, sandboxes HTML/SVG, and blocks loopback DNS rebinding and unauthenticated non-loopback credential injection.

Steps:

- [x] Refuse non-loopback bind without inbound AuthVerifier when secrets are injected
- [x] Enforce per-origin secret isolation, header scrubbing, HTML sandboxing, redirect stripping, and pre-mux traversal rejection

Records:

- `proxy_invariants_verified`: `true`

Status: [implemented] | Source: [`claim_http_test.go`](../claim_http_test.go) | Tags: `http` `proxy` `security`
