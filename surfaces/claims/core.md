# Core Contract & Primitives

Canonical error taxonomy, reserved CLI namespaces, tri-schema compilation, response byte budgets, secrets, and SSRF-safe HTTP egress.

| Total | Implemented | Todo | Skipped | Broken |
| ----: | ----------: | ---: | ------: | -----: |
|     6 |           6 |    0 |       0 |      0 |

## Overview

| Status | ID | Title | Source |
| --- | --- | --- | --- |
| [implemented] | [CORE-APP-VALIDATE](#core-app-validate-appvalidate-fails-closed-on-missing-annotations-reserved-cli-collisions-and-credential-input-fields) | App.Validate fails closed on missing annotations, reserved CLI collisions, and credential input fields | [`claim_core_test.go`](../claim_core_test.go) (`TestCoreAppValidateFailClosed`) |
| [implemented] | [CORE-BYTES-AND-FIELDS](#core-bytes-and-fields-responses-enforce-item-and-byte-ceilings-schema-safe-field-masks-unicode-hygiene-and-safe-download-receipts) | Responses enforce item and byte ceilings, schema-safe field masks, Unicode hygiene, and safe download receipts | [`claim_core_test.go`](../claim_core_test.go) (`TestCoreResponseBoundsAndFields`) |
| [implemented] | [CORE-ERR-TAXONOMY](#core-err-taxonomy-all-10-canonical-error-codes-map-deterministically-to-semantic-cli-exit-codes-http-statuses-and-retryability) | All 10 canonical error codes map deterministically to semantic CLI exit codes, HTTP statuses, and retryability | [`claim_core_test.go`](../claim_core_test.go) (`TestCoreErrorTaxonomy`) |
| [implemented] | [CORE-RESERVED-CMDS](#core-reserved-cmds-reserved-top-level-protocol-commands-are-immutable-and-matched-case-insensitively) | Reserved top-level protocol commands are immutable and matched case-insensitively | [`claim_core_test.go`](../claim_core_test.go) (`TestCoreReservedRootCommands`) |
| [implemented] | [CORE-SECRETS-AND-HTTP](#core-secrets-and-http-secrets-logx-redaction-and-httpclient-enforce-toctou-safe-files-ssrf-ip-pinning-and-capped-retries) | Secrets, logx redaction, and httpclient enforce TOCTOU-safe files, SSRF IP pinning, and capped retries | [`claim_core_test.go`](../claim_core_test.go) (`TestCoreSecretsLogxAndHTTPClient`) |
| [implemented] | [CORE-TRI-SCHEMA](#core-tri-schema-operations-compile-once-into-json-schema-2020-12-input-output-and-error-schemas-via-googlejsonschema-go) | Operations compile once into JSON Schema 2020-12 input, output, and error schemas via google/jsonschema-go | [`claim_core_test.go`](../claim_core_test.go) (`TestCoreTriSchemaCompiler`) |

## CORE-APP-VALIDATE: App.Validate fails closed on missing annotations, reserved CLI collisions, and credential input fields

Registration rejects omitted or contradictory safety annotations, domain verbs shadowing reserved root commands, and secret-named fields in operation In structs.

Steps:

- [x] Refuse credential fields in In structs
- [x] Refuse reserved CLI root commands
- [x] Refuse omitted or contradictory safety annotations
- [x] Accept valid operations with explicit annotations and separate DryRunHandler

Metadata:

- Status: [implemented]
- Source: [`claim_core_test.go`](../claim_core_test.go) (`TestCoreAppValidateFailClosed`)
- Tags: `core` `security`

## CORE-BYTES-AND-FIELDS: Responses enforce item and byte ceilings, schema-safe field masks, Unicode hygiene, and safe download receipts

Page[T] truncates cleanly at item boundaries under MaxResponseBytes (64 KiB) with actionable warnings, fields projection keeps outputSchema valid, and binary downloads write via os.Root and emit JSON receipts.

Steps:

- [x] Truncate Page\[T\] cleanly at item boundaries under MaxResponseBytes and strip invisible Unicode
- [x] Write binary download safely via os.Root and emit JSON receipt
- [x] entity: Page
  - [x] accept: trims items at byte budget and clears next_cursor on truncation

Records:

- `download_bytes`: `8`

Metadata:

- Status: [implemented]
- Source: [`claim_core_test.go`](../claim_core_test.go) (`TestCoreResponseBoundsAndFields`)
- Tags: `core` `security` `tokens`
- Diagrams: [Core](diagrams/core.md)

## CORE-ERR-TAXONOMY: All 10 canonical error codes map deterministically to semantic CLI exit codes, HTTP statuses, and retryability

Every canonical UAI error code maps to one stable semantic exit code, RFC 9457 HTTP status, and retryable bit while unrecognized codes fail closed.

Steps:

- [x] Verify ErrorCodes() returns all 10 canonical codes defensively
- [x] Verify exact semantic exit code, HTTP status, and retryability for each code
- [x] entity: FieldError
  - [x] accept: captures structured pointer and safe message
- [x] entity: ErrorEnvelope
  - [x] reject: unknown error codes fail closed to runtime_error

Records:

- `error_code_count`: `10`
- `contract_version`: `0.2`

Metadata:

- Status: [implemented]
- Source: [`claim_core_test.go`](../claim_core_test.go) (`TestCoreErrorTaxonomy`)
- Tags: `cli` `core` `errors` `http`
- Diagrams: [Core](diagrams/core.md)

## CORE-RESERVED-CMDS: Reserved top-level protocol commands are immutable and matched case-insensitively

UAI reserves protocol namespaces at the CLI root so domain operations never shadow api, auth, completion, help, manifest, mcp, prompt, schema, skill, or version.

Steps:

- [x] Verify reserved root list is sorted and defensive
- [x] Verify case-insensitive collision checks and non-reserved domain names

Records:

- `reserved_commands`: `["api","auth","completion","help","manifest","mcp","prompt","schema","skill","version"]`

Metadata:

- Status: [implemented]
- Source: [`claim_core_test.go`](../claim_core_test.go) (`TestCoreReservedRootCommands`)
- Tags: `cli` `core`

## CORE-SECRETS-AND-HTTP: Secrets, logx redaction, and httpclient enforce TOCTOU-safe files, SSRF IP pinning, and capped retries

Secret loading enforces O_NOFOLLOW + 0600 FD checks without implicit stdin fallback, logx recursively redacts groups/URLs/secret values, and httpclient enforces Proxy: nil, TLS 1.2+, RFC 6890/CGNAT/NAT64/metadata blocks, and bounded decompression.

Steps:

- [x] Enforce 0600 + O_NOFOLLOW secret files and explicit-only stdin
  - [x] boundary: Secrets & Bundles
    - [x] accept: reads 0600 regular secret files without implicit stdin fallback
    - [x] reject: rejects wide-mode and symlinked secret files via O_NOFOLLOW
- [x] Enforce SSRF IP blocklist, bounded gzip decompression, and Retry-After cap in httpclient
  - [x] boundary: Upstream API
    - [x] accept: fetches bounded JSON from pinned upstream host
    - [x] reject: blocks private SSRF IPs, gzip decompression bombs, and long Retry-After waits

Metadata:

- Status: [implemented]
- Source: [`claim_core_test.go`](../claim_core_test.go) (`TestCoreSecretsLogxAndHTTPClient`)
- Tags: `core` `security`
- Diagrams: [System](diagrams/system.md)

## CORE-TRI-SCHEMA: Operations compile once into JSON Schema 2020-12 input, output, and error schemas via google/jsonschema-go

Single schema compiler stamps $schema 2020-12, enforces additionalProperties: false on inputs, applies UAI constraint customizers and format validators, and forbids raw input values in field_errors.

Steps:

- [x] Compile input, output, and error schemas with 2020-12 metadata and constraints
- [x] Reject excessive JSON nesting depth

Records:

- `schema_draft`: `https://json-schema.org/draft/2020-12/schema`

Metadata:

- Status: [implemented]
- Source: [`claim_core_test.go`](../claim_core_test.go) (`TestCoreTriSchemaCompiler`)
- Tags: `core` `schema`
