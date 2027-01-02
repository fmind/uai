# Core

See [Claims](../README.md) and [CONTEXT.md](../CONTEXT.md).

## Entities

```mermaid
erDiagram
  accTitle: Core entities
  accDescr: Verified domain entities, proven keys, and relationships grounded in passing claims.
  DryRunResult ||--o{ DryRunAction : "planned actions"
  ErrorEnvelope ||--o{ FieldError : "field errors"
  DryRunAction {
    string action
    string target
    string summary
    string impact
  }
  DryRunResult {
    bool dry_run
    string[] warnings
  }
  ErrorEnvelope {
    string error_code
    string message
    bool retryable
    string hint
    int retry_after_ms
  }
  FieldError {
    string pointer
    string message
  }
  Page {
    string[] items
    int limit
    bool truncated
    int total "nullable"
    string next_cursor
    string[] warnings
  }
```

| Entity | Description | Proven by |
| --- | --- | --- |
| `DryRunAction` | One planned side effect inside a dry-run preview | [CLI-SCHEMA-AND-INPUT](../cli.md#cli-schema-and-input-cli-exposes-runtime-schema-introspection-json-ast-flag-merging-dry-run-previews-and-safe-xdg-config) |
| `DryRunResult` | Canonical dry-run preview envelope for mutating operations | [CLI-SCHEMA-AND-INPUT](../cli.md#cli-schema-and-input-cli-exposes-runtime-schema-introspection-json-ast-flag-merging-dry-run-previews-and-safe-xdg-config) |
| `ErrorEnvelope` | Canonical wire error envelope shared across CLI, MCP, and HTTP | [CORE-ERR-TAXONOMY](../core.md#core-err-taxonomy-all-10-canonical-error-codes-map-deterministically-to-semantic-cli-exit-codes-http-statuses-and-retryability) |
| `FieldError` | JSON Pointer validation failure without echoing untrusted values | [CORE-ERR-TAXONOMY](../core.md#core-err-taxonomy-all-10-canonical-error-codes-map-deterministically-to-semantic-cli-exit-codes-http-statuses-and-retryability) |
| `Page` | Canonical byte-bounded paginated list envelope | [CORE-BYTES-AND-FIELDS](../core.md#core-bytes-and-fields-responses-enforce-item-and-byte-ceilings-schema-safe-field-masks-unicode-hygiene-and-safe-download-receipts) |

### Verified Constraints

| Entity          | Fields                              | Kind     | Rule                                                            |
| --------------- | ----------------------------------- | -------- | --------------------------------------------------------------- |
| `DryRunAction`  | `action`, `target`                  | `accept` | describes destructive side effects safely before execution      |
| `DryRunResult`  | `dry_run`                           | `accept` | returns dry_run=true with planned actions                       |
| `ErrorEnvelope` | `error_code`                        | `reject` | unknown error codes fail closed to runtime_error                |
| `FieldError`    | `message`, `pointer`                | `accept` | captures structured pointer and safe message                    |
| `Page`          | `items`, `next_cursor`, `truncated` | `accept` | trims items at byte budget and clears next_cursor on truncation |
