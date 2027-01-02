# Agent-First CLI Surface

Deterministic JSON stdout, NDJSON streaming, runtime schema introspection, input AST merging, dry-run safety, and non-hijackable config precedence.

| Total | Implemented | Todo | Skipped | Broken |
| ----: | ----------: | ---: | ------: | -----: |
|     2 |           2 |    0 |       0 |      0 |

## Overview

| Status | ID | Title | Source |
| --- | --- | --- | --- |
| [implemented] | [CLI-JSON-AND-STREAMS](#cli-json-and-streams-cli-emits-compact-deterministic-json-by-default-on-stdout-and-redacted-errorsslog-on-stderr) | CLI emits compact deterministic JSON by default on stdout and redacted errors/slog on stderr | [`claim_cli_test.go`](../claim_cli_test.go) (`TestCLIJSONDefaultAndStreams`) |
| [implemented] | [CLI-SCHEMA-AND-INPUT](#cli-schema-and-input-cli-exposes-runtime-schema-introspection-json-ast-flag-merging-dry-run-previews-and-safe-xdg-config) | CLI exposes runtime schema introspection, JSON-AST flag merging, dry-run previews, and safe XDG config | [`claim_cli_test.go`](../claim_cli_test.go) (`TestCLISchemaInputAndConfigSafety`) |

## CLI-JSON-AND-STREAMS: CLI emits compact deterministic JSON by default on stdout and redacted errors/slog on stderr

Default stdout never auto-flips on TTY, supports --pretty, --format text, and bounded --jsonl (--max-pages), maps EPIPE to exit 0, and maps SIGINT/SIGTERM to 130/143.

Steps:

- [x] boundary: CLI
  - [x] accept: emits compact deterministic JSON and bounded NDJSON streams on stdout

Records:

- `jsonl_items_streamed`: `3`

Metadata:

- Status: [implemented]
- Source: [`claim_cli_test.go`](../claim_cli_test.go) (`TestCLIJSONDefaultAndStreams`)
- Tags: `cli` `tokens`
- Diagrams: [System](diagrams/system.md)

## CLI-SCHEMA-AND-INPUT: CLI exposes runtime schema introspection, JSON-AST flag merging, dry-run previews, and safe XDG config

schema [op] emits full JSON Schema 2020-12 contracts, --input merges with flags before validation under 1 MiB/depth-64 caps, --dry-run invokes DryRunHandler, --secret-stdin rejects --input -, and CWD configs are never auto-loaded.

Steps:

- [x] Inspect schema catalog and operation tri-schema, plus skill and prompt subcommands
- [x] Merge --input JSON AST with explicit flags and hide irrelevant flags in --help
- [x] boundary: CLI
  - [x] reject: blocks destructive writes without --yes, oversized/null --input, --secret-stdin with --input -, and YAML alias configs
- [x] entity: DryRunResult
  - [x] accept: returns dry_run=true with planned actions
- [x] entity: DryRunAction
  - [x] accept: describes destructive side effects safely before execution

Metadata:

- Status: [implemented]
- Source: [`claim_cli_test.go`](../claim_cli_test.go) (`TestCLISchemaInputAndConfigSafety`)
- Tags: `cli` `schema` `security`
- Diagrams: [Core](diagrams/core.md), [System](diagrams/system.md)
