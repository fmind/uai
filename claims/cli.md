# Agent-First CLI Surface

Deterministic JSON stdout, NDJSON streaming, runtime schema introspection, input AST merging, dry-run safety, and non-hijackable config precedence.

| Total | Implemented | Todo | Skipped | Broken |
| ----: | ----------: | ---: | ------: | -----: |
|     2 |           2 |    0 |       0 |      0 |

## Overview

| Status        | ID                                                                                                                                                | Title                                                                                                  | Source                                      |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ | ------------------------------------------- |
| [implemented] | [CLI-JSON-AND-STREAMS](#cli-json-and-streams-cli-emits-compact-deterministic-json-by-default-on-stdout-and-redacted-errorsslog-on-stderr)         | CLI emits compact deterministic JSON by default on stdout and redacted errors/slog on stderr           | [`claim_cli_test.go`](../claim_cli_test.go) |
| [implemented] | [CLI-SCHEMA-AND-INPUT](#cli-schema-and-input-cli-exposes-runtime-schema-introspection-json-ast-flag-merging-dry-run-previews-and-safe-xdg-config) | CLI exposes runtime schema introspection, JSON-AST flag merging, dry-run previews, and safe XDG config | [`claim_cli_test.go`](../claim_cli_test.go) |

## CLI-JSON-AND-STREAMS: CLI emits compact deterministic JSON by default on stdout and redacted errors/slog on stderr

Default stdout never auto-flips on TTY, supports --pretty, --format text, and bounded --jsonl (--max-pages), maps EPIPE to exit 0, and maps SIGINT/SIGTERM to 130/143.

Steps:

- [x] Emit compact deterministic JSON on stdout by default, plus --pretty and --format text
- [x] Stream NDJSON with --jsonl --all-pages --max-pages and emit semantic error envelopes on stderr

Records:

- `default_compact_json`: `true`
- `jsonl_items_streamed`: `3`

Status: [implemented] | Source: [`claim_cli_test.go`](../claim_cli_test.go) | Tags: `cli` `tokens`

## CLI-SCHEMA-AND-INPUT: CLI exposes runtime schema introspection, JSON-AST flag merging, dry-run previews, and safe XDG config

schema [op] emits full JSON Schema 2020-12 contracts, --input merges with flags before validation under 1 MiB/depth-64 caps, --dry-run invokes DryRunHandler, --secret-stdin rejects --input -, and CWD configs are never auto-loaded.

Steps:

- [x] Inspect schema catalog and operation tri-schema, plus skill and prompt subcommands
- [x] Merge --input with flags, enforce destructive --yes/--dry-run, reject --secret-stdin + --input -, and ignore CWD config

Records:

- `cli_safety_verified`: `true`

Status: [implemented] | Source: [`claim_cli_test.go`](../claim_cli_test.go) | Tags: `cli` `schema` `security`
