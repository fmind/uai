# CLI Contract (`cli`)

UAI CLIs are **agent-first Unix binaries** built on `github.com/urfave/cli/v3` (zero external runtime dependencies), optimized for coding agents, shell pipelines, and `bf.yaml` loops while staying clean for humans.

## 1. Command Topology (Locked: Root Domain Verbs + Reserved Protocol Groups)

Domain operations mount directly at the root for short, token-efficient Unix ergonomics (`gh`, `bf`, `gws` style), while protocol transports and metadata surfaces live under reserved top-level groups registered via `cli.Surface`:

```text
<tool> <resource> <verb> [flags]         # Domain operations (for example: data-gouv-fr datasets search --q dvf)
<tool> mcp stdio                         # Local MCP server over stdio
<tool> mcp http [--mode stateless-json|streamable-sse|stateful]
<tool> api agent                         # Curated agent HTTP API (OpenAPI 3.1.0, .well-known, llms.txt)
<tool> api native                        # Hardened upstream pass-through proxy
<tool> utcp [--base-url <url>]           # Deterministic UTCP JSON manual
<tool> manifest [generate|check]         # Agent Plugins 1.1.0 & MCP Registry server.json
<tool> skill [show|list|export|check]    # Embedded Agent Skill
<tool> prompt [list|schema|render|check] # Embedded Prompts
<tool> schema [op-id]                    # Runtime JSON Schema 2020-12 introspection
<tool> completion [bash|zsh|fish]        # Shell completions
<tool> --version / --help                # Side-effect-free metadata
```

- **Reserved root names**: `api`, `completion`, `help`, `manifest`, `mcp`, `prompt`, `schema`, `skill`, `utcp`, `version`. `App.Validate()` fails fast if a domain resource collides with any reserved name.
- **Extensible mounting**: Future `cli.Surface` plugins register cleanly as peer top-level protocol groups (and sibling subcommands like `api agent` and `api native` merge cleanly under their shared parent group).

## 2. Output Format (Locked: Compact Deterministic JSON Default)

- **Compact JSON everywhere by default**: Emit one schema-stable, compact JSON object on `stdout` on both TTY and non-TTY streams. **Never** silently flip output format based on TTY detection.
- **Human opt-in flags**: Support `--pretty` (indented JSON) and `--format text` (compact human-readable output via `text/tabwriter`) without affecting default agent determinism.
- **Streaming NDJSON (`--jsonl`)**:
  - Unwraps `Page[T].Items` as one compact JSON object per line so callers can pipe to `head` and stop cleanly on `SIGPIPE`.
  - Emits pagination `truncated` and `warnings` metadata to `stderr` (or final summary log) rather than corrupting line-delimited item records.
  - Supports bounded cursor iteration (`--all-pages` paired with a mandatory `--max-pages` safety ceiling, default `10`) for paginated list operations.
- **Top-level objects only**: Default JSON list outputs wrap items in `uai.Page[T]` (`items`, `limit`, `truncated`, `total`, `next_cursor`, `warnings`) bounded by both `--limit` and `MaxResponseBytes` (`64 KiB` default).
- **Binary downloads**: Download operations write via `os.Root` to `--output <path>` and print a compact JSON receipt (`{path, bytes, sha256, content_type}`) on `stdout`.
- **Strict stream split**: Write requested data exclusively to `stdout`. Write `log/slog` diagnostics and structured JSON error envelopes exclusively to `stderr`. Keep `stdout` completely empty on pre-report failures.

## 3. Schemas, Structured Inputs & Context-Window Controls

- **Runtime schema introspection (`<tool> schema`)**:
  - `<tool> schema` emits a compact JSON index of every operation (`id`, `cli_path`, `summary`, `read_only`, `destructive`, `auth`).
  - `<tool> schema <op-id>` emits the full JSON Schema 2020-12 contract (`input_schema`, `output_schema`, `dry_run_schema`, `error_schema`, `annotations`, `examples`, `exit_codes`, `auth`).
- **Dual input ergonomics (`flags` + `--input`)**:
  - Flags are auto-synthesized from `inputSchema` (`snake_case` -> `--kebab-case`).
  - Raw structured JSON payloads are accepted via `--input '{...}'` or `--input -` (`stdin`, capped at `1 MiB` and JSON nesting depth `64`), merged with explicit flags on a raw JSON AST **before** `additionalProperties: false` validation.
- **Field masks (`--fields`)**: Accept comma-separated field names (`--fields id,title,organization,last_modified`) validated against compiled `outputSchema` item properties (bounded count/depth) to cut response tokens by 70–90% while preserving schema validity.
- **Bounded output (`--limit`, `--cursor`, `--max-bytes`)**: Enforce safe default limits and expose `truncated`, `total`, and `next_cursor` so oversized responses never flood agent context windows.
- **Pipe conventions**: Accept `-` for `stdin` and `stdout` on text/JSON streams.

## 4. Semantic Exit Codes (Locked: Standard Rich Mapping)

Exit codes combine POSIX/GNU conventions (`0`, `1`, `2`, `124`, `130`, `143`) with distinct low semantic codes (`3`–`8`) so agents and shell scripts branch deterministically without parsing prose:

| Exit Code | Constant / Standard                               | `error_code`                | Agent Action                                                          |
| :-------- | :------------------------------------------------ | :-------------------------- | :-------------------------------------------------------------------- |
| `0`       | POSIX `EXIT_SUCCESS` (`0`) / UAI `EPIPE` handling | —                           | Proceed                                                               |
| `1`       | POSIX general failure                             | `runtime_error`, `io_error` | Inspect stderr error, report failure                                  |
| `2`       | POSIX usage / syntax                              | `usage_error`               | Fix flags or JSON input via `<tool> schema <op>` (do not retry blind) |
| `3`       | Auth required                                     | `auth_required`             | Configure missing/expired credential (see `hint`)                     |
| `4`       | Permission denied                                 | `forbidden`                 | Do not retry. Escalate scope/permission issue                         |
| `5`       | Not found                                         | `not_found`                 | Do not retry. Verify identifier or search first                       |
| `6`       | State conflict                                    | `conflict`                  | Re-read state or use a fresh idempotency key                          |
| `7`       | Rate limited                                      | `rate_limited`              | Retry after `retry_after_ms` backoff                                  |
| `8`       | Upstream unavailable                              | `upstream_error`            | Transient retry with bounded backoff                                  |
| `124`     | GNU `timeout`                                     | `timeout`                   | Retry with higher `--timeout` or narrower `--limit`/`--fields`        |
| `130`     | POSIX `SIGINT` (`128+2`)                          | —                           | User/runner interrupted                                               |
| `143`     | POSIX `SIGTERM` (`128+15`)                        | —                           | Graceful termination requested                                        |

### Structured Error Envelope on `stderr`

Every non-zero failure emits one compact redacted JSON error object on `stderr` (under `--format text`, emits a concise single-line `tool: message (hint)` instead):

```json
{
  "error_code": "rate_limited",
  "message": "data.gouv.fr API quota exceeded",
  "retryable": true,
  "retry_after_ms": 5000,
  "hint": "Retry after 5s or lower --limit"
}
```

## 5. Color, TTY Safety, Signals & Non-Interactivity

- **Zero color by default**: Default JSON output never emits ANSI sequences. Under `--format text`:
  - Detect `stdout` and `stderr` TTY independently via `os.File.Stat()`.
  - Honor `--color=auto|always|never` (validated for exit `2`), `--no-color`, `NO_COLOR`, `FORCE_COLOR`, `CLICOLOR_FORCE`, `CLICOLOR=0`, and `TERM=dumb`.
  - Disable spinners, progress bars, and pagers automatically on non-TTY streams.
- **TTY anti-spoofing & Unicode hygiene**: Escape ANSI/ESC, C0/C1 control chars, DEL, and bare CR on interactive TTY text, and apply core invisible-Unicode (`U+E0000`–`U+E007F`, bidi overrides) hygiene across untrusted remote display strings on all output modes.
- **Non-interactive by default**: Never block waiting for prompts on non-TTY `stdin`, and expose `--no-input` explicitly.
- **Mutating action safety**: Every mutating command exposes `-n`/`--dry-run` (calling the op's dedicated `DryRun` handler and emitting typed `DryRunResult` JSON) and requires `--yes` for destructive operations.
- **Bounded timeouts**: Expose `--timeout` (default `30s`) propagated via `context.WithTimeout`, exiting `124` with `error_code: "timeout"`.
- **Signals & `SIGPIPE`**: Handle `SIGPIPE` in Go via `signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)` (never `signal.Ignore`, which leaks `SIG_IGN` to children) and map `syscall.EPIPE` to exit `0`. Call `signal.Stop` immediately on the first `SIGINT` (`130`) or `SIGTERM` (`143`).

## 6. Configuration, Secrets, Help & Completions

- **Safe config precedence (no implicit CWD hijacking)**: Resolve `flags > <APP>_* env > --config <path> > XDG user config > defaults`, validated lazily only for the active command. Never auto-load unverified config files from the current working directory (prevents untrusted Git repositories from hijacking endpoints, secret paths, `--yes`, or `--allow-mutations`).
- **XDG Base Directories**: Store config, cache, and state under standard XDG directories (`os.UserConfigDir()`, `os.UserCacheDir()`, `XDG_STATE_HOME`) with `0700`/`0600` permissions, never polluting `$HOME`.
- **Secrets**: Read from env, `0600` XDG files (via `os.Root`/`O_NOFOLLOW` + FD `f.Stat()`), pluggable `SecretProvider` hooks, or explicit `--secret-stdin <NAME>` (mutually exclusive with `--input -`, exit `2`), **never** CLI flags or `argv`, and never implicit `stdin` fallback.
- **Side-effect-free `--help` and `--version`**: Must exit `0` with zero network calls, credentials, or filesystem writes.
- **Snapshots & completions**: Enable `EnableShellCompletion: true`, ship Bash/Zsh/Fish completions in GoReleaser archives/Casks/`nfpms`, and snapshot `--help` under `NO_COLOR=1 COLUMNS=80` alongside `<tool> schema` snapshots in CI.

## References

- [Command Line Interface Guidelines (`clig.dev`)](https://clig.dev/)
- [NO_COLOR Standard](https://no-color.org/)
- [XDG Base Directory Specification](https://specifications.freedesktop.org/basedir-spec/latest/)
- [urfave/cli v3 Documentation](https://cli.urfave.org/v3/)
- [Google Workspace CLI (`gws`)](https://github.com/googleworkspace/cli)
- [Resend CLI & Integrations](https://resend.com/docs/integrations)
- [GNU Coreutils `timeout(1)` Exit Status](https://man7.org/linux/man-pages/man1/timeout.1.html)
