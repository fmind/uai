# Prompts Contract (`prompt`)

While a Skill teaches an agent _how to operate a tool_, **Prompts** package reusable, parameterized example workflows that humans and agents can invoke directly across CLI, MCP, and HTTP.

Every downstream UAI repository stores optional curated prompt templates under `prompts/*.md`, compiled into the Go binary via `//go:embed prompts` (never `all:`).

## 1. Canonical Prompt Format

Each file under `prompts/<name>.md` is a UTF-8 Markdown document with strict YAML frontmatter (parsed via `go.yaml.in/yaml/v4` with `loaderlimits`, `aliasdata.WithDisable(true)`, duplicate-key, multi-doc, and node-count guards) and a parameterized template body:

```markdown
---
name: dataset-audit
title: Audit a data.gouv.fr Dataset
description: Inspect dataset metadata, check freshness, and preview rows from its primary tabular resource.
operations:
  - datasets.get
  - tabular.query
arguments:
  - name: dataset_id
    description: data.gouv.fr dataset identifier or slug
    required: true
    pattern: "^[a-zA-Z0-9_-]{4,128}$"
    max_length: 128
    example: "5e7e104ace2080d9162b61d8"
  - name: row_limit
    description: Maximum preview rows to inspect
    required: false
    default: "20"
    pattern: "^[0-9]{1,3}$"
    max_length: 3
---

Audit the data.gouv.fr dataset `{{.dataset_id}}`.

1. Fetch dataset metadata and verify organization and last_modified date.
2. Select the primary tabular resource and preview up to {{.row_limit}} rows with explicit field selection.
3. Report schema anomalies, missing columns, or staleness warnings.
```

### Frontmatter Schema Rules

- **`name`** _(required)_: lowercase alphanumeric + hyphens (`<= 64` chars), strictly matching the filename stem (`prompts/<name>.md`).
- **`title`** _(required)_: human-readable display title (`<= 120` chars).
- **`description`** _(required)_: concise summary (`<= 512` chars) surfaced in CLI `prompt list`, MCP `prompts/list`, and `/llms.txt`.
- **`operations`** _(optional list of strings)_: explicit `uai.Op.ID`s referenced by this workflow, verified automatically against `uai.App` in CI.
- **`arguments`** _(optional list — all values are typed as `string` for strict MCP `prompts/get` `map[string]string` parity)_:
  - `name` _(required)_: valid template identifier (`^[a-z][a-z0-9_]*$`).
  - `description` _(required)_: concise parameter meaning.
  - `required` _(optional, default `false`)_.
  - `default` _(optional string, only valid when `required: false`)_.
  - `enum` / `pattern` _(optional JSON Schema 2020-12 constraints enforced before rendering)_.
  - `max_length` _(optional integer, default `1024`, hard cap `4096`)_.
  - `example` _(required whenever `pattern` is set without `default` or `enum`, enabling deterministic dry-render CI tests)_.
- **Size caps**: Reject source prompt files exceeding `64 KiB` and rendered prompt outputs exceeding `128 KiB`.

## 2. Structured Validation & Safe Rendering

- **Strict argument validation**:
  - Compile a JSON Schema 2020-12 object (`additionalProperties: false`, string properties with `maxLength`, `enum`, `pattern`) for each prompt's `arguments`.
  - Reject unknown arguments, missing required arguments, length overflows, control characters (except `\n`/`\t`), invisible Unicode Tag/bidi runes (`U+E0000`–`U+E007F`, `U+202A`–`U+202E`, `U+2066`–`U+2069`), or pattern/enum mismatches before rendering (`usage_error` / exit `2` in CLI, JSON-RPC `-32602` in MCP, HTTP `422` RFC 9457 in `api-agent`).
- **Safe template engine**:
  - Render template bodies with Go stdlib `text/template` configured with `Option("missingkey=error")`, **zero custom OS/filesystem/exec functions**, and root data strictly restricted to `map[string]string` (blocking Go struct method-call gadgets).
  - Compile and validate every embedded prompt via `prompt.Load` (invoked on server startup, `<tool> prompt check`, and unit tests) so broken template syntax fails fast.
- **No secret leakage**: Never use `//go:embed all:prompts` (prevents dotfile leakage) and never interpolate credential values into prompt arguments.

## 3. Multi-Surface Projection

One embedded `fs.FS` (`//go:embed prompts`) powers every surface cleanly:

| Surface                     | Exposure & Contract                                                                                                                                                                                                                                                                               |
| :-------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **CLI (`<tool> prompt`)**   | `<tool> prompt list` (compact JSON catalog of prompts and argument schemas); `<tool> prompt schema <name>` (JSON Schema 2020-12 of arguments); `<tool> prompt render <name> --arg k=v` (or `--input '{...}'`, outputs structured JSON `{name, rendered}` by default or raw Markdown with `--raw`) |
| **MCP (`mcp`)**             | Native **MCP Prompts** (`prompts/list` returning name, title, description, arguments; `prompts/get` validating arguments and returning `GetPromptResult` messages)                                                                                                                                |
| **HTTP (`api-agent`)**      | `GET /v1/prompts` (paginated JSON catalog), `GET /v1/prompts/{name}` (metadata + argument JSON Schema), `POST /v1/prompts/{name}/render` (validated JSON arguments -> rendered prompt)                                                                                                            |
| **Discovery (`/llms.txt`)** | Summarizes available prompt names and purposes in `/llms.txt`                                                                                                                                                                                                                                     |

## 4. Automated Drift Verification (`<tool> prompt check` & CI)

`uai/prompt` ships a validator runnable in both CLI and `go test`:

1. **Frontmatter, YAML safety & naming**: Confirms `name == filename` stem, YAML security limits, dotfile/symlink/unsafe-Unicode absence, and source/render byte caps.
2. **Deterministic template dry-render**: Compiles every template and dry-renders it using each argument's `default`, `enum[0]`, or `example` against `map[string]string` to prove zero runtime template errors.
3. **Operation synchronization**: Verifies every operation ID declared in `operations:` exists in the live `uai.App` registry.

## References

- [MCP Prompts Specification](https://modelcontextprotocol.io/specification/latest/server/prompts)
- [JSON Schema 2020-12](https://json-schema.org/specification)
- [Go `text/template` Package](https://pkg.go.dev/text/template)
- [Go `embed` Package](https://pkg.go.dev/embed)
