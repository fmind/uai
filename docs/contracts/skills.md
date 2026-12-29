# Skills Contract (`skill`)

Raw tool schemas tell an agent _what_ parameters an endpoint accepts; an **Agent Skill** tells an agent _when_ and _how_ to combine operations safely, navigate domain quirks, and avoid wasted token loops.

Every downstream UAI repository exposes **exactly one canonical Agent Skill** under `skills/<slug>/`, strictly conforming to the **Agent Skills open specification** (`agentskills.io`) and embedded into the Go binary via `//go:embed skills` (never `all:`).

## 1. Canonical Directory Layout

Every UAI repository (starting with `fmind/data-gouv-fr-uai`) commits one self-contained skill directory whose `<slug>` matches the service name:

```text
skills/data-gouv-fr/
├── SKILL.md          # Required: YAML frontmatter + concise progressive-disclosure router
├── references/       # Optional: domain guides, API quirks, field catalogs, error recovery
├── assets/           # Optional: templates, example JSON payloads, bf.yaml loop snippets
└── scripts/          # Optional: deterministic helper scripts (never auto-executed)
```

## 2. `SKILL.md` Frontmatter & Progressive Disclosure Budget

- **Required YAML frontmatter** (parsed via `go.yaml.in/yaml/v4` with `loaderlimits`, `aliasdata.WithDisable(true)`, duplicate-key, multi-doc, and node-count guards):
  - `name`: lowercase alphanumeric + hyphens (`<= 64` chars), strictly matching `<slug>` and the directory name.
  - `description`: concise trigger summary (`<= 1024` chars, targeting ~50–100 tokens) explaining what the tool does and _when_ an agent should activate it.
- **Optional YAML frontmatter**:
  - `license` (default `MIT`)
  - `compatibility` (`<= 500` chars: binary name, required network access, auth env vars)
  - `metadata` (`author`, `version`, `repository`, `uai_contract_version`)
- **Progressive disclosure & byte budgets**:
  - **Discovery tier (~50–100 tokens)**: `name` + `description` loaded at startup.
  - **Activation tier (`SKILL.md`, `<= 250` lines / `<= 16 KiB`)**: installation, quick CLI commands, auth/env rules, mutating safety rules, exit-code pointers, and relative links to `references/*.md`.
  - **On-demand tier (`references/`, `assets/`, `scripts/`)**: per-file byte cap (`<= 64 KiB`) and total skill tree cap (`<= 256 KiB`) so embedded skills stay fast and token-disciplined.

## 3. Multi-Surface Projection & Agent Plugins 1.1.0

One embedded `fs.FS` (`//go:embed skills`) serves every discovery and execution surface without external file dependencies:

| Surface                                              | Exposure & Contract                                                                                                                                                                                                                                                                                                      |
| :--------------------------------------------------- | :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **GitHub / `skills` CLI**                            | Direct install via `npx skills add <owner>/<repo>` straight from `skills/<slug>/`                                                                                                                                                                                                                                        |
| **Agent Plugins 1.1.0 (`plugin.json` + `mcp.json`)** | Repo root ships generated `plugin.json` (`https://agent-plugins.org/schemas/1.1.0/plugin.schema.json`, closed metadata with `displayName`) plus matching `mcp.json` (`https://agent-plugins.org/schemas/1.1.0/mcp.schema.json`, invoking the static binary with `["mcp", "stdio"]`)                                      |
| **CLI (`<tool> skill`)**                             | `<tool> skill show` (prints `SKILL.md`), `--file references/<name>.md` (validated via `fs.ValidPath`), `<tool> skill list` (JSON manifest with paths, sizes, and `sha256:` digests), `<tool> skill export --dir <path>` (`os.Root`), `<tool> skill check`                                                                |
| **MCP (`mcp`)**                                      | Read-only MCP Resources (`skill://<slug>/...` with `Size` and real MIME types) plus full SEP-2640 `io.modelcontextprotocol/skills` extension (`skills/list` and `skills/get` RPCs)                                                                                                                                       |
| **HTTP (`api-agent`)**                               | `GET /.well-known/agent-skills/index.json` (`schemas.agentskills.io/discovery/0.2.0/schema.json`): emits `type: "skill-md"` pointing to `SKILL.md` for single-file skills, or a deterministic `type: "archive"` (`.tar.gz`) with `digest: "sha256:..."` over archive bytes when `references/`/`assets/`/`scripts/` exist |

## 4. Security & Trust Boundaries

- **Never use `//go:embed all:`**: Always embed with `//go:embed skills` so dotfiles (`.env`, `.secrets`, `.DS_Store`) and `_`-prefixed scratch files can never leak into release binaries or HTTP/MCP endpoints.
- **Strict path & content validation**: Enforce `io/fs.ValidPath` on every `--file`, `skill://`, and HTTP path lookup; reject symlinks, binary executables outside `scripts/`, dotfiles, and invisible Unicode Tag (`U+E0000`–`U+E007F`) or bidi override runes.
- **Untrusted input & out-of-band pinning**: Clients fetching skills remotely over MCP or `/.well-known/agent-skills/` MUST treat skill text as untrusted data. Remember that a `sha256:` digest inside an untrusted `index.json` verifies transport integrity only — trust requires out-of-band digest, release attestation, or commit pinning.
- **Zero silent script execution**: Neither `skill show`, `skill export`, MCP resource reads, nor HTTP discovery may execute files in `scripts/`.
- **Hardened `os.Root` export**: `<tool> skill export --dir <target>` uses Go's `os.Root`, creates files with non-executable `0644` permissions and atomic `O_CREATE|O_EXCL` (refusing overwrites unless `--force` is explicitly passed), and rejects path traversal or symlinks.
- **Hardened Agent Plugin manifests**: `plugin.json` MUST contain zero auto-executing lifecycle `hooks`, and `mcp.json` MUST invoke the static binary directly (`args: ["mcp", "stdio"]`) with zero shell wrappers (`sh -c`), zero unpinned remote runners (`npx`/`uvx`), zero `${PLUGIN_ROOT}` `..` traversal, zero hardcoded secrets, and zero unsafe default flags (`--allow-mutations`, `--listen 0.0.0.0`).
- **No secrets in skills**: Document secret _names_ (for example `DATA_GOUV_API_KEY`), never credentials or private internal URLs.

## 5. Automated Drift Verification (`<tool> skill check` & CI)

`uai/skill` and `uai/manifest` include built-in validators runnable via CLI and `go test`:

1. **Frontmatter, YAML safety & naming**: Validates YAML limits, required fields, `name == <slug>`, and length limits.
2. **Budget & hygiene guard**: Enforces `SKILL.md` (`<= 250` lines / `<= 16 KiB`), per-file (`<= 64 KiB`), and total tree (`<= 256 KiB`) caps, rejecting dotfiles, symlinks, binaries, and unsafe Unicode.
3. **Link integrity**: Verifies every relative link in `SKILL.md` resolves via `fs.ValidPath` inside the embedded `skills/<slug>/` tree with zero broken paths or escapes.
4. **Generated manifest golden check**: Generates `plugin.json`, `mcp.json`, and `server.json` deterministically from `uai.App` + `skill` metadata and fails CI if committed manifests drift or violate plugin security invariants.

## References

- [Agent Skills Open Specification](https://agentskills.io/specification)
- [Cloudflare Agent Skills Discovery RFC](https://github.com/cloudflare/agent-skills-discovery-rfc)
- [Agent Plugins Specification](https://agent-plugins.org/)
- [MCP Resources Specification](https://modelcontextprotocol.io/specification/latest/server/resources)
- [Go `embed` Package](https://pkg.go.dev/embed)
- [Go `os.Root`](https://pkg.go.dev/os#Root)
