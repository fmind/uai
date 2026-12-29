# Skills, Prompts & Generated Manifests

Embedded single-skill bundles, parameterized prompt templates, and deterministic Agent Plugin and MCP Registry manifests.

| Total | Implemented | Todo | Skipped | Broken |
| ----: | ----------: | ---: | ------: | -----: |
|     3 |           3 |    0 |       0 |      0 |

## Overview

| Status        | ID                                                                                                                                                                      | Title                                                                                                                | Source                                                            |
| ------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------- |
| [implemented] | [MANIFEST-GENERATED-ZERO-DRIFT](#manifest-generated-zero-drift-agent-plugin-and-mcp-registry-manifests-generate-deterministically-from-uaiapp-with-zero-security-drift) | Agent Plugin and MCP Registry manifests generate deterministically from uai.App with zero security drift             | [`claim_skills_prompts_test.go`](../claim_skills_prompts_test.go) |
| [implemented] | [PROMPT-VALIDATE-AND-RENDER](#prompt-validate-and-render-prompts-validate-string-arguments-against-json-schema-and-render-safely-via-mapstringstring-texttemplate)      | Prompts validate string arguments against JSON Schema and render safely via map\[string\]string text/template        | [`claim_skills_prompts_test.go`](../claim_skills_prompts_test.go) |
| [implemented] | [SKILL-EMBED-AND-EXPORT](#skill-embed-and-export-skills-embed-without-dotfiles-pass-yamlbudgetunicode-checks-build-v020-archives-and-export-safely-via-osroot)          | Skills embed without dotfiles, pass YAML/budget/Unicode checks, build v0.2.0 archives, and export safely via os.Root | [`claim_skills_prompts_test.go`](../claim_skills_prompts_test.go) |

## MANIFEST-GENERATED-ZERO-DRIFT: Agent Plugin and MCP Registry manifests generate deterministically from uai.App with zero security drift

Generates plugin.json (closed schema, zero hooks), mcp.json (static binary args [mcp stdio], zero shell wrappers or hardcoded secrets), and server.json directly from uai.App and verifies zero drift in CI.

Steps:

- [x] Generate canonical plugin.json, mcp.json, and server.json and detect drift
- [x] Reject unsafe plugin hooks, shell wrappers, path traversal, and hardcoded secrets

Records:

- `manifests_generated`: `["plugin.json","mcp.json","server.json"]`

Status: [implemented] | Source: [`claim_skills_prompts_test.go`](../claim_skills_prompts_test.go) | Tags: `manifest` `plugins` `security`

## PROMPT-VALIDATE-AND-RENDER: Prompts validate string arguments against JSON Schema and render safely via map\[string\]string text/template

Enforces //go:embed prompts, YAML v4 limits, argument max_length/pattern/enum/Unicode checks, missingkey=error over map[string]string only, 64/128 KiB caps, and operation-ID drift verification.

Steps:

- [x] Load, dry-render check against uai.App, and render with defaults and constraints
- [x] Reject unknown operation references, dotfiles, and missing pattern examples

Records:

- `prompt_validated_and_rendered`: `true`

Status: [implemented] | Source: [`claim_skills_prompts_test.go`](../claim_skills_prompts_test.go) | Tags: `prompts` `schema` `security`

## SKILL-EMBED-AND-EXPORT: Skills embed without dotfiles, pass YAML/budget/Unicode checks, build v0.2.0 archives, and export safely via os.Root

Enforces //go:embed skills (never all:), YAML v4 loader limits, fs.ValidPath, per-file/tree byte caps, symlink/binary/invisible-Unicode rejection, deterministic .tar.gz archive digests, and 0644 O_CREATE|O_EXCL exports.

Steps:

- [x] Load multi-file skill, build deterministic Discovery v0.2.0 archive, and export safely via os.Root
- [x] Reject dotfiles, broken relative links, binary content, and invisible Unicode

Records:

- `archive_digest_deterministic`: `true`

Status: [implemented] | Source: [`claim_skills_prompts_test.go`](../claim_skills_prompts_test.go) | Tags: `security` `skills`
