# Security

Report vulnerabilities privately through GitHub's Security tab ("Report a vulnerability") or [github@fmind.dev](mailto:github@fmind.dev) with the affected package, commit, reproduction steps, and security impact. Never include credentials, tokens, or private upstream data in public issues.

## Security Model & Trust Boundaries

`github.com/fmind/uai` sits directly on untrusted data, credential, and network boundaries between AI agents and external APIs. Every surface enforces fail-closed invariants specified in [docs/contracts/](docs/contracts/core.md):

- **Credentials and secrets**: Never accepted via CLI flags, `Op` input structs, or implicit `stdin` fallback. Secret files require `os.Root` + `O_NOFOLLOW` + open-FD `0600` owner checks (`<= 16 KiB`), implicit CWD config auto-loading is forbidden, and `logx` recursively redacts sensitive keys, URL query/userinfo strings, and loaded secret values.
- **Schema and parser bounds**: All inbound payloads validate strictly against compiled JSON Schema 2020-12 (`additionalProperties: false`) with request/input size caps (`1 MiB`), JSON nesting depth caps (`64`), compression rejection/post-decompression limits, and `go.yaml.in/yaml/v4` `loaderlimits` + alias disabling.
- **Outbound SSRF defense**: `httpclient` defaults to `Proxy: nil`, TLS 1.2+, HTTPS port 443, userinfo rejection, host allowlisting, connect-time IP pinning (`netip.Addr.Unmap()`, empty zone, RFC 6890/CGNAT/NAT64/metadata blocklists), and bounded redirects (`<= 3` hops, no HTTPS downgrade).
- **Network servers (MCP and HTTP)**: Local servers bind strictly to `127.0.0.1` with unconditional `Host` allowlists, cross-site `Origin`/`Sec-Fetch-Site` checks (including `GET`), baseline HTTP security headers, explicit `--public-url`, authenticated `Cache-Control: private, no-store`, and OAuth 2.1 Resource Server verification (`alg` allowlist, RFC 9207 `iss`, RFC 8707 `aud`, per-op scopes, SSRF-pinned JWKS cache).
- **Pass-through proxy (`api-native`)**: Strictly opt-in, read-only by default, pre-mux raw `EscapedPath` validation, per-origin prefix and credential isolation, allowlist request/response headers, zero automatic upstream redirects, and `Content-Disposition: attachment` + `CSP: sandbox` containment for active MIME types.
- **Local I/O and embedded assets**: All exports, downloads, and caches use `os.Root` (`0700`/`0600` caches, `0644` `O_CREATE|O_EXCL` skill exports). Skills and prompts embed via `//go:embed skills` and `//go:embed prompts` (never `all:`), rejecting dotfiles, symlinks, unsafe Unicode (`U+E0000`–`U+E007F`, bidi), and plugin lifecycle hooks.

## CI & Supply-Chain Verification

- **Offline CI gate (`ci.yml`)**: Runs `mise run all` across locked toolchains (`mise.lock`), SHA-pinned GitHub Actions audited by `arbitre --strict-exit`, `golangci-lint` (including `gosec` and `depguard`), `betterleaks`, `-race -shuffle=on` tests, `go-claims` drift checks, and coverage gates.
- **Weekly online security audit (`security.yml`)**: Scans full Git history with `betterleaks`, runs `govulncheck` and Google `capslock` capability audits via isolated `tools/*.mod` files, and verifies GitHub Actions pins online.
- **Dependency updates (`dependabot.yml`)**: Monthly SHA-pinned Actions updates with a 7-day cooldown and weekly security-only Go dependency updates.
