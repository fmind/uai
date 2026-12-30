# Security

Report vulnerabilities privately through GitHub's Security tab ("Report a vulnerability") or [github@fmind.dev](mailto:github@fmind.dev) with the affected package, commit, reproduction steps, and security impact. Never include credentials, tokens, or private upstream data in public issues.

## Security Model & Trust Boundaries

`github.com/fmind/uai` sits directly on untrusted data, credential, and network boundaries between AI agents and external APIs. Every surface enforces fail-closed invariants verified by executable specifications in [surfaces/claims/README.md](surfaces/claims/README.md):

- **Credentials and local sessions**: Never accepted via CLI flags, `Op` input structs (except explicit non-secret identifier fields), or implicit `stdin` fallback. Secret files and `auth.SessionStore` records require `os.Root` + `O_NOFOLLOW` + open-FD `0600` owner checks, implicit CWD config auto-loading is forbidden, and `logx` recursively redacts sensitive keys, URL query/userinfo strings, loaded secrets, OAuth2 tokens, and session cookies.
- **Schema and parser bounds**: All inbound payloads validate strictly against compiled JSON Schema 2020-12 (`additionalProperties: false`) with request/input size caps (`1 MiB`), JSON nesting depth caps (`64`), compression rejection/post-decompression limits, and `go.yaml.in/yaml/v4` `loaderlimits` + alias disabling.
- **Outbound SSRF defense**: `httpclient` defaults to `Proxy: nil`, TLS 1.2+, HTTPS port `443` (with explicit `AllowedHTTPSPorts` opt-in), userinfo rejection, host allowlisting, connect-time IP pinning (`netip.Addr.Unmap()`, empty zone, RFC 6890/CGNAT/NAT64/metadata blocklists), bounded redirects (no HTTPS downgrade), and forbids combining `AllowPublicHTTPS` with credentials, `Authenticator`, or `CookieJar`.
- **Network servers and `LocalOnly` isolation**: Local MCP and HTTP servers bind strictly to `127.0.0.1` with unconditional `Host` allowlists, cross-site `Origin`/`Sec-Fetch-Site` checks (including `GET`), baseline HTTP security headers, explicit `--public-url`, authenticated `Cache-Control: private, no-store`, and OAuth 2.1 Resource Server verification (`alg` allowlist, RFC 9207 `iss`, RFC 8707 `aud`, per-op scopes, SSRF-pinned JWKS cache). Single-user `LocalOnly` session adapters refuse HTTP `api agent` and non-loopback `mcp http` fail-closed.
- **Local I/O and embedded assets**: All exports, downloads, and caches use `os.Root` (`0700`/`0600` state/downloads, `0644` `O_CREATE|O_EXCL` skill exports). Skills and prompts embed via `//go:embed skills` and `//go:embed prompts` (never `all:`), rejecting dotfiles, symlinks, unsafe Unicode (`U+E0000` to `U+E007F`, bidi), and plugin lifecycle hooks.

## CI & Supply-Chain Verification

- **Offline CI gate (`ci.yml`)**: Runs `mise run all` across locked toolchains (`mise.lock`), SHA-pinned GitHub Actions audited by `arbitre --strict-exit`, `golangci-lint` (including `gosec` and `depguard`), `betterleaks`, `-race -shuffle=on -cover` tests across all 3 workspace modules, and `go-claims` drift checks.
- **Weekly online security audit (`security.yml`)**: Scans full Git history with `betterleaks`, runs `govulncheck` via isolated `tools/govulncheck.mod`, and verifies GitHub Actions pins and upstream manifest schemas online.
- **Dependency updates (`dependabot.yml`)**: Monthly SHA-pinned Actions updates with a 7-day cooldown and weekly security-only Go dependency updates across `/`, `/surfaces`, and `/cmd/uai`.
