---
name: portal
description: Query a single-user web portal (such as an URSSAF-style declarations portal) via private JSON endpoints without browser computer use.
license: MIT
---

# Local Read-Only Web Portal Adapter

This adapter wraps private JSON endpoints behind a single-user local session so agents can inspect declarations, download PDF attestations safely via `os.Root`, and preview draft submissions with `--dry-run` without running a browser on every call.

## Workflow

1. Authenticate once in a browser (FranceConnect / MFA), then import the short-lived cookie header via `stdin` (never via CLI flags):

```bash
printf '%s' "$PORTAL_COOKIE" | portal auth login --cookie-stdin --ttl 4h
```

2. Inspect session health without exposing credentials:

```bash
portal auth status
```

3. Query declarations or download attestations deterministically:

```bash
portal declarations list --fields period,status,due_date
portal attestations download --id att-2026-q4 --output q4-attestation.pdf
portal declarations prepare --period 2026-Q4 --turnover-eur 4200 --dry-run
```

## Security Guardrails

- Marked `LocalOnly: true`: HTTP `api agent` and non-loopback `mcp http` are disabled fail-closed so single-user cookies are never exposed on the network.
- Sessions persist in `0600` files under `XDG_STATE_HOME` via `os.Root` and fail closed with exit code `3` (`auth_required`) on expiry.
- Keep final fiscal or financial submissions behind explicit human confirmation (`--dry-run` preview first).
