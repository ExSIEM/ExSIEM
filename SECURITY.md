# Security Policy

ExSIEM is published by **Stump Industries, LLC**. Reports below reach the vendor
directly.

## Supported Versions

ExSIEM follows semantic versioning. Security fixes are applied to the latest
minor release line.

| Version | Supported |
|---------|-----------|
| 2.2.x   | ✅ |
| < 2.2   | ❌ (upgrade to 2.2.x) |

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Email **beta@exsiem.com** with:

- A description of the vulnerability and its impact
- Steps to reproduce (PoC if possible)
- The affected version / commit
- Any suggested remediation

You will receive an acknowledgement within **72 hours**. We aim to ship a fix
or a documented mitigation within **30 days** for high/critical issues, and
will credit reporters in the release notes unless you ask otherwise.

Please give us a reasonable window to remediate before public disclosure.

## Hardening Defaults

ExSIEM ships secure-by-default for a self-hosted SIEM:

- First-admin registration is restricted to the local/private network unless
  `EXSIEM_ALLOW_REMOTE_REGISTRATION=true` is explicitly set.
- Secrets (DB password, `CLUSTER_KEY`, AI/webhook/feed credentials) are masked
  in API responses and are not written to world-readable logs (the installer
  log is `0600`).
- Every query, API call, and WebSocket message is tenant-scoped; cross-tenant
  requests are rejected.
- TLS is configured via operator-provided certs (`install.sh --tls-cert /
  --tls-key`); when enabled, session cookies are set `Secure`.

See `docs/UBUNTU_DEPLOYMENT.md` for the full deployment hardening guide.

## Dependency Vulnerability Posture

CI runs CodeQL (JavaScript/TypeScript + Go), Dependabot, and a **production
advisory gate** over both lockfiles (`npm audit --omit=dev` and
`pnpm audit --prod`). The release policy: a production dependency with a known
advisory of moderate severity or above does not ship unless
[`security/advisory-exceptions.json`](security/advisory-exceptions.json) holds
an explicit exception for that exact advisory — saying why the fix cannot be
taken yet, whether the code is reachable, what mitigates it and which test
proves the mitigation — approved by Code Owner review and expiring after at
most 30 days. That file is the authoritative list of what is currently
excepted and until when. A fix younger than the seven-day release-age window
is not adopted early; it is excepted and mitigated until the window admits it.
`tools/production-advisory-gate.mjs` enforces the policy against the live
audit; `tests/production-advisories-are-fixed-or-excepted.test.ts` enforces it
offline against both lockfiles.

The following advisories are **assessed and accepted** as not reachable in
ExSIEM's usage; they are tracked for upstream fixes:

- **`thrift` (uncontrolled recursion) via `@dsnp/parquetjs`** — parquet is used
  only to read/write ExSIEM's *own* cold-tier export files
  (`server/parquetColdReader.ts` / `parquetColdWriter.ts`), never
  attacker-supplied parquet. The recursion advisory requires parsing untrusted
  Thrift input, which never occurs. Will be cleared when `@dsnp/parquetjs`
  ships a patched `thrift`.

Reachable advisories (e.g. the `d3-color` ReDoS chain via `react-simple-maps`)
are fixed promptly — that one is resolved via a `d3-color` override pin.
