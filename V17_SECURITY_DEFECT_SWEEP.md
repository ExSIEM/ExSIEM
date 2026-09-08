# ExSIEM Security and Defect Sweep — September 2026

A full-codebase hunt run on request ("fix security and defects in ExSIEM"), one day after the
external scan remediation in `V16_AUDIT_REMEDIATION.md`. Six parallel reviews covered SQL
construction, command/path handling, authorization and tenant isolation, outbound requests,
authentication/secrets/crypto, and resource bounds plus client-side sinks; each returned only
findings verified in the code, and each finding below was reproduced against the current tree
before it was changed. Every fix has a gate that was shown red with the defect reintroduced.
Existing gates already pinned most of the classic classes, so what surfaced is at the edges.

| # | Sev | Finding | Fix | Gate |
|---|-----|---------|-----|------|
| 1 | High (functional) | `import * as ldap from "ldapjs"` has no `createClient` under Node's ESM loader — the production bundle imports it the same way, so every LDAP test/sync threw | Default import; a sweep gate for every namespace import of a CommonJS package | `tests/cjs-namespace-import-interop.test.ts` |
| 2 | High | `POST /api/storage/test` handed a tenant-supplied `customEndpoint` to the S3 SDK with no SSRF check and echoed the SDK error/status/code (internal service oracle). The file-wide "≥ 4 guards" gate stayed green | Same `isPublicFetchUrlSafe` refusal as the four sibling routes; gate rewritten per-route | `tests/test-endpoint-ssrf-policy.test.ts`, security-regression #157 |
| 3 | High (DoS) | `/api/bindplane/logs/:agentId` parsed multipart before resolving the tenant or checking the forwarder header; all three multer instances left fields/parts/fieldSize at busboy's Infinity | Auth first; `files 1 / fields 20 / parts 25 / fieldSize 64 KB` everywhere | `tests/ingest-bounds-and-auth-order.test.ts` |
| 4 | High (DoS, authenticated) | Playbook create/import ran a synchronous scrypt per secret per step with no cap on steps (minutes of blocked event loop per request) | Step cap 50 and a 100-secret budget refused before any encryption | same |
| 5 | Medium | HEC buffered a 20 MB raw body with no limiter and no auth until the handler; OTLP buffered and decoded 16 MB before auth | Header/query token check mounted ahead of the body parser, `apiLimiter` on HEC; OTLP auth gate before `express.raw` | same |
| 6 | Medium | `/api/ldap/test` opened a TCP connection (and a cleartext bind) to any host:port and returned the socket error verbatim — an authenticated internal port scanner | Host policy shared with HTTP integrations (private only under `EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS`, metadata never); fixed reply strings, detail to the server log | `tests/test-endpoint-ssrf-policy.test.ts` |
| 7 | Medium | `FIELD_ENCRYPTION_KEY` (and the other master keys) had only a placeholder-shape check at boot — an 8-character value passed | `SESSION_SECRET`'s rule (≥ 32 chars, ≥ 8 distinct) applied to every master key in production; eight more credential vars added to the placeholder check | `tests/startup-key-strength.test.ts` |
| 8 | Low-Medium | MFA backup-code consume was find-then-splice-then-write: N parallel verifies with one code all succeeded | One `UPDATE … array_remove … WHERE code = ANY(backup_codes) RETURNING id`; a lost race is audited as a replay | `tests/mfa-backup-code-atomic.test.ts` (8 concurrent claims → 1 winner, live DB) |
| 9 | Low | Rule-field → column lookups were bare object indexes: a field of `constructor`/`toString` rendered `AND  ILIKE $1` in the window-count clause (the rule goes dark) and a syntax error swallowed into "No matches" in backtest | Own-property lookups (`ownGet`, `hasOwnProperty`) | `tests/search-like-and-rule-field-hygiene.test.ts` |
| 10 | Low | Five `ILIKE` searches passed raw `%`/`_`/`\` (full scans, length fingerprinting, and a 500 on a trailing backslash) | `escapeLike` on all of them | same (reproduces the PostgreSQL error against a live DB) |
| 11 | Low | Installer nginx templates re-added the app's security headers — a second CSP the browser intersects (Google Fonts and external `https:` images blocked on every installer deployment), `X-XSS-Protection: 1` re-enabling what the app turns off | Removed; F-007 now covers the installer templates | security-regression #508 (committed earlier today) |
| 12 | Low | Cluster plaintext transport used redirect-following `fetch` (forwards `x-cluster-key` across a cross-origin 3xx) | `redirect: "error"` | `tests/test-endpoint-ssrf-policy.test.ts` |
| 13 | Low | Tenant custom CSS was an unbounded `text` with no content rule (`url()` attribute exfiltration under `img-src https:`, `@import`, 1 MB per page load) | 64 KB cap; `url(`, `@import`, `expression(`, `-moz-binding`, `behavior:` refused after comment/escape normalisation | `tests/ingest-bounds-and-auth-order.test.ts` |
| 14 | Low | Forensic PII redactor recursed over ingest-originated JSON with no depth cap (RangeError → 500 on export) | Depth 64, truncation marker | same |
| 15 | Low | Server-pushed `decoyFiles` let the SIEM create a file at any absolute path on an endpoint, as root (`/etc/sudoers.d`, `/etc/cron.d`, …) | System-directory denylist, absolute paths only | `tests/agent-decoy.test.ts` |
| 16 | Info | A tenant admin could invoke a platform-global AI model's connectivity test (shared credentials/quota) | Superadmin only for NULL-tenant models, uniform 404 | `tests/ingest-bounds-and-auth-order.test.ts`, review-round3 pin updated |

## Not changed, and why

- **Superadmin routes that ignore the selected workspace** (`GET /api/users` and four tenant-admin
  routes use a raw role check instead of `assertTenantAccess`): superadmin-only, no isolation
  boundary crossed; recorded for the workspace-model follow-up.
- **Identifier-only forwarder ingest** when a tenant has no forwarder secret: documented migration
  behaviour behind `EXSIEM_REQUIRE_FORWARDER_SECRET`; flipping the default is a product decision.
- **Cluster `node_secret` / enrollment tokens stored plaintext**: comparison is timing-safe and the
  value is never listed; hashing at rest changes the re-reveal contract and a live acceptance test,
  so it is queued rather than folded into a sweep.
- **Ingest tokens accepted in `?token=`**: HEC's is deliberate for header-less appliances; the
  webhook one is the same trade-off and its access-log exposure is on the proxy side.
- **`guardedFetch` has no body cap** for tenant AI endpoints: memory-DoS from a tenant-configured
  endpoint, not SSRF; the streaming callers cap themselves. Queued.
- `rejectUnauthorized: false` in `server/lib/clusterTls.ts` is deliberate (`requestCert` for
  browsers that have none; cluster routes enforce the client cert and CA chain in middleware).
- `govulncheck` for the Go processor and add-ons could not run here (the vulnerability database
  host is blocked from this sandbox).

## Reviewed and clean

SQL: 147 `sql.raw` sites, every ClickHouse string-built query, every raw `pool.query` — all
identifiers allowlisted or regex-gated, all values bound. Commands/paths: every `child_process`
call, `sendFile`, multer destination, archive read and `gunzip` traced; no shell string reaches
request or agent input unvalidated; no `eval`/`new Function`/`vm`. Authorization: 1,044 route
registrations enumerated, all 259 `:id` routes without an explicit access helper resolve to a
tenant predicate; no mass-assignment of `tenantId`/`role`; WebSocket/SSE tenant-fixed at
connect; agent callbacks bound to the agent's own actions with HMAC. Outbound: every
tenant-configurable HTTP target goes through the pinned-resolver, no-redirect, size-capped guard.
Auth/crypto: all 40 `timingSafeEqual` sites length-guarded; no `Math.random` in security paths;
SAML/OIDC validation, lockout, session regeneration, MFA replay guard, API-key ceilings intact.

## Verification

Against PostgreSQL 18.3 (Ubuntu 26.04 archive): `tsc` clean; smoke suite; security-regression
(10,93x, includes the new #157/#508 assertions); every new gate green and shown red; the
existing tests covering the changed paths (HEC event cap, forwarder credential, ingest auth
cache, ingest fast lane, OTLP parity and attributes, agent token lifecycle, data-export delivery,
route manifest, secure backup, review round 3, agent decoy) green. Not exercised here: a real
LDAP server, a browser against the custom-CSS rule, or a multi-worker race on the backup-code
claim beyond the single-process 8-way concurrency proof.
