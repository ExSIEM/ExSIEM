# ExSIEM Build 50 Page-Functionality Audit — Remediation Map

Remediation of the three confirmed P1 defects from the external Build 50 UI/page-functionality
audit (clean install, 88-route authenticated coverage, data-backed workflows, multi-tenant
authorization). Each fix was verified against a live clean PostgreSQL database created with the
documented `db:push` workflow, plus the repo's source-invariant test suite.

| ID | Sev | Finding | Verdict | Status |
|----|-----|---------|---------|--------|
| B50-UI-001 | P1 | Clean install has no `network_flows` relation; all five `/api/netflow/*` APIs return HTTP 500 | CONFIRMED REAL | ✅ Fixed |
| B50-UI-002 | P1 | Accepted tenant events invisible to ExQL, AI Log Search and AI Analyst — clean "0 results"/"0 logs" over acknowledged data | CONFIRMED REAL | ✅ Fixed |
| B50-UI-003 | P1 | Private Tenant B dashboard renders with edit controls under a Tenant C workspace by direct object URL | CONFIRMED REAL | ✅ Fixed |

---

## B50-UI-001 — NetFlow schema/migration omission

**Root cause.** `network_flows` was declared inline in `server/netflowCollector.ts` and created only
by a best-effort boot-time `CREATE TABLE IF NOT EXISTS` inside `startNetflowCollector()`. It was
deliberately excluded from drizzle-kit push diffing (`drizzle.config.ts` `BOOT_CREATED_TABLES`), so
the documented clean `db:push` never created the relation and every NetFlow endpoint 500'd against
a missing table.

**Fix.**
- The table (and its five indexes) now lives in `shared/schema.ts` — the canonical schema
  `db:push` applies — and `server/netflowCollector.ts` imports/re-exports it. The boot-time DDL is
  removed; the migration chain owns the relation.
- `migrations/0020_network_flows.sql` covers already-deployed databases upgrading through the
  supplemental-SQL path (idempotent `IF NOT EXISTS` throughout).
- `network_flows` was removed from the `drizzle.config.ts` exclusion list (pinned in both
  directions by `tests/deploy-migration-lifecycle.test.ts`).
- `tools/db-push.cjs` now includes `network_flows` in its post-push sentinel verification, so a
  deployment whose runtime NetFlow relation is absent fails loudly instead of shipping.
- The `/network-flow` page renders a prominent recoverable error banner (with retry) when any of
  its five backing APIs fail — zero-valued stat tiles no longer masquerade as "no telemetry".

**Verified.** Fresh database + `npm run db:push` → `to_regclass('public.network_flows') =
'network_flows'` with all five indexes present.

## B50-UI-002 — accepted events invisible to search and AI

**Root cause.** A zero-result answer from the search path was presented as a clean conclusion even
when the tenant's relational evidence store contained matching accepted events (search tier —
ClickHouse-primary reads, ingest-queue/staging drains — lagging the ingest acknowledgement). The
agentic AI fallback planner additionally derived a literal keyword from the first five words of
free prose, an over-restrictive query whose truthful zero read as "no evidence".

**Fix.** New `server/searchConsistency.ts` implements an explicit ingest-to-search consistency
contract:
- On a zero-result row query, a **bounded, strictly tenant-scoped** probe searches the
  `security_logs` hot store for the query's high-value terms and counts accepted rows still queued
  in the pending tiers (`ingest_queue`, `security_logs_staging`).
- **AI Log Search** (`performAiLogSearch`) serves matching hot-store rows as an explicitly marked
  fallback (`hotStoreFallback: true`) with an indexing-lag warning; pending rows are reported as
  indexing lag; a true zero is qualified with the tenant's window event count and latest-event
  watermark.
- **ExQL Explorer** (`/api/exql/execute`, `/api/logs/exql`) attaches the same warnings — a
  structured query's semantics are never silently widened, but the UI (which already renders
  `warnings` prominently) can no longer present an indexing gap as a normal clean zero.
- **AI Analyst** (`server/agenticAI.ts`): the fallback planner now derives high-value terms
  (markers, event ids, hostnames) instead of a five-word literal; `query_logs` retries extracted
  terms when the literal matches nothing, and a residual zero is qualified against the tenant's
  window activity ("unmatched query, not absence of activity") — never an unqualified
  "Found 0 logs".

**Verified.** Live DB with six `AUDIT-B50` fixture events for Audit Tenant B: exact ExQL retrieval
returns 6/6; the consistency probe finds all six under Tenant B and none under Tenant C; the
deterministic AI Analyst investigation reports `Found 6 logs`; an unmatched keyword reports the
qualified zero.

## B50-UI-003 — cross-tenant dashboard object retrieval

**Root cause.** Dashboard mutation routes already compared the object's tenant to the
server-resolved `req.tenantId`, but the read paths (`GET /api/custom-dashboards/:id`, widgets)
went through `assertTenantAccess`, which passed **any** superadmin unconditionally — so a
superadmin whose workspace selector said Tenant C still received the Tenant B private dashboard
and its editor by direct URL.

**Fix.** `assertTenantAccess` (`server/security.ts`) now treats the server-resolved workspace as
the authorization fact for superadmins too: under a concrete selected tenant, an object owned by
another tenant is denied with the same indistinguishable 404 a normal user gets (no existence
oracle, no editor — the dashboard page already renders its not-found state on a denied fetch).
Deliberate cross-tenant reach remains available only through the explicit "All tenants" aggregate
view (`viewAllTenants`). Because ~123 by-id routes share this helper, the same workspace scoping
now covers offenses, IOCs, agents, playbooks, dashboards and the rest of the by-id surface.

**Verified.** `tests/tenant-isolation-guard-invariants.test.ts` (extended): superadmin +
workspace C → tenant-C object allowed, tenant-B object 404, aggregate view still spans tenants.
`tests/cross-tenant-existence-oracle-global.test.ts` updated to pin the workspace-scoped decision.

---

---

# Continued audit (17 findings) — second pass

The finalized Build 50 register raised the count to 17 (14 P1, 3 P2) around one
systemic root cause: **selected-tenant transport bypass**. Raw `fetch()`,
`FormData` uploads and `window.location` downloads cannot carry
`X-Selected-Tenant`, so the server resolved the caller's own tenant and the
operator silently received default-tenant data, wrote into the default tenant,
or downloaded a wrong-tenant artefact under a success toast.

**Most of that family was already remediated in this tree.** Each finding was
re-verified against current source rather than taken on report; the audit ran
against the v2.1040.0 snapshot and the tree has moved since. Verified state:

| ID | Feature | State at re-verification |
|----|---------|--------------------------|
| B50-UI-004 | Offense forensic export | Already fixed — uses `apiRequest` |
| B50-UI-005 | Executive Security Report | Already fixed — uses `apiRequest` |
| B50-UI-006 | Network Hierarchy CSV import | Header present; **migrated to `apiUpload`** |
| B50-UI-009 | Dashboard widget save | Already fixed — uses `apiRequest` |
| B50-UI-010 | Security Event Logs widget | Already fixed — carries `tenantHeaders()` |
| B50-UI-011 | Alert Cluster View | Already fixed — uses `apiRequest` |
| B50-UI-012 | IP Reputation Badge | Already fixed — carries `tenantHeaders()` |
| B50-UI-013 | Upload Security Logs | Header present; **migrated to `apiUpload`** |
| B50-UI-014 | MITRE Coverage CSV export | **Still broken — fixed here** |
| B50-UI-015/016 | UEBA peer comparison / entity timeline | Already fixed — carry `tenantHeaders()` |

A full sweep of `client/src` confirms the only remaining raw `fetch()` calls to
`/api` without tenant context are the authentication endpoints (login, logout,
register, MFA verify), which precede tenant selection by definition.

On query keys: the audit asked for tenant identity in every tenant-scoped cache
key. The equivalent control is already in place and is stronger —
`setSelectedTenant` calls `queryClient.clear()`, dropping every cached entry on
a workspace switch rather than marking it stale. Invalidation alone would keep
serving the previous tenant's rows until each refetch landed.

### Transport centralization (the audit's priority-1 item)

`client/src/lib/queryClient.ts` gains the two helpers the JSON transport was
missing:

- **`apiUpload`** — multipart `FormData` with the tenant header attached
  centrally, deliberately without a manual `Content-Type` so the browser
  generates the boundary. The three hand-rolled upload call sites (security-log
  upload, network-hierarchy CSV import, offense-note attachments) now use it;
  those copies are exactly what drifted.
- **`apiDownload`** — fetches through the tenant-aware transport, then hands the
  Blob to the browser, honoring a server `Content-Disposition` filename.

**`tests/client-tenant-transport.test.ts`** is the durable gate: it fails on any
raw `fetch()` to `/api` lacking tenant context, any tenant-scoped download via
browser navigation, and any raw `FormData` body — naming the exact file and
line. Verified by negative control: reintroducing the `window.location` export
and the tenant-blind upload each makes it fail with the offending location;
restoring them makes it pass.

### B50-UI-007 — evidence attachments (P2, confirmed still present)

An unconfigured `PRIVATE_OBJECT_DIR` made `getPrivateObjectDir()` throw, and the
catch collapsed it into a generic `400 "Failed to upload attachment"` —
indistinguishable from a rejected file, so the operator could not learn the
feature needs storage configured. The route now returns `503` with
`code: EVIDENCE_STORAGE_NOT_CONFIGURED` and an actionable message, matching the
pattern `POST /api/objects/upload` already used. The raw exception can carry
internal paths, so it stays in the server log.

### B50-UI-008 — Sigma "Load Example" (P2, not reproducible as reported)

Load Example **does** set the controlled value (`setYamlInput(EXAMPLE_SIGMA)`),
and `EXAMPLE_SIGMA` is non-empty, so Preview/Import enable on the same render.
The reported failure does not hold against this code. What is real is the cause
of the report: the full 22-line example was the textarea **placeholder**, so an
empty editor rendered a complete rule in ghost text while the buttons were
correctly disabled. Replaced with a short hint, so empty state can no longer
mimic loaded content.

### B50-UI-017 — GeoIP blocking (P2, confirmed still present)

`getIpReputation` awaited a public `ip-api.com` lookup with a 3s timeout — twice
per call (once for the heuristic, once to populate `geolocation`) — with no
coalescing, no concurrency bound, no breaker and no off switch. Now:

- the reputation verdict is built from the tenant's own local IOC/alert/log
  evidence and **never waits on the network**; a cold public lookup is warmed in
  the background and lands on the next request;
- `geolocationPending` is returned when enrichment was deferred, so a missing
  geo signal cannot read as a confirmed clean verdict;
- concurrent lookups for the same IP are coalesced into one request;
- `GEOIP_MAX_CONCURRENCY` (default 4) bounds outbound lookups, and
  `batchIpReputation` uses a bounded worker pool instead of a 50-wide fan-out;
- a breaker opens after repeated failures instead of paying the timeout per IP;
- `GEOIP_PUBLIC_FALLBACK=off` disables the public provider entirely for
  air-gapped or privacy-sensitive deployments, and
  `GEOIP_FALLBACK_TIMEOUT_MS` (default 1500) caps the budget.

Measured against a simulated slow provider, reproducing the audit's conditions:

| Scenario | Audit measurement | After |
|---|---:|---:|
| Single uncached reputation request | 3,020 ms | **11 ms** |
| Ten-IP burst | 3,058 ms | **27 ms** (4 outbound calls, not 10) |
| Warmed lookup | — | 4 ms, geo present, heuristic applied |

## Regression coverage

- `tests/client-tenant-transport.test.ts` — new; static gate against tenant-blind browser
  requests (raw `fetch`, browser-navigation downloads, raw `FormData`), plus the central
  helpers' contract. Negative-control verified.
- `tests/b50-audit-remediation.test.ts` — new; pins all six remediations (source invariants +
  pure-helper behavior).
- `tests/b47-tenant-scoped-fetch.test.ts` — updated: its multipart assertion pinned the older
  "uploads must stay raw" mechanism, superseded by `apiUpload`. Both invariants it protects
  (multipart framing preserved, tenant travels) still hold, now through one helper.
- `tests/tenant-isolation-guard-invariants.test.ts` — extended with the B50-UI-003 decision matrix.
- `tests/deploy-migration-lifecycle.test.ts` — passes with `network_flows` promoted into the schema.
- `tests/security-regression.test.ts`, `tests/case-existence-oracle.test.ts` — pass unchanged.
