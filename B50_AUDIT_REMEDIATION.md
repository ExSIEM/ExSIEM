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

## Regression coverage

- `tests/b50-audit-remediation.test.ts` — new; pins all three remediations (source invariants +
  pure-helper behavior).
- `tests/tenant-isolation-guard-invariants.test.ts` — extended with the B50-UI-003 decision matrix.
- `tests/deploy-migration-lifecycle.test.ts` — passes with `network_flows` promoted into the schema.
- `tests/security-regression.test.ts`, `tests/case-existence-oracle.test.ts` — pass unchanged.
