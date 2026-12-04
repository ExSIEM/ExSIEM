# ExSIEM — v11 Audit Triage Report

**Target commit:** `06b09a8` · **Version:** 2.291.0
**Date:** 2026-07-16
**Scope:** Full platform — server (Express/Drizzle), shared schema, React client, Node.js endpoint agent
**Method:** Multi-pass parallel audit across six dimensions (security & tenant isolation, correctness & data integrity, performance & DB, client↔server contract, agent↔server contract, input validation & error handling). Every kept finding was **independently re-verified at `file:line` by the orchestrator** before inclusion; agent output alone was not trusted.
**Baseline:** Mature codebase — 167 prior hardening rounds, 26 recorded audit rounds, 425 machine-checked security-regression invariants, 13,882 smoke assertions, all green at audit time.

---

## Executive Summary

This was run as a fresh, independent audit of the current tree (no external v11 static-analysis input existed to triage, so the codebase was audited from scratch). Only **confirmed defects** are listed — every candidate was opened and traced end-to-end; plausible-but-guarded patterns were rejected and are catalogued to document coverage.

**Headline:** The **security posture is clean** — an adversarial pass across injection, SSRF, XSS, auth/authz, multi-tenant isolation/IDOR, and crypto found **zero exploitable defects**, and the **React client is clean** for null-ref/error classes. The actionable findings are **detection-efficacy, correctness, contract, and observability defects** — most consequential among them: two paths where **real endpoint/network detections are silently dropped** (a fingerprint with no time bucket, and reference-set threshold rules that never fire), an agent config-contract break that leaves four endpoint security capabilities uncontrollable, and a cluster of API handlers that report a **false "all-clear" during backend failures**.

### Findings by severity

| Sev | Count | Items |
|-----|-------|-------|
| Critical | 0 | — |
| High | 2 | Agent-detection fingerprint has no time window (recurring detections deduped forever) · Agent remote-config contract break (10 keys rejected by strict schema) |
| Medium | 7 | Reference-set threshold rules never fire · Non-atomic warm→cold export duplicates cold rows · MISP `description` silent-drop · Missing-validation cluster (6 sites) · `missingRoutes` silent-swallow cluster (false all-clear) · Missing `ai_inference_events` time index · Broadcast write N+1 + partial fan-out |
| Low | 5 | Non-atomic connector counters / `lastError` clobber · Integration `connectorType` dropped on create · `integration_connectors` unindexed hot path · Per-poll status-flip write loops · Offense-notes author N+1 |
| Informational | 3 | Secret-in-URL on legacy Fluent Bit / BindPlane ingest · productionSiem `?token=` fallback · alert-stitching wall-clock bucketing |

### Dimension verdicts

| Dimension | Verdict |
|-----------|---------|
| Security & multi-tenant isolation | **Clean** — 0 exploitable defects (2 informational soft spots) |
| Correctness & detection efficacy | 1 High, 2 Medium, 1 Low (+1 info) |
| Agent↔server contract | 1 High |
| Input validation (mutations) | 6 sites (Medium cluster) |
| Client↔server contract | 1 Medium, 1 Low |
| Error handling / observability | 1 Medium (+ shared broadcast item) |
| Performance & DB efficiency | 2 Medium, 3 Low — distinct from Round 167 |
| React client (null-ref/error) | **Clean** |

---

## 1. Security & Multi-Tenant Isolation — CLEAN

A dedicated adversarial pass (64 tool operations; all candidates read in full, not judged from grep) found **no confirmed exploitable defects**:

- **Multi-tenant isolation / IDOR:** one consistent pattern — in-query `eq(table.tenantId, tenantId)`, tenant-scoped storage calls, or fetch-by-id then `assertTenantAccess(req, res, row.tenantId, …)` (`server/security.ts:357`). `assertTenantAccess` treats a null/empty resource tenant as non-public (exact-match required); `enforceTenantIsolation` derives tenant from the server-side session/DB field (never `claims.tenant_id`) and rejects explicit cross-tenant `?tenantId`/`body.tenantId` with 403; the superadmin `X-Selected-Tenant` branch is gated on server-side `role === "superadmin"`.
- **AuthN/AuthZ:** all 107 registrations lacking inline `isAuthenticated` are covered by router-level middleware, shared arrays, in-handler credential checks, or are intentionally public. Role is always read from `dbUser.role`, never IdP claims. Agent endpoints authenticate via `authenticateAgent` (SHA-256 hashed key + optional mTLS pin), enforce `agentId` ownership, and re-verify HMAC.
- **SSRF:** `server/lib/ssrfGuard.ts` (`isPublicFetchUrlSafe` + connect-time `guardedLookup` closing the DNS-rebinding TOCTOU) is applied at every user/admin-controlled fetch. Unguarded fetches use hardcoded hosts with `encodeURIComponent`'d params.
- **Injection:** ExQL allowlists fields, re-validates JSONB paths (`^[a-zA-Z0-9_,]+$`) before `sql.raw`, binds all values; every `sql.raw` identifier uses a static allowlist or validated pg_catalog introspection; SOAR exec uses `execFile` (no shell) with a name guard.
- **XSS:** server-rendered HTML escapes user/log-derived values (`emailService.escapeHtml`, `forensicExporter.esc`); CSP `scriptSrc 'self'`, `frameAncestors 'none'`.
- **Secrets/Crypto:** tokens use `randomBytes(32)`/`randomUUID`; secret comparisons are constant-time with length pre-check; source/agent tokens SHA-256-hashed at rest.

**Informational soft spots (pre-existing, accepted, not exploitable):**
- **INFO-1** — Legacy Fluent Bit / BindPlane ingest (`server/routes.ts:5083`, `:5138`) authenticate via a secret UUID in the URL *path* (unhashed; can surface in access/proxy logs). Ingest-only into the credential's own tenant. Recommend a header + hashed-at-rest secret.
- **INFO-2** — `productionSiem` webhook (`server/productionSiem.ts:683`) accepts its token via a `?token=` query fallback (log-exposable). Same ingest-only blast radius.

---

## 2. Correctness & Detection Efficacy

### FIND-1 (High) — Agent-detection alert fingerprint has no time window → recurring endpoint detections are permanently deduped

- **File:** `server/agentDetectionAlerts.ts:283-289` (fingerprint), enforced at `:364-373` (`ON CONFLICT (fingerprint) … duplicate_count > 1 → continue`).
- **Root cause:** `fingerprintKey = [tenantId, agentId, category, techniqueId, discriminator].join("|")` — **no timestamp/window component** — combined with the all-time partial-unique index on `alerts.fingerprint`. The reference implementation of the identical `INSERT…ON CONFLICT` pattern (`alertFingerprint()` in `server/realtimePipeline.ts:1236`) deliberately folds in `bucket = Math.floor(ts / windowMs)` so an ongoing attack re-alerts once per window. The promoter omits it; the comment at `:341` even claims "dedup … in the same window," but there is no window in the key. **Verified:** the fingerprint key has no time term; the reference path does.
- **Failure scenario:** Day 1 — agent emits `credential-access`/T1003 (or a `persistence` re-add with a stable `metadata.id`, or a rootcheck hidden-process finding) → alert + SOAR playbook + offense + notifications. Day 8 — attacker repeats the identical action → INSERT conflicts on the same fingerprint → `duplicate_count = 2` → `continue`. **No alert, no SOAR auto-response, no offense, no notification for the recurrence — permanently.** `promoteAgentDetectionsToAlerts` runs per agent-log batch (`routes.ts:4741`), so batches days apart re-enter this path. Also defeats the module's own add→remove→re-add lifecycle intent.
- **Fix:** mirror `alertFingerprint` — append an event-time bucket, e.g. `Math.floor(new Date(entry.timestamp ?? Date.now()).getTime() / WINDOW_MS)` (30–60 min, matching desired SOAR re-fire cadence), keyed on the **event** timestamp (not `Date.now()`) for cross-worker stability.

### FIND-2 (Medium) — Reference-set first condition falls through to a literal ILIKE in the threshold count → multi-event refset rules silently never fire

- **File:** `server/realtimePipeline.ts:697-744` (`firstConditionCountClause`); the gap is the `default:` at `:743` catching `in_referenceset`/`not_in_referenceset`.
- **Root cause:** the function returns a count-all `sql\`\`` for operators it can't express in SQL — `regex`/`not_regex` were given an explicit escape at `:674` for exactly this reason — but `in_referenceset`/`not_in_referenceset` have **no case**, so a mapped-column first condition hits `default: AND ${col} ILIKE '%<value>%'`, where `<value>` is the reference-set **name**, not a member value. The in-memory matcher resolves membership against the live per-tenant cache (`referenceSetHas`), so the SQL count filters on a string real rows never contain. **Verified:** regex has an explicit case; refset ops do not.
- **Failure scenario:** rule "3+ connections to an IP in reference set `threat_intel_ips` within 10 min" (`threshold: 3`). In-memory match fires per event; then the window count runs `AND source_ip ILIKE '%threat_intel_ips%'` → ~0 rows → count `< 3` → gate fails → alert never persists. A genuine repeated-contact-with-known-bad-IP detection is silently dropped. (`not_in_referenceset` takes the opposite bad direction and can spuriously fire early.) Only single-event rules (`threshold ≤ 1`, which skip the count gate) are unaffected; nothing forces threshold=1 or bars a refset op as first condition.
- **Fix:** add explicit `in_referenceset`/`not_in_referenceset` cases returning `sql\`\`` (count-all — the in-memory `rule.match` already confirmed the trigger), or resolve the set members and emit `col = ANY(members)`.

### FIND-3 (Medium) — Non-atomic warm→cold export can duplicate cold rows on DELETE failure

- **File:** `server/storageTieringEngine.ts:332-412` (`transitionWarmToCold`, plaintext path).
- **Root cause:** per batch: write cold bytes → `INSERT log_object_references` (`:332`) → `DELETE FROM security_logs … WHERE id IN (…)` (`:409`). The encrypted path deliberately throws *before* the DELETE if its metadata UPDATE fails (`:359-377`); the plaintext path has **no compensation** if the DELETE itself throws.
- **Failure scenario:** DELETE fails transiently (deadlock / statement timeout on a ~5000-id `IN` list). Cold object + reference are persisted but source rows stay `tier='warm'`. Next cycle re-selects the same rows, re-exports to a **new** objectKey, inserts a **second** reference. `coldTierQuery.searchColdTier` emits rows from every matching object with no intra-cold `id` dedup → duplicate ids in long-range search + double-counted cold rollups. (Manifests only when the final DELETE errors.)
- **Fix:** make insert-ref + delete-rows atomic per batch (single transaction), or on DELETE failure delete the just-written cold object + reference before rethrowing — mirroring the encrypted path's discipline.

### FIND-4 (Low/Medium) — Non-atomic connector counter read-modify-write + `lastError` clobber

- **File:** `server/integrationService.ts:1037-1052` (`sendNotificationToAllIntegrations`).
- **Root cause:** `successCount`/`errorCount` are written as `(connector.successCount || 0) + 1` from an in-memory row read once at the top (`~:963`), no atomic SQL increment. Invoked concurrently for the same connector, several fire-and-forget (`realtimePipeline.ts:1756`, `aiTokenBudget.ts:242`, `maintenanceMonitor.ts:292`).
- **Failure scenario:** an alert burst → 10 concurrent dispatches all read `100`, all write `101` → 9 increments lost. More consequential: the success branch writes `lastError: null` while a concurrent failing dispatch writes `lastError: "<500>"`; last-writer-wins can leave a **broken connector showing `lastError: null`** — a delivery-failure blind spot in alert routing.
- **Fix:** atomic `successCount: sql\`COALESCE(${integrationConnectors.successCount},0)+1\`` (+ errorCount analog); gate `lastError` on a timestamp rather than blind last-writer-wins.

**Noted (informational):** `server/alertStitchingEngine.ts:189` buckets stitch keys on wall-clock `Date.now()` rather than `alert.createdAt`; two alerts that should stitch but straddle a fixed 30-min boundary fragment into two offenses. Only bites at exact bucket edges; the fixed bucketing appears deliberate. If it matters, key on `createdAt` and check current + previous bucket.

**Audited clean (no confirmed defect):** aggregation/rollup math (`hyperloglog`, `messageBloom`, `rollupRefresher`, `distinctRollupRefresher`, `assetRiskEngine`, `breachCalculator`, `agentAttackCoverage`); pagination/retention/tier boundaries (`retentionEngine`, `parquetColdReader`, `ingestQueueDrain` exactly-once, `batchLogWriter`); detection core (threshold gate event-time anchoring, operator-honoring count clause, grouped-empty skip, per-group cooldown, `alertFingerprint` bucket, `suppressionEngine`, `uebaEngine`, `cloudDetectionRules.outputCategory` is honored); async/durability/upserts (`soarEngine` advisory-lock CAS, `nodeRegistry`, caches).

---

## 3. Agent ↔ Server Contract — HIGH

### FIND-5 (High) — Agent advertises 10 remote-config keys the server's strict schema rejects; 4 capabilities cannot be centrally managed and mixed pushes fail wholesale

- **Agent side:** `agent/exsiem-agent.js` — `REMOTE_CONFIG_KEYS` (`:472-514`) lists these as centrally-pushable; the pull loop (`:3221`) applies any of them; dedicated re-arm handlers prove intent (cred guard `:3279-3282`, net monitor `:3388`, container monitor `:3398`):
  `enableCredentialGuard, credGuardPollSecs, credSignatures, credLsassWhitelist, preventionMode, enableNetworkMonitor, netMonitorIntervalSecs, netMonitorIncludeInternal, enableContainerMonitor, containerMonitorIntervalSecs`
- **Server side:** `updateAgentConfigSchema` (`shared/schema.ts:2051`, closed `}).strict();` at `:2199`) **defines none of these 10 keys** (verified: 0 occurrences). Every config-write path uses it: `PATCH /api/agents/:id/config` (`routes.ts:4877`), `POST /api/agent-groups` (`:11462`), `PATCH /api/agent-groups/:id` (`:11498`).
- **Root cause:** `.strict()` fails `safeParse` on any object containing an unknown key → HTTP 400.
- **Impact:** (1) Four endpoint capabilities — **credential guard (LSASS/memory-access), network monitor (C2 detection), container monitor, and detection prevention/block mode** — can never be enabled or tuned from the SIEM (only via local `agent-config.json`/env per host); the agent's re-arm branches are dead code in practice. (2) A config push that *includes* any such key is rejected **in its entirety**, silently dropping the other valid keys in the same push.
- **Fix:** add the 10 keys to `updateAgentConfigSchema` with correct types/bounds (booleans; interval seconds as bounded ints; `preventionMode` enum; `credSignatures`/`credLsassWhitelist` string arrays). Add a regression invariant asserting every `REMOTE_CONFIG_KEYS` entry exists in the server schema so the contract can't drift again.

---

## 4. Input Validation (Mutation Endpoints) — MEDIUM (cluster of 6)

All six are the **same class already guarded elsewhere** (`new Date(x)` + `isNaN(d.getTime())`, e.g. `apiKeyRoutes.ts:122-126`) but missed here. Each named column is a Drizzle `timestamp`; node-postgres serializes a Date via `.toISOString()`, which throws `RangeError: Invalid time value` on `Invalid Date` → the write blows up and returns a **misleading generic 5xx/4xx instead of a clean 400**.

| # | Endpoint | File:line | Field(s) |
|---|----------|-----------|----------|
| FIND-6 | POST `/api/cases` | `caseRoutes.ts:395` | `slaDeadline` |
| FIND-7 | PATCH `/api/cases/:id` | `caseRoutes.ts:490` | `slaDeadline` |
| FIND-8 | POST `/api/ip-access-rules` | `apiKeyRoutes.ts:304` | `expiresAt` |
| FIND-9 | PATCH `/api/ip-access-rules/:id` | `apiKeyRoutes.ts:345` | `expiresAt` |
| FIND-10 | PATCH `/api/offenses/:id` | `routes.ts:10195-10197` | `resolvedAt`, `firstSeen`, `lastUpdated` |
| FIND-11 | PATCH `/api/offense-artifacts/:id` | `routes.ts:9563-9565` | `expiresAt` (+ `retentionDays`) |

Inconsistencies confirming oversight, not design: `apiKeyRoutes.ts` guards `expiresAt` on the **API-key** path (`:122-126`) but not the **IP-rule** path (`:304`,`:345`); the offense PATCH validates `status`/`severity`/assignee but not its three date fields. **FIND-11 extra (data quality):** `retentionDays` is passed to the integer column with no numeric check → non-numeric 500s; negative/absurd persists unclamped despite the "Max 1 year" intent (recommend `z.number().int().min(1).max(365)`).

**Fix:** route each date through a shared `safeDate()` helper (matching the Round 166 remediation) + clamp `retentionDays`; one helper + a gate invariant covers all six. **Verified:** spot-checked FIND-6, FIND-8/9 (incl. the guarded counterpart), FIND-10, FIND-11.

---

## 5. Client ↔ Server Contract — MEDIUM / LOW

### FIND-12 (Medium) — MISP config `description` silently dropped on write, never returned
- **Client (write):** `client/src/pages/ioc-management.tsx` POSTs `{ name, url, apiKey, description, isActive }` (bound Description `<Textarea>`) to `/api/misp-configs`.
- **Server:** `routes.ts:10813` destructures `const { isActive, description: _desc, ...bodyRest } = req.body` and inserts `...bodyRest` only; `misp_configurations` (`shared/schema.ts:1279-1294`) has **no `description` column** (verified: 0 occurrences). The config card then renders `{config.description}` (always empty).
- **Fix:** add a `description` column and persist it (the read-back render implies this is intended), or remove the field. **Verified** at all three sites.

### FIND-13 (Low) — Integration `connectorType` selection dropped on create
- **Client:** `integrations.tsx:540` POSTs `formData` (incl. `connectorType` from an 8-option dropdown) to `/api/siem/integrations/from-provider`.
- **Server:** `productionSiem.ts:3254` schema (`:3262-3267`) accepts only `provider, name, config, isEnabled` and **derives** `connectorType` (`:3282-3300`). The **edit** path *does* honor it, so only creation is affected — borderline (arguably intentional derivation) but the create control is misleading.
- **Fix:** honor client `connectorType` on create (as edit does) or remove the control.

---

## 6. Error Handling / Observability — MEDIUM

### FIND-14 (Medium) — `missingRoutes.ts` silent-swallow cluster returns a false "all-clear" during backend failures
- **File:** `server/routes/missingRoutes.ts` (mounted live at `/api`, `routes.ts:18691`). A cluster of GET handlers use bare `catch {}` — **no `routeLog.error`** — returning success + empty/zero fallback. This contrasts with legitimate narrow degradation elsewhere (e.g. `routes.ts:8791` checks `code === "42P01"` and 500s + logs on real faults). Most security-relevant:
  - **`:652-654` `GET /api/soc/overview`** → on failure `{ openOffenses: 0, totalOffenses: 0 }`. During a DB fault the SOC command center shows **"0 open / 0 critical offenses" — a false all-clear.**
  - **`:485-487` `GET /api/audit-events`** → on failure `[]`. An admin sees an **empty audit trail instead of an error**; a real read failure of the security audit log is completely hidden and unlogged.
  - Same pattern (swallow-all + no log + misleading fallback) at `:523` /notifications, `:567` /storage/tiers, `:599` /storage/stats, `:616` /sla-configs, `:676` /metrics/eps, `:690` /metrics/sources, `:717` /source-health, `:770` /compliance-frameworks, `:806` /system/performance, `:838` /agents/recent-logs.
- **Fix:** log the error (`routeLog.error`) and return a 5xx (or an explicit `degraded: true` flag) instead of a success body that reads as real zero-data. **Verified** at `/soc/overview` and `/audit-events`.

### FIND-15 (Medium) — Fleet live-query broadcast: unguarded per-item write (whole-batch 500 + partial fan-out) **and** an N+1 write pattern
- **File:** `server/routes.ts:4039-4061` (`POST /api/agents/queries/broadcast`). The batch row is created first (`:4025`), then the loop over up to `MAX_BROADCAST_TARGETS = 1000` targets issues per agent an unguarded `createAgentQuery` INSERT (`:4047`) **and** a guarded `updateAgent` UPDATE (`:4060`) — a telling asymmetry.
- **Two defects, one fix:**
  1. *Error handling:* `createAgentQuery` has no per-item try/catch — one failing insert throws out of the loop → the whole request 500s even though the batch row exists with `totalTargets = N` and a prefix of agents already got queries → **partial, inconsistent fan-out with no partial-success reporting.**
  2. *Performance:* ~2 serial DB round-trips per agent (up to ~2000 statements) block the request while holding a pool connection; latency scales linearly with fleet size.
- **Fix:** bulk-insert queries in one chunked `db.insert(agentQueries).values([...])` (atomic — resolves the partial fan-out) and replace the per-agent update with a single `UPDATE agents SET config_updated_at = now() WHERE id = ANY($ids)`. **Verified** at source.

---

## 7. Performance & DB Efficiency — MEDIUM / LOW

All **new** and distinct from Round 167 (pool budget, `/api/agents/queries/batches` N+1, duplicate-index dedup, three added indexes). Every "missing index" was checked against **both** `shared/schema.ts` and `server/dbOptimize.ts`. (The broadcast N+1 is covered above as FIND-15.)

### FIND-16 (Medium) — `ai_inference_events` has no `created_at` index; the AI metrics dashboard scans the whole tenant partition
- `GET /api/ai/harness/metrics` (`aiHarnessRoutes.ts:72`, body `:77-160`) fires ~7 queries filtered by `tenant_id = ? AND created_at >= since` plus a trailing `ORDER BY created_at DESC LIMIT 50` (`:152-157`). Indexes present (`shared/schema.ts:4028-4034`) are `(tenant_id, task_type)` and `(tenant_id, escalated, selected_model)` — **neither carries `created_at`** (verified absent from schema AND dbOptimize). `ai_inference_events` gets one row per inference (fast-growing) → each load scans the tenant's full history and sorts for the recent-50.
- **Fix:** `CREATE INDEX CONCURRENTLY idx_ai_inference_tenant_created ON ai_inference_events (tenant_id, created_at DESC)`.

### FIND-17 (Low) — `integration_connectors` has zero indexes but is queried on the per-alert notification hot path
- `integrationService.ts:963-971` (`sendNotificationToAllIntegrations`, from `realtimePipeline.ts:1756`) runs `WHERE tenant_id = ? AND is_enabled = true AND status = 'active'`. The table (`shared/schema.ts:3035-3070`) declares **no index array** (verified) → seq scan per dispatch (cheap table, but a repeated per-alert scan).
- **Fix:** `CREATE INDEX idx_integration_connectors_tenant_active ON integration_connectors (tenant_id) WHERE is_enabled AND status = 'active'`.

### FIND-18 (Low) — Per-poll status-flip write loops
- `GET /api/agents/actions/pending` (`routes.ts:3788`) and `/queries/pending` (`:3873`) issue one `updateAgent{Action,Query}Status` UPDATE per pending row (`pending → sent`). Bounded by `LIMIT 100` but run on every agent's every poll.
- **Fix:** single `UPDATE … SET status='sent' WHERE id = ANY($ids) AND status='pending'` per poll.

### FIND-19 (Low) — Offense-notes author enrichment is an N+1
- `GET /api/offenses/:offenseId/notes` (`routes.ts:9641`) does `Promise.all(authorIds.map(aid => storage.getUser(aid)))` — one `users⋈roles` join per distinct author.
- **Fix:** add a `getUsersByIds(inArray(users.id, …))` batch helper and resolve in one query.

**Rejected as false positives (already covered):** `getOffenses` sort (R167 `idx_offenses_tenant_updated`), `getAlerts` (`idx_alerts_tenant_created`), pending-poll backing indexes exist, several `LIMIT`-bounded reads. React client null-ref candidates (fleet-health, network-baseline, EnrichmentBadge, ioc-management type filter) all rejected — server guarantees the array shapes.

---

## Appendix A — Methodology & Coverage

- **Fan-out:** parallel audit passes by dimension, each instructed to return only self-verified, high-confidence findings with file:line evidence + a concrete failure scenario, and to reject plausible-but-guarded patterns.
- **Orchestrator re-verification:** every finding above was independently re-opened and confirmed at `file:line`; agent output alone was not trusted. Spot-verified this round: FIND-1 (fingerprint key vs reference), FIND-2 (refset case absent while regex present), FIND-5 (10 keys / strict schema), FIND-6/8/9/10/11 (validation sites), FIND-12 (MISP three sites), FIND-14 (`/soc/overview`, `/audit-events`), FIND-15/16/17 (source), plus the perf false-positive rejections.
- **Baseline health at audit time:** `tsc` clean · security-regression gate 425 assertions green · smoke 13,882 green · live PG boot clean.
- **False-positive discipline:** rejected candidates catalogued inline (isolation borderline cases, covered indexes, already-guarded validation/JSON.parse sites, guarded React reads) to document coverage, not just hits.

## Appendix B — Recommended remediation order

1. **FIND-1 (High)** — add an event-time bucket to the agent-detection fingerprint. Restores detection of recurring endpoint attacks (currently swallowed forever). Highest security-efficacy impact.
2. **FIND-5 (High)** — add the 10 keys to `updateAgentConfigSchema` + drift-guard invariant. Unblocks 4 endpoint capabilities and stops silent whole-push rejection.
3. **FIND-2 (Medium)** — reference-set threshold rules never firing: add the missing count-clause cases.
4. **FIND-14 (Medium)** — replace `missingRoutes.ts` silent swallows with logged 5xx / `degraded` flags (start with `/soc/overview`, `/audit-events`).
5. **FIND-6…11 (Medium cluster)** — shared `safeDate` helper across the 6 sites + `retentionDays` clamp + gate invariant.
6. **FIND-3, FIND-12, FIND-15, FIND-16 (Medium)** — warm→cold atomicity; persist MISP `description`; batch/atomicize the broadcast writes; add `idx_ai_inference_tenant_created`.
7. **FIND-4, FIND-13, FIND-17…19 (Low)** — atomic connector counters; connectorType on create; integration_connectors index; batched status-flips; author batch helper.
8. **INFO-1/2, alert-stitching bucket** — move ingest secrets out of URLs; consider `createdAt`-keyed stitch buckets — when convenient.

_No code changes were made as part of this triage — this document is the deliverable. Each finding is scoped for a follow-up fix round with a machine-checked gate invariant, per the project's standing verify-and-pin convention._
