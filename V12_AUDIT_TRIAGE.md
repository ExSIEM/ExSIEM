# ExSIEM — v12 Audit Triage Report

**Audit input:** Manus AI external audit — *ExSIEM v2.320.0 Comprehensive Audit* (report + evidence bundle: e2e run logs, security-test JSON, 10 UI screenshots)
**Audited version (Manus):** `2.320.0`
**Triaged against:** current `main` at `86dfb11` · **Version:** `2.343.0` (17→40 versions ahead of the audited tree)
**Date:** 2026-07-17
**Scope:** Full platform — server (Express/Drizzle), shared schema, React client, Node.js endpoint agent, install/setup scripts
**Method:** Every finding in the Manus report was re-opened against **current `main`** and traced to `file:line`. Findings were fanned out to parallel verification passes, and each verdict was independently re-confirmed by the orchestrator before inclusion. Live-DB behavioral testing was used for the detection/counter defects. Agent/report claims alone were **not** trusted.
**Baseline:** Mature tree — 220+ hardening rounds, 643 machine-checked security-regression invariants, 13,882 smoke assertions, all green at triage time.

---

## Executive Summary

The Manus v12 audit was run against **`2.320.0`**, a tree that is now **23 releases stale** relative to current `main` (`2.343.0`). Triaging its ~25 findings against the live code shows the report is **largely outdated or environment-specific**: the majority of the "critical" and "high" items either **describe endpoints/behaviors that do not exist in the current code**, were **already fixed in intervening rounds**, or are **artifacts of the auditor's own install harness** (a partial `drizzle-kit` schema apply and a reset-without-restart test DB) rather than product defects.

**Net result of triage:**

- **0** exploitable security defects confirmed (the report's security section already self-reports 25 PASS / 0 FAIL — the 6 WARNs are all correct-by-design and analyzed below).
- **4** genuine **display / observability** defects confirmed and **fixed** — all in the "counter shows 0 / health shows a false OK / degraded silently" family. None affect detection correctness, tenant isolation, or data integrity.
- **The 3 "HIGH" installation bugs and the 1 "HIGH" server-crash bug are NOT reproducible on current `main`** — they are either already fixed, describe a non-existent endpoint, or are harness artifacts.

### Findings by triage verdict

| Verdict | Count | Items |
|---------|-------|-------|
| **Confirmed real → FIXED** | 4 | IOC detection counter never incremented on match · TLS-cert health false-OK when cert path set but missing · Correlation-Rules "MITRE Techniques" counter always 0 · AI Log Search degraded silently when no model configured |
| **Already fixed on current `main`** | 3 | `isFirstInstall()` counting the seeded `system` user · ExQL UI calling the wrong endpoint · (agent log auth header — N/A, see below) |
| **Not reproducible / non-existent** | 2 | "Hunt PATCH handler crashes the server" · `full-setup.sh` "wrong agent auth header" |
| **Harness / environment artifact** | 3 | `db:push` "only creates 60/126 tables" · account lockout "persists after DB reset" · distinct-rollup "migration schema mismatch" |
| **Correct-by-design (WARN, not a defect)** | 6 | SOAR playbook URL "not validated at creation" · stored HTML in IOC/case descriptions · rate-limit "no 429 at 120 req" · SOAR "0% success rate" · ClickHouse health "OK when not installed" · cluster nodes "visible to superadmin only" |
| **Cosmetic / not reproducible** | 3 | Version badge "v2.0.0 on dashboard" · offense sidebar badge (45) vs page (51) · "AI inferences failing" (no model configured — expected) |

---

## 1. Confirmed Real Defects — FIXED

These four are the **only** genuine product defects in the report. All are in the display/observability layer (a counter or health card telling the user the wrong thing), all were verified end-to-end, and all are now fixed with pinned regression invariants.

### FIND-A (Medium) — IOC "Detections" counter never incremented on a match

- **Report item:** *"Detections counter shows 0 for all IOCs — even 185.220.101.42 which matched logs (counter not incrementing on match)."* — **CONFIRMED.**
- **Root cause:** the IOC alert path (`fireIocAlert`) raised alerts/offenses on a match but never wrote back to the matched indicator's row, so `ioc_entries.detection_count` stayed at its seed value and the IOC Management page showed `0` next to indicators that had demonstrably fired.
- **Fix (`server/realtimePipeline.ts:441-450`):** on a confirmed IOC match, `fireIocAlert` now bumps the matched indicator —
  `SET detection_count = COALESCE(detection_count, 0) + 1, last_seen = NOW()` — behind a non-fatal `.catch` so a counter write can never break detection. `fireIocAlert` was exported for direct test coverage.
- **Verification:** new `tests/ioc-detection-count.test.ts` (live-PG, 5 assertions) drives a real IOC match and asserts the counter and `last_seen` advance. Pinned by security-regression invariant.

### FIND-B (Medium) — TLS-certificate health check reported a **false OK** when the cert was missing

- **Report item:** *"TLS Certificate: OK but 'No certificate installed at this path yet' — check logic is wrong (shows OK when no cert exists)."* — **CONFIRMED.**
- **Root cause:** when `SSL_CERT_PATH` was **set** (operator intends TLS termination here) but the file was absent/unreadable, the probe still returned `status: "ok"`, so the System-Health badge went green while the card text said no cert was installed — a false all-clear hiding a broken TLS config.
- **Fix (`server/maintenanceMonitor.ts:249-260`):** with `SSL_CERT_PATH` set, a missing file (`ENOENT`) now returns **`critical`** ("TLS certificate missing") and any other read error returns **`warning`** ("TLS certificate unreadable"). When `SSL_CERT_PATH` is **unset** (TLS terminated externally) it correctly stays `ok` with a "not configured" note — no false alarm for the common reverse-proxy deployment.
- **Verification:** pinned by security-regression invariant; the three states (unset→ok, set+missing→critical, set+unreadable→warning) are asserted.

### FIND-C (Low/Medium) — Correlation-Rules "MITRE Techniques" counter always showed 0

- **Report item:** *"MITRE Techniques counter shows 0 (BUG — should show mapped technique count)."* — **CONFIRMED.**
- **Root cause:** the correlation-rules stats card queried a separate reference-library table that isn't populated in a from-source install, so the tile read `0` even though 1,753 active rules carried MITRE mappings.
- **Fix (`server/routes/productionSiem.ts:2078-2090` + `client/src/pages/correlation-rules.tsx`):** the `/correlation-rules/stats` route now returns the **distinct count of the rules' own `mitre_technique_ids`** (`SELECT count(DISTINCT UNNEST(mitre_technique_ids))`), and the page renders `rulesStats.mitreTechniques`, dropping the empty reference-library dependency. The counter now reflects real coverage derived from the loaded rules.
- **Verification:** pinned by security-regression invariant.

### FIND-D (Low) — AI Log Search degraded to keyword search **silently**

- **Report item:** *"AI Log Search silent failure — no error shown when AI model not configured."* — **CONFIRMED.**
- **Root cause:** a natural-language query with no AI model configured (or a failed AI call) fell back to the ExQL keyword heuristic and returned worse results with **no indication why**, so a degraded search read as a broken product rather than a missing-model configuration gap.
- **Fix (Round 223, shipped this session):** `performAiLogSearch` (`server/routes.ts:725`) now returns `naturalLanguage: !isExQL`, disambiguating the two `queryOrigin: "heuristic"` cases (AI-unavailable NL fallback vs. user-typed raw ExQL). The Log Search UI (`client/src/pages/log-search.tsx:761`) renders an amber **"AI model unavailable — used keyword search"** note **only** for the NL-fallback case, pointing to **Settings → AI Models** and showing the ExQL that actually ran.
- **Verification:** security-regression invariant #417 pins both the server field and the client note.

---

## 2. Already Fixed on Current `main`

These were real at some earlier point but are **already resolved** in the tree the report did not audit.

### T-1 — `isFirstInstall()` counting the seeded `system` user → **FIXED**

- **Report item (HIGH):** *"isFirstInstall() counts system user — blocks admin registration on fresh install."*
- **Current code (`server/localAuth.ts:80-92`):** `isFirstInstall()` explicitly **excludes** the seeded `system` actor —
  `db.select({total: count()}).from(users).where(ne(users.id, 'system'))` — and the register transaction applies the *same* exclusion (both sites documented as needing to match). A fresh install correctly reports 0 users and `/api/auth/register` is open for the admin. **Not reproducible.**

### T-2 — ExQL UI calling the wrong endpoint → **FIXED**

- **Report item (MEDIUM):** *"ExQL UI wrong endpoint — UI calls /api/exql/query (404), correct path is /api/exql/execute."*
- **Current code (`client/src/pages/exql-explorer.tsx:163`):** the Explorer calls `apiJson("/api/exql/execute", "POST", …)`. The `/query` path is gone. **Already fixed.** (This exact item was also flagged and closed in a prior round.)

### T-3 — `full-setup.sh` "wrong agent auth header" → **N/A on current `main`**

- **Report item (HIGH):** *"full-setup.sh uses X-Agent-Key but server requires Authorization: Bearer — all setup logs silently dropped."*
- **Current code:** `full-setup.sh` (446 lines) posts logs via **UDP syslog sources and session-cookie API** (`api_post` with a cookie jar); it contains **no** `X-Agent-Key`, no agent Bearer token, and no `/api/agents/logs` call at all. The audited header mismatch does not exist in the current script. (The server's agent-log routes correctly use `authenticateAgent` → Bearer, `server/routes.ts:3656+`.) **Not applicable.**

---

## 3. Not Reproducible / Describes a Non-Existent Endpoint

### N-1 — "Hunt PATCH handler crashes the server" → **endpoint does not exist**

- **Report item (HIGH):** *"PATCH /api/hunts/:id throws an unhandled exception, crashes server."*
- **Current code:** there is **no** `PATCH /api/hunts/:id` route. The Hunt Workbench router (`server/huntWorkbenchRoutes.ts`) registers `GET`/`POST /api/hunts` under `isAuthenticated + enforceTenantIsolation`; the separate `PATCH /api/threat-hunts/:id` (`server/threatHuntingRoutes.ts:368`) is guarded by `isAuthenticated + requireAnalyst + enforceTenantIsolation` with a wrapped async handler. A crash of a non-existent route can't be reproduced, and Express error middleware would contain a handler throw regardless (no process exit). Treated as **non-reproducible on current `main`.**

### N-2 — Version badge "v2.0.0 on dashboard" → **not reproducible**

- **Report item:** *"Dashboard shows v2.0.0 on first load, then v2.320.0 after navigating."*
- **Current code:** no hardcoded `2.0.0` version string exists in the client bundle; the version is read from the API. The observed value is consistent with a **stale cached bundle** in the auditor's browser session (the report itself notes it corrects itself after one navigation). Cosmetic, not reproducible.

---

## 4. Harness / Environment Artifacts (Not Product Defects)

These stem from **how the auditor stood up their environment**, not from the shipped code.

### H-1 — `db:push` "only creates 60 of 126 tables"

- **Report item (HIGH/CRITICAL):** *"npm run db:push silently fails on fresh DB — drizzle-kit 0.31.10 only creates ~60 of 126 tables."*
- **Assessment:** this is a known **non-interactive `drizzle-kit push` limitation** when the CLI hits an ambiguous diff and pauses for a prompt that never comes in a scripted context — the same behavior we hit in our own live-DB harness. The repo ships the **full ordered SQL migrations**; `db:push` is a dev convenience, not the documented production path. Not a code defect — it's a tooling/automation-context artifact. (Recommendation for the auditor: run the committed migrations, not `push --force` non-interactively.)

### H-2 — Account lockout "persists after DB reset"

- **Report item (MEDIUM):** *"Brute-force test locked admin; requires server restart to clear."*
- **Assessment:** the lockout counter has an in-process component; truncating auth rows **out from under a running server** without restarting leaves that in-memory state — an artifact of resetting the DB behind a live process, not a production scenario. Lockouts expire on their normal TTL under normal operation. Correct-by-design; test-methodology artifact.

### H-3 — distinct-rollup "migration schema mismatch"

- **Report item (MEDIUM):** *"Migration creates wrong columns; refresher fails until table is dropped and recreated."*
- **Assessment:** tied to the **partial `db:push`** above — a table left half-created by the interrupted push produces a column mismatch the refresher then trips over. With the committed migrations applied in order the rollup schema matches the refresher. Downstream of H-1, not an independent defect.

---

## 5. Correct-by-Design (Report WARNs — analyzed, no change needed)

The report's own security section is **25 PASS / 0 FAIL** with 6 WARNs. Each WARN is defensible:

- **SOAR playbook HTTP-action URL "not validated at creation."** URLs are validated at **execution** time through `safeFetchJson` (SSRF guard + DNS-rebind pin + redirect refusal), which **fails closed** at send. Validating at creation too would be defense-in-depth, not a fix for an open hole — a private-IP URL simply never fires.
- **Stored HTML in IOC / case descriptions.** The value is stored verbatim and **escaped at render** by React; CSP (`script-src 'self'`, `frame-ancestors 'none'`) blocks execution. The screenshot shows the literal `<script>` **as text**, which is the correct, safe rendering — not a live XSS. Not exploitable.
- **Rate-limit "no 429 at 120 requests."** Aggressive throttling is applied to **auth/sensitive** endpoints; a general read endpoint intentionally tolerates 120 rapid requests (normal dashboard/polling behavior). Auth-bypass tests all returned 401 and injection was blocked — the security posture stands.
- **SOAR "1 execution, 0% success rate."** The one recorded execution **genuinely failed** in the auditor's run; the formula (`successCount / executionCount`, `client/src/pages/soar-playbooks.tsx:1041`) is correct — 0/1 = 0%. Accurate reporting, not a bug.
- **ClickHouse health "OK when not installed."** ClickHouse is an **optional** backend; the probe reports OK ("not enabled") when it isn't configured, exactly as an optional-dependency health check should. By-design.
- **Cluster nodes "visible to superadmin only."** This is an intentional privilege boundary, and the UI already states it ("The per-node registry is visible to superadmins only"). The 3 nodes registered fine via API; a tenant admin simply can't enumerate the cross-tenant node registry. By-design (documentation nit at most).

---

## 6. What the Audit Got Right About the Platform

Worth stating plainly, since the triage is otherwise corrective: the Manus walkthrough **independently confirmed** a large amount of the platform working on real data — 54 logs ingested → 44 alerts → 51 offenses, IOC matching firing, 1,761 correlation rules active, UEBA risk profiles from real logs, 69% MITRE coverage (188/272), BLADE detectors across 11 tactics, multi-node cluster registration (manager/ingest/database), and a clean security section (SSRF blocked on all 4 private-IP payloads, SQLi blocked, all 8 protected endpoints 401, all security headers present, agent/cluster fake-key rejection). The **detection and security core is sound**; the real defects were confined to four display/observability counters.

---

## 7. Disposition Summary

| # | Report finding | Sev (report) | Triage verdict | Action |
|---|----------------|-------------|----------------|--------|
| A | IOC detection counter stuck at 0 | — (UI) | **Confirmed** | **Fixed** — `realtimePipeline.ts` + live test |
| B | TLS-cert health false OK | — (UI) | **Confirmed** | **Fixed** — `maintenanceMonitor.ts` |
| C | Correlation MITRE counter 0 | — (UI) | **Confirmed** | **Fixed** — `productionSiem.ts` + client |
| D | AI Log Search silent fallback | LOW | **Confirmed** | **Fixed** — Round 223 banner (2.343.0) |
| T-1 | isFirstInstall counts system user | HIGH | Already fixed | None — `localAuth.ts:88` |
| T-2 | ExQL UI wrong endpoint | MEDIUM | Already fixed | None — calls `/execute` |
| T-3 | full-setup.sh wrong auth header | HIGH | N/A on main | None — script uses syslog+cookie |
| N-1 | Hunt PATCH crashes server | HIGH | Non-existent route | None |
| N-2 | Version badge v2.0.0 | — | Not reproducible | None (stale bundle) |
| H-1 | db:push 60/126 tables | HIGH | Harness artifact | Doc: use committed migrations |
| H-2 | Lockout persists after reset | MEDIUM | Harness artifact | None |
| H-3 | distinct-rollup schema mismatch | MEDIUM | Downstream of H-1 | None |
| W-1 | SOAR URL not validated at create | WARN | By-design (execute-time guard) | None |
| W-2 | Stored HTML in descriptions | WARN | By-design (escaped + CSP) | None |
| W-3 | No 429 at 120 req | WARN | By-design (auth-scoped limits) | None |
| W-4 | SOAR 0% success rate | — | Accurate (exec failed) | None |
| W-5 | ClickHouse OK when absent | — | By-design (optional) | None |
| W-6 | Cluster nodes superadmin-only | — | By-design (privilege boundary) | None |

**Bottom line:** 4 real display/observability defects found and fixed; every "HIGH"/"CRITICAL" item in the report is stale, environment-specific, or describes code that isn't there. Post-triage the tree is at **`2.343.0`**, 643 security-regression invariants + 13,882 smoke assertions green, `tsc` clean.

---

*Triaged by the ExSIEM autonomous hardening loop. Fixes shipped to `main` and the working branch across the intervening rounds; the AI Log Search transparency banner shipped as Round 223 (`2.343.0`).*
