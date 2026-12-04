# ExSIEM v15 SOC-Acceptance Audit — Remediation Map (2.351.0 → 2.352.0)

Triage of the external v15 audit (Test Matrix + Defect Register against 2.351.0). Each finding was
verified against **current code**, and every real defect fixed and verified against **live
PostgreSQL**. One finding is dev-tooling-only and accepted with mitigation.

| ID | Sev | Finding | Verdict | Status |
|----|-----|---------|---------|--------|
| F-001 | High | Threshold detections preserve only one contributing event as evidence | CONFIRMED REAL | ✅ Fixed |
| F-002 | High | One source event produced three separate offenses | CONFIRMED REAL | ✅ Fixed |
| F-003 | Med | BLADE offense reuse increments `log_count` without linking evidence | CONFIRMED REAL | ✅ Fixed |
| F-004 | Med | SPA `index.html` cached one year immutable | CONFIRMED REAL | ✅ Fixed |
| F-005 | Med | Dev/build dependency advisories | DEV-ONLY (prod audit = 0) | ⏸ Accepted + mitigated |
| F-006 | Low | Detection E2E can pass while offense creation fails | CONFIRMED REAL | ✅ Fixed |

---

## F-001 — Threshold evidence completeness (High)

**Root cause.** `fireIfThresholdMet` counts the whole time-window in the DB, but on a fire it passed
only the single representative trigger log to `createAlertFromRule`, which stored
`ARRAY[triggerLog.id]`. A 6-event SSH brute force produced an alert with one `source_log_ids` UUID,
an offense `log_count` of 1, and one `log_offense_mapping` row.

**Fix (`server/realtimePipeline.ts`).** On a threshold fire (non single-event), re-query the SAME
bounded window with the SAME `tenant / timestamp / patternClause / groupByClause` predicates already
used for the count, collect the matching log ids (bounded `LIMIT 500`), and pass a deduped array
(trigger log always included) into `createAlertFromRule`. The alert INSERT stores the full array;
the `ON CONFLICT (fingerprint)` path UNIONs new contributing ids into the existing alert's evidence
and maps them onto that alert's offense. `createOffenseFromAlert` already maps every
`alert.sourceLogIds` and sets `log_count` from unique mappings.

**Verified live.** `tests/acceptance-e2e.test.ts` Item 2b: 6 brute-force events → alert
`source_log_ids`.length = 6, offense maps 6 logs, `log_count` = 6.

## F-002 — One source event, three offenses (High)

**Root cause.** BLADE inserted a high/critical alert AND separately called `createBladeOffense`,
leaving the alert unlinked (`offenseId` null). The alert-stitching engine (which offenses only
UNLINKED alerts) then created a SECOND BLADE offense; the correlation engine created a third for the
same source log. Result: `correlation_engine` + `blade_engine` + `alert_stitching` = three offenses.

**Fix (`server/uebaEngine.ts`).** `createBladeOffense` now takes the alert id and:
1. **Cross-engine attach** — if an OPEN/investigating incident (any engine) already maps any of the
   anomaly's `relatedLogIds` within a bounded 24h window, attach to it (link alert + map evidence)
   instead of creating a parallel offense.
2. **Alert linkage** — links the BLADE alert to whichever offense it settles on, so the stitching
   engine can't create a duplicate. The caller inserts each BLADE alert with `returning({id})` and
   passes the id in.

**Verified live** (throwaway harness driving the REAL `runUebaAnalysis`): one anomaly → exactly one
`blade_engine` offense with every BLADE alert linked; when a correlation offense already holds the
same source log, BLADE attaches to it — no new offense, no parallel `blade_engine` offense, alert
linked to the correlation incident.

## F-003 — Offense reuse without evidence mapping (Medium)

**Root cause.** The existing-offense branch of `createBladeOffense` executed
`log_count = log_count + 1` and returned before inserting the new `relatedLogIds` into
`log_offense_mapping`, so the displayed count could exceed the Logs-tab evidence.

**Fix.** All reuse paths map evidence via the shared `recordOffenseLogMappings` (ON CONFLICT DO
NOTHING) and let it keep `log_count` in step with UNIQUE mappings — never a bare counter bump.
**Verified live**: `log_count` == distinct mapped logs.

## F-004 — SPA entry document cached immutably (Medium)

**Root cause.** `express.static(distPath, { maxAge: "1y", immutable: true })` applied a one-year
immutable cache to every file, including `index.html`, before the no-cache SPA fallback could run —
so `GET /` and `GET /index.html` pinned browsers to stale HTML referencing removed hashed bundles
after an upgrade.

**Fix (`server/vite.ts`).** A `setHeaders` callback overrides the entry document
(`index.html`) to `no-cache, no-store, must-revalidate`; content-hashed assets keep the 1-year
immutable cache.

## F-005 — Dev/build dependency advisories (Medium) — ACCEPTED

`npm audit --omit=dev` reports **0** vulnerabilities. The full-tree advisories are in build-only
tooling (vite / esbuild / drizzle-kit / @babel/core), fixable only by major-version upgrades. The
Linux production runtime is unaffected. Mitigations in place: dev servers bind loopback; CI runs
isolated with least privilege. Deferred to a planned toolchain-upgrade round rather than force-fixed
inside a defect round (a Vite/drizzle-kit major bump carries build-breakage risk out of scope here).

## F-006 — Detection E2E green while offense fails (Low)

**Root cause.** `tests/detection-e2e.test.ts` never seeded the canonical `system` actor, so
offense creation (`createdBy:"system"`, FK → users.id) FK-failed and was swallowed inside
`createOffenseFromAlert`; the alert-only assertions still passed.

**Fix.** Seed the `system` user and assert offense creation + source-log mapping for the
high-severity single-event rule. **Verified**: 6/6 (was 4/4), including the offense path that
previously errored silently.

---

## Verification summary (2.352.0)

- Acceptance harness (`scripts/acceptance.sh`): **5/5 items PASS**, in-process suite **25/25**.
- `tests/detection-e2e.test.ts`: **6/6** (live PostgreSQL).
- BLADE offense-authority (live `runUebaAnalysis`): **7/7**.
- BLADE/UEBA regression suites: ueba-detectors 41/0, blade-engine 15/0, blade-detectors 44/0.
- Security-regression gate: **704/0** (invariants #440–#443 added). Smoke **13,882/0**. `tsc` clean.
- `npm audit --omit=dev` = **0** vulnerabilities.
