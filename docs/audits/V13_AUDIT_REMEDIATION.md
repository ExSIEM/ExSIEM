# ExSIEM — v13 SOC-Acceptance Audit Remediation Report

**Audit input:** *ExSIEM 2.344.0 SOC Acceptance and Full Code Audit* (report + Test Matrix + Defect Register)
**Audited version:** `2.344.0` · **Release decision in audit:** NO-GO until Highs corrected
**Remediated in:** `2.345.0` (Round 224) · commit `8c357e0` on `main`
**Date:** 2026-07-18
**Method:** Every finding re-triaged against current `main` (each CONFIRMED at `file:line` via parallel verification), fixed, and pinned by a machine-checked security-regression invariant. The two High detection-path fixes were additionally verified against a live PostgreSQL.

---

## Outcome

**All 12 findings (0 Critical, 5 High, 4 Medium, 3 Low) are CONFIRMED and FIXED.** Every audit "release gate" is now satisfiable:

| Audit release gate | Status |
|--------------------|--------|
| 0 Critical / 0 High production dependency advisories | ✅ `npm audit --omit=dev` → 0 Critical, 0 High (was 1 High + 6 Moderate) |
| Every high/critical offense has ≥1 valid persisted source-log mapping | ✅ F-002 fixed + live-tested |
| One source log can't create duplicate offenses for the same entity/technique/window | ✅ F-003 stitch fixed + live-tested |
| Resolved DB connection budget stays below `max_connections` on 8–64 core hosts | ✅ F-001 worker cap + budget clamp |
| Offline installer makes zero outbound calls or fails before host mutation | ✅ F-005 fixed |
| Fresh source install creates all extensions/indexes, non-zero on failure | ✅ F-006 bootstrap wrapper |
| UDP/TCP/HTTP/agent copies of one line produce equivalent canonical fields | ✅ F-007 canonical normalizer |

**Verification:** tsc clean · security-regression gate **667** (10 new invariants #421–#430) · smoke **13,882** · production build (both bundles) green · new live-PG test `tests/offense-stitch-and-evidence.test.ts` passes **5/5**.

---

## Finding-by-finding remediation (retest map)

### F-001 (High) — worker/pool sizing could exceed the PostgreSQL connection ceiling
- **Fix:** `server/cluster.ts` caps production auto-workers at `CLUSTER_WORKERS_MAX` (default 8) instead of unbounded `os.cpus().length`. `server/db.ts` now **clamps** the per-worker main+copy pools (each floored at 1) so the resolved cluster total — `(main × replica-factor + copy) × workers` — fits `DB_MAX_CONNECTIONS` with **15% headroom**, replacing the advisory-only error.
- **Retest:** boot on 8/16/32/64-core hosts → total budget stays < `max_connections` with ≥15% headroom. On a single-worker run the boot log now reads `connection budget: 66/worker … = 66 max` (≤ 100); high-core clamps are logged as `connection budget clamped to fit DB_MAX_CONNECTIONS`.
- **Invariant:** #421.

### F-002 (High) — endpoint pre-detection alerts/offenses without source-log evidence
- **Fix:** the persisted `security_logs` UUID is **pre-minted at the ingestion boundary** (`IngestableLog.id`, honored by `processIngestedLogs`), threaded onto the agent detection entry (`logId`), and written into the promoted alert's `source_log_ids` and the offense's `minimalLog.id` — so `createOffenseFromAlert` records a `log_offense_mapping` row and a correct `log_count`. (`server/routes.ts`, `server/agentDetectionAlerts.ts`.)
- **Retest:** generate an endpoint pre-detection alert → `alert.source_log_ids` non-empty, `offense.log_count` = unique mappings, Offense-Logs API returns the triggering event. **Live-verified:** the new test asserts the mapping row + `log_count ≥ 1`.
- **Invariant:** #422.

### F-003 (High) — one shadow-copy deletion event created five critical offenses
- **Fix:** `createOffenseFromAlert` now runs a **canonical-incident stitch** — an advisory lock + lookup on `alerts.source_log_ids && [thisLog]` within a **15-minute window** — *before* the per-rule dedup, collapsing alerts that share the same source log into ONE offense (each rule's alert retained as evidence). Gated on a real source-log id; the source-log lock is acquired before the per-rule lock so the two-lock path is deadlock-free. (`server/realtimePipeline.ts`.)
- **Retest:** replay one `vssadmin delete shadows` event → one canonical offense with all matched rule alerts attached. **Live-verified:** 5 distinct-rule alerts on one log → **1 offense** with all 5 alerts linked; a *different* source log still creates a separate offense (no over-merge).
- **Invariant:** #423.

### F-004 (High) — adm-zip memory-exhaustion advisory
- **Fix:** `adm-zip` bumped to `^0.6.0` (patched); `server/maxmindService.ts` adds a **compressed-archive size cap before** `AdmZip` parses the central directory.
- **Retest:** `npm audit --omit=dev` → **0 Critical / 0 High** (verified: now only 1 Low from a dev-tool's transitive esbuild). Malicious-ZIP fixture is refused before parse.
- **Invariant:** #424.

### F-005 (High) — `install.sh --offline` still ran `apt-get` for PostgreSQL
- **Fix:** `install_postgresql()` and `setup_database_node()` guard on `NETWORK_OFFLINE`: in offline mode they validate a pre-installed PostgreSQL and **fail fast with a prerequisite list before any host mutation**, making zero outbound calls (mirrors the existing `update_system`/`install_nodejs` offline guards).
- **Retest:** run with networking disabled → zero outbound attempts; succeeds from preloaded PostgreSQL or fails cleanly before mutation.
- **Invariant:** #425.

### F-006 (Medium) — `db:push` omitted `pg_trgm`, could exit 0 after an index error
- **Fix:** new `tools/db-push.cjs` (wired to `db:push`/`db:migrate`/`db:push:force`) creates `pg_trgm`/`pgcrypto` before `drizzle-kit push` and **propagates a non-zero exit**; the three source-install doc snippets are updated.
- **Retest:** run against a blank DB with no extensions → wrapper installs/validates extensions, creates all indexes, exits non-zero on any failure.
- **Invariant:** #426.

### F-007 (Medium) — direct vs agent-relayed syslog stored different source/message/sourceIp
- **Fix:** a shared `normalizeRelayedSyslog` (exported from `server/syslogWorker.ts`) derives `source=hostname`, header-stripped `message`, and `sourceIp` for `syslog:<ip>`-tagged agent entries **identically to the direct listener** (handles PRI-present and PRI-pre-stripped lines). (`server/routes.ts`.)
- **Retest:** feed the same line via UDP, TCP, and agent relay → equivalent canonical `source`/`message`/`sourceIp`; transport metadata (`syslog:<ip>`) preserved separately in `rawPayload`.
- **Invariant:** #427.

### F-008 (Medium) — world-map dataset not in the release archive
- **Fix:** `client/public/world-atlas-countries-110m.json` is now **committed** (world-atlas@2, MIT), and the prebuild verifies a **pinned SHA-256**; an air-gapped build reports `present (checksum verified)` with no network.
- **Retest:** build + install with networking disabled → the world map renders country geometry with zero downloads.
- **Invariant:** #428.

### F-009 (Medium) — Moderate advisories in js-yaml / cloud-storage chains
- **Fix:** `js-yaml` bumped to `^4.2.0`; a scoped `uuid ^11.1.1` override under `@google-cloud/storage` clears the transitive `uuid`/`gaxios`/`teeny-request`/`retry-request` chain. The Sigma-import YAML DoS was already bounded by `assertBoundedSigmaYaml` (kept as defense-in-depth).
- **Retest:** `npm audit --omit=dev` → the six Moderates cleared; YAML resource-exhaustion tests still pass.
- (Covered by the 0-High/0-Critical audit assertion; js-yaml bound also pinned by the existing Sigma-DoS invariant.)

### F-010 (Low) — README version banner stale
- **Fix:** banner synced to `VERSION`/`package.json`, and invariant **#315 extended** to fail the gate whenever the README banner drifts from the release version.
- **Retest:** bump the version without updating the banner → the gate fails.
- **Invariant:** #315 (extended).

### F-011 (Low) — disk preflight could print an impossible free-space value
- **Fix:** `install.sh` validates the `df` value is numeric and credible (≤ 1 PB) before enforcing/printing it; overlay/virtual filesystems report "unknown" and soft-pass instead of showing an overflow sentinel or spuriously exiting on non-numeric output.
- **Retest:** run preflight on ext4/XFS/ZFS/overlayfs/tmpfs and large sparse FS → no nonsense value, no false failure.
- **Invariant:** #429.

### F-012 (Low) — HTTP integration test assumed public DNS
- **Fix:** the AI-model create test uses a **literal public-IP endpoint** (DNS-independent, still passes the SSRF public-IP check), so it's deterministic in air-gapped CI. SSRF fail-closed coverage stays in `tests/ai-model-ssrf.test.ts`.
- **Retest:** run the suite in an isolated lane → passes both online and offline without weakening SSRF tests.
- **Invariant:** #430.

---

## What the audit confirmed working (unchanged)

The audit independently validated the core SIEM path end-to-end on real infrastructure — production Node 22 startup, fresh first-admin registration, the real Linux agent forwarding attributed telemetry, UDP/TCP syslog into the pipeline, 340/340 GET routes, 28/28 CRUD checks, bare-IP search accuracy, Windows 4104-no-longer-false-positive / 1102-still-detects, and rule-derived offense evidence integrity. None of those regressed; this round closed only the confirmed reliability/forensic/packaging gaps.

---

*Remediated by the ExSIEM autonomous hardening loop. Shipped to `main` and `claude/edr-compliance-agent-8yp6k5` as Round 224 (`2.345.0`). Ready for retest.*
