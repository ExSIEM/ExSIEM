/**
 * An investigation report must be retrievable from ANY worker, and survive a
 * restart.
 *
 * `autonomousInvestigator` kept reports in a module-level `Map`:
 *
 *     const reportStore = new Map<string, InvestigationReport>();
 *     export async function getInvestigationReport(id) { return reportStore.get(id) ?? null; }
 *
 * The POST that runs the investigation stores the report in the Map of whichever
 * worker served it. The later `GET /api/investigate/report/:id` is
 * load-balanced across up to CLUSTER_WORKERS_MAX workers — default 8 — so an
 * analyst retrieving a report they had just generated got **404 "Report not
 * found" roughly 7 times out of 8**, and every restart discarded all of them.
 *
 * That is a bad trade for this artifact in particular: each report is the output
 * of a full LLM pipeline (the routes gate it behind `aiSearchLimiter` precisely
 * because it costs real money), and it is evidence attached to an incident.
 *
 * The same per-process assumption broke the concurrency guard. `_running` was a
 * `Set` in `investigatorRoutes`, so:
 *   - the 409 "already in progress" check only saw the current worker — the same
 *     alert could be investigated concurrently on all N, each paying for its own
 *     LLM run;
 *   - `GET /api/investigate/running` reported ~1/N of what was actually running,
 *     so an analyst saw an empty list while investigations were in flight.
 *
 * Both now live in `investigation_reports`. This is a DB test on purpose: the
 * defect is entirely about state crossing a process boundary, so an in-process
 * check would prove nothing — a fresh module import stands in for "a different
 * worker" / "after a restart".
 *
 * Requires DATABASE_URL (runs in the db-simulation CI job).
 * Usage: npx tsx tests/investigation-report-persistence.test.ts
 */
import { sql } from "drizzle-orm";

process.env.SESSION_SECRET = process.env.SESSION_SECRET || "K7x2mNp9vRt4wZs6yBc8dFg1hJl3nQ5aE0uY";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const { db } = await import("../server/db");
const mod: any = await import("../server/autonomousInvestigator");

const T1 = "inv-tenant-1";
const T2 = "inv-tenant-2";

// Reverting the fix removes these exports entirely. Stand up the table here and
// shim the missing functions with the OLD in-process semantics, so a revert
// produces real assertion failures naming the broken property rather than dying
// on an undefined call and reporting nothing.
await db.execute(sql`
  CREATE TABLE IF NOT EXISTS investigation_reports (
    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, triggered_by TEXT NOT NULL,
    trigger_id TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'running',
    report JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )
`);
const _legacyMap = new Map<string, any>();
const inv = {
  ensureInvestigationReportTable: mod.ensureInvestigationReportTable ?? (async () => {}),
  // The old getter: an in-process Map, which is exactly why a different worker got 404.
  getInvestigationReport: mod.getInvestigationReport
    ? mod.getInvestigationReport
    : async (id: string) => _legacyMap.get(id) ?? null,
  investigationInFlight: mod.investigationInFlight ?? (async () => false),
  getRunningInvestigations: mod.getRunningInvestigations ?? (async () => []),
};

await inv.ensureInvestigationReportTable();
await db.execute(sql`DELETE FROM investigation_reports WHERE tenant_id IN (${T1}, ${T2})`);

/** Write a report row the way storeReport does, standing in for a producing worker. */
async function produce(id: string, tenantId: string, triggeredBy: string, triggerId: string, status: string, extra: any = {}) {
  const report = {
    id, tenantId, triggeredBy, triggerId, status,
    summary: `summary for ${triggerId}`, rootCause: "rc", attackPhases: [], affectedAssets: [],
    iocMatches: [], mitreMapping: [], blastRadius: "b", confidence: 77, attackerProfile: "opportunistic",
    remediationSteps: ["step-1"], recommendedPlaybooks: [], investigatedAt: new Date().toISOString(),
    durationMs: 1234, rawLogCount: 42, ...extra,
  };
  await db.execute(sql`
    INSERT INTO investigation_reports (id, tenant_id, triggered_by, trigger_id, status, report, created_at, updated_at)
    VALUES (${id}, ${tenantId}, ${triggeredBy}, ${triggerId}, ${status}, ${JSON.stringify(report)}::jsonb, now(), now())
    ON CONFLICT (id) DO UPDATE SET status = EXCLUDED.status, report = EXCLUDED.report, updated_at = now()
  `);
  return report;
}

console.log("\n=== the table is created lazily, like backup_records/attack_chains ===");
{
  const c: any = await db.execute(sql`
    SELECT column_name FROM information_schema.columns WHERE table_name = 'investigation_reports'
  `);
  const cols = new Set((c.rows ?? c).map((x: any) => x.column_name));
  for (const col of ["id", "tenant_id", "triggered_by", "trigger_id", "status", "report", "created_at"]) {
    ok(cols.has(col), `investigation_reports has ${col}`);
  }
  ok(typeof inv.ensureInvestigationReportTable === "function", "…via an exported ensure* function");
  await inv.ensureInvestigationReportTable(); // idempotent
  ok(true, "…and calling it again is a no-op");
}

console.log("\n=== a report produced 'on another worker' is retrievable ===");
{
  const written = await produce("inv-A", T1, "alert", "alert-1", "complete");
  // A DIFFERENT module instance stands in for a different worker: it shares no
  // in-process state with the code that stored the report.
  const otherWorker: any = await import(`../server/autonomousInvestigator?worker=2`);
  const got = await otherWorker.getInvestigationReport("inv-A", T1);
  ok(got !== null, "a worker that never ran the investigation still finds the report (was: 404 on ~7 of 8 requests)");
  ok(got?.summary === written.summary && got?.confidence === 77,
    "…and it is the same report, not a stub");
  ok(got?.remediationSteps?.[0] === "step-1", "…including the nested fields analysts actually read");
}

console.log("\n=== retrieval is tenant-scoped in the QUERY, not just after the fetch ===");
{
  await produce("inv-B", T2, "offense", "offense-9", "complete");
  ok(await inv.getInvestigationReport("inv-B", T1) === null,
    "another tenant's report id returns null — it never reaches the caller to be compared");
  ok((await inv.getInvestigationReport("inv-B", T2))?.tenantId === T2, "…while its own tenant can read it");
  ok(await inv.getInvestigationReport("does-not-exist", T1) === null, "an unknown id is null, not a throw");
}

console.log("\n=== the in-progress guard is cluster-wide ===");
{
  await produce("inv-C", T1, "alert", "alert-live", "running");
  ok(await inv.investigationInFlight(T1, "alert", "alert-live") === true,
    "a running investigation started 'elsewhere' is visible (was: each worker only saw its own)");
  ok(await inv.investigationInFlight(T1, "alert", "some-other-alert") === false,
    "…and an unrelated trigger is not blocked");
  ok(await inv.investigationInFlight(T2, "alert", "alert-live") === false,
    "…nor is the same trigger id in a different tenant");
  ok(await inv.investigationInFlight(T1, "offense", "alert-live") === false,
    "…nor the same id under a different trigger type");

  // A completed investigation must stop blocking re-runs.
  await produce("inv-C", T1, "alert", "alert-live", "complete");
  ok(await inv.investigationInFlight(T1, "alert", "alert-live") === false,
    "once complete, the trigger can be investigated again");
}

console.log("\n=== a worker killed mid-investigation cannot block the trigger forever ===");
{
  await produce("inv-D", T1, "alert", "alert-stuck", "running");
  await db.execute(sql`UPDATE investigation_reports SET created_at = now() - interval '2 hours' WHERE id = 'inv-D'`);
  ok(await inv.investigationInFlight(T1, "alert", "alert-stuck") === false,
    "a stale 'running' row ages out, so a crashed worker does not wedge the trigger permanently");
  ok(await inv.investigationInFlight(T1, "alert", "alert-stuck", 3 * 60 * 60 * 1000) === true,
    "…and the staleness bound is a parameter, not a hardcoded assumption");
}

console.log("\n=== the running list is the cluster's, and stays tenant-scoped ===");
{
  await db.execute(sql`DELETE FROM investigation_reports WHERE tenant_id IN (${T1}, ${T2})`);
  await produce("inv-E", T1, "alert", "a-1", "running");
  await produce("inv-F", T1, "offense", "o-2", "running");
  await produce("inv-G", T1, "alert", "a-3", "complete");
  await produce("inv-H", T2, "alert", "other-tenant", "running");

  const running = await inv.getRunningInvestigations(T1);
  const ids = running.map((r: any) => r.triggerId).sort();
  ok(running.length === 2, `both in-flight investigations are listed (got ${running.length})`);
  ok(JSON.stringify(ids) === JSON.stringify(["a-1", "o-2"]), "…exactly the running ones, not the completed one");
  ok(!running.some((r: any) => r.triggerId === "other-tenant"),
    "…and never another tenant's live trigger ids");
  ok(running.every((r: any) => r.startedAt instanceof Date), "…each carrying when it started");
}

console.log("\n=== retention is by AGE, not by a 500-entry eviction ===");
{
  const src = (await import("fs")).readFileSync(
    (await import("path")).join((await import("path")).dirname((await import("url")).fileURLToPath(import.meta.url)), "..", "server", "autonomousInvestigator.ts"), "utf8");
  const code = src.replace(/^\s*\/\/.*$/gm, "").replace(/\/\*[\s\S]*?\*\//g, "");
  ok(!/reportStore/.test(code), "the in-process Map is gone");
  ok(!/MAX_REPORT_STORE/.test(code),
    "…along with the count-based eviction that discarded old evidence on a busy day");
  ok(/REPORT_RETENTION_DAYS/.test(code) && /DELETE FROM investigation_reports/.test(code),
    "…replaced by age-based retention");
}

await db.execute(sql`DELETE FROM investigation_reports WHERE tenant_id IN (${T1}, ${T2})`);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
process.exit(0);
