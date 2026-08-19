/**
 * B48-UI-P1-04 — Purple Team run state must survive worker boundaries.
 *
 * The Build 48 audit ran the selected cred-001 scenario: worker 3 accepted the
 * POST, injected 7 events and completed; worker 1 served the browser's polls
 * and returned 404 for the exact run ID, because run state lived only in a
 * module-local Map. The UI showed 0% coverage and no history.
 *
 * This test pins the durable-store contract with a LIVE database:
 *   1. createRunRecord makes the run visible (status running) before any 202
 *      could be polled — via the store, not the Map.
 *   2. hasActiveSimulation sees a running run cluster-wide (durable, not Set).
 *   3. A completed run — results, counters, coverage — is visible from a
 *      SEPARATE PROCESS whose in-memory Map is empty (the sibling-worker case),
 *      through getSimulationRun, getRecentRuns and countRuns.
 *   4. markRunFailed reconciles a row whose simulation never started, releasing
 *      the cluster-wide one-run-per-tenant gate.
 *   5. A `running` row older than the maximum simulation window is reported as
 *      failed (owning worker lost), not as a forever-running ghost.
 *
 * Run: npx tsx tests/b48-purple-team-durable-runs.test.ts   (needs DATABASE_URL)
 */
import { randomUUID } from "crypto";
import { spawnSync } from "node:child_process";
import { db } from "../server/db";
import { tenants, purpleTeamRuns } from "@shared/schema";
import { eq } from "drizzle-orm";
import {
  createRunRecord,
  markRunFailed,
  runSimulation,
  getSimulationRun,
  hasActiveSimulation,
} from "../server/purpleTeamEngine";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

async function main() {
  const tenantId = randomUUID();
  await db.insert(tenants).values({ id: tenantId, name: "b48-purple-t", contactEmail: "b48@test.local" });

  try {
    // ── 1. Pre-202 durable insert ────────────────────────────────────────────
    const runId = randomUUID();
    ok(await createRunRecord(runId, tenantId, ["cred-001"]), "createRunRecord inserts the running row");
    const pending = await getSimulationRun(runId);
    ok(pending?.status === "running", "the pre-202 row is already pollable (status running)");
    ok(pending?.tenantId === tenantId, "…scoped to the launching tenant");

    // ── 2. Cluster-wide active gate ──────────────────────────────────────────
    ok(await hasActiveSimulation(tenantId), "hasActiveSimulation sees the durable running row (no local Set entry needed)");

    // ── 3. Complete the run, then observe it from a fresh process ───────────
    const run = await runSimulation(tenantId, ["cred-001"], { dryRun: true, delayMs: 0, runId });
    ok(run.status === "complete" && run.id === runId, "dry-run simulation completes under the pre-allocated id");

    const child = spawnSync("npx", ["tsx", "tests/_b48-purple-child.ts", runId, tenantId], {
      cwd: new URL("..", import.meta.url).pathname,
      env: process.env,
      encoding: "utf8",
      timeout: 120_000,
    });
    let view: any = null;
    try { view = JSON.parse((child.stdout ?? "").trim().split("\n").pop() ?? "null"); } catch {}
    ok(child.status === 0 && !!view, `a separate process (empty run Map) can query the store${child.status !== 0 ? ` — child failed: ${child.stderr}` : ""}`);
    ok(view?.found === true, "sibling-worker view: GET runs/:id finds the run (the Build 48 repro returned 404 here)");
    ok(view?.status === "complete", "sibling-worker view: run status is complete");
    ok(view?.resultCount === 1, "sibling-worker view: per-scenario results travelled with the row");
    ok(view?.inList === true, "sibling-worker view: the run appears in the tenant's run history");
    ok(view?.total >= 1, "sibling-worker view: countRuns counts the durable rows");
    ok(view?.active === false, "sibling-worker view: completion released the cluster-wide run gate");

    // ── 4. A row whose simulation never started can be reconciled ───────────
    const orphanId = randomUUID();
    await createRunRecord(orphanId, tenantId, ["cred-001"]);
    ok(await hasActiveSimulation(tenantId), "an orphaned running row holds the gate closed…");
    await markRunFailed(orphanId, "launch refused after insert");
    const orphan = await getSimulationRun(orphanId);
    ok(orphan?.status === "failed" && !!orphan?.error, "…until markRunFailed reconciles it with safe error metadata");
    ok(!(await hasActiveSimulation(tenantId)), "…which releases the gate");

    // ── 5. Stale `running` rows read as failed, not forever-running ─────────
    const staleId = randomUUID();
    await db.insert(purpleTeamRuns).values({
      id: staleId,
      tenantId,
      status: "running",
      scenarioIds: ["cred-001"],
      totalScenariosRun: 1,
      startedAt: new Date(Date.now() - 40 * 60 * 1000),
    });
    const stale = await getSimulationRun(staleId);
    ok(stale?.status === "failed", "a running row past the maximum simulation window reads as failed (owning worker lost)");
    ok(!(await hasActiveSimulation(tenantId)), "…and does not wedge the one-run-per-tenant gate");
  } finally {
    await db.delete(purpleTeamRuns).where(eq(purpleTeamRuns.tenantId, tenantId)).catch(() => {});
    await db.delete(tenants).where(eq(tenants.id, tenantId)).catch(() => {});
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((err) => { console.error(err); process.exit(1); });
