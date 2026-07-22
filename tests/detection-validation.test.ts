/**
 * Continuous detection validation — regression-diff + break-alert contract.
 *
 * The security-critical behavior: when a detection that PREVIOUSLY fired stops
 * firing, that transition (detected → missed) is flagged as a regression and
 * raises exactly one alert. Coverage that stays broken, and newly-missing
 * scenarios that were never detected, must NOT re-alert (no fatigue).
 *
 * Drives the real recordAndDetectRegressions seam with synthetic coverage
 * against live Postgres (the alert insert/dedup path is real) — no pipeline
 * boot, no stubbing of ES bindings.
 */

import { db } from "../server/db";
import { alerts, tenants, detectionCoverageSnapshots } from "@shared/schema";
import { eq, and, like } from "drizzle-orm";
import { randomUUID } from "node:crypto";
import {
  diffRegressions,
  recordAndDetectRegressions,
  getCoverageHistory,
  _resetDetectionValidationForTest,
  type ScenarioCoverage,
} from "../server/detectionValidation";

let passed = 0, failed = 0;
function check(name: string, cond: boolean, detail?: string) {
  if (cond) { passed++; console.log(`  PASS  ${name}`); }
  else { failed++; console.log(`  FAIL  ${name}${detail ? ` — ${detail}` : ""}`); }
}

const cov = (detected: boolean): ScenarioCoverage[] => [
  { scenarioId: "cred-001", name: "SSH Brute Force", mitreId: "T1110.001", detected, partial: false, coverageScore: detected ? 100 : 0 },
];
const meta = (overall: number) => ({
  runId: randomUUID(), at: new Date().toISOString(),
  overallCoverage: overall, detectedCount: overall === 100 ? 1 : 0, partialCount: 0, missedCount: overall === 100 ? 0 : 1,
});

async function main() {
  // ── Pure diff logic ────────────────────────────────────────────────────────
  check("diff: detected→missed is a regression", JSON.stringify(diffRegressions(cov(true), cov(false))) === JSON.stringify(["cred-001"]));
  check("diff: missed→missed is NOT a regression", diffRegressions(cov(false), cov(false)).length === 0);
  check("diff: missed→detected (recovery) is NOT a regression", diffRegressions(cov(false), cov(true)).length === 0);
  check("diff: no prior snapshot → no regression", diffRegressions(undefined, cov(false)).length === 0);

  // ── Live alert path ─────────────────────────────────────────────────────────
  const tenantId = `dv-test-${Date.now()}`;
  await db.insert(tenants).values({ id: tenantId, name: tenantId, contactEmail: `${tenantId}@test.local` } as any).onConflictDoNothing();
  _resetDetectionValidationForTest();

  const countAlerts = async () => (await db.select({ id: alerts.id }).from(alerts)
    .where(and(eq(alerts.tenantId, tenantId), like(alerts.title, "Detection Coverage Regression%")))).length;

  // Cycle 1: detected, fresh tenant → no regression, no alert.
  const s1 = await recordAndDetectRegressions(tenantId, cov(true), meta(100));
  check("run1: no regression on fresh tenant", s1.regressions.length === 0);
  check("run1: no alert", (await countAlerts()) === 0);

  // Cycle 2: detection breaks → 1 regression, 1 alert.
  const s2 = await recordAndDetectRegressions(tenantId, cov(false), meta(0));
  check("run2 break: regression flagged", s2.regressions.length === 1 && s2.regressions[0] === "cred-001");
  check("run2 break: exactly one alert", (await countAlerts()) === 1);
  const a = await db.select().from(alerts).where(and(eq(alerts.tenantId, tenantId), like(alerts.title, "Detection Coverage Regression%"))).limit(1);
  check("break alert: high severity + T1562.001 + originating technique",
    a[0]?.severity === "high" && (a[0]?.mitreTechniqueIds ?? []).includes("T1562.001") && (a[0]?.mitreTechniqueIds ?? []).includes("T1110.001"),
    JSON.stringify({ sev: a[0]?.severity, t: a[0]?.mitreTechniqueIds }));

  // Cycle 3: still broken → not a new regression, deduped (no 2nd alert).
  const s3 = await recordAndDetectRegressions(tenantId, cov(false), meta(0));
  check("run3 still-broken: not re-flagged", s3.regressions.length === 0);
  check("run3 still-broken: no duplicate alert", (await countAlerts()) === 1);

  // Cycle 4: fixed → recovery, no regression.
  const s4 = await recordAndDetectRegressions(tenantId, cov(true), meta(100));
  check("run4 recovery: no regression, coverage 100", s4.regressions.length === 0 && s4.overallCoverage === 100);

  // Durable history: read straight from the table (newest last).
  const hist = await getCoverageHistory(tenantId);
  check("history: 4 durable snapshots newest-last", hist.length === 4 && hist[3].overallCoverage === 100,
    JSON.stringify(hist.map((h) => h.overallCoverage)));

  // Restart survival: clear the in-memory cache (simulate a process restart) and
  // confirm the NEXT run still sees the prior snapshot from the DB, so a break
  // straddling a restart is still caught. detected(4) → missed(5) must regress.
  _resetDetectionValidationForTest();
  const s5 = await recordAndDetectRegressions(tenantId, cov(false), meta(0));
  check("restart survival: break after cache-clear still flags regression from durable baseline",
    s5.regressions.length === 1 && s5.regressions[0] === "cred-001", JSON.stringify(s5.regressions));
  check("restart survival: history now has 5 durable snapshots", (await getCoverageHistory(tenantId)).length === 5);

  await db.delete(detectionCoverageSnapshots).where(eq(detectionCoverageSnapshots.tenantId, tenantId));
  await db.delete(alerts).where(eq(alerts.tenantId, tenantId));
  await db.delete(tenants).where(eq(tenants.id, tenantId));

  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((e) => { console.error("SUITE ERROR:", e?.message ?? e); process.exit(1); });
