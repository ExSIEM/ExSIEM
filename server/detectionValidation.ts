/**
 * ExSIEM Continuous Detection Validation
 *
 * Closes the detection loop most SIEMs leave open: it periodically re-runs the
 * purple-team ATT&CK scenario library against the LIVE detection pipeline,
 * tracks per-scenario coverage over time, and — the SOC-critical part — raises
 * a high-severity alert when a detection that PREVIOUSLY fired stops firing.
 *
 * The failure mode this catches: a rule edit, a parser change, a field rename,
 * or a schema drift silently breaks a detection. Nothing errors; the rule just
 * quietly never matches again, and nobody notices until an incident is missed.
 * A drop from "detected" to "missed" for a known-good technique is itself a
 * security event (detection tampering / T1562.001 class) and is alerted as one.
 *
 * Design notes:
 *   - Reuses purpleTeamEngine.runSimulation — same real log injection, same
 *     live correlation rules, same scoring. This validates the ACTUAL pipeline,
 *     not a mock.
 *   - Coverage history is an in-memory ring buffer per tenant (matches the
 *     purple-team run store). The DURABLE signal is the alert raised on a
 *     regression — that survives via the alerts table. Durable history is a
 *     documented follow-up (a jsonb snapshot table), deliberately deferred to
 *     avoid a schema migration in a fast-moving branch.
 *   - Opt-in scheduler: DETECTION_VALIDATION=on. Leader-only (registered in the
 *     singleton-engine set) so a multi-node deployment runs ONE validator.
 *
 * #StumpIndustriesLLC;)
 */

import { db } from "./db";
import { alerts, tenants, detectionCoverageSnapshots } from "@shared/schema";
import { eq, and, ne, sql, desc } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { wsManager } from "./websocket";
import { probe, takeCapped } from "./sweepCoverage";
import { getAllScenarios, runSimulation, isSimulationRunning } from "./purpleTeamEngine";

const log = createChildLogger("detection-validation");

// Env: interval (default 6h), per-scenario injection delay, tenant allowlist.
const VALIDATION_ON = /^(1|on|true)$/i.test(process.env.DETECTION_VALIDATION ?? "");
const INTERVAL_MS = Math.max(
  60 * 60 * 1000, // never faster than hourly — each cycle injects real logs
  parseInt(process.env.DETECTION_VALIDATION_INTERVAL_MS ?? String(6 * 60 * 60 * 1000), 10),
);
const SCENARIO_DELAY_MS = parseInt(process.env.DETECTION_VALIDATION_DELAY_MS ?? "2500", 10);
// Optional comma-list of tenant IDs to validate; empty = every tenant.
const TENANT_ALLOWLIST = (process.env.DETECTION_VALIDATION_TENANTS ?? "")
  .split(",").map((s) => s.trim()).filter(Boolean);
const HISTORY_MAX = 96; // ~24 days at the 6h default

export interface ScenarioCoverage {
  scenarioId: string;
  name: string;
  mitreId: string;
  detected: boolean;
  partial: boolean;
  coverageScore: number; // 0-100
}

export interface ValidationSnapshot {
  runId: string;
  tenantId: string;
  at: string;              // ISO-8601 UTC
  overallCoverage: number; // 0-100
  detectedCount: number;
  partialCount: number;
  missedCount: number;
  perScenario: ScenarioCoverage[];
  regressions: string[];   // scenarioIds that went detected → not-detected
}

// Per-tenant ring buffer of snapshots (newest last) — a hot cache over the
// durable detection_coverage_snapshots table. The diff needs only the LAST
// snapshot, so the in-memory tail is enough for the live path; the table is the
// source of truth for history and survives restarts.
const history = new Map<string, ValidationSnapshot[]>();
// Tenants whose in-memory tail we've already hydrated from the DB this process.
const hydrated = new Set<string>();

let timer: NodeJS.Timeout | null = null;

function rowToSnapshot(r: any): ValidationSnapshot {
  return {
    runId: r.runId,
    tenantId: r.tenantId,
    at: new Date(r.createdAt).toISOString(),
    overallCoverage: r.overallCoverage,
    detectedCount: r.detectedCount,
    partialCount: r.partialCount,
    missedCount: r.missedCount,
    perScenario: (r.perScenario ?? []) as ScenarioCoverage[],
    regressions: (r.regressions ?? []) as string[],
  };
}

/**
 * On first access for a tenant this process, seed the in-memory tail from the
 * durable table so the silent-break diff compares against the last snapshot
 * that existed BEFORE the restart — not a blank slate (which would suppress the
 * very regression this feature exists to catch).
 */
async function hydrate(tenantId: string): Promise<void> {
  if (hydrated.has(tenantId)) return;
  hydrated.add(tenantId);
  try {
    const rows = await db.select().from(detectionCoverageSnapshots)
      .where(eq(detectionCoverageSnapshots.tenantId, tenantId))
      .orderBy(desc(detectionCoverageSnapshots.createdAt))
      .limit(HISTORY_MAX);
    if (rows.length) {
      history.set(tenantId, rows.reverse().map(rowToSnapshot)); // newest last
    }
  } catch (err: any) {
    // Table may not exist yet on an un-migrated DB — degrade to in-memory only.
    log.warn(`Coverage history hydrate skipped for ${tenantId}: ${err?.message ?? String(err)}`);
  }
}

/**
 * Durable coverage history for a tenant (newest last). Reads the table so it
 * survives restarts; falls back to the in-memory tail if the table is absent.
 */
export async function getCoverageHistory(tenantId: string, limit = HISTORY_MAX): Promise<ValidationSnapshot[]> {
  try {
    const rows = await db.select().from(detectionCoverageSnapshots)
      .where(eq(detectionCoverageSnapshots.tenantId, tenantId))
      .orderBy(desc(detectionCoverageSnapshots.createdAt))
      .limit(Math.max(1, Math.min(limit || HISTORY_MAX, 500)));
    return rows.reverse().map(rowToSnapshot); // newest last
  } catch {
    const h = history.get(tenantId) ?? [];
    return limit > 0 ? h.slice(-limit) : h.slice();
  }
}

/** In-memory tail's latest snapshot — the diff baseline (hydrated on first use). */
export function getLatestSnapshot(tenantId: string): ValidationSnapshot | undefined {
  const h = history.get(tenantId);
  return h && h.length ? h[h.length - 1] : undefined;
}

export function getDetectionValidationStats() {
  let tenants = 0, snapshots = 0, openRegressions = 0;
  for (const h of history.values()) {
    tenants++;
    snapshots += h.length;
    const last = h[h.length - 1];
    if (last) openRegressions += last.regressions.length;
  }
  return { enabled: VALIDATION_ON, intervalMs: INTERVAL_MS, tenants, snapshots, openRegressions };
}

/**
 * Run one validation cycle for a tenant: inject the scenario library through
 * the live pipeline, score coverage, diff against the previous snapshot, and
 * alert on any detection that regressed from detected → missed.
 */
export async function runDetectionValidation(
  tenantId: string,
  opts: { scenarioIds?: string[]; delayMs?: number } = {},
): Promise<ValidationSnapshot> {
  if (isSimulationRunning(tenantId)) {
    throw Object.assign(new Error("A purple-team/validation run is already in progress for this tenant"),
      { code: "VALIDATION_RUN_IN_PROGRESS" });
  }
  const scenarioIds = opts.scenarioIds && opts.scenarioIds.length
    ? opts.scenarioIds
    : getAllScenarios().map((s) => s.id);

  const run = await runSimulation(tenantId, scenarioIds, { delayMs: opts.delayMs ?? SCENARIO_DELAY_MS });

  const perScenario: ScenarioCoverage[] = run.results.map((r) => ({
    scenarioId: r.scenarioId,
    name: r.scenarioName,
    mitreId: r.mitreId,
    detected: r.detected,
    partial: r.partial,
    coverageScore: r.coverageScore,
  }));

  return recordAndDetectRegressions(tenantId, perScenario, {
    runId: run.id,
    at: new Date(run.completedAt ?? run.startedAt).toISOString(),
    overallCoverage: run.overallCoverageScore,
    detectedCount: run.detectedCount,
    partialCount: run.partialCount,
    missedCount: run.missedCount,
  });
}

/**
 * Diff vs the previous snapshot: a scenario that WAS detected and is no longer
 * detected is a regression (a silently broken detection). Pure — no I/O.
 */
export function diffRegressions(
  prev: ScenarioCoverage[] | undefined,
  current: ScenarioCoverage[],
): string[] {
  const prevById = new Map((prev ?? []).map((s) => [s.scenarioId, s]));
  return current
    .filter((s) => !s.detected && prevById.get(s.scenarioId)?.detected === true)
    .map((s) => s.scenarioId);
}

/**
 * Record a coverage result, compute regressions vs the last snapshot, persist,
 * and alert on each regression. This is the seam runDetectionValidation calls
 * after running the pipeline — and the seam tests drive directly with synthetic
 * coverage, so the regression/alert/dedup/history contract is verified without
 * booting the full pipeline.
 */
export async function recordAndDetectRegressions(
  tenantId: string,
  perScenario: ScenarioCoverage[],
  meta: { runId: string; at: string; overallCoverage: number; detectedCount: number; partialCount: number; missedCount: number },
): Promise<ValidationSnapshot> {
  // Seed the diff baseline from the durable table on first use this process, so
  // a restart between the last-good run and a break can't hide the regression.
  await hydrate(tenantId);
  const regressions = diffRegressions(getLatestSnapshot(tenantId)?.perScenario, perScenario);

  const snapshot: ValidationSnapshot = {
    runId: meta.runId,
    tenantId,
    at: meta.at,
    overallCoverage: meta.overallCoverage,
    detectedCount: meta.detectedCount,
    partialCount: meta.partialCount,
    missedCount: meta.missedCount,
    perScenario,
    regressions,
  };

  // Persist to the ring buffer BEFORE alerting, so a raised alert always has a
  // recorded snapshot behind it.
  const buf = history.get(tenantId) ?? [];
  buf.push(snapshot);
  while (buf.length > HISTORY_MAX) buf.shift();
  history.set(tenantId, buf);

  // Durable write — the time series survives restarts. Best-effort: an insert
  // failure (e.g. un-migrated DB) must not break the live validation/alert path.
  try {
    await db.insert(detectionCoverageSnapshots).values({
      tenantId,
      runId: meta.runId,
      overallCoverage: meta.overallCoverage,
      detectedCount: meta.detectedCount,
      partialCount: meta.partialCount,
      missedCount: meta.missedCount,
      perScenario: perScenario as any,
      regressions,
    } as any);
  } catch (err: any) {
    log.warn(`Coverage snapshot persist skipped for ${tenantId}: ${err?.message ?? String(err)}`);
  }

  for (const scenarioId of regressions) {
    const sc = perScenario.find((s) => s.scenarioId === scenarioId)!;
    await raiseRegressionAlert(tenantId, sc);
  }

  if (regressions.length) {
    log.warn(`Detection coverage regressions for tenant ${tenantId}: ${regressions.join(", ")}`, {
      overallCoverage: snapshot.overallCoverage,
    });
  } else {
    log.info(`Detection validation complete for tenant ${tenantId}`, {
      overallCoverage: snapshot.overallCoverage,
      detected: meta.detectedCount, missed: meta.missedCount,
    });
  }
  return snapshot;
}

async function raiseRegressionAlert(tenantId: string, sc: ScenarioCoverage): Promise<void> {
  const alertTitle = `Detection Coverage Regression: ${sc.name}`;
  try {
    // Cross-node dedup, same pattern as the source-health / parse-drift alerts:
    // one alert per (tenant, title) per 6h window.
    const existing = await db.select({ id: alerts.id }).from(alerts)
      .where(and(
        eq(alerts.tenantId, tenantId),
        eq(alerts.title, alertTitle),
        ne(alerts.status, "resolved"),
        sql`${alerts.createdAt} > NOW() - interval '6 hours'`,
      ))
      .limit(1);
    if (existing.length > 0) return;

    await db.insert(alerts).values({
      tenantId,
      title: alertTitle,
      description:
        `A detection that previously fired for ${sc.mitreId} ("${sc.name}") no longer fires ` +
        `when the technique is emulated through the live pipeline. The rule may have been edited, ` +
        `a parser/field it depends on may have changed, or the detection may be disabled — ` +
        `investigate before an attacker uses this blind spot.`,
      severity: "high",
      status: "new",
      category: "other",
      sourceLogIds: [],
      // Impair Defenses: Disable or Modify Tools — a broken/disabled detection
      // is the same threat class whether an attacker or a config change caused it.
      mitreTechniqueIds: ["T1562.001", sc.mitreId],
    } as any);
    log.warn(`Detection regression alert raised: ${sc.name} (${sc.mitreId}) for tenant ${tenantId}`);
    wsManager.broadcastToTenant(tenantId, "alert_created", { title: alertTitle, severity: "high" });
  } catch (err: any) {
    log.error(`Failed to raise detection-regression alert: ${err?.message ?? String(err)}`, { stack: err?.stack });
  }
}

async function runCycle(): Promise<void> {
  try {
    let tenantIds = TENANT_ALLOWLIST;
    if (!tenantIds.length) {
      const rows = takeCapped(
        await db.select({ id: tenants.id }).from(tenants).limit(probe(1000)),
        1000, "detection-validation:tenants", "tenant",
      );
      tenantIds = rows.map((r: { id: string }) => r.id);
    }
    for (const tid of tenantIds) {
      try {
        if (isSimulationRunning(tid)) continue; // don't collide with a manual purple-team run
        await runDetectionValidation(tid);
      } catch (err: any) {
        log.warn(`Detection validation cycle failed for tenant ${tid}: ${err?.message ?? String(err)}`);
      }
    }
  } catch (err: any) {
    log.error(`Detection validation cycle error: ${err?.message ?? String(err)}`, { stack: err?.stack });
  }
}

export function startDetectionValidation(): void {
  if (!VALIDATION_ON) {
    log.info("Continuous detection validation disabled (set DETECTION_VALIDATION=on to enable)");
    return;
  }
  if (timer) return;
  // First cycle deferred one interval — let the pipeline/rules finish warming.
  timer = setInterval(() => { runCycle().catch(() => {}); }, INTERVAL_MS);
  log.info(`Continuous detection validation started (every ${Math.round(INTERVAL_MS / 60000)}min)`);
}

export function stopDetectionValidation(): void {
  if (timer) { clearInterval(timer); timer = null; }
}

// Test-only reset.
export function _resetDetectionValidationForTest(): void {
  history.clear();
  hydrated.clear();
  if (timer) { clearInterval(timer); timer = null; }
}
