/**
 * ExSIEM Purple Team Routes
 *
 * REST API for the built-in attack simulator.  All endpoints require
 * authentication + tenant isolation.
 *
 * INTEGRATION — Add to server/index.ts:
 *   import { registerPurpleTeamRoutes } from "./purpleTeamRoutes";
 *   registerPurpleTeamRoutes(app, isAuthenticated, enforceTenantIsolation, apiLimiter);
 *
 * Endpoints:
 *   GET  /api/purple-team/scenarios          — list all scenarios (optional ?tactic=TA0006)
 *   GET  /api/purple-team/scenarios/:id      — single scenario detail
 *   POST /api/purple-team/run                — run simulation
 *   GET  /api/purple-team/runs               — list recent runs for tenant
 *   GET  /api/purple-team/runs/:id           — get specific run result
 *   GET  /api/purple-team/coverage           — aggregate coverage matrix by MITRE tactic
 *
 * #StumpIndustriesLLC;)
 */

import type { Express, Request, Response } from "express";
import { randomUUID } from "crypto";
import { z } from "zod";
import { createChildLogger } from "./logger";
import {
  getAllScenarios,
  getScenarioById,
  getScenariosByTactic,
  runSimulation,
  isSimulationRunning,
  hasActiveSimulation,
  createRunRecord,
  markRunFailed,
  getSimulationRun,
  getRecentRuns,
  countRuns,
  type PurpleTeamScenario,
  type SimulationRun,
  type ScenarioResult,
} from "./purpleTeamEngine";
import {
  runDetectionValidation,
  getCoverageHistory,
  getDetectionValidationStats,
} from "./detectionValidation";
import { requireAnalyst } from "./rbac";

const log = createChildLogger("purple-team-routes");

// ── Zod validation schemas ─────────────────────────────────────────────────────

const runSimulationSchema = z.object({
  scenarioIds: z.union([
    z.literal("all"),
    // Cap the array length defensively (there are only ~two dozen distinct scenarios);
    // duplicates are additionally collapsed at resolve time. Without this, a single
    // request could pass 10k repeated IDs and drive an hours-long background loop that
    // injects tens of thousands of fabricated telemetry entries (amplification DoS +
    // detection poisoning).
    z.array(z.string().min(1)).min(1).max(500),
  ]),
  dryRun: z.boolean().optional().default(false),
  delayMs: z.number().int().min(500).max(30000).optional().default(2000),
});

// ── Route helpers ──────────────────────────────────────────────────────────────

function getTenantId(req: Request): string {
  return (req as any).tenantId ?? "";
}

function validateQuery(schema: z.ZodTypeAny, data: unknown): { success: true; data: any } | { success: false; error: string } {
  const result = schema.safeParse(data);
  if (result.success) return { success: true, data: result.data };
  return { success: false, error: result.error.issues.map((i) => i.message).join("; ") };
}

// ── Coverage matrix builder ────────────────────────────────────────────────────

interface TacticCoverage {
  tacticId: string;
  tacticName: string;
  totalScenarios: number;
  detectedCount: number;
  partialCount: number;
  missedCount: number;
  coveragePercent: number; // 0-100
  scenarios: Array<{
    scenarioId: string;
    name: string;
    mitreId: string;
    difficulty: string;
    lastResult: "detected" | "partial" | "missed" | "never_run";
    lastCoverageScore: number;
  }>;
}

function buildCoverageMatrix(
  tenantId: string,
  recentRuns: SimulationRun[]
): TacticCoverage[] {
  const scenarios = getAllScenarios();

  // Build a map of scenarioId → most recent result across all completed runs
  const latestResults = new Map<string, ScenarioResult>();
  const sortedRuns = [...recentRuns]
    .filter((r) => r.status === "complete")
    .sort((a, b) => (b.completedAt?.getTime() ?? 0) - (a.completedAt?.getTime() ?? 0));

  for (const run of sortedRuns) {
    for (const result of run.results) {
      if (!latestResults.has(result.scenarioId)) {
        latestResults.set(result.scenarioId, result);
      }
    }
  }

  // Group scenarios by tactic
  const tacticMap = new Map<string, { name: string; scenarios: PurpleTeamScenario[] }>();
  for (const scenario of scenarios) {
    const existing = tacticMap.get(scenario.tacticId);
    if (existing) {
      existing.scenarios.push(scenario);
    } else {
      tacticMap.set(scenario.tacticId, {
        name: scenario.tacticName,
        scenarios: [scenario],
      });
    }
  }

  const matrix: TacticCoverage[] = [];

  for (const [tacticId, { name, scenarios: tacticScenarios }] of tacticMap) {
    let detectedCount = 0;
    let partialCount = 0;
    let missedCount = 0;

    const scenarioSummaries = tacticScenarios.map((scenario) => {
      const result = latestResults.get(scenario.id);
      let lastResult: "detected" | "partial" | "missed" | "never_run" = "never_run";
      let lastCoverageScore = 0;

      if (result) {
        if (result.detected) {
          lastResult = "detected";
          detectedCount++;
        } else if (result.partial) {
          lastResult = "partial";
          partialCount++;
        } else {
          lastResult = "missed";
          missedCount++;
        }
        lastCoverageScore = result.coverageScore;
      }

      return {
        scenarioId: scenario.id,
        name: scenario.name,
        mitreId: scenario.mitreId,
        difficulty: scenario.difficulty,
        lastResult,
        lastCoverageScore,
      };
    });

    const runCount = detectedCount + partialCount + missedCount;
    const maxPts = runCount * 100;
    const earnedPts = detectedCount * 100 + partialCount * 50;
    const coveragePercent = maxPts > 0 ? Math.round((earnedPts / maxPts) * 100) : 0;

    matrix.push({
      tacticId,
      tacticName: name,
      totalScenarios: tacticScenarios.length,
      detectedCount,
      partialCount,
      missedCount,
      coveragePercent,
      scenarios: scenarioSummaries,
    });
  }

  // Sort by coverage percent ascending (weakest coverage first) for prioritisation
  matrix.sort((a, b) => a.coveragePercent - b.coveragePercent);

  return matrix;
}

// ── Route registration ─────────────────────────────────────────────────────────

export function registerPurpleTeamRoutes(
  app: Express,
  isAuthenticated: (...a: any[]) => any,
  enforceTenantIsolation: (...a: any[]) => any,
  apiLimiter: (...a: any[]) => any
): void {

  // ── GET /api/purple-team/scenarios ──────────────────────────────────────────
  // Returns all scenarios; optional ?tactic=TA0006 filter.
  app.get(
    "/api/purple-team/scenarios",
    apiLimiter,
    isAuthenticated,
    enforceTenantIsolation,
    (req: Request, res: Response) => {
      try {
        const tactic = req.query.tactic as string | undefined;
        const category = req.query.category as string | undefined;
        const difficulty = req.query.difficulty as string | undefined;

        let scenarios = tactic
          ? getScenariosByTactic(tactic)
          : getAllScenarios();

        if (category) {
          scenarios = scenarios.filter((s) => s.category === category);
        }

        if (difficulty) {
          scenarios = scenarios.filter((s) => s.difficulty === difficulty);
        }

        // Strip logTemplates from list view to keep response lean
        const summary = scenarios.map(({ logTemplates: _omitted, ...rest }) => rest);

        res.json({
          scenarios: summary,
          total: summary.length,
          filters: { tactic, category, difficulty },
        });
      } catch (err: any) {
        log.error(`GET /api/purple-team/scenarios failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
        res.status(500).json({ error: "Failed to retrieve scenarios" });
      }
    }
  );

  // ── GET /api/purple-team/scenarios/:id ─────────────────────────────────────
  // Full scenario detail including log templates.
  app.get(
    "/api/purple-team/scenarios/:id",
    apiLimiter,
    isAuthenticated,
    enforceTenantIsolation,
    (req: Request, res: Response) => {
      try {
        const scenario = getScenarioById(req.params.id);
        if (!scenario) {
          return res.status(404).json({ error: "Scenario not found", id: req.params.id });
        }
        res.json({ scenario });
      } catch (err: any) {
        log.error("GET /api/purple-team/scenarios/:id failed", {
          id: req.params.id,
          error: err.message,
        });
        res.status(500).json({ error: "Failed to retrieve scenario" });
      }
    }
  );

  // ── POST /api/purple-team/run ───────────────────────────────────────────────
  // Kick off a simulation run.
  // Body: { scenarioIds: string[] | "all", dryRun?: boolean, delayMs?: number }
  // Returns the SimulationRun (status="running") immediately; scoring happens async.
  app.post(
    "/api/purple-team/run",
    apiLimiter,
    isAuthenticated,
    // Running a simulation INJECTS fabricated attack telemetry into the tenant's
    // live ingest pipeline (fires alerts, skews coverage metrics). A read-only
    // `viewer` must not be able to do that — gate on analyst, like every other
    // mutation route in the codebase.
    requireAnalyst,
    enforceTenantIsolation,
    async (req: Request, res: Response) => {
      try {
        const parsed = runSimulationSchema.safeParse(req.body);
        if (!parsed.success) {
          return res.status(400).json({
            error: "Invalid request body",
            details: parsed.error.issues.map((i) => ({
              path: i.path.join("."),
              message: i.message,
            })),
          });
        }

        const { scenarioIds, dryRun, delayMs } = parsed.data;
        const tenantId = getTenantId(req);

        // Resolve "all" to every known scenario ID. Dedup the explicit-list case so a
        // request with repeated IDs can't multiply the injected telemetry / run time —
        // there are only ~two dozen distinct scenarios, so this is the real work cap.
        const resolvedIds: string[] =
          scenarioIds === "all"
            ? getAllScenarios().map((s) => s.id)
            : Array.from(new Set(scenarioIds));

        // Validate all requested IDs exist before starting
        const unknownIds = resolvedIds.filter((id) => !getScenarioById(id));
        if (unknownIds.length > 0) {
          return res.status(400).json({
            error: "Unknown scenario IDs",
            unknownIds,
          });
        }

        // One simulation per tenant at a time — a run is a long-lived background
        // loop; overlapping launches accumulate unbounded telemetry injection / load.
        if (isSimulationRunning(tenantId)) {
          return res.status(409).json({ error: "A purple-team simulation is already running for this tenant; wait for it to finish" });
        }
        // The check above only sees THIS worker's runs; in cluster mode the
        // active run usually lives on another worker. Consult the durable store
        // too (B48-UI-P1-04) so N workers can't run N overlapping simulations.
        if (await hasActiveSimulation(tenantId)) {
          return res.status(409).json({ error: "A purple-team simulation is already running for this tenant; wait for it to finish" });
        }

        log.info("Purple team run requested", {
          tenantId,
          scenarioCount: resolvedIds.length,
          dryRun,
          user: (req as any).user?.email,
        });

        // Run asynchronously so we can return 202 quickly (simulations can take
        // delayMs × N seconds). B41 P3-01: allocate the run identifier HERE,
        // synchronously, and hand it to the engine — the 202 below must carry
        // the id the client needs to poll, which previously existed only inside
        // the promise and surfaced after the response had already been sent.
        const runId = randomUUID();
        // Insert the durable `running` row BEFORE the 202 leaves this worker:
        // the very first poll can land on a sibling worker, and it must find
        // the run rather than 404 (B48-UI-P1-04).
        await createRunRecord(runId, tenantId, resolvedIds);
        const simulationPromise = runSimulation(tenantId, resolvedIds, { dryRun, delayMs, runId });

        // Return 202 Accepted with the preliminary run object.
        // The client should poll GET /api/purple-team/runs/:id to get results.
        simulationPromise
          .then((run) => {
            log.info("Purple team run completed asynchronously", {
              runId: run.id,
              tenantId,
              coverage: run.overallCoverageScore,
            });
          })
          .catch((err) => {
            log.error("Purple team run failed asynchronously", {
              tenantId,
              error: err.message,
            });
            // The engine persists failures for runs it actually started; this
            // covers a launch it refused AFTER the row above was inserted
            // (e.g. a lost overlapping-run race), so the orphaned `running`
            // row doesn't wedge the tenant's cluster-wide run gate.
            void markRunFailed(runId, String(err?.message ?? "Simulation failed to start"));
          });

        // Give the promise 200 ms to settle — for small/dry runs it will resolve quickly
        const preliminaryRun = await Promise.race([
          simulationPromise,
          sleep(200).then(() => null),
        ]);

        if (preliminaryRun) {
          // Run finished within the 200 ms window (e.g. dryRun with few scenarios)
          res.status(200).json({ run: preliminaryRun });
        } else {
          // Still running — client must poll, and now it CAN: the 202 carries
          // the canonical run id and the exact poll URL (B41 P3-01).
          res.status(202).json({
            runId,
            status: "running",
            pollUrl: `/api/purple-team/runs/${runId}`,
            message: `Simulation started. Poll /api/purple-team/runs/${runId} for results.`,
            scenarioCount: resolvedIds.length,
            estimatedSeconds: Math.ceil((resolvedIds.length * delayMs) / 1000),
            dryRun,
          });
        }
      } catch (err: any) {
        log.error(`POST /api/purple-team/run failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
        res.status(500).json({ error: "Failed to start simulation" });
      }
    }
  );

  // ── GET /api/purple-team/runs ───────────────────────────────────────────────
  // List recent simulation runs for the authenticated tenant.
  // Optional ?limit=N (default 20, max 50).
  app.get(
    "/api/purple-team/runs",
    apiLimiter,
    isAuthenticated,
    enforceTenantIsolation,
    async (req: Request, res: Response) => {
      try {
        const tenantId = getTenantId(req);
        const rawLimit = parseInt(req.query.limit as string ?? "20", 10);
        const limit = isNaN(rawLimit) ? 20 : Math.min(Math.max(rawLimit, 1), 50); // lower-bound: ?limit=-5 must not slice(0,-5) → all-but-5

        const runs = await getRecentRuns(tenantId, limit);

        // Return a summary for list view (omit per-scenario result details to keep it compact)
        const summaries = runs.map((run) => ({
          id: run.id,
          tenantId: run.tenantId,
          status: run.status,
          startedAt: run.startedAt,
          completedAt: run.completedAt,
          overallCoverageScore: run.overallCoverageScore,
          totalScenariosRun: run.totalScenariosRun,
          detectedCount: run.detectedCount,
          missedCount: run.missedCount,
          partialCount: run.partialCount,
        }));

        // `total` is the tenant's FULL run count, not the returned page length —
        // getRecentRuns caps at `limit` (max 50), so `summaries.length` could
        // never exceed the page size and a tenant with 200 runs would always see
        // total ≤ 50, unable to learn more exist.
        res.json({ runs: summaries, total: await countRuns(tenantId) });
      } catch (err: any) {
        log.error(`GET /api/purple-team/runs failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
        res.status(500).json({ error: "Failed to retrieve simulation runs" });
      }
    }
  );

  // ── GET /api/purple-team/runs/:id ──────────────────────────────────────────
  // Get a specific simulation run with full per-scenario results.
  app.get(
    "/api/purple-team/runs/:id",
    apiLimiter,
    isAuthenticated,
    enforceTenantIsolation,
    async (req: Request, res: Response) => {
      try {
        const tenantId = getTenantId(req);
        const run = await getSimulationRun(req.params.id);

        if (!run) {
          return res.status(404).json({
            error: "Simulation run not found",
            id: req.params.id,
          });
        }

        // Enforce tenant isolation — a run from another tenant is 404 not 403
        // to avoid leaking the existence of other tenants' runs.
        if (run.tenantId !== tenantId) {
          return res.status(404).json({
            error: "Simulation run not found",
            id: req.params.id,
          });
        }

        res.json({ run });
      } catch (err: any) {
        log.error("GET /api/purple-team/runs/:id failed", {
          id: req.params.id,
          error: err.message,
        });
        res.status(500).json({ error: "Failed to retrieve simulation run" });
      }
    }
  );

  // ── GET /api/purple-team/coverage ─────────────────────────────────────────
  // Returns an aggregate coverage matrix keyed by MITRE tactic.
  // Each tactic entry shows % detected across all scenarios in that tactic.
  app.get(
    "/api/purple-team/coverage",
    apiLimiter,
    isAuthenticated,
    enforceTenantIsolation,
    async (req: Request, res: Response) => {
      try {
        const tenantId = getTenantId(req);
        const rawLimit = parseInt(req.query.historyLimit as string ?? "10", 10);
        const historyLimit = isNaN(rawLimit) ? 10 : Math.min(Math.max(rawLimit, 1), 50); // lower-bound guard

        const recentRuns = await getRecentRuns(tenantId, historyLimit);
        const matrix = buildCoverageMatrix(tenantId, recentRuns);

        const allScenarios = getAllScenarios();
        const neverRun = allScenarios.filter(
          (s) => !recentRuns.some((r) => r.scenarioIds.includes(s.id))
        );

        // Overall stats
        const totalScenarios = allScenarios.length;
        let totalDetected = 0;
        let totalPartial = 0;
        let totalMissed = 0;
        for (const tactic of matrix) {
          totalDetected += tactic.detectedCount;
          totalPartial += tactic.partialCount;
          totalMissed += tactic.missedCount;
        }
        const totalTested = totalDetected + totalPartial + totalMissed;
        const overallCoverage =
          totalTested > 0
            ? Math.round(((totalDetected * 100 + totalPartial * 50) / (totalTested * 100)) * 100)
            : 0;

        // Tactic-level summary for quick dashboard widgets
        const tacticSummary = matrix.map((t) => ({
          tacticId: t.tacticId,
          tacticName: t.tacticName,
          totalScenarios: t.totalScenarios,
          coveragePercent: t.coveragePercent,
          detectedCount: t.detectedCount,
          partialCount: t.partialCount,
          missedCount: t.missedCount,
        }));

        res.json({
          overallCoverage,
          totalScenarios,
          totalTested,
          totalDetected,
          totalPartial,
          totalMissed,
          neverRunCount: neverRun.length,
          neverRunScenarios: neverRun.map((s) => ({
            id: s.id,
            name: s.name,
            mitreId: s.mitreId,
            tacticId: s.tacticId,
            tacticName: s.tacticName,
            difficulty: s.difficulty,
          })),
          tacticSummary,
          matrix,
          generatedAt: new Date().toISOString(),
        });
      } catch (err: any) {
        log.error(`GET /api/purple-team/coverage failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
        res.status(500).json({ error: "Failed to generate coverage matrix" });
      }
    }
  );

  // ── GET /api/detection-validation/history ──────────────────────────────────
  // Coverage time series for the tenant (newest last) + current regression list.
  app.get(
    "/api/detection-validation/history",
    apiLimiter,
    isAuthenticated,
    enforceTenantIsolation,
    async (req: Request, res: Response) => {
      try {
        const tenantId = (req as any).tenantId as string;
        const limit = Math.min(parseInt((req.query.limit as string) ?? "96", 10) || 96, 500);
        const snapshots = await getCoverageHistory(tenantId, limit);
        res.json({
          snapshots,
          latest: snapshots.length ? snapshots[snapshots.length - 1] : null,
          stats: getDetectionValidationStats(),
        });
      } catch (err: any) {
        log.error(`GET /api/detection-validation/history failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
        res.status(500).json({ error: "Failed to retrieve detection-validation history" });
      }
    }
  );

  // ── POST /api/detection-validation/run ──────────────────────────────────────
  // Run one validation cycle NOW (analyst-gated — injects fabricated telemetry).
  // Body: { scenarioIds?: string[] }. Returns the resulting snapshot + regressions.
  app.post(
    "/api/detection-validation/run",
    apiLimiter,
    isAuthenticated,
    requireAnalyst,
    enforceTenantIsolation,
    async (req: Request, res: Response) => {
      try {
        const tenantId = (req as any).tenantId as string;
        const scenarioIds = Array.isArray(req.body?.scenarioIds) ? req.body.scenarioIds : undefined;
        const snapshot = await runDetectionValidation(tenantId, { scenarioIds });
        res.json({ snapshot, regressionCount: snapshot.regressions.length });
      } catch (err: any) {
        if (err?.code === "VALIDATION_RUN_IN_PROGRESS") {
          return res.status(409).json({ error: err.message, code: err.code });
        }
        log.error(`POST /api/detection-validation/run failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
        res.status(500).json({ error: "Failed to run detection validation" });
      }
    }
  );

  log.info("Purple team routes registered", {
    routes: [
      "GET /api/purple-team/scenarios",
      "GET /api/purple-team/scenarios/:id",
      "POST /api/purple-team/run",
      "GET /api/purple-team/runs",
      "GET /api/purple-team/runs/:id",
      "GET /api/purple-team/coverage",
      "GET /api/detection-validation/history",
      "POST /api/detection-validation/run",
    ],
  });
}

// ── Utility ────────────────────────────────────────────────────────────────────

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
