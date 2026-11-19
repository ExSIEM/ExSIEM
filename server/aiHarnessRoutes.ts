/**
 * AI Harness Routes
 *
 * Exposes /api/ai/harness/* endpoints for hardware profiling,
 * task policy inspection, inference metrics, feedback, and
 * improvement recommendations.
 *
 * #StumpIndustriesLLC;)
 */

import { Router, Express } from "express";
import { db } from "./db";
import { aiInferenceEvents } from "@shared/schema";
import { eq, and, desc, gte, sql, count, avg } from "drizzle-orm";
import { getHardwareProfile, invalidateHardwareCache } from "./aiHarnessProfiler";
import { getAllTaskPolicies } from "./aiTaskPolicies";
import { routeWithFallback } from "./aiSmallFirstRouter";
import {
  submitFeedback,
  getPendingRecommendations,
  updateRecommendationStatus,
  applyRecommendation,
  getFeedbackStats,
  getFeedbackForSubjects,
  getFeedbackSubjectStats,
  isFeedbackSubjectType,
  AI_FEEDBACK_SUBJECT_TYPES,
} from "./aiFeedbackService";
import { createChildLogger } from "./logger";
import { asyncHandler } from "./lib/asyncHandler";
import { requireAnalyst } from "./rbac";
import { storage } from "./storage";
import { assessHarnessHealth } from "@shared/aiHarnessHealth";

const log = createChildLogger("ai-harness-routes");

export function registerAiHarnessRoutes(
  app: Express,
  isAuthenticated: (...a: any[]) => any,
  enforceTenantIsolation: (...a: any[]) => any,
  apiLimiter: (...a: any[]) => any,
  requireAdmin?: (...a: any[]) => any
): void {
  const router = Router();

  const mw = [apiLimiter, isAuthenticated, enforceTenantIsolation];
  const adminMw = requireAdmin ? [apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation] : mw;
  // Write routes must block the read-only `viewer` role (rbac: viewer cannot
  // mutate anything), matching every other mutating route in the codebase.
  // GET routes stay on `mw`; apply/route stay on adminMw.
  const writeMw = [apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation];

  // ── GET /api/ai/harness/hardware ──────────────────────────────────────────
  // HOST scope, not tenant scope. getHardwareProfile() returns the machine's
  // hostname, OS name, CPU model, RAM, free disk and GPU vendor/model/VRAM —
  // a fingerprint of the box the estate runs on, identical for every tenant.
  // It was on `mw` (authenticated only), so any viewer could read it (v83).
  router.get("/hardware", ...adminMw, async (req: any, res: any) => {
    try {
      const forceRefresh = req.query.refresh === "1";
      if (forceRefresh) invalidateHardwareCache();
      const profile = await getHardwareProfile(forceRefresh);
      res.json(profile);
    } catch (err) {
      log.error(`hardware endpoint error: ${(err as Error)?.message ?? String((err as Error))}`, { stack: (err as Error)?.stack });
      res.status(500).json({ error: "Failed to retrieve hardware profile" });
    }
  });

  // ── GET /api/ai/harness/config ────────────────────────────────────────────
  // Embeds the SAME hardware profile as /hardware above, so gating only the
  // route the report named would have left the identical host fingerprint one
  // route over — the mistake v80→v81→v82 each repeated (v83).
  router.get("/config", ...adminMw, async (req: any, res: any) => {
    try {
      const [policies, profile] = await Promise.all([
        getAllTaskPolicies(),
        getHardwareProfile(),
      ]);
      res.json({ policies, hardwareProfile: profile });
    } catch (err) {
      log.error(`config endpoint error: ${(err as Error)?.message ?? String((err as Error))}`, { stack: (err as Error)?.stack });
      res.status(500).json({ error: "Failed to retrieve harness config" });
    }
  });

  // ── GET /api/ai/harness/metrics ───────────────────────────────────────────
  router.get("/metrics", ...mw, async (req: any, res: any) => {
    try {
      const tenantId: string = req.tenantId;
      const since = new Date(Date.now() - 24 * 60 * 60 * 1000);

      const [totalRow] = await db
        .select({ total: count() })
        .from(aiInferenceEvents)
        .where(
          and(
            eq(aiInferenceEvents.tenantId, tenantId),
            gte(aiInferenceEvents.createdAt, since)
          )
        );

      const [escalatedRow] = await db
        .select({ cnt: count() })
        .from(aiInferenceEvents)
        .where(
          and(
            eq(aiInferenceEvents.tenantId, tenantId),
            eq(aiInferenceEvents.escalated, true),
            gte(aiInferenceEvents.createdAt, since)
          )
        );

      const [avgRow] = await db
        .select({
          avgConf: avg(aiInferenceEvents.confidence),
          avgLatency: avg(aiInferenceEvents.latencyMs),
        })
        .from(aiInferenceEvents)
        .where(
          and(
            eq(aiInferenceEvents.tenantId, tenantId),
            gte(aiInferenceEvents.createdAt, since)
          )
        );

      const byTask = await db
        .select({
          taskType: aiInferenceEvents.taskType,
          cnt: count(),
          escalatedCnt: sql<number>`SUM(CASE WHEN ${aiInferenceEvents.escalated} THEN 1 ELSE 0 END)`,
          avgConf: avg(aiInferenceEvents.confidence),
        })
        .from(aiInferenceEvents)
        .where(
          and(
            eq(aiInferenceEvents.tenantId, tenantId),
            gte(aiInferenceEvents.createdAt, since)
          )
        )
        .groupBy(aiInferenceEvents.taskType);

      // Self-healing recoveries: escalated calls that ultimately produced a
      // valid result — i.e. a model went down/flaky and the harness recovered.
      const [selfHealRow] = await db
        .select({ cnt: count() })
        .from(aiInferenceEvents)
        .where(
          and(
            eq(aiInferenceEvents.tenantId, tenantId),
            eq(aiInferenceEvents.escalated, true),
            eq(aiInferenceEvents.valid, true),
            gte(aiInferenceEvents.createdAt, since)
          )
        );

      const [failuresRow] = await db
        .select({ cnt: count() })
        .from(aiInferenceEvents)
        .where(
          and(
            eq(aiInferenceEvents.tenantId, tenantId),
            eq(aiInferenceEvents.valid, false),
            gte(aiInferenceEvents.createdAt, since)
          )
        );

      const recent = await db
        .select()
        .from(aiInferenceEvents)
        .where(eq(aiInferenceEvents.tenantId, tenantId))
        .orderBy(desc(aiInferenceEvents.createdAt))
        .limit(50);

      const total = totalRow?.total ?? 0;
      const escalated = escalatedRow?.cnt ?? 0;
      const failed = failuresRow?.cnt ?? 0;

      // A verdict on the numbers, computed here so the API and the page cannot
      // disagree about them (B55-CONFIG-007). The page used to decide its own
      // health from whether the recommendation list was empty — which is not
      // evidence of health, and was green while every inference on the same
      // screen had failed.
      //
      // Counted through storage.getAiModels(tenantId) — deliberately, because the
      // count has to mean the same thing as the list every other surface resolves.
      //
      // This was a direct `eq(aiModels.tenantId, tenantId)` count. getAiModels
      // UNIONS platform-wide rows (`tenantId IS NULL`) into a tenant's set, and so
      // does aiModelProvider.getModelsForTask, which is what actually routes; the
      // startup auto-discovery in server/index.ts registers the operator's own
      // local runtime with NO tenantId, precisely so every tenant can use it. So a
      // tenant whose only model was the auto-discovered local one counted ZERO
      // here and was told "No AI model is enabled — the harness cannot serve any
      // request" by a harness that could, in fact, serve every request — while the
      // model list one page over showed the model, enabled.
      //
      // registeredModelCount separates the two states this banner used to merge:
      // nothing registered at all, versus registered and switched off. They need
      // opposite actions from the operator.
      let enabledModelCount: number | null = null;
      let registeredModelCount: number | null = null;
      try {
        const rows = await storage.getAiModels(tenantId);
        registeredModelCount = rows.length;
        enabledModelCount = rows.filter((m: any) => m.isEnabled).length;
      } catch {
        // Advisory input only — a metrics response is still worth serving
        // without it, and `null` means "unknown", never "fine".
      }
      let hardwareTier: string | null = null;
      let requiredTiers: string[] | null = null;
      try {
        hardwareTier = (await getHardwareProfile())?.recommendedTier ?? null;
        requiredTiers = (await getAllTaskPolicies())
          .filter((p: any) => p.isEnabled !== false)
          .map((p: any) => p.minimumTier)
          .filter(Boolean);
      } catch {
        /* explanation only — never decides the status */
      }

      const health = assessHarnessHealth({
        totalInferences24h: total,
        failedInferences24h: failed,
        avgConfidence: Number(avgRow?.avgConf ?? 0),
        enabledModelCount,
        registeredModelCount,
        hardwareTier,
        requiredTiers,
      });

      res.json({
        totalInferences24h: total,
        escalations24h: escalated,
        escalationRate: total > 0 ? escalated / total : 0,
        selfHealRecoveries24h: selfHealRow?.cnt ?? 0,
        failedInferences24h: failed,
        avgConfidence: Number(avgRow?.avgConf ?? 0),
        avgLatencyMs: Number(avgRow?.avgLatency ?? 0),
        enabledModelCount,
        registeredModelCount,
        health,
        byTask,
        recent,
      });
    } catch (err) {
      log.error(`metrics endpoint error: ${(err as Error)?.message ?? String((err as Error))}`, { stack: (err as Error)?.stack });
      res.status(500).json({ error: "Failed to retrieve metrics" });
    }
  });

  // ── GET /api/ai/harness/recommendations ──────────────────────────────────
  router.get("/recommendations", ...mw, async (req: any, res: any) => {
    try {
      const recs = await getPendingRecommendations(req.tenantId);
      res.json(recs);
    } catch (err) {
      log.error(`recommendations endpoint error: ${(err as Error)?.message ?? String((err as Error))}`, { stack: (err as Error)?.stack });
      res.status(500).json({ error: "Failed to retrieve recommendations" });
    }
  });

  // ── PATCH /api/ai/harness/recommendations/:id ─────────────────────────────
  router.patch("/recommendations/:id", ...writeMw, async (req: any, res: any) => {
    try {
      const { id } = req.params;
      const { status } = req.body;
      if (!["approved", "rejected"].includes(status)) {
        return res.status(400).json({ error: "status must be approved or rejected" });
      }
      const userId: string = req.user?.claims?.sub ?? "unknown";
      await updateRecommendationStatus(id, status, userId, req.tenantId);
      res.json({ ok: true });
    } catch (err) {
      log.error(`recommendations patch error: ${(err as Error)?.message ?? String((err as Error))}`, { stack: (err as Error)?.stack });
      res.status(500).json({ error: "Failed to update recommendation" });
    }
  });

  // ── POST /api/ai/harness/recommendations/:id/apply  (admin only) ──────────
  // Close the feedback loop: turn a model-routing recommendation into a real
  // task-assignment change. Privileged — it alters live AI routing.
  router.post("/recommendations/:id/apply", ...adminMw, async (req: any, res: any) => {
    try {
      const { id } = req.params;
      const userId: string = req.user?.claims?.sub ?? "unknown";
      const result = await applyRecommendation(id, req.tenantId, userId);
      res.json(result);
    } catch (err) {
      const msg = (err as Error)?.message ?? String(err);
      log.error(`recommendation apply error: ${msg}`, { stack: (err as Error)?.stack });
      const notFound = /not found|already actioned/i.test(msg);
      res.status(notFound ? 404 : 500).json({ error: notFound ? msg : "Failed to apply recommendation" });
    }
  });

  // ── POST /api/ai/harness/feedback ─────────────────────────────────────────
  router.post("/feedback", ...writeMw, async (req: any, res: any) => {
    try {
      const {
        inferenceEventId,
        rating,
        correctedSeverity,
        falsePositive,
        falseNegative,
        notes,
        subjectType,
        subjectId,
      } = req.body ?? {};

      // Either one inference event, or a subject: an agent run by its runId, or
      // an AI playbook step by "<executionId>:<stepIndex>" (the execution view).
      const hasSubject = typeof subjectType === "string" && typeof subjectId === "string" && subjectId.length > 0;
      if ((!inferenceEventId && !hasSubject) || !["correct", "incorrect", "partial"].includes(rating)) {
        return res.status(400).json({
          error: "rating (correct|incorrect|partial) and either inferenceEventId or subjectType + subjectId are required",
        });
      }
      const subject = hasSubject && isFeedbackSubjectType(subjectType) ? { type: subjectType, id: String(subjectId) } : null;
      if (hasSubject && !subject) {
        return res.status(400).json({ error: `subjectType must be one of ${AI_FEEDBACK_SUBJECT_TYPES.join(", ")}` });
      }

      const event = await submitFeedback({
        inferenceEventId: inferenceEventId || null,
        subjectType: subject?.type ?? null,
        subjectId: subject?.id ?? null,
        tenantId: req.tenantId,
        analystId: req.user?.claims?.sub ?? "unknown",
        rating,
        correctedSeverity,
        falsePositive,
        falseNegative,
        notes,
      });

      res.json(event);
    } catch (err) {
      log.error(`feedback endpoint error: ${(err as Error)?.message ?? String((err as Error))}`, { stack: (err as Error)?.stack });
      res.status(500).json({ error: "Failed to submit feedback" });
    }
  });

  // ── GET /api/ai/harness/feedback/by-subject?type=ai_triage&id=a,b ─────────
  // What this tenant said about these agent runs or AI playbook steps — the
  // execution view reads it to show the rating beside each AI step.
  router.get("/feedback/by-subject", ...mw, asyncHandler(async (req: any, res: any) => {
    try {
      const type = String(req.query?.type ?? "");
      const ids = String(req.query?.id ?? "").split(",").map((s: string) => s.trim()).filter(Boolean).slice(0, 200);
      if (!isFeedbackSubjectType(type) || !ids.length) {
        return res.status(400).json({ error: `type (${AI_FEEDBACK_SUBJECT_TYPES.join("|")}) and id (comma-separated) are required` });
      }
      const rows = await getFeedbackForSubjects(req.tenantId, ids.map((id: string) => ({ type, id })));
      res.json(rows);
    } catch (err) {
      log.error(`feedback by-subject endpoint error: ${(err as Error)?.message ?? String(err)}`, { stack: (err as Error)?.stack });
      res.status(500).json({ error: "Failed to retrieve feedback" });
    }
  }));

  // ── GET /api/ai/harness/feedback/stats ────────────────────────────────────
  router.get("/feedback/stats", ...mw, async (req: any, res: any) => {
    try {
      // bySubjectType: agreement per kind of AI decision (agent runs, triage verdicts, investigations).
      const [stats, bySubjectType] = await Promise.all([getFeedbackStats(req.tenantId), getFeedbackSubjectStats(req.tenantId)]);
      res.json({ ...stats, bySubjectType });
    } catch (err) {
      log.error(`feedback stats endpoint error: ${(err as Error)?.message ?? String((err as Error))}`, { stack: (err as Error)?.stack });
      res.status(500).json({ error: "Failed to retrieve feedback stats" });
    }
  });

  // ── GET /api/ai/harness/inferences ────────────────────────────────────────
  router.get("/inferences", ...mw, async (req: any, res: any) => {
    try {
      const rows = await db
        .select()
        .from(aiInferenceEvents)
        .where(eq(aiInferenceEvents.tenantId, req.tenantId))
        .orderBy(desc(aiInferenceEvents.createdAt))
        .limit(50);
      res.json(rows);
    } catch (err) {
      log.error(`inferences endpoint error: ${(err as Error)?.message ?? String((err as Error))}`, { stack: (err as Error)?.stack });
      res.status(500).json({ error: "Failed to retrieve inference events" });
    }
  });

  // ── POST /api/ai/harness/route  (admin/debug only) ────────────────────────
  router.post("/route", ...adminMw, async (req: any, res: any) => {
    try {
      const { taskType, input, strategy } = req.body;
      if (!taskType || !input) {
        return res.status(400).json({ error: "taskType and input are required" });
      }
      // Cap serialized input size. The harness ships the input to a remote
      // model — without a cap, an admin could send a 50 MB blob and burn
      // through the tenant's token quota in one request. 256 KB is well
      // above any realistic single log line / IOC payload.
      const _serialised = typeof input === "string" ? input : JSON.stringify(input);
      if (_serialised.length > 256 * 1024) {
        return res.status(413).json({ error: "input too large (max 256 KB)" });
      }

      const result = await routeWithFallback({
        taskType,
        input,
        tenantId: req.tenantId,
        userId: req.user?.claims?.sub,
        strategy,
      });

      res.json(result);
    } catch (err) {
      log.error(`route endpoint error: ${(err as Error)?.message ?? String((err as Error))}`, { stack: (err as Error)?.stack });
      res.status(500).json({ error: "Routing failed" });
    }
  });

  app.use("/api/ai/harness", router);
}
