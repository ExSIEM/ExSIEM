/**
 * ExSIEM Feature Routes v0.1.0
 * Routes for: SOAR Playbooks, UEBA Behavior Analytics, Dark Web Monitoring
 */

import { Router, Request, Response } from "express";
import { z } from "zod";
import { db } from "../db";
import { isAuthenticated } from "../auth";
import { enforceTenantIsolation, apiLimiter, aiSearchLimiter } from "../security";
import { createChildLogger } from "../logger";
const featureLog = createChildLogger("features");
import {
  soarPlaybooks, soarPlaybookSteps, soarPlaybookExecutions,
  uebaUserProfiles, uebaAnomalies, uebaRiskRules,
  credentialMonitoringDomains, credentialBreaches, alerts,
} from "@shared/schema";
import { eq, and, desc, sql, inArray } from "drizzle-orm";
import { executePlaybook } from "../soarEngine";
import { runUebaAnalysis } from "../uebaEngine";
import { scanDomainNow } from "../darkWebMonitor";
import { storage } from "../storage";
import os from "os";
import { investigate, getAvailableActions } from "../agenticAI";
import { getStorageTierStats, runTieringCycle } from "../storageTieringEngine";
import { getRelatedOffensesForArtifact } from "../artifactLifecycle";
import { handleOllamaDiscovery } from "../ollamaDiscovery";
import { getPipelineStats } from "../realtimePipeline";
import { batchLogWriter } from "../batchLogWriter";
import { PARSER_REGISTRY } from "../logParsers";
import { customParsers } from "@shared/schema";
import { testParser, getCustomParserStats, refreshCustomParsers, isSafeRegex } from "../customParserEngine";
import { DETECTORS, BLADE_CONFIG } from "../uebaEngine";
import { runCausalityAnalysis, analyzeOffense } from "../causalityEngine";
import { executeExQL, EXQL_SYNTAX_HELP } from "../exqlEngine";
import { getFeeds, addFeed, removeFeed, pollFeed, runThreatIntelCycle } from "../threatIntelHub";
import { listSavedSearches, getSavedSearch, createSavedSearch, updateSavedSearch, deleteSavedSearch, runSavedSearch, getRunHistory } from "../savedSearches";
import { aiTaskAssignments } from "@shared/schema";
import {
  aiTaskPolicies, aiInferenceEvents, aiFeedbackEvents,
  aiImprovementRecommendations,
} from "@shared/schema";
import { gte, lt, avg, count, lte } from "drizzle-orm";

const router = Router();

// Apply rate limiting to all feature routes
router.use(apiLimiter);

// ===== SOAR PLAYBOOKS =====

router.get("/soar/playbooks", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const playbooks = await db.select().from(soarPlaybooks)
        .where(eq(soarPlaybooks.tenantId, tenantId))
        .orderBy(desc(soarPlaybooks.updatedAt))
        .limit(500);

    // Include step count for each playbook using a single aggregation query
    // instead of N individual queries (one per playbook).
    const playbookIds = playbooks.map((p: any) => p.id);
    const stepCounts = playbookIds.length > 0
      ? await db.select({
          playbookId: soarPlaybookSteps.playbookId,
          count: sql<number>`count(*)::int`,
        })
          .from(soarPlaybookSteps)
          .where(inArray(soarPlaybookSteps.playbookId, playbookIds))
          .groupBy(soarPlaybookSteps.playbookId)
      : [];

    const stepCountMap = new Map(stepCounts.map((r: any) => [r.playbookId, r.count]));
    const withSteps = playbooks.map((p: any) => ({
      ...p,
      stepCount: stepCountMap.get(p.id) || 0,
    }));

    res.json(withSteps);
  } catch (error: any) {
    featureLog.error(`Error fetching playbooks: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch playbooks" });
  }
});

const playbookCreateSchema = z.object({
  name: z.string().min(1).max(200),
  description: z.string().max(2000).optional(),
  category: z.string().min(1),
  triggerType: z.enum(["manual", "alert_based", "offense_based", "scheduled", "threshold"]),
  triggerConditions: z.any().optional(),
  isEnabled: z.boolean().optional(),
  priority: z.number().int().min(1).max(10).optional(),
  requiresApproval: z.boolean().optional(),
  tags: z.array(z.string()).optional(),
  steps: z.array(z.object({
    name: z.string().min(1),
    actionType: z.string().min(1),
    actionConfig: z.any(),
    onSuccess: z.string().optional(),
    onFailure: z.string().optional(),
  })).optional(),
});

const investigateSchema = z.object({
  query: z.string().min(1).max(5000),
  offenseId: z.string().optional(),
});

router.post("/soar/playbooks", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const userId = (req.user as any)?.claims?.sub;
    
    const parsed = playbookCreateSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Validation failed", details: parsed.error.errors });
    }
    const { steps, ...playbookData } = parsed.data;

    const [playbook] = await db.insert(soarPlaybooks).values({
      ...playbookData,
      tenantId,
      createdBy: userId,
    }).returning();

    // Create steps if provided — batch insert to avoid N+1 round-trips
    if (steps && Array.isArray(steps) && steps.length > 0) {
      await db.insert(soarPlaybookSteps).values(
        steps.map((step, i) => ({
          playbookId: playbook.id,
          stepOrder: i + 1,
          ...step,
        }))
      );
    }

    res.status(201).json(playbook);
  } catch (error: any) {
    featureLog.error(`Error creating playbook: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to create playbook" });
  }
});

router.get("/soar/playbooks/:id", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const [playbook] = await db.select().from(soarPlaybooks).where(eq(soarPlaybooks.id, req.params.id));
    if (!playbook || playbook.tenantId !== tenantId) return res.status(404).json({ error: "Playbook not found" });

    const steps = await db.select().from(soarPlaybookSteps)
      .where(eq(soarPlaybookSteps.playbookId, playbook.id))
      .orderBy(soarPlaybookSteps.stepOrder)
      .limit(500);

    res.json({ ...playbook, steps });
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch playbook" });
  }
});

const playbookUpdateSchema = z.object({
  name: z.string().min(1).max(200).optional(),
  description: z.string().max(2000).optional(),
  category: z.string().optional(),
  triggerType: z.string().optional(),
  triggerConditions: z.any().optional(),
  isEnabled: z.boolean().optional(),
  isTemplate: z.boolean().optional(),
  priority: z.number().int().min(1).max(10).optional(),
  estimatedDuration: z.number().int().optional(),
  requiresApproval: z.boolean().optional(),
  approvalTimeoutMinutes: z.number().int().optional(),
  maxConcurrentExecutions: z.number().int().optional(),
  cooldownMinutes: z.number().int().optional(),
  tags: z.array(z.string()).optional(),
}).strict();

router.patch("/soar/playbooks/:id", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const [existing] = await db.select().from(soarPlaybooks).where(eq(soarPlaybooks.id, req.params.id)).limit(1);
    if (!existing || existing.tenantId !== tenantId) {
      return res.status(404).json({ error: "Playbook not found" });
    }
    const parsed = playbookUpdateSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Invalid input", details: parsed.error.errors });
    }
    const [updated] = await db.update(soarPlaybooks)
      .set({ ...parsed.data, updatedAt: new Date() })
      .where(and(eq(soarPlaybooks.id, req.params.id), eq(soarPlaybooks.tenantId, tenantId))).returning();
    res.json(updated);
  } catch (error: any) {
    featureLog.error(`Error updating playbook: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to update playbook" });
  }
});

router.delete("/soar/playbooks/:id", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const [existing] = await db.select().from(soarPlaybooks).where(eq(soarPlaybooks.id, req.params.id)).limit(1);
    if (!existing || existing.tenantId !== tenantId) {
      return res.status(404).json({ error: "Playbook not found" });
    }
    await db.delete(soarPlaybookSteps).where(eq(soarPlaybookSteps.playbookId, req.params.id));
    await db.delete(soarPlaybooks).where(and(eq(soarPlaybooks.id, req.params.id), eq(soarPlaybooks.tenantId, tenantId)));
    res.json({ message: "Playbook deleted" });
  } catch (error: any) {
    featureLog.error(`Error deleting playbook: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to delete playbook" });
  }
});

// Execute a playbook
router.post("/soar/playbooks/:id/execute", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const callerTenantId = (req as any).tenantId;
    const userId = (req.user as any)?.claims?.sub;
    const { triggerSource = "manual", triggerEntityId, triggerEntityType, inputData } = req.body;

    // Verify ownership before executing to prevent cross-tenant playbook triggering
    const isSuperAdmin = (req as any).isSuperAdmin;
    const [playbook] = await db.select({ id: soarPlaybooks.id, tenantId: soarPlaybooks.tenantId })
      .from(soarPlaybooks).where(eq(soarPlaybooks.id, req.params.id));
    if (!playbook) return res.status(404).json({ error: "Playbook not found" });
    if (!isSuperAdmin && playbook.tenantId !== callerTenantId) return res.status(403).json({ error: "Access denied" });

    const result = await executePlaybook(
      req.params.id,
      userId,
      triggerSource,
      triggerEntityId,
      triggerEntityType,
      inputData,
    );

    res.json(result);
  } catch (error: any) {
    featureLog.error(`Playbook execution error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Playbook execution failed" });
  }
});

// Get playbook executions
router.get("/soar/executions", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const playbookId = req.query.playbookId as string;

    const conditions: any[] = [eq(soarPlaybookExecutions.tenantId, tenantId)];
    if (playbookId) conditions.push(eq(soarPlaybookExecutions.playbookId, playbookId));

    const executions = await db.select().from(soarPlaybookExecutions)
      .where(and(...conditions))
      .orderBy(desc(soarPlaybookExecutions.createdAt))
      .limit(100);

    res.json(executions);
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch executions" });
  }
});

// ===== UEBA USER PROFILES =====

router.get("/ueba/user-profiles", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const riskLevel = req.query.riskLevel as string;

    const conditions: any[] = [];
    if (tenantId) conditions.push(eq(uebaUserProfiles.tenantId, tenantId));
    if (riskLevel) conditions.push(eq(uebaUserProfiles.riskLevel, riskLevel));

    const query = db.select().from(uebaUserProfiles);
    const profiles = await (conditions.length > 0 ? query.where(and(...conditions)) : query)
      .orderBy(desc(uebaUserProfiles.riskScore))
      .limit(200);

    res.json(profiles);
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch user profiles" });
  }
});

router.get("/ueba/user-profiles/:id", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const [profile] = await db.select().from(uebaUserProfiles).where(eq(uebaUserProfiles.id, req.params.id));
    if (!profile || profile.tenantId !== tenantId) return res.status(404).json({ error: "Profile not found" });

    // Include recent anomalies
    const anomalies = await db.select().from(uebaAnomalies)
      .where(eq(uebaAnomalies.userProfileId, profile.id))
      .orderBy(desc(uebaAnomalies.detectedAt))
      .limit(50);

    res.json({ ...profile, anomalies });
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch profile" });
  }
});

// ===== UEBA ANOMALIES =====

router.get("/ueba/anomalies", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const limitParam = parseInt(req.query.limit as string);
    const pageLimit = !isNaN(limitParam) && limitParam > 0 && limitParam <= 1000 ? limitParam : 200;
    const q = db.select().from(uebaAnomalies);
    const anomalies = await (tenantId ? q.where(eq(uebaAnomalies.tenantId, tenantId)) : q)
      .orderBy(desc(uebaAnomalies.detectedAt))
      .limit(pageLimit);
    res.json(anomalies);
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch anomalies" });
  }
});

const anomalyUpdateSchema = z.object({
  status: z.enum(["new", "investigating", "confirmed", "false_positive", "resolved"]).optional(),
  assignedTo: z.string().optional(),
  notes: z.string().optional(),
}).strict();

router.patch("/ueba/anomalies/:id", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const [existing] = await db.select().from(uebaAnomalies).where(eq(uebaAnomalies.id, req.params.id)).limit(1);
    if (!existing || existing.tenantId !== tenantId) {
      return res.status(404).json({ error: "Anomaly not found" });
    }
    const parsed = anomalyUpdateSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Invalid input", details: parsed.error.errors });
    }
    const [updated] = await db.update(uebaAnomalies)
      .set(parsed.data)
      .where(and(eq(uebaAnomalies.id, req.params.id), eq(uebaAnomalies.tenantId, tenantId))).returning();
    res.json(updated);
  } catch (error: any) {
    featureLog.error(`Error updating anomaly: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to update anomaly" });
  }
});

// ===== UEBA RISK RULES =====

router.get("/ueba/risk-rules", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const q = db.select().from(uebaRiskRules);
    const rules = await (tenantId ? q.where(eq(uebaRiskRules.tenantId, tenantId)) : q)
      .orderBy(desc(uebaRiskRules.createdAt))
      .limit(1000);
    res.json(rules);
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch risk rules" });
  }
});

// Trigger manual UEBA analysis
router.post("/ueba/analyze", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    if (!tenantId) return res.status(400).json({ error: "Tenant required" });
    const result = await runUebaAnalysis(tenantId);
    res.json(result);
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Analysis failed" });
  }
});

// ===== DARK WEB MONITORING (manual scan trigger) =====

router.post("/credential-monitoring/domains/:id/scan", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const domains = await storage.getCredentialMonitoringDomains(tenantId);
    if (!domains.some(d => d.id === req.params.id)) {
      return res.status(404).json({ error: "Domain not found" });
    }
    const result = await scanDomainNow(req.params.id, tenantId);
    res.json(result);
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Internal server error" });
  }
});

export default router;

// ===== AGENTIC AI INVESTIGATION =====


router.post("/ai-analyst/investigate", aiSearchLimiter, isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const userId = (req.user as any)?.claims?.sub;
    
    const parsed = investigateSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Validation failed", details: parsed.error.errors });
    }
    const result = await investigate(parsed.data.query, {
      tenantId,
      userId,
      offenseId: parsed.data.offenseId,
    });

    res.json(result);
  } catch (error: any) {
    featureLog.error(`AI investigation error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Investigation failed" });
  }
});

router.get("/ai-analyst/actions", isAuthenticated, async (req: Request, res: Response) => {
  try {
    res.json(getAvailableActions());
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch actions" });
  }
});


// ===== STORAGE TIERING =====


router.get("/storage/tier-stats", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    if (!tenantId) return res.status(400).json({ error: "Tenant required" });
    const stats = await getStorageTierStats(tenantId);
    res.json({
      ...stats,
      tierPolicy: {
        hot: "24 hours — PostgreSQL, full indexes, fastest queries",
        warm: "7 days — PostgreSQL, rawPayload stripped, reduced footprint",
        cold: "6 months — Compressed NDJSON in object storage (S3/GCS/MinIO/local)",
        frozen: "Unlimited — Max-compressed archive, cheapest storage class",
      },
    });
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch tier stats" });
  }
});

router.post("/storage/tier-cycle", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    await runTieringCycle();
    res.json({ message: "Tiering cycle completed" });
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Tiering cycle failed" });
  }
});


// ===== ARTIFACT CROSS-CASE CORRELATION =====


router.get("/artifacts/cross-case/:value", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    if (!tenantId) return res.status(400).json({ error: "Tenant required" });

    const results = await getRelatedOffensesForArtifact(req.params.value, tenantId);
    res.json({
      artifactValue: req.params.value,
      offenseCount: results.length,
      offenses: results,
    });
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Cross-case lookup failed" });
  }
});


// ===== OLLAMA AUTO-DISCOVERY =====


router.post("/ai/ollama-discover", isAuthenticated, async (req: Request, res: Response) => {
  try {
    const result = await handleOllamaDiscovery();
    res.json(result);
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Ollama discovery failed" });
  }
});

// ===== LIVE DASHBOARD STATS (for WebSocket counters) =====


router.get("/dashboard/live-stats", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const pipeline = getPipelineStats();
    const ingestion = batchLogWriter.getStats();

    // Get live counts from DB
    const [alertCount] = await db.select({ count: sql<number>`count(*)::int` })
      .from(alerts).where(and(
        eq(alerts.tenantId, tenantId),
        eq(alerts.status, "new"),
      ));

    const [offenseCount] = await db.select({ count: sql<number>`count(*)::int` })
      .from(soarPlaybookExecutions).where(
        eq(soarPlaybookExecutions.tenantId, tenantId)
      );

    const mem = process.memoryUsage();

    res.json({
      eps: ingestion.eventsPerSecond || 0,
      totalLogsProcessed: pipeline.logsProcessed || 0,
      totalAlertsCreated: pipeline.alertsCreated || 0,
      totalOffensesCreated: pipeline.offensesCreated || 0,
      aiAnalysesRun: pipeline.aiAnalyzed || 0,
      correlationMatches: pipeline.correlationMatches || 0,
      openAlerts: alertCount?.count || 0,
      memoryUsedMB: Math.round(mem.heapUsed / 1024 / 1024),
      memoryTotalMB: Math.round(mem.heapTotal / 1024 / 1024),
      cpuCount: os.cpus().length,
      uptimeSeconds: Math.floor(process.uptime()),
    });
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch live stats" });
  }
});


// ===== LOG PARSER REGISTRY =====


router.get("/parsers", isAuthenticated, async (req: Request, res: Response) => {
  try {
    res.json({
      totalParsers: PARSER_REGISTRY.length,
      parsers: PARSER_REGISTRY,
    });
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch parser registry" });
  }
});


// ===== CUSTOM PARSER EDITOR (QRadar DSM Editor equivalent) =====


// List all custom parsers for this tenant
router.get("/custom-parsers", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const q = db.select().from(customParsers);
    const parsers = await (tenantId ? q.where(eq(customParsers.tenantId, tenantId)) : q)
      .orderBy(customParsers.priority)
      .limit(1000);
    res.json(parsers);
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to list custom parsers" });
  }
});

// Get custom parser engine stats (must be before /:id to avoid route shadowing)
router.get("/custom-parsers/stats", isAuthenticated, async (_req: Request, res: Response) => {
  try {
    res.json(getCustomParserStats());
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to get stats" });
  }
});

// Get a single custom parser
router.get("/custom-parsers/:id", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const [parser] = await db.select().from(customParsers).where(eq(customParsers.id, req.params.id));
    if (!parser || parser.tenantId !== tenantId) return res.status(404).json({ error: "Parser not found" });
    res.json(parser);
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch parser" });
  }
});

// Create a new custom parser
const customParserSchema = z.object({
  name: z.string().min(1).max(200),
  description: z.string().max(2000).optional(),
  isEnabled: z.boolean().default(true),
  priority: z.number().int().min(1).max(999).default(100),
  detectRegex: z.string().min(1),
  detectContains: z.string().optional(),
  fieldRules: z.array(z.object({
    field: z.string().min(1),
    regex: z.string().optional(),
    group: z.number().int().optional(),
    value: z.string().optional(),
    default: z.string().optional(),
    map: z.record(z.string()).optional(),
    type: z.enum(["string", "number"]).optional(),
  })).min(1),
  defaultSource: z.string().optional(),
  defaultCategory: z.string().optional(),
  defaultLevel: z.enum(["error", "warn", "info", "debug"]).optional(),
  timestampField: z.string().optional(),
  timestampFormat: z.string().optional(),
  overridesBuiltIn: z.string().optional(),
});

router.post("/custom-parsers", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const userId = (req.user as any)?.claims?.sub;
    const parsed = customParserSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: "Validation failed", details: parsed.error.errors });

    // Validate regex safety (ReDoS + compilation)
    if (!isSafeRegex(parsed.data.detectRegex)) {
      return res.status(400).json({ error: "detectRegex rejected: potential ReDoS pattern or too complex" });
    }
    try { new RegExp(parsed.data.detectRegex); } catch (e: any) {
      return res.status(400).json({ error: `Invalid detect regex: ${e.message}` });
    }
    for (const rule of parsed.data.fieldRules) {
      if (rule.regex) {
        if (!isSafeRegex(rule.regex)) {
          return res.status(400).json({ error: `Field "${rule.field}" regex rejected: potential ReDoS pattern or too complex` });
        }
        try { new RegExp(rule.regex); } catch (e: any) {
          return res.status(400).json({ error: `Invalid regex for field "${rule.field}": ${e.message}` });
        }
      }
    }

    const [result] = await db.insert(customParsers).values({
      ...parsed.data,
      tenantId,
      createdBy: userId,
    } as any).returning();

    // Hot-reload parsers
    await refreshCustomParsers();

    res.status(201).json(result);
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to create parser" });
  }
});

// Update a custom parser
router.patch("/custom-parsers/:id", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const [existing] = await db.select().from(customParsers).where(eq(customParsers.id, req.params.id)).limit(1);
    if (!existing || (existing as any).tenantId !== tenantId) {
      return res.status(404).json({ error: "Parser not found" });
    }
    const parsed = customParserSchema.partial().safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: "Validation failed", details: parsed.error.errors });

    // Validate regex safety on update (same as create)
    if (parsed.data.detectRegex && !isSafeRegex(parsed.data.detectRegex)) {
      return res.status(400).json({ error: "detectRegex rejected: potential ReDoS pattern or too complex" });
    }
    for (const rule of (parsed.data.fieldRules || [])) {
      if (rule.regex && !isSafeRegex(rule.regex)) {
        return res.status(400).json({ error: `Field "${rule.field}" regex rejected: potential ReDoS pattern or too complex` });
      }
    }

    const [result] = await db.update(customParsers)
      .set({ ...parsed.data, updatedAt: new Date() })
      .where(eq(customParsers.id, req.params.id))
      .returning();
    if (!result) return res.status(404).json({ error: "Parser not found" });

    await refreshCustomParsers();
    res.json(result);
  } catch (error: any) {
    featureLog.error(`Error updating custom parser: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to update parser" });
  }
});

// Delete a custom parser
router.delete("/custom-parsers/:id", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const [existing] = await db.select().from(customParsers).where(eq(customParsers.id, req.params.id)).limit(1);
    if (!existing || (existing as any).tenantId !== tenantId) {
      return res.status(404).json({ error: "Parser not found" });
    }
    await db.delete(customParsers).where(and(eq(customParsers.id, req.params.id), eq(customParsers.tenantId, tenantId)));
    await refreshCustomParsers();
    res.json({ deleted: true });
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to delete parser" });
  }
});

// Live test a parser against sample log lines (does NOT save)
router.post("/custom-parsers/test", apiLimiter, isAuthenticated, async (req: Request, res: Response) => {
  try {
    const { config, sampleLines } = req.body;
    if (!config || !sampleLines || !Array.isArray(sampleLines)) {
      return res.status(400).json({ error: "Requires 'config' object and 'sampleLines' string array" });
    }
    if (sampleLines.length > 20) {
      return res.status(400).json({ error: "Maximum 20 sample lines per test" });
    }
    const sanitizedLines = sampleLines.map((l: any) => String(l).substring(0, 2000));
    const result = testParser(config, sanitizedLines);
    res.json(result);
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Test failed" });
  }
});



// ===== ANALYTICS ENGINE STATS =====


router.get("/blade/detectors", isAuthenticated, async (req: Request, res: Response) => {
  try {
    const detectors = DETECTORS.map(d => ({
      name: d.name,
      tactic: d.tactic,
    }));

    const tactics = [...new Set(DETECTORS.map(d => d.tactic))];

    res.json({
      totalDetectors: DETECTORS.length,
      tactics: tactics.length,
      config: {
        cycleIntervalSeconds: BLADE_CONFIG.CYCLE_INTERVAL_MS / 1000,
        baselineWindowDays: BLADE_CONFIG.BASELINE_WINDOW_DAYS,
        minEventsForBaseline: BLADE_CONFIG.MIN_EVENTS_FOR_BASELINE,
        anomalyZScoreThreshold: BLADE_CONFIG.ANOMALY_ZSCORE_THRESHOLD,
      },
      detectorsByTactic: tactics.map(t => ({
        tactic: t,
        detectors: detectors.filter(d => d.tactic === t).map(d => d.name),
      })),
      detectors,
    });
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Failed to fetch detector info" });
  }
});


// ===== CAUSALITY ENGINE — Attack Chain Analysis =====


// Trigger causality analysis for a tenant
router.post("/causality/analyze", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const result = await runCausalityAnalysis(tenantId);
    res.json(result);
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Causality analysis failed" });
  }
});

// Analyze causality chain for a specific offense
router.post("/causality/offense/:offenseId", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const result = await analyzeOffense(req.params.offenseId, tenantId);
    res.json({
      chainId: result.chainId,
      rootCause: result.rootCause ? {
        type: result.rootCause.type,
        title: result.rootCause.title,
        timestamp: result.rootCause.timestamp,
        sourceIp: result.rootCause.sourceIp,
        mitreTactic: result.rootCause.mitreTactic,
        mitreTechnique: result.rootCause.mitreTechnique,
      } : null,
      timeline: result.timeline.map(e => ({
        id: e.id, type: e.type, title: e.title, timestamp: e.timestamp,
        severity: e.severity, sourceIp: e.sourceIp, destinationIp: e.destinationIp,
        mitreTactic: e.mitreTactic, mitreTechnique: e.mitreTechnique,
      })),
      attackZone: result.attackZone,
      killChainPhases: result.chain?.killChainPhases || [],
      confidence: result.chain?.confidence || 0,
    });
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Offense analysis failed" });
  }
});


// ===== ExQL — ExSIEM Query Language =====


// Inject timeRange and limit body params into the ExQL query text if not already present
function enrichExQLQuery(query: string, timeRange?: string, limit?: number): string {
  let q = query.trim();
  // Inject time range if not already in query
  const hasTimeExpr = /\b(last\s+\d+|today|yesterday|this\s+week|this\s+month|after\s+\d{4}|before\s+\d{4})\b/i.test(q);
  if (!hasTimeExpr && timeRange && /^\d+[hdmws]$/.test(timeRange)) {
    const pipeIdx = q.indexOf("|");
    const timeToken = `last ${timeRange}`;
    if (pipeIdx >= 0) {
      q = q.slice(0, pipeIdx).trimEnd() + " " + timeToken + " " + q.slice(pipeIdx);
    } else {
      q = q + " " + timeToken;
    }
  }
  // Inject limit as head pipe if not already present
  const hasHead = /\|\s*(?:head|tail|limit)\s+\d+/i.test(q);
  if (!hasHead && limit && Number.isInteger(limit) && limit > 0 && limit <= 10000) {
    q = q.trimEnd() + " | head " + limit;
  }
  return q;
}

router.post("/exql/execute", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    // tenantId is null for superadmins (cross-tenant) and a string for regular users
    const tenantId: string | null = (req as any).tenantId ?? null;
    const isSuperAdmin = (req as any).isSuperAdmin;
    if (!isSuperAdmin && !tenantId) return res.status(400).json({ error: "Tenant context required" });
    const { query, offset, timeRange, limit } = req.body;
    if (!query || typeof query !== "string") return res.status(400).json({ error: "Query required" });
    const enriched = enrichExQLQuery(query, timeRange, limit ? Number(limit) : undefined);
    const result = await executeExQL(enriched, tenantId, offset ? Math.max(0, Number(offset)) : 0);
    res.json({ ...result, query: result.query || enriched });
  } catch (error: any) {
    featureLog.error(`ExQL execute error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Query execution failed" });
  }
});

// /api/logs/exql — UI alias for /api/exql/execute
router.post("/logs/exql", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId: string | null = (req as any).tenantId ?? null;
    const isSuperAdmin = (req as any).isSuperAdmin;
    if (!isSuperAdmin && !tenantId) return res.status(400).json({ error: "Tenant context required" });
    const { query, offset, timeRange, limit } = req.body;
    if (!query || typeof query !== "string") return res.status(400).json({ error: "Query required" });
    const enriched = enrichExQLQuery(query, timeRange, limit ? Number(limit) : undefined);
    const result = await executeExQL(enriched, tenantId, offset ? Math.max(0, Number(offset)) : 0);
    res.json({ ...result, query: result.query || enriched });
  } catch (error: any) {
    featureLog.error(`ExQL execute error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Query execution failed" });
  }
});

router.get("/exql/syntax", isAuthenticated, async (req: Request, res: Response) => {
  res.set("Cache-Control", "private, max-age=3600, stale-while-revalidate=86400");
  res.json(EXQL_SYNTAX_HELP);
});

// ===== Threat Intelligence Hub =====


router.get("/threat-intel/feeds", isAuthenticated, async (req: Request, res: Response) => {
  res.json(getFeeds());
});

router.post("/threat-intel/feeds", isAuthenticated, async (req: Request, res: Response) => {
  const userRole = (req as any).user?.role || (req as any).user?.claims?.role;
  if (userRole !== 'admin') {
    return res.status(403).json({ error: "Admin access required" });
  }
  try {
    const feed = addFeed(req.body);
    res.status(201).json(feed);
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(400).json({ error: "Internal server error" });
  }
});

router.delete("/threat-intel/feeds/:id", isAuthenticated, async (req: Request, res: Response) => {
  const userRole = (req as any).user?.role || (req as any).user?.claims?.role;
  if (userRole !== 'admin') {
    return res.status(403).json({ error: "Admin access required" });
  }
  const removed = removeFeed(req.params.id);
  res.json({ success: removed });
});

router.post("/threat-intel/poll", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const result = await runThreatIntelCycle();
    res.json(result);
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Threat intel poll failed" });
  }
});


// ===== Saved Searches (Scheduled Queries) =====


router.get("/saved-searches", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    res.json(await listSavedSearches(tenantId));
  } catch (err: any) {
    featureLog.error(`Route error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Failed to list saved searches" });
  }
});

router.post("/saved-searches", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const userId = (req.user as any)?.claims?.sub;
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const search = await createSavedSearch({ ...req.body, tenantId, createdBy: userId, isEnabled: req.body.isEnabled ?? true, alertOnResults: req.body.alertOnResults ?? false, alertSeverity: req.body.alertSeverity || "medium", alertMinResults: req.body.alertMinResults || 1 });
    res.status(201).json(search);
  } catch (err: any) {
    featureLog.error(`Route error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Failed to create saved search" });
  }
});

router.patch("/saved-searches/:id", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const existing = await getSavedSearch(req.params.id);
    if (!existing || existing.tenantId !== tenantId) {
      return res.status(404).json({ error: "Not found" });
    }
    const { name, description, query, schedule, isEnabled, tags, alertOnResults, alertSeverity, alertMinResults } = req.body;
    const updates: Partial<any> = {};
    if (name              !== undefined) updates.name              = name;
    if (description       !== undefined) updates.description       = description;
    if (query             !== undefined) updates.query             = query;
    if (schedule          !== undefined) updates.schedule          = schedule;
    if (isEnabled         !== undefined) updates.isEnabled         = isEnabled;
    if (tags              !== undefined) updates.tags              = tags;
    if (alertOnResults    !== undefined) updates.alertOnResults    = alertOnResults;
    if (alertSeverity     !== undefined) updates.alertSeverity     = alertSeverity;
    if (alertMinResults   !== undefined) updates.alertMinResults   = alertMinResults;
    const result = await updateSavedSearch(req.params.id, updates, tenantId);
    if (!result) return res.status(404).json({ error: "Not found" });
    res.json(result);
  } catch (err: any) {
    featureLog.error(`Route error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Failed to update saved search" });
  }
});

router.delete("/saved-searches/:id", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const existing = await getSavedSearch(req.params.id);
    if (!existing || existing.tenantId !== tenantId) {
      return res.status(404).json({ error: "Not found" });
    }
    await deleteSavedSearch(req.params.id, tenantId);
    res.json({ success: true });
  } catch (err: any) {
    featureLog.error(`Route error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Failed to delete saved search" });
  }
});

router.post("/saved-searches/:id/run", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const result = await runSavedSearch(req.params.id);
    if (!result) return res.status(404).json({ error: "Saved search not found" });
    res.json(result);
  } catch (error: any) {
    featureLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Execution failed" });
  }
});

router.get("/saved-searches/:id/history", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const existing = await getSavedSearch(req.params.id);
    if (!existing || existing.tenantId !== tenantId) {
      return res.status(404).json({ error: "Not found" });
    }
    res.json(getRunHistory(req.params.id));
  } catch (err: any) {
    featureLog.error(`Route error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Failed to get run history" });
  }
});

// ===== AI HARNESS =====

// GET /api/ai/harness/hardware — system hardware profile
router.get("/ai/harness/hardware", isAuthenticated, async (req: Request, res: Response) => {
  try {
    const cpus = os.cpus();
    const totalMem = Math.round(os.totalmem() / (1024 ** 3));
    const refresh = req.query.refresh === "1";

    // Derive a recommended tier based on RAM/CPU (no GPU info available from Node)
    const tier = totalMem >= 32 ? "gpu_large"
      : totalMem >= 16 ? "gpu_medium"
      : totalMem >= 8  ? "gpu_small"
      : "cpu_small";

    res.json({
      hostname: os.hostname(),
      osName: `${os.type()} ${os.release()}`,
      cpuModel: cpus[0]?.model ?? "Unknown",
      cpuCores: cpus.length,
      ramGb: totalMem,
      gpuAvailable: false,
      gpuModel: null,
      gpuVramGb: 0,
      cudaAvailable: false,
      recommendedTier: tier,
      detectedAt: new Date().toISOString(),
      refreshed: refresh,
    });
  } catch (err: any) {
    featureLog.error(`Route error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Hardware detection failed" });
  }
});

// GET /api/ai/harness/config — task routing policies
router.get("/ai/harness/config", isAuthenticated, async (_req: Request, res: Response) => {
  try {
    const policies = await db.select().from(aiTaskPolicies).orderBy(aiTaskPolicies.taskType).limit(200);
    res.json({ policies });
  } catch (err: any) {
    featureLog.error(`Route error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Config load failed" });
  }
});

// GET /api/ai/harness/metrics — last-24h inference stats + recent events
router.get("/ai/harness/metrics", isAuthenticated, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const since = new Date(Date.now() - 24 * 60 * 60 * 1000);
    const conditions: any[] = [gte(aiInferenceEvents.createdAt, since)];
    if (tenantId) conditions.push(eq(aiInferenceEvents.tenantId, tenantId));
    const where = and(...conditions);

    const [agg] = await db
      .select({
        totalInferences: count(),
        escalations: sql<number>`sum(case when ${aiInferenceEvents.escalated} then 1 else 0 end)::int`,
        avgConf: avg(aiInferenceEvents.confidence),
        avgLatency: avg(aiInferenceEvents.latencyMs),
      })
      .from(aiInferenceEvents)
      .where(where);

    const recent = await db
      .select()
      .from(aiInferenceEvents)
      .where(where)
      .orderBy(desc(aiInferenceEvents.createdAt))
      .limit(20);

    const total = Number(agg?.totalInferences ?? 0);
    const esc = Number(agg?.escalations ?? 0);
    res.json({
      totalInferences24h: total,
      escalations24h: esc,
      escalationRate: total > 0 ? esc / total : 0,
      avgConfidence: Number(agg?.avgConf ?? 0),
      avgLatencyMs: Number(agg?.avgLatency ?? 0),
      recent,
    });
  } catch (err: any) {
    featureLog.error(`Route error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Metrics load failed" });
  }
});

// GET /api/ai/harness/recommendations — pending improvement recommendations
router.get("/ai/harness/recommendations", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const recs = await db
      .select()
      .from(aiImprovementRecommendations)
      .where(
        and(
          tenantId ? eq(aiImprovementRecommendations.tenantId, tenantId) : sql`1=1`,
          eq(aiImprovementRecommendations.status, "pending")
        )
      )
      .orderBy(desc(aiImprovementRecommendations.createdAt))
      .limit(20);
    res.json(recs);
  } catch (err: any) {
    featureLog.error(`Route error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Recommendations load failed" });
  }
});

// PATCH /api/ai/harness/recommendations/:id — approve or reject
router.patch("/ai/harness/recommendations/:id", isAuthenticated, async (req: Request, res: Response) => {
  try {
    const { status } = req.body as { status: "approved" | "rejected" };
    if (status !== "approved" && status !== "rejected") {
      return res.status(400).json({ error: "status must be 'approved' or 'rejected'" });
    }
    const [updated] = await db
      .update(aiImprovementRecommendations)
      .set({ status, reviewedAt: new Date(), reviewedBy: (req as any).user?.id })
      .where(eq(aiImprovementRecommendations.id, req.params.id))
      .returning();
    if (!updated) return res.status(404).json({ error: "Not found" });
    res.json(updated);
  } catch (err: any) {
    featureLog.error(`Route error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Update failed" });
  }
});

// GET /api/ai/harness/feedback/stats — analyst feedback summary
router.get("/ai/harness/feedback/stats", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const cond = tenantId ? eq(aiFeedbackEvents.tenantId, tenantId) : sql`1=1`;

    const [agg] = await db
      .select({
        total: count(),
        fp: sql<number>`sum(case when ${aiFeedbackEvents.falsePositive} then 1 else 0 end)::int`,
        fn: sql<number>`sum(case when ${aiFeedbackEvents.falseNegative} then 1 else 0 end)::int`,
      })
      .from(aiFeedbackEvents)
      .where(cond);

    const total = Number(agg?.total ?? 0);
    const fp = Number(agg?.fp ?? 0);
    const fn = Number(agg?.fn ?? 0);
    const accurate = total - fp - fn;

    res.json({
      total,
      accuracyRate: total > 0 ? accurate / total : 0,
      falsePositiveRate: total > 0 ? fp / total : 0,
      falseNegativeRate: total > 0 ? fn / total : 0,
    });
  } catch (err: any) {
    featureLog.error(`Route error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Feedback stats load failed" });
  }
});

// ===== AI TASK ASSIGNMENTS (SIEM namespace) =====

// Static task type catalog (matches aiTaskAssignments.taskType enum)
const AI_TASK_TYPES = [
  { id: "log_ingestion",            name: "Log Ingestion",           description: "Parse and normalize incoming log entries",          category: "Log Processing" },
  { id: "log_search",               name: "Log Search",              description: "Natural language log queries",                      category: "Log Processing" },
  { id: "threat_analysis_low",      name: "Threat Analysis — Low",   description: "AI analysis for low-severity events (score 1-3)",   category: "Threat Detection" },
  { id: "threat_analysis_medium",   name: "Threat Analysis — Medium",description: "AI analysis for medium-severity events (score 4-6)",category: "Threat Detection" },
  { id: "threat_analysis_high",     name: "Threat Analysis — High",  description: "AI analysis for high-severity events (score 7-8)",  category: "Threat Detection" },
  { id: "threat_analysis_critical", name: "Threat Analysis — Critical","description": "AI analysis for critical events (score 9-10)", category: "Threat Detection" },
  { id: "ioc_extraction",           name: "IOC Extraction",          description: "Extract indicators of compromise from logs",         category: "Threat Detection" },
  { id: "alert_correlation",        name: "Alert Correlation",       description: "Correlate related security alerts",                  category: "Rules & Automation" },
  { id: "false_positive_reduction", name: "False Positive Reduction",description: "Reduce analyst alert fatigue",                      category: "Rules & Automation" },
  { id: "report_generation",        name: "Report Generation",       description: "Generate compliance and executive reports",          category: "Compliance & Assessment" },
  { id: "playbook_execution",       name: "Playbook Execution",      description: "Guide automated SOAR playbook steps",               category: "Incident Response" },
  { id: "executive_summary",        name: "Executive Summary",       description: "Summarize security posture for leadership",          category: "Analysis" },
  { id: "mitre_mapping",            name: "MITRE ATT&CK Mapping",    description: "Map events to MITRE techniques",                    category: "Analysis" },
];

// GET /api/siem/ai-task-types
router.get("/siem/ai-task-types", isAuthenticated, async (_req: Request, res: Response) => {
  res.json(AI_TASK_TYPES);
});

// GET /api/siem/ai-models — alias for /api/ai-models
router.get("/siem/ai-models", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const models = await storage.getAiModels(tenantId);
    res.json(models);
  } catch (err: any) {
    featureLog.error(`Route error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Failed to load models" });
  }
});

// GET /api/siem/ai-task-assignments
router.get("/siem/ai-task-assignments", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const taskType = req.query.taskType as string | undefined;
    const rows = await storage.getAiTaskAssignments(tenantId, taskType);
    res.json(rows);
  } catch (err: any) {
    featureLog.error(`Route error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Failed to load assignments" });
  }
});

// POST /api/siem/ai-task-assignments
router.post("/siem/ai-task-assignments", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const row = await storage.createAiTaskAssignment({ ...req.body, tenantId });
    res.status(201).json(row);
  } catch (err: any) {
    featureLog.error(`Route error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Failed to create assignment" });
  }
});

// PATCH /api/siem/ai-task-assignments/:id
router.patch("/siem/ai-task-assignments/:id", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const row = await storage.updateAiTaskAssignment(req.params.id, req.body);
    res.json(row);
  } catch (err: any) {
    featureLog.error(`Route error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Failed to update assignment" });
  }
});

// DELETE /api/siem/ai-task-assignments/:id
router.delete("/siem/ai-task-assignments/:id", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    await storage.deleteAiTaskAssignment(req.params.id);
    res.status(204).end();
  } catch (err: any) {
    featureLog.error(`Route error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Failed to delete assignment" });
  }
});

// Note: /api/ai-analyst/actions is served by routes.ts (getAvailableActions)
