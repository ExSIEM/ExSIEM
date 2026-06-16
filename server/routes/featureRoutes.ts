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
import { getSavedSearch, getRunHistory, listSavedSearches, createSavedSearch, updateSavedSearch, deleteSavedSearch, runSavedSearch } from "../savedSearches";
import { aiTaskAssignments } from "@shared/schema";
import {
  aiTaskPolicies, aiInferenceEvents, aiFeedbackEvents,
  aiImprovementRecommendations,
} from "@shared/schema";
import { gte, lt, avg, count, lte } from "drizzle-orm";

const router = Router();

// Apply rate limiting to all feature routes
router.use(apiLimiter);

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
  // Inject time range if not already in query.
  // v10 BUG-F: normalise common UI/curl variants — `last_7d`, `last 7d`,
  // `last-7d`, `7d`, `24h` all canonicalise to `Nx` (e.g. "7d") before
  // we wrap with "last ". Previously only `^\d+[hdmws]$` was accepted,
  // so the UI's `last_7d` was silently dropped → "no time range — defaulted
  // to hot/warm only" plan with no filter applied.
  const hasTimeExpr = /\b(last\s+\d+|today|yesterday|this\s+week|this\s+month|after\s+\d{4}|before\s+\d{4})\b/i.test(q);
  if (!hasTimeExpr && timeRange) {
    let canonical: string | undefined;
    const tr = String(timeRange).trim().toLowerCase();
    const direct = tr.match(/^(\d+)\s*([hdmsw])$/);                  // "7d", "24 h"
    const lastForm = tr.match(/^last[\s_-]+(\d+)\s*([hdmsw])$/);     // "last_7d", "last 7d", "last-7d"
    if (direct)        canonical = `${direct[1]}${direct[2]}`;
    else if (lastForm) canonical = `${lastForm[1]}${lastForm[2]}`;
    if (canonical) {
      const pipeIdx = q.indexOf("|");
      const timeToken = `last ${canonical}`;
      if (pipeIdx >= 0) {
        q = q.slice(0, pipeIdx).trimEnd() + " " + timeToken + " " + q.slice(pipeIdx);
      } else {
        q = q + " " + timeToken;
      }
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
// (CRUD endpoints live in server/routes.ts — see the /api/threat-intel/* block.
// They predated this router and were missed during the original migration; the
// previous duplicates here were dead code that bypassed tenant scoping.)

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
    const tenantId = (req as any).tenantId;
    const result = await runSavedSearch(req.params.id, tenantId);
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
    const existing = await getSavedSearch(req.params.id, tenantId);
    if (!existing) {
      return res.status(404).json({ error: "Not found" });
    }
    res.json(getRunHistory(req.params.id));
  } catch (err: any) {
    featureLog.error(`Route error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Failed to get run history" });
  }
});
// Note: /api/ai-analyst/actions is served by routes.ts (getAvailableActions)

export default router;
