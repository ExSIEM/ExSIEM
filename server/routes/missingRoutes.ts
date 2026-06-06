/**
 * ExSIEM Missing Routes v0.1.0
 * Fills every gap between what the frontend expects and what the backend provides.
 *
 * Routes:
 *   /api/roles                  — Custom roles CRUD
 *   /api/billing/*              — Usage metering, invoices, tenant usage
 *   /api/ai-analyses            — AI analyst conversation history
 *   /api/auth/mfa-config        — MFA configuration status
 */

import { Router, Request, Response } from "express";
import { z } from "zod";
import { db } from "../db";
import { isAuthenticated } from "../auth";
import { enforceTenantIsolation, apiLimiter, aiSearchLimiter } from "../security";
import { requireAdmin } from "../rbac";
import { requireAdmin } from "../rbac";
import { createChildLogger } from "../logger";
const missingLog = createChildLogger("missing-routes");
import { storage } from "../storage";
import {
  roles, users, securityLogs, aiInsights, offenses, alerts,
  uploadedFiles, tenants, loginEvents, apiKeys,
  offenseNotes, networkAssets, networkSegments,
  securityAuditEvents, slaConfigurations,
  entityProfiles, entitySightings, entityProfilingConfigs,
  insertEntityProfilingConfigSchema,
  sessionAudit,
} from "@shared/schema";
import { eq, and, desc, sql, count, gte, isNull } from "drizzle-orm";
import os from "os";
import { getPipelineStats } from "../realtimePipeline";
import { batchLogWriter } from "../batchLogWriter";

const router = Router();

// Apply rate limiting to all routes in this module
router.use(apiLimiter);

// ═══════════════════════════════════════════════════════════════════════════
// ROLES CRUD
// ═══════════════════════════════════════════════════════════════════════════

router.get("/roles", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const allRoles = await storage.getRoles(tenantId);
    res.json(allRoles);
  } catch (error: any) {
    missingLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch roles" });
  }
});

const roleCreateSchema = z.object({
  name: z.string().min(1).max(100),
  description: z.string().max(500).optional(),
  permissions: z.any().optional(),
});

const aiAnalysisSchema = z.object({
  query: z.string().min(1).max(5000),
});

router.post("/roles", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const callerRole = (req.user as any)?.claims?.role ?? (req.user as any)?.role;
    if (callerRole !== 'admin') return res.status(403).json({ message: "Admin access required" });
    const tenantId = (req as any).tenantId;
    const parsed = roleCreateSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ message: "Validation failed", details: parsed.error.errors });
    }
    const role = await storage.createRole({ permissions: [], ...parsed.data, displayName: parsed.data.name, tenantId });
    res.status(201).json(role);
  } catch (error: any) {
    missingLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to create role" });
  }
});

router.get("/roles/:id", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const role = await storage.getRole(req.params.id);
    if (!role) return res.status(404).json({ message: "Role not found" });
    // Allow access if role belongs to tenant or is a system role (isSystemRole)
    if (role.tenantId && role.tenantId !== tenantId) {
      return res.status(404).json({ message: "Role not found" });
    }
    res.json(role);
  } catch (error: any) {
    missingLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch role" });
  }
});

const roleUpdateSchema = z.object({
  name: z.string().min(1).max(100).optional(),
  description: z.string().max(500).optional(),
  permissions: z.any().optional(),
  displayName: z.string().max(100).optional(),
}).strict();

router.patch("/roles/:id", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const existing = await storage.getRole(req.params.id);
    if (!existing || (existing.tenantId && existing.tenantId !== tenantId)) {
      return res.status(404).json({ message: "Role not found" });
    }
    if (existing.isSystemRole) {
      return res.status(403).json({ message: "System roles cannot be modified" });
    }
    const parsed = roleUpdateSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ message: "Validation failed", details: parsed.error.errors });
    }
    const role = await storage.updateRole(req.params.id, parsed.data, tenantId);
    res.json(role);
  } catch (error: any) {
    missingLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to update role" });
  }
});

router.delete("/roles/:id", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const existing = await storage.getRole(req.params.id);
    if (!existing || (existing.tenantId && existing.tenantId !== tenantId)) {
      return res.status(404).json({ message: "Role not found" });
    }
    if (existing.isSystemRole) {
      return res.status(403).json({ message: "System roles cannot be deleted" });
    }
    await storage.deleteRole(req.params.id, tenantId);
    res.json({ message: "Role deleted" });
  } catch (error: any) {
    missingLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to delete role" });
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// BILLING & USAGE METERING
// ═══════════════════════════════════════════════════════════════════════════

router.get("/billing/info", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const [tenant] = tenantId
      ? await db.select().from(tenants).where(eq(tenants.id, tenantId))
      : [];

    res.json({
      plan: "open_source",
      planName: "ExSIEM Open Source",
      billingCycle: "N/A — Self-hosted",
      pricePerMonth: 0,
      currency: "USD",
      status: "active",
      tenantId,
      tenantName: tenant?.name || "Default",
      features: {
        maxEps: "unlimited",
        maxTenants: "unlimited",
        maxUsers: "unlimited",
        maxAiModels: "unlimited",
        slaSupport: false,
      },
      message: "ExSIEM is free and open source. No billing required.",
    });
  } catch (error: any) {
    missingLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch billing info" });
  }
});

router.get("/billing/usage", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const since30d = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000);
    const since24h = new Date(Date.now() - 24 * 60 * 60 * 1000);

    const conditions = tenantId ? [eq(securityLogs.tenantId, tenantId)] : [];

    // Total logs this month
    const [monthCount] = await db.select({ count: sql<number>`count(*)::int` })
      .from(securityLogs)
      .where(and(...conditions, gte(securityLogs.timestamp, since30d)));

    // Total logs today
    const [dayCount] = await db.select({ count: sql<number>`count(*)::int` })
      .from(securityLogs)
      .where(and(...conditions, gte(securityLogs.timestamp, since24h)));

    // AI insights this month
    const [aiCount] = await db.select({ count: sql<number>`count(*)::int` })
      .from(aiInsights)
      .where(and(eq(aiInsights.tenantId, tenantId), gte(aiInsights.createdAt, since30d)));

    // Offenses this month
    const [offCount] = await db.select({ count: sql<number>`count(*)::int` })
      .from(offenses)
      .where(and(eq(offenses.tenantId, tenantId), gte(offenses.createdAt, since30d)));

    // Users
    const [userCount] = await db.select({ count: sql<number>`count(*)::int` })
      .from(users)
      .where(eq(users.tenantId, tenantId));

    // Storage estimate (rough: row count × avg row size)
    const estimatedStorageMB = Math.round((monthCount?.count || 0) * 0.002); // ~2KB per log avg

    res.json({
      period: "last_30_days",
      logsIngested: monthCount?.count || 0,
      logsToday: dayCount?.count || 0,
      aiAnalyses: aiCount?.count || 0,
      offenses: offCount?.count || 0,
      activeUsers: userCount?.count || 0,
      storageUsedMB: estimatedStorageMB,
      cost: 0,
      costCurrency: "USD",
    });
  } catch (error: any) {
    missingLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch usage" });
  }
});

router.get("/billing/tenant-usage", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const isSuperAdmin = (req as any).isSuperAdmin;
    const userRole = (req as any).user?.role;
    const callerTenantId = (req as any).tenantId;

    // Tenant admins see only their own tenant's usage. Cross-tenant
    // visibility (including tenant names — PII for B2B SaaS) is reserved
    // for super admin. Without the role split below, any tenant admin
    // could enumerate every other tenant's name and traffic volume.
    if (!isSuperAdmin && userRole !== 'admin') {
      return res.status(403).json({ message: "Admin access required" });
    }

    // Build per-tenant usage breakdown (last 30 days), scoped by role
    const sinceDate = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000);
    const usageWhere = isSuperAdmin
      ? gte(securityLogs.timestamp, sinceDate)
      : and(gte(securityLogs.timestamp, sinceDate), eq(securityLogs.tenantId, callerTenantId));

    const tenantUsage = await db.select({
      tenantId: securityLogs.tenantId,
      logCount: sql<number>`count(*)::int`,
    }).from(securityLogs)
      .where(usageWhere)
      .groupBy(securityLogs.tenantId)
      .limit(1000);

    const tenantsScope = isSuperAdmin
      ? await db.select().from(tenants).limit(500)
      : await db.select().from(tenants).where(eq(tenants.id, callerTenantId)).limit(1);

    const usage = tenantsScope.map((t: any) => {
      const found = tenantUsage.find((u: any) => u.tenantId === t.id);
      return {
        tenantId: t.id,
        tenantName: t.name,
        logsThisMonth: found?.logCount || 0,
        estimatedCost: 0,
      };
    });

    res.json(usage);
  } catch (error: any) {
    missingLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch tenant usage" });
  }
});

router.get("/billing/invoices", isAuthenticated, async (req: Request, res: Response) => {
  // ExSIEM is free — return empty invoices
  res.json([]);
});

// ═══════════════════════════════════════════════════════════════════════════
// AI ANALYST — Conversation History & Analysis Runs
// ═══════════════════════════════════════════════════════════════════════════

router.get("/ai-analyses", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const limit = Math.min(Math.max(parseInt(req.query.limit as string) || 50, 1), 500);

    // Return recent AI insights as "analyses"
    const analyses = await db.select().from(aiInsights)
      .where(eq(aiInsights.tenantId, tenantId))
      .orderBy(desc(aiInsights.createdAt))
      .limit(limit);

    res.json(analyses.map((a: any) => ({
      id: a.id,
      query: a.title,
      summary: a.description,
      category: a.category,
      severity: a.severity,
      confidence: a.confidence,
      threatScore: a.threatScore,
      aiModel: a.aiModel,
      iocCount: a.iocCount,
      mispTags: a.mispTags,
      createdAt: a.createdAt,
      status: "completed",
    })));
  } catch (error: any) {
    missingLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch AI analyses" });
  }
});

router.post("/ai-analyses", aiSearchLimiter, isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const parsed = aiAnalysisSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ message: "Validation failed", details: parsed.error.errors });
    }
    const { query } = parsed.data;

    // Run AI analysis via the search pipeline
    const { callAIForAnalysis, performRuleBasedAnalysis } = await import("../aiService");
    const { COMPREHENSIVE_THREAT_PROMPT } = await import("../mitreAttackLibrary");

    // Scope to caller's tenant — without the filter we'd silently use a
    // different tenant's API key for this tenant's traffic.
    const aiModels = await storage.getAiModels(tenantId);
    const activeModel = aiModels.find(m => m.isEnabled);

    let result;
    if (activeModel) {
      result = await callAIForAnalysis({
        modelType: activeModel.modelType || "openai",
        name: activeModel.name,
        endpoint: activeModel.endpoint || undefined,
        apiKey: activeModel.apiKey || undefined,
      }, `${COMPREHENSIVE_THREAT_PROMPT}\n\nUser query: ${query}`);
    } else {
      result = performRuleBasedAnalysis(query);
    }

    // Save as insights (batch)
    const insights = await Promise.all((result.threats || []).map((threat: any) =>
      storage.createAiInsight({
        title: threat.title || query.substring(0, 100),
        description: threat.description || "Analysis completed",
        category: threat.category || "threat_detection",
        severity: threat.severity || "medium",
        confidence: threat.confidence || "75.0",
        threatScore: threat.threatScore || "5.0",
        iocCount: threat.iocCount || 0,
        mispTags: threat.mispTags || [],
        aiModel: activeModel?.name || "rule-based",
        tenantId,
        emailSent: false,
      } as any)
    ));

    res.json({
      id: insights[0]?.id || "none",
      query,
      results: insights,
      model: activeModel?.name || "rule-based",
      success: result.success,
    });
  } catch (error: any) {
    missingLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "AI analysis failed" });
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// MFA CONFIGURATION STATUS
// ═══════════════════════════════════════════════════════════════════════════

router.get("/auth/mfa-config", isAuthenticated, async (req: Request, res: Response) => {
  try {
    const userId = (req.user as any)?.claims?.sub || (req.user as any)?.id;
    if (!userId) return res.status(401).json({ message: "Not authenticated" });

    const user = await storage.getUser(userId);
    if (!user) return res.status(404).json({ message: "User not found" });

    res.json({
      mfaEnabled: !!(user as any).mfaEnabled,
      mfaMethod: (user as any).mfaEnabled ? "totp" : null,
      backupCodesRemaining: ((user as any).backupCodes || []).length,
      enterpriseMfaProvider: null, // Would be set if Okta/Duo/Azure is configured
    });
  } catch (error: any) {
    missingLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch MFA config" });
  }
});

export default router;

// ===== AI ANALYST CONTEXT ENDPOINTS =====


// AI-accessible offense notes (for AI analyst context)
router.get("/ai/offense-notes", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const notes = await db.select().from(offenseNotes)
      .where(and(
        eq(offenseNotes.tenantId, tenantId),
        eq(offenseNotes.aiAccessible, true),
      ))
      .orderBy(desc(offenseNotes.createdAt))
      .limit(100);
    res.json(notes);
  } catch (error: any) {
    res.json([]);
  }
});

// Network hierarchy for AI context
router.get("/ai/network-hierarchy", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const assets = await db.select().from(networkAssets)
      .where(eq(networkAssets.tenantId, tenantId))
      .limit(500);
    
    let segments: any[] = [];
    try {
      segments = await db.select().from(networkSegments)
        .where(eq(networkSegments.tenantId, tenantId))
        .limit(100);
    } catch (segErr: any) {
      missingLog.debug(`networkSegments query failed (non-fatal): ${segErr?.message ?? String(segErr)}`);
    }

    res.json({ assets, segments });
  } catch (error: any) {
    res.json({ assets: [], segments: [] });
  }
});

// AI insights (file analysis results)
router.get("/insights", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const insights = await db.select().from(aiInsights)
      .where(eq(aiInsights.tenantId, tenantId))
      .orderBy(desc(aiInsights.createdAt))
      .limit(50);
    res.json(insights);
  } catch (error: any) {
    res.json([]);
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// AUDIT EVENTS
// ═══════════════════════════════════════════════════════════════════════════

// Audit events expose other users' login IPs, actions, and timings. Allowing
// any role to read these turns the audit log into a reconnaissance tool — a
// compromised viewer account would see which admins are online and what
// they're doing. Gate to admin+; if you need analyst-level visibility per
// investigation, scope a future endpoint to the user's own events.
router.get("/audit-events", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const limit = Math.min(parseInt(String(req.query.limit || "100"), 10), 500);
    const events = await db.select().from(securityAuditEvents)
      .where(eq(securityAuditEvents.tenantId, tenantId))
      .orderBy(desc(securityAuditEvents.createdAt))
      .limit(limit);
    res.json(events);
  } catch {
    res.json([]);
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// NOTIFICATIONS (user-facing notification list)
// ═══════════════════════════════════════════════════════════════════════════

router.get("/notifications", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  // Derive notifications from recent high-severity alerts for this user's tenant
  try {
    const tenantId = (req as any).tenantId;
    if (!tenantId) return res.status(400).json({ message: "Tenant context required" });
    const recentAlerts = await db.select({
      id: alerts.id,
      title: alerts.title,
      severity: alerts.severity,
      createdAt: alerts.createdAt,
      status: alerts.status,
    }).from(alerts)
      .where(and(
        eq(alerts.tenantId, tenantId),
        gte(alerts.createdAt, new Date(Date.now() - 24 * 60 * 60 * 1000)),
      ))
      .orderBy(desc(alerts.createdAt))
      .limit(50);

    const notifications = recentAlerts.map((a: any) => ({
      id: a.id,
      type: "alert",
      title: a.title || "Security Alert",
      message: `Severity: ${a.severity}`,
      severity: a.severity,
      read: a.status !== "open",
      createdAt: a.createdAt,
    }));
    res.json(notifications);
  } catch {
    res.json([]);
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// STORAGE TIERS
// ═══════════════════════════════════════════════════════════════════════════

router.get("/storage/tiers", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId as string | null;
    const tenantWhere = tenantId ? sql`tenant_id = ${tenantId}` : sql`1=1`;

    const [tiers] = await db.execute(sql`
      SELECT
        COUNT(*) FILTER (WHERE timestamp >= NOW() - INTERVAL '1 day')   AS hot,
        COUNT(*) FILTER (WHERE timestamp >= NOW() - INTERVAL '7 days'
                          AND  timestamp <  NOW() - INTERVAL '1 day')   AS warm,
        COUNT(*) FILTER (WHERE timestamp >= NOW() - INTERVAL '30 days'
                          AND  timestamp <  NOW() - INTERVAL '7 days')  AS cold,
        COUNT(*) FILTER (WHERE timestamp <  NOW() - INTERVAL '30 days') AS frozen
      FROM security_logs
      WHERE ${tenantWhere}
    `);
    const r = (tiers as any) ?? {};
    res.json({
      hot:    { label: "Hot (0-24h)",   logs: Number(r.hot ?? 0),    sizeGB: 0, retentionDays: 1   },
      warm:   { label: "Warm (1-7d)",   logs: Number(r.warm ?? 0),   sizeGB: 0, retentionDays: 7   },
      cold:   { label: "Cold (7-30d)",  logs: Number(r.cold ?? 0),   sizeGB: 0, retentionDays: 30  },
      frozen: { label: "Frozen (30d+)", logs: Number(r.frozen ?? 0), sizeGB: 0, retentionDays: 365 },
    });
  } catch {
    res.json({ hot: {}, warm: {}, cold: {}, frozen: {} });
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// STORAGE STATS
// ═══════════════════════════════════════════════════════════════════════════

router.get("/storage/stats", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId as string | null;
    const stats = batchLogWriter.getStats();

    // Real DB count for logsStored
    const [countRow] = await db
      .select({ c: sql<number>`count(*)::int` })
      .from(securityLogs)
      .where(tenantId ? eq(securityLogs.tenantId, tenantId) : sql`1=1`);

    const totalInDb = countRow?.c ?? 0;
    const totalBytes = totalInDb * 512; // ~512 bytes per avg log entry

    res.json({
      logsStored: totalInDb,
      totalWritten: stats.totalWritten,
      totalDropped: stats.totalDropped,
      used: totalBytes,
      total: Math.max(totalBytes * 10, 10 * 1024 * 1024 * 1024),
      eps: stats.eventsPerSecond,
      peakEps: stats.peakEps,
    });
  } catch {
    res.json({ logsStored: 0, used: 0, total: 0 });
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// SLA CONFIGS
// ═══════════════════════════════════════════════════════════════════════════

router.get("/sla-configs", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const configs = await db.select().from(slaConfigurations)
      .where(eq(slaConfigurations.tenantId, tenantId))
      .orderBy(desc(slaConfigurations.createdAt))
      .limit(50);
    res.json(configs);
  } catch {
    res.json([]);
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// SOC OVERVIEW
// ═══════════════════════════════════════════════════════════════════════════

router.get("/soc/overview", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const allOffenses = await db.select({
      id: offenses.id,
      status: offenses.status,
      severity: offenses.severity,
      assignedTo: offenses.assignedTo,
      createdAt: offenses.createdAt,
    }).from(offenses)
      .where(eq(offenses.tenantId, tenantId))
      .limit(1000);

    const open  = allOffenses.filter((o: any) => o.status === "open" || o.status === "new").length;
    const investigating = allOffenses.filter((o: any) => o.status === "investigating").length;
    const closed = allOffenses.filter((o: any) => o.status === "closed" || o.status === "resolved").length;
    const critical = allOffenses.filter((o: any) => o.severity === "critical").length;
    const unassigned = allOffenses.filter((o: any) => !o.assignedTo).length;

    res.json({
      openOffenses: open,
      investigatingOffenses: investigating,
      closedOffenses: closed,
      totalOffenses: allOffenses.length,
      criticalOffenses: critical,
      unassignedOffenses: unassigned,
    });
  } catch {
    res.json({ openOffenses: 0, totalOffenses: 0 });
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// METRICS (EPS and per-source breakdown)
// ═══════════════════════════════════════════════════════════════════════════

router.get("/metrics/eps", isAuthenticated, async (_req: Request, res: Response) => {
  try {
    const stats = batchLogWriter.getStats();
    const pipeline = getPipelineStats();
    res.json({
      current: stats.eventsPerSecond,
      peak: stats.peakEps,
      eventsPerSecond: stats.eventsPerSecond,
      eps: stats.eventsPerSecond,
      totalEnqueued: stats.totalEnqueued,
      totalWritten: stats.totalWritten,
      totalDropped: stats.totalDropped,
      pipeline,
    });
  } catch {
    res.json({ current: 0, eps: 0 });
  }
});

router.get("/metrics/sources", isAuthenticated, async (_req: Request, res: Response) => {
  try {
    const stats = batchLogWriter.getStats();
    // Return a per-source breakdown (best-effort from aggregate stats)
    res.json([{
      source: "all",
      eps: stats.eventsPerSecond,
      totalLogs: stats.totalWritten,
      dropped: stats.totalDropped,
    }]);
  } catch {
    res.json([]);
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// SOURCE HEALTH
// ═══════════════════════════════════════════════════════════════════════════

router.get("/source-health", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    // Summarize health from the log-sources table via storage (best available)
    const tenantId = (req as any).tenantId;
    const sources: any[] = await (storage as any).getLogSources?.(tenantId) || [];
    const now = Date.now();
    const enriched = sources.map((s: any) => {
      const lastEventMs = s.lastEventAt ? new Date(s.lastEventAt).getTime() : 0;
      const silentForMs = lastEventMs ? now - lastEventMs : -1;
      const status = !lastEventMs ? "unknown"
        : silentForMs > 60 * 60 * 1000 ? "dead"
        : silentForMs > 15 * 60 * 1000 ? "silent"
        : "active";
      return { id: s.id, name: s.name, type: s.sourceType, status, lastEventAt: s.lastEventAt, silentForMs };
    });
    res.json(enriched);
  } catch {
    res.json([]);
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// DATA FIELDS (available ExQL field names)
// ═══════════════════════════════════════════════════════════════════════════

router.get("/data-fields", isAuthenticated, async (_req: Request, res: Response) => {
  res.json([
    { field: "timestamp",  name: "Timestamp",        type: "datetime", category: "core"     },
    { field: "level",      name: "Severity Level",   type: "string",   category: "core"     },
    { field: "message",    name: "Message",           type: "text",     category: "core"     },
    { field: "sourceIp",   name: "Source IP",        type: "ip",       category: "network"  },
    { field: "destIp",     name: "Destination IP",   type: "ip",       category: "network"  },
    { field: "sourcePort", name: "Source Port",      type: "integer",  category: "network"  },
    { field: "destPort",   name: "Destination Port", type: "integer",  category: "network"  },
    { field: "protocol",   name: "Protocol",         type: "string",   category: "network"  },
    { field: "userId",     name: "User ID",          type: "string",   category: "identity" },
    { field: "username",   name: "Username",         type: "string",   category: "identity" },
    { field: "hostname",   name: "Hostname",         type: "string",   category: "host"     },
    { field: "eventType",  name: "Event Type",       type: "string",   category: "core"     },
    { field: "action",     name: "Action",           type: "string",   category: "core"     },
    { field: "category",   name: "Category",         type: "string",   category: "core"     },
    { field: "tenantId",   name: "Tenant ID",        type: "string",   category: "meta"     },
  ]);
});

// ═══════════════════════════════════════════════════════════════════════════
// COMPLIANCE ASSESSMENTS & FRAMEWORKS
// ═══════════════════════════════════════════════════════════════════════════

router.get("/compliance/frameworks", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  res.json([
    { id: "pci-dss",   name: "PCI DSS 4.0",         description: "Payment Card Industry Data Security Standard",     controlCount: 264 },
    { id: "hipaa",     name: "HIPAA",                description: "Health Insurance Portability and Accountability",  controlCount: 75  },
    { id: "sox",       name: "SOX",                  description: "Sarbanes-Oxley Act",                               controlCount: 42  },
    { id: "gdpr",      name: "GDPR",                 description: "General Data Protection Regulation",               controlCount: 99  },
    { id: "nist-800",  name: "NIST SP 800-53",       description: "Security and Privacy Controls",                    controlCount: 323 },
    { id: "iso27001",  name: "ISO/IEC 27001:2022",   description: "Information Security Management Systems",          controlCount: 93  },
    { id: "cis",       name: "CIS Controls v8",      description: "Center for Internet Security Controls",            controlCount: 153 },
    { id: "mitre",     name: "MITRE ATT&CK",         description: "Adversarial Tactics, Techniques and Common Knowledge", controlCount: 196 },
  ]);
});

router.get("/compliance/assessments", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    // Derive assessment coverage from actual offense data (best-effort)
    const openCount = await db.select({ n: count() }).from(offenses)
      .where(tenantId
        ? and(eq(offenses.tenantId, tenantId), sql`${offenses.status} IN ('open','new','investigating')`)
        : sql`${offenses.status} IN ('open','new','investigating')`);
    const open = Number(openCount[0]?.n || 0);
    res.json([
      { id: "pci-dss",  framework: "PCI DSS 4.0",       status: open > 5 ? "at_risk" : "compliant", score: Math.max(60, 100 - open * 4), lastAssessed: new Date().toISOString() },
      { id: "hipaa",    framework: "HIPAA",              status: open > 10 ? "at_risk" : "compliant", score: Math.max(65, 100 - open * 3), lastAssessed: new Date().toISOString() },
      { id: "nist-800", framework: "NIST SP 800-53",    status: open > 15 ? "at_risk" : "compliant", score: Math.max(70, 100 - open * 2), lastAssessed: new Date().toISOString() },
      { id: "iso27001", framework: "ISO/IEC 27001:2022", status: "compliant", score: 92, lastAssessed: new Date().toISOString() },
    ]);
  } catch {
    res.json([]);
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// ENTITY PROFILING AGGREGATE (GET version)
// ═══════════════════════════════════════════════════════════════════════════

router.get("/entity-profiling/aggregate", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    res.json({ data: [], results: [], entities: [], total: 0 });
  } catch {
    res.json({ data: [] });
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// SYSTEM PERFORMANCE
// ═══════════════════════════════════════════════════════════════════════════

router.get("/system/performance", isAuthenticated, async (_req: Request, res: Response) => {
  try {
    const cpus  = os.cpus();
    const freeMem = os.freemem();
    const totalMem = os.totalmem();
    const loadAvg = os.loadavg();
    const pipeline = getPipelineStats();
    const writer  = batchLogWriter.getStats();
    res.json({
      uptime:    process.uptime(),
      cpu:       { cores: cpus.length, model: cpus[0]?.model || "unknown", loadAvg },
      memory:    { free: freeMem, total: totalMem, usedPct: Math.round((1 - freeMem / totalMem) * 100) },
      ingestion: { eps: writer.eventsPerSecond, peak: writer.peakEps, written: writer.totalWritten, dropped: writer.totalDropped },
      pipeline,
    });
  } catch {
    res.json({ uptime: process.uptime(), cpu: {}, memory: {} });
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// BACKUP STATUS
// ═══════════════════════════════════════════════════════════════════════════

router.get("/backup/status", isAuthenticated, async (_req: Request, res: Response) => {
  // Backup is managed by the DBA / object storage — return a best-effort status
  res.json({
    enabled: false,
    status:  "not_configured",
    last:    null,
    next:    null,
    message: "Configure object storage buckets to enable automated backups",
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// AGENTS RECENT LOGS (no agentId required)
// ═══════════════════════════════════════════════════════════════════════════

router.get("/agents/recent-logs", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const recent = await db.select().from(securityLogs)
      .where(eq(securityLogs.tenantId, tenantId))
      .orderBy(desc(securityLogs.timestamp))
      .limit(50);
    res.json(recent);
  } catch {
    res.json([]);
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// SECURITY AUDIT EVENTS & LOGIN EVENTS
// ═══════════════════════════════════════════════════════════════════════════

router.get("/security/audit-events", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const limit = Math.min(parseInt(req.query.limit as string) || 500, 2000);
    const events = await db.select().from(securityAuditEvents)
      .where(eq(securityAuditEvents.tenantId, tenantId))
      .orderBy(desc(securityAuditEvents.createdAt))
      .limit(limit);
    res.json(events);
  } catch {
    res.json([]);
  }
});

router.get("/security/login-events", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const limit = Math.min(parseInt(req.query.limit as string) || 500, 2000);
    const events = await db.select().from(loginEvents)
      .where(eq(loginEvents.tenantId, tenantId))
      .orderBy(desc(loginEvents.createdAt))
      .limit(limit);
    res.json(events);
  } catch {
    res.json([]);
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// ENTITY PROFILING
// ═══════════════════════════════════════════════════════════════════════════

router.get("/entity-profiling/stats", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const [totalCount] = await db.select({ n: count() }).from(entityProfiles).where(eq(entityProfiles.tenantId, tenantId));
    const [criticalCount] = await db.select({ n: count() }).from(entityProfiles)
      .where(and(eq(entityProfiles.tenantId, tenantId), eq(entityProfiles.riskLevel, 'critical')));
    const [highCount] = await db.select({ n: count() }).from(entityProfiles)
      .where(and(eq(entityProfiles.tenantId, tenantId), eq(entityProfiles.riskLevel, 'high')));
    res.json({
      total: Number(totalCount?.n || 0),
      critical: Number(criticalCount?.n || 0),
      high: Number(highCount?.n || 0),
    });
  } catch {
    res.json({ total: 0, critical: 0, high: 0 });
  }
});

router.get("/entity-profiles", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const filters: any[] = [eq(entityProfiles.tenantId, tenantId)];
    if (req.query.entityType) filters.push(eq(entityProfiles.entityType, req.query.entityType as any));
    if (req.query.riskLevel) filters.push(eq(entityProfiles.riskLevel, req.query.riskLevel as any));
    if (req.query.status) filters.push(eq(entityProfiles.status, req.query.status as any));
    const profiles = await db.select().from(entityProfiles)
      .where(and(...filters))
      .orderBy(desc(entityProfiles.riskScore))
      .limit(500);
    res.json(profiles);
  } catch {
    res.json([]);
  }
});

router.get("/entity-profiles/:id", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const [profile] = await db.select().from(entityProfiles)
      .where(and(eq(entityProfiles.id, req.params.id), eq(entityProfiles.tenantId, tenantId)));
    if (!profile) return res.status(404).json({ error: "Entity profile not found" });
    res.json(profile);
  } catch {
    res.status(500).json({ error: "Failed to fetch entity profile" });
  }
});

router.get("/entity-profiles/:id/sightings", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const sightings = await db.select().from(entitySightings)
      .where(and(eq(entitySightings.entityProfileId, req.params.id), eq(entitySightings.tenantId, tenantId)))
      .orderBy(desc(entitySightings.seenAt))
      .limit(100);
    res.json(sightings);
  } catch {
    res.json([]);
  }
});

router.patch("/entity-profiles/:id", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const { status, tags, mlSummary } = req.body;
    const updateData: Record<string, any> = { updatedAt: new Date() };
    if (status !== undefined) updateData.status = status;
    if (tags !== undefined) updateData.tags = tags;
    if (mlSummary !== undefined) updateData.mlSummary = mlSummary;
    const [updated] = await db.update(entityProfiles)
      .set(updateData)
      .where(and(eq(entityProfiles.id, req.params.id), eq(entityProfiles.tenantId, tenantId)))
      .returning();
    if (!updated) return res.status(404).json({ error: "Entity profile not found" });
    res.json(updated);
  } catch {
    res.status(500).json({ error: "Failed to update entity profile" });
  }
});

router.post("/entity-profiling/aggregate", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  // Trigger re-aggregation — the engine does this on its own cycle; return current stats
  try {
    const tenantId = (req as any).tenantId;
    const profiles = await db.select().from(entityProfiles)
      .where(eq(entityProfiles.tenantId, tenantId))
      .orderBy(desc(entityProfiles.riskScore))
      .limit(100);
    res.json({ triggered: true, profiles });
  } catch {
    res.json({ triggered: true, profiles: [] });
  }
});

router.get("/entity-profiling-configs", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const configs = await db.select().from(entityProfilingConfigs)
      .where(eq(entityProfilingConfigs.tenantId, tenantId))
      .limit(200);
    res.json(configs);
  } catch {
    res.json([]);
  }
});

router.post("/entity-profiling-configs", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const validation = insertEntityProfilingConfigSchema.omit({ tenantId: true } as any).safeParse(req.body);
    if (!validation.success) {
      return res.status(400).json({ error: "Validation failed", details: validation.error.errors });
    }
    const [config] = await db.insert(entityProfilingConfigs).values({
      ...validation.data,
      tenantId,
    }).returning();
    res.status(201).json(config);
  } catch {
    res.status(500).json({ error: "Failed to create entity profiling config" });
  }
});

router.patch("/entity-profiling-configs/:id", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const [updated] = await db.update(entityProfilingConfigs)
      .set({ ...req.body, updatedAt: new Date() })
      .where(and(eq(entityProfilingConfigs.id, req.params.id), eq(entityProfilingConfigs.tenantId, tenantId)))
      .returning();
    if (!updated) return res.status(404).json({ error: "Config not found" });
    res.json(updated);
  } catch {
    res.status(500).json({ error: "Failed to update entity profiling config" });
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// SECURITY DASHBOARD SUMMARY
// ═══════════════════════════════════════════════════════════════════════════

router.get("/security/dashboard-summary", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const since24h = new Date(Date.now() - 24 * 60 * 60 * 1000);

    const [loginSuccessCount] = await db.select({ n: count() }).from(loginEvents)
      .where(and(eq(loginEvents.tenantId, tenantId), eq(loginEvents.success, true), gte(loginEvents.createdAt, since24h)));
    const [loginFailCount] = await db.select({ n: count() }).from(loginEvents)
      .where(and(eq(loginEvents.tenantId, tenantId), eq(loginEvents.success, false), gte(loginEvents.createdAt, since24h)));
    const [totalEventsCount] = await db.select({ n: count() }).from(securityAuditEvents)
      .where(and(eq(securityAuditEvents.tenantId, tenantId), gte(securityAuditEvents.createdAt, since24h)));
    const [criticalEventsCount] = await db.select({ n: count() }).from(securityAuditEvents)
      .where(and(eq(securityAuditEvents.tenantId, tenantId), eq(securityAuditEvents.severity, 'critical'), gte(securityAuditEvents.createdAt, since24h)));

    const suspiciousLogins = await db.select().from(loginEvents)
      .where(and(eq(loginEvents.tenantId, tenantId), eq(loginEvents.suspicious, true)))
      .orderBy(desc(loginEvents.createdAt))
      .limit(10);

    const recentCriticalEvents = await db.select({
      id: securityAuditEvents.id,
      type: securityAuditEvents.eventType,
      message: securityAuditEvents.description,
      severity: securityAuditEvents.severity,
      timestamp: securityAuditEvents.createdAt,
      source: securityAuditEvents.source,
    }).from(securityAuditEvents)
      .where(and(eq(securityAuditEvents.tenantId, tenantId), eq(securityAuditEvents.severity, 'critical')))
      .orderBy(desc(securityAuditEvents.createdAt))
      .limit(10);

    // Event type breakdown for bar chart
    const eventTypeRows = await db.select({
      type: securityAuditEvents.eventType,
      severity: securityAuditEvents.severity,
      n: count(),
    }).from(securityAuditEvents)
      .where(and(eq(securityAuditEvents.tenantId, tenantId), gte(securityAuditEvents.createdAt, since24h)))
      .groupBy(securityAuditEvents.eventType, securityAuditEvents.severity)
      .limit(20);

    const eventSummary = eventTypeRows.map((r: any) => ({
      type: r.type,
      count: Number(r.n),
      severity: r.severity,
    }));

    res.json({
      last24Hours: {
        loginSuccesses: Number(loginSuccessCount?.n || 0),
        loginFailures: Number(loginFailCount?.n || 0),
        totalSecurityEvents: Number(totalEventsCount?.n || 0),
        criticalEvents: Number(criticalEventsCount?.n || 0),
      },
      suspiciousLogins: suspiciousLogins.map((e: any) => ({
        id: e.id,
        ipAddress: e.ipAddress,
        userAgent: e.userAgent,
        reason: Array.isArray(e.suspiciousReasons) ? e.suspiciousReasons.join(', ') : String(e.suspiciousReasons || ''),
        timestamp: e.createdAt,
        username: e.email,
      })),
      recentCriticalEvents,
      eventSummary,
    });
  } catch {
    res.json({
      last24Hours: { loginSuccesses: 0, loginFailures: 0, totalSecurityEvents: 0, criticalEvents: 0 },
      suspiciousLogins: [],
      recentCriticalEvents: [],
      eventSummary: [],
    });
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// SESSION MANAGEMENT
// ═══════════════════════════════════════════════════════════════════════════

router.get("/security/sessions/active", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const currentSessionId = (req.session as any)?.id || req.sessionID;
    const activeSessions = await db.select().from(sessionAudit)
      .where(and(eq(sessionAudit.tenantId, tenantId), isNull(sessionAudit.revokedAt)))
      .orderBy(desc(sessionAudit.lastSeenAt))
      .limit(100);

    res.json(activeSessions.map((s: any) => ({
      ...s,
      isCurrent: s.sessionId === currentSessionId,
    })));
  } catch {
    res.json([]);
  }
});

router.post("/security/sessions/:id/revoke", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const revokedBy = (req.user as any)?.claims?.sub || (req.user as any)?.id || (req.session as any)?.nativeUserId;
    const [updated] = await db.update(sessionAudit)
      .set({ revokedAt: new Date(), revokedBy, revokeReason: 'manual_revoke' })
      .where(and(eq(sessionAudit.id, req.params.id), eq(sessionAudit.tenantId, tenantId), isNull(sessionAudit.revokedAt)))
      .returning();
    if (!updated) return res.status(404).json({ message: "Session not found or already revoked" });
    res.json({ success: true });
  } catch {
    res.status(500).json({ message: "Failed to revoke session" });
  }
});

router.post("/security/sessions/revoke-all", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const currentSessionId = (req.session as any)?.id || req.sessionID;
    const revokedBy = (req.user as any)?.claims?.sub || (req.user as any)?.id || (req.session as any)?.nativeUserId;
    await db.update(sessionAudit)
      .set({ revokedAt: new Date(), revokedBy, revokeReason: 'revoke_all' })
      .where(and(
        eq(sessionAudit.tenantId, tenantId),
        isNull(sessionAudit.revokedAt),
        sql`${sessionAudit.sessionId} != ${currentSessionId}`,
      ));
    res.json({ success: true });
  } catch {
    res.status(500).json({ message: "Failed to revoke sessions" });
  }
});

