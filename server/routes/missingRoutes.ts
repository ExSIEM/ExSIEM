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
import { enforceTenantIsolation, apiLimiter } from "../security";
import { storage } from "../storage";
import {
  roles, users, securityLogs, aiInsights, offenses, alerts,
  uploadedFiles, tenants, loginEvents, apiKeys,
  offenseNotes, networkAssets, networkSegments,
} from "@shared/schema";
import { eq, and, desc, sql, count, gte } from "drizzle-orm";

const router = Router();

// ═══════════════════════════════════════════════════════════════════════════
// ROLES CRUD
// ═══════════════════════════════════════════════════════════════════════════

router.get("/roles", isAuthenticated, async (req: Request, res: Response) => {
  try {
    const tenantId = (req.user as any)?.tenantId;
    const allRoles = await storage.getRoles(tenantId);
    res.json(allRoles);
  } catch (error: any) {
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
    const tenantId = (req.user as any)?.tenantId;
    const parsed = roleCreateSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ message: "Validation failed", details: parsed.error.errors });
    }
    const role = await storage.createRole({ permissions: [], ...parsed.data, displayName: parsed.data.name, tenantId });
    res.status(201).json(role);
  } catch (error: any) {
    res.status(500).json({ message: "Failed to create role", error: error.message });
  }
});

router.get("/roles/:id", isAuthenticated, async (req: Request, res: Response) => {
  try {
    const role = await storage.getRole(req.params.id);
    if (!role) return res.status(404).json({ message: "Role not found" });
    res.json(role);
  } catch (error: any) {
    res.status(500).json({ message: "Failed to fetch role" });
  }
});

router.patch("/roles/:id", isAuthenticated, async (req: Request, res: Response) => {
  try {
    const role = await storage.updateRole(req.params.id, req.body);
    res.json(role);
  } catch (error: any) {
    res.status(500).json({ message: "Failed to update role" });
  }
});

router.delete("/roles/:id", isAuthenticated, async (req: Request, res: Response) => {
  try {
    await storage.deleteRole(req.params.id);
    res.json({ message: "Role deleted" });
  } catch (error: any) {
    res.status(500).json({ message: "Failed to delete role" });
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// BILLING & USAGE METERING
// ═══════════════════════════════════════════════════════════════════════════

router.get("/billing/info", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req.user as any)?.tenantId;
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
    res.status(500).json({ message: "Failed to fetch billing info" });
  }
});

router.get("/billing/usage", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req.user as any)?.tenantId;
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
      .where(tenantId ? and(eq(aiInsights.tenantId, tenantId), gte(aiInsights.createdAt, since30d)) : gte(aiInsights.createdAt, since30d));

    // Offenses this month
    const [offCount] = await db.select({ count: sql<number>`count(*)::int` })
      .from(offenses)
      .where(tenantId ? and(eq(offenses.tenantId, tenantId), gte(offenses.createdAt, since30d)) : gte(offenses.createdAt, since30d));

    // Users
    const [userCount] = await db.select({ count: sql<number>`count(*)::int` })
      .from(users)
      .where(tenantId ? eq(users.tenantId, tenantId) : undefined);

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
    res.status(500).json({ message: "Failed to fetch usage" });
  }
});

router.get("/billing/tenant-usage", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    // Get per-tenant usage breakdown
    const tenantUsage = await db.select({
      tenantId: securityLogs.tenantId,
      logCount: sql<number>`count(*)::int`,
    }).from(securityLogs)
      .where(gte(securityLogs.timestamp, new Date(Date.now() - 30 * 24 * 60 * 60 * 1000)))
      .groupBy(securityLogs.tenantId);

    const allTenants = await db.select().from(tenants);
    const usage = allTenants.map((t: any) => {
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
    const tenantId = (req.user as any)?.tenantId;
    const limit = parseInt(req.query.limit as string) || 50;

    // Return recent AI insights as "analyses"
    const analyses = await db.select().from(aiInsights)
      .where(tenantId ? eq(aiInsights.tenantId, tenantId) : undefined)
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
    res.status(500).json({ message: "Failed to fetch AI analyses" });
  }
});

router.post("/ai-analyses", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req.user as any)?.tenantId;
    const parsed = aiAnalysisSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ message: "Validation failed", details: parsed.error.errors });
    }
    const { query } = parsed.data;

    // Run AI analysis via the search pipeline
    const { callAIForAnalysis, performRuleBasedAnalysis } = await import("../aiService");
    const { COMPREHENSIVE_THREAT_PROMPT } = await import("../mitreAttackLibrary");

    const aiModels = await storage.getAiModels();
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

    // Save as insight
    const insights = [];
    for (const threat of result.threats || []) {
      const insight = await storage.createAiInsight({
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
      } as any);
      insights.push(insight);
    }

    res.json({
      id: insights[0]?.id || "none",
      query,
      results: insights,
      model: activeModel?.name || "rule-based",
      success: result.success,
    });
  } catch (error: any) {
    res.status(500).json({ message: "AI analysis failed", error: error.message });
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
    res.status(500).json({ message: "Failed to fetch MFA config" });
  }
});

export default router;

// ===== AI ANALYST CONTEXT ENDPOINTS =====


// AI-accessible offense notes (for AI analyst context)
router.get("/ai/offense-notes", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req.user as any)?.tenantId;
    const notes = await db.select().from(offenseNotes)
      .where(and(
        tenantId ? eq(offenseNotes.tenantId, tenantId) : sql`1=1`,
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
    const tenantId = (req.user as any)?.tenantId;
    const assets = await db.select().from(networkAssets)
      .where(tenantId ? eq(networkAssets.tenantId, tenantId) : sql`1=1`)
      .limit(500);
    
    let segments: any[] = [];
    try {
      segments = await db.select().from(networkSegments)
        .where(tenantId ? eq(networkSegments.tenantId, tenantId) : sql`1=1`)
        .limit(100);
    } catch {}

    res.json({ assets, segments });
  } catch (error: any) {
    res.json({ assets: [], segments: [] });
  }
});

// AI insights (file analysis results)
router.get("/insights", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req.user as any)?.tenantId;
    const insights = await db.select().from(aiInsights)
      .where(tenantId ? eq(aiInsights.tenantId, tenantId) : sql`1=1`)
      .orderBy(desc(aiInsights.createdAt))
      .limit(50);
    res.json(insights);
  } catch (error: any) {
    res.json([]);
  }
});

