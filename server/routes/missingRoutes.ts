/**
 * ExSIEM Missing Routes v0.1.0
 * Fills every gap between what the frontend expects and what the backend provides.
 *
 * Routes:
 *   /api/roles                  — Custom roles CRUD
 *   /api/billing/*              — Usage metering, invoices, tenant usage
 *   /api/ai-analyses            — AI analyst conversation history
 *   /api/auth/mfa-config        — MFA configuration status
 *
 * #StumpIndustriesLLC;)
 */

import { Router, Request, Response } from "express";
import { z } from "zod";
import { db } from "../db";
import { isAuthenticated } from "../auth";
import { enforceTenantIsolation, apiLimiter, aiSearchLimiter, requestTenantId } from "../security";
import { requireAdmin, requireAnalyst, roleAtLeast, invalidatePermissionCache } from "../rbac";
import { redactPlatformTelemetry } from "../platformTelemetryScope";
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
  sessionAudit, logIngestionSources, reports,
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
  // The create form has a distinct "Display Name" input; without it here zod
  // stripped it and the handler stored the machine `name` as displayName, so a
  // role created as ("incident_responder", "Incident Responder") showed
  // "incident_responder" on its card until an unrelated edit fixed it.
  displayName: z.string().max(100).optional(),
  description: z.string().max(500).optional(),
  permissions: z.any().optional(),
});

const aiAnalysisSchema = z.object({
  query: z.string().min(1).max(5000),
});

// A tenant-authored custom role must not carry the GLOBAL grant-all wildcard.
// Effective permissions resolve by role NAME (rbac.resolvePermissions →
// permissionSetGrants, which honors "*"/"*:*" as all-access, superadmin-
// equivalent and cross-tenant), so a custom role holding ["*"] would confer that
// authority the instant any path assigns it to a user. Such assignment is blocked
// today (user.role is capped to the built-in ladder and roleId is stripped), so
// this is defense-in-depth that makes the documented "becomes a real escalation
// the moment any roleId-assignment path is added" footgun structurally
// impossible. Granular grants ("cases:read") and resource-scoped wildcards
// ("cases:*") stay allowed — only the global "*"/"*:*" primitive is rejected.
function rejectGlobalWildcardPermissions(permissions: unknown): string | null {
  if (!Array.isArray(permissions)) return null;
  const bad = permissions.find((p) => p === "*" || p === "*:*");
  return bad ? `permission '${bad}' (grant-all) is not allowed on a custom role — grant specific permissions instead` : null;
}

router.post("/roles", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    // Role from the DB-backed session only — never the raw IdP claim (a
    // user-influenceable claims.role must not grant RBAC-role creation). Sibling
    // PATCH/DELETE /roles/:id already gate via requireAdmin (which reads user.role).
    const callerRole = (req.user as any)?.role;
    if (!roleAtLeast(callerRole, 'admin')) return res.status(403).json({ message: "Admin access required" });
    const tenantId = (req as any).tenantId;
    const parsed = roleCreateSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ message: "Validation failed", details: parsed.error.errors });
    }
    // Reserve the privileged built-in role names. Effective authz role is resolved as
    // COALESCE(roles.name, users.role), so a tenant-local role NAMED 'superadmin'/'admin'
    // would grant that authority to anyone it's attached to — a tenant admin must not be
    // able to mint one (defense-in-depth alongside stripping client-set roleId on user create).
    const RESERVED_ROLE_NAMES = new Set(["superadmin", "admin"]);
    if (RESERVED_ROLE_NAMES.has(parsed.data.name.trim().toLowerCase())) {
      return res.status(400).json({ message: `Role name '${parsed.data.name}' is reserved` });
    }
    const permErr = rejectGlobalWildcardPermissions(parsed.data.permissions);
    if (permErr) return res.status(400).json({ message: permErr });
    const role = await storage.createRole({ permissions: [], ...parsed.data, displayName: parsed.data.displayName ?? parsed.data.name, tenantId });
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
    // Allow access if the role belongs to the caller's tenant, or is a genuine
    // built-in system role. `role.tenantId &&` alone was too permissive: a row
    // with a NULL/empty tenant stamp fell through to every caller in every
    // tenant. Per assertTenantAccess's rule, an untenanted row is NOT public —
    // a role that lost its stamp must not become cross-tenant readable, since
    // it discloses the role name and its full permission set.
    const isBuiltIn = (role as any).isSystemRole === true;
    if (!isBuiltIn && role.tenantId !== tenantId) {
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
  // The edit form (react-hook-form + insertRoleSchema defaults) always submits
  // isSystemRole, so a `.strict()` schema 400'd EVERY role update from the UI —
  // role editing was completely broken. Accept the field for validation but NEVER
  // persist a client-supplied value (a client must not be able to flip the system
  // flag); it's stripped from the update payload below.
  isSystemRole: z.boolean().optional(),
}).strict();

router.patch("/roles/:id", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const existing = await storage.getRole(req.params.id);
    // Match the hardened GET /roles/:id boundary: a NULL/empty-tenant non-system
    // role is NOT cross-tenant accessible. The old `existing.tenantId &&` guard
    // short-circuited to "allowed" for an untenanted row (the storage layer's
    // tenant-scoped updateRole still blocked the write, so this was defense-in-
    // depth, not a hole) — but it disagreed with the GET, which 404s such a row.
    const isBuiltIn = (existing as any)?.isSystemRole === true;
    if (!existing || (!isBuiltIn && existing.tenantId !== tenantId)) {
      return res.status(404).json({ message: "Role not found" });
    }
    if (existing.isSystemRole) {
      return res.status(403).json({ message: "System roles cannot be modified" });
    }
    const parsed = roleUpdateSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ message: "Validation failed", details: parsed.error.errors });
    }
    // Mirror the POST guard: the effective authz role is COALESCE(roles.name,
    // users.role), so renaming a tenant-local role TO 'superadmin'/'admin' would
    // grant that authority to anyone it's attached to. POST blocks minting such a
    // name; PATCH must block renaming into one too (defense-in-depth — becomes a
    // real escalation the moment any roleId-assignment path is added).
    if (parsed.data.name && new Set(["superadmin", "admin"]).has(parsed.data.name.trim().toLowerCase())) {
      return res.status(400).json({ message: `Role name '${parsed.data.name}' is reserved` });
    }
    // Same grant-all wildcard guard as create: a PATCH must not slip ["*"] into a
    // custom role's permissions any more than POST can.
    const permErr = rejectGlobalWildcardPermissions(parsed.data.permissions);
    if (permErr) return res.status(400).json({ message: permErr });
    // Strip isSystemRole so a client can never set/clear the system flag via PATCH.
    const { isSystemRole: _ignoredSystemFlag, ...updateData } = parsed.data;
    const role = await storage.updateRole(req.params.id, updateData, tenantId);
    // A role's permission set just changed — drop the requirePermission cache so
    // the new grants take effect immediately instead of after the 30s TTL.
    invalidatePermissionCache();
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
    // Same hardened boundary as GET/PATCH: an untenanted non-system role is not
    // cross-tenant accessible (see the PATCH note; deleteRole is tenant-scoped so
    // this is a consistency alignment, not a fix for an exploitable path).
    const isBuiltIn = (existing as any)?.isSystemRole === true;
    if (!existing || (!isBuiltIn && existing.tenantId !== tenantId)) {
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
      planName: "ExSIEM Open Source (Self-Hosted)",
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
      message: "ExSIEM is free and open source (GPLv2) — no billing required. The only paid offering is optional managed hosting (ExSIEM Cloud); the self-hosted software is never restricted, and there is no support subscription to buy.",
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

    // Alerts this month (surfaced so the billing dashboard's "Alerts" usage tile
    // has a real backing count instead of reading a field cost_metrics never had).
    const [alertCount] = await db.select({ count: sql<number>`count(*)::int` })
      .from(alerts)
      .where(and(eq(alerts.tenantId, tenantId), gte(alerts.createdAt, since30d)));

    // Reports generated this month (backs the billing "Reports Generated" tile, which
    // read a field this endpoint never returned → the tile was permanently 0).
    const [reportCount] = await db.select({ count: sql<number>`count(*)::int` })
      .from(reports)
      .where(and(eq(reports.tenantId, tenantId), gte(reports.generatedAt, since30d)));

    // Users
    const [userCount] = await db.select({ count: sql<number>`count(*)::int` })
      .from(users)
      .where(eq(users.tenantId, tenantId));

    // Storage estimate (rough: row count × avg row size)
    // Real on-disk size for the log table; null when it cannot be read (missing
    // permission / table). Never a bytes-per-log guess dressed as a measurement.
    let realStorageMB: number | null = null;
    try {
      const sz: any = await db.execute(sql`SELECT pg_total_relation_size('security_logs')::bigint AS bytes`);
      const bytes = (sz.rows ?? sz)?.[0]?.bytes;
      if (bytes != null) realStorageMB = Math.round(Number(bytes) / (1024 * 1024));
    } catch (szErr: any) {
      missingLog.warn(`storage size unavailable: ${szErr?.message ?? String(szErr)}`);
    }

    res.json({
      period: "last_30_days",
      logsIngested: monthCount?.count || 0,
      logsToday: dayCount?.count || 0,
      aiAnalyses: aiCount?.count || 0,
      offenses: offCount?.count || 0,
      alertsGenerated: alertCount?.count || 0,
      reportsGenerated: reportCount?.count || 0,
      activeUsers: userCount?.count || 0,
      // `estimatedStorageMB` was monthLogCount * 0.002 — a hardcoded 2 KB-per-log
      // guess sitting among genuine counts, so it read as measured. Report the
      // real table size instead (null when it cannot be read), and say which it is.
      storageUsedMB: realStorageMB,
      storageMeasured: realStorageMB !== null,
      // Nothing in this deployment knows what storage or compute costs, so a
      // literal 0 was an assertion that usage is free. Null means "not known".
      cost: null,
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

// "Active Tenants" on the billing dashboard was tenantUsage.length, and that
// list is built from a tenant scan capped at 500 — so an MSSP past 500 tenants
// was billed against, and shown, a number that had stopped moving.
router.get("/billing/tenant-count", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const isSuperAdmin = (req as any).isSuperAdmin;
    const callerTenantId = (req as any).tenantId;
    if (!isSuperAdmin) return res.json({ totalTenants: 1 });
    const [row] = await db.select({ n: sql<number>`COUNT(*)::int` }).from(tenants);
    res.json({ totalTenants: Number(row?.n) || 0 });
  } catch (error: any) {
    missingLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to count tenants" });
  }
});

router.get("/billing/invoices", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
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

router.post("/ai-analyses", aiSearchLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: Request, res: Response) => {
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
    const { isOverBudget, recordUsage, estimateTokens } = await import("../aiTokenBudget");

    // Scope to caller's tenant — without the filter we'd silently use a
    // different tenant's API key for this tenant's traffic.
    const aiModels = await storage.getAiModels(tenantId);
    const activeModel = aiModels.find(m => m.isEnabled);

    let result;
    // Enforce the tenant's monthly AI-token budget (mirrors the realtime pipeline /
    // aiModelProvider paths). This route called the model directly, skipping
    // isOverBudget + recordUsage — a tenant past its cap kept incurring live API cost
    // that was never counted. Over cap → rule-based fallback; accrue an estimate after
    // a real call (callAIForAnalysis returns no usage).
    if (activeModel && !(await isOverBudget(tenantId))) {
      const aiPrompt = `${COMPREHENSIVE_THREAT_PROMPT}\n\nUser query: ${query}`;
      result = await callAIForAnalysis({
        modelType: activeModel.modelType || "openai",
        name: activeModel.name,
        endpoint: activeModel.endpoint || undefined,
        apiKey: activeModel.apiKey || undefined,
      }, aiPrompt);
      recordUsage(tenantId, estimateTokens(aiPrompt) + 256).catch(() => {});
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
    // `|| 100` guards NaN (?limit=abc) and `Math.max(...,1)` guards a negative/zero
    // bound (?limit=-1) — either reached `.limit()` raw and Postgres rejects NaN/-1
    // with a 500. Mirrors the guarded sibling above.
    const limit = Math.min(Math.max(parseInt(String(req.query.limit || "100"), 10) || 100, 1), 500);
    const events = await db.select().from(securityAuditEvents)
      .where(eq(securityAuditEvents.tenantId, tenantId))
      .orderBy(desc(securityAuditEvents.createdAt))
      .limit(limit);
    res.json(events);
  } catch (err: any) {
    // Do NOT swallow to an empty array: an empty audit trail during a DB fault
    // reads as "no security-audit activity" and hides the failure of the audit
    // log itself. Log it and fail visibly so the admin sees an error, not a lie.
    missingLog.error(`GET /audit-events failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ message: "Failed to load audit events" });
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// NOTIFICATIONS (user-facing notification list)
// ═══════════════════════════════════════════════════════════════════════════

router.get("/notifications", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  // Derive notifications from recent high-severity alerts for this user's tenant
  try {
    const tenantId = requestTenantId(req);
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
  } catch (err: any) {
    missingLog.error(`GET /notifications failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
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

    // Read tiers from the ENGINE's source of truth, not a timestamp-age histogram.
    // Hot/Warm are still resident in security_logs (read by the storage_tier column).
    // Cold/Frozen rows have been hard-DELETEd from security_logs by transitionWarmToCold
    // and now live ONLY in log_object_references — the old age-bucketed query over
    // security_logs therefore returned 0 for cold/frozen for every tiering-enabled tenant
    // regardless of the real archived volume (and sizeGB was hard-coded 0). Source those
    // tiers' row counts + byte sizes from the object references (as getStorageTierStats does).
    // NULL storage_tier counts as HOT — schema default is 'hot' and the tiering
    // engine treats NULL as hot everywhere (see getStorageTierStats). Filtering
    // on IN ('hot','warm') alone made every NULL-tier row invisible here.
    const hwRes = await db.execute(sql`
      SELECT CASE WHEN storage_tier = 'warm' THEN 'warm' ELSE 'hot' END AS tier,
             COUNT(*)::bigint AS logs
      FROM security_logs
      WHERE ${tenantWhere} AND (storage_tier IN ('hot','warm') OR storage_tier IS NULL)
      GROUP BY 1
    `);
    const cfRes = await db.execute(sql`
      SELECT storage_tier AS tier,
             COALESCE(SUM(row_count),0)::bigint     AS logs,
             COALESCE(SUM(file_size_bytes),0)::bigint AS bytes
      FROM log_object_references WHERE ${tenantWhere} AND storage_tier IN ('cold','frozen')
      GROUP BY storage_tier
    `);
    const rowsOf = (x: any): any[] => (x?.rows ?? x ?? []) as any[];
    const byTier: Record<string, { logs: number; bytes: number }> = {};
    for (const row of rowsOf(hwRes)) byTier[String(row.tier)] = { logs: Number(row.logs ?? 0), bytes: 0 };
    for (const row of rowsOf(cfRes)) byTier[String(row.tier)] = { logs: Number(row.logs ?? 0), bytes: Number(row.bytes ?? 0) };

    // Hot/Warm bytes were hard-coded 0 — the resident rows DO occupy disk, in
    // security_logs. Prorate the table's on-disk size by each tier's share of
    // rows (planner's reltuples estimate, floored by the counted rows, so a
    // never-ANALYZEd table can't divide by -1/0). Exact for single-tenant.
    try {
      const szRes = await db.execute(sql`
        SELECT pg_total_relation_size('security_logs')::bigint AS table_bytes,
               GREATEST((SELECT reltuples FROM pg_class WHERE oid = 'security_logs'::regclass), 0)::bigint AS est_total_rows
      `);
      const sz = rowsOf(szRes)[0];
      const tableBytes = Number(sz?.table_bytes ?? 0);
      const hotLogs = byTier.hot?.logs ?? 0;
      const warmLogs = byTier.warm?.logs ?? 0;
      const totalRows = Math.max(Number(sz?.est_total_rows ?? 0), hotLogs + warmLogs, 1);
      if (byTier.hot) byTier.hot.bytes = Math.round((tableBytes * hotLogs) / totalRows);
      if (byTier.warm) byTier.warm.bytes = Math.round((tableBytes * warmLogs) / totalRows);
    } catch (szErr: any) {
      missingLog.warn(`storage/tiers resident-size probe failed: ${szErr?.message ?? String(szErr)}`);
    }

    // Retention days come from the tenant's ACTUAL tiering policy (same
    // resolution the tiering engine uses), not the hard-coded 1/7/180/365 that
    // contradicted retention_policies on any configured tenant. frozen=0 means
    // "keep forever" — reported as null rather than an invented 365.
    let retention = { hotDays: 1, warmDays: 7, coldDays: 180, frozenDays: 0 };
    if (tenantId) {
      try {
        const { getTierConfig } = await import("../storageTieringEngine");
        const cfg = await getTierConfig(tenantId);
        retention = {
          hotDays: Math.max(1, Math.ceil(cfg.hotRetentionHours / 24)),
          warmDays: cfg.warmRetentionDays,
          coldDays: cfg.coldRetentionDays,
          frozenDays: cfg.frozenRetentionDays,
        };
      } catch (cfgErr: any) {
        missingLog.warn(`storage/tiers policy lookup failed: ${cfgErr?.message ?? String(cfgErr)}`);
      }
    }

    const gb = (b: number) => Math.round((b / (1024 ** 3)) * 100) / 100;
    res.json({
      hot:    { label: "Hot (resident)",    logs: byTier.hot?.logs ?? 0,    sizeGB: gb(byTier.hot?.bytes ?? 0),    sizeEstimated: true,  retentionDays: retention.hotDays },
      warm:   { label: "Warm (resident)",   logs: byTier.warm?.logs ?? 0,   sizeGB: gb(byTier.warm?.bytes ?? 0),   sizeEstimated: true,  retentionDays: retention.warmDays },
      cold:   { label: "Cold (archived)",   logs: byTier.cold?.logs ?? 0,   sizeGB: gb(byTier.cold?.bytes ?? 0),   sizeEstimated: false, retentionDays: retention.coldDays },
      frozen: { label: "Frozen (archived)", logs: byTier.frozen?.logs ?? 0, sizeGB: gb(byTier.frozen?.bytes ?? 0), sizeEstimated: false, retentionDays: retention.frozenDays || null },
    });
  } catch (err: any) {
    missingLog.error(`GET /storage/tiers failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
    // `{}` per tier renders as zero logs everywhere — "your archive is empty",
    // stated with the same confidence as a real reading. Nulls plus a non-200 say
    // the tiers could not be read, which is the true and far less alarming claim.
    res.status(503).json({
      error: "Storage tier breakdown unavailable", detail: err?.message ?? String(err),
      hot:    { label: "Hot (resident)",    logs: null, sizeGB: null, retentionDays: 1   },
      warm:   { label: "Warm (resident)",   logs: null, sizeGB: null, retentionDays: 7   },
      cold:   { label: "Cold (archived)",   logs: null, sizeGB: null, retentionDays: 180 },
      frozen: { label: "Frozen (archived)", logs: null, sizeGB: null, retentionDays: 365 },
    });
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
      // A superadmin in the "all tenants" view has tenantId null and may see the
      // platform-wide breakdown; everyone else is scoped.
      .where(tenantId ? eq(securityLogs.tenantId, tenantId) : ((req as any).isSuperAdmin ? sql`1=1` : sql`1=0`));

    const totalInDb = countRow?.c ?? 0;

    // `used` was row_count * 512 — a hardcoded bytes-per-log guess — and `total`
    // was max(used * 10, 10 GB), an invented capacity whose only property was
    // that it always rendered usage as exactly 10%. Postgres knows the real
    // on-disk size, so ask it.
    let usedBytes: number | null = null;
    try {
      const [sz] = await db.execute(sql`
        SELECT pg_total_relation_size('security_logs')::bigint AS bytes
      `).then((r: any) => r.rows ?? r);
      usedBytes = sz?.bytes != null ? Number(sz.bytes) : null;
    } catch (sizeErr: any) {
      // permission denied / table absent — report unknown rather than guess.
      missingLog.warn(`storage size unavailable: ${sizeErr?.message ?? String(sizeErr)}`);
      usedBytes = null;
    }

    // logsStored is this tenant's row count and stays for everyone. The writer
    // counters, and `used` (pg_total_relation_size covers the whole table, every
    // tenant's rows), are platform scope (DEF-81-001).
    res.json(redactPlatformTelemetry(req, {
      logsStored: totalInDb,
      totalWritten: stats.totalWritten,
      totalDropped: stats.totalDropped,
      // Real bytes for the log table (includes indexes and TOAST), or null when
      // the size could not be read. Never an estimate presented as a measurement.
      used: usedBytes,
      // Filesystem capacity is NOT knowable from here: the database commonly
      // lives on a different host from the API, and no portable SQL exposes the
      // volume size. Reporting null (with the flag) lets the UI show "capacity
      // unknown" instead of a progress bar against a number nobody measured.
      total: null,
      capacityKnown: false,
      eps: stats.eventsPerSecond,
      peakEps: stats.peakEps,
    }, ["totalWritten", "totalDropped", "used", "eps", "peakEps"]));
  } catch (err: any) {
    missingLog.error(`GET /storage/stats failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
    // 503 with NULLS, not 200 with zeros. The success path above is careful not
    // to fabricate — it reports `total: null, capacityKnown: false` rather than
    // guess a filesystem size, with the comment "Never an estimate presented as a
    // measurement". The catch then threw all of that away and returned confident
    // zeros at HTTP 200, which is not a degraded answer but a WRONG one: it says
    // "you have no logs stored" when the truth is "the query failed".
    res.status(503).json({
      error: "Storage statistics unavailable", detail: err?.message ?? String(err),
      logsStored: null, totalWritten: null, totalDropped: null,
      used: null, total: null, capacityKnown: false,
      eps: null, peakEps: null,
    });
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
  } catch (err: any) {
    missingLog.error(`GET /sla-configs failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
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
  } catch (err: any) {
    // Do NOT swallow to {openOffenses:0, totalOffenses:0}: a DB fault would then
    // render the SOC command center as "0 open / 0 critical offenses" — a false
    // all-clear an analyst reads as "nothing to do." Log it and fail visibly.
    missingLog.error(`GET /soc/overview failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ message: "Failed to load SOC overview" });
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// METRICS (EPS and per-source breakdown)
// ═══════════════════════════════════════════════════════════════════════════

// Platform-GLOBAL EPS (all-tenant) — admin-gated (cross-tenant volume inference),
// matching the other global-ingest-telemetry routes.
router.get("/metrics/eps", isAuthenticated, requireAdmin, async (_req: Request, res: Response) => {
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
  } catch (err: any) {
    missingLog.error(`GET /metrics/eps failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
    // The most dangerous zero in the product. `eps: 0` does not read as "unknown"
    // — it reads as INGEST HAS STOPPED, which is exactly what an attacker who has
    // just disabled logging produces. Returning it because a query failed either
    // starts a false incident or, far worse, teaches an operator that a zero here
    // is usually a glitch — training away the one reading that must never be
    // ignored. Null says "not measured"; only a real 0 says "nothing arrived".
    res.status(503).json({
      error: "Ingest metrics unavailable", detail: err?.message ?? String(err),
      current: null, eps: null, peak: null,
      totalEnqueued: null, totalWritten: null, totalDropped: null, pipeline: null,
    });
  }
});

// enforceTenantIsolation is what sets req.tenantId; without it the tenant
// predicate below silently became `1=1` and every authenticated user — viewer
// included — read per-source log counts for EVERY tenant.
router.get("/metrics/sources", isAuthenticated, enforceTenantIsolation, async (_req: Request, res: Response) => {
  try {
    // Was advertised as a PER-SOURCE breakdown but synthesised a single row
    // labelled source:"all" from process-wide aggregates — a consumer charting
    // "top sources" got one bar named "all" carrying every source's traffic.
    // security_logs knows the real per-source counts, so ask it, and keep the
    // writer's live EPS as a separate process-wide figure rather than
    // attributing it to a source.
    const stats = batchLogWriter.getStats();
    const tenantId = (_req as any).tenantId as string | null;
    const rows = await db
      .select({ source: securityLogs.source, totalLogs: sql<number>`count(*)::int` })
      .from(securityLogs)
      // A superadmin in the "all tenants" view has tenantId null and may see the
      // platform-wide breakdown; everyone else is scoped.
      .where(tenantId ? eq(securityLogs.tenantId, tenantId) : ((_req as any).isSuperAdmin ? sql`1=1` : sql`1=0`))
      .groupBy(securityLogs.source)
      .orderBy(sql`count(*) DESC`)
      .limit(50);

    // `sources` is tenant-scoped and stays for every authenticated caller.
    // `processWide` is the node's writer, with no tenant partition, so it is
    // dropped for non-admins rather than zeroed (DEF-81-001).
    res.json(redactPlatformTelemetry(_req, {
      sources: rows.map((r: any) => ({ source: r.source ?? "unknown", totalLogs: Number(r.totalLogs) })),
      // Process-wide, not per-source: the batch writer does not attribute EPS or
      // drops to a source, so they are reported at the level they are measured.
      processWide: {
        eps: stats.eventsPerSecond,
        totalWritten: stats.totalWritten,
        dropped: stats.totalDropped,
      },
    }, ["processWide"]));
  } catch (err: any) {
    missingLog.error(`GET /metrics/sources failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.json([]);
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// SOURCE HEALTH
// ═══════════════════════════════════════════════════════════════════════════

router.get("/source-health", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    // Summarize health from the log_ingestion_sources table. Superadmin (null
    // tenant) sees all sources; otherwise scope to the tenant.
    const tenantId = (req as any).tenantId;
    const sources: any[] = await db.select().from(logIngestionSources)
      .where(tenantId ? eq(logIngestionSources.tenantId, tenantId) : sql`TRUE`);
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
  } catch (err: any) {
    missingLog.error(`GET /source-health failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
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


router.get("/compliance/assessments", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    // Derive assessment coverage from actual offense data (best-effort). Only
    // count within the caller's tenant — when tenantId is null (a superadmin with
    // no tenant selected) the old query dropped the predicate and counted open
    // offenses across EVERY tenant, feeding a cross-tenant aggregate into the
    // score. Skip the count in that case (baseline 0) rather than leak.
    const openCount = tenantId
      ? await db.select({ n: count() }).from(offenses)
          .where(and(eq(offenses.tenantId, tenantId), sql`${offenses.status} IN ('open','investigating')`))
      : [{ n: 0 }];
    const open = Number(openCount[0]?.n || 0);

    // These four rows used to be invented. Scores came from magic formulas over
    // the open-offense count (100 - open*4, floored at 60/65/70), ISO 27001 was a
    // hardcoded 92 derived from nothing at all, and `lastAssessed` was stamped
    // with the CURRENT time on every request — asserting a fresh assessment that
    // had never run. A compliance score is a number that gets screenshotted for
    // an auditor, so inventing one is not a cosmetic problem.
    //
    // server/complianceCoverage.ts already computes a real control→rule coverage
    // matrix from the tenant's ENABLED correlation rules and their ATT&CK
    // mappings, and carries its own caveat about what that does and does not
    // prove. Use it, and report control coverage for exactly what it is.
    const { computeCoverageMatrix } = await import("../complianceCoverage");
    const FRAMEWORKS = [
      { id: "pci-dss",  key: "PCI_DSS",   label: "PCI DSS 4.0" },
      { id: "hipaa",    key: "HIPAA",     label: "HIPAA" },
      { id: "nist-csf", key: "NIST_CSF",  label: "NIST CSF" },
      { id: "iso27001", key: "ISO27001",  label: "ISO/IEC 27001:2022" },
    ];

    const rows = await Promise.all(FRAMEWORKS.map(async (f) => {
      try {
        const m = await computeCoverageMatrix(f.key, tenantId);
        return {
          id: f.id,
          framework: f.label,
          // "compliant" is a legal/audit conclusion this product cannot reach.
          // Report detection-control COVERAGE, which is what was measured.
          status: m.summary.overallPercent >= 80 ? "covered"
                : m.summary.overallPercent >= 50 ? "partial" : "gap",
          score: m.summary.overallPercent,
          controlsTotal: m.summary.controls,
          controlsCovered: m.summary.covered,
          controlsPartial: m.summary.partial,
          controlsGap: m.summary.gap,
          enabledRuleCount: m.enabledRuleCount,
          lastAssessed: m.generatedAt,
          caveat: m.caveat,
        };
      } catch (covErr: any) {
        // No mapping for this framework: say so rather than guess a score.
        missingLog.warn(`coverage unavailable for ${f.key}: ${covErr?.message ?? String(covErr)}`);
        return {
          id: f.id, framework: f.label, status: "unknown", score: null,
          lastAssessed: null,
          caveat: "No control-to-rule mapping is shipped for this framework, so coverage cannot be computed.",
        };
      }
    }));
    // `open` is still reported so the caller can show current offense pressure
    // alongside coverage, without it being folded into a fabricated score.
    res.json(rows.map((r) => ({ ...r, openOffenses: open })));
  } catch (err: any) {
    missingLog.error(`GET /compliance-frameworks failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.json([]);
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// ENTITY PROFILING AGGREGATE (GET version)
// ═══════════════════════════════════════════════════════════════════════════

router.get("/entity-profiling/aggregate", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    res.json({ data: [], results: [], entities: [], total: 0 });
  } catch (err: any) {
    missingLog.error(`GET /entity-profiling/aggregate failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.json({ data: [] });
  }
});

// ═══════════════════════════════════════════════════════════════════════════
// SYSTEM PERFORMANCE
// ═══════════════════════════════════════════════════════════════════════════

router.get("/system/performance", isAuthenticated, requireAdmin, async (_req: Request, res: Response) => {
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
  } catch (err: any) {
    missingLog.error(`GET /system/performance failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
    // `uptime` is real (it comes from this process and cannot fail), so it stays.
    // Everything else was measured by the code that just threw; empty objects
    // render as 0% CPU and 0 bytes of memory, which is a health claim nobody made.
    res.status(503).json({
      error: "System performance unavailable", detail: err?.message ?? String(err),
      uptime: process.uptime(), cpu: null, memory: null, ingestion: null, pipeline: null,
    });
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
  } catch (err: any) {
    missingLog.error(`GET /agents/recent-logs failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.json([]);
  }
});


