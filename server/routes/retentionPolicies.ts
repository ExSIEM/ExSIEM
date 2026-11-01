/**
 * Retention policies — the platform's data-lifecycle settings. *
 * Lifted verbatim out of server/routes.ts as part of splitting that file, and
 * registered at exactly the position the block occupied so Express matching
 * order is unchanged. tests/route-inventory-stable.test.ts proves it: a
 * behaviour-preserving extraction produces NO diff in the recorded table.
 *
 * Order matters inside this module and already did: /default, /effective and
 * /tenant/:tenantId register BEFORE /:id, or :id would swallow all three.
 */
import type { Express } from "express";
import { isAuthenticated } from "../auth";
import { requireAdmin } from "../rbac";
import { SecurityEvents, apiLimiter, auditLog, enforceTenantIsolation } from "../security";
import { storage } from "../storage";
import { insertRetentionPolicySchema, partialForPatch } from "@shared/schema";
import { createChildLogger } from "../logger";

const routeLog = createChildLogger("routes:retention-policies");

export function registerRetentionPolicyRoutes(app: Express): void {
// Retention Policy Routes - Global platform settings for data lifecycle management
app.get("/api/retention-policies", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const policies = await storage.getRetentionPolicies(tenantId);
    res.json(policies);
  } catch (error: any) {
    routeLog.error(`Error fetching retention policies: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch retention policies" });
  }
});

app.get("/api/retention-policies/default", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  // Role from the DB-backed session only — never the raw IdP claim (see above).
  const callerRole = (req as any).user?.role;
  if (!["admin", "superadmin"].includes(callerRole)) {
    return res.status(403).json({ message: "Admin access required" });
  }
  try {
    const policy = await storage.getDefaultRetentionPolicy();
    // "No default policy yet" is a normal pre-config state, not a fetch
    // failure — return null so the UI doesn't surface a console error.
    res.json(policy ?? null);
  } catch (error: any) {
    routeLog.error(`Error fetching default retention policy: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch default retention policy" });
  }
});

// Every visible tenant's effective retention policy in ONE request.
//
// The /tenants page draws a retention line on each tenant card. It used to
// ask /api/retention-policies/tenant/:id once per card: measured at 79 of the
// page's 87 requests on a 79-tenant deployment, ~160 database queries, and
// 79 React Query subscriptions each committing its own render — 572ms of
// main-thread blocking with a 318ms freeze, on a backend answering each
// individual call in under 50ms. The server was never slow; the page just
// asked it 79 times.
//
// MUST stay registered before "/api/retention-policies/:id" below, or Express
// matches this path as an id lookup for a policy named "effective".
app.get("/api/retention-policies/effective", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const currentTenantId = (req as any).tenantId;
    const isSuper = (req as any).isSuperAdmin === true;
    // Same visibility rule as the single-tenant route: superadmins manage
    // every tenant from /tenants, everyone else is locked to their own. A
    // non-superadmin asking about other tenants gets their own scope back
    // rather than a 403, because the batch is a page-level read, not an
    // attempt to address one specific foreign tenant.
    const tenantIds = isSuper
      ? (await storage.getTenants()).map((t: any) => t.id)
      : (currentTenantId ? [currentTenantId] : []);

    const policies = await storage.getEffectiveRetentionPolicies(tenantIds);
    const out: Record<string, any> = {};
    for (const id of tenantIds) out[id] = policies.get(id) ?? null;
    res.json(out);
  } catch (error: any) {
    routeLog.error(`Error fetching effective retention policies: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch effective retention policies" });
  }
});

app.get("/api/retention-policies/tenant/:tenantId", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const currentTenantId = (req as any).tenantId;
    const isSuper = (req as any).isSuperAdmin === true;
    // Superadmins manage every tenant from the /tenants page, so they may read
    // any tenant's retention policy; everyone else is locked to their own.
    if (!isSuper && req.params.tenantId !== currentTenantId) {
      return res.status(403).json({ message: "Access denied: cannot view retention policies for other tenants" });
    }
    const policy = await storage.getRetentionPolicyForTenant(req.params.tenantId);
    res.json(policy || null);
  } catch (error: any) {
    routeLog.error(`Error fetching tenant retention policy: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch tenant retention policy" });
  }
});

app.get("/api/retention-policies/:id", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const policy = await storage.getRetentionPolicy(req.params.id);
    if (!policy) {
      return res.status(404).json({ message: "Retention policy not found" });
    }
    // Only allow access to own tenant policies or platform-wide policies
    if (policy.tenantId && policy.tenantId !== tenantId) {
      return res.status(403).json({ message: "Access denied" });
    }
    res.json(policy);
  } catch (error: any) {
    routeLog.error(`Error fetching retention policy: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch retention policy" });
  }
});

// Every retention window the schema exposes. A non-positive value is
// nonsensical and, worse, silent: the retention engine's posDays() clamp
// (server/retentionEngine.ts) substitutes the column DEFAULT for any value < 1,
// so a stored `logRetentionDays: -10` runs as 90 days — the configured policy
// and the effective policy diverge with no error. Reject at write time on both
// create and update, alongside the existing tier-ordering check.
const RETENTION_DAY_FIELDS = [
  "logRetentionDays", "warmRetentionDays", "coldRetentionDays", "frozenRetentionDays",
  "hotRetentionDays", "archiveRetentionDays", "alertRetentionDays", "aiInsightRetentionDays",
  "offenseRetentionDays", "iocRetentionDays", "reportRetentionDays",
] as const;
const firstBadRetentionDay = (vd: any): string | null => {
  for (const k of RETENTION_DAY_FIELDS) {
    const v = vd[k];
    if (v != null && (!Number.isInteger(v) || v < 1)) return k;
  }
  return null;
};

app.post("/api/retention-policies", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const userId = req.user?.claims?.sub;
    
    // Pre-process common UI/CLI aliases before the strict schema rejects them.
    // The schema is tier-aware (hot/warm/cold/frozen) but most callers just
    // think in days. Translate a single `retentionDays` to logRetentionDays.
    // `tenantId` is also pulled out here (the .strict() schema would 400 on it):
    // it names the TARGET tenant a superadmin is assigning to (e.g. from the
    // /tenants page's per-tenant "Quick Assign"). It is honored ONLY for a
    // superadmin; for a per-tenant admin it is ignored and their own context
    // tenant is used, so it can't be abused for cross-tenant policy injection.
    const { retentionDays, tenantId: bodyTenantId, ...rest } = req.body ?? {};
    const normalisedBody = retentionDays !== undefined
      ? { ...rest, logRetentionDays: rest.logRetentionDays ?? Number(retentionDays) }
      : rest;
    // Create a strict schema that excludes tenantId and createdBy - server assigns these
    const createSchema = insertRetentionPolicySchema.omit({ tenantId: true, createdBy: true }).strict();
    const validation = createSchema.safeParse(normalisedBody);
    if (!validation.success) {
      return res.status(400).json({ message: "Invalid request body", errors: validation.error.issues });
    }
    // Reject a policy where logRetentionDays < the tiering boundaries: warm→cold
    // archives at warmRetentionDays, so a shorter logRetentionDays would (absent the
    // engine-side clamp) delete rows before they're archived, or leave archived rows
    // outliving the window. The runtime clamp makes this non-destructive regardless,
    // but rejecting the config avoids a surprising, hard-to-reason-about policy.
    {
      const vd: any = validation.data;
      const badDay = firstBadRetentionDay(vd);
      if (badDay)
        return res.status(400).json({ message: `${badDay} must be a positive integer (>= 1 day).` });
      if (vd.logRetentionDays != null && vd.warmRetentionDays != null && vd.logRetentionDays < vd.warmRetentionDays)
        return res.status(400).json({ message: "logRetentionDays must be >= warmRetentionDays (logs are archived to cold at warmRetentionDays)." });
      if (vd.logRetentionDays != null && vd.coldRetentionDays != null && vd.logRetentionDays < vd.coldRetentionDays)
        return res.status(400).json({ message: "logRetentionDays must be >= coldRetentionDays." });
    }

    // isDefault creates a platform-wide (tenantId=null) policy that governs
    // EVERY tenant lacking its own. Only a superadmin may set it — otherwise a
    // per-tenant admin (requireAdmin allows tenant admins) could inject a
    // global default (e.g. logRetentionDays:1) and prematurely delete other
    // tenants' data. Non-superadmins get a tenant-scoped policy regardless.
    const wantsDefault = validation.data.isDefault === true;
    if (wantsDefault && !(req as any).isSuperAdmin) {
      return res.status(403).json({ message: "Only a superadmin may create a platform-wide default retention policy" });
    }

    // Resolve the target tenant. Default → null (superadmin-gated above). Otherwise
    // a superadmin may target an explicit tenant (the /tenants per-tenant assign);
    // everyone else is pinned to their own context tenant regardless of any body
    // tenantId, so a per-tenant admin can neither target nor overwrite another
    // tenant's policy.
    const targetTenantId = wantsDefault
      ? null
      : (bodyTenantId && (req as any).isSuperAdmin ? String(bodyTenantId) : tenantId);

    const policy = await storage.createRetentionPolicy({
      ...validation.data,
      tenantId: targetTenantId,
      createdBy: userId
    });
    
    await auditLog({
      event: SecurityEvents.RETENTION_POLICY_CREATED,
      success: true,
      details: `Created retention policy: ${policy.name}`,
      userId,
      policyId: policy.id
    }, req);

    res.json(policy);
  } catch (error: any) {
    routeLog.error(`Error creating retention policy: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to create retention policy" });
  }
});

app.patch("/api/retention-policies/:id", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const userId = req.user?.claims?.sub;
    
    // Strict update schema excluding protected fields that server manages
    const updateSchema = partialForPatch(insertRetentionPolicySchema.omit({ tenantId: true, createdBy: true })).strict();
    const validation = updateSchema.safeParse(req.body);
    if (!validation.success) {
      return res.status(400).json({ message: "Invalid request body", errors: validation.error.issues });
    }
    // Ordering check when both fields are present in the update (the engine-side
    // clamp is the authoritative non-destructive safety net; this is UX). A partial
    // update touching only one side is left to the clamp.
    {
      const vd: any = validation.data;
      const badDay = firstBadRetentionDay(vd);
      if (badDay)
        return res.status(400).json({ message: `${badDay} must be a positive integer (>= 1 day).` });
      if (vd.logRetentionDays != null && vd.warmRetentionDays != null && vd.logRetentionDays < vd.warmRetentionDays)
        return res.status(400).json({ message: "logRetentionDays must be >= warmRetentionDays (logs are archived to cold at warmRetentionDays)." });
      if (vd.logRetentionDays != null && vd.coldRetentionDays != null && vd.logRetentionDays < vd.coldRetentionDays)
        return res.status(400).json({ message: "logRetentionDays must be >= coldRetentionDays." });
    }

    // Same guard as create: only a superadmin may flip a policy to the
    // platform-wide default (the tiering/retention engines fall back to any
    // isDefault=true row across ALL tenants).
    if (validation.data.isDefault === true && !(req as any).isSuperAdmin) {
      return res.status(403).json({ message: "Only a superadmin may mark a retention policy as the platform default" });
    }

    // Atomic update with tenant check - prevents TOCTOU race conditions
    const updated = await storage.updateRetentionPolicyWithTenantCheck(req.params.id, tenantId, validation.data, !!(req as any).isSuperAdmin);
    if (!updated) {
      return res.status(404).json({ message: "Retention policy not found or access denied" });
    }
    
    await auditLog({
      event: SecurityEvents.RETENTION_POLICY_UPDATED,
      success: true,
      details: `Updated retention policy: ${updated.name}`,
      userId,
      policyId: updated.id
    }, req);

    res.json(updated);
  } catch (error: any) {
    routeLog.error(`Error updating retention policy: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to update retention policy" });
  }
});

app.delete("/api/retention-policies/:id", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const userId = req.user?.claims?.sub;
    
    // Atomic delete with tenant check - prevents TOCTOU race conditions
    const deleted = await storage.deleteRetentionPolicyWithTenantCheck(req.params.id, tenantId, !!(req as any).isSuperAdmin);
    if (!deleted) {
      return res.status(404).json({ message: "Retention policy not found, access denied, or cannot delete default policy" });
    }
    
    await auditLog({
      event: SecurityEvents.RETENTION_POLICY_DELETED,
      success: true,
      details: `Deleted retention policy: ${deleted.name}`,
      userId,
      policyId: deleted.id
    }, req);

    res.json({ success: true });
  } catch (error: any) {
    routeLog.error(`Error deleting retention policy: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to delete retention policy" });
  }
});
}
