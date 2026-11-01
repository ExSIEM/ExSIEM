/**
 * UEBA — user and entity behaviour analytics: profiles, anomalies, peer groups. *
 * Lifted verbatim out of server/routes.ts as part of splitting that file, and
 * registered at exactly the position the block occupied so Express matching
 * order is unchanged. tests/route-inventory-stable.test.ts proves it: a
 * behaviour-preserving extraction produces NO diff in the recorded table.
 */
import type { Express } from "express";
import { isAuthenticated } from "../auth";
import { recordAnomalyFeedback, suggestDetectorTuning, triageAnomaly, type AnomalyInput } from "../bladeAI";
import { CacheService } from "../cacheService";
import { db } from "../db";
import { requireAnalyst, requireContentDev } from "../rbac";
import { apiLimiter, assertTenantAccess, enforceTenantIsolation } from "../security";
import { storage } from "../storage";
import { insertUebaAnomalySchema, insertUebaRiskRuleSchema, insertUebaUserProfileSchema, partialForPatch, securityLogs, uebaAnomalies, uebaRiskRules, uebaUserProfiles } from "@shared/schema";
import { and, desc, eq, sql } from "drizzle-orm";
import { createChildLogger } from "../logger";

const routeLog = createChildLogger("routes:ueba");

export function registerUebaRoutes(app: Express): void {
// counts + total open anomalies. Pulled from the existing UEBA tables;
// tenant-scoped via storage methods.
app.get("/api/ueba/stats", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    // "open" is not a valid UEBA anomaly status (valid: new/investigating/
    // confirmed/false_positive/resolved), so this counter always returned 0 and
    // the dashboard showed no behavioral anomalies. Count the unreviewed set.
    const anomalies = await storage.getUebaAnomalies(undefined, tenantId, ["new", "investigating"]);
    // Aggregate profiles in the DB, not over getUebaUserProfiles() which caps at 500
    // ordered by riskScore DESC — on a tenant with >500 users totalProfiles maxed at
    // 500 AND byRiskLevel was skewed toward critical/high (the loaded page is the
    // highest-risk profiles). COUNT + GROUP BY risk_level is exact. Fall back on error.
    const byRisk = { critical: 0, high: 0, medium: 0, low: 0, none: 0 };
    let totalProfiles = 0;
    try {
      const rows: any = await db.execute(sql`
        SELECT COALESCE(risk_level,'none') AS risk_level, COUNT(*)::int AS n
        FROM ueba_user_profiles
        WHERE tenant_id = ${tenantId}
        GROUP BY COALESCE(risk_level,'none')
      `);
      for (const r of ((rows as any).rows ?? [])) {
        const n = Number(r.n) || 0;
        totalProfiles += n;
        const rl = r.risk_level as keyof typeof byRisk;
        if (rl in byRisk) byRisk[rl] += n;
      }
    } catch {
      const profiles = await storage.getUebaUserProfiles(tenantId, undefined);
      totalProfiles = profiles.length;
      for (const p of profiles as any[]) {
        const r = (p.riskLevel ?? "none") as keyof typeof byRisk;
        if (r in byRisk) byRisk[r]++;
      }
    }
    // The UEBA page's own four cards need two more counts than the dashboard
    // tile did, and it was computing all four in the browser over the capped
    // profile/anomaly lists — the very skew the comment above documents. Count
    // them here so the page has something true to render.
    let watchedProfiles = 0;
    let newAnomalies = 0;
    try {
      const w: any = await db.execute(sql`
        SELECT COUNT(*) FILTER (WHERE is_watched)::int AS n
        FROM ueba_user_profiles WHERE tenant_id = ${tenantId}`);
      watchedProfiles = Number(((w as any).rows ?? w)[0]?.n) || 0;
      const a: any = await db.execute(sql`
        SELECT COUNT(*)::int AS n
        FROM ueba_anomalies WHERE tenant_id = ${tenantId} AND status = 'new'`);
      newAnomalies = Number(((a as any).rows ?? a)[0]?.n) || 0;
    } catch {
      // Fall back to the capped lists rather than failing the tile outright.
      // Marked below so a caller can tell an exact count from a floor.
      watchedProfiles = -1;
      newAnomalies = -1;
    }

    res.json({
      totalProfiles,
      openAnomalies: anomalies.length,
      byRiskLevel: byRisk,
      // -1 means "could not count exactly"; the UI shows a dash rather than a lie.
      watchedProfiles,
      newAnomalies,
      highRiskProfiles: byRisk.critical + byRisk.high,
    });
  } catch (error: any) {
    routeLog.error(`Error fetching UEBA stats: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch UEBA stats" });
  }
});

// Accept both /api/ueba/user-profiles (canonical) and /api/ueba/profiles
// (README/legacy) on the same handler.
app.get(["/api/ueba/user-profiles", "/api/ueba/profiles"], apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const riskLevel = req.query.riskLevel as string | undefined;
    // ?search runs over username/email/department in SQL and X-Total-Count is
    // the filtered population — the page used to search its first 500 rows.
    const search = typeof req.query.search === "string" ? req.query.search.trim() : "";
    const limit = Math.min(Math.max(parseInt(req.query.limit as string || "500", 10) || 500, 1), 2000);
    const offset = Math.max(parseInt(req.query.offset as string || "0", 10) || 0, 0);
    const [profiles, total] = await Promise.all([
      storage.getUebaUserProfiles(tenantId, riskLevel, limit, offset, search),
      storage.countUebaUserProfiles(tenantId, riskLevel, search),
    ]);
    res.setHeader("X-Total-Count", String(total));
    res.json(profiles);
  } catch (error: any) {
    routeLog.error(`Error fetching UEBA user profiles: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch user profiles" });
  }
});

// Aggregate UEBA stats for dashboard widgets — profile counts by risk level
// plus open-anomaly totals, scoped to the caller's tenant.

app.get("/api/ueba/user-profiles/:id", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const profile = await storage.getUebaUserProfile(req.params.id);
    if (!profile) return res.status(404).json({ message: "User profile not found" });
    if (!assertTenantAccess(req, res, (profile as any).tenantId, "User profile")) return;
    const anomalies = await storage.getUebaAnomalies(req.params.id);
    res.json({ ...profile, anomalies });
  } catch (error: any) {
    routeLog.error(`Error fetching UEBA user profile: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch user profile" });
  }
});

app.post("/api/ueba/user-profiles", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const _profileDataParsed = insertUebaUserProfileSchema.safeParse({ ...req.body, tenantId });
    if (!_profileDataParsed.success) return res.status(400).json({ message: "Validation failed", details: _profileDataParsed.error.issues });
    const profileData = _profileDataParsed.data;
    const profile = await storage.createUebaUserProfile(profileData);
    res.status(201).json(profile);
  } catch (error: any) {
    routeLog.error(`Error creating UEBA user profile: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(400).json({ message: "Failed to create user profile" });
  }
});

app.patch("/api/ueba/user-profiles/:id", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const existing = await storage.getUebaUserProfile(req.params.id);
    if (!existing) return res.status(404).json({ message: "User profile not found" });
    if (!assertTenantAccess(req, res, (existing as any).tenantId, "Resource")) return;
    const updateData = partialForPatch(insertUebaUserProfileSchema).omit({ tenantId: true }).parse(req.body);
    const profile = await storage.updateUebaUserProfile(req.params.id, updateData);
    res.json(profile);
  } catch (error: any) {
    routeLog.error(`Error updating UEBA user profile: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to update user profile" });
  }
});

app.get("/api/ueba/anomalies", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const status = req.query.status as string | undefined;
    const userProfileId = req.query.userProfileId as string | undefined;
    // The dashboard polls this every 30s and renders a handful of cards —
    // default to 200 rows instead of the storage-layer 500 cap; an explicit
    // ?limit is honored up to that cap.
    let limit = parseInt(req.query.limit as string, 10);
    if (isNaN(limit) || limit < 1) limit = 200;
    if (limit > 500) limit = 500;
    // Short per-tenant cache keyed on every query param that shapes the
    // result, so concurrent pollers share one DB read.
    const cache = CacheService.getInstance();
    const cacheKey = `ueba-anomalies:${tenantId}:${userProfileId ?? ""}:${status ?? ""}:${limit}`;
    const cached = cache.get<any>('query', cacheKey);
    if (cached) {
      res.set("Cache-Control", "no-store, private"); // mutation-backed read (B56-CONFIG-001/B56-AGENT-001): the client invalidates this key after a mutation, and a browser-cached response answers that refetch with the pre-mutation state
      return res.json(cached);
    }
    const anomalies = await storage.getUebaAnomalies(userProfileId, tenantId, status, limit);
    // The UI binds to `anomalyScore`, but the schema only has
    // `riskContribution` (rule-output magnitude) and `baselineDeviation`
    // (std-dev distance from baseline). Compute a single rendered value
    // here so the dashboard cards stop showing "undefined" / NaN.
    const withScore = (anomalies as any[]).map((a) => ({
      ...a,
      anomalyScore: a.anomalyScore
        ?? a.riskContribution
        ?? a.baselineDeviation
        ?? 0,
    }));
    cache.set('query', cacheKey, withScore, 15_000);
    res.set("Cache-Control", "no-store, private"); // mutation-backed read (B56-CONFIG-001/B56-AGENT-001): the client invalidates this key after a mutation, and a browser-cached response answers that refetch with the pre-mutation state
    res.json(withScore);
  } catch (error: any) {
    routeLog.error(`Error fetching UEBA anomalies: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch anomalies" });
  }
});

// Run a BLADE/UEBA analysis cycle on demand for the caller's tenant. The
// engine otherwise runs every 5 minutes; this lets an analyst trigger
// behavioral detection immediately (e.g. during an investigation) and lets
// tests verify detector coverage deterministically. Builds baselines from the
// 14-day window and runs all detectors on the latest analysis window.
app.post("/api/ueba/analyze", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const { runUebaAnalysis } = await import("../uebaEngine");
    const result = await runUebaAnalysis(tenantId);
    res.json({ ok: true, ...result });
  } catch (error: any) {
    routeLog.error(`Error running UEBA analysis: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to run UEBA analysis" });
  }
});

app.post("/api/ueba/anomalies", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const _anomalyDataParsed = insertUebaAnomalySchema.safeParse({ ...req.body, tenantId });
    if (!_anomalyDataParsed.success) return res.status(400).json({ message: "Validation failed", details: _anomalyDataParsed.error.issues });
    const anomalyData = _anomalyDataParsed.data;
    const anomaly = await storage.createUebaAnomaly(anomalyData);
    res.status(201).json(anomaly);
  } catch (error: any) {
    routeLog.error(`Error creating UEBA anomaly: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(400).json({ message: "Failed to create anomaly" });
  }
});

// Single-item GET (API_GAPS backlog closure). Same tenant gate as the PATCH.
app.get("/api/ueba/anomalies/:id", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const [anomaly] = await db.select().from(uebaAnomalies).where(eq(uebaAnomalies.id, req.params.id)).limit(1);
    if (!anomaly) return res.status(404).json({ message: "Anomaly not found" });
    if (!assertTenantAccess(req, res, (anomaly as any).tenantId, "Anomaly")) return;
    res.json(anomaly);
  } catch (error: any) {
    routeLog.error(`Error fetching UEBA anomaly: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch anomaly" });
  }
});

/** Every cached anomaly page for the tenant (any profile/status/limit variant). */
const clearAnomalyListCache = (tenantId: string | undefined): void => {
  if (tenantId) CacheService.getInstance().deletePattern('query', `^ueba-anomalies:${tenantId}:`);
};

app.patch("/api/ueba/anomalies/:id", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const [existing] = await db.select({ tenantId: uebaAnomalies.tenantId })
      .from(uebaAnomalies).where(eq(uebaAnomalies.id, req.params.id)).limit(1);
    if (!existing) return res.status(404).json({ message: "Anomaly not found" });
    if (!assertTenantAccess(req, res, (existing as any).tenantId, "Anomaly")) return;
    const updateData = partialForPatch(insertUebaAnomalySchema).omit({ tenantId: true }).parse(req.body);
    const anomaly = await storage.updateUebaAnomaly(req.params.id, updateData);
    // The list GET above serves a 15-second cache; the page invalidates and
    // refetches right after this answer, and was answered with the row's OLD
    // status — "new" with Investigate still enabled, inviting a second click.
    clearAnomalyListCache(tenantId);
    res.json(anomaly);
  } catch (error: any) {
    routeLog.error(`Error updating UEBA anomaly: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to update anomaly" });
  }
});

// ── BLADE AI: triage / explanation / active learning / detector tuning ──
// All powered by the model assigned to the "anomaly_detection" task (AI Tasks
// settings page). Degrade gracefully when no model is configured.
const loadAnomalyForTenant = async (req: any, res: any): Promise<AnomalyInput | null> => {
  const [row] = await db.select().from(uebaAnomalies).where(eq(uebaAnomalies.id, req.params.id)).limit(1);
  if (!row) { res.status(404).json({ message: "Anomaly not found" }); return null; }
  if (!assertTenantAccess(req, res, (row as any).tenantId, "Anomaly")) return null;
  return {
    id: (row as any).id, anomalyType: (row as any).anomalyType, severity: (row as any).severity,
    description: (row as any).description, baselineDeviation: (row as any).baselineDeviation,
    evidenceData: (row as any).evidenceData,
  };
};

app.post("/api/ueba/anomalies/:id/triage", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res) => {
  try {
    const anomaly = await loadAnomalyForTenant(req, res);
    if (!anomaly) return;
    const triage = await triageAnomaly(anomaly, (req as any).tenantId, (req as any).user?.id ?? (req as any).user?.claims?.sub);
    if (!triage) return res.status(200).json({ available: false, message: "No AI model is assigned to the anomaly_detection task, or it could not score this anomaly." });
    res.json({ available: true, triage });
  } catch (error: any) {
    routeLog.error(`Anomaly triage error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to triage anomaly" });
  }
});

app.post("/api/ueba/anomalies/:id/feedback", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res) => {
  try {
    const verdict = req.body?.verdict;
    if (!["confirmed", "false_positive"].includes(verdict)) return res.status(400).json({ message: "verdict must be 'confirmed' or 'false_positive'" });
    const anomaly = await loadAnomalyForTenant(req, res);
    if (!anomaly) return;
    await recordAnomalyFeedback(anomaly, verdict, (req as any).tenantId);
    await storage.updateUebaAnomaly(req.params.id, { status: verdict } as any);
    clearAnomalyListCache((req as any).tenantId); // same reason as the PATCH above
    res.json({ success: true, learned: true });
  } catch (error: any) {
    routeLog.error(`Anomaly feedback error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to record feedback" });
  }
});

app.get("/api/ueba/detector-tuning", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res) => {
  try {
    const suggestions = await suggestDetectorTuning((req as any).tenantId);
    res.json({ suggestions });
  } catch (error: any) {
    routeLog.error(`Detector tuning error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to compute detector tuning" });
  }
});

app.get("/api/ueba/risk-rules", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const rules = await storage.getUebaRiskRules(tenantId);
    res.json(rules);
  } catch (error: any) {
    routeLog.error(`Error fetching UEBA risk rules: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch risk rules" });
  }
});

app.post("/api/ueba/risk-rules", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const userId = req.user?.claims?.sub;
    const _ruleDataParsed = insertUebaRiskRuleSchema.safeParse({ ...req.body, tenantId, createdBy: userId });
    if (!_ruleDataParsed.success) return res.status(400).json({ message: "Validation failed", details: _ruleDataParsed.error.issues });
    const ruleData = _ruleDataParsed.data;
    const rule = await storage.createUebaRiskRule(ruleData);
    res.status(201).json(rule);
  } catch (error: any) {
    routeLog.error(`Error creating UEBA risk rule: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(400).json({ message: "Failed to create risk rule" });
  }
});

// Single-item GET (API_GAPS backlog closure). Same tenant gate as the PATCH.
app.get("/api/ueba/risk-rules/:id", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const [rule] = await db.select().from(uebaRiskRules).where(eq(uebaRiskRules.id, req.params.id)).limit(1);
    if (!rule) return res.status(404).json({ message: "Risk rule not found" });
    if (!assertTenantAccess(req, res, (rule as any).tenantId, "Resource")) return;
    res.json(rule);
  } catch (error: any) {
    routeLog.error(`Error fetching UEBA risk rule: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch risk rule" });
  }
});

app.patch("/api/ueba/risk-rules/:id", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const [existing] = await db.select({ tenantId: uebaRiskRules.tenantId })
      .from(uebaRiskRules).where(eq(uebaRiskRules.id, req.params.id)).limit(1);
    if (!existing) return res.status(404).json({ message: "Risk rule not found" });
    if (!assertTenantAccess(req, res, (existing as any).tenantId, "Resource")) return;
    // Validate the update the same way create does. Create runs
    // insertUebaRiskRuleSchema; this PATCH passed req.body straight to .set()
    // with zero validation, so a non-numeric riskScoreImpact (a `real NOT NULL`
    // column) or an off-enum anomalySeverity could reach the DB. The uebaEngine
    // consumer clamps/normalizes at read time, so impact is low — but validating
    // here keeps create and update symmetric and turns a would-be 500 into a 400.
    const { tenantId: _, createdBy: _cb, ...rawUpdate } = req.body;
    const _updateParsed = partialForPatch(insertUebaRiskRuleSchema).safeParse(rawUpdate);
    if (!_updateParsed.success) return res.status(400).json({ message: "Validation failed", details: _updateParsed.error.issues });
    const rule = await storage.updateUebaRiskRule(req.params.id, _updateParsed.data);
    res.json(rule);
  } catch (error: any) {
    routeLog.error(`Error updating UEBA risk rule: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to update risk rule" });
  }
});

app.delete("/api/ueba/risk-rules/:id", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const [existing] = await db.select({ tenantId: uebaRiskRules.tenantId })
      .from(uebaRiskRules).where(eq(uebaRiskRules.id, req.params.id)).limit(1);
    if (!existing) return res.status(404).json({ message: "Risk rule not found" });
    if (!assertTenantAccess(req, res, (existing as any).tenantId, "Resource")) return;
    await storage.deleteUebaRiskRule(req.params.id);
    res.json({ success: true });
  } catch (error: any) {
    routeLog.error(`Error deleting UEBA risk rule: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to delete risk rule" });
  }
});

// GET /api/ueba/entity-timeline/:entityId — risk event timeline for an entity
app.get("/api/ueba/entity-timeline/:entityId", isAuthenticated, apiLimiter, enforceTenantIsolation, async (req, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const { entityId } = req.params;
    const days = Math.max(1, Math.min(parseInt(req.query.days as string) || 30, 365));
    const since = new Date(Date.now() - days * 86400000);

    // Escape LIKE special characters so entityId is treated literally
    const escapedEntityId = entityId.replace(/[\\%_]/g, '\\$&');
    // Get alerts for this entity from security_logs
    const logs = await db.select({
      timestamp: securityLogs.timestamp,
      message: securityLogs.message,
      level: securityLogs.level,
      category: securityLogs.category,
      sourceIp: securityLogs.sourceIp,
    }).from(securityLogs)
      .where(and(
        eq(securityLogs.tenantId, tenantId),
        sql`(${securityLogs.sourceIp} = ${entityId} OR ${securityLogs.message} ILIKE ${'%' + escapedEntityId + '%'} ESCAPE '\\')`,
        sql`${securityLogs.timestamp} >= ${since}`,
      ))
      .orderBy(desc(securityLogs.timestamp))
      .limit(500);

    // Get UEBA anomalies for this entity (match by userProfileId or sourceIp)
    const anomalies = await db.select().from(uebaAnomalies)
      .where(and(
        eq(uebaAnomalies.tenantId, tenantId),
        sql`(${uebaAnomalies.userProfileId} = ${entityId} OR ${uebaAnomalies.sourceIp} = ${entityId})`,
        sql`${uebaAnomalies.detectedAt} >= ${since}`,
      ))
      .orderBy(desc(uebaAnomalies.detectedAt))
      .limit(100);

    // Build daily risk score timeline
    const dayMap = new Map<string, { logs: number; anomalies: number; riskScore: number }>();
    for (const log of logs) {
      const day = (log.timestamp as Date).toISOString().slice(0, 10);
      const entry = dayMap.get(day) || { logs: 0, anomalies: 0, riskScore: 0 };
      entry.logs++;
      if (log.level === 'error' || log.level === 'warn') entry.riskScore += 5;
      dayMap.set(day, entry);
    }
    for (const anom of anomalies) {
      const day = (anom.detectedAt as Date).toISOString().slice(0, 10);
      const entry = dayMap.get(day) || { logs: 0, anomalies: 0, riskScore: 0 };
      entry.anomalies++;
      entry.riskScore += (anom.riskContribution as number) || 10;
      dayMap.set(day, entry);
    }

    const timeline = Array.from(dayMap.entries())
      .map(([date, data]) => ({ date, ...data }))
      .sort((a, b) => a.date.localeCompare(b.date));

    res.json({ entityId, timeline, recentLogs: logs.slice(0, 20), anomalies: anomalies.slice(0, 10) });
  } catch (err: any) {
    routeLog.error(`GET /api/ueba/entity-timeline/:entityId failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Internal server error" });
  }
});

// GET /api/ueba/peer-comparison/:userId — compare user risk vs peers
app.get("/api/ueba/peer-comparison/:userId", isAuthenticated, apiLimiter, enforceTenantIsolation, async (req, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const { userId } = req.params;

    // Aggregate over the FULL tenant population (only the three columns the
    // comparison needs). The prior `.limit(50)` capped this at an arbitrary,
    // unordered 50 rows — so for any tenant with >50 profiles the target user's row
    // was usually absent (userScore/percentile → 0) and "peers" was a random ≤49-row
    // subset. The single-pass loop below was explicitly written to survive large
    // populations, so no in-app cap is needed; narrowing the projection keeps memory
    // bounded even at ~100k profiles.
    const profiles = await db.select({
      id: uebaUserProfiles.id,
      userId: uebaUserProfiles.userId,
      riskScore: uebaUserProfiles.riskScore,
    }).from(uebaUserProfiles)
      .where(eq(uebaUserProfiles.tenantId, tenantId));

    type ProfileRow = (typeof profiles)[number];
    // Match on EITHER the profile PK (id) or the userId column. The UEBA page
    // passes the profile's `id` (its detail endpoint keys on id), but this route
    // only checked `userId` — so `user` was never found: userScore/percentile
    // came back 0 and the selected user was wrongly counted among its own peers.
    const user = profiles.find((p: ProfileRow) => p.id === userId || p.userId === userId);
    const peers = profiles.filter((p: ProfileRow) => p.id !== userId && p.userId !== userId);

    // Single-pass sum / max / below-count — the prior `Math.max(...peer
    // Scores)` spread would have stack-overflowed once peerScores hit
    // ~100 k entries (large tenants). Three array passes collapsed to one.
    let peerSum = 0, peerMax = 0, peerBelowUser = 0;
    const userScore = (user?.riskScore as number) || 0;
    for (const p of peers) {
      const s = (p.riskScore as number) || 0;
      peerSum += s;
      if (s > peerMax) peerMax = s;
      if (s < userScore) peerBelowUser++;
    }
    const peerScoresLen = peers.length;
    const avgPeerScore = peerScoresLen > 0 ? peerSum / peerScoresLen : 0;
    const maxPeerScore = peerMax;
    const percentile = peerBelowUser / Math.max(peerScoresLen, 1) * 100;

    res.json({
      userId,
      userScore: (user?.riskScore as number) || 0,
      avgPeerScore: Math.round(avgPeerScore),
      maxPeerScore,
      percentile: Math.round(percentile),
      totalPeers: peers.length,
    });
  } catch (err: any) {
    routeLog.error(`GET /api/ueba/peer-comparison/:userId failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Internal server error" });
  }
});
}
