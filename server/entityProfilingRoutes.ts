import { isAuthenticated } from "./auth";
import { enforceTenantIsolation } from "./security";
import { requireAdmin, requireAnalyst } from "./rbac";
import { Router, Request, Response } from "express";
import { createChildLogger } from "./logger";
const entityLog = createChildLogger("entity");
import { storage } from "./storage";
import { db } from "./db";
import { and, eq, ne } from "drizzle-orm";
import { entitySightings, partialForPatch } from "@shared/schema";
import { z } from "zod";

const router = Router();

// Apply auth + tenant isolation to all entity profiling routes
router.use(isAuthenticated);
router.use(enforceTenantIsolation);

function getTenantId(req: Request): string | null {
  return (req as any).tenantId || (req as any).user?.tenantId || null;
}

const updateProfileSchema = z.object({
  status: z.enum(["active", "resolved", "watchlisted", "whitelisted"]).optional(),
  displayName: z.string().optional(),
  tags: z.array(z.string()).optional(),
}).strict();

const createConfigSchema = z.object({
  entityType: z.enum(["ip_address", "domain", "url", "file_hash", "email", "user_account", "hostname", "process"]),
  isEnabled: z.boolean().optional(),
  enabledSources: z.record(z.string(), z.boolean()).optional(),
  fieldMappings: z.any().optional(),
  weights: z.record(z.string(), z.number()).optional(),
  riskThresholds: z.record(z.string(), z.number()).optional(),
  autoProfile: z.boolean().optional(),
  profileIntervalMinutes: z.number().optional(),
  minSightingsForProfile: z.number().optional(),
  aiEnriched: z.boolean().optional(),
  customPromptSuffix: z.string().optional(),
});

const updateConfigSchema = partialForPatch(createConfigSchema).strict();

router.get("/entity-profiles", async (req: Request, res: Response) => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) return res.status(403).json({ error: "Tenant context required" });
    const { entityType, riskLevel, status } = req.query;
    const filters = {
      entityType: entityType as string,
      riskLevel: riskLevel as string,
      status: status as string,
    };
    // Page + FILTERED total together so a tenant with thousands of profiles can
    // page through them instead of receiving one capped slice with no total.
    const rawLimit = parseInt(req.query.limit as string, 10);
    const rawOffset = parseInt(req.query.offset as string, 10);
    const [profiles, total] = await Promise.all([
      storage.getEntityProfiles(tenantId, {
        ...filters,
        limit: Number.isFinite(rawLimit) ? rawLimit : undefined,
        offset: Number.isFinite(rawOffset) ? rawOffset : undefined,
      }),
      storage.getEntityProfileCount(tenantId, filters),
    ]);
    res.setHeader("X-Total-Count", String(total));
    res.json(profiles);
  } catch (error: any) {
    entityLog.error(`GET /entity-profiles failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Internal server error" });
  }
});

router.get("/entity-profiles/:id", async (req: Request, res: Response) => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) return res.status(403).json({ error: "Tenant context required" });
    const profile = await storage.getEntityProfile(req.params.id);
    if (!profile || profile.tenantId !== tenantId) {
      return res.status(404).json({ error: "Entity profile not found" });
    }
    res.json(profile);
  } catch (error: any) {
    entityLog.error(`GET /entity-profiles/:id failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Internal server error" });
  }
});

router.get("/entity-profiles/:id/sightings", async (req: Request, res: Response) => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) return res.status(403).json({ error: "Tenant context required" });
    const profile = await storage.getEntityProfile(req.params.id);
    if (!profile || profile.tenantId !== tenantId) {
      return res.status(404).json({ error: "Entity profile not found" });
    }
    const sightings = await storage.getEntitySightings(req.params.id);
    res.json(sightings);
  } catch (error: any) {
    entityLog.error(`GET /entity-profiles/:id/sightings failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Internal server error" });
  }
});

router.delete("/entity-profiles/:id", requireAnalyst, async (req: Request, res: Response) => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) return res.status(403).json({ error: "Tenant context required" });
    const profile = await storage.getEntityProfile(req.params.id);
    if (!profile || profile.tenantId !== tenantId) {
      return res.status(404).json({ error: "Entity profile not found" });
    }
    await storage.deleteEntityProfile(req.params.id);
    res.json({ success: true });
  } catch (error: any) {
    entityLog.error(`DELETE /entity-profiles/:id failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Internal server error" });
  }
});

router.patch("/entity-profiles/:id", requireAnalyst, async (req: Request, res: Response) => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) return res.status(403).json({ error: "Tenant context required" });
    const profile = await storage.getEntityProfile(req.params.id);
    if (!profile || profile.tenantId !== tenantId) {
      return res.status(404).json({ error: "Entity profile not found" });
    }
    const validated = updateProfileSchema.parse(req.body);
    const updated = await storage.updateEntityProfile(req.params.id, validated);
    res.json(updated);
  } catch (error: any) {
    if (error instanceof z.ZodError) {
      entityLog.error(`PATCH /entity-profiles/:id failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
      return res.status(400).json({ error: "Invalid input", details: error.issues });
    }
    res.status(500).json({ error: "Internal server error" });
  }
});

router.get("/entity-profiling-configs", async (req: Request, res: Response) => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) return res.status(403).json({ error: "Tenant context required" });
    const configs = await storage.getEntityProfilingConfigs(tenantId);
    res.json(configs);
  } catch (error: any) {
    entityLog.error(`GET /entity-profiling-configs failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Internal server error" });
  }
});

router.post("/entity-profiling-configs", requireAdmin, async (req: Request, res: Response) => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) return res.status(403).json({ error: "Tenant context required" });
    const validated = createConfigSchema.parse(req.body);
    const config = await storage.createEntityProfilingConfig({ ...validated, tenantId });
    res.json(config);
  } catch (error: any) {
    if (error instanceof z.ZodError) {
      entityLog.error(`POST /entity-profiling-configs failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
      return res.status(400).json({ error: "Invalid input", details: error.issues });
    }
    res.status(500).json({ error: "Internal server error" });
  }
});

router.patch("/entity-profiling-configs/:id", requireAdmin, async (req: Request, res: Response) => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) return res.status(403).json({ error: "Tenant context required" });
    const existing = await storage.getEntityProfilingConfig(req.params.id);
    if (!existing || existing.tenantId !== tenantId) {
      return res.status(404).json({ error: "Config not found" });
    }
    const { tenantId: _, ...body } = req.body;
    const validated = updateConfigSchema.parse(body);
    const config = await storage.updateEntityProfilingConfig(req.params.id, validated);
    res.json(config);
  } catch (error: any) {
    if (error instanceof z.ZodError) {
      entityLog.error(`PATCH /entity-profiling-configs/:id failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
      return res.status(400).json({ error: "Invalid input", details: error.issues });
    }
    res.status(500).json({ error: "Internal server error" });
  }
});

router.delete("/entity-profiling-configs/:id", requireAdmin, async (req: Request, res: Response) => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) return res.status(403).json({ error: "Tenant context required" });
    const existing = await storage.getEntityProfilingConfig(req.params.id);
    if (!existing || existing.tenantId !== tenantId) {
      return res.status(404).json({ error: "Config not found" });
    }
    await storage.deleteEntityProfilingConfig(req.params.id);
    res.json({ success: true });
  } catch (error: any) {
    entityLog.error(`DELETE /entity-profiling-configs/:id failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Internal server error" });
  }
});

router.post("/entity-profiling/aggregate", requireAnalyst, async (req: Request, res: Response) => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) return res.status(403).json({ error: "Tenant context required" });
    // Validate + bound entityTypes. It was taken from the body with no type check
    // or length cap, and the loop below scans up to 2000 artifacts PER element — an
    // analyst posting a million-entry array (10 MB body) drove ~billions of
    // synchronous iterations, starving Node's single event loop for EVERY tenant in
    // the process. Constrain to the 6 known types (deduped), so the outer loop runs
    // at most 6 times regardless of input.
    const ALLOWED_ENTITY_TYPES = ["ip_address", "domain", "email", "file_hash", "user_account", "url"] as const;
    type EntityTypeStr = (typeof ALLOWED_ENTITY_TYPES)[number];
    const { entityTypes } = req.body;
    let typesToProcess: EntityTypeStr[];
    if (entityTypes === undefined || entityTypes === null) {
      typesToProcess = [...ALLOWED_ENTITY_TYPES];
    } else {
      if (!Array.isArray(entityTypes)) {
        return res.status(400).json({ error: "entityTypes must be an array of entity-type strings" });
      }
      typesToProcess = [...new Set(entityTypes.filter(
        (t: unknown): t is EntityTypeStr => typeof t === "string" && (ALLOWED_ENTITY_TYPES as readonly string[]).includes(t),
      ))];
      if (typesToProcess.length === 0) {
        return res.status(400).json({ error: `entityTypes must include at least one of: ${ALLOWED_ENTITY_TYPES.join(", ")}` });
      }
    }

    const results = {
      profilesCreated: 0,
      profilesUpdated: 0,
      sightingsAdded: 0,
      entityTypes: typesToProcess,
    };

    // Pre-fetch once outside the loop to avoid N redundant DB calls per entity type
    const [allArtifacts, allIocEntries] = await Promise.all([
      storage.getAllArtifacts(tenantId),
      storage.getIocEntries(tenantId),
    ]);

    for (const entityType of typesToProcess) {
      const entityMap = new Map<string, { sources: any[]; severity: string; confidence: number }>();

      const artifacts = allArtifacts;
      const typeMapping: Record<string, string> = {
        ip_address: "ip_address",
        domain: "domain",
        url: "url",
        file_hash: "file_hash",
        email: "email",
        user_account: "user_account",
      };

      for (const artifact of artifacts) {
        if (artifact.artifactType === typeMapping[entityType]) {
          const normalizedValue = artifact.value.toLowerCase().trim();
          if (!entityMap.has(normalizedValue)) {
            entityMap.set(normalizedValue, { sources: [], severity: "info", confidence: 0 });
          }
          const entry = entityMap.get(normalizedValue)!;
          entry.sources.push({
            sourceType: "offense_artifact",
            sourceId: artifact.id,
            context: `Offense artifact: ${artifact.description || artifact.value}`,
            confidence: artifact.confidence || 50,
            severity: artifact.isMalicious ? "high" : "medium",
          });
          entry.confidence = Math.max(entry.confidence, artifact.confidence || 50);
          if (artifact.isMalicious) entry.severity = "high";
        }
      }

      const iocTypeMapping: Record<string, string> = {
        ip_address: "IP",
        domain: "Domain",
        url: "URL",
        file_hash: "Hash",
        email: "Email",
      };

      if (iocTypeMapping[entityType]) {
        const iocs = allIocEntries;
        for (const ioc of iocs) {
          if (ioc.type === iocTypeMapping[entityType]) {
            const normalizedValue = ioc.value.toLowerCase().trim();
            if (!entityMap.has(normalizedValue)) {
              entityMap.set(normalizedValue, { sources: [], severity: "info", confidence: 0 });
            }
            const entry = entityMap.get(normalizedValue)!;
            entry.sources.push({
              sourceType: "ioc_entry",
              sourceId: ioc.id,
              context: `IOC: ${ioc.description || ioc.value} (${ioc.source})`,
              confidence: ioc.confidence || 50,
              severity: ioc.threatLevel || "medium",
            });
            entry.confidence = Math.max(entry.confidence, ioc.confidence || 50);
            if (ioc.threatLevel === "critical" || ioc.threatLevel === "high") {
              entry.severity = ioc.threatLevel;
            }
          }
        }
      }

      const entries = Array.from(entityMap.entries()).filter(([, d]: any) => d.sources.length >= 1);
      if (entries.length === 0) continue;

      // Batch-fetch all existing profiles for this entityType in one query
      const allValues = entries.map(([v]) => v);
      const existingProfiles = await storage.getEntityProfilesByValues(tenantId, entityType, allValues);
      const profileByValue = new Map(existingProfiles.map((p: any) => [p.normalizedValue, p]));

      const sightingsToInsert: any[] = [];
      for (const [normalizedValue, data] of entries) {
        const riskScore = Math.min(100, data.sources.length * 15 + data.confidence * 0.3);
        const riskLevel = riskScore >= 75 ? "critical" : riskScore >= 50 ? "high" : riskScore >= 25 ? "medium" : riskScore > 0 ? "low" : "info";

        let profile = profileByValue.get(normalizedValue);
        if (profile) {
          await storage.updateEntityProfile(profile.id, {
            totalSightings: data.sources.length,
            riskScore,
            riskLevel,
            confidence: data.confidence,
            lastSeen: new Date(),
            sourceSummary: { sources: data.sources.map((s: any) => s.sourceType) },
          });
          results.profilesUpdated++;
        } else {
          profile = await storage.createEntityProfile({
            tenantId,
            entityType,
            normalizedValue,
            displayName: normalizedValue,
            riskScore,
            riskLevel,
            confidence: data.confidence,
            totalSightings: data.sources.length,
            sourceSummary: { sources: data.sources.map((s: any) => s.sourceType) },
            status: "active",
          });
          results.profilesCreated++;
        }

        if (data.sources.length > 0) {
          // Idempotent replace: this aggregate regenerates the full set of
          // aggregate-owned sightings for the profile on every run. Previously it
          // only INSERTed, with no unique constraint or prior delete, so a
          // scheduled re-run (autoProfile) re-inserted the same
          // (profileId, sourceType, sourceId) rows each cycle — unbounded
          // duplicate growth, and totalSightings (a per-run snapshot count)
          // diverged from the actual row count. Clear this profile's non-manual
          // sightings and re-insert the fresh snapshot, atomically; manually
          // added sightings (sourceType 'manual') are preserved.
          await db.transaction(async (tx: any) => {
            await tx.delete(entitySightings).where(and(
              eq(entitySightings.entityProfileId, profile.id),
              ne(entitySightings.sourceType, "manual"),
            ));
            await tx.insert(entitySightings).values(
              data.sources.map((source: any) => ({
                entityProfileId: profile.id,
                tenantId,
                sourceType: source.sourceType,
                sourceId: source.sourceId,
                context: source.context,
                confidence: source.confidence,
                severity: source.severity,
              }))
            );
          });
          results.sightingsAdded += data.sources.length;
        }
      }

      if (sightingsToInsert.length > 0) {
        await storage.createEntitySightings(sightingsToInsert);
        results.sightingsAdded += sightingsToInsert.length;
      }
    }

    res.json(results);
  } catch (error: any) {
    entityLog.error(`Entity aggregation error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Internal server error" });
  }
});

router.get("/entity-profiling/stats", async (req: Request, res: Response) => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) return res.status(403).json({ error: "Tenant context required" });
    const profiles = await storage.getEntityProfiles(tenantId);

    // Single-pass tally — was 1 filter().length + 1 reduce() plus the
    // existing for-loop, all over the same profiles array. Now one
    // walk computes type buckets, risk-level buckets, AI-enriched
    // count, and avg risk score together.
    const stats = {
      totalProfiles: profiles.length,
      byType: {} as Record<string, number>,
      byRiskLevel: { critical: 0, high: 0, medium: 0, low: 0, info: 0 } as Record<string, number>,
      avgRiskScore: 0,
      profiledEntities: profiles.length,
      aiEnrichedCount: 0,
    };
    let riskScoreSum = 0;
    for (const profile of profiles) {
      stats.byType[profile.entityType] = (stats.byType[profile.entityType] || 0) + 1;
      if (profile.riskLevel && stats.byRiskLevel[profile.riskLevel] !== undefined) {
        stats.byRiskLevel[profile.riskLevel]++;
      }
      if (profile.mlSummary) stats.aiEnrichedCount++;
      riskScoreSum += profile.riskScore || 0;
    }
    stats.avgRiskScore = profiles.length > 0
      ? Math.round(riskScoreSum / profiles.length)
      : 0;

    res.json(stats);
  } catch (error: any) {
    entityLog.error(`GET /entity-profiling/stats failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Internal server error" });
  }
});

export default router;
