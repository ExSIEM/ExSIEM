// INTEGRATION REQUIRED - Add to server/index.ts:
// import { registerCommunityRoutes } from "./communityRoutes";
// registerCommunityRoutes(app);

/**
 * ExSIEM Community Threat Sharing — REST API
 *
 * All routes require authentication + tenant isolation.
 * Mount via: registerCommunityRoutes(app)
 */

import type { Express } from "express";
import { db } from "./db";
import { sql } from "drizzle-orm";
import { randomUUID, createHash } from "crypto";
import { createChildLogger } from "./logger";
import { isAuthenticated } from "./auth";
import { enforceTenantIsolation } from "./security";
import { requireAdmin } from "./rbac";
import {
  initCommunityNetwork,
  shareIOC,
  syncCommunityFeed,
  enrichWithCommunityData,
} from "./communityThreatNetwork";

const log = createChildLogger("community-routes");

// ── Helpers ───────────────────────────────────────────────────────────────────

function sha256(value: string): string {
  return createHash("sha256").update(value.toLowerCase().trim()).digest("hex");
}

async function ensureInitialized(tenantId: string) {
  await initCommunityNetwork(tenantId);
}

// ── Registration ──────────────────────────────────────────────────────────────

export function registerCommunityRoutes(app: Express): void {

  // ── GET /api/community/config ─────────────────────────────────────────────
  // Returns the sharing configuration for the requesting tenant.
  app.get("/api/community/config", isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
    try {
      const tenantId: string = req.tenantId;
      await ensureInitialized(tenantId);

      const result = await db.execute(sql`
        SELECT * FROM community_feed_config WHERE tenant_id = ${tenantId}
      `);

      if (!result.rows.length) {
        return res.status(404).json({ message: "Config not found" });
      }

      const cfg = result.rows[0] as any;
      res.json({
        id: cfg.id,
        tenantId: cfg.tenant_id,
        isOptedIn: cfg.is_opted_in,
        shareThreshold: cfg.share_threshold,
        anonymizationLevel: cfg.anonymization_level,
        installationId: cfg.installation_id,
        lastSyncAt: cfg.last_sync_at,
        totalContributed: cfg.total_contributed,
        totalReceived: cfg.total_received,
        createdAt: cfg.created_at,
        updatedAt: cfg.updated_at,
      });
    } catch (err: any) {
      log.error(`GET /api/community/config error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Failed to get community config" });
    }
  });

  // ── POST /api/community/opt-in ────────────────────────────────────────────
  // Enable community sharing for the tenant.
  // Body: { shareThreshold?: "critical"|"high"|"medium", anonymizationLevel?: "full"|"partial" }
  app.post("/api/community/opt-in", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res) => {
    try {
      const tenantId: string = req.tenantId;
      await ensureInitialized(tenantId);

      const {
        shareThreshold = "high",
        anonymizationLevel = "partial",
      } = req.body ?? {};

      const validThresholds = ["critical", "high", "medium"];
      const validAnonLevels = ["full", "partial"];

      if (!validThresholds.includes(shareThreshold)) {
        return res.status(400).json({ message: "Invalid shareThreshold" });
      }
      if (!validAnonLevels.includes(anonymizationLevel)) {
        return res.status(400).json({ message: "Invalid anonymizationLevel" });
      }

      // Generate or rotate installation ID (monthly rotation handled client-side for now)
      const installationId = `exsiem-${randomUUID()}`;

      await db.execute(sql`
        UPDATE community_feed_config
        SET is_opted_in = TRUE,
            share_threshold = ${shareThreshold},
            anonymization_level = ${anonymizationLevel},
            installation_id = COALESCE(installation_id, ${installationId}),
            updated_at = NOW()
        WHERE tenant_id = ${tenantId}
      `);

      const result = await db.execute(sql`
        SELECT * FROM community_feed_config WHERE tenant_id = ${tenantId}
      `);
      const cfg = result.rows[0] as any;

      // Trigger initial sync in background
      syncCommunityFeed(tenantId).catch(() => {});

      log.info(`Tenant ${tenantId} opted in to community network`);
      res.json({
        message: "Successfully joined the ExSIEM Community Threat Network",
        isOptedIn: true,
        shareThreshold: cfg.share_threshold,
        anonymizationLevel: cfg.anonymization_level,
        installationId: cfg.installation_id,
      });
    } catch (err: any) {
      log.error(`POST /api/community/opt-in error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Failed to opt in" });
    }
  });

  // ── POST /api/community/opt-out ───────────────────────────────────────────
  // Disable community sharing.
  app.post("/api/community/opt-out", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res) => {
    try {
      const tenantId: string = req.tenantId;
      await ensureInitialized(tenantId);

      await db.execute(sql`
        UPDATE community_feed_config
        SET is_opted_in = FALSE, updated_at = NOW()
        WHERE tenant_id = ${tenantId}
      `);

      log.info(`Tenant ${tenantId} opted out of community network`);
      res.json({ message: "You have left the ExSIEM Community Threat Network", isOptedIn: false });
    } catch (err: any) {
      log.error(`POST /api/community/opt-out error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Failed to opt out" });
    }
  });

  // ── GET /api/community/feed ───────────────────────────────────────────────
  // Paginated community IOC feed.
  // Query: page, limit, type, threatLevel, malwareFamily, search
  app.get("/api/community/feed", isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
    try {
      const tenantId: string = req.tenantId;
      await ensureInitialized(tenantId);

      const page   = Math.max(1, parseInt(req.query.page as string) || 1);
      const limit  = Math.min(100, Math.max(1, parseInt(req.query.limit as string) || 50));
      const offset = (page - 1) * limit;

      const typeFilter         = req.query.type as string | undefined;
      const threatLevelFilter  = req.query.threatLevel as string | undefined;
      const familySearch       = req.query.malwareFamily as string | undefined;
      const search             = req.query.search as string | undefined;

      // Build dynamic WHERE conditions
      let whereExtra = sql`AND is_received = TRUE`;
      if (typeFilter)        whereExtra = sql`${whereExtra} AND ioc_type = ${typeFilter}`;
      if (threatLevelFilter) whereExtra = sql`${whereExtra} AND threat_level = ${threatLevelFilter}`;
      if (familySearch)      whereExtra = sql`${whereExtra} AND malware_family ILIKE ${"%" + familySearch + "%"}`;
      if (search)            whereExtra = sql`${whereExtra} AND (ioc_value ILIKE ${"%" + search + "%"} OR malware_family ILIKE ${"%" + search + "%"})`;

      const rows = await db.execute(sql`
        SELECT
          id, ioc_type, ioc_value, threat_level, tags, malware_family,
          community_seen_count, community_first_seen, community_latest_seen,
          source_anonymized_id, is_simulated, created_at
        FROM community_shares
        WHERE tenant_id = ${tenantId}
          ${whereExtra}
        ORDER BY community_latest_seen DESC NULLS LAST
        LIMIT ${limit} OFFSET ${offset}
      `);

      const countResult = await db.execute(sql`
        SELECT COUNT(*) as total
        FROM community_shares
        WHERE tenant_id = ${tenantId}
          ${whereExtra}
      `);
      const total = Number((countResult.rows[0] as any)?.total ?? 0);

      res.json({
        data: rows.rows.map((r: any) => ({
          id: r.id,
          iocType: r.ioc_type,
          iocValue: r.ioc_value,
          threatLevel: r.threat_level,
          tags: r.tags ?? [],
          malwareFamily: r.malware_family,
          communitySeenCount: r.community_seen_count,
          communityFirstSeen: r.community_first_seen,
          communityLatestSeen: r.community_latest_seen,
          sourceAnonymizedId: r.source_anonymized_id,
          // Honesty flag: TRUE = built-in demo/sample IOC, not real community
          // intel. The UI badges these so analysts don't act on synthetic data.
          isSimulated: r.is_simulated === true,
          createdAt: r.created_at,
        })),
        pagination: { page, limit, total, pages: Math.ceil(total / limit) },
      });
    } catch (err: any) {
      log.error(`GET /api/community/feed error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Failed to fetch community feed" });
    }
  });

  // ── GET /api/community/stats ──────────────────────────────────────────────
  // Global + per-tenant contribution stats.
  app.get("/api/community/stats", isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
    try {
      const tenantId: string = req.tenantId;
      await ensureInitialized(tenantId);

      const cfgResult = await db.execute(sql`
        SELECT total_contributed, total_received, is_opted_in
        FROM community_feed_config
        WHERE tenant_id = ${tenantId}
      `);
      const cfg = (cfgResult.rows[0] as any) ?? {};

      const feedResult = await db.execute(sql`
        SELECT
          COUNT(*)                                        AS total_iocs,
          COUNT(DISTINCT malware_family)                  AS malware_families,
          MAX(community_latest_seen)                      AS latest_activity,
          SUM(community_seen_count)                       AS total_sightings
        FROM community_shares
        WHERE tenant_id = ${tenantId}
          AND is_received = TRUE
      `);
      const feed = (feedResult.rows[0] as any) ?? {};

      const typeBreakdown = await db.execute(sql`
        SELECT ioc_type, COUNT(*) as cnt
        FROM community_shares
        WHERE tenant_id = ${tenantId} AND is_received = TRUE
        GROUP BY ioc_type
        ORDER BY cnt DESC
      `);

      const levelBreakdown = await db.execute(sql`
        SELECT threat_level, COUNT(*) as cnt
        FROM community_shares
        WHERE tenant_id = ${tenantId} AND is_received = TRUE
        GROUP BY threat_level
        ORDER BY cnt DESC
      `);

      // Real global stats across all tenants
      const globalResult = await db.execute(sql`
        SELECT
          COUNT(DISTINCT tenant_id)                               AS installations,
          COUNT(*)                                                AS global_iocs,
          COUNT(DISTINCT CASE WHEN community_latest_seen > NOW() - INTERVAL '1 day' THEN tenant_id END) AS active_today
        FROM community_shares
        WHERE is_received = TRUE
      `);
      const global = (globalResult.rows[0] as any) ?? {};

      res.json({
        globalInstallations: Number(global.installations ?? 0),
        globalIocsInNetwork: Number(global.global_iocs ?? 0),
        globalActiveToday: Number(global.active_today ?? 0),
        globalCountries: 0,
        // Per-tenant stats
        yourContributed: Number(cfg.total_contributed ?? 0),
        yourReceived: Number(cfg.total_received ?? 0),
        isOptedIn: cfg.is_opted_in ?? false,
        localFeedSize: Number(feed.total_iocs ?? 0),
        malwareFamilies: Number(feed.malware_families ?? 0),
        latestActivity: feed.latest_activity,
        totalSightings: Number(feed.total_sightings ?? 0),
        typeBreakdown: typeBreakdown.rows.map((r: any) => ({
          type: r.ioc_type,
          count: Number(r.cnt),
        })),
        levelBreakdown: levelBreakdown.rows.map((r: any) => ({
          level: r.threat_level,
          count: Number(r.cnt),
        })),
      });
    } catch (err: any) {
      log.error(`GET /api/community/stats error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Failed to fetch community stats" });
    }
  });

  // ── GET /api/community/enrichment/:iocValue ───────────────────────────────
  // Enrich a specific IOC value with community intelligence.
  app.get("/api/community/enrichment/:iocValue", isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
    try {
      const tenantId: string = req.tenantId;
      const { iocValue } = req.params;
      if (!iocValue) return res.status(400).json({ message: "iocValue is required" });

      await ensureInitialized(tenantId);
      // Scope enrichment to the caller's tenant — this route previously passed no
      // tenantId, leaking other tenants' community_shares metadata.
      const enrichment = await enrichWithCommunityData(decodeURIComponent(iocValue), tenantId);
      res.json(enrichment);
    } catch (err: any) {
      log.error(`GET /api/community/enrichment error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Failed to enrich IOC" });
    }
  });

  // ── GET /api/community/trending ───────────────────────────────────────────
  // Top 10 most-seen IOCs in the community in the last 24 hours.
  app.get("/api/community/trending", isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
    try {
      const tenantId: string = req.tenantId;
      await ensureInitialized(tenantId);

      const cutoff = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();

      const trending = await db.execute(sql`
        SELECT
          id, ioc_type, ioc_value, threat_level,
          tags, malware_family,
          community_seen_count,
          community_first_seen, community_latest_seen, is_simulated
        FROM community_shares
        WHERE tenant_id = ${tenantId}
          AND is_received = TRUE
          AND community_latest_seen >= ${cutoff}
        ORDER BY community_seen_count DESC
        LIMIT 10
      `);

      // Malware family breakdown for donut chart
      const familyBreakdown = await db.execute(sql`
        SELECT
          COALESCE(malware_family, 'Unknown') AS family,
          COUNT(*) AS cnt,
          SUM(community_seen_count) AS total_sightings
        FROM community_shares
        WHERE tenant_id = ${tenantId}
          AND is_received = TRUE
          AND malware_family IS NOT NULL
        GROUP BY malware_family
        ORDER BY total_sightings DESC
        LIMIT 10
      `);

      // Geographic origin: NOT AVAILABLE.
      //
      // This used to be pure invention. It summed community_seen_count and split
      // the total across a hardcoded distribution — Russia 34%, China 26%, US 16%,
      // Netherlands 13%, Germany 11% — falling back to a literal 25,000 when the
      // table was empty, then rendered it under "Countries most frequently
      // appearing as threat sources" with flags and exact counts. community_shares
      // stores no country, ASN or geolocation column whatsoever, so not one digit
      // of that chart came from data. It is the kind of number that ends up in a
      // board deck.
      //
      // Attribution-by-country is not derivable from what this table holds, so the
      // endpoint returns nothing and the UI shows an explicit empty state. Wiring
      // it for real needs a geo lookup over the IOC values at share time, stored
      // alongside the indicator.
      const geoData: Array<{ country: string; flag: string; count: number }> = [];

      // Threat of the Day — highest seen-count critical IOC
      const totdResult = await db.execute(sql`
        SELECT
          ioc_type, ioc_value, threat_level, malware_family,
          tags, community_seen_count, community_first_seen, is_simulated
        FROM community_shares
        WHERE tenant_id = ${tenantId}
          AND is_received = TRUE
          AND threat_level = 'critical'
        ORDER BY community_seen_count DESC
        LIMIT 1
      `);
      const totd = totdResult.rows[0] as any ?? null;

      res.json({
        topIocs: trending.rows.map((r: any) => ({
          id: r.id,
          iocType: r.ioc_type,
          iocValue: r.ioc_value,
          threatLevel: r.threat_level,
          tags: r.tags ?? [],
          malwareFamily: r.malware_family,
          communitySeenCount: r.community_seen_count,
          communityFirstSeen: r.community_first_seen,
          communityLatestSeen: r.community_latest_seen,
          // Honesty flag (mirrors /feed): TRUE = built-in demo IOC with synthetic
          // seen-count/family, so the UI badges it rather than presenting the
          // fabricated corroboration as real trending intelligence.
          isSimulated: r.is_simulated === true,
        })),
        familyBreakdown: familyBreakdown.rows.map((r: any) => ({
          family: r.family,
          count: Number(r.cnt),
          totalSightings: Number(r.total_sightings),
        })),
        geoData,
        threatOfTheDay: totd
          ? {
              iocType: totd.ioc_type,
              iocValue: totd.ioc_value,
              threatLevel: totd.threat_level,
              malwareFamily: totd.malware_family,
              tags: totd.tags ?? [],
              communitySeenCount: totd.community_seen_count,
              firstSeen: totd.community_first_seen,
              isSimulated: totd.is_simulated === true,
            }
          : null,
      });
    } catch (err: any) {
      log.error(`GET /api/community/trending error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Failed to fetch trending threats" });
    }
  });

  // ── GET /api/community/contributions ─────────────────────────────────────
  // IOCs this tenant has contributed. Only available when opted in.
  app.get("/api/community/contributions", isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
    try {
      const tenantId: string = req.tenantId;
      await ensureInitialized(tenantId);

      const page  = Math.max(1, parseInt(req.query.page as string) || 1);
      const limit = Math.min(100, Math.max(1, parseInt(req.query.limit as string) || 25));
      const offset = (page - 1) * limit;

      const cfgResult = await db.execute(sql`
        SELECT is_opted_in, installation_id, total_contributed
        FROM community_feed_config WHERE tenant_id = ${tenantId}
      `);
      const cfg = cfgResult.rows[0] as any;

      if (!cfg?.is_opted_in) {
        return res.json({ data: [], isOptedIn: false, totalContributed: 0 });
      }

      const rows = await db.execute(sql`
        SELECT
          id, ioc_type, ioc_value, threat_level, tags, malware_family,
          shared_at, community_seen_count, first_seen_locally
        FROM community_shares
        WHERE tenant_id = ${tenantId}
          AND is_contributed = TRUE
        ORDER BY shared_at DESC
        LIMIT ${limit} OFFSET ${offset}
      `);

      const countResult = await db.execute(sql`
        SELECT COUNT(*) as total FROM community_shares
        WHERE tenant_id = ${tenantId} AND is_contributed = TRUE
      `);
      const total = Number((countResult.rows[0] as any)?.total ?? 0);

      // Rank calculation: compare total_contributed against all tenants
      const rankResult = await db.execute(sql`
        SELECT COUNT(*) as total_tenants,
               COUNT(CASE WHEN total_contributed > ${cfg.total_contributed} THEN 1 END) as higher
        FROM community_feed_config WHERE is_opted_in = TRUE
      `);
      const rankRow = rankResult.rows[0] as any;
      const totalTenants = Number(rankRow?.total_tenants ?? 1);
      const higher = Number(rankRow?.higher ?? 0);
      const percentile = Math.round(((totalTenants - higher) / Math.max(1, totalTenants)) * 100);
      const isTopContributor = percentile >= 90;

      res.json({
        data: rows.rows.map((r: any) => ({
          id: r.id,
          iocType: r.ioc_type,
          iocValue: r.ioc_value,
          threatLevel: r.threat_level,
          tags: r.tags ?? [],
          malwareFamily: r.malware_family,
          sharedAt: r.shared_at,
          communitySeenCount: r.community_seen_count,
          firstSeenLocally: r.first_seen_locally,
        })),
        pagination: { page, limit, total, pages: Math.ceil(total / limit) },
        isOptedIn: true,
        totalContributed: Number(cfg.total_contributed ?? 0),
        installationId: cfg.installation_id,
        isTopContributor,
        contributorPercentile: percentile,
      });
    } catch (err: any) {
      log.error(`GET /api/community/contributions error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Failed to fetch contributions" });
    }
  });

  // ── POST /api/community/sync ──────────────────────────────────────────────
  // Manually trigger a community feed sync.
  app.post("/api/community/sync", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res) => {
    try {
      const tenantId: string = req.tenantId;
      await ensureInitialized(tenantId);

      const cfgResult = await db.execute(sql`
        SELECT is_opted_in FROM community_feed_config WHERE tenant_id = ${tenantId}
      `);
      const cfg = cfgResult.rows[0] as any;

      if (!cfg?.is_opted_in) {
        return res.status(400).json({ message: "You must opt in before syncing" });
      }

      const { received } = await syncCommunityFeed(tenantId);
      res.json({
        message: `Sync complete. Received ${received} new community IOC(s).`,
        received,
        syncedAt: new Date().toISOString(),
      });
    } catch (err: any) {
      log.error(`POST /api/community/sync error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Sync failed" });
    }
  });

  // ── POST /api/community/share ─────────────────────────────────────────────
  // Manually share a specific IOC to the community.
  app.post("/api/community/share", isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res) => {
    try {
      const tenantId: string = req.tenantId;
      const { iocValue, iocType, threatLevel, tags, malwareFamily } = req.body ?? {};

      if (!iocValue || !iocType || !threatLevel) {
        return res.status(400).json({ message: "iocValue, iocType, and threatLevel are required" });
      }

      // shareIOC has always had legitimate refusal paths (not opted in, below the
      // configured threshold, a private/internal indicator that must not leave the
      // deployment). It returned void, so this route replied "IOC shared to
      // community" for every one of them — an admin who was opted OUT was told
      // their indicator had been published. Report what actually happened.
      const outcome = await shareIOC({ value: iocValue, iocType, threatLevel, tags, malwareFamily }, tenantId);
      if (outcome.status === "shared") {
        res.json({ shared: true, message: "IOC shared to community", iocType, iocValue });
      } else {
        res.status(409).json({ shared: false, message: `IOC was NOT shared: ${outcome.reason}`, reason: outcome.reason, iocType, iocValue });
      }
    } catch (err: any) {
      log.error(`POST /api/community/share error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Failed to share IOC" });
    }
  });

  log.info("Community threat network routes registered");
}
