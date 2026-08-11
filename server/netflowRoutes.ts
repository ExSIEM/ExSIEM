/**
 * ExSIEM NetFlow REST API
 *
 * All routes require authentication and tenant isolation middleware.
 * Endpoints provide paginated flow queries, aggregated stats, timeline data,
 * top conversations, collector listings, and bulk cleanup.
 *
 * #StumpIndustriesLLC;)
 */

import { Router, Request, Response, type Express } from "express";
import { requestTenantId } from "./security";
import { db } from "./db";
import { isAuthenticated } from "./auth";
import { networkFlows } from "./netflowCollector";
import { sql, and, eq, gte, lte, desc, asc, isNotNull } from "drizzle-orm";
import { createChildLogger } from "./logger";
const nfRouteLog = createChildLogger("netflow-routes");

const router = Router();

// Fail-closed: reject any request where tenant context is missing rather than
// silently returning or deleting cross-tenant data.
//
// "Missing" must not include a superadmin's aggregate "All tenants" view, where
// enforceTenantIsolation sets req.tenantId = null deliberately — that made every
// NetFlow route 400 as soon as the operator used the tenant switcher. Resolve
// their own tenant instead (requestTenantId), and pin it on the request so the
// handlers below read one concrete tenant. Any caller who still has no tenant
// after that is refused exactly as before.
router.use((req: Request, res: Response, next) => {
  const tenantId = requestTenantId(req);
  if (!tenantId) {
    return res.status(400).json({ error: "Tenant context required" });
  }
  (req as any).tenantId = tenantId;
  next();
});

// ── Helpers ───────────────────────────────────────────────────────────────────

function parseIntOrUndef(v: unknown): number | undefined {
  const n = parseInt(String(v), 10);
  return isNaN(n) ? undefined : n;
}

function parseBoolOrUndef(v: unknown): boolean | undefined {
  if (v === "true")  return true;
  if (v === "false") return false;
  return undefined;
}

function timeRangeToMs(range: string): number {
  const map: Record<string, number> = {
    "1h":  3_600_000,
    "6h":  6 * 3_600_000,
    "24h": 24 * 3_600_000,
    "7d":  7 * 24 * 3_600_000,
    "30d": 30 * 24 * 3_600_000,
  };
  return map[range] ?? 3_600_000;
}

// ── GET /api/netflow/flows ────────────────────────────────────────────────────

router.get("/flows", async (req: Request, res: Response) => {
  try {
    // Floor page/pageSize to >= 1 — an unfloored ?page=0 (or negative) yields a NEGATIVE
    // OFFSET, which Postgres rejects ("OFFSET must not be negative") → 500. Matches the
    // Math.max(1, …) guard every other paginated handler uses.
    const page     = Math.max(1, parseIntOrUndef(req.query.page) ?? 1);
    const pageSize = Math.min(Math.max(1, parseIntOrUndef(req.query.pageSize) ?? 50), 500);
    const offset   = (page - 1) * pageSize;

    const tenantId = (req as any).tenantId as string;
    const srcIp       = req.query.srcIp       ? String(req.query.srcIp)       : undefined;
    const dstIp       = req.query.dstIp       ? String(req.query.dstIp)       : undefined;
    const protocol    = parseIntOrUndef(req.query.protocol);
    const minBytes    = parseIntOrUndef(req.query.minBytes);
    const isAnomalous = parseBoolOrUndef(req.query.isAnomalous);
    const timeRange   = req.query.timeRange ? String(req.query.timeRange) : "1h";

    const since = new Date(Date.now() - timeRangeToMs(timeRange));

    const conditions: any[] = [gte(networkFlows.createdAt, since), eq(networkFlows.tenantId, tenantId)];
    if (srcIp)                        conditions.push(eq(networkFlows.srcIp, srcIp));
    if (dstIp)                        conditions.push(eq(networkFlows.dstIp, dstIp));
    if (protocol !== undefined)       conditions.push(eq(networkFlows.protocol, protocol));
    if (minBytes !== undefined)       conditions.push(gte(networkFlows.bytes, minBytes));
    if (isAnomalous !== undefined)    conditions.push(eq(networkFlows.isAnomalous, isAnomalous));

    const where = conditions.length > 0 ? and(...conditions) : undefined;

    const [flows, countResult] = await Promise.all([
      db.select().from(networkFlows)
        .where(where)
        .orderBy(desc(networkFlows.createdAt))
        .limit(pageSize)
        .offset(offset),
      db.select({ count: sql<number>`count(*)::int` })
        .from(networkFlows)
        .where(where),
    ]);

    res.json({
      flows,
      total: countResult[0]?.count ?? 0,
      page,
      pageSize,
    });
  } catch (err: any) {
    nfRouteLog.error(`GET /flows error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Failed to fetch flows" });
  }
});

// ── GET /api/netflow/stats ────────────────────────────────────────────────────

router.get("/stats", async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId as string;
    const timeRange = req.query.timeRange ? String(req.query.timeRange) : "1h";
    const since = new Date(Date.now() - timeRangeToMs(timeRange));
    const tenantFilter = eq(networkFlows.tenantId, tenantId);
    const baseWhere = (extra?: any) => extra ? and(tenantFilter, extra) : tenantFilter;

    const [
      totals,
      anomalousCount,
      topSources,
      topDests,
      protocolBreakdown,
      portBreakdown,
      collectors,
    ] = await Promise.all([
      // Total flows, bytes, packets
      db.select({
        totalFlows:   sql<number>`count(*)::int`,
        totalBytes:   sql<string>`sum(bytes)::bigint`,
        totalPackets: sql<string>`sum(packets)::bigint`,
      }).from(networkFlows).where(baseWhere(gte(networkFlows.createdAt, since))),

      // Anomalous count
      db.select({ count: sql<number>`count(*)::int` })
        .from(networkFlows)
        .where(baseWhere(and(gte(networkFlows.createdAt, since), eq(networkFlows.isAnomalous, true)))),

      // Top 10 source IPs by bytes
      db.select({
        ip:    networkFlows.srcIp,
        bytes: sql<string>`sum(bytes)::bigint`,
        flows: sql<number>`count(*)::int`,
      }).from(networkFlows)
        .where(baseWhere(gte(networkFlows.createdAt, since)))
        .groupBy(networkFlows.srcIp)
        .orderBy(desc(sql`sum(bytes)`))
        .limit(10),

      // Top 10 destination IPs by bytes
      db.select({
        ip:    networkFlows.dstIp,
        bytes: sql<string>`sum(bytes)::bigint`,
        flows: sql<number>`count(*)::int`,
      }).from(networkFlows)
        .where(baseWhere(gte(networkFlows.createdAt, since)))
        .groupBy(networkFlows.dstIp)
        .orderBy(desc(sql`sum(bytes)`))
        .limit(10),

      // Protocol breakdown
      db.select({
        protocolName: networkFlows.protocolName,
        count:        sql<number>`count(*)::int`,
        bytes:        sql<string>`sum(bytes)::bigint`,
      }).from(networkFlows)
        .where(baseWhere(gte(networkFlows.createdAt, since)))
        .groupBy(networkFlows.protocolName),

      // Top 10 destination ports
      db.select({
        port:  networkFlows.dstPort,
        count: sql<number>`count(*)::int`,
        bytes: sql<string>`sum(bytes)::bigint`,
      }).from(networkFlows)
        .where(baseWhere(gte(networkFlows.createdAt, since)))
        .groupBy(networkFlows.dstPort)
        .orderBy(desc(sql`count(*)`))
        .limit(10),

      // Unique collectors
      db.select({ collectorIp: networkFlows.collectorIp })
        .from(networkFlows)
        .where(baseWhere(gte(networkFlows.createdAt, since)))
        .groupBy(networkFlows.collectorIp),
    ]);

    res.json({
      totalFlows:        totals[0]?.totalFlows   ?? 0,
      totalBytes:        Number(totals[0]?.totalBytes   ?? 0),
      totalPackets:      Number(totals[0]?.totalPackets ?? 0),
      anomalousFlows:    anomalousCount[0]?.count ?? 0,
      topSources:        topSources.map((r: any) => ({ ip: r.ip, bytes: Number(r.bytes), flows: r.flows })),
      topDestinations:   topDests.map((r: any) => ({ ip: r.ip, bytes: Number(r.bytes), flows: r.flows })),
      protocolBreakdown: protocolBreakdown.map((r: any) => ({ protocol: r.protocolName, count: r.count, bytes: Number(r.bytes) })),
      portBreakdown:     portBreakdown.map((r: any) => ({ port: r.port, count: r.count, bytes: Number(r.bytes) })),
      activeCollectors:  collectors.length,
    });
  } catch (err: any) {
    nfRouteLog.error(`GET /stats error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Failed to fetch stats" });
  }
});

// ── GET /api/netflow/timeline ─────────────────────────────────────────────────

router.get("/timeline", async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId as string;
    // Last hour in 5-minute buckets = 12 buckets
    const since = new Date(Date.now() - 3_600_000);
    const timeWhere = and(gte(networkFlows.createdAt, since), eq(networkFlows.tenantId, tenantId));

    const rows = await db.select({
      bucket: sql<string>`date_trunc('minute', created_at) -
                          (EXTRACT(minute FROM created_at)::int % 5) * interval '1 minute'`,
      flows:  sql<number>`count(*)::int`,
      bytes:  sql<string>`sum(bytes)::bigint`,
      anomalous: sql<number>`sum(case when is_anomalous then 1 else 0 end)::int`,
    }).from(networkFlows)
      .where(timeWhere)
      .groupBy(sql`date_trunc('minute', created_at) -
                   (EXTRACT(minute FROM created_at)::int % 5) * interval '1 minute'`)
      .orderBy(asc(sql`1`));

    // Fill in any missing 5-min buckets
    const bucketMap = new Map<string, { flows: number; bytes: number; anomalous: number }>(
      rows.map((r: any) => [
        new Date(r.bucket).toISOString(),
        { flows: r.flows as number, bytes: Number(r.bytes), anomalous: r.anomalous as number },
      ])
    );

    const now    = new Date();
    const filled = [];
    for (let i = 11; i >= 0; i--) {
      const t = new Date(now.getTime() - i * 5 * 60_000);
      // Round down to nearest 5-min bucket in UTC. The SQL buckets with date_trunc +
      // EXTRACT(minute ...), which operate in UTC; using local setMinutes here made the
      // key diverge from the SQL bucket on any host whose TZ offset isn't a whole hour
      // (e.g. +5:30 / +5:45) — every timeline bar then read 0. Match the SQL grid.
      t.setUTCMinutes(Math.floor(t.getUTCMinutes() / 5) * 5, 0, 0);
      const key = t.toISOString();
      filled.push({
        time:      t.toISOString(),
        flows:     bucketMap.get(key)?.flows     ?? 0,
        bytes:     bucketMap.get(key)?.bytes     ?? 0,
        anomalous: bucketMap.get(key)?.anomalous ?? 0,
      });
    }

    res.json(filled);
  } catch (err: any) {
    nfRouteLog.error(`GET /timeline error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Failed to fetch timeline" });
  }
});

// ── GET /api/netflow/top-conversations ───────────────────────────────────────

router.get("/top-conversations", async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId as string;
    const timeRange = req.query.timeRange ? String(req.query.timeRange) : "1h";
    const since = new Date(Date.now() - timeRangeToMs(timeRange));
    const convWhere = and(gte(networkFlows.createdAt, since), eq(networkFlows.tenantId, tenantId));

    const rows = await db.select({
      srcIp:     networkFlows.srcIp,
      dstIp:     networkFlows.dstIp,
      bytes:     sql<string>`sum(bytes)::bigint`,
      packets:   sql<string>`sum(packets)::bigint`,
      flows:     sql<number>`count(*)::int`,
      maxThreat: sql<number>`max(threat_score)`,
    }).from(networkFlows)
      .where(convWhere)
      .groupBy(networkFlows.srcIp, networkFlows.dstIp)
      .orderBy(desc(sql`sum(bytes)`))
      .limit(20);

    res.json(rows.map((r: any) => ({
      srcIp:     r.srcIp,
      dstIp:     r.dstIp,
      bytes:     Number(r.bytes),
      packets:   Number(r.packets),
      flows:     r.flows,
      maxThreat: r.maxThreat,
    })));
  } catch (err: any) {
    nfRouteLog.error(`GET /top-conversations error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Failed to fetch conversations" });
  }
});

// ── GET /api/netflow/collectors ───────────────────────────────────────────────

router.get("/collectors", async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId as string;
    const where = eq(networkFlows.tenantId, tenantId);
    const rows = await db.select({
      collectorIp:  networkFlows.collectorIp,
      totalFlows:   sql<number>`count(*)::int`,
      lastSeen:     sql<string>`max(created_at)`,
    }).from(networkFlows)
      .where(where)
      .groupBy(networkFlows.collectorIp)
      .orderBy(desc(sql`max(created_at)`))
      .limit(1000);

    res.json(rows);
  } catch (err: any) {
    nfRouteLog.error(`GET /collectors error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Failed to fetch collectors" });
  }
});

// ── DELETE /api/netflow/flows ─────────────────────────────────────────────────

router.delete("/flows", async (req: Request, res: Response) => {
  try {
    const userRole = (req as any).user?.role;
    if (!["admin", "superadmin"].includes(userRole)) {
      return res.status(403).json({ error: "Admin access required to delete flow records" });
    }
    const tenantId = (req as any).tenantId as string;
    const days = parseIntOrUndef(req.body?.days) ?? 30;
    if (days < 1 || days > 3650) return res.status(400).json({ error: "days must be 1–3650" });

    const cutoff = new Date(Date.now() - days * 24 * 3_600_000);
    const deleteWhere = and(lte(networkFlows.createdAt, cutoff), eq(networkFlows.tenantId, tenantId));

    await db.delete(networkFlows).where(deleteWhere);

    res.json({ deleted: true, cutoff, days });
  } catch (err: any) {
    nfRouteLog.error(`DELETE /flows error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: "Failed to delete flows" });
  }
});

// ── Registration helper ───────────────────────────────────────────────────────

export function registerNetflowRoutes(
  app: Express,
  isAuthFn: (...a: any[]) => any,
  enforceTenantFn: (...a: any[]) => any,
  limiterFn: (...a: any[]) => any,
): void {
  // Apply auth before the router so middleware runs before route handlers
  app.use("/api/netflow", limiterFn, isAuthFn, enforceTenantFn, router);
  nfRouteLog.info("NetFlow API routes registered at /api/netflow");
}
