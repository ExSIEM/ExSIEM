import type { Express } from "express";
import { db } from "./db";
import { clusterCidrAllows } from "./lib/ssrfGuard";
import { clusterFetch, clusterScheme, type ClusterResponse } from "./lib/clusterTls";
import { sql } from "drizzle-orm";
import { isAuthenticated } from "./auth";
import { requireRole } from "./rbac";
// Fleet/cluster nodes are provider-operated ingest INFRASTRUCTURE spanning all
// tenants (cluster_nodes / node_metrics have no per-tenant scoping, and
// getFleetOverview/alerts aggregate every node). A tenant-scoped `admin` must not
// see or fan out to other tenants' nodes — gate these on superadmin, matching the
// sibling /api/cluster/nodes registry. (`admin` is tenant-scoped; only superadmin
// is cross-tenant — see rbac.ts.)
const requireSuperAdmin = requireRole("superadmin");
import { createChildLogger } from "./logger";
import { getFleetOverview, getLocalRecentAlerts, pollNode } from "./fleetMonitor";
import { CacheService } from "./cacheService";

const log = createChildLogger("fleet-routes");

// ── Fetch helper with AbortController timeout ──────────────────────────────────

async function fetchWithTimeout(
  url: string,
  options: RequestInit,
  timeoutMs: number,
): Promise<ClusterResponse> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    // EX-003: fleet polling reaches cluster nodes over the shared cluster
    // transport (https + CA pinning + mTLS when configured).
    return await clusterFetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

// ── SSRF guard for node addresses ──────────────────────────────────────────────
// cluster_nodes rows drive outbound HTTP (alerts fetch, ping/pollNode). Reject a
// stored address that resolves to loopback/private/link-local/metadata/malformed
// space before connecting. Shared by every node-fetching route so the guard can't
// drift (the /ping path previously had NO guard while /alerts did — an internal or
// link-local address landing in the table would have been fetched by /ping).
export function isSafeNodeAddress(ipAddress: string | null | undefined, port: number | string): boolean {
  const p = Number(port);
  if (!Number.isInteger(p) || p < 1 || p > 65535) return false;
  if (!ipAddress || typeof ipAddress !== "string") return false;
  const ip = ipAddress.toLowerCase();
  if (ip === "metadata.google.internal") return false;
  if (/^::ffff:/i.test(ip)) return false;
  if (/^\d+$/.test(ip) || /^0x[0-9a-f]+$/i.test(ip)) return false; // decimal/hex IP forms
  // EX-004: permit operator-approved private CIDRs (documented private topology);
  // metadata / link-local can never be re-permitted this way.
  if (!/^169\.254\./.test(ip) && !/^fe80:/i.test(ip) && !/^fe[89ab][0-9a-f]:/i.test(ip) && clusterCidrAllows(ipAddress)) return true;
  const BLOCKED = [
    /^127\./, /^10\./, /^192\.168\./,
    /^172\.(1[6-9]|2\d|3[01])\./,
    /^169\.254\./,
    /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./,
    /^0\.0\.0\.0$/,
    /^::1$/, /^fc[0-9a-f]{2}:/i, /^fd[0-9a-f]{2}:/i, /^fe80:/i,
  ];
  if (BLOCKED.some((r) => r.test(ip))) return false;
  const isIPv4 = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(ipAddress);
  const isIPv6 = /^[\da-fA-F:]+$/.test(ipAddress) || /^\[[\da-fA-F:]+\]$/.test(ipAddress);
  return isIPv4 || isIPv6;
}

// ── Route registration ─────────────────────────────────────────────────────────

export function registerFleetRoutes(app: Express): void {
  // GET /api/fleet/overview
  app.get("/api/fleet/overview", isAuthenticated, requireSuperAdmin, async (_req: any, res) => {
    try {
      const overview = await getFleetOverview();
      return res.json(overview);
    } catch (error: any) {
      log.error(`Error fetching fleet overview: ${error?.message ?? String(error)}`, { stack: error?.stack });
      return res.status(500).json({ error: "Internal server error" });
    }
  });

  // GET /api/fleet/nodes/:nodeId/history
  app.get("/api/fleet/nodes/:nodeId/history", isAuthenticated, requireSuperAdmin, async (req: any, res) => {
    try {
      const { nodeId } = req.params as { nodeId: string };
      let hours = parseInt((req.query as any).hours ?? "24", 10);
      if (isNaN(hours) || hours < 1) hours = 24;
      if (hours > 168) hours = 168;

      const result = await db.execute(sql`
        SELECT *
        FROM node_metrics
        WHERE node_id = ${nodeId}
          AND sampled_at > NOW() - (${hours} || ' hours')::interval
        ORDER BY sampled_at ASC
        LIMIT 10000
      `);

      return res.json(result.rows);
    } catch (error: any) {
      log.error(`Error fetching node history: ${error?.message ?? String(error)}`, { stack: error?.stack });
      return res.status(500).json({ error: "Internal server error" });
    }
  });

  // GET /api/fleet/eps-trend
  app.get("/api/fleet/eps-trend", isAuthenticated, requireSuperAdmin, async (_req: any, res) => {
    try {
      // 24h aggregation over per-minute samples — cache it briefly so repeated
      // dashboard polls don't rescan node_metrics. Fleet data is cross-tenant
      // provider infrastructure (superadmin-only), so the key is global.
      const cache = CacheService.getInstance();
      const cached = cache.get<any>('query', 'fleet:eps-trend');
      if (cached) return res.json(cached);
      const result = await db.execute(sql`
        SELECT
          node_id,
          node_name,
          date_trunc('minute', sampled_at) - (EXTRACT(minute FROM sampled_at)::int % 5 * interval '1 minute') AS bucket,
          AVG(eps_current)::int AS eps
        FROM node_metrics
        WHERE sampled_at > NOW() - INTERVAL '24 hours'
        GROUP BY node_id, node_name, bucket
        ORDER BY bucket ASC
      `);

      const rows = result.rows as Array<{
        node_id: string;
        node_name: string;
        bucket: string;
        eps: number;
      }>;

      // Group into series per node
      const seriesMap = new Map<string, { nodeId: string; nodeName: string; data: Array<{ time: string; eps: number }> }>();

      for (const row of rows) {
        if (!seriesMap.has(row.node_id)) {
          seriesMap.set(row.node_id, {
            nodeId: row.node_id,
            nodeName: row.node_name,
            data: [],
          });
        }
        seriesMap.get(row.node_id)!.data.push({
          time: row.bucket,
          eps: row.eps,
        });
      }

      const payload = { series: [...seriesMap.values()] };
      cache.set('query', 'fleet:eps-trend', payload, 60_000);
      return res.json(payload);
    } catch (error: any) {
      log.error(`Error fetching EPS trend: ${error?.message ?? String(error)}`, { stack: error?.stack });
      return res.status(500).json({ error: "Internal server error" });
    }
  });

  // GET /api/fleet/alerts
  app.get("/api/fleet/alerts", isAuthenticated, requireSuperAdmin, async (_req: any, res) => {
    try {
      const clusterResult = await db.execute(sql`
        SELECT id, node_name, ip_address, port
        FROM cluster_nodes
        WHERE status = 'online'
        LIMIT 200
      `);

      const onlineNodes = clusterResult.rows as Array<{
        id: string;
        node_name: string;
        ip_address: string;
        port: number;
      }>;

      const clusterKey = process.env.CLUSTER_KEY ?? "";
      const authHeaders = { "x-cluster-key": clusterKey };

      // EX-006: a fleet alert query that silently drops unsafe/unreachable nodes
      // and returns a bare 200 array reads as a fleet-wide "no alerts" all-clear —
      // a false negative during an outage, misconfiguration, or active
      // interference. We now report explicit COMPLETENESS metadata: every online
      // node is accounted for as ok / skipped / failed with a reason, and the
      // response carries a `partial` flag so the UI never presents a false zero.
      type NodeStatus = "ok" | "skipped" | "failed";
      const nodeReports: Array<{
        nodeId: string; nodeName: string; nodeIp: string; status: NodeStatus; reason?: string;
      }> = [];

      // SSRF guard: nodes whose stored address is unsafe/unroutable are recorded
      // as skipped (not silently dropped).
      const safeNodes: typeof onlineNodes = [];
      for (const node of onlineNodes) {
        if (isSafeNodeAddress(node.ip_address, node.port)) {
          safeNodes.push(node);
        } else {
          nodeReports.push({
            nodeId: node.id, nodeName: node.node_name, nodeIp: node.ip_address,
            status: "skipped", reason: "address failed SSRF/routability guard",
          });
        }
      }

      const fetchResults = await Promise.allSettled(
        safeNodes.map(async (node) => {
          // EX-007: bracket IPv6 literals for a valid URL.
          const hostSeg = node.ip_address.includes(":") && !node.ip_address.includes(".") && !node.ip_address.startsWith("[")
            ? `[${node.ip_address}]` : node.ip_address;
          // /api/cluster/alerts is the cluster-key-authenticated alert list
          // (nodeRegistry.ts). The old target, /api/alerts, is session/API-key
          // authenticated — every cluster-key fan-out got a 401, so the feed
          // showed permanent partial coverage with zero alerts.
          const url = `${clusterScheme()}://${hostSeg}:${node.port}/api/cluster/alerts?severity=critical,high&limit=20`;
          const response = await fetchWithTimeout(url, { headers: authHeaders }, 5_000);
          if (!response.ok) throw new Error(`HTTP ${response.status}`);
          const data = (await response.json()) as any[];
          return data.map((alert) => ({
            ...alert,
            nodeId: node.id,
            nodeName: node.node_name,
            nodeIp: node.ip_address,
          }));
        }),
      );

      const allAlerts: any[] = [];
      // allSettled preserves order, so result[i] ↔ safeNodes[i].
      fetchResults.forEach((result, i) => {
        const node = safeNodes[i];
        if (result.status === "fulfilled") {
          allAlerts.push(...result.value);
          nodeReports.push({
            nodeId: node.id, nodeName: node.node_name, nodeIp: node.ip_address, status: "ok",
          });
        } else {
          const reason = (result.reason as Error)?.message ?? "request failed";
          nodeReports.push({
            nodeId: node.id, nodeName: node.node_name, nodeIp: node.ip_address,
            status: "failed", reason,
          });
        }
      });

      // The manager's own alerts. Detection alerts are created HERE, on the
      // manager (realtime pipeline) — a "unified" feed built only from remote
      // fan-out was empty even with a working transport. The manager is
      // accounted for in coverage like any other node.
      try {
        const managerAlerts = await getLocalRecentAlerts(["critical", "high"], 20);
        allAlerts.push(
          ...managerAlerts.map((a) => ({ ...a, nodeId: "manager", nodeName: "manager", nodeIp: "local" })),
        );
        nodeReports.push({ nodeId: "manager", nodeName: "manager", nodeIp: "local", status: "ok" });
      } catch (e: any) {
        nodeReports.push({
          nodeId: "manager", nodeName: "manager", nodeIp: "local",
          status: "failed", reason: e?.message ?? "local alert query failed",
        });
      }

      // Sort by timestamp DESC, return top 100
      allAlerts.sort((a, b) => {
        const ta = new Date(a.timestamp ?? a.createdAt ?? 0).getTime();
        const tb = new Date(b.timestamp ?? b.createdAt ?? 0).getTime();
        return tb - ta;
      });

      const skippedNodes = nodeReports.filter((n) => n.status === "skipped").length;
      const failedNodes = nodeReports.filter((n) => n.status === "failed").length;
      const successfulNodes = nodeReports.filter((n) => n.status === "ok").length;
      const coverage = {
        // partial = at least one online node was not successfully queried, so an
        // empty/short alert list may NOT mean the fleet is clean.
        partial: skippedNodes + failedNodes > 0,
        // +1: the manager itself, accounted above alongside the cluster nodes.
        requestedNodes: onlineNodes.length + 1,
        queriedNodes: safeNodes.length + 1,
        successfulNodes,
        skippedNodes,
        failedNodes,
        nodes: nodeReports,
      };

      return res.json({ alerts: allAlerts.slice(0, 100), coverage });
    } catch (error: any) {
      log.error(`Error fetching fleet alerts: ${error?.message ?? String(error)}`, { stack: error?.stack });
      return res.status(500).json({ error: "Internal server error" });
    }
  });

  // GET /api/fleet/storage
  app.get("/api/fleet/storage", isAuthenticated, requireSuperAdmin, async (_req: any, res) => {
    try {
      // Short cache + recency bound: DISTINCT ON over the unbounded table
      // scanned every per-minute sample × 7 days just to find each node's
      // latest row. Nodes are polled every minute, so the last hour always
      // contains the latest sample for any live node; nodes silent for >1h
      // drop out, which is the correct reading for a "current storage" panel.
      const cache = CacheService.getInstance();
      const cached = cache.get<any>('query', 'fleet:storage');
      if (cached) return res.json(cached);
      const result = await db.execute(sql`
        SELECT DISTINCT ON (node_id)
          node_id,
          node_name,
          disk_used_gb,
          disk_total_gb,
          logs_total,
          sampled_at
        FROM node_metrics
        WHERE sampled_at > NOW() - INTERVAL '1 hour'
        ORDER BY node_id, sampled_at DESC
      `);

      const payload = result.rows.map((r: any) => ({
        nodeId: r.node_id,
        nodeName: r.node_name,
        diskUsedGb: r.disk_used_gb,
        diskTotalGb: r.disk_total_gb,
        logsTotal: r.logs_total,
        sampledAt: r.sampled_at,
      }));
      cache.set('query', 'fleet:storage', payload, 30_000);
      return res.json(payload);
    } catch (error: any) {
      log.error(`Error fetching fleet storage: ${error?.message ?? String(error)}`, { stack: error?.stack });
      return res.status(500).json({ error: "Internal server error" });
    }
  });

  // POST /api/fleet/nodes/:nodeId/ping
  // Gate on superadmin like every sibling route (and per this file's header
  // invariant): cluster_nodes is cross-tenant provider infrastructure with no
  // per-tenant column, so a tenant-scoped `admin` must not poll/act on an arbitrary
  // node. The inline ["admin","superadmin"] check let a tenant admin through — it
  // fanned an outbound pollNode() at any node and returned its sampled metrics
  // (disk/EPS/logs), leaking and acting on other tenants' fleet infra.
  app.post("/api/fleet/nodes/:nodeId/ping", isAuthenticated, requireSuperAdmin, async (req: any, res) => {
    try {
      const { nodeId } = req.params as { nodeId: string };

      // Look up the node in cluster_nodes
      const nodeResult = await db.execute(sql`
        SELECT id, node_name, node_type, ip_address, port
        FROM cluster_nodes
        WHERE id = ${nodeId}
        LIMIT 1
      `);

      const rows = nodeResult.rows as Array<{
        id: string;
        node_name: string;
        node_type: string;
        ip_address: string;
        port: number;
      }>;

      if (rows.length === 0) {
        return res.status(404).json({ error: "Node not found" });
      }

      const row = rows[0];
      // SSRF guard: pollNode fetches http://<ip>:<port>/… so refuse a stored
      // address that resolves to loopback/private/link-local/metadata space —
      // the same guard the /alerts fan-out applies (previously absent here).
      if (!isSafeNodeAddress(row.ip_address, row.port)) {
        return res.status(400).json({ error: "Node address is not a routable public host" });
      }
      await pollNode({
        id: row.id,
        name: row.node_name,
        type: row.node_type,
        ip: row.ip_address,
        port: row.port,
      });

      // Return the newly inserted metrics row
      const metricsResult = await db.execute(sql`
        SELECT *
        FROM node_metrics
        WHERE node_id = ${nodeId}
        ORDER BY sampled_at DESC
        LIMIT 1
      `);

      return res.json({ ok: true, metrics: metricsResult.rows[0] ?? null });
    } catch (error: any) {
      log.error(`Error pinging node: ${error?.message ?? String(error)}`, { stack: error?.stack });
      return res.status(500).json({ error: "Internal server error" });
    }
  });
}
