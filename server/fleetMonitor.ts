import { db } from "./db";
import { sql } from "drizzle-orm";
import { clusterCidrAllows } from "./lib/ssrfGuard";
import { clusterFetch, clusterScheme, type ClusterResponse } from "./lib/clusterTls";
import { createChildLogger } from "./logger";
import ipaddr from "ipaddr.js";

const log = createChildLogger("fleet-monitor");

// ── Table creation ─────────────────────────────────────────────────────────────

export async function ensureNodeMetricsTable(): Promise<void> {
  try {
    await db.execute(sql.raw(`
      CREATE TABLE IF NOT EXISTS node_metrics (
        id TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text,
        node_id TEXT NOT NULL,
        node_name TEXT NOT NULL,
        node_type TEXT NOT NULL,
        ip_address TEXT NOT NULL,
        port INTEGER NOT NULL,
        sampled_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        eps_current INTEGER NOT NULL DEFAULT 0,
        eps_1m_avg INTEGER NOT NULL DEFAULT 0,
        logs_total BIGINT NOT NULL DEFAULT 0,
        logs_last_hour INTEGER NOT NULL DEFAULT 0,
        alerts_critical INTEGER NOT NULL DEFAULT 0,
        alerts_high INTEGER NOT NULL DEFAULT 0,
        alerts_total_24h INTEGER NOT NULL DEFAULT 0,
        cpu_percent REAL DEFAULT NULL,
        ram_used_mb INTEGER DEFAULT NULL,
        ram_total_mb INTEGER DEFAULT NULL,
        disk_used_gb REAL DEFAULT NULL,
        disk_total_gb REAL DEFAULT NULL,
        is_online BOOLEAN NOT NULL DEFAULT true,
        response_ms INTEGER DEFAULT NULL,
        node_version TEXT DEFAULT NULL,
        error_message TEXT DEFAULT NULL
      )
    `));
    await db.execute(sql.raw(`
      CREATE INDEX IF NOT EXISTS node_metrics_node_sampled ON node_metrics(node_id, sampled_at DESC)
    `));
    // Bare sampled_at index for the 30s retention prune (DELETE ... WHERE
    // sampled_at < NOW() - 7 days). The (node_id, sampled_at) index above can't
    // serve a predicate on sampled_at alone, so every prune was a sequential
    // scan of the whole metrics table, twice a minute, forever.
    await db.execute(sql.raw(`
      CREATE INDEX IF NOT EXISTS idx_node_metrics_sampled_at ON node_metrics (sampled_at)
    `));
  } catch {
    // Tables already exist (created by drizzle-kit push) — no action needed
  }
}

// ── Types ──────────────────────────────────────────────────────────────────────

export interface FleetOverview {
  totalNodes: number;
  onlineNodes: number;
  totalEps: number;
  totalAlerts24h: number;
  totalCritical: number;
  totalLogsGb: number;
  nodes: Array<{
    nodeId: string;
    nodeName: string;
    nodeType: string;
    ipAddress: string;
    port: number;
    status: "online" | "offline" | "degraded";
    epsCurrent: number;
    alertsCritical: number;
    alertsHigh: number;
    alertsTotal24h: number;
    cpuPercent: number | null;
    ramUsedMb: number | null;
    ramTotalMb: number | null;
    diskUsedGb: number | null;
    diskTotalGb: number | null;
    responseMs: number | null;
    lastSeen: string;
    version: string | null;
  }>;
}

// ── Fetch helper with AbortController timeout ──────────────────────────────────

async function fetchWithTimeout(
  url: string,
  options: RequestInit,
  timeoutMs: number,
): Promise<ClusterResponse> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    // EX-003: node polling uses the shared cluster transport.
    return await clusterFetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

// ── Poll a single node ─────────────────────────────────────────────────────────

interface NodeDescriptor {
  id: string;
  name: string;
  type: string;
  ip: string;
  port: number;
}

// Validates that a node IP/port is safe to connect to.
// The manager node polls itself (localhost) and is exempted.
// All other nodes must use a numeric IP in a valid port range and must not
// target the cloud metadata endpoint.
function isValidNodeAddress(ip: string, port: number): boolean {
  if (!Number.isInteger(port) || port < 1 || port > 65535) return false;
  let h = (ip ?? "").toLowerCase();
  if (h === "metadata.google.internal") return false;
  if (/^::ffff:/i.test(h)) return false;
  if (/^\d+$/.test(h) || /^0x[0-9a-f]+$/i.test(h)) return false;
  // Canonicalize a parseable IP before the string blocklist runs. Otherwise a
  // fully-expanded IPv6 loopback/ULA (e.g. 0:0:0:0:0:0:0:1) sails past the
  // compressed-form patterns below (^::1$ / ^fc../ ^fd..) while still matching
  // the permissive ^[\da-fA-F:]+$ accept — an internal-address SSRF. ipaddr's
  // range() classifies both IPv4 and IPv6 canonically, so reject anything that
  // isn't ordinary global unicast (loopback, private, link-local, ULA, CGNAT,
  // reserved, multicast, unspecified, teredo/6to4/mapped tunnels).
  {
    const stripped = h.replace(/^\[|\]$/g, "");
    // EX-004: operator-approved private CIDRs bypass the private/unicast-only
    // rejection so the documented private topology is manageable — metadata /
    // link-local are never re-permitted.
    if (!/^169\.254\./.test(stripped) && !/^fe80:/i.test(stripped) && !/^fe[89ab][0-9a-f]:/i.test(stripped) && clusterCidrAllows(stripped)) return true;
    try {
      if (ipaddr.isValid(stripped)) {
        const addr = ipaddr.process(stripped); // maps IPv4-in-IPv6 → IPv4
        if (addr.range() !== "unicast") return false;
        h = addr.toString().toLowerCase(); // compressed canonical form
      }
    } catch { /* not a parseable IP — the numeric-IP requirement below rejects it */ }
  }
  const BLOCKED = [
    /^127\./, /^10\./, /^192\.168\./,
    /^172\.(1[6-9]|2\d|3[01])\./,
    /^169\.254\./,
    /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./,
    /^0\.0\.0\.0$/,
    /^::1$/, /^fc[0-9a-f]{2}:/i, /^fd[0-9a-f]{2}:/i, /^fe80:/i,
  ];
  if (BLOCKED.some((r) => r.test(h))) return false;
  // Require numeric IPv4 or IPv6 — block arbitrary hostnames
  const isIPv4 = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(ip);
  const isIPv6 = /^[\da-fA-F:]+$/.test(ip) || /^\[[\da-fA-F:]+\]$/.test(ip);
  return isIPv4 || isIPv6;
}

export async function pollNode(node: NodeDescriptor): Promise<void> {
  // Allow localhost only for the built-in manager self-poll; DB-sourced nodes
  // must pass the address validator to prevent SSRF via cluster_nodes table.
  if (node.id !== "manager" && !isValidNodeAddress(node.ip, node.port)) {
    log.warn("Skipping poll for node with invalid/dangerous address", {
      nodeId: node.id, ip: node.ip, port: node.port,
    });
    return;
  }
  // EX-007: bracket IPv6 literals — `http://2001:db8::1:5000` is an invalid URL
  // (ERR_INVALID_URL); it must be `http://[2001:db8::1]:5000`.
  const hostSeg = node.ip.includes(":") && !node.ip.includes(".") && !node.ip.startsWith("[")
    ? `[${node.ip}]` : node.ip;
  const base = `${clusterScheme()}://${hostSeg}:${node.port}`;
  const clusterKey = process.env.CLUSTER_KEY ?? "";
  // In standalone mode (no CLUSTER_KEY), only poll /api/health — the protected
  // endpoints require cluster auth which isn't available without a key.
  const hasClusterKey = clusterKey.length > 0;
  const authHeaders: Record<string, string> = hasClusterKey ? { "x-cluster-key": clusterKey } : {};

  const startMs = Date.now();

  const protectedFetch = (url: string) =>
    hasClusterKey
      ? fetchWithTimeout(url, { headers: authHeaders }, 8_000)
          .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`))))
      : Promise.reject(new Error("standalone mode — cluster key not set"));

  const [healthResult, gateResult, statsResult] = await Promise.allSettled([
    fetchWithTimeout(`${base}/api/health`, {}, 8_000)
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`)))),
    protectedFetch(`${base}/api/system/gate-stats`),
    protectedFetch(`${base}/api/stats/summary`),
  ]);

  const responseMs = Date.now() - startMs;

  let isOnline =
    healthResult.status === "fulfilled" ||
    gateResult.status === "fulfilled" ||
    statsResult.status === "fulfilled";

  // Record reasons whenever ANY sub-fetch failed, not only when all three did.
  // isOnline is an OR, so a node reachable on one endpoint but failing another
  // stays online — and if errorMessage were only set when fully offline, the
  // "degraded" state (is_online && error_message) in getFleetOverview would be
  // unreachable and a partially-failing node would show as fully "online".
  const reasons: string[] = [];
  if (healthResult.status === "rejected") reasons.push((healthResult.reason as Error)?.message ?? "health failed");
  // In standalone mode (no cluster key) the protected endpoints are deliberately
  // NOT polled (protectedFetch rejects immediately), so their "failure" is not a
  // degradation signal — counting it made a fully-healthy single-node manager
  // show as "degraded". Only treat protected-fetch rejections as errors when a
  // cluster key is configured and the poll was genuinely attempted.
  if (hasClusterKey) {
    if (gateResult.status === "rejected") reasons.push((gateResult.reason as Error)?.message ?? "gate-stats failed");
    if (statsResult.status === "rejected") reasons.push((statsResult.reason as Error)?.message ?? "stats failed");
  }
  let errorMessage: string | null = reasons.length ? reasons.join("; ") : null;

  const health = healthResult.status === "fulfilled" ? (healthResult.value as any) : null;
  const gate = gateResult.status === "fulfilled" ? (gateResult.value as any) : null;
  const stats = statsResult.status === "fulfilled" ? (statsResult.value as any) : null;

  // If HTTP poll failed, fall back to cluster_nodes heartbeat data.
  // A node that recently sent a heartbeat (within 90s) is still "online"
  // even if direct HTTP isn't reachable (e.g. different network segment).
  let heartbeatEps = 0;
  if (!isOnline && node.id !== "manager") {
    const hbResult = await db.execute(sql`
      SELECT status, eps_current, last_heartbeat
      FROM cluster_nodes
      WHERE id = ${node.id}
        AND status = 'online'
        AND last_heartbeat > NOW() - INTERVAL '90 seconds'
      LIMIT 1
    `);
    if (hbResult.rows.length > 0) {
      const hb = hbResult.rows[0] as { status: string; eps_current: number; last_heartbeat: string };
      isOnline = true;
      heartbeatEps = hb.eps_current;
      // Reachable only via heartbeat, not direct HTTP — that's a genuinely
      // degraded node, so keep a reason rather than clearing it to null.
      errorMessage = "direct HTTP unreachable; heartbeat-only";
    }
  }

  await db.execute(sql`
    INSERT INTO node_metrics (
      id,
      node_id,
      node_name,
      node_type,
      ip_address,
      port,
      sampled_at,
      eps_current,
      eps_1m_avg,
      logs_total,
      logs_last_hour,
      alerts_critical,
      alerts_high,
      alerts_total_24h,
      cpu_percent,
      ram_used_mb,
      ram_total_mb,
      disk_used_gb,
      disk_total_gb,
      is_online,
      response_ms,
      node_version,
      error_message
    ) VALUES (
      gen_random_uuid()::text,
      ${node.id},
      ${node.name},
      ${node.type},
      ${node.ip},
      ${node.port},
      NOW(),
      ${gate?.epsCurrentWindow ?? heartbeatEps},
      ${gate?.epsCurrentWindow ?? heartbeatEps},
      ${gate?.accepted ?? 0},
      ${0},
      ${stats?.alertsCritical ?? 0},
      ${stats?.alertsHigh ?? 0},
      ${stats?.alertsTotal24h ?? 0},
      ${null},
      ${null},
      ${null},
      ${stats?.logStorageGb ?? null},
      ${null},
      ${isOnline},
      ${isOnline ? responseMs : null},
      ${health?.version ?? null},
      ${errorMessage}
    )
  `);
}

// ── Background polling cycle ───────────────────────────────────────────────────

const POLL_INTERVAL_MS = 30_000;
let monitorTimer: NodeJS.Timeout | null = null;
let monitorStopped = false;

export async function startFleetMonitor(): Promise<void> {
  // Double-start / re-arm-after-stop guard must be checked BEFORE the await —
  // otherwise two concurrent starts both pass it and spawn two polling loops.
  if (monitorTimer) return;
  monitorStopped = false;
  await ensureNodeMetricsTable();
  if (monitorTimer) return;

  async function cycle() {
    try {
      // Fetch all non-offline cluster nodes (cap at 200 to prevent runaway polls)
      const result = await db.execute(sql`
        SELECT id, node_name, node_type, ip_address, port
        FROM cluster_nodes
        WHERE status != 'offline'
        LIMIT 200
      `);

      const nodes: NodeDescriptor[] = (
        result.rows as Array<{
          id: string;
          node_name: string;
          node_type: string;
          ip_address: string;
          port: number;
        }>
      ).map((r) => ({
        id: r.id,
        name: r.node_name,
        type: r.node_type,
        ip: r.ip_address,
        port: r.port,
      }));

      // Add local manager node
      const managerPort = parseInt(process.env.PORT ?? "5000", 10);
      const managerNode: NodeDescriptor = {
        id: "manager",
        name: "manager",
        type: "manager",
        ip: process.env.MANAGER_IP ?? "localhost",
        port: managerPort,
      };
      nodes.push(managerNode);

      // Poll all nodes concurrently
      await Promise.allSettled(nodes.map((node) => pollNode(node)));

      // Prune old metrics (older than 7 days)
      await db.execute(sql`
        DELETE FROM node_metrics WHERE sampled_at < NOW() - INTERVAL '7 days'
      `);
    } catch (err) {
      const _e = err as any;
      const _c = _e?.cause?.message ?? '';
      log.error(`[fleet-monitor] Cycle error: ${_e?.message ?? String(err)}${_c ? ` | cause: ${_c}` : ''}`, { stack: _e?.stack });
    }

    // Don't re-arm if stop() ran while this cycle (already fired, so clearTimeout
    // was a no-op) was in flight — otherwise the monitor keeps polling forever
    // after shutdown.
    if (monitorStopped) return;
    monitorTimer = setTimeout(cycle, POLL_INTERVAL_MS);
    monitorTimer.unref();
  }

  monitorTimer = setTimeout(cycle, 5_000).unref(); // first run after 5s
  log.info("[fleet-monitor] Fleet monitor started (30s interval)");
}

export function stopFleetMonitor(): void {
  monitorStopped = true;
  if (monitorTimer) {
    clearTimeout(monitorTimer);
    monitorTimer = null;
  }
}

// ── getFleetOverview ───────────────────────────────────────────────────────────

export async function getFleetOverview(): Promise<FleetOverview> {
  // Get latest metrics per node
  const metricsResult = await db.execute(sql`
    SELECT DISTINCT ON (node_id)
      node_id,
      node_name,
      node_type,
      ip_address,
      port,
      is_online,
      eps_current,
      alerts_critical,
      alerts_high,
      alerts_total_24h,
      cpu_percent,
      ram_used_mb,
      ram_total_mb,
      disk_used_gb,
      disk_total_gb,
      response_ms,
      sampled_at,
      node_version,
      error_message
    FROM node_metrics
    ORDER BY node_id, sampled_at DESC
  `);

  const metricRows = metricsResult.rows as Array<{
    node_id: string;
    node_name: string;
    node_type: string;
    ip_address: string;
    port: number;
    is_online: boolean;
    eps_current: number;
    alerts_critical: number;
    alerts_high: number;
    alerts_total_24h: number;
    cpu_percent: number | null;
    ram_used_mb: number | null;
    ram_total_mb: number | null;
    disk_used_gb: number | null;
    disk_total_gb: number | null;
    response_ms: number | null;
    sampled_at: string;
    node_version: string | null;
    error_message: string | null;
  }>;

  // Also fetch all cluster_nodes to include nodes not yet polled
  const clusterResult = await db.execute(sql`
    SELECT id, node_name, node_type, ip_address, port, status
    FROM cluster_nodes
    LIMIT 200
  `);

  const clusterRows = clusterResult.rows as Array<{
    id: string;
    node_name: string;
    node_type: string;
    ip_address: string;
    port: number;
    status: string;
  }>;

  // Build a map from node_id to latest metrics
  const metricsMap = new Map(metricRows.map((r) => [r.node_id, r]));

  // Merge: start with cluster nodes, then overlay metrics
  const seenIds = new Set<string>();
  const nodeList: FleetOverview["nodes"] = [];

  for (const cn of clusterRows) {
    seenIds.add(cn.id);
    const m = metricsMap.get(cn.id);
    if (m) {
      const status: "online" | "offline" | "degraded" = m.is_online
        ? m.error_message
          ? "degraded"
          : "online"
        : "offline";
      nodeList.push({
        nodeId: cn.id,
        nodeName: m.node_name,
        nodeType: m.node_type,
        ipAddress: m.ip_address,
        port: m.port,
        status,
        epsCurrent: m.eps_current,
        alertsCritical: m.alerts_critical,
        alertsHigh: m.alerts_high,
        alertsTotal24h: m.alerts_total_24h,
        cpuPercent: m.cpu_percent,
        ramUsedMb: m.ram_used_mb,
        ramTotalMb: m.ram_total_mb,
        diskUsedGb: m.disk_used_gb,
        diskTotalGb: m.disk_total_gb,
        responseMs: m.response_ms,
        lastSeen: m.sampled_at,
        version: m.node_version,
      });
    } else {
      // Node registered but never polled
      const status: "online" | "offline" | "degraded" =
        cn.status === "offline" ? "offline" : "online";
      nodeList.push({
        nodeId: cn.id,
        nodeName: cn.node_name,
        nodeType: cn.node_type,
        ipAddress: cn.ip_address,
        port: cn.port,
        status,
        epsCurrent: 0,
        alertsCritical: 0,
        alertsHigh: 0,
        alertsTotal24h: 0,
        cpuPercent: null,
        ramUsedMb: null,
        ramTotalMb: null,
        diskUsedGb: null,
        diskTotalGb: null,
        responseMs: null,
        lastSeen: new Date(0).toISOString(),
        version: null,
      });
    }
  }

  // Also include manager node metrics if present (id="manager")
  const managerMetrics = metricsMap.get("manager");
  if (managerMetrics && !seenIds.has("manager")) {
    const status: "online" | "offline" | "degraded" = managerMetrics.is_online
      ? managerMetrics.error_message
        ? "degraded"
        : "online"
      : "offline";
    nodeList.push({
      nodeId: "manager",
      nodeName: managerMetrics.node_name,
      nodeType: managerMetrics.node_type,
      ipAddress: managerMetrics.ip_address,
      port: managerMetrics.port,
      status,
      epsCurrent: managerMetrics.eps_current,
      alertsCritical: managerMetrics.alerts_critical,
      alertsHigh: managerMetrics.alerts_high,
      alertsTotal24h: managerMetrics.alerts_total_24h,
      cpuPercent: managerMetrics.cpu_percent,
      ramUsedMb: managerMetrics.ram_used_mb,
      ramTotalMb: managerMetrics.ram_total_mb,
      diskUsedGb: managerMetrics.disk_used_gb,
      diskTotalGb: managerMetrics.disk_total_gb,
      responseMs: managerMetrics.response_ms,
      lastSeen: managerMetrics.sampled_at,
      version: managerMetrics.node_version,
    });
  }

  const totalNodes = nodeList.length;
  const onlineNodes = nodeList.filter((n) => n.status !== "offline").length;
  const totalEps = nodeList.reduce((acc, n) => acc + n.epsCurrent, 0);
  const totalAlerts24h = nodeList.reduce((acc, n) => acc + n.alertsTotal24h, 0);
  const totalCritical = nodeList.reduce((acc, n) => acc + n.alertsCritical, 0);
  const totalLogsGb = nodeList.reduce((acc, n) => acc + (n.diskUsedGb ?? 0), 0);

  return {
    totalNodes,
    onlineNodes,
    totalEps,
    totalAlerts24h,
    totalCritical,
    totalLogsGb,
    nodes: nodeList,
  };
}
