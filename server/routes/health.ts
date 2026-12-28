import { Request, Response } from 'express';
import { createChildLogger } from "../logger";
import { syslogCustodyReason, getNodeEarlyIntake } from '../cluster';
const healthLog = createChildLogger("health");
import { db, interactiveDb, isReplicaConfigured, isReplicaHealthy } from '../db';
import { sql } from 'drizzle-orm';
import { getIngestMetrics, isIngestReady, getCapacityState } from '../capacityMonitor';
import { getFleetIngestTotals } from '../cluster';
import { areRulesReady } from '../realtimePipeline';
import { readFileSync } from 'fs';
import { join } from 'path';

// Resolve VERSION from the working directory (the install/run root), NOT relative
// to this module: this file is bundled into dist/index.js, so an __dirname-relative
// path (`dist/../../VERSION` = <root>/../VERSION) misses in production and returned
// the stale '2.0.0' fallback. process.cwd()/VERSION is correct in both dev and prod
// (mirrors updateService.readCurrentVersion). INSTALL_DIR wins when set.
const _appVersion = (() => {
  const candidates = [
    ...(process.env.INSTALL_DIR ? [join(process.env.INSTALL_DIR, 'VERSION')] : []),
    join(process.cwd(), 'VERSION'),
  ];
  for (const c of candidates) {
    try { const v = readFileSync(c, 'utf8').trim(); if (v) return v; } catch { /* try next */ }
  }
  return '2.0.0';
})();

// The commit this server was built from (tools/write-build-info.cjs), or null
// when the build did not record one. Read once: it cannot change under a
// running process.
const _appBuild: { commit: string; dirty: boolean } | null = (() => {
  for (const root of [...(process.env.INSTALL_DIR ? [process.env.INSTALL_DIR] : []), process.cwd()]) {
    try {
      const info = JSON.parse(readFileSync(join(root, 'dist', 'build-info.json'), 'utf8'));
      if (typeof info?.commit === 'string' && /^[0-9a-f]{7,40}$/.test(info.commit)) return { commit: info.commit, dirty: info.dirty === true };
    } catch { /* try next */ }
  }
  return null;
})();

// Module-readiness cache. Tables either exist (drizzle-kit push applied the
// schema at install time) or they don't — the result never changes for the
// lifetime of the process, so refresh hourly at most.
const MODULE_CACHE_TTL_MS = 60 * 60 * 1000;
let _moduleCache: { at: number; modules: Record<string, 'ready' | 'degraded'> } | null = null;

async function getCachedModuleStatuses(): Promise<Record<string, 'ready' | 'degraded'>> {
  if (_moduleCache && Date.now() - _moduleCache.at < MODULE_CACHE_TTL_MS) {
    return _moduleCache.modules;
  }
  const tableChecks = await Promise.allSettled([
    interactiveDb.execute(sql`SELECT 1 FROM information_schema.tables WHERE table_name='scheduled_reports'`),
    interactiveDb.execute(sql`SELECT 1 FROM information_schema.tables WHERE table_name='data_export_webhooks'`),
    interactiveDb.execute(sql`SELECT 1 FROM information_schema.tables WHERE table_name='threat_hunts'`),
  ]);
  const tableExists = (result: PromiseSettledResult<any>) =>
    result.status === 'fulfilled' && (result.value?.rows?.length ?? result.value?.rowCount ?? 0) > 0;
  const modules: Record<string, 'ready' | 'degraded'> = {
    reportScheduler: tableExists(tableChecks[0]) ? 'ready' : 'degraded',
    dataExport:      tableExists(tableChecks[1]) ? 'ready' : 'degraded',
    threatHunting:   tableExists(tableChecks[2]) ? 'ready' : 'degraded',
  };
  _moduleCache = { at: Date.now(), modules };
  return modules;
}

/**
 * Build the full diagnostic picture: database reachability and latency, replica
 * topology, heap, module readiness and ingest state.
 *
 * Split out from healthCheck() because the two consumers need DIFFERENT amounts
 * of it. The unauthenticated probe publishes a deliberately minimal body (see
 * healthCheck); an operator diagnosing a sick node needs all of it. Computing it
 * in one place means the detailed view cannot drift from the status the probe
 * reports — they are the same object, not two calculations that agree by
 * coincidence.
 */
export interface DetailedHealth {
  status: 'healthy' | 'degraded';
  timestamp: string;
  uptime: number;
  version: string;
  /** The commit this server was built from; null when the build did not record one. */
  build: { commit: string; dirty: boolean } | null;
  environment: string;
  database: {
    status: string;
    responseTime: number;
    replica: { configured: boolean; healthy?: boolean };
  };
  memory: { used: number; total: number; external: number };
  modules: Record<string, 'ready' | 'degraded'>;
  ingest: any;
  /** What the syslog port received before a listener existed, and whether a listener has it (lib/syslogCustody.ts). */
  syslogEarlyIntake: unknown;
  responseTime: number;
}

async function buildHealthData(): Promise<DetailedHealth> {
  const startTime = Date.now();

  let dbStatus = 'healthy';
  let dbResponseTime = 0;
  try {
    const dbStart = Date.now();
    await interactiveDb.execute(sql`SELECT 1`);
    dbResponseTime = Date.now() - dbStart;
  } catch (error) {
    dbStatus = 'unhealthy';
    healthLog.error(`Health check - Database error: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
  }

  const memoryUsage = process.memoryUsage();
  const uptime = process.uptime();
  const modules = await getCachedModuleStatuses();

  // Ingest capacity block. A `spilling`/`backing_up` node is WORKING (draining
  // its durable spool/queue) — it must stay in the load balancer, so it does
  // NOT degrade the top-level status or the HTTP code. Only `critical` (active
  // loss / spool disk near full / deep queue not draining) is surfaced as a
  // degraded status; readiness is what pulls it from rotation.
  const ingest = getIngestMetrics();

  return {
    status: dbStatus === 'healthy'
      ? (ingest.state === 'critical' ? 'degraded' : 'healthy')
      : 'degraded',
    timestamp: new Date().toISOString(),
    uptime: Math.floor(uptime),
    version: _appVersion,
    build: _appBuild,
    environment: process.env.NODE_ENV || 'development',
    database: {
      status: dbStatus,
      responseTime: dbResponseTime,
      // Read-replica routing (Tier 2 HA). When a replica is configured but
      // unhealthy, reads have transparently failed over to the primary — the
      // node is still fully serving, so this never degrades overall status.
      replica: isReplicaConfigured()
        ? { configured: true, healthy: isReplicaHealthy() }
        : { configured: false },
    },
    memory: {
      used: Math.round(memoryUsage.heapUsed / 1024 / 1024),
      total: Math.round(memoryUsage.heapTotal / 1024 / 1024),
      external: Math.round(memoryUsage.external / 1024 / 1024),
    },
    modules,
    ingest,
    syslogEarlyIntake: getNodeEarlyIntake(),
    responseTime: Date.now() - startTime,
  };
}

/**
 * The operator's view: everything buildHealthData() computes.
 *
 * This exists because the diagnostics were previously calculated on EVERY probe
 * and then discarded — the public body carries only status and timestamp, and
 * the comment below it claimed the rest "remains available on /api/metrics".
 * It did not: /api/metrics reports ingest and pipeline throughput from a
 * different source and carries no database latency, replica topology, heap or
 * module readiness at all. So the fields an operator most wants when a node is
 * sick — is the DB slow, has the replica failed over, is a module degraded —
 * were computed several times a second and thrown away, reachable from nowhere.
 *
 * Admin-gated at the route, because this is exactly the recon detail the public
 * probe withholds. Always 200 when it can answer: this reports health, and an
 * unhealthy node still has a healthy answer to give about being unhealthy.
 * Returning 503 here would make a monitoring tool treat the diagnosis as an
 * outage of the diagnostic itself.
 */
export async function detailedHealthCheck(_req: Request, res: Response) {
  try {
    res.status(200).json(await memoisedHealthData());
  } catch (error) {
    healthLog.error(`Detailed health check error: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    res.status(503).json({
      status: 'unhealthy',
      timestamp: new Date().toISOString(),
      error: 'Health check failed',
      uptime: Math.floor(process.uptime()),
    });
  }
}

/**
 * Health check endpoint for monitoring and load balancers
 * Returns system status and basic metrics
 */
// The public probe is unauthenticated and un-rate-limited and each call ran
// SELECT 1 on the interactive pool: a probe flood was a pool drain. Share one
// build across all probes that land within HEALTH_PROBE_MEMO_MS.
const HEALTH_PROBE_MEMO_MS = 2000;
let healthMemo: { at: number; promise: Promise<DetailedHealth> } | null = null;
function memoisedHealthData(): Promise<DetailedHealth> {
  const now = Date.now();
  if (healthMemo && now - healthMemo.at < HEALTH_PROBE_MEMO_MS) return healthMemo.promise;
  const promise = buildHealthData();
  healthMemo = { at: now, promise };
  promise.catch(() => { if (healthMemo?.promise === promise) healthMemo = null; });
  return promise;
}

export async function healthCheck(req: Request, res: Response) {
  try {
    const healthData = await memoisedHealthData();

    // Set appropriate status code. Note: a healthy DB + spilling ingest stays 200
    // — the node is absorbing a burst durably, not failing. Only a DB failure or
    // ingest `critical` degrades to 503.
    const statusCode = healthData.status === 'healthy' ? 200 : 503;

    // F-013: /api/health is unauthenticated (registered before the auth middleware
    // so load balancers and orchestration can probe it without a session). Those
    // consumers only need the status + HTTP code, so the PUBLIC body is minimal —
    // it must NOT leak recon detail (exact version, environment tier, DB internals /
    // response time, replica topology, heap/memory, ingest metrics).
    //
    // The withheld detail is served by GET /api/health/detailed, admin-gated, from
    // the SAME buildHealthData() call this uses — so the two can never disagree.
    // (This previously pointed operators at /api/metrics, which does not carry any
    // of it: that route reports ingest and pipeline throughput from a different
    // source, with no database latency, replica state, heap or module readiness.
    // The diagnostics were computed on every probe and discarded.)
    res.status(statusCode).json({ status: healthData.status, timestamp: healthData.timestamp });

  } catch (error) {
    healthLog.error(`Health check error: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });

    res.status(503).json({
      status: 'unhealthy',
      timestamp: new Date().toISOString(),
      error: 'Health check failed',
      uptime: Math.floor(process.uptime())
    });
  }
}

/**
 * Readiness check for Kubernetes/container orchestration
 * Only returns 200 when the service is ready to serve traffic
 */
export async function readinessCheck(req: Request, res: Response) {
  try {
    // Test critical dependencies
    await interactiveDb.execute(sql`SELECT 1`);

    // Ingest readiness: pull this node out of rotation ONLY when capacity is
    // `critical` (active loss / spool disk near full / deep queue not draining).
    // A spilling or backing_up node stays ready — it's draining a durable burst
    // and evicting it would strand its backlog and shift load onto its peers.
    const state = getCapacityState();
    if (!isIngestReady(state)) {
      // `getIngestMetrics()` is THIS WORKER's view and the probe lands on
      // whichever worker the kernel picks, so a lone worker's `droppedTotal: 0`
      // reads as "nothing was lost" while a sibling sheds. Attach the node-wide
      // totals so the reason a node left rotation is diagnosable from the
      // response. Omitted in single-process mode, where the local view already
      // IS the node.
      const fleet = getFleetIngestTotals();
      // F-013 applies here too: the probe is unauthenticated, so the body is
      // status + reason only. The ingest and fleet detail is logged for the
      // operator and served by the admin-gated /api/health/detailed.
      healthLog.warn(`readiness: not ready (ingest_${state})`, { ingest: getIngestMetrics(), ...(fleet.available ? { fleet } : {}) });
      res.status(503).json({
        status: 'not_ready',
        reason: `ingest_${state}`,
        timestamp: new Date().toISOString(),
      });
      return;
    }

    // A node whose syslog port has received lines that no listener has taken
    // yet is not processing syslog: with workers the API can be answering while
    // the ingest worker is still starting (lib/syslogCustody.ts).
    const custody = syslogCustodyReason();
    if (custody) {
      res.status(503).json({ status: 'not_ready', reason: 'syslog_intake_starting', timestamp: new Date().toISOString() });
      return;
    }

    // F-001: never report ready before the built-in correlation rules are loaded.
    // On a fresh install the pipeline's rule cache starts empty and telemetry
    // accepted in that window is persisted but never correlated. Staying 503 keeps
    // the node out of LB rotation until detection content is live, so an event
    // sent "immediately after ready" is actually evaluated.
    if (!areRulesReady()) {
      res.status(503).json({
        status: 'not_ready',
        reason: 'rules_loading',
        timestamp: new Date().toISOString(),
      });
      return;
    }

    res.status(200).json({
      status: 'ready',
      timestamp: new Date().toISOString()
    });

  } catch (error) {
    healthLog.error(`Readiness check failed: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    
    res.status(503).json({
      status: 'not_ready',
      timestamp: new Date().toISOString(),
      error: 'Service unavailable'
    });
  }
}

/**
 * Liveness check for container orchestration
 * Returns 200 if the process is alive (even if degraded)
 */
export async function livenessCheck(req: Request, res: Response) {
  res.status(200).json({
    status: 'alive',
    timestamp: new Date().toISOString(),
  });
}