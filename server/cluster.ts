/**
 * ExSIEM Cluster Manager
 *
 * Enables vertical scaling (use all CPU cores on one machine) and serves as
 * the foundation for horizontal scaling (many machines behind a load balancer).
 *
 * How it works:
 *   - The PRIMARY PROCESS forks N worker processes (default: os.cpus().length in
 *     production, 1 in development)
 *   - Each WORKER runs the complete Express + syslog server
 *   - TCP:  The OS kernel load-balances new TCP connections across workers
 *   - UDP:  SO_REUSEPORT lets each worker bind the same UDP port; Linux kernel
 *           distributes datagrams by source IP hash (same sender always hits same worker)
 *   - PostgreSQL sessions are shared via the database session store, so any
 *     request from any worker can serve any authenticated session
 *
 * Scaling tiers:
 *   Tier 1 (< 10K EPS):   Single worker, basic CPU AI model (Ollama)
 *   Tier 2 (< 100K EPS):  CLUSTER_WORKERS = os.cpus().length on one server
 *   Tier 3 (< 1M EPS):    Multiple servers behind a load balancer, each with
 *                          CLUSTER_WORKERS workers and local GPU (Ollama/vLLM)
 *   Tier 4 (> 1M EPS):    Dedicated GPU inference cluster + many ingest nodes;
 *                          PostgreSQL read replicas for query offload
 *
 * Configuration:
 *   CLUSTER_WORKERS   Number of worker processes.
 *                     0 or unset → auto (os.cpus().length in prod, 1 in dev)
 *                     1          → single-process mode (no cluster overhead)
 *   NODE_ENV          "production" enables auto cluster; dev defaults to 1 worker
 */

import cluster from "cluster";
import { createChildLogger } from "./logger";
const clusterLog = createChildLogger("cluster");
import os from "os";
import { getRegisteredGateStats } from "./gateStatsRegistry";

const isPrimary = cluster.isPrimary;
const WORKER_COUNT = resolveWorkerCount();

function resolveWorkerCount(): number {
  const env = parseInt(process.env.CLUSTER_WORKERS ?? "0", 10);
  if (env > 0) return env;
  if (process.env.NODE_ENV === "production") return os.cpus().length;
  return 1; // development: single process for easier debugging
}

/**
 * Export the resolved worker count so other modules can adjust pool sizes.
 * Each worker should use DB_POOL_MAX / CLUSTER_WORKERS connections to avoid
 * exhausting PostgreSQL's max_connections.
 */
export const RESOLVED_WORKER_COUNT = WORKER_COUNT;

/**
 * Returns true if this process is the cluster primary (or cluster is disabled).
 */
export function isPrimaryProcess(): boolean {
  return isPrimary || WORKER_COUNT <= 1;
}

/**
 * Returns the worker ID (1-based) or 0 for the primary / single-process mode.
 */
export function workerId(): number {
  if (!cluster.worker) return 0;
  return cluster.worker.id;
}

/**
 * Start the cluster.
 *
 * If WORKER_COUNT === 1 the callback is called directly in this process.
 * If WORKER_COUNT > 1 the primary forks workers and monitors them;
 * the callback is called in each worker process only.
 */
export function startCluster(startServer: () => Promise<void>): void {
  if (WORKER_COUNT <= 1) {
    // Single-process mode — run directly
    clusterLog.info("[Cluster] Single-process mode (CLUSTER_WORKERS=1)");
    startServer().catch(err => {
      clusterLog.error(`[Cluster] Server startup failed: ${(err as any)?.message ?? String((err as any))}`, { stack: (err as any)?.stack });
      process.exit(1);
    });
    return;
  }

  if (isPrimary) {
    clusterLog.info(`[Cluster] Primary PID=${process.pid} — forking ${WORKER_COUNT} workers`);
    clusterLog.info(`[Cluster] Per-worker DB pool = ${Math.max(2, Math.floor(50 / WORKER_COUNT))} connections`);

    for (let i = 0; i < WORKER_COUNT; i++) {
      const w = cluster.fork({ WORKER_INDEX: String(i + 1) });
      clusterLog.info(`[Cluster] Spawned worker ${w.id} (PID=${w.process.pid})`);
    }

    // Track restart attempts per worker for exponential back-off.
    // If a worker crashes more than MAX_RESTARTS times in RESTART_WINDOW_MS it
    // is considered broken and is not re-spawned (prevents infinite crash loops).
    const MAX_RESTARTS = 5;
    const RESTART_WINDOW_MS = 60_000; // 1 minute
    const restartHistory = new Map<number, number[]>(); // workerId → timestamps

    cluster.on("exit", (worker, code, signal) => {
      const reason = signal ?? `exit code ${code}`;
      clusterLog.warn(`[Cluster] Worker ${worker.id} (PID=${worker.process.pid}) died — ${reason}.`);

      // Voluntary clean exits (e.g. SIGTERM during graceful shutdown) — don't respawn
      if (signal === "SIGTERM" || code === 0) {
        clusterLog.info(`[Cluster] Worker ${worker.id} exited cleanly — not respawning`);
        return;
      }

      const now = Date.now();
      const history = (restartHistory.get(worker.id) ?? []).filter(t => now - t < RESTART_WINDOW_MS);
      history.push(now);
      restartHistory.set(worker.id, history);

      if (history.length > MAX_RESTARTS) {
        clusterLog.error(
          `[Cluster] Worker ${worker.id} crashed ${history.length} times in ${RESTART_WINDOW_MS / 1000}s — ` +
          `giving up to prevent crash loop. Reduce CLUSTER_WORKERS or fix the startup error.`
        );
        return;
      }

      // Exponential back-off: 1s, 2s, 4s, 8s, 16s
      const delayMs = Math.min(1000 * Math.pow(2, history.length - 1), 16_000);
      clusterLog.info(`[Cluster] Respawning worker ${worker.id} in ${delayMs}ms (attempt ${history.length}/${MAX_RESTARTS})...`);
      setTimeout(() => {
        const replacement = cluster.fork({ WORKER_INDEX: String(worker.id) });
        clusterLog.info(`[Cluster] Replaced worker ${worker.id} with new worker ${replacement.id} (PID=${replacement.process.pid})`);
      }, delayMs);
    });

    cluster.on("online", (worker) => {
      clusterLog.info(`[Cluster] Worker ${worker.id} is online`);
    });

    // Primary process: just monitor workers, don't start the HTTP server
    setupPrimaryMetrics();
    return;
  }

  // Worker process
  clusterLog.info(`[Cluster] Worker ${cluster.worker!.id} (PID=${process.pid}) starting...`);
  startServer().catch(err => {
    clusterLog.error(`[Cluster] Worker ${cluster.worker!.id} startup failed: ${(err as any)?.message ?? String(err)}`, { stack: (err as any)?.stack });
    process.exit(1);
  });
}

// ── Primary metrics aggregator ────────────────────────────────────────────────
// Collects EPS stats from each worker via IPC and exposes aggregated totals.
// Workers send their batchWriter stats every 5 seconds.

interface WorkerStats {
  workerId: number;
  pid: number;
  eps: number;
  peakEps: number;
  totalEnqueued: number;
  totalWritten: number;
  totalDropped: number;
  memoryMB: number;
  uptime: number;
  lastSeen: number;
  // Gate stats per worker
  gateTotal: number;
  gateStored: number;
  gateDroppedNoise: number;
  gateDroppedTenantRule: number;
  gateDroppedLowScore: number;
  gateDroppedDuplicate: number;
  gateDroppedRateLimit: number;
  gateDroppedAI: number;
  gateAiClassified: number;
}

const workerStats = new Map<number, WorkerStats>();

function setupPrimaryMetrics(): void {
  cluster.on("message", (worker, msg: any) => {
    // v13 QA #7: license activation only updated the cache of the worker
    // handling the /api/license/activate request. Other cluster workers
    // kept the stale "no license" cache and rejected EVERY log with
    // 402 Payment Required until they hit the 5-min TTL. Broadcast the
    // invalidation to all live workers so they re-read on next request.
    if (msg?.type === "LICENSE_CACHE_INVALIDATE") {
      for (const id in cluster.workers) {
        const w = cluster.workers[id];
        if (w && w.process.pid !== worker.process.pid) {
          try { w.send({ type: "LICENSE_CACHE_INVALIDATE" }); } catch { /* worker dying */ }
        }
      }
      return;
    }
    if (msg?.type === "WORKER_STATS") {
      workerStats.set(worker.id, {
        workerId: worker.id,
        pid: worker.process.pid!,
        eps: msg.eps,
        peakEps: msg.peakEps,
        totalEnqueued: msg.totalEnqueued,
        totalWritten: msg.totalWritten,
        totalDropped: msg.totalDropped,
        memoryMB: msg.memoryMB,
        uptime: msg.uptime,
        lastSeen: Date.now(),
        gateTotal: msg.gateTotal ?? 0,
        gateStored: msg.gateStored ?? 0,
        gateDroppedNoise: msg.gateDroppedNoise ?? 0,
        gateDroppedTenantRule: msg.gateDroppedTenantRule ?? 0,
        gateDroppedLowScore: msg.gateDroppedLowScore ?? 0,
        gateDroppedDuplicate: msg.gateDroppedDuplicate ?? 0,
        gateDroppedRateLimit: msg.gateDroppedRateLimit ?? 0,
        gateDroppedAI: msg.gateDroppedAI ?? 0,
        gateAiClassified: msg.gateAiClassified ?? 0,
      });
    }
  });

  // Periodically log aggregated stats when EPS > 0.
  // Handle stored so it can be cleared on graceful shutdown.
  const _statsTimer = setInterval(() => {
    const stats = Array.from(workerStats.values());
    if (stats.length === 0) return;
    const totalEps = stats.reduce((s, w) => s + w.eps, 0);
    const totalWritten = stats.reduce((s, w) => s + w.totalWritten, 0);
    if (totalEps > 1000) {
      clusterLog.info(
        `[Cluster] Total EPS=${totalEps.toLocaleString()} across ${stats.length} workers | ` +
        `Written=${totalWritten.toLocaleString()}`
      );
    }
  }, 10_000);
  // Unref so this timer does not prevent Node from exiting during tests.
  _statsTimer.unref();
}

/**
 * Called from each worker's server every 5 seconds.
 * Sends batchWriter stats to the primary for aggregation.
 */
export function reportWorkerStats(stats: {
  eps: number; peakEps: number; totalEnqueued: number;
  totalWritten: number; totalDropped: number;
}): void {
  if (!cluster.worker) return; // single-process mode: no IPC needed
  const mem = process.memoryUsage();
  // Read gate stats via registry (avoids require() on a top-level-await module)
  let gateSnap: any = {};
  try {
    const g = getRegisteredGateStats() as any;
    if (g?.total !== undefined) {
      gateSnap = {
        gateTotal: g.total, gateStored: g.stored,
        gateDroppedNoise: g.droppedNoise, gateDroppedTenantRule: g.droppedTenantRule,
        gateDroppedLowScore: g.droppedLowScore, gateDroppedDuplicate: g.droppedDuplicate,
        gateDroppedRateLimit: g.droppedRateLimit, gateDroppedAI: g.droppedAI,
        gateAiClassified: g.aiClassified,
      };
    }
  } catch { /* gate not loaded yet */ }
  process.send?.({
    type: "WORKER_STATS",
    ...stats,
    ...gateSnap,
    memoryMB: Math.round(mem.heapUsed / 1024 / 1024),
    uptime: Math.floor(process.uptime()),
  });
}

/**
 * Returns aggregated stats across all known workers.
 * Only meaningful in the primary process; in workers returns this worker's data.
 */
export function getClusterStats(): {
  workers: WorkerStats[];
  totalEps: number;
  totalPeakEps: number;
  totalWritten: number;
  totalDropped: number;
  workerCount: number;
  configuredWorkers: number;
  gate: Record<string, number>;
} {
  const workers = Array.from(workerStats.values())
    .filter(w => Date.now() - w.lastSeen < 15_000); // exclude stale workers

  const sum = (f: keyof WorkerStats) => workers.reduce((s, w) => s + ((w[f] as number) || 0), 0);
  return {
    workers,
    totalEps:          sum('eps'),
    totalPeakEps:      sum('peakEps'),
    totalWritten:      sum('totalWritten'),
    totalDropped:      sum('totalDropped'),
    workerCount:       workers.length,
    configuredWorkers: WORKER_COUNT,
    gate: {
      total:              sum('gateTotal'),
      stored:             sum('gateStored'),
      droppedNoise:       sum('gateDroppedNoise'),
      droppedTenantRule:  sum('gateDroppedTenantRule'),
      droppedLowScore:    sum('gateDroppedLowScore'),
      droppedDuplicate:   sum('gateDroppedDuplicate'),
      droppedRateLimit:   sum('gateDroppedRateLimit'),
      droppedAI:          sum('gateDroppedAI'),
      aiClassified:       sum('gateAiClassified'),
    },
  };
}
