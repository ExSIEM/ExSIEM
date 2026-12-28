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
 *
 * #StumpIndustriesLLC;)
 */

import { localHealthFacts, mergeHealthFacts, sanitiseHealthFacts, summariseNodeHealth, type NodeHealthSummary } from "./nodeHealth";
import cluster from "cluster";
import { createChildLogger } from "./logger";
import { sendToWorker, absorbWorkerErrors } from "./clusterSend";
import { getEarlyIntakeStats } from "./syslogEarlyIntake";
import { syslogCustodyPending, custodyFromPrimary, type EarlyIntakeView } from "./lib/syslogCustody";
const clusterLog = createChildLogger("cluster");
import os from "os";
import v8 from "v8";
import { getRegisteredGateStats } from "./gateStatsRegistry";
import { allLimiters, getLimiter, foldReports, type KeyReport, type ClusterKeyState } from "./clusterRateLimiter";

const isPrimary = cluster.isPrimary;
const WORKER_COUNT = resolveWorkerCount();

// Distinct exit code a worker uses when it recycles ITSELF for memory pressure
// (see startHeapGuard). The primary treats this as a planned rolling restart:
// respawn immediately, with no crash-loop penalty — it is not a failure.
const EXIT_HEAP_RECYCLE = 12;

// Exit code a planned (heap-recycle) shutdown should end with. Set by the heap
// guard before it raises SIGTERM on itself; read by the worker's graceful
// shutdown in server/index.ts at its clean exit, so the flush/spill path runs
// AND the primary still sees EXIT_HEAP_RECYCLE (respawn, no crash penalty).
let _plannedExitCode: number | undefined;
export function requestPlannedExit(code: number): void { _plannedExitCode = code; }
export function plannedExitCode(): number | undefined { return _plannedExitCode; }

/**
 * Per-worker heap watchdog (runs inside each worker). Node caps every worker's
 * V8 old-space at ~2 GB regardless of how much RAM the host has, so ANY slow
 * leak eventually crashes the worker with "JavaScript heap out of memory". If
 * enough workers crash fast enough the primary gives up forking and the whole
 * app goes blank. This turns that hard failure into a graceful rolling restart:
 * when heapUsed crosses WORKER_HEAP_RECYCLE_PCT of the limit, the worker exits
 * with EXIT_HEAP_RECYCLE so the primary spawns a fresh replacement — service
 * continues on the other workers throughout. It is a safety net, not a licence
 * to leak; real leaks still get fixed, but no unknown future leak can ever take
 * the platform permanently offline. Disable with WORKER_HEAP_RECYCLE_PCT=0.
 */
function startHeapGuard(): void {
  const pct = parseFloat(process.env.WORKER_HEAP_RECYCLE_PCT ?? "0.85");
  if (!(pct > 0 && pct < 1)) return; // disabled / misconfigured → no guard
  const limit = v8.getHeapStatistics().heap_size_limit;
  if (!limit || limit <= 0) return;
  const threshold = limit * pct;
  const CHECK_MS = 30_000;
  const MIN_UPTIME_S = 60; // never recycle a just-started worker
  let recycling = false;
  // Stagger checks across workers so a fleet-wide leak doesn't recycle every
  // worker in the same instant (which would briefly drop all capacity at once).
  const slot = Math.max(0, workerId() - 1);
  const initialDelay = 5_000 + Math.round((CHECK_MS * slot) / Math.max(1, WORKER_COUNT));
  const arm = () => {
    const t = setInterval(() => {
      if (recycling) return;
      if (process.uptime() < MIN_UPTIME_S) return;
      const used = process.memoryUsage().heapUsed;
      if (used > threshold) {
        recycling = true;
        clusterLog.error(
          `[Cluster] Worker ${workerId()} heap ${Math.round(used / 1048576)}MB exceeds ` +
          `${Math.round(pct * 100)}% of the ${Math.round(limit / 1048576)}MB V8 limit — ` +
          `recycling gracefully before OOM (planned restart, service stays up)`
        );
        clearInterval(t);
        // Brief grace for in-flight requests, then a GRACEFUL exit through the
        // worker's SIGTERM path (flush → spill → engines stopped) with the
        // planned exit code so the primary respawns the slot immediately. A
        // bare process.exit here skipped flushAll/spillAllLanes entirely: the
        // busiest worker — the one most likely to recycle — dropped every
        // buffered lane on each recycle, logged as a healthy rolling restart.
        // The fallback timer is the old behaviour if the handler never returns.
        setTimeout(() => {
          requestPlannedExit(EXIT_HEAP_RECYCLE);
          try { process.kill(process.pid, "SIGTERM"); } catch { process.exit(EXIT_HEAP_RECYCLE); }
          setTimeout(() => process.exit(EXIT_HEAP_RECYCLE), 40_000).unref();
        }, 2_000);
      }
    }, CHECK_MS);
    t.unref();
  };
  setTimeout(arm, initialDelay).unref();
}

function resolveWorkerCount(): number {
  const env = parseInt(process.env.CLUSTER_WORKERS ?? "0", 10);
  if (env > 0) return env;
  if (process.env.NODE_ENV === "production") {
    // Cap auto-scaled workers to a tested ceiling (F-001). Unbounded
    // `os.cpus().length` on a high-core host (e.g. 56 CPUs) multiplied the
    // per-worker DB pool floors (main ≥2, copy ≥4) into a cluster connection
    // total that blew past PostgreSQL's max_connections at boot. 8 is the
    // documented scaling sweet spot; operators with a provisioned high
    // max_connections raise it explicitly via CLUSTER_WORKERS / CLUSTER_WORKERS_MAX.
    //
    // Raising it is bounded by PostgreSQL, not by cores. Each worker needs at
    // minimum 4 connections (main 1 + copy 1 + interactive 2), which the db.ts
    // clamp cannot squeeze below, so a cluster needs roughly
    // `workers × 4 / 0.85 + superuser_reserved_connections` slots. Past that the
    // clamp bottoms out and db.ts logs the supported worker count and the
    // max_connections to raise to — raise max_connections FIRST, then the worker
    // count, or the extra workers will contend for slots that do not exist.
    const cap = Math.max(1, parseInt(process.env.CLUSTER_WORKERS_MAX ?? "8", 10) || 8);
    return Math.min(os.cpus().length, cap);
  }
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
  // Use the stable WORKER_INDEX slot assigned at fork, NOT cluster.worker.id.
  // cluster.worker.id auto-increments on every respawn, so once worker 1 crashes
  // no process would ever satisfy workerId()===1 again and every leader-gated
  // singleton (schedulers, UEBA/tiering/SOAR/causality engines) would silently
  // stop cluster-wide until a full restart.
  const idx = parseInt(process.env.WORKER_INDEX ?? "", 10);
  return Number.isNaN(idx) ? cluster.worker.id : idx;
}

// ── Worker roles: ingest off the HTTP workers ────────────────────────────────
//
// Every worker used to do both jobs: bind the syslog listener via SO_REUSEPORT
// AND serve the API. That is fine until the firehose arrives. Measured on a
// 4-vCPU node carrying 583k events at 2,000 EPS: one worker sat pegged at 100%
// CPU (the load generator was 5%, Postgres 5%) and API requests routed to THAT
// worker took seconds — p50 5.5 s, individual requests to 72 s — while the same
// query answered in 3 ms straight from Postgres and requests landing on the
// other worker returned in ~20 ms. Latency was bimodal because it depended on
// which worker the kernel handed the connection to.
//
// Correlation is CPU-bound and single-threaded per worker, so no amount of
// yielding makes a saturated worker serve HTTP promptly. The fix is to stop
// asking it to: dedicate workers to ingest, and keep the API on workers that
// never touch the firehose.
//
// The split is by stable WORKER_INDEX slot, highest slots first, so the leader
// (slot 1) — which owns the schedulers and every leader-gated singleton — stays
// an API worker. INGEST_WORKERS=0 restores the old shared behaviour.
export type WorkerRole = "combined" | "api" | "ingest";

/** Worker → primary: "my listener is up and my startup DDL is done". */
export const WORKER_LISTENING = "EXSIEM_WORKER_LISTENING";

/**
 * Called by a worker from its listen callback. A no-op in single-process mode
 * (there is no channel). See the cold-start stagger in startCluster for why the
 * primary cannot learn this from node's own 'listening' event.
 */
export function announceListening(): void {
  try { process.send?.({ type: WORKER_LISTENING }); } catch { /* channel closed */ }
}

/**
 * Pure role resolution (exported for tests).
 *
 * @param slot         1-based WORKER_INDEX; 0 = primary/single-process
 * @param workerCount  total workers in the cluster
 * @param configured   INGEST_WORKERS override, if the operator set one
 */
export function resolveWorkerRole(slot: number, workerCount: number, configured?: number): WorkerRole {
  // One process can only do both — there is nothing to separate.
  if (workerCount <= 1 || slot === 0) return "combined";
  const ingestCount = resolveIngestWorkerCount(workerCount, configured);
  if (ingestCount <= 0) return "combined";                 // explicitly opted out
  return slot > workerCount - ingestCount ? "ingest" : "api";
}

/** How many of the workers are dedicated to ingest. Never all of them. */
export function resolveIngestWorkerCount(workerCount: number, configured?: number): number {
  if (workerCount <= 1) return 0;
  if (configured !== undefined && Number.isFinite(configured)) {
    // Clamp: at least one worker must remain able to answer the API.
    return Math.max(0, Math.min(Math.floor(configured), workerCount - 1));
  }
  // Half the fleet, rounded up, capped so the API always keeps one.
  return Math.min(Math.ceil(workerCount / 2), workerCount - 1);
}

/** This process's role. */
export function workerRole(): WorkerRole {
  const raw = process.env.INGEST_WORKERS;
  const configured = raw === undefined || raw === "" ? undefined : parseInt(raw, 10);
  return resolveWorkerRole(workerId(), WORKER_COUNT, configured);
}

/** True when this process should bind the high-volume network listeners. */
export function shouldBindIngestListeners(): boolean {
  const role = workerRole();
  return role === "ingest" || role === "combined";
}

/** True when this process should accept API traffic on the public port. */
export function shouldServeHttp(): boolean {
  const role = workerRole();
  return role === "api" || role === "combined";
}

/**
 * Supervision advisory (pure — exported for tests).
 *
 * The in-process self-healing harness (crash-respawn, heap recycle, hung-worker
 * watchdog) lives in the CLUSTER PRIMARY and only exists when WORKER_COUNT > 1.
 * In single-process mode there is no supervisor at all: a fatal crash exits the
 * one process and nothing brings it back — so self-healing depends entirely on
 * an EXTERNAL supervisor (systemd `Restart=always`, a Kubernetes liveness probe
 * / restartPolicy, `docker run --restart`, pm2, ...). A production single-process
 * deploy launched bare (`node dist/index.js`) with no supervisor turns any crash
 * into permanent downtime, silently — the operator believes the platform
 * self-heals because it does under clustering.
 *
 * This detects the common supervisor signals and, when none is present in a
 * production single-process run, returns a loud actionable warning so the gap is
 * visible at boot. It is advisory only (never blocks startup) and can be silenced
 * with SUPERVISION_ADVISORY=off. Detecting a supervisor is best-effort: absence
 * of a signal (e.g. `docker run --restart` leaves no env marker) only downgrades
 * to the warning, never a hard failure.
 */
export interface SupervisionAdvisory {
  supervisor: string | null; // detected external supervisor, or null
  shouldWarn: boolean;       // production + single-process + no supervisor + not silenced
  message: string | null;    // warning text when shouldWarn, else null
}

export function assessSupervision(opts: { env: NodeJS.ProcessEnv; workerCount: number }): SupervisionAdvisory {
  const { env, workerCount } = opts;
  // Best-effort external-supervisor detection (first match wins).
  let supervisor: string | null = null;
  if (env.NOTIFY_SOCKET || env.INVOCATION_ID || env.JOURNAL_STREAM) supervisor = "systemd";
  else if (env.KUBERNETES_SERVICE_HOST) supervisor = "kubernetes";
  else if (env.PM2_HOME || env.pm_id !== undefined) supervisor = "pm2";
  else if (env.NOMAD_ALLOC_ID) supervisor = "nomad";
  else if (env.SUPERVISOR_ENABLED) supervisor = "supervisord";

  const silenced = /^(off|0|false|no)$/i.test(env.SUPERVISION_ADVISORY ?? "");
  const singleProcess = workerCount <= 1;
  const production = env.NODE_ENV === "production";
  const shouldWarn = !silenced && singleProcess && production && supervisor === null;

  const message = shouldWarn
    ? "[Cluster] UNSUPERVISED single-process production run — the in-process self-healing " +
      "harness (crash-respawn / heap-recycle / hung-worker watchdog) is INACTIVE in this mode, " +
      "and no external supervisor (systemd / kubernetes / docker --restart / pm2) was detected. " +
      "A fatal crash will NOT be restarted and the platform will stay down until a human intervenes. " +
      "Fix ONE of: run under a supervisor that restarts on exit (systemd `Restart=always`, a k8s " +
      "liveness probe + `restartPolicy: Always`, `docker run --restart=always`), OR set " +
      "CLUSTER_WORKERS>1 so the cluster primary supervises and respawns crashed workers. " +
      "Silence this notice with SUPERVISION_ADVISORY=off once external supervision is confirmed."
    : null;

  return { supervisor, shouldWarn, message };
}

/**
 * Start the cluster.
 *
 * If WORKER_COUNT === 1 the callback is called directly in this process.
 * If WORKER_COUNT > 1 the primary forks workers and monitors them;
 * the callback is called in each worker process only.
 */
export function startCluster(startServer: () => Promise<void>): void {
  if (isPrimary) setTimeout(() => { void import("./syslogEarlyIntake").then((m) => { const d = m.describeSyslogSocketKeeping(); if (d) clusterLog.info(d); }).catch(() => {}); }, 3000).unref();
  if (WORKER_COUNT <= 1) {
    // Single-process mode — run directly
    clusterLog.info("[Cluster] Single-process mode (CLUSTER_WORKERS=1)");
    // Loudly flag the self-healing gap when nothing will restart a crash.
    const advisory = assessSupervision({ env: process.env, workerCount: WORKER_COUNT });
    if (advisory.shouldWarn && advisory.message) clusterLog.warn(advisory.message);
    else if (advisory.supervisor) clusterLog.info(`[Cluster] External supervisor detected (${advisory.supervisor}) — crash-restart delegated to it`);
    startServer().catch(err => {
      clusterLog.error(`[Cluster] Server startup failed: ${(err as any)?.message ?? String((err as any))}`, { stack: (err as any)?.stack });
      process.exit(1);
    });
    return;
  }

  if (isPrimary) {
    clusterLog.info(`[Cluster] Primary PID=${process.pid} — forking ${WORKER_COUNT} workers`);
    clusterLog.info(`[Cluster] Per-worker DB pool = ${Math.max(2, Math.floor(50 / WORKER_COUNT))} connections`);

    // Map each live cluster.worker.id to its stable slot (WORKER_INDEX). On
    // respawn the replacement keeps the dead worker's slot, so leader gating and
    // crash-loop accounting both key off the slot rather than the ever-changing
    // worker.id.
    const workerSlots = new Map<number, number>();
    const workerSpawnedAt = new Map<number, number>(); // worker.id → spawn ms
    const spawnWorker = (slot: number): void => {
      const w = cluster.fork({ WORKER_INDEX: String(slot) });
      workerSlots.set(w.id, slot);
      workerSpawnedAt.set(w.id, Date.now());
    };
    // Declared HERE, above the cold-start stagger, because the stagger's release
    // triggers read it. `shutdownPrimary` (below) is the only writer; the value
    // has to exist before any closure that can run inside a signal handler, and
    // every path that forks — cold start, crash supervision, delayed respawn —
    // has to consult the same flag. A worker forked after the primary began
    // shutting down never receives the signal (shutdownPrimary forwards it to
    // the workers alive at that instant), so it skips the flush/spill path and
    // keeps the primary at its deadline while an orchestrator's grace period
    // runs out (audit M-09, reproduced at runtime twice).
    let primaryShuttingDown = false;
    /** Release triggers the cold start armed; shutdownPrimary disarms them. */
    const coldStartDisarm: Array<() => void> = [];
    // Cold-start stagger (B34 P2): fork slot 1 ALONE and hold the rest until it
    // is listening. A worker only listens after its awaited startup-DDL block
    // (index.ts) has completed, so on a PRISTINE database slot 1 creates every
    // dynamic table by itself and slots 2..N boot into a fully-initialized
    // schema — no more concurrent create-table catalog races spraying
    // duplicate-key errors on first boot. (The DDL is also advisory-
    // locked in-database for the multi-NODE case; this stagger keeps a single
    // node's logs clean and its cold start deterministic.) If slot 1 dies or
    // stalls before listening, the rest fork anyway after a bounded wait — a
    // broken first worker must never hold the whole fleet at zero capacity.
    spawnWorker(1);
    clusterLog.info(`[Cluster] Spawned slot 1${WORKER_COUNT > 1 ? " — holding remaining workers until it is listening (startup DDL serialization)" : ""}`);
    if (WORKER_COUNT > 1) {
      let remainingForked = false;
      const forkRemaining = (why: string) => {
        if (remainingForked) return;
        // SIGTERM during the stagger signals slot 1; slot 1 then exits; its exit
        // is one of the three release triggers below. Without this check that
        // exit forked the rest of the fleet AFTER shutdown began — unsignalled
        // workers that outlive the primary's own deadline. The listeners are
        // also removed in shutdownPrimary, so this is the second of two locks.
        if (primaryShuttingDown) {
          clusterLog.info(`[Cluster] ${why} — NOT forking slots 2..${WORKER_COUNT}: the primary is shutting down`);
          return;
        }
        remainingForked = true;
        clearTimeout(staggerFallback);
        clusterLog.info(`[Cluster] ${why} — forking slots 2..${WORKER_COUNT}`);
        for (let i = 1; i < WORKER_COUNT; i++) {
          const slot = i + 1;
          spawnWorker(slot);
          clusterLog.info(`[Cluster] Spawned slot ${slot}`);
        }
      };
      const staggerFallback = setTimeout(
        () => forkRemaining("Slot 1 not listening after 60s — proceeding anyway"),
        60_000,
      );
      staggerFallback.unref?.();
      const onColdStartListening = () => forkRemaining("Slot 1 listening");
      // The 'listening' event above is raised by the PRIMARY when a worker asks
      // it for a shared handle. The API worker listens with reusePort, which
      // makes it bind its own socket — the primary is never asked, and the event
      // never fires. So slot 1 was serving within seconds while the rest of the
      // fleet waited out the whole 60 s fallback, and the rest of the fleet is
      // where the ingest workers are: every multi-worker start, restart and
      // update left syslog, NetFlow and Beats unbound for a minute. The worker
      // now says so itself (announceListening), and that is what releases them.
      const onColdStartMessage = (w: { id: number }, msg: any) => {
        if (msg?.type === WORKER_LISTENING && workerSlots.get(w.id) === 1) forkRemaining("Slot 1 listening");
      };
      cluster.on("message", onColdStartMessage);
      // The crash-loop guard below respawns slot 1; the fleet must not wait on it.
      const onColdStartExit = () => forkRemaining("Slot 1 exited before listening");
      cluster.once("listening", onColdStartListening);
      cluster.once("exit", onColdStartExit);
      coldStartDisarm.push(() => {
        clearTimeout(staggerFallback);
        cluster.removeListener("listening", onColdStartListening);
        cluster.removeListener("message", onColdStartMessage);
        cluster.removeListener("exit", onColdStartExit);
      });
    }

    // Track restart attempts per SLOT for exponential back-off. Keying by slot
    // (not worker.id) is essential: a respawned worker gets a fresh worker.id, so
    // a per-id history would always be empty and the crash-loop guard below would
    // never trip — an infinitely respawning worker at the floor delay.
    const MAX_RESTARTS = 5;
    const RESTART_WINDOW_MS = 60_000; // 1 minute
    // Above MAX_RESTARTS we STOP fast-respawning (a genuine startup crash-loop —
    // bad config, DB unreachable, missing build — respawning faster won't help),
    // but we NEVER permanently give up to zero workers: we keep retrying at this
    // long interval so the fleet self-heals the moment the root cause clears
    // (Postgres comes back, disk is freed) instead of staying blank until a
    // human restarts it. The 2.454.0 outage went permanently blank precisely
    // because the old code `return`ed here and left zero workers.
    const GIVEUP_RETRY_MS = 30_000;
    const restartHistory = new Map<number, number[]>(); // slot → timestamps

    // Graceful shutdown of the PRIMARY. It had no signal handler at all, so
    // SIGTERM took Node's default (immediate exit) and, because a worker's
    // IPC channel closing makes the cluster child code process.exit(0)
    // unconditionally, every worker died mid-flush — its own SIGTERM handler
    // (flushAll → spillAllLanes) never ran or was cut off, and the primary
    // logged each as "exited cleanly". Reproduced on Node 22 for both the
    // primary-only signal (Kubernetes, docker stop under tini) and the
    // process-group signal (systemd, dumb-init). Forward the signal, stop
    // respawning, wait for the workers (bounded above their own 30 s hard
    // exit), then leave.
    const shutdownPrimary = (sig: NodeJS.Signals) => {
      if (primaryShuttingDown) return;
      primaryShuttingDown = true;
      // Disarm the cold-start release triggers BEFORE a signal reaches any
      // worker. Forwarding the signal kills slot 1, and slot 1's exit is itself
      // a release trigger — so the listeners come off first, and only then do
      // the workers get signalled. (forkRemaining checks the flag as well; a
      // trigger that has already fired and is queued still finds it set.)
      for (const disarm of coldStartDisarm) { try { disarm(); } catch { /* never block shutdown */ } }
      const workers = Object.values(cluster.workers ?? {}).filter(Boolean) as NonNullable<typeof cluster.workers>[string][];
      clusterLog.info(`[Cluster] Primary received ${sig} — forwarding to ${workers.length} worker(s) and waiting for them to drain`);
      for (const w of workers) { try { w!.process.kill(sig); } catch { /* already gone */ } }
      const deadline = Date.now() + 35_000;
      const poll = setInterval(() => {
        const alive = Object.values(cluster.workers ?? {}).filter(Boolean).length;
        if (alive === 0 || Date.now() > deadline) {
          clearInterval(poll);
          if (alive > 0) clusterLog.warn(`[Cluster] ${alive} worker(s) still alive at the shutdown deadline — exiting anyway`);
          else clusterLog.info("[Cluster] All workers exited — primary exiting");
          process.exit(0);
        }
        // 20 ms, not 250: the last worker's UDP syslog socket closes when it
        // exits, and until this process exits too nothing can start that would
        // open the port again. A quarter-second poll was a quarter second of
        // refused datagrams on every restart (measured: 50 lines at 185/s).
      }, 20);
    };
    process.on("SIGTERM", () => shutdownPrimary("SIGTERM"));
    process.on("SIGINT", () => shutdownPrimary("SIGINT"));

    cluster.on("exit", (worker, code, signal) => {
      if (primaryShuttingDown) {
        clusterLog.info(`[Cluster] Worker ${worker.id} exited during primary shutdown (${signal ?? `code ${code}`}) — not respawning`);
        return;
      }
      const slot = workerSlots.get(worker.id) ?? worker.id;
      const spawnedAt = workerSpawnedAt.get(worker.id);
      const aliveMs = spawnedAt ? Date.now() - spawnedAt : 0;
      workerSlots.delete(worker.id);
      workerSpawnedAt.delete(worker.id);
      // Drop the dead worker's live-log subscriptions. Its SSE connections died
      // with it, so leaving them in the aggregate would keep every surviving
      // worker building and relaying entries for a stream nobody is on — and on
      // a crash-looping worker that leak never clears.
      liveLogSubsByWorker.delete(worker.id);
      // Also evict the dead worker's stats. worker.id auto-increments on every
      // respawn, so without this the map leaks one entry per crash for the life
      // of the primary, and the dead worker's last EPS reading keeps inflating
      // the aggregate-EPS log forever.
      workerStats.delete(worker.id);
      // Same reasoning for the fleet rate-limit reports. Stale windows are already
      // filtered out of broadcastRateSync so correctness was fine, but the entries
      // themselves were never freed: each dead worker leaves one per registered
      // limiter, each holding up to RATE_SYNC_MAX_KEYS entries, retained for the
      // life of the primary. The heap guard recycles workers by design, so this
      // grows unbounded in the one process whose death takes the cluster with it.
      for (const byWorker of rateReports.values()) byWorker.delete(worker.id);
      const reason = signal ?? `exit code ${code}`;
      clusterLog.warn(`[Cluster] Worker ${worker.id} (slot ${slot}, PID=${worker.process.pid}) died — ${reason}.`);

      // A clean exit (SIGTERM, or code 0) while the PRIMARY is still running. The
      // primary's own shutdown returned above, so nobody asked this node to stop:
      // something stopped one worker — an operator's `kill`, a tool signalling the
      // wrong PID, a code path that exits 0. This used to end here with "not
      // respawning", which left the slot empty for the life of the primary. The
      // roles are split by slot, so on a two-worker node an empty slot 2 is a node
      // with nothing bound on the syslog port, and an empty slot 1 is a node with
      // no API — and neither said so anywhere but this log line. It is respawned
      // like any other exit, through the delayed path below, which re-checks
      // primaryShuttingDown before it forks (so a worker that merely exited a
      // moment before the primary handled the same SIGTERM is not replaced).
      const cleanExit = signal === "SIGTERM" || code === 0;
      if (cleanExit) {
        clusterLog.warn(`[Cluster] Worker ${worker.id} (slot ${slot}) exited cleanly while the node is still running — respawning so the node is not left a worker short`);
      }

      // Planned memory recycle (startHeapGuard) — this is a healthy rolling
      // restart, not a crash. Respawn immediately with NO crash-loop penalty.
      if (code === EXIT_HEAP_RECYCLE) {
        workerRecycles.heapRecycle++;
        clusterLog.warn(`[Cluster] Slot ${slot} recycled for memory — respawning immediately (service stayed up on siblings)`);
        spawnWorker(slot);
        return;
      }

      // Attribute this recycle: a worker the watchdog SIGKILL'd for a hang exits
      // here too (SIGKILL ≠ SIGTERM/heap), so distinguish it from a real crash.
      if (_hangKilling.delete(worker.id)) workerRecycles.hangKill++;
      else if (!cleanExit) workerRecycles.crash++;

      // A worker that ran healthily for longer than the crash-loop window and
      // THEN died (e.g. an occasional OOM after hours, or an unhandled error long
      // into normal operation) is NOT a startup crash-loop. Clear its history so
      // it respawns immediately at full speed — only genuinely fast, repeated
      // startup failures should ever back off.
      if (aliveMs >= RESTART_WINDOW_MS) {
        restartHistory.delete(slot);
      }

      const now = Date.now();
      const history = (restartHistory.get(slot) ?? []).filter(t => now - t < RESTART_WINDOW_MS);
      history.push(now);
      restartHistory.set(slot, history);

      const respawn = (delayMs: number, note: string) => {
        clusterLog.info(`[Cluster] Respawning slot ${slot} in ${delayMs}ms (${note})...`);
        setTimeout(() => {
          // A worker forked after SIGTERM reached the primary never receives the
          // signal (shutdownPrimary signalled the workers alive at that instant)
          // and dies with the IPC channel, skipping the flush/spill path.
          if (primaryShuttingDown) { clusterLog.info(`[Cluster] Not respawning slot ${slot}: primary is shutting down`); return; }
          spawnWorker(slot);
        }, delayMs);
      };

      if (history.length > MAX_RESTARTS) {
        // Fast crash-loop: stop hammering, but DO NOT give up to zero. Keep
        // retrying at a long interval so the platform self-heals when the
        // underlying cause (bad config, DB down, disk full) is resolved.
        const living = Object.keys(cluster.workers ?? {}).length;
        clusterLog.error(
          `[Cluster] Slot ${slot} crashed ${history.length} times in ${RESTART_WINDOW_MS / 1000}s ` +
          `(${living} worker(s) still live) — backing off to a ${GIVEUP_RETRY_MS / 1000}s retry instead of ` +
          `giving up, so the fleet never drops to zero. Check the startup error / CLUSTER_WORKERS.`
        );
        // Reset the window so the next retry starts a fresh count (retry forever
        // at the long interval, never permanently blank).
        restartHistory.set(slot, []);
        respawn(GIVEUP_RETRY_MS, "long-interval self-heal retry");
        return;
      }

      // Exponential back-off: 1s, 2s, 4s, 8s, 16s
      const delayMs = Math.min(1000 * Math.pow(2, history.length - 1), 16_000);
      respawn(delayMs, `attempt ${history.length}/${MAX_RESTARTS}`);
    });

    // A worker's 'error' event with no listener is the PRIMARY's uncaught
    // exception (see clusterSend.ts). Every worker gets a listener at fork.
    cluster.on("fork", (worker) => {
      absorbWorkerErrors(worker, (err) => clusterLog.warn(`[Cluster] Worker ${worker.id} channel error (${(err as any)?.code ?? err?.message}) — ignored; its exit is handled separately`));
    });
    cluster.on("online", (worker) => {
      clusterLog.info(`[Cluster] Worker ${worker.id} is online`);
      // B48-UI-P1-03: a freshly forked worker (crash respawn or heap-guard
      // rolling recycle) starts with an EMPTY remoteSubscribedTenants set, so
      // its ingest short-circuits and never publishes to viewers that connected
      // before it existed — until one of them happens to reconnect. Push the
      // current cross-worker subscription union to the new worker immediately so
      // it delivers to existing subscribers from its first flush. (IPC messages
      // are buffered until the worker attaches its 'message' listener.)
      const union = new Set<string>();
      for (const [wid, tenants] of liveLogSubsByWorker) {
        if (wid === worker.id) continue;
        for (const t of tenants) union.add(t);
      }
      sendToWorker(worker, { type: "LIVE_LOG_SUBSCRIBERS", tenants: Array.from(union) });
    });

    // Primary process: just monitor workers, don't start the HTTP server
    setupPrimaryMetrics();
    return;
  }

  // Worker process
  clusterLog.info(`[Cluster] Worker ${cluster.worker!.id} (PID=${process.pid}) starting...`);
  startHeapGuard(); // recycle this worker gracefully before any leak can hard-OOM it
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
  // Zero-drop spool, per worker. Each worker owns its OWN spool directory
  // (keyed by workerId to avoid SO_REUSEPORT races), so these are only
  // node-wide once summed across the fleet.
  totalSpooled: number;
  spoolDroppedDiskFull: number;
  spoolBytes: number;
  /** Non-critical notifications suppressed by the per-tenant fan-out cap. */
  notifySuppressed: number;
  /** Ingest-node logs lost to forward-buffer overflow, per worker. */
  forwardDropped: number;
  /** Syslog listeners this worker should have open and does not (0, 1 or 2). A gauge, not a counter. */
  syslogListenersDown: number;
  /** What this worker knows to be wrong with itself: listeners not open, background jobs stuck (server/nodeHealth.ts). */
  health: Record<string, number>;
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
  // Detection-pipeline counters, per worker. Same process-local problem as the
  // ingest counters above: realtimePipeline's stats live in whichever worker
  // ran the pipeline, so an API worker serving /api/system-status reads 0 for
  // all of them. Carried here so the node-wide picture can be summed.
  logsProcessed: number;
  aiSampled: number;
  aiAnalyzed: number;
  aiErrors: number;
  correlationMatches: number;
  alertsCreated: number;
  offensesCreated: number;
}

const workerStats = new Map<number, WorkerStats>();

/** Fleet-wide ingest totals, as a Prometheus scraper must see them. */
export interface FleetIngestTotals {
  /** False when no worker has reported — single-process mode. Caller must fall back to local stats. */
  available: boolean;
  workers: number;
  /** Counters — summed over EVERY known worker, stale ones included (see below). */
  totalEnqueued: number;
  totalWritten: number;
  totalDropped: number;
  totalSpooled: number;
  spoolDroppedDiskFull: number;
  notifySuppressed: number;
  /** Ingest-node forward-buffer loss, summed across workers (see metrics.ts). */
  forwardDropped: number;
  /** Gauges — summed over FRESH workers only; a silent worker's throughput is not current. */
  eventsPerSecond: number;
  peakEps: number;
  spoolBytes: number;
}

/**
 * Aggregate per-worker samples into the node-wide view. Pure, so the counter
 * semantics below can be tested without forking a cluster.
 *
 * The split between counters and gauges is load-bearing, not tidiness:
 *
 *   - COUNTERS sum over every worker we have ever heard from, INCLUDING stale
 *     ones. Prometheus requires counters to be monotonic; a decrease is read as
 *     a process restart, and `rate()`/`increase()` then add the entire new value
 *     on top of what it already counted. So dropping a worker that merely missed
 *     a 5s heartbeat would make `exsiem_ingest_dropped_total` dip and recover —
 *     manufacturing a phantom reset and a huge bogus drop-rate spike on the one
 *     series the zero-drop SLO is measured on. Retaining its last known total is
 *     correct: those events really were dropped, whatever the worker is doing now.
 *
 *   - GAUGES use fresh workers only. "Events per second" and "bytes currently in
 *     the spool" are statements about NOW; a worker that has gone quiet is not
 *     currently doing 12k EPS, and counting it would overstate live throughput
 *     and mask the fact that capacity just fell.
 */
export function aggregateFleetIngest(
  samples: WorkerStats[],
  nowMs: number,
  freshMs = 15_000,
): FleetIngestTotals {
  if (samples.length === 0) {
    return {
      available: false, workers: 0,
      totalEnqueued: 0, totalWritten: 0, totalDropped: 0,
      totalSpooled: 0, spoolDroppedDiskFull: 0, notifySuppressed: 0, forwardDropped: 0,
      eventsPerSecond: 0, peakEps: 0, spoolBytes: 0,
    };
  }
  const fresh = samples.filter((w) => nowMs - w.lastSeen < freshMs);
  const sumAll = (f: keyof WorkerStats) => samples.reduce((s, w) => s + (Number(w[f]) || 0), 0);
  const sumFresh = (f: keyof WorkerStats) => fresh.reduce((s, w) => s + (Number(w[f]) || 0), 0);
  return {
    available: true,
    workers: fresh.length,
    totalEnqueued:        sumAll("totalEnqueued"),
    totalWritten:         sumAll("totalWritten"),
    totalDropped:         sumAll("totalDropped"),
    totalSpooled:         sumAll("totalSpooled"),
    spoolDroppedDiskFull: sumAll("spoolDroppedDiskFull"),
    notifySuppressed:     sumAll("notifySuppressed"),
    forwardDropped:       sumAll("forwardDropped"),
    eventsPerSecond:      sumFresh("eps"),
    peakEps:              sumFresh("peakEps"),
    spoolBytes:           sumFresh("spoolBytes"),
  };
}

/**
 * Node-wide ingest totals for the Prometheus endpoint and /api/health.
 *
 * `/metrics` is served by EVERY worker — the kernel load-balances the scrape to
 * whichever one it likes — so rendering `batchLogWriter.getStats()` directly
 * published one arbitrary worker's counters as if they were the node's. On the
 * zero-drop SLO series that is not merely imprecise: if worker 3 dropped events
 * and the scrape lands on worker 5, `exsiem_ingest_dropped_total` reports 0 and
 * the SLO looks met. Returns `available:false` in single-process mode, where
 * there is no IPC and the local stats already ARE the whole node.
 */
export function getFleetIngestTotals(): FleetIngestTotals {
  const source = cluster.worker ? workerCachedSnapshot : Array.from(workerStats.values());
  return aggregateFleetIngest(source, Date.now());
}

/**
 * Liveness decision for the hung-worker watchdog (pure, unit-testable).
 * A worker is "hung" only if it has heartbeated at least once (lastSeen defined —
 * proving it cleared the loop-busy startup) and has then been silent longer than
 * the timeout. A worker that has never reported is still starting up and is never
 * judged, so a slow boot can't be mistaken for a hang.
 */
export function isWorkerHung(opts: { lastSeen: number | undefined; now: number; timeoutMs: number }): boolean {
  if (opts.lastSeen === undefined) return false;
  return opts.now - opts.lastSeen > opts.timeoutMs;
}

// ── Self-healing observability ──────────────────────────────────────────────
// Primary-side counters of WHY workers were recycled, so the harness is VISIBLE:
// operators (and /metrics scrapers) can see it working and alert when it fires
// too often (a rising hang/crash count is a real bug to chase). Broadcast to
// workers on the stats snapshot — a worker reads the cached copy, the primary its
// own live counter.
interface RecycleCounts { crash: number; heapRecycle: number; hangKill: number }
const workerRecycles: RecycleCounts = { crash: 0, heapRecycle: 0, hangKill: 0 };
let cachedRecycles: RecycleCounts = { crash: 0, heapRecycle: 0, hangKill: 0 };
// Worker ids the liveness watchdog is killing, so the exit handler attributes the
// resulting SIGKILL to "hang" instead of double-counting it as a crash.
const _hangKilling = new Set<number>();

// getClusterStats() runs only in WORKERS (the primary has no HTTP server), but
// workerStats is populated only in the PRIMARY — so in a worker the map is
// always empty and the cluster-stats API returned all zeros in multi-worker
// mode. The primary broadcasts its aggregated snapshot to every worker on its
// stats timer; each worker caches the latest snapshot here and getClusterStats()
// reads it instead of the (empty) local workerStats.
let workerCachedSnapshot: WorkerStats[] = [];
// The primary's early syslog intake, as it last reported it (lib/syslogCustody.ts).
let cachedEarlyIntake: EarlyIntakeView | null = null;

/** The node's early syslog intake: this process's own when there are no workers, the primary's last report in a worker. */
export function getNodeEarlyIntake(): EarlyIntakeView | null {
  return cluster.worker ? cachedEarlyIntake : getEarlyIntakeStats();
}

/** Why this node is not yet processing what its syslog port received at start, or null. For readiness. */
export function syslogCustodyReason(): string | null {
  ensureWorkerStatsReceiver();
  return cluster.worker ? custodyFromPrimary(cachedEarlyIntake, process.uptime() * 1000) : syslogCustodyPending(getEarlyIntakeStats());
}
let _workerStatsReceiverInit = false;
function ensureWorkerStatsReceiver(): void {
  if (_workerStatsReceiverInit || !cluster.worker) return;
  _workerStatsReceiverInit = true;
  process.on("message", (msg: any) => {
    if (msg?.type === "CLUSTER_STATS_SNAPSHOT" && Array.isArray(msg.snapshot)) {
      workerCachedSnapshot = msg.snapshot as WorkerStats[];
      if (msg.earlyIntake && typeof msg.earlyIntake === "object") cachedEarlyIntake = msg.earlyIntake as EarlyIntakeView;
      if (msg.recycles) cachedRecycles = msg.recycles as RecycleCounts;
    }
    // Folded rate-limit state for every limiter, from the primary. Without
    // this each worker enforced its own copy of every limit, so the number an
    // operator configured was really enforced at up to N × workers.
    if (msg?.type === "RATE_SYNC_SNAPSHOT" && msg.limiters) {
      for (const [name, payload] of Object.entries<any>(msg.limiters)) {
        getLimiter(name)?.applyClusterState(payload.windowStart, payload.states);
      }
    }
  });
}

// ── Cluster-wide rate-limit sync ─────────────────────────────────────────────
// Workers publish their per-key counts; the primary folds them and broadcasts
// the totals plus how many workers actually used each key. See
// clusterRateLimiter.ts for why the fold carries `peers` and not just a sum.

const RATE_SYNC_MS = Math.max(200, parseInt(process.env.RATE_SYNC_INTERVAL_MS || "1000", 10) || 1000);
/** limiter name → workerId → that worker's latest report */
const rateReports = new Map<string, Map<number, { windowStart: number; keys: KeyReport[] }>>();

/** Called on each worker's sync timer: ship this worker's counts to the primary. */
export function reportRateCounts(): void {
  if (!cluster.worker) return;                 // single process: nothing to sync
  ensureWorkerStatsReceiver();
  const now = Date.now();
  const limiters: Record<string, { windowStart: number; keys: KeyReport[] }> = {};
  for (const l of allLimiters()) limiters[l.name] = l.collectReport(now);
  try { process.send?.({ type: "RATE_SYNC", limiters }); } catch { /* channel closed */ }
}

/** Start the per-worker sync timer. No-op in single-process mode. */
export function startRateSync(): NodeJS.Timeout | null {
  if (!cluster.worker) return null;
  return setInterval(reportRateCounts, RATE_SYNC_MS).unref();
}

/**
 * Fold every worker's rate-limit report and broadcast the result.
 *
 * Reports from a window that has already rolled are discarded rather than
 * folded: mixing two windows would credit a key with usage from a window that
 * has already reset, throttling it against spending it never did in the window
 * it is actually in.
 */
function broadcastRateSync(): void {
  const limiters: Record<string, { windowStart: number; states: Array<[string, ClusterKeyState]> }> = {};
  for (const [name, byWorker] of rateReports) {
    const reports = Array.from(byWorker.entries()).map(([workerId, r]) => ({ workerId, ...r }));
    if (reports.length === 0) continue;
    // The newest window any worker has reported. A worker still on the previous
    // window contributes nothing rather than polluting this one.
    const windowStart = Math.max(...reports.map((r) => r.windowStart));
    const current = reports.filter((r) => r.windowStart === windowStart);
    const folded = foldReports(current, windowStart);
    limiters[name] = { windowStart, states: Array.from(folded.entries()) };
  }
  if (Object.keys(limiters).length === 0) return;
  for (const id in cluster.workers) {
    sendToWorker(cluster.workers[id], { type: "RATE_SYNC_SNAPSHOT", limiters });
  }
}

// worker.id → the tenants that worker currently has live-log subscribers for.
// Cleared when a worker exits so a dead worker cannot keep ingest publishing to
// a stream nobody is on.
const liveLogSubsByWorker = new Map<number, string[]>();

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
          sendToWorker(w, { type: "LICENSE_CACHE_INVALIDATE" });
        }
      }
      return;
    }
    // Same class of bug as the license cache above, but the failure is silent
    // rather than loud. The honeypot dispatcher decides whether to trap a request
    // from a PROCESS-LOCAL map that is populated at boot and thereafter only in
    // whichever worker served the write — so a newly created or re-pathed trap
    // existed on exactly one of N workers and simply did not fire on the rest,
    // while the UI reported it active. Fan the reload out to every worker.
    if (msg?.type === "DECEPTION_ROUTES_INVALIDATE") {
      for (const id in cluster.workers) {
        const w = cluster.workers[id];
        if (w && w.process.pid !== worker.process.pid) {
          sendToWorker(w, { type: "DECEPTION_ROUTES_INVALIDATE" });
        }
      }
      return;
    }
    // Same class again, and the one where the stale cache is an AUTHORIZATION
    // answer rather than a missing notification. tenantGrants caches, per worker,
    // the set of tenants an MSSP analyst may switch into. Revoking a grant used to
    // clear only the worker that served the revoke, so for up to the 30s TTL the
    // revoked analyst still read the customer's tenant on every other worker —
    // and with N workers, landing on a stale one is the common case. Fan it out so
    // "revoked" means revoked fleet-wide, not eventually. The tenant hierarchy
    // (server/tenantHierarchy.ts) is the same kind of answer — whether a parent
    // tenant's admin is an admin inside a child — and travels the same way.
    if (msg?.type === "TENANT_GRANTS_INVALIDATE" || msg?.type === "SESSION_POLICY_INVALIDATE" || msg?.type === "TENANT_HIERARCHY_INVALIDATE") {
      for (const id in cluster.workers) {
        const w = cluster.workers[id];
        if (w && w.process.pid !== worker.process.pid) {
          sendToWorker(w, msg);
        }
      }
      return;
    }
    // Third instance of the same class, on the product's primary real-time
    // surface. Each worker runs its OWN WebSocketServer with a process-local
    // client map, but both the browser sockets and the work that produces events
    // are spread across workers: startRealtimePipeline() runs on every worker, and
    // the cluster-wide singleton engines (UEBA, breach likelihood, threat-intel,
    // source health, causality) run only on worker 1. So a broadcast reached only
    // the analysts who happened to share a worker with the producer — roughly 1/N
    // of alerts, and NONE of the worker-1 engine events for anyone else — while the
    // socket stayed connected and the dashboard looked live. Fan every broadcast
    // out to the other workers, which apply it locally without re-relaying.
    if (msg?.type === "WS_BROADCAST") {
      for (const id in cluster.workers) {
        const w = cluster.workers[id];
        if (w && w.process.pid !== worker.process.pid) {
          sendToWorker(w, msg);
        }
      }
      return;
    }
    // Fourth instance of the same class, on the live log tail. liveLogBus keeps
    // a per-PROCESS Map of tenant emitters, so an SSE subscription on worker A
    // could never receive a publish from ingest on worker B. With six workers
    // the live tail was empty roughly five times in six while the UI showed a
    // green LIVE badge — an analyst watching a pane that structurally cannot
    // show them anything. Relay to every OTHER worker; each delivers locally and
    // does not re-relay, so a viewer sharing a worker with ingest is not served
    // twice.
    if (msg?.type === "LIVE_LOG_PUBLISH") {
      for (const id in cluster.workers) {
        const w = cluster.workers[id];
        if (w && w.process.pid !== worker.process.pid) {
          sendToWorker(w, msg);
        }
      }
      return;
    }
    // Which tenants each worker currently has live subscribers for. Ingest skips
    // BUILDING an entry when nobody is watching — the steady state of a SIEM —
    // and that check has to be cluster-wide now, or it would discard exactly the
    // publishes the relay above exists to deliver. Each worker is told the union
    // of the OTHER workers' subscriptions, so it never counts its own twice.
    if (msg?.type === "LIVE_LOG_SUBSCRIBERS" && Array.isArray(msg.tenants)) {
      liveLogSubsByWorker.set(worker.id, msg.tenants.map(String));
      for (const id in cluster.workers) {
        const w = cluster.workers[id];
        if (!w) continue;
        const others = new Set<string>();
        for (const [wid, tenants] of liveLogSubsByWorker) {
          if (wid === w.id) continue;
          for (const t of tenants) others.add(t);
        }
        sendToWorker(w, { type: "LIVE_LOG_SUBSCRIBERS", tenants: Array.from(others) });
      }
      return;
    }
    // Per-worker rate-limit counts. Stored per (limiter, worker) and folded on
    // the broadcast tick, so a worker that dies simply stops contributing.
    if (msg?.type === "RATE_SYNC" && msg.limiters) {
      for (const [name, payload] of Object.entries<any>(msg.limiters)) {
        let byWorker = rateReports.get(name);
        if (!byWorker) { byWorker = new Map(); rateReports.set(name, byWorker); }
        byWorker.set(worker.id, { windowStart: payload.windowStart, keys: payload.keys ?? [] });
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
        // Coerced, not spread: a worker running older code during a rolling
        // restart sends no spool fields, and `undefined` in a counter sum would
        // turn the node-wide total into NaN — which renders as "NaN" in the
        // Prometheus text format and breaks the scrape for every series.
        totalSpooled: Number(msg.totalSpooled) || 0,
        spoolDroppedDiskFull: Number(msg.spoolDroppedDiskFull) || 0,
        spoolBytes: Number(msg.spoolBytes) || 0,
        notifySuppressed: Number(msg.notifySuppressed) || 0,
        // Same coercion rationale as the spool counters above.
        forwardDropped: Number(msg.forwardDropped) || 0,
        syslogListenersDown: Number(msg.syslogListenersDown) || 0,
        health: sanitiseHealthFacts(msg.health),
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
        // Same coercion rationale as the spool counters above: a worker running
        // older code mid-rolling-restart sends no pipeline fields, and
        // `undefined` in a counter sum would make the node-wide total NaN.
        logsProcessed: Number(msg.logsProcessed) || 0,
        aiSampled: Number(msg.aiSampled) || 0,
        aiAnalyzed: Number(msg.aiAnalyzed) || 0,
        aiErrors: Number(msg.aiErrors) || 0,
        correlationMatches: Number(msg.correlationMatches) || 0,
        alertsCreated: Number(msg.alertsCreated) || 0,
        offensesCreated: Number(msg.offensesCreated) || 0,
      });
    }
  });

  // Periodically log aggregated stats when EPS > 0.
  // Handle stored so it can be cleared on graceful shutdown.
  // Rate-limit snapshots go out on their OWN timer, at the same cadence the
  // workers report (RATE_SYNC_MS). The first version piggybacked on the 10s
  // stats timer above, which broke the limiter twice over: a snapshot for a
  // window shorter than 10s always described an already-rolled window (workers
  // discard stale windows, so short-window limiters silently fell back to
  // per-worker counting), and workers re-armed their between-sync grant 10x
  // per snapshot (see applyClusterState in clusterRateLimiter.ts).
  const _rateSyncTimer = setInterval(broadcastRateSync, RATE_SYNC_MS);
  _rateSyncTimer.unref();

  const _statsTimer = setInterval(() => {
    // Broadcast the current per-worker snapshot to every worker so
    // getClusterStats() (which only runs in workers) can report fleet-wide
    // totals instead of zeros. Workers apply their own staleness filter, so
    // send the raw map.
    const snapshot = Array.from(workerStats.values());
    for (const id in cluster.workers) {
      sendToWorker(cluster.workers[id], { type: "CLUSTER_STATS_SNAPSHOT", snapshot, recycles: workerRecycles, earlyIntake: getEarlyIntakeStats() });
    }
    // Apply the same staleness filter as getClusterStats() so a worker that died
    // between heartbeats can't keep contributing its last EPS to the total.
    const stats = snapshot.filter(w => Date.now() - w.lastSeen < 15_000);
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

  // ── Liveness watchdog: recycle a HUNG worker ────────────────────────────────
  // cluster.on("exit") only fires when a worker CRASHES (the process exits). A
  // worker whose event loop is BLOCKED — a runaway sync operation, a pathological
  // regex, a deadlocked await — stays alive to the OS, keeps its SO_REUSEPORT
  // socket, and black-holes its share of incoming connections, but never emits
  // "exit" so it is never respawned. The 5 s WORKER_STATS heartbeat (reportWorker
  // Stats) is the liveness signal: an event loop that can't fire its own 5 s
  // setInterval is, by definition, wedged. If a worker that has ALREADY reported
  // at least once (so it is past startup) then goes silent past the timeout, kill
  // it with SIGKILL — a blocked loop can't run a SIGTERM handler — which triggers
  // the exit→respawn path above. Turning a silent hang into an automatic recycle
  // is the difference between "self-healing on crash" and "self-healing, period".
  const LIVENESS_ON = !/^(off|0|false)$/i.test(process.env.WORKER_LIVENESS_WATCHDOG ?? "");
  const LIVENESS_TIMEOUT_MS = Math.max(20_000, Number(process.env.WORKER_LIVENESS_TIMEOUT_MS) || 60_000);
  if (LIVENESS_ON) {
    const _livenessTimer = setInterval(() => {
      const now = Date.now();
      for (const id in cluster.workers) {
        const w = cluster.workers[id];
        if (!w || w.isDead()) continue;
        const st = workerStats.get(w.id);
        // Only judge workers that have heartbeated at least once (proves they got
        // past the heavy, loop-busy startup) and have since gone silent.
        if (!isWorkerHung({ lastSeen: st?.lastSeen, now, timeoutMs: LIVENESS_TIMEOUT_MS })) continue;
        const silentFor = now - (st as WorkerStats).lastSeen;
        {
          clusterLog.error(
            `[Cluster] Worker ${w.id} (PID=${w.process.pid}) unresponsive — ` +
            `no heartbeat for ${Math.round(silentFor / 1000)}s (event loop wedged). SIGKILL + respawn.`,
          );
          // Drop its stale stats immediately so it stops counting toward the fleet,
          // mark it so the exit handler counts a hang (not a crash), then hard-kill;
          // cluster.on("exit") respawns the slot.
          workerStats.delete(w.id);
          _hangKilling.add(w.id);
          try { w.process.kill("SIGKILL"); } catch { /* already gone */ }
        }
      }
    }, 15_000);
    _livenessTimer.unref();
  }
}

/**
 * Called from each worker's server every 5 seconds.
 * Sends batchWriter stats to the primary for aggregation.
 */
export function reportWorkerStats(stats: {
  eps: number; peakEps: number; totalEnqueued: number;
  totalWritten: number; totalDropped: number;
  // Spool counters travel with the rest so the node-wide zero-drop picture can
  // be assembled from one message. Optional: an older worker in a rolling
  // restart simply contributes 0 rather than making the aggregate undefined.
  totalSpooled?: number; spoolDroppedDiskFull?: number; spoolBytes?: number;
  notifySuppressed?: number;
  // Ingest-node forward-buffer loss. Same optional contract as the spool
  // counters: an older worker mid-rolling-restart contributes 0 rather than
  // making the node-wide total undefined.
  forwardDropped?: number;
  // Listeners that failed to bind and are being retried. Optional, as above.
  syslogListenersDown?: number;
  // Detection-pipeline counters. Optional on the same contract as the spool
  // counters: an older worker mid-rolling-restart contributes 0 rather than
  // making the node-wide total undefined.
  logsProcessed?: number;
  aiSampled?: number;
  aiAnalyzed?: number;
  aiErrors?: number;
  correlationMatches?: number;
  alertsCreated?: number;
  offensesCreated?: number;
}): void {
  if (!cluster.worker) return; // single-process mode: no IPC needed
  ensureWorkerStatsReceiver(); // start caching the primary's broadcast snapshot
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
    // Listeners that are not open and background jobs that are stuck, from
    // whichever worker they are in to whichever worker is asked.
    health: localHealthFacts(),
    memoryMB: Math.round(mem.heapUsed / 1024 / 1024),
    uptime: Math.floor(process.uptime()),
  });
}

// getClusterStats() below reports two things about the node's own faults:
// `syslogListenersDown` — syslog listeners not open, the larger of the workers'
// reports and this process's own count — and `nodeHealth`, every closed
// listener and stuck background job by name, merged from every worker's facts
// and this process's own (with no workers there is no report to merge).
let localListenersDown: () => number = () => 0;
/** The process that owns the syslog listeners says how many of its own are closed (server/index.ts). */
export function provideLocalListenersDown(fn: () => number): void { localListenersDown = fn; }

/**
 * Returns aggregated stats across all known workers.
 * Only meaningful in the primary process; in workers returns this worker's data.
 */
export function getClusterStats(): {
  workers: WorkerStats[];
  totalEps: number;
  totalPeakEps: number;
  totalEnqueued: number;
  totalWritten: number;
  totalDropped: number;
  workerCount: number;
  configuredWorkers: number;
  totalSpooled: number;
  spoolDroppedDiskFull: number;
  spoolBytes: number;
  syslogListenersDown: number;
  nodeHealth: NodeHealthSummary;
  gate: Record<string, number>;
  pipeline: Record<string, number>;
} {
  // In a worker, read the snapshot the primary broadcast (workerStats is only
  // populated in the primary). In the primary / single-process, read the local
  // map directly.
  const source = cluster.worker ? workerCachedSnapshot : Array.from(workerStats.values());
  const workers = source.filter(w => Date.now() - w.lastSeen < 15_000); // exclude stale workers

  const sum = (f: keyof WorkerStats) => workers.reduce((s, w) => s + ((w[f] as number) || 0), 0);
  return {
    workers,
    totalEps:          sum('eps'),
    // Sum of each worker's peak, which is an UPPER BOUND on the node's true peak
    // (the workers' peaks need not have coincided). Reported as such rather than
    // omitted: the alternative on an API worker is a flat 0, since that process
    // never ingests anything.
    totalPeakEps:      sum('peakEps'),
    // Carried per worker but never summed, so every cluster-wide consumer had to
    // fall back to a process-local count that is 0 on any worker not doing ingest.
    totalEnqueued:     sum('totalEnqueued'),
    totalWritten:      sum('totalWritten'),
    totalDropped:      sum('totalDropped'),
    workerCount:       workers.length,
    configuredWorkers: WORKER_COUNT,
    // Spool back-pressure, node-wide. The health endpoint judges log_ingestion
    // degraded from dropped/spooled counters; judged from an API worker's own
    // (necessarily zero) copies, an ingest worker actively shedding events
    // still read "healthy" on the operations dashboard.
    totalSpooled:         sum('totalSpooled'),
    spoolDroppedDiskFull: sum('spoolDroppedDiskFull'),
    spoolBytes:           sum('spoolBytes'),
    syslogListenersDown:  Math.max(sum('syslogListenersDown'), localListenersDown()),
    nodeHealth:           summariseNodeHealth(mergeHealthFacts([...workers.map((w) => w.health), localHealthFacts()])),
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
    // Node-wide detection pipeline. Without these, /api/system-status could only
    // report the counters of whichever worker happened to serve the poll — which
    // on a 4-worker node is the ingesting one about a quarter of the time, so the
    // Detection Pipeline panel flapped between real numbers and all zeros between
    // consecutive 15s refreshes.
    pipeline: {
      logsProcessed:      sum('logsProcessed'),
      aiSampled:          sum('aiSampled'),
      aiAnalyzed:         sum('aiAnalyzed'),
      aiErrors:           sum('aiErrors'),
      correlationMatches: sum('correlationMatches'),
      alertsCreated:      sum('alertsCreated'),
      offensesCreated:    sum('offensesCreated'),
    },
  };
}

/**
 * Every process's health facts on this node, merged — the largest of each
 * (server/nodeHealth.ts). The growth advisor's measurements travel this way:
 * the busiest worker's figure reaches whichever worker is asked.
 */
export function getNodeHealthFacts(): Record<string, number> {
  const source = cluster.worker ? workerCachedSnapshot : Array.from(workerStats.values());
  const live = source.filter((w) => Date.now() - w.lastSeen < 15_000);
  return mergeHealthFacts([...live.map((w) => w.health), localHealthFacts()]);
}

/**
 * Self-healing recycle counters (crash / heap-recycle / hang-kill), fleet-wide.
 * In a worker returns the primary's last broadcast; in the primary/single-process
 * the live counters. Surfaced on /metrics so the harness is observable and an
 * operator can alert on a rising rate.
 */
export function getWorkerRecycles(): RecycleCounts {
  return cluster.worker ? { ...cachedRecycles } : { ...workerRecycles };
}
