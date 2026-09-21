/**
 * Cluster-wide single-use guard for authentication artifacts (TOTP codes, SAML
 * assertion IDs, OIDC id_token jti).
 *
 * Both replay caches used to be per-process in-memory Maps. ExSIEM runs multi-worker
 * (cluster.ts) and can run multi-node, so a captured-but-still-valid TOTP code or SAML
 * assertion replayed against a DIFFERENT worker hit a cold cache and was accepted: the
 * single-use guarantee held per process, not per fleet. That is the whole point of the
 * guard, so it has to be shared state.
 *
 * It also merges the old check-then-mark pair into ONE atomic claim. The previous shape
 * (`if (isReplayed(x)) reject; ... markUsed(x)`) is itself a TOCTOU: two concurrent
 * requests carrying the same code both pass the check before either marks, so even a
 * single process could accept the same code twice.
 *
 * The claim is a single INSERT … ON CONFLICT that also handles expiry:
 *   - no row, or a row whose window has passed  → we take it, returns true (first use)
 *   - a live row                                → nobody updates, returns false (REPLAY)
 * Postgres serialises the conflicting writers, so exactly one caller can ever win.
 *
 * FAILURE POLICY — fail closed (audit L-01). When the shared store cannot answer, the
 * artifact is REFUSED (treated as a replay). The previous policy fell back to the
 * per-process map on any error, reasoning that a DB outage fails the login anyway;
 * but the failure that matters is not an outage — it is this ONE statement failing
 * (a missing grant on auth_replay_guard, a dropped table, a pool that answers reads
 * and times out on writes) while the user load beside it succeeds. Under that failure
 * every worker and every node kept its own map, so a captured assertion or code was
 * accepted once PER PROCESS. The only deployment in which the local map is the whole
 * truth is a process that is provably alone — see isVerifiedSingleWorker — and only
 * there does the fallback remain. There is deliberately no environment override: a
 * replay store that fails on a multi-worker install is an incident to fix, and a
 * switch that makes it quiet would be the bypass the audit described with a name.
 *
 * #StumpIndustriesLLC;)
 */
import { db } from "./db";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { RESOLVED_WORKER_COUNT } from "./cluster";

const log = createChildLogger("auth-replay");

// Local fallback, used only when the shared store is unreachable AND this process is
// verifiably the only one that could accept the artifact.
const _local = new Map<string, number>();
const LOCAL_MAX = 20_000;

function localClaim(key: string, ttlMs: number, nowMs: number): boolean {
  const prev = _local.get(key);
  if (prev !== undefined && prev > nowMs) return false; // live → replay
  if (_local.size > LOCAL_MAX) {
    for (const [k, exp] of _local) if (exp <= nowMs) _local.delete(k);
    if (_local.size > LOCAL_MAX) _local.clear();
  }
  _local.set(key, nowMs + ttlMs);
  return true;
}

// Record an artifact the SHARED store accepted, so the local map is a superset
// of everything this process accepted — not only what it accepted while the
// store was down. Without this, a code claimed at t0 through Postgres could be
// replayed at t0+10 s if the store failed in between: the fallback found no
// entry and answered "first". Same bound as localClaim; decides nothing.
function localRecord(key: string, expiresMs: number): void {
  if (_local.size > LOCAL_MAX) {
    const nowMs = Date.now();
    for (const [k, exp] of _local) if (exp <= nowMs) _local.delete(k);
    if (_local.size > LOCAL_MAX) _local.clear();
  }
  _local.set(key, expiresMs);
}

// ── Topology: is this process provably the only one that could accept the artifact? ──

export interface ReplayGuardTopology {
  /** Worker processes this node runs (cluster.ts's resolution of CLUSTER_WORKERS / NODE_ENV). */
  workerCount: number;
  /** EXSIEM_MODE: "standalone" is one node; "manager"/"ingest" declare a fleet. */
  mode: string;
  /** DB_CLUSTER_NODE_COUNT: an explicitly declared multi-node topology. */
  declaredNodeCount: number;
  /**
   * This process is running under a container orchestrator that owns how many
   * copies of it exist (audit 2.1339.0 L-05). Optional so the three fields above
   * keep their meaning on a bare-metal or Compose install, where absent is the
   * honest answer.
   */
  orchestrated?: boolean;
}

/**
 * True when the platform, not this process, decides how many copies run.
 * `KUBERNETES_SERVICE_HOST` is injected into EVERY pod by kubelet, so it is not
 * something an operator has to remember to set — which is the whole point: the
 * topology declarations ARE something they have to remember, and L-05 is what
 * happens when they do not.
 */
export function runningUnderOrchestrator(env: NodeJS.ProcessEnv = process.env): boolean {
  return !!(env.KUBERNETES_SERVICE_HOST || env.KUBERNETES_PORT);
}

/** The running process's topology, from the same sources the server sizes itself by. */
export function currentReplayGuardTopology(env: NodeJS.ProcessEnv = process.env): ReplayGuardTopology {
  return {
    workerCount: RESOLVED_WORKER_COUNT,
    mode: String(env.EXSIEM_MODE || "standalone").trim().toLowerCase(),
    declaredNodeCount: Math.max(1, parseInt(env.DB_CLUSTER_NODE_COUNT ?? "1", 10) || 1),
    orchestrated: runningUnderOrchestrator(env),
  };
}

/**
 * True only when every request that could present this artifact must land on THIS
 * process, so the in-process map is the complete replay record:
 *   • exactly one worker — cluster.ts runs the server inline in the primary when the
 *     resolved count is 1, so there is no sibling with a cold cache;
 *   • standalone mode — a manager or ingest node shares its session store, and so its
 *     logins, with the other nodes of the fleet;
 *   • no declared multi-node database topology, for the same reason.
 *   • not under a container orchestrator — see below.
 * Anything else is "not verified", which means fail closed. Production auto-scales to
 * os.cpus() workers unless CLUSTER_WORKERS=1 is set, so a default production install
 * is NOT single-worker and gets no fallback.
 *
 * The orchestrator clause closes audit 2.1339.0 L-05. The three declarations above are
 * things an operator has to SET; omitted, they defaulted to "standalone, one node",
 * which is an inference dressed as a proof. A Helm install with
 * `config.clusterWorkers: "1"` and `replicaCount: 2` rendered neither of them, so every
 * pod in a multi-pod fleet satisfied the test and, during a replay-store outage, each
 * one could accept the same TOTP code, SAML assertion id or OIDC jti once. Under
 * Kubernetes a process cannot prove it is alone even at `replicas: 1`: a RollingUpdate
 * with `maxSurge: 1` — what this chart picks for a ReadWriteMany volume — deliberately
 * runs the new pod beside the old one. So orchestrated processes never infer the proof;
 * they fail closed, and the chart now also renders DB_CLUSTER_NODE_COUNT so the fleet
 * size is declared rather than guessed either way.
 */
export function isVerifiedSingleWorker(t: ReplayGuardTopology): boolean {
  if (t.orchestrated) return false;
  return t.workerCount === 1 && t.mode === "standalone" && t.declaredNodeCount <= 1;
}

let _topologyOverride: ReplayGuardTopology | null = null;
/** Test seam: pin the topology the failure path consults (null restores the live one). */
export function _setReplayGuardTopologyForTests(t: ReplayGuardTopology | null): void {
  _topologyOverride = t;
}

let _tableReady: Promise<void> | null = null;
function ensureTable(): Promise<void> {
  if (_tableReady) return _tableReady;
  {
    const p: Promise<void> = db.execute(sql`
      CREATE TABLE IF NOT EXISTS auth_replay_guard (
        key text PRIMARY KEY,
        expires_at timestamptz NOT NULL
      )
    `).then(async () => {
      // Expired rows are dead weight; index the sweep column.
      await db.execute(sql`CREATE INDEX IF NOT EXISTS idx_auth_replay_expires ON auth_replay_guard (expires_at)`)
        .catch(() => { /* index is an optimisation, not a correctness requirement */ });
    }).catch((e: any) => {
      _tableReady = null; // let a later call retry
      throw e;
    });
    _tableReady = p;
    return p;
  }
}

// A failing store during an outage would otherwise write one audit row per login
// attempt; one per minute names the condition without flooding the trail.
const FAILURE_AUDIT_INTERVAL_MS = 60_000;
let _lastFailureAuditAt = 0;
function reportSharedStoreFailure(key: string, err: unknown, refused: boolean): void {
  const now = Date.now();
  if (now - _lastFailureAuditAt < FAILURE_AUDIT_INTERVAL_MS) return;
  _lastFailureAuditAt = now;
  // Lazy import: security.ts is a large module and this file is imported by every
  // login path; the audit hook is only needed on the failure path.
  import("./security").then(({ auditLog, SecurityEvents }) => {
    auditLog(SecurityEvents.SUSPICIOUS_ACTIVITY, {
      reason: "auth_replay_store_unavailable",
      artifact: key.split(":")[0],
      refused,
      error: (err as any)?.message ?? String(err),
    });
  }).catch(() => { /* the log line above already names the condition */ });
}

/**
 * Atomically claim `key` for `ttlMs`. Returns true when the caller is the FIRST to claim
 * it (i.e. this use is legitimate), false when a live claim already exists (a REPLAY) —
 * or when the shared store failed and this process cannot vouch for the fleet.
 */
export async function claimOnce(key: string, ttlMs: number): Promise<boolean> {
  const nowMs = Date.now();
  try {
    await ensureTable();
    const expires = new Date(nowMs + ttlMs);
    const res: any = await db.execute(sql`
      INSERT INTO auth_replay_guard (key, expires_at)
      VALUES (${key}, ${expires})
      ON CONFLICT (key) DO UPDATE SET expires_at = EXCLUDED.expires_at
        WHERE auth_replay_guard.expires_at <= now()
      RETURNING key
    `);
    const rows = res?.rows ?? res ?? [];
    // Opportunistically drop expired rows so the table cannot grow without bound.
    if (Math.random() < 0.01) {
      db.execute(sql`DELETE FROM auth_replay_guard WHERE expires_at <= now() - INTERVAL '1 hour'`)
        .catch(() => { /* best-effort */ });
    }
    const accepted = rows.length > 0;
    if (accepted) localRecord(key, nowMs + ttlMs);
    return accepted;
  } catch (e: any) {
    const topology = _topologyOverride ?? currentReplayGuardTopology();
    if (isVerifiedSingleWorker(topology)) {
      log.warn(
        `shared replay store unavailable (${e?.message ?? String(e)}) — single-worker standalone process, ` +
        `so the per-process guard (which also records every claim the store accepted) is the complete record; falling back to it`,
      );
      reportSharedStoreFailure(key, e, false);
      return localClaim(key, ttlMs, nowMs);
    }
    log.error(
      `shared replay store unavailable (${e?.message ?? String(e)}) — refusing the one-time artifact: ` +
      `${topology.workerCount} worker(s), mode ${topology.mode}, ${topology.declaredNodeCount} node(s) declared` +
      `${topology.orchestrated ? ", running under a container orchestrator (pod count is not this process's to know, and a rolling update overlaps pods even at one replica)" : ""}, ` +
      `so a per-process guard could not block a replay against a sibling. Restore auth_replay_guard to restore logins.`,
    );
    reportSharedStoreFailure(key, e, true);
    return false;
  }
}

/** Test seam: drop the in-process fallback state. */
export function _resetLocalReplayState(): void {
  _local.clear();
}
