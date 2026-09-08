/**
 * Cluster leader election (Tier 2 — HA correctness).
 *
 * The "heavy background engines" block in index.ts (UEBA, storage tiering,
 * retention enforcement, alert stitching, community sync, causality, …) writes to
 * shared tenant tables and MUST run on exactly ONE process cluster-wide. It was
 * gated only by `workerId() <= 1`, which is process-local: in a multi-NODE
 * deployment every node's worker-1 ran the whole block, so a 3-node cluster ran
 * retention deletes, UEBA anomaly writes, tiering moves, and community-sync
 * fabrication 3× — duplicate writes and races (the exact hazard the block's own
 * comment warns about).
 *
 * This elects a single leader across the whole cluster with a Postgres SESSION
 * advisory lock: the first process to win `pg_try_advisory_lock(k1,k2)` on a
 * pinned connection is the leader and holds the lock for its lifetime. If the
 * leader dies, its session ends, Postgres auto-releases the lock, and a follower
 * acquires it on its next poll (automatic failover). onBecomeLeader() fires the
 * singleton-engine startup exactly once — at boot for the initial winner, or later
 * for a promoted follower.
 *
 * Flag: CLUSTER_LEADER_ELECTION (default OFF). When off, isClusterLeader() falls
 * back to the historical `workerId() <= 1` gate, so single-node / current
 * deployments behave byte-for-byte as before and onBecomeLeader fires immediately
 * on worker 1. Turn it ON for multi-node clusters sharing one Postgres.
 *
 * #StumpIndustriesLLC;)
 */

import { copyPool } from "./db";
import { createChildLogger } from "./logger";
import { workerId } from "./cluster";

const llog = createChildLogger("leader");

// A stable advisory-lock key pair identifying the "cluster singleton engines"
// leadership. Two int4s (pg_try_advisory_lock(int4,int4)) — fixed constants so
// every node contends for the SAME lock.
const LOCK_K1 = 0x4558_5349 | 0; // "EXSI" folded into a signed int4
const LOCK_K2 = 0x0001;          // lock #1: cluster-singleton engines

const ENABLED = process.env.CLUSTER_LEADER_ELECTION === "true";
const POLL_MS = Math.max(2000, parseInt(process.env.CLUSTER_LEADER_POLL_MS ?? "15000", 10));

let _leader = false;
let _client: any = null;              // pinned connection holding the lock (leader only)
let _timer: NodeJS.Timeout | null = null;
let _stopped = false;
let _onElected: Array<() => void> = [];
let _onLost: Array<() => void> = [];
let _electedFired = false;

/** True when THIS process should run cluster-wide singleton work. With election
 *  disabled, defers to the historical per-node worker gate so nothing changes for
 *  single-node deployments. */
export function isClusterLeader(): boolean {
  if (!ENABLED) return workerId() <= 1;
  return _leader;
}

/** Register a callback fired exactly once when this process becomes leader —
 *  immediately if it already is (or election is disabled and this is worker ≤1),
 *  otherwise when it wins the lock (boot or failover). */
export function onBecomeLeader(cb: () => void): void {
  // Keep the callback in a PERMANENT registry so it re-fires on every promotion
  // (initial win AND a later failover after leadership was lost). The old code
  // dropped it on the immediate-fire path and fireElected() emptied the queue, so a
  // demoted-then-repromoted process never restarted its engines. If already leader,
  // also run it now (the _electedFired latch prevents a same-term double-fire).
  _onElected.push(cb);
  if (isClusterLeader()) {
    try { cb(); } catch (e: any) { llog.error(`onBecomeLeader callback failed: ${e?.message ?? e}`); }
  }
}

/** Register a callback fired when this process LOSES leadership (its pinned PG
 *  session died / was killed). Used to STOP the cluster-singleton engines so a
 *  promoted follower is the only process running them — without this the demoted
 *  leader kept its engines running and both processes double-wrote (split-brain). */
export function onLoseLeader(cb: () => void): void {
  _onLost.push(cb);
}

function fireElected(): void {
  if (_electedFired) return;
  _electedFired = true;
  // Iterate the PERSISTENT registry (do not clear it) so re-promotion works.
  for (const cb of _onElected) {
    try { cb(); } catch (e: any) { llog.error(`onBecomeLeader callback failed: ${e?.message ?? e}`); }
  }
}

function fireLost(): void {
  if (!_electedFired) return;   // never elected → nothing was started, nothing to stop
  _electedFired = false;        // reset the latch so a later re-promotion re-fires fireElected()
  for (const cb of _onLost) {
    try { cb(); } catch (e: any) { llog.error(`onLoseLeader callback failed: ${e?.message ?? e}`); }
  }
}

async function tryAcquire(): Promise<void> {
  if (_stopped) return;

  // Already leader → verify the pinned session is still alive; if it died, drop
  // leadership so the next poll (here or on a peer) can re-acquire.
  if (_leader && _client) {
    try { await _client.query("SELECT 1"); return; }
    catch {
      llog.warn("Leader session lost — relinquishing leadership and stopping singleton engines");
      _leader = false;
      // DESTROY the pinned connection — release(true) — never return it to the
      // pool. A failed SELECT 1 does not prove the session is dead: a statement
      // timeout or a transient blip leaves it alive, and a plain release() puts
      // a live session that still HOLDS the advisory lock back into the pool.
      // From there every pg_try_advisory_lock in the whole cluster returns
      // false forever (verified against real Postgres: the lock rides the idle
      // pooled session, and pool reuse keeps that session alive indefinitely) —
      // a permanently leaderless cluster, with retention, UEBA, tiering and the
      // SOAR schedulers all silently stopped on every node. Destroying ends the
      // session, so Postgres frees the lock either way.
      try { _client.release(true); } catch {}
      _client = null;
      // Stop the cluster-singleton engines this process started — a follower on
      // another node will acquire the (PG-auto-released) lock and start its own, so
      // without this both processes run them (split-brain / duplicate writes). Return
      // rather than re-acquire in the SAME tick: the next poll (≤ POLL_MS) re-acquires,
      // avoiding a stop→start thrash. There is a bounded, self-healing overlap window
      // (our detection latency + the follower's head start); the singleton writes are
      // idempotent (retention deletes already-expired rows, tiering/UEBA/stitching are
      // keyed upserts), so a transient double-run is safe.
      fireLost();
      return;
    }
  }

  const client = await copyPool.connect();
  try {
    const r = await client.query("SELECT pg_try_advisory_lock($1, $2) AS ok", [LOCK_K1, LOCK_K2]);
    if (r.rows?.[0]?.ok === true) {
      _client = client;        // PIN — never release while leader; the session holds the lock
      _leader = true;
      // pg-pool removes its idle 'error' listener when a client is checked out,
      // and pg emits 'error' on the CLIENT when the backend goes away between
      // queries (a Postgres restart, failover, PgBouncer reset — "Connection
      // terminated unexpectedly" / 57P01). With no listener that is an
      // EventEmitter throw → uncaughtException → the leader WORKER died on
      // every `systemctl restart postgresql`, instead of the designed
      // "Leader session lost" demotion below. Same handling, event-driven.
      client.on("error", (err: any) => {
        if (_client !== client) return;
        llog.warn(`Leader session errored (${err?.message ?? String(err)}) — relinquishing leadership and stopping singleton engines`);
        _leader = false;
        try { client.release(true); } catch {}
        _client = null;
        fireLost();
      });
      llog.info("Acquired cluster leadership (advisory lock held)");
      fireElected();
    } else {
      client.release();        // a peer holds the lock → stay a follower
    }
  } catch (e: any) {
    // Destroy, don't pool: if the error struck between the lock being granted
    // server-side and the result reaching us, a plain release() would strand
    // the lock exactly as above. A connection that just errored is not worth
    // recycling anyway.
    try { client.release(true); } catch {}
    llog.warn(`Leader acquisition attempt failed (will retry): ${e?.message ?? e}`);
  }
}

/** Begin leader election. Awaits the FIRST acquisition attempt so isClusterLeader()
 *  is accurate for synchronous boot gating, then polls for failover. No-op (resolves
 *  immediately) when election is disabled — the worker gate stands in. */
export async function startLeaderElection(): Promise<void> {
  if (!ENABLED) {
    llog.info("CLUSTER_LEADER_ELECTION off — using per-node worker gate (single-node behavior)");
    return;
  }
  // Double-start guard — checked BEFORE the await (two concurrent starts would
  // otherwise both pass and spawn two poll loops; matches fleetMonitor).
  if (_timer) return;
  _stopped = false;
  await tryAcquire();
  if (_timer) return; // re-check: another start may have finished during the await
  _timer = setInterval(() => { void tryAcquire(); }, POLL_MS);
  _timer.unref?.();
  llog.info(`Leader election started (poll=${POLL_MS}ms, leader=${_leader})`);
}

export function stopLeaderElection(): void {
  _stopped = true;
  if (_timer) { clearInterval(_timer); _timer = null; }
  // Release the lock explicitly on graceful shutdown so a peer promotes fast
  // (don't wait for the TCP session to time out).
  if (_client) {
    const c = _client; _client = null; _leader = false;
    c.query("SELECT pg_advisory_unlock($1, $2)", [LOCK_K1, LOCK_K2])
      .catch(() => {})
      // Destroy regardless of whether the unlock succeeded: if it failed, a
      // plain release() would strand the still-held lock in the pool (see
      // tryAcquire); if it succeeded, retiring one connection costs nothing.
      .finally(() => { try { c.release(true); } catch {} });
  }
}

export function getLeaderStatus(): { enabled: boolean; leader: boolean } {
  return { enabled: ENABLED, leader: isClusterLeader() };
}
