import { cycleWatch, LONG_CYCLE_LIMIT_MS } from "./cycleWatch";
import os from "os";
import fs from "fs";
import path from "path";
import { createChildLogger } from "./logger";
import { workerId } from "./cluster";
import { clusterFetch } from "./lib/clusterTls";
import { createIngestSpool, fsyncPolicyFromEnv, fsyncIntervalFromEnv, type IngestSpool, type FsyncPolicy } from "./ingestSpool";
import { createSpoolOwnership, spoolOwnerFromEnv, spoolLeaseTtlMs } from "./spoolOwnership";

const fwdLog = createChildLogger("ingest-forwarder");

// ── In-memory buffer for failed log forwarding ────────────────────────────────

const MAX_BUFFER = 50_000;
// PER-TENANT cap above; this is the cap across ALL tenants. Without it, residency
// was 50,000 × (number of tenants shipping during an outage) with no bound at all.
// Defaults to 4× the per-tenant cap, so single-tenant behaviour is unchanged.
const MAX_BUFFER_TOTAL = Math.max(
  MAX_BUFFER,
  parseInt(process.env.EXSIEM_FORWARD_BUFFER_MAX_TOTAL ?? "200000", 10) || 200_000,
);
// Max logs sent per forward request. A full-buffer flush (up to MAX_BUFFER) in
// one request would blow the manager's 10MB body cap and its per-statement bind
// limit, so a backlog could never drain. Bounded chunks drain over several ticks.
const MAX_FORWARD_CHUNK = 5_000;
const logBufferByTenant = new Map<string, any[]>();
let retryInterval: NodeJS.Timeout | null = null;
let heartbeatInterval: NodeJS.Timeout | null = null;

// Events discarded because the in-memory forward buffer was full. On an INGEST
// node this is the only place valid security logs are lost, and it was visible
// only as a log line: the node-wide SLO series `exsiem_ingest_dropped_total`
// (documented "target: 0 — valid security logs are never dropped") is fed by the
// batchLogWriter, which an ingest node does not use. So a node that could not
// reach its manager silently shed telemetry while the metric that exists to prove
// zero-drop kept reporting 0. Counted here and exported so the loss is alertable.
let forwardBufferDropped = 0;

/** Valid logs discarded by forward-buffer overflow on this worker. */
export function getForwardBufferDropped(): number {
  return forwardBufferDropped;
}

function noteForwardDrop(tid: string, n: number, why: string): void {
  if (n <= 0) return;
  forwardBufferDropped += n;
  fwdLog.warn(`${why} for tenant ${tid}: dropped ${n} logs (forward-buffer total ${forwardBufferDropped})`);
}

// ── Durable forward spool ─────────────────────────────────────────────────────
// The other half of the zero-drop story. HA_AND_RECOVERY.md tells an operator
// that INGEST_SPOOL_ENABLED=true means "disk spool replays at boot" and gives
// "zero-loss ingest across node crashes and DB blips" — but that flag only ever
// reached batchLogWriter, and an INGEST node never touches batchLogWriter. So on
// the one role whose entire job is to hold logs until the manager comes back,
// the documented guarantee was not in force:
//
//   • overflow — past 50k buffered events the oldest were shed outright;
//   • restart  — the buffer was memory-only, so a redeploy or crash during a
//                manager outage vaporised the ENTIRE backlog, silently.
//
// The same proven spool the batch writer uses (segmented NDJSON, disk-bounded,
// at-least-once replay, oldest-first, 0600) now backs the forward buffer, so
// overflow spills to disk instead of over the side and a restart replays it.
// Loss narrows to the one sanctioned case: a physically full disk cap, counted.
//
// Deliberately keyed to the SAME env flag rather than a new one — an operator
// who enabled durability per the docs expects durability, and should not have to
// discover that ingest nodes needed a second switch. A separate subtree keeps
// these segments away from the batch writer's.
type SpooledForward = { t: string; l: any };

/**
 * The same default rule as batchLogWriter: ON in production unless the operator
 * opts out with INGEST_SPOOL_ENABLED=false; "true" turns it on anywhere; unset
 * outside production keeps it off (dev/test byte-compat).
 *
 * This module used to read only the literal "true", so a production ingest node
 * with the flag unset had NO spool while docs/CONFIGURATION.md promised "`true`
 * in production" and the batch writer on the same build honoured exactly that.
 * The forward path is the ONE role whose entire job is to hold logs through a
 * manager outage, and it was the one role that silently ran without the
 * backstop. Exported as a pure resolver so the matrix is testable in-process
 * (the module-level constant is fixed at import).
 */
export function resolveForwardSpoolEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.INGEST_SPOOL_ENABLED === "true"
    || (env.INGEST_SPOOL_ENABLED === undefined && env.NODE_ENV === "production");
}

const FWD_SPOOL_ENABLED = resolveForwardSpoolEnabled(process.env);
const FWD_SPOOL_BASE = process.env.INGEST_SPOOL_DIR || path.join(process.cwd(), ".ingest-spool");
const FWD_SPOOL_MAX_DISK_MB = parseInt(process.env.INGEST_SPOOL_MAX_DISK_MB ?? "10240", 10);
const FWD_SPOOL_SEGMENT_MB = parseInt(process.env.INGEST_SPOOL_SEGMENT_MB ?? "64", 10);
const FWD_SPOOL_FSYNC: FsyncPolicy = fsyncPolicyFromEnv();
// Bounded replay per tick so draining a large backlog can't monopolise the loop.
const MAX_REPLAY_BATCHES_PER_TICK = 20;

// `undefined` = not yet resolved, `null` = disabled or unavailable (never retried,
// so a broken disk doesn't cost a mkdir syscall per overflow).
let fwdSpool: IngestSpool<SpooledForward> | null | undefined;
let forwardSpooledTotal = 0;

function getForwardSpool(): IngestSpool<SpooledForward> | null {
  if (fwdSpool !== undefined) return fwdSpool;
  if (!FWD_SPOOL_ENABLED) { fwdSpool = null; return null; }
  try {
    // Per-worker dir: every worker forwards (SO_REUSEPORT), so two processes must
    // never race the same segment files.
    // …and on a volume several instances share, no two INSTANCES either: the
    // directory carries this instance's name, and a backlog whose instance is
    // gone is adopted here (spoolOwnership.ts).
    const ownership = createSpoolOwnership({
      root: path.join(FWD_SPOOL_BASE, "forward"), owner: spoolOwnerFromEnv(), workerId: workerId(), ttlMs: spoolLeaseTtlMs(),
      log: { info: (m) => fwdLog.info(m), warn: (m) => fwdLog.warn(m) },
    });
    fwdSpool = createIngestSpool<SpooledForward>({
      dir: ownership.dir,
      maxDiskMb: FWD_SPOOL_MAX_DISK_MB,
      segmentMaxBytes: FWD_SPOOL_SEGMENT_MB * 1024 * 1024,
      fsync: FWD_SPOOL_FSYNC,
      fsyncIntervalMs: fsyncIntervalFromEnv(),
    });
    ownership.start(fwdSpool);
    fwdLog.info(`Durable forward spool enabled → ${ownership.dir}`);
  } catch (e: any) {
    fwdSpool = null;
    fwdLog.warn(`Forward spool init failed (${e?.message ?? String(e)}) — overflow will be dropped and counted`);
  }
  return fwdSpool;
}

/** Bytes currently held on disk awaiting replay, and events durably accepted. */
export function getForwardSpoolStats(): { enabled: boolean; bytes: number; spooledTotal: number } {
  const spool = getForwardSpool();
  return { enabled: !!spool, bytes: spool ? spool.sizeBytes() : 0, spooledTotal: forwardSpooledTotal };
}

/**
 * What one buffering call cost a tenant: events that went durably to disk and
 * events that were lost. Threaded OUT of shedOverflow rather than inferred from
 * a before/after delta of the module counters, because the global cap sheds
 * other tenants' events in the same synchronous pass and a delta would bill
 * those to whichever shipper happened to be calling.
 */
type ShedAccount = { tid: string; spooled: number; dropped: number };

/**
 * Events displaced from the in-memory buffer. Spool them if we can; count a drop
 * only for what disk could not hold. This is the single place forward-path loss
 * is decided, so there is no unaccounted shed path.
 *
 * `acct` (when its tenant matches) receives this call's spooled/dropped counts
 * so the caller that caused the shed can tell its shipper the truth.
 */
function shedOverflow(tid: string, overflow: any[], why: string, acct?: ShedAccount): void {
  if (overflow.length <= 0) return;
  const bill = acct && acct.tid === tid ? acct : undefined;
  const drop = (n: number, reason: string) => {
    if (n <= 0) return;
    noteForwardDrop(tid, n, reason);
    if (bill) bill.dropped += n;
  };
  const spool = getForwardSpool();
  if (spool) {
    const { appended, dropped, unserializable } = spool.append(overflow.map((l) => ({ t: tid, l })));
    // `dropped` is the disk cap evicting WHOLE oldest segments — the only
    // sanctioned loss, and the reason it is still counted rather than hidden.
    drop(dropped, "Forward spool disk cap reached");
    if (appended > 0) {
      forwardSpooledTotal += appended;
      if (bill) bill.spooled += appended;
      // This path already did the right accounting by inference
      // (`appended < overflow.length`); append() now reports the count directly,
      // which also separates an unserializable event from a partial write.
      drop(unserializable, "Unserializable event could not be spooled");
      drop(overflow.length - appended - unserializable, why);
      return;
    }
    // appended === 0: the write itself failed (ENOSPC/EROFS/EDQUOT). Nothing was
    // durably accepted, so fall through and count the loss honestly.
  }
  drop(overflow.length, why);
}

// Re-buffer logs whose forward to the manager failed, prepending them ahead of
// anything that arrived during the attempt. Clamps available room to >= 0 so a
// full buffer spools (or counts) the overflow instead of silently discarding the
// entire retry batch via a negative slice length; uses concat rather than
// unshift(...spread) to avoid a stack overflow on large batches.
function requeueFailed(tid: string, toRetry: any[]): ShedAccount {
  const acct: ShedAccount = { tid, spooled: 0, dropped: 0 };
  const existing = logBufferByTenant.get(tid) ?? [];
  const room = Math.max(0, MAX_BUFFER - existing.length);
  const keep = toRetry.slice(0, room);
  shedOverflow(tid, toRetry.slice(room), "Forward buffer full", acct);
  logBufferByTenant.set(tid, keep.concat(existing));
  enforceGlobalCap(acct);
  return acct;
}

/**
 * Cap the in-memory buffer, spilling the displaced OLDEST events to disk.
 *
 * Order note: the newest stay in memory and the oldest go to the spool, so
 * replay is not globally chronological. That is the right trade — events carry
 * their own timestamps and the store sorts on them, whereas the alternative is
 * losing the oldest entirely, which is what this replaces.
 *
 * Returns what the call cost THIS tenant (spooled / dropped), so the shipper
 * that pushed the batch is told about the loss it caused rather than a 2xx.
 * Because the buffer sheds oldest-first, the displaced events may predate the
 * batch being buffered; the account is net ("accepting this batch cost N
 * events"), not an identification of which events left.
 */
function capBuffer(tid: string, next: any[], why: string): ShedAccount {
  const acct: ShedAccount = { tid, spooled: 0, dropped: 0 };
  if (next.length > MAX_BUFFER) {
    shedOverflow(tid, next.slice(0, next.length - MAX_BUFFER), why, acct);
    logBufferByTenant.set(tid, next.slice(-MAX_BUFFER));
  } else {
    logBufferByTenant.set(tid, next);
  }
  enforceGlobalCap(acct);
  return acct;
}

/**
 * Events currently held in memory: across every tenant, or for one tenant when
 * `tenantId` is given. The across-every-tenant figure is the bounded quantity.
 */
export function getForwardBufferedTotal(tenantId?: string): number {
  if (tenantId !== undefined) return logBufferByTenant.get(tenantId)?.length ?? 0;
  return bufferedTotal();
}

/** Events currently held in memory across every tenant. */
function bufferedTotal(): number {
  let n = 0;
  for (const buf of logBufferByTenant.values()) n += buf.length;
  return n;
}

/**
 * Bound the buffer across ALL tenants, not just within each one.
 *
 * MAX_BUFFER is per-tenant, and `logBufferByTenant` grows a new 50,000-event
 * entry for every tenant that ships during an outage — so total residency was
 * 50,000 × (number of tenants), with nothing bounding it. A manager outage on a
 * busy multi-tenant ingest node therefore ended in an OOM kill rather than a
 * graceful shed, and an OOM loses the whole buffer AND stops collection: strictly
 * worse than the bounded loss the per-tenant cap was written to produce.
 *
 * Eviction is MAX-MIN FAIR: each round shaves the largest holder down to the
 * runner-up's level (or, when the top is tied, by an equal share of the excess),
 * so repeated rounds converge on an equal share. Two cheaper policies were both
 * wrong for a multi-tenant collector:
 *
 *   • evict-oldest-globally — the quiet tenant that shipped ten events an hour
 *     ago is exactly what disappears when a neighbour floods;
 *   • evict-the-largest-outright — the reverse unfairness: a tenant that is
 *     merely BIG gets emptied to zero to spare incumbents nothing was wrong with.
 *
 * A neighbour's volume must not decide whose telemetry survives. With the durable
 * spool on the evicted events go to disk and nothing is lost, so this governs only
 * who takes the slower path; with the spool off it decides who loses data, which
 * is precisely why the fair policy is the one worth paying for.
 */
function enforceGlobalCap(acct?: ShedAccount): void {
  let total = bufferedTotal();
  if (total <= MAX_BUFFER_TOTAL) return;
  // Bounded independently of the loop's own arithmetic: a policy bug must degrade
  // to "cap not fully enforced this call", never to a spin in the ingest path.
  let guard = 0;
  while (total > MAX_BUFFER_TOTAL && logBufferByTenant.size > 0 && guard++ < 10_000) {
    // Largest holder, the runner-up's level, and how many are tied at the top.
    let victimTid = "";
    let victimLen = 0;
    let secondLen = 0;
    let tied = 0;
    for (const [tid, buf] of logBufferByTenant) {
      if (buf.length > victimLen) { secondLen = victimLen; victimLen = buf.length; victimTid = tid; tied = 1; }
      else if (buf.length === victimLen) { tied++; }
      else if (buf.length > secondLen) { secondLen = buf.length; }
    }
    if (!victimTid || victimLen === 0) break;

    const excess = total - MAX_BUFFER_TOTAL;
    // Branch on the TIE COUNT, not on secondLen: when every tenant sits at the
    // same level nothing ever raises secondLen above 0, and treating that as "one
    // clear leader" makes `victimLen - excess` fall to 0 and drain a whole tenant
    // to spare the others — the exact unfairness this policy exists to prevent.
    const floorLen = tied > 1
      ? Math.max(0, victimLen - Math.ceil(excess / tied))   // share the excess evenly
      : Math.max(secondLen, victimLen - excess);            // shave down to the runner-up
    // At least 1 so the loop always makes progress, never more than the tenant holds.
    const take = Math.max(1, Math.min(victimLen, victimLen - floorLen));

    const buf = logBufferByTenant.get(victimTid) as any[];
    shedOverflow(victimTid, buf.slice(0, take), "Global forward buffer cap reached", acct);
    const rest = buf.slice(take);
    if (rest.length > 0) logBufferByTenant.set(victimTid, rest);
    else logBufferByTenant.delete(victimTid);
    total -= take;
  }
}
let currentNodeId: string | null = null;
// Per-node secret returned by /api/cluster/nodes/register. Required by
// /api/cluster/logs/forward and /api/cluster/nodes/heartbeat — the manager
// now binds the registered node's tenantId to the forwarded logs and
// rejects requests that don't present a matching secret (PRs #5, #10).
let currentNodeSecret: string | null = null;

// ── Durable node identity ─────────────────────────────────────────────────────
// currentNodeId/currentNodeSecret used to live ONLY in process memory, which made
// every restart a permanent authentication loss: the manager deliberately discloses
// a node's secret only to a caller that can already prove ownership by presenting
// it (so CLUSTER_KEY alone can't hijack a node), and the enrollment token that
// would otherwise re-bind the node is single-use and already spent. The restarted
// forwarder therefore had no secret, could not obtain one, and every forward/
// heartbeat 403'd — its share of ingested logs buffered to 50k and then spilled
// over the side. Persisting the pair (0600, per worker) closes that loop: the node
// comes back, presents its secret, and the manager re-confirms it.
const NODE_STATE_DIR = (process.env.EXSIEM_NODE_STATE_DIR ?? "").trim()
  || path.join(process.cwd(), ".cluster-node");

function nodeStateFile(nodeName: string): string {
  // Keyed by HOST, not by worker: the `-wN` suffix is stripped so every worker of
  // one host reads and writes the SAME credential. That is what lets a host consume
  // exactly ONE single-use enrollment token no matter how many workers it starts —
  // the first worker to enroll persists the identity and the rest adopt it, instead
  // of each racing for a token that can only be spent once. Sanitized rather than
  // trusted as a path component.
  const hostKey = String(nodeName ?? "").replace(/-w\d+$/, "");
  return path.join(NODE_STATE_DIR, `${hostKey.replace(/[^A-Za-z0-9._-]/g, "_")}.json`);
}

/** Load a previously-persisted (nodeId, nodeSecret) for this worker, if any. */
function loadNodeIdentity(nodeName: string): void {
  try {
    const raw = fs.readFileSync(nodeStateFile(nodeName), "utf8");
    const st = JSON.parse(raw);
    if (typeof st?.nodeId === "string" && typeof st?.nodeSecret === "string" && st.nodeId && st.nodeSecret) {
      currentNodeId = st.nodeId;
      currentNodeSecret = st.nodeSecret;
      fwdLog.info(`Restored cluster node identity for ${nodeName} from durable state`);
    }
  } catch {
    // No prior state (first boot) or unreadable — fall through to enrollment.
  }
}

/** Persist this worker's node identity 0600 so a restart can re-authenticate. */
function saveNodeIdentity(nodeName: string): void {
  if (!currentNodeId || !currentNodeSecret) return;
  try {
    fs.mkdirSync(NODE_STATE_DIR, { recursive: true, mode: 0o700 });
    // Write-then-rename so a crash mid-write can't leave a truncated credential.
    const file = nodeStateFile(nodeName);
    const tmp = `${file}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify({ nodeId: currentNodeId, nodeSecret: currentNodeSecret, nodeName }), { mode: 0o600 });
    fs.renameSync(tmp, file);
  } catch (e: any) {
    fwdLog.warn(`Could not persist cluster node identity (restart will require re-enrollment): ${e?.message ?? String(e)}`);
  }
}

let currentEpsCounter = 0;
let epsForwardedCumulative = 0;
// Wall-clock of the last EPS-counter reset, so the heartbeat can report a true
// per-SECOND rate (counter / elapsed seconds) rather than the raw window sum.
let lastEpsResetAt = Date.now();

// ── Helpers ───────────────────────────────────────────────────────────────────

function getLocalIpAddress(): string {
  const ifaces = os.networkInterfaces();
  for (const name of Object.keys(ifaces)) {
    const addresses = ifaces[name];
    if (!addresses) continue;
    for (const addr of addresses) {
      if (addr.family === "IPv4" && !addr.internal) {
        return addr.address;
      }
    }
  }
  return "127.0.0.1";
}

function getManagerUrl(): string {
  return (process.env.EXSIEM_MANAGER_URL ?? "").replace(/\/$/, "");
}

function getClusterKey(): string {
  return process.env.CLUSTER_KEY ?? "";
}

// ── Public API ────────────────────────────────────────────────────────────────

/**
 * Returns true when this node is running in ingest mode and should forward logs
 * to the manager instead of persisting them locally.
 */
export function shouldForwardLogs(): boolean {
  return process.env.EXSIEM_MODE === "ingest";
}

/**
 * Raw POST of one batch to the manager. Deliberately does NO buffering — the
 * caller decides what a failure means.
 *
 * Split out for spool replay: if replay went through forwardLogsToManager, a
 * failed replay would push those events into the in-memory buffer while they
 * were still un-ack'd on disk, and the next drain would send a second copy.
 * Replay therefore calls this and simply declines to ack, leaving the batch on
 * disk exactly once.
 *
 * Throws on any transport error or non-2xx.
 */
async function postForward(logs: any[], tenantId: string): Promise<void> {
  const managerUrl = getManagerUrl();
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10_000);
  try {
    // tenantId in the body is informational only — the manager uses the
    // tenantId bound to the registered node row. We still pass it so
    // older managers (pre-PR #5) accept the request.
    const response = await clusterFetch(`${managerUrl}/api/cluster/logs/forward`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-cluster-key": getClusterKey(),
        "x-node-id": currentNodeId as string,
        "x-node-secret": currentNodeSecret as string,
      },
      body: JSON.stringify({ tenantId, logs }),
      signal: controller.signal,
    });

    if (response.status === 401) {
      // Manager rotated our secret (or wiped its node table). Force a
      // re-register on the next heartbeat cycle and buffer this batch.
      fwdLog.warn("forward 401 — manager doesn't recognize our node secret; re-registering");
      currentNodeId = null;
      currentNodeSecret = null;
    }

    if (!response.ok) {
      const text = await response.text().catch(() => "");
      throw new Error(`Manager returned ${response.status}: ${text}`);
    }

    // Track EPS (per-interval counter and cumulative total)
    currentEpsCounter += logs.length;
    epsForwardedCumulative += logs.length;
  } finally {
    clearTimeout(timeout);
  }
}

/**
 * Replay durably-spooled forwards, oldest segment first.
 *
 * At-least-once: a batch is ack'd (and its segment eventually deleted) only after
 * the manager has accepted it, so a crash mid-replay re-sends rather than loses.
 * On the first failure it stops and leaves everything on disk for the next tick —
 * the manager is evidently still down, and hammering it would not help.
 */
let draining = false;

/** Notices this job if a run never finishes, and lets the next tick run it (server/cycleWatch.ts). */
const _watch_forward_spool_drain = cycleWatch("forward-spool-drain", { limitMs: LONG_CYCLE_LIMIT_MS });
export async function drainForwardSpool(): Promise<void> {
  // NEVER concurrently with itself. nextBatch() reads at the cursor WITHOUT
  // advancing it — only ack() advances — so two overlapping drains hand the SAME
  // events to the manager twice, and then both ack, which jumps the cursor by two
  // batch-widths and silently skips everything in between before the segment is
  // deleted. Duplicate delivery AND data loss from one race.
  //
  // Not hypothetical: this is driven by two independent 30s timers (the retry
  // interval and the heartbeat cycle), and a single drain can run for minutes
  // (MAX_REPLAY_BATCHES_PER_TICK batches × a 10s request timeout each). Overlap is
  // guaranteed during exactly the outage the spool exists for. Whichever call
  // arrives second simply returns — the backlog is already being worked, and the
  // next tick picks up whatever is left.
  if (_watch_forward_spool_drain.busy(draining)) return;
  draining = true;
  try {
    await drainForwardSpoolInner();
  } finally {
    draining = false;
  }
}

async function drainForwardSpoolInner(): Promise<void> {
  const spool = getForwardSpool();
  if (!spool || !spool.hasData()) return;
  // Nothing can be forwarded without an identity; the heartbeat cycle will
  // re-enroll and the next tick picks the backlog up.
  if (!currentNodeId || !currentNodeSecret) return;

  let replayed = 0;
  for (let i = 0; i < MAX_REPLAY_BATCHES_PER_TICK && spool.hasData(); i++) {
    const batch = spool.nextBatch(MAX_FORWARD_CHUNK);
    if (!batch || batch.events.length === 0) break;

    // One segment can hold several tenants' events; the manager binds tenancy to
    // the node row, but the batches stay separated so a per-tenant failure can't
    // be mistaken for a whole-segment success.
    const byTenant = new Map<string, any[]>();
    for (const e of batch.events) {
      const tid = typeof e?.t === "string" ? e.t : "";
      if (!tid) continue;
      const arr = byTenant.get(tid);
      if (arr) arr.push(e.l); else byTenant.set(tid, [e.l]);
    }

    let ok = true;
    for (const [tid, logs] of byTenant) {
      try {
        await postForward(logs, tid);
        replayed += logs.length;
      } catch (e: any) {
        fwdLog.warn(`Forward spool replay paused (manager still unreachable): ${e?.message ?? String(e)}`);
        ok = false;
        break;
      }
    }
    // Only ack a fully-delivered batch. A partial ack would delete events that
    // were never accepted, which is the loss this whole mechanism exists to stop.
    if (!ok) return;
    batch.ack();
  }

  if (replayed > 0) {
    fwdLog.info(`Replayed ${replayed} spooled logs to the manager (${spool.sizeBytes()} bytes still pending)`);
  }
}

/**
 * Move whatever is still buffered in memory onto disk. Called on shutdown so a
 * restart during a manager outage resumes the backlog instead of vaporising it —
 * the failure mode that made a redeploy silently lose up to 50k events per tenant.
 */
function flushBufferToSpool(): void {
  const spool = getForwardSpool();
  if (!spool) return;
  let flushed = 0;
  for (const [tid, buf] of Array.from(logBufferByTenant.entries())) {
    if (buf.length === 0) { logBufferByTenant.delete(tid); continue; }
    const { appended, dropped, unserializable, consumed } = spool.append(buf.map((l) => ({ t: tid, l })));
    if (dropped > 0) noteForwardDrop(tid, dropped, "Forward spool disk cap reached during shutdown flush");
    if (unserializable > 0) noteForwardDrop(tid, unserializable, "Unserializable event could not be spooled");
    if (appended > 0) { forwardSpooledTotal += appended; flushed += appended; }
    // Re-buffer by the INPUT prefix, not by `appended`. Unserializable events are
    // removed before the write, so with a mixed batch `buf.slice(appended)` keeps
    // an event that WAS spooled and silently discards the one that was not.
    // `consumed` is the prefix this call finished with. (EX63-009)
    if (consumed >= buf.length) logBufferByTenant.delete(tid);
    else logBufferByTenant.set(tid, buf.slice(consumed));
  }
  if (flushed > 0) fwdLog.info(`Flushed ${flushed} buffered logs to the durable forward spool for replay after restart`);
}

/**
 * Forward a batch of logs to the manager node.
 * On failure, buffers logs in memory and retries every 30 seconds.
 */
/** Whether a failed forward is held on disk (INGEST_SPOOL_ENABLED) or only in memory. */
export function forwardSpoolEnabled(): boolean {
  return FWD_SPOOL_ENABLED;
}

/**
 * Everything the forwarder knows about THIS batch's fate, so the surface that
 * accepted it can answer its shipper honestly (a shipper treats 2xx as an ack
 * and never retries). One of these was never enough:
 *
 *   forwarded  accepted by the manager — durable there.
 *   spooled    displaced from memory onto the durable spool (survives a crash).
 *   dropped    lost: spool off, full, or failing. This is the number the HTTP
 *              route used to hide behind `accepted: 0` and a 200.
 *   buffered   held in this process's memory only — at risk on a crash.
 *   durable    true when every event is either forwarded or on disk.
 *
 * The four counts sum to the batch size. The buffer sheds oldest-first, so
 * `spooled`/`dropped` may name events that predate this batch; the account is
 * what accepting this batch COST the tenant, which is the honest thing to tell
 * the one caller that can still do something about it.
 *
 * `error` and `held` keep their old meaning for existing callers.
 */
export interface ForwardResult {
  forwarded: number;
  buffered: number;
  spooled: number;
  dropped: number;
  durable: boolean;
  error?: string;
  held?: boolean;
}

/** Net accounting for a batch of `total` events after a buffering pass. */
function bufferedResult(total: number, acct: ShedAccount, error: string): ForwardResult {
  const buffered = Math.max(0, total - acct.spooled - acct.dropped);
  return {
    forwarded: 0,
    buffered,
    spooled: acct.spooled,
    dropped: acct.dropped,
    durable: buffered === 0 && acct.dropped === 0,
    error,
    held: true,
  };
}

/** Nothing held here: the caller keeps the events (or, unconfigured, nobody does). */
function notHeldResult(error: string): ForwardResult {
  return { forwarded: 0, buffered: 0, spooled: 0, dropped: 0, durable: false, error, held: false };
}

export async function forwardLogsToManager(
  logs: any[],
  tenantId: string,
  // bufferOnFailure=false: the CALLER holds the events (a shipper with an ACK
  // contract, e.g. Beats, that will replay what we refuse to acknowledge), so a
  // failed forward must NOT also be buffered here — that would deliver the
  // batch twice once the buffer drained. Default true for surfaces with no
  // replay (syslog, HEC, HTTP ingest), where the buffer is the only copy.
  opts: { bufferOnFailure?: boolean } = {},
): Promise<ForwardResult> {
  const bufferOnFailure = opts.bufferOnFailure !== false;
  const managerUrl = getManagerUrl();
  if (!managerUrl) {
    // Nothing is buffered on this path — there is no manager to ever drain it
    // to. `held: false` says so, so the HTTP route refuses the ack instead of
    // returning the 200 that used to make a misconfigured node a silent sink.
    return notHeldResult("EXSIEM_MANAGER_URL not configured");
  }

  // Both the per-node secret AND a registered node ID are required by the
  // manager (PR #5). If we somehow have neither, buffer the logs and let
  // the next heartbeat cycle register us — they'll be replayed then.
  if (!currentNodeId || !currentNodeSecret) {
    // Concat instead of `buf.push(...logs)` — push-spread stack-overflows
    // once logs is in the ~100 k range, which a single forwarded batch
    // absolutely can reach during a write-amplification spike.
    if (!bufferOnFailure) return notHeldResult("not yet registered with manager");
    const buf = logBufferByTenant.get(tenantId) ?? [];
    // Displaced events spill to the durable spool rather than over the side; only
    // what disk cannot hold is counted as a drop. (This is the not-yet-registered
    // path, i.e. exactly the enrollment outage EX25-001 described.)
    const acct = capBuffer(tenantId, buf.concat(logs), "Forward buffer overflow (unregistered)");
    return bufferedResult(logs.length, acct, "not yet registered with manager — buffered");
  }

  try {
    await postForward(logs, tenantId);

    // Only drop the buffer entry when it is EMPTY. Forwarding a fresh batch
    // successfully says nothing about the buffered backlog from earlier
    // failures — deleting it here would discard never-forwarded logs that the
    // retry interval would otherwise replay.
    if ((logBufferByTenant.get(tenantId)?.length ?? 0) === 0) {
      logBufferByTenant.delete(tenantId);
    }

    return { forwarded: logs.length, buffered: 0, spooled: 0, dropped: 0, durable: true };
  } catch (error: any) {
    const message = error?.message ?? "Unknown error";
    if (!bufferOnFailure) {
      fwdLog.error(`Failed to forward logs to manager: ${message} — not buffered; the shipper keeps them (ACK refused)`);
      return notHeldResult(message);
    }
    fwdLog.error(`Failed to forward logs to manager, buffering: ${message}`);

    // Buffer logs per-tenant; cap to MAX_BUFFER, spilling the oldest to the
    // durable spool on overflow. Concat instead of push-spread for the same
    // stack-overflow reason as the not-yet-registered path above.
    // shedOverflow already logs any real loss (with the running total), so the
    // separate warn that used to sit here would double-report the same event.
    const buf = logBufferByTenant.get(tenantId) ?? [];
    const acct = capBuffer(tenantId, buf.concat(logs), "Forward buffer overflow");

    // Start retry cycle if not already running
    if (!retryInterval) {
      retryInterval = setInterval(() => {
        // Drain the durable backlog first: those events are strictly older than
        // anything still in memory, and leaving them behind the live buffer is
        // how a spool grows without bound.
        void drainForwardSpool();
        if (logBufferByTenant.size === 0) return;
        for (const [tid, tenantBuf] of Array.from(logBufferByTenant.entries())) {
          if (tenantBuf.length === 0) { logBufferByTenant.delete(tid); continue; }
          fwdLog.info(`Retrying ${Math.min(tenantBuf.length, MAX_FORWARD_CHUNK)} of ${tenantBuf.length} buffered logs for tenant ${tid}`);
          const toRetry = tenantBuf.splice(0, MAX_FORWARD_CHUNK);
          forwardLogsToManager(toRetry, tid).then(result => {
            if (result.error) {
              // Do NOT requeue here: forwardLogsToManager already re-buffered
              // toRetry in its own catch on failure. Calling requeueFailed too
              // prepended a SECOND copy, roughly doubling the buffer every
              // failed cycle and replaying duplicate events to the manager on
              // recovery. (The .catch below still requeues, for the case where
              // the promise itself rejects and no self-buffering happened.)
            } else {
              if (result.forwarded > 0 && (logBufferByTenant.get(tid)?.length ?? 0) === 0) {
                logBufferByTenant.delete(tid);
              }
              // Stop only when there is nothing left ANYWHERE. Stopping while the
              // durable spool still holds a backlog would strand it until the next
              // forward failure happened to restart this loop.
              if (logBufferByTenant.size === 0 && !getForwardSpool()?.hasData()) {
                clearInterval(retryInterval!);
                retryInterval = null;
              }
            }
          }).catch(e => {
            fwdLog.error(`Retry forwarding error: ${(e as any)?.message ?? String((e as any))}`, { stack: (e as any)?.stack });
            requeueFailed(tid, toRetry);
          });
        }
      }, 30_000);
      retryInterval.unref();
    }

    return bufferedResult(logs.length, acct, message);
  }
}

/**
 * One object with the forward path's whole loss/backlog picture, for the
 * places that export ingest stats (the Prometheus renderer and the per-worker
 * IPC frame). `dropped` is already published as
 * `exsiem_forward_buffer_dropped_total`; the spool and in-memory figures are
 * what an operator needs to tell "held safely on disk" from "held in RAM and
 * gone on the next restart".
 */
export function getForwardStats(): {
  dropped: number;
  buffered: number;
  spooledTotal: number;
  spoolBytes: number;
  spoolEnabled: boolean;
  spoolAvailable: boolean;
} {
  const spool = getForwardSpoolStats();
  return {
    dropped: forwardBufferDropped,
    buffered: bufferedTotal(),
    spooledTotal: spool.spooledTotal,
    spoolBytes: spool.bytes,
    spoolEnabled: FWD_SPOOL_ENABLED,
    spoolAvailable: spool.enabled,
  };
}

/**
 * Start the heartbeat/registration cycle for ingest nodes.
 * Calls register on first run, then switches to heartbeat every 30 seconds.
 */
export function startHeartbeatCycle(): void {
  // Double-start guard: a second call would orphan the prior interval —
  // stopHeartbeatCycle can only clear the most-recent handle.
  if (heartbeatInterval) return;
  if (!shouldForwardLogs()) return;

  const managerUrl = getManagerUrl();
  if (!managerUrl) {
    fwdLog.warn("startHeartbeatCycle: EXSIEM_MANAGER_URL not set, skipping");
    return;
  }

  // Per-worker identity: startHeartbeatCycle() runs in EVERY cluster worker, and
  // all workers receive syslog via SO_REUSEPORT, so all of them must forward.
  // With a shared (hostname, ip) identity only ONE worker won the registration
  // INSERT and got a secret; the others got no secret, could never forward, and
  // silently dropped their share of ingested logs. Append the stable worker slot
  // so each worker registers as its own node and gets its own secret.
  const baseNodeName = process.env.EXSIEM_NODE_NAME || os.hostname();
  const nodeName = `${baseNodeName}-w${workerId()}`;
  // Recover this worker's durable identity BEFORE the first register, so a restart
  // presents its existing secret (the manager only re-confirms a secret to a caller
  // that can already prove ownership) instead of enrolling from scratch against an
  // already-spent single-use token.
  loadNodeIdentity(nodeName);
  const ipAddress = getLocalIpAddress();
  const port = Number(process.env.PORT ?? 5000);
  const clusterKey = getClusterKey();

  const registerOrHeartbeat = async () => {
    try {
      if (!currentNodeId) {
        // Re-check the durable state before every enrollment attempt. On a cold
        // first boot all workers start at once with no state file, so they race for
        // the single-use token: exactly one wins and persists the identity, and the
        // losers land here again on the next tick and ADOPT it rather than retrying
        // a token that can never be spent twice. Without this re-read, the losing
        // workers stayed unregistered forever, their forwards 403'd, and their share
        // of ingest filled the 50k buffer and then spilled over the side — which is
        // the telemetry loss EX25-001 measured.
        loadNodeIdentity(nodeName);
      }
      if (!currentNodeId) {
        // Register (or re-register) with the manager
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 10_000);

        // Present our existing secret (when we have one) so the manager
        // can recognize us as the legitimate owner and re-confirm the
        // secret in the response. Without this, a restarted forwarder
        // would call register, the manager would withhold the secret
        // (hardening pass — manager only discloses secrets to provable
        // owners), and we'd be stuck with no way to heartbeat. The
        // header is omitted on first-time registration when we don't
        // have a secret yet, which is exactly when the manager will
        // create a new row and disclose the freshly-minted secret.
        const registerHeaders: Record<string, string> = {
          "Content-Type": "application/json",
          "x-cluster-key": clusterKey,
        };
        if (currentNodeSecret) registerHeaders["x-node-secret"] = currentNodeSecret;
        // EX-001/EX-002: present the superadmin-issued enrollment token so the
        // manager can derive this node's tenant binding from authority-issued
        // state (not caller-asserted data). Set by the installer into the ingest
        // .env. Only needed on first registration (before we have a node id).
        const enrollmentToken = (process.env.EXSIEM_ENROLLMENT_TOKEN ?? "").trim();
        if (enrollmentToken) registerHeaders["x-enrollment-token"] = enrollmentToken;

        const response = await clusterFetch(`${managerUrl}/api/cluster/nodes/register`, {
          method: "POST",
          headers: registerHeaders,
          body: JSON.stringify({
            nodeName,
            nodeType: "ingest",
            ipAddress,
            port,
            version: "1.0.0",
          }),
          signal: controller.signal,
        });

        clearTimeout(timeout);

        if (response.ok) {
          const data = (await response.json()) as { id: string; nodeSecret?: string };
          currentNodeId = data.id;
          // PR #5 added nodeSecret. Older managers may not return it —
          // forwards will fail with 401 until manager is upgraded, but
          // registration still completes so heartbeats can populate
          // the cluster_nodes table for the UI.
          if (data.nodeSecret) currentNodeSecret = data.nodeSecret;
          // Persist immediately: this is the only moment the manager will hand
          // this secret over, so losing it here is what made a restart terminal.
          saveNodeIdentity(nodeName);
          fwdLog.info(`Registered with manager. nodeId=${currentNodeId} secret=${currentNodeSecret ? 'yes' : 'no'}`);
        } else {
          fwdLog.warn(`Registration failed: HTTP ${response.status}`);
        }
      } else {
        // Send heartbeat. Include per-node auth headers when we have them
        // so the manager can attribute metric updates to a specific node
        // (PR #10 made heartbeat respect x-node-id + x-node-secret).
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 10_000);

        const heartbeatHeaders: Record<string, string> = {
          "Content-Type": "application/json",
          "x-cluster-key": clusterKey,
        };
        if (currentNodeId && currentNodeSecret) {
          heartbeatHeaders["x-node-id"] = currentNodeId;
          heartbeatHeaders["x-node-secret"] = currentNodeSecret;
        }
        const response = await clusterFetch(`${managerUrl}/api/cluster/nodes/heartbeat`, {
          method: "POST",
          headers: heartbeatHeaders,
          body: JSON.stringify({
            nodeId: currentNodeId,
            // epsCurrent is events per SECOND. currentEpsCounter is the raw count
            // accumulated since the last reset (~30s heartbeat window, longer if
            // heartbeats were failing), so it MUST be divided by the real elapsed
            // seconds — sending the raw sum reported a 30s total as a per-second
            // rate, inflating the fleet's "Total EPS" (SUM(eps_current)) ~30×.
            epsCurrent: Math.round(currentEpsCounter / Math.max(1, (Date.now() - lastEpsResetAt) / 1000)),
            epsForwardedTotal: epsForwardedCumulative,
          }),
          signal: controller.signal,
        });

        clearTimeout(timeout);

        if (!response.ok) {
          fwdLog.warn(`Heartbeat failed: HTTP ${response.status}, will re-register next cycle`);
          // Force re-registration next cycle
          currentNodeId = null;
        } else {
          // Reset per-interval EPS counter after each heartbeat, and stamp the
          // reset time so the next heartbeat's rate divides by the true window.
          currentEpsCounter = 0;
          lastEpsResetAt = Date.now();
        }
      }

      // Drive spool recovery from here, not only from the retry interval. After a
      // restart the in-memory buffer is empty and the spool is full, and the retry
      // interval only ever starts on a LIVE forward failure — so without this the
      // durably-held backlog would sit on disk until the next outage happened to
      // restart that loop. The heartbeat always runs on an ingest node, which makes
      // it the one reliable place to resume. No-op when the spool is off or empty.
      await drainForwardSpool();
    } catch (error: any) {
      fwdLog.error(`Heartbeat/register error: ${error?.message ?? String(error)}`, { stack: error?.stack });
      // Force re-registration on next cycle if we lost contact
      currentNodeId = null;
    }
  };

  // Run immediately, then every 30 seconds
  registerOrHeartbeat().catch((err) =>
    fwdLog.error(`Initial registration error: ${err?.message ?? String(err)}`, { stack: err?.stack })
  );

  heartbeatInterval = setInterval(registerOrHeartbeat, 30_000);
  heartbeatInterval.unref();
  fwdLog.info(`Heartbeat cycle started (30s interval) — node: ${nodeName} @ ${ipAddress}:${port}`);
}

/**
 * Stop all background intervals (retry + heartbeat) for graceful shutdown.
 */
export function stopIngestForwarder(): void {
  if (retryInterval) { clearInterval(retryInterval); retryInterval = null; }
  if (heartbeatInterval) { clearInterval(heartbeatInterval); heartbeatInterval = null; }
  // Last act before the process goes away: put the un-forwarded backlog somewhere
  // that survives it. Without this, a redeploy during a manager outage discarded
  // every buffered event — up to MAX_BUFFER per tenant — with no record at all.
  flushBufferToSpool();
}
