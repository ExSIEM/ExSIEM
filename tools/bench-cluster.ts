/**
 * ExSIEM MULTI-NODE cluster benchmark & failover drill.
 *
 * `tests/ingestion-load.bench.ts` measures a SINGLE process. The readiness
 * assessment's remaining Enterprise-scalability items are explicitly the ones a
 * single-process number cannot answer (docs/HA_AND_RECOVERY.md §10):
 *
 *   - "formal multi-node capacity benchmarks"
 *   - "automated failover drills (kill-the-leader) as a recurring test"
 *
 * This harness is that missing artifact. It spawns N REAL OS PROCESSES — not
 * threads, not a simulation — each one a genuine cluster node running the actual
 * shipped primitives (`leaderElection`, `ingestQueue`, `ingestQueueDrain`,
 * `batchLogWriter`) against one shared PostgreSQL, and measures four things a
 * single-node run structurally cannot prove:
 *
 *   1. SCALE-OUT      — does aggregate throughput actually rise with node count,
 *                       or does the shared DB serialize it away?
 *   2. EXACTLY-ONCE   — N nodes draining ONE durable queue concurrently
 *                       (`DELETE … RETURNING → INSERT … ON CONFLICT DO NOTHING`
 *                       with `FOR UPDATE SKIP LOCKED`). Every enqueued event must
 *                       persist EXACTLY once: no loss, no duplicates.
 *   3. LEADER SINGULARITY — across the whole fleet, exactly ONE node may hold
 *                       leadership. Two leaders = retention/tiering/UEBA running
 *                       twice (split brain); zero leaders = they never run at all.
 *   4. FAILOVER       — SIGKILL the leader (an UNCLEAN death, no graceful unlock)
 *                       and measure wall-clock time until a survivor is promoted.
 *
 * Separate OS processes matter: leadership is a PostgreSQL *session* advisory lock
 * held on a pinned connection. Simulating nodes as threads or as one process with
 * several pools would share sessions and prove nothing about the real failover
 * path — which depends on PostgreSQL noticing a dead backend and auto-releasing
 * the lock. SIGKILL (not SIGTERM) is deliberate: SIGTERM would run the graceful
 * `stopLeaderElection()` unlock, which is the EASY case. The hard case — the one
 * an operator actually suffers at 3am — is a node that dies without unlocking.
 *
 * It is a BENCHMARK + DRILL, not a CI gate for throughput: EPS numbers are
 * recorded, never asserted (they are hardware-dependent and would flake). The
 * CORRECTNESS invariants — exactly-once, single leader, failover completes — ARE
 * asserted and exit non-zero on violation, because those are properties of the
 * code, not of the hardware.
 *
 * Usage:
 *   DATABASE_URL=postgres://…  npx tsx tools/bench-cluster.ts [nodes] [eventsPerNode]
 *   DATABASE_URL=…             npx tsx tools/bench-cluster.ts 4 25000
 *
 * Env:
 *   BENCH_SKIP_FAILOVER=1     run the capacity phases only (skip the kill drill)
 *   CLUSTER_LEADER_POLL_MS=n  election poll (default 1000 here; production default 15000)
 *
 * For a scale-out ratio, run the same per-node load at two fleet sizes and compare
 * the reported AGGREGATE figure:
 *   BENCH_SKIP_FAILOVER=1 npx tsx tools/bench-cluster.ts 1 20000
 *   BENCH_SKIP_FAILOVER=1 npx tsx tools/bench-cluster.ts 4 20000
 *
 * Note on the AGGREGATE number: it is deliberately CONSERVATIVE. It divides rows
 * persisted by total wall-clock, and that wall-clock includes the drain-completion
 * check (three consecutive empty-queue reads at 250 ms). On short runs that fixed
 * ~0.75 s of confirmation overhead is a large fraction of the total, so the figure
 * understates real throughput — use a large per-node count to amortize it. The
 * separately reported enqueue EPS has no such overhead.
 *
 * #StumpIndustriesLLC;)
 */

import { spawn, type ChildProcess } from "child_process";
import { randomUUID } from "crypto";
import { fileURLToPath } from "url";
import * as os from "os";

// This project is ESM ("type": "module"), so __filename / require.resolve do not
// exist. Resolve self and the tsx binary from import.meta.url instead.
const SELF = fileURLToPath(import.meta.url);
const TSX_BIN = fileURLToPath(new URL("../node_modules/.bin/tsx", import.meta.url));

// ── Shared config ────────────────────────────────────────────────────────────

const TENANT = "clusterbench-tenant";
const MARKER = "@@BENCH@@"; // stdout IPC prefix (stdout is line-buffered and ordered)

const nowMs = () => Number(process.hrtime.bigint() / 1000000n);

/** Env every node process needs to behave as a real cluster member. */
// How many node processes the orchestrator spawns — set in main() before the
// first spawn so every node declares the topology it is part of.
let FLEET_NODES = 1;

function nodeEnv(nodeId: number, extra: Record<string, string> = {}): NodeJS.ProcessEnv {
  return {
    ...process.env,
    EXSIEM_BENCH_WORKER: String(nodeId),
    // Multi-node HA configuration — the exact settings docs/HA_AND_RECOVERY.md §9
    // prescribes for a real cluster. Benchmarking any other configuration would
    // measure something operators are told not to run.
    CLUSTER_LEADER_ELECTION: "true",
    INGEST_QUEUE_MODE: "pg",
    // Every node sizes its pools inside max_connections × 0.85 ÷ nodes
    // (server/db.ts, B39-P1-01). Left undeclared, each of 4 nodes claimed the
    // whole 85% of a stock 100-connection server — 4 × 70 = 280 slots — and
    // the 2026-10-13 capacity run died of "sorry, too many clients already"
    // mid-drain. That is the outage the setting exists to prevent, and a drill
    // that omits it measures a topology the runbook tells operators not to run.
    DB_CLUSTER_NODE_COUNT: process.env.DB_CLUSTER_NODE_COUNT ?? String(FLEET_NODES),
    // Poll fast so the failover drill finishes in seconds instead of minutes. This
    // shortens the DETECTION interval only; it does not change the mechanism under
    // test (advisory-lock acquisition), and the measured failover time is reported
    // against this poll so the number is interpretable rather than flattering.
    CLUSTER_LEADER_POLL_MS: process.env.CLUSTER_LEADER_POLL_MS ?? "1000",
    SESSION_SECRET: process.env.SESSION_SECRET ?? "test-session-secret-at-least-16-chars-long",
    FIELD_ENCRYPTION_KEY: process.env.FIELD_ENCRYPTION_KEY ?? "x".repeat(64),
    EXSIEM_OFFLINE: "true",
    NODE_ENV: "production",
    // One worker per node process — this harness models NODES, and the per-node
    // internal worker fan-out is what the single-node bench already covers.
    CLUSTER_WORKERS: "1",
    ...extra,
  };
}

// ═════════════════════════════════════════════════════════════════════════════
// WORKER MODE — one simulated cluster node
// ═════════════════════════════════════════════════════════════════════════════

async function runWorker(nodeId: number): Promise<void> {
  const emit = (type: string, data: Record<string, unknown> = {}) =>
    process.stdout.write(`${MARKER}${JSON.stringify({ nodeId, type, t: nowMs(), ...data })}\n`);

  // Imported lazily and INSIDE worker mode so the parent process never loads the
  // server modules (which would open its own pools and, worse, contend for the
  // very advisory lock under test).
  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  const { startLeaderElection, isClusterLeader } = await import("../server/leaderElection");
  const { ensureIngestQueueTable, enqueueToIngestQueue, getIngestQueueDepth } = await import("../server/ingestQueue");
  const { startIngestQueueDrain, stopIngestQueueDrain, getIngestQueueDrainStats } = await import("../server/ingestQueueDrain");

  await ensureIngestQueueTable();

  // ── Leadership ────────────────────────────────────────────────────────────
  // Report every transition so the parent can assert singularity over TIME, not
  // just at one sampling instant (two nodes could each be leader in different
  // windows and a single sample would miss it).
  await startLeaderElection();
  emit("leader-state", { leader: isClusterLeader() });
  let lastLeader = isClusterLeader();
  const leaderWatch = setInterval(() => {
    const cur = isClusterLeader();
    if (cur !== lastLeader) { lastLeader = cur; emit("leader-state", { leader: cur }); }
  }, 200);
  leaderWatch.unref?.();

  emit("ready");

  // ── Await the parent's GO, carrying this node's event slice ───────────────
  const go: { count: number; idPrefix: string } = await new Promise((resolve) => {
    let buf = "";
    process.stdin.on("data", (c) => {
      buf += c.toString();
      const nl = buf.indexOf("\n");
      if (nl >= 0) resolve(JSON.parse(buf.slice(0, nl)));
    });
  });

  // ── Enqueue this node's slice into the SHARED durable queue ───────────────
  // Ids MUST be real UUIDs: ingest_queue.id is uuid and the bulk insert casts
  // `unnest($1::uuid[])`, so any other id shape aborts the whole batch. Exactly-once
  // is verified by the parent as (distinct ids == rows == total enqueued) scoped to
  // this run's tenant, so random UUIDs are sufficient — no deterministic id needed.
  const t0 = nowMs();
  const BATCH = 2000;
  let enqueued = 0;
  for (let base = 0; base < go.count; base += BATCH) {
    const n = Math.min(BATCH, go.count - base);
    const rows = Array.from({ length: n }, (_, k) => {
      const i = base + k;
      const ip = `10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`;
      return {
        id: randomUUID(),
        ingestBatchId: go.idPrefix,
        tenantId: TENANT,
        source: `node${nodeId}-host-${i % 64}`,
        level: i % 7 === 0 ? "error" : i % 3 === 0 ? "warn" : "info",
        category: "security",
        message: `sshd[${1000 + (i % 5000)}]: Failed password for invalid user admin from ${ip} port ${2000 + (i % 40000)} ssh2`,
        sourceIp: ip,
        timestamp: new Date(),
        rawPayload: {},
      };
    });
    // enqueueToIngestQueue THROWS on DB error by contract (never drops) — let it
    // propagate: a benchmark that swallows a durability failure would report a
    // throughput number for events that were never stored.
    const r = await enqueueToIngestQueue(rows as any);
    enqueued += r.enqueued;
  }
  const enqueueMs = nowMs() - t0;
  emit("enqueued", { enqueued, ms: enqueueMs });

  // ── Drain concurrently with every other node ──────────────────────────────
  // This is the contended path: N nodes racing on ONE queue table. Correctness
  // here rests on FOR UPDATE SKIP LOCKED + ON CONFLICT DO NOTHING.
  const d0 = nowMs();
  startIngestQueueDrain();
  // Drain until the queue is empty and stays empty (two consecutive empty reads,
  // so we do not stop while a peer still holds rows locked mid-transaction).
  let emptyStreak = 0;
  const deadline = nowMs() + 180_000;
  while (emptyStreak < 3 && nowMs() < deadline) {
    await new Promise((r) => setTimeout(r, 250));
    const depth = await getIngestQueueDepth().catch(() => -1);
    emptyStreak = depth === 0 ? emptyStreak + 1 : 0;
  }
  stopIngestQueueDrain();
  const drainMs = nowMs() - d0;
  const dstats = getIngestQueueDrainStats();
  emit("drained", { ms: drainMs, drainedTotal: dstats.drainedTotal, cycles: dstats.cycleCount });

  // Stay alive so the parent can run the failover drill against a live fleet.
  emit("idle", { leader: isClusterLeader() });
  clearInterval(leaderWatch);
  const hold = setInterval(() => {
    const cur = isClusterLeader();
    if (cur !== lastLeader) { lastLeader = cur; emit("leader-state", { leader: cur }); }
  }, 200);
  await new Promise<void>((resolve) => {
    process.on("SIGTERM", () => { clearInterval(hold); resolve(); });
  });
  // Touch db/sql so the imports are not elided by a bundler and a broken DB URL
  // fails loudly here rather than midway through a phase.
  void db; void sql;
  process.exit(0);
}

// ═════════════════════════════════════════════════════════════════════════════
// PARENT MODE — orchestrate the fleet, assert the invariants
// ═════════════════════════════════════════════════════════════════════════════

interface Node {
  id: number;
  proc: ChildProcess;
  leader: boolean;
  ready: boolean;
  enqueued: number;
  alive: boolean;
}

interface Ev { nodeId: number; type: string; t: number; [k: string]: unknown }

class Fleet {
  nodes = new Map<number, Node>();
  events: Ev[] = [];
  private waiters: { pred: (e: Ev) => boolean; resolve: (e: Ev) => void }[] = [];

  spawnNode(id: number, extraEnv: Record<string, string> = {}): Node {
    // Re-exec THIS file through tsx so each node is a real OS process running the
    // actual TypeScript server modules, with no build step.
    //
    // `detached: true` puts each node in its OWN PROCESS GROUP, and that is not
    // cosmetic — it is what makes the failover drill real. The `tsx` launcher
    // does not run the script in-process: it spawns a CHILD `node` with its
    // loader registered. Killing the pid we hold therefore kills only the
    // launcher, and the actual worker is re-parented to init and keeps running —
    // still holding its PostgreSQL session advisory lock. The first run of this
    // harness did exactly that and reported a FAILOVER FAILURE that was entirely
    // an artifact: no survivor could be promoted because the "killed" leader was
    // still alive (verified: orphaned pids with PPID 1, lock still held by a live
    // backend). A drill that cannot kill its victim proves nothing. With a process
    // group we signal `-pgid` and the whole tree dies.
    const proc = spawn(TSX_BIN, [SELF], {
      env: nodeEnv(id, extraEnv),
      stdio: ["pipe", "pipe", "pipe"],
      detached: true,
    });

    const node: Node = { id, proc, leader: false, ready: false, enqueued: 0, alive: true };
    this.nodes.set(id, node);

    let buf = "";
    proc.stdout!.on("data", (c) => {
      buf += c.toString();
      let nl: number;
      while ((nl = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, nl); buf = buf.slice(nl + 1);
        if (!line.startsWith(MARKER)) continue;
        let ev: Ev;
        try { ev = JSON.parse(line.slice(MARKER.length)); } catch { continue; }
        this.onEvent(ev);
      }
    });
    // Surface worker stderr — a node that dies on a bad DATABASE_URL must not
    // look like a node that is merely slow to become ready.
    proc.stderr!.on("data", (c) => {
      const s = c.toString().trim();
      if (!s) return;
      // Show the FIRST lines, not the last: a stack trace's tail is generic
      // event-loop frames while the head carries the actual error message. An
      // earlier run of this harness truncated to the tail and hid a
      // "invalid input syntax for type uuid" that took a second run to find.
      const lines = s.split("\n");
      const shown = lines.length > 6 ? [...lines.slice(0, 5), `… +${lines.length - 5} more`] : lines;
      process.stderr.write(`  [node${id}] ${shown.join("\n  ")}\n`);
    });
    proc.on("exit", (code, signal) => {
      node.alive = false;
      this.onEvent({ nodeId: id, type: "exit", t: nowMs(), code, signal } as any);
    });
    return node;
  }

  private onEvent(ev: Ev): void {
    this.events.push(ev);
    const n = this.nodes.get(ev.nodeId);
    if (n) {
      if (ev.type === "ready") n.ready = true;
      if (ev.type === "leader-state") n.leader = ev.leader === true;
      if (ev.type === "enqueued") n.enqueued = Number(ev.enqueued ?? 0);
      if (ev.type === "exit") { n.leader = false; n.alive = false; }
    }
    for (let i = this.waiters.length - 1; i >= 0; i--) {
      if (this.waiters[i].pred(ev)) { this.waiters[i].resolve(ev); this.waiters.splice(i, 1); }
    }
  }

  wait(pred: (e: Ev) => boolean, timeoutMs: number, what: string): Promise<Ev> {
    const hit = this.events.find(pred);
    if (hit) return Promise.resolve(hit);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`timeout waiting for ${what} (${timeoutMs}ms)`)), timeoutMs);
      this.waiters.push({ pred, resolve: (e) => { clearTimeout(timer); resolve(e); } });
    });
  }

  waitAll(type: string, timeoutMs: number): Promise<void[]> {
    return Promise.all([...this.nodes.keys()].map((id) =>
      this.wait((e) => e.nodeId === id && e.type === type, timeoutMs, `${type} from node${id}`).then(() => undefined)
    ));
  }

  send(id: number, obj: unknown): void {
    this.nodes.get(id)!.proc.stdin!.write(JSON.stringify(obj) + "\n");
  }

  leaders(): Node[] { return [...this.nodes.values()].filter((n) => n.alive && n.leader); }

  /**
   * Kill a node's ENTIRE process group. Signalling the negative pid reaches the
   * tsx launcher AND the child node process that actually runs the worker — see
   * the `detached` comment in spawnNode for why killing just `proc.pid` silently
   * leaves the worker alive and makes the failover drill a no-op.
   */
  killGroup(n: Node, signal: NodeJS.Signals = "SIGKILL"): void {
    n.alive = false;
    try { process.kill(-n.proc.pid!, signal); }
    catch { try { n.proc.kill(signal); } catch { /* already gone */ } }
  }

  killAll(): void {
    for (const n of this.nodes.values()) this.killGroup(n);
  }
}

/**
 * Assert leader singularity over the whole recorded event history, not just at
 * the current instant. Replays every leader-state transition and flags any moment
 * two nodes were simultaneously leader.
 */
function auditLeaderSingularity(events: Ev[]): { maxConcurrent: number; violations: { t: number; nodes: number[] }[] } {
  const held = new Set<number>();
  let maxConcurrent = 0;
  const violations: { t: number; nodes: number[] }[] = [];
  for (const e of events) {
    if (e.type === "exit") held.delete(e.nodeId);
    else if (e.type === "leader-state") { if (e.leader === true) held.add(e.nodeId); else held.delete(e.nodeId); }
    else continue;
    maxConcurrent = Math.max(maxConcurrent, held.size);
    if (held.size > 1) violations.push({ t: e.t, nodes: [...held] });
  }
  return { maxConcurrent, violations };
}

async function main(): Promise<void> {
  const NODES = parseInt(process.argv[2] ?? "4", 10);
  const PER_NODE = parseInt(process.argv[3] ?? "20000", 10);
  FLEET_NODES = Math.max(1, NODES);

  if (!process.env.DATABASE_URL) {
    console.log("⚠️  DATABASE_URL not set — skipping cluster benchmark.");
    return;
  }

  // The parent needs DB access for setup/verification. Import after the env check.
  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");

  const q = async (s: any): Promise<any[]> => { const r: any = await db.execute(s); return r.rows ?? r; };

  console.log("\n═══════════════════════════════════════════════════════════════");
  console.log("  ExSIEM MULTI-NODE cluster benchmark + failover drill");
  console.log("═══════════════════════════════════════════════════════════════");
  console.log(`  host cores        : ${os.cpus().length}   mem: ${(os.totalmem() / 1e9).toFixed(1)} GB`);
  console.log(`  nodes             : ${NODES}   events/node: ${PER_NODE.toLocaleString()}   total: ${(NODES * PER_NODE).toLocaleString()}`);
  console.log(`  leader poll       : ${nodeEnv(0).CLUSTER_LEADER_POLL_MS} ms`);
  console.log(`  DB_CLUSTER_NODE_COUNT: ${nodeEnv(0).DB_CLUSTER_NODE_COUNT} (each node sizes its pools inside max_connections × 0.85 ÷ nodes)`);
  console.log("───────────────────────────────────────────────────────────────");

  await q(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, ${TENANT}, ${TENANT + "@local"}) ON CONFLICT (id) DO NOTHING`);
  await q(sql`DELETE FROM security_logs WHERE tenant_id = ${TENANT}`);

  const runId = randomUUID().slice(0, 8);
  const fleet = new Fleet();
  let failed = false;
  const results: Record<string, unknown> = {};

  try {
    // ── PHASE 1: boot the fleet, assert exactly one leader ──────────────────
    console.log(`\n▶ PHASE 1 — boot ${NODES} node processes, elect a leader`);
    for (let i = 0; i < NODES; i++) fleet.spawnNode(i);
    await fleet.waitAll("ready", 120_000);
    // Let elections settle: every node has polled at least twice.
    await new Promise((r) => setTimeout(r, 2500));

    const leaders1 = fleet.leaders();
    console.log(`  nodes ready       : ${[...fleet.nodes.values()].filter((n) => n.ready).length}/${NODES}`);
    console.log(`  leaders elected   : ${leaders1.length} ${leaders1.length ? `(node${leaders1[0].id})` : ""}`);
    if (leaders1.length !== 1) {
      console.log(`  ❌ LEADER SINGULARITY VIOLATED — expected exactly 1, got ${leaders1.length}`);
      console.log(`     ${leaders1.length === 0 ? "Zero leaders: retention/tiering/UEBA would never run." : "Split brain: singleton engines would run on every leader."}`);
      failed = true;
    } else {
      console.log(`  ✅ exactly one leader across the fleet`);
    }
    results.leadersAtBoot = leaders1.length;

    // ── PHASE 2: concurrent durable enqueue + contended drain ───────────────
    console.log(`\n▶ PHASE 2 — ${NODES} nodes enqueue ${PER_NODE.toLocaleString()} events each into ONE durable queue, then drain concurrently`);
    const t0 = nowMs();
    for (const id of fleet.nodes.keys()) fleet.send(id, { count: PER_NODE, idPrefix: `cb-${runId}` });
    await fleet.waitAll("enqueued", 300_000);
    const enqueueWall = (nowMs() - t0) / 1000;
    const totalEnqueued = [...fleet.nodes.values()].reduce((s, n) => s + n.enqueued, 0);

    await fleet.waitAll("drained", 300_000);
    const totalWall = (nowMs() - t0) / 1000;

    // Verification: exactly-once. Distinct ids == total rows == total enqueued.
    const [{ n: persisted }] = await q(sql`SELECT count(*)::int n FROM security_logs WHERE tenant_id = ${TENANT}`);
    const [{ n: distinct }] = await q(sql`SELECT count(DISTINCT id)::int n FROM security_logs WHERE tenant_id = ${TENANT}`);
    const [{ n: queueLeft }] = await q(sql`SELECT count(*)::int n FROM ingest_queue`).catch(() => [{ n: 0 }] as any);

    const expected = NODES * PER_NODE;
    const aggregateEps = Math.round(Number(persisted) / Math.max(0.001, totalWall));
    const enqueueEps = Math.round(totalEnqueued / Math.max(0.001, enqueueWall));

    console.log(`  enqueued (durable): ${totalEnqueued.toLocaleString()} / ${expected.toLocaleString()} expected   in ${enqueueWall.toFixed(2)}s  →  ${enqueueEps.toLocaleString()} EPS`);
    console.log(`  persisted rows    : ${Number(persisted).toLocaleString()}`);
    console.log(`  distinct ids      : ${Number(distinct).toLocaleString()}`);
    console.log(`  queue remaining   : ${Number(queueLeft)}`);
    console.log(`  end-to-end wall   : ${totalWall.toFixed(2)}s  →  AGGREGATE ${aggregateEps.toLocaleString()} events/sec across ${NODES} nodes`);

    const lost = expected - Number(persisted);
    const dupes = Number(persisted) - Number(distinct);
    if (dupes !== 0) {
      console.log(`  ❌ EXACTLY-ONCE VIOLATED — ${dupes} duplicate rows (SKIP LOCKED / ON CONFLICT contract broken)`);
      failed = true;
    } else if (lost !== 0) {
      console.log(`  ❌ DATA LOSS — ${lost} events enqueued but never persisted`);
      failed = true;
    } else {
      console.log(`  ✅ exactly-once: ${Number(distinct).toLocaleString()} enqueued → ${Number(distinct).toLocaleString()} persisted, 0 duplicates, 0 lost`);
    }
    Object.assign(results, { totalEnqueued, persisted: Number(persisted), distinct: Number(distinct), aggregateEps, enqueueEps, totalWall });

    // ── PHASE 3: kill-the-leader failover drill ─────────────────────────────
    if (process.env.BENCH_SKIP_FAILOVER === "1") {
      console.log(`\n▶ PHASE 3 — SKIPPED (BENCH_SKIP_FAILOVER=1)`);
    } else if (NODES < 2) {
      console.log(`\n▶ PHASE 3 — SKIPPED (needs ≥2 nodes to have a survivor)`);
    } else {
      console.log(`\n▶ PHASE 3 — failover drill: SIGKILL the leader (unclean death, no graceful unlock)`);
      const victim = fleet.leaders()[0];
      if (!victim) {
        console.log(`  ❌ no leader to kill — cannot run the drill`);
        failed = true;
      } else {
        const survivors = [...fleet.nodes.values()].filter((n) => n.id !== victim.id && n.alive).map((n) => n.id);
        console.log(`  killing node${victim.id} (leader); survivors: ${survivors.map((s) => `node${s}`).join(", ")}`);
        const victimPid = victim.proc.pid!;
        const killedAt = nowMs();
        fleet.killGroup(victim);

        // PROVE the victim is actually dead before timing the promotion. Without
        // this check a drill that fails to kill anything reports "failover failed"
        // and blames the product for the harness's mistake — which is exactly what
        // happened before the process-group fix. Signal 0 tests existence only.
        await new Promise((r) => setTimeout(r, 500));
        let victimAlive = true;
        try { process.kill(victimPid, 0); } catch { victimAlive = false; }
        if (victimAlive) {
          console.log(`  ❌ DRILL INVALID — pid ${victimPid} survived SIGKILL; the drill did not kill its victim.`);
          console.log(`     This is a harness fault, NOT a product failover result. Not counting it.`);
          failed = true;
        }

        try {
          // A survivor must announce leadership. PostgreSQL auto-releases the
          // advisory lock when it notices the dead backend; the survivor's next
          // poll then acquires it. Nothing external coordinates this.
          const promoted = await fleet.wait(
            (e) => e.type === "leader-state" && e.leader === true && survivors.includes(e.nodeId),
            60_000, "a survivor to acquire leadership",
          );
          const failoverMs = promoted.t - killedAt;
          console.log(`  ✅ node${promoted.nodeId} promoted in ${failoverMs} ms (poll interval ${nodeEnv(0).CLUSTER_LEADER_POLL_MS} ms)`);
          results.failoverMs = failoverMs;
          results.promotedNode = promoted.nodeId;

          // And still exactly one leader afterwards.
          await new Promise((r) => setTimeout(r, 1500));
          const after = fleet.leaders();
          if (after.length !== 1) {
            console.log(`  ❌ post-failover leader count is ${after.length}, expected 1`);
            failed = true;
          } else {
            console.log(`  ✅ post-failover: exactly one leader (node${after[0].id})`);
          }
        } catch (e: any) {
          console.log(`  ❌ FAILOVER FAILED — ${e?.message ?? e}`);
          console.log(`     The cluster is leaderless: retention, tiering, UEBA and the SOAR`);
          console.log(`     schedulers would be silently stopped on every node.`);
          failed = true;
        }
      }
    }

    // ── PHASE 4: leader singularity over the whole run ──────────────────────
    console.log(`\n▶ PHASE 4 — replay every leadership transition recorded during the run`);
    const audit = auditLeaderSingularity(fleet.events);
    console.log(`  transitions seen  : ${fleet.events.filter((e) => e.type === "leader-state").length}`);
    console.log(`  max concurrent    : ${audit.maxConcurrent}`);
    if (audit.violations.length > 0) {
      console.log(`  ❌ SPLIT BRAIN — ${audit.violations.length} moment(s) with >1 leader, e.g. nodes ${audit.violations[0].nodes.join(",")}`);
      failed = true;
    } else {
      console.log(`  ✅ never more than one leader at any instant`);
    }
    results.maxConcurrentLeaders = audit.maxConcurrent;

  } finally {
    fleet.killAll();
    await q(sql`DELETE FROM security_logs WHERE tenant_id = ${TENANT}`).catch(() => {});
    await q(sql`DELETE FROM ingest_queue`).catch(() => {});
  }

  console.log("\n═══════════════════════════════════════════════════════════════");
  console.log("  SUMMARY");
  console.log("═══════════════════════════════════════════════════════════════");
  console.log(`  ${JSON.stringify(results, null, 2).split("\n").join("\n  ")}`);
  console.log("───────────────────────────────────────────────────────────────");
  // Honesty guard on the capacity number. Every "node" here is a process on THIS
  // host talking to ONE PostgreSQL, so the fleet shares one CPU budget and one
  // database. Measured on a 4-core box: enqueue throughput rose with node count
  // (65k→72k EPS) while the end-to-end aggregate stayed flat (~7k EPS) — the
  // shared PG drain/COPY path saturates, exactly as expected. That is a SIZING
  // signal (scale the database before adding ingest nodes), NOT evidence about
  // horizontal scaling, which this topology structurally cannot measure. Say so
  // in the output so nobody quotes the aggregate as a scale-out result.
  if (NODES > 1) {
    console.log("  ⓘ  All nodes ran on THIS host against ONE PostgreSQL, so they share a");
    console.log("     CPU budget and a database. The AGGREGATE figure therefore measures a");
    console.log("     single host's saturation point, NOT horizontal scale-out. What this run");
    console.log("     does prove is COORDINATION CORRECTNESS under real concurrency:");
    console.log("     exactly-once drain, single leadership, and automatic promotion.");
    console.log("     For a true scale-out number, run one fleet member per HOST against a");
    console.log("     database with headroom, and compare aggregates across fleet sizes.");
    console.log("───────────────────────────────────────────────────────────────");
  }
  if (failed) {
    console.log("  ❌ one or more CLUSTER INVARIANTS failed (see above).\n");
    process.exit(1);
  }
  console.log("  ✅ all cluster invariants hold: exactly-once ingest across");
  console.log("     concurrent drainers, a single leader at all times, and");
  console.log("     automatic promotion after an unclean leader death.\n");
}

// ── Entry point ──────────────────────────────────────────────────────────────

const workerId = process.env.EXSIEM_BENCH_WORKER;
if (workerId !== undefined) {
  runWorker(parseInt(workerId, 10)).catch((e) => {
    process.stderr.write(`worker fatal: ${e?.stack ?? e}\n`);
    process.exit(1);
  });
} else {
  main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });
}
