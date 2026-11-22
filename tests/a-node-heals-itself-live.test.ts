/** ExSIEM — release regression test. */
/**
 * Self-healing, exercised on a running server rather than read off its source.
 *
 * Boots the built server (dist/index.js) against a real PostgreSQL and does to
 * it what a bad night does:
 *
 *   1. COLD START — the ingest workers come up as soon as the API worker is
 *      listening. (They used to wait out a 60 s fallback on every start: the
 *      primary was waiting for node's 'listening' event, which a reusePort
 *      listener never raises. For that minute nothing was bound on the syslog
 *      port.)
 *   2. THE INGEST WORKER IS KILLED (SIGKILL — what the kernel's OOM killer
 *      sends). The primary puts a new one in the same slot and syslog is
 *      accepted and stored again.
 *   3. THE INGEST WORKER IS STOPPED CLEANLY (SIGTERM). Everything it had
 *      accepted is stored — a planned stop loses nothing — and the slot is
 *      filled again. (A worker that exited cleanly while the node kept running
 *      used to be left out: "exited cleanly — not respawning". On a two-worker
 *      node that is a node with nothing listening for syslog, for good.)
 *   4. THE API WORKER IS KILLED. It comes back in slot 1; the ingest worker is
 *      untouched and keeps storing logs while the API is away.
 *   5. LEADER FAILOVER — two nodes on one database with leader election on.
 *      The node holding leadership is killed outright; the other takes it.
 *
 * What a SIGKILL costs is MEASURED and printed, not asserted to be zero: lines
 * a worker had accepted but not yet written die with it.
 */
import { spawn, type ChildProcess } from "node:child_process";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { createConnection } from "node:net";
import { join } from "node:path";
import pg from "pg";

let passed = 0, failed = 0;
const notes: string[] = [];
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const root = join(import.meta.dirname, "..");
const run = Date.now().toString(36);

if (!process.env.DATABASE_URL) { console.error("DATABASE_URL must be set"); process.exit(2); }
if (!existsSync(join(root, "dist/index.js"))) { console.error("dist/index.js is missing — run `npm run build` first"); process.exit(2); }

const sqlPool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 2 });
const q = async (text: string, params: any[] = []) => (await sqlPool.query(text, params)).rows;
const stored = async (marker: string) => Number((await q(`SELECT count(DISTINCT message)::int AS n FROM security_logs WHERE message LIKE $1`, [`%${marker}%`]))[0].n);
const storedRows = async (marker: string) => Number((await q(`SELECT count(*)::int AS n FROM security_logs WHERE message LIKE $1`, [`%${marker}%`]))[0].n);

const children: ChildProcess[] = [];
function boot(port: number, extra: Record<string, string>): ChildProcess {
  const c = spawn(process.execPath, ["dist/index.js"], {
    cwd: root, stdio: "ignore", detached: true,
    env: { ...process.env, NODE_ENV: "production", PORT: String(port), EXSIEM_OFFLINE: "true",
           BEATS_ENABLED: "false", NETFLOW_PORT: String(port + 1), IPFIX_PORT: String(port + 2), ...extra },
  });
  children.push(c);
  return c;
}
/** Kill a node and everything it forked. */
function killNode(c: ChildProcess, sig: NodeJS.Signals = "SIGKILL") { try { process.kill(-c.pid!, sig); } catch { /* gone */ } }
const healthy = async (port: number) => { try { return (await fetch(`http://127.0.0.1:${port}/api/health`, { signal: AbortSignal.timeout(3000) })).ok; } catch { return false; } };
async function until(fn: () => Promise<boolean> | boolean, ms: number, every = 500): Promise<number> {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) { if (await fn()) return Date.now() - t0; await sleep(every); }
  return -1;
}
/** slot → pid, for the workers of one primary, read from each worker's own environment. */
function workers(primary: number): Map<number, number> {
  const m = new Map<number, number>();
  for (const d of readdirSync("/proc")) {
    if (!/^\d+$/.test(d)) continue;
    try {
      const stat = readFileSync(`/proc/${d}/stat`, "utf8");
      const ppid = Number(stat.slice(stat.lastIndexOf(")") + 2).split(" ")[1]);
      if (ppid !== primary) continue;
      const slot = /(?:^|\0)WORKER_INDEX=(\d+)/.exec(readFileSync(`/proc/${d}/environ`, "utf8"))?.[1];
      if (slot) m.set(Number(slot), Number(d));
    } catch { /* raced with an exit */ }
  }
  return m;
}
/**
 * Send syslog lines over TCP. A line counts as SENT once the socket has taken
 * it; a refused or reset connection is retried with the same line, the way a
 * forwarder with a queue behaves.
 */
async function sendLines(port: number, marker: string, from: number, count: number, gapMs = 0, deadlineMs = 60_000): Promise<number> {
  let sent = 0; const t0 = Date.now();
  let sock: ReturnType<typeof createConnection> | null = null;
  const connect = () => new Promise<boolean>((res) => {
    const s = createConnection({ host: "127.0.0.1", port });
    s.once("connect", () => { sock = s; res(true); });
    s.once("error", () => { res(false); });
    s.on("close", () => { if (sock === s) sock = null; });
    s.on("error", () => { if (sock === s) sock = null; });
  });
  for (let i = from; i < from + count; ) {
    if (Date.now() - t0 > deadlineMs) break;
    if (!sock && !(await connect())) { await sleep(250); continue; }
    // "security event" is there for the log gate, which is on by default and
    // discards an info-level line that scores 0 and that no rule wants. Without
    // it these lines sat exactly on that threshold: whether one scored 0 or 1
    // depended on what the parser chain made of the random marker and the
    // timestamp, so now and then the gate dropped a run of them ("gateDropped=21
    // … lowScore") and this file reported lines lost by a restart that had lost
    // nothing. The phrase scores +2 every time. What is measured here is what a
    // restart costs, not what the gate keeps.
    const line = `<13>${new Date().toISOString()} heal-host heal-test: security event ${marker} line ${i}\n`;
    const wrote = await new Promise<boolean>((res) => { try { sock!.write(line, (e) => res(!e)); } catch { res(false); } });
    if (!wrote) { sock = null; await sleep(100); continue; }
    sent++; i++;
    if (gapMs) await sleep(gapMs);
  }
  await new Promise<void>((res) => { if (sock) (sock as any).end(() => res()); else res(); });
  return sent;
}
const waitStored = async (marker: string, want: number, ms = 45_000) => { await until(async () => (await stored(marker)) >= want, ms, 1000); return stored(marker); };

async function singleNode() {
  const PORT = 5361, SYSLOG = 5661;
  console.log("=== 1. cold start: the ingest worker is not held back ===");
  const node = boot(PORT, { CLUSTER_WORKERS: "2", SYSLOG_PORT: String(SYSLOG) });
  const tApi = await until(() => healthy(PORT), 90_000);
  ok(tApi >= 0, `the API answers (${(tApi / 1000).toFixed(1)} s after start)`);
  const tW2 = await until(() => workers(node.pid!).has(2), 30_000);
  ok(tW2 >= 0, `the second worker is forked within 30 s of the API answering (${tW2 < 0 ? "not forked — still waiting on the 60 s fallback" : (tW2 / 1000).toFixed(1) + " s"})`);
  const m0 = `heal-${run}-cold`;
  const s0 = await sendLines(SYSLOG, m0, 0, 20, 0, 90_000);
  ok(s0 === 20 && (await waitStored(m0, 20)) === 20, "20 syslog lines sent to the node are stored");
  ok((await storedRows(m0)) === 20, "…once each");

  console.log("\n=== 2. the ingest worker is killed (SIGKILL) ===");
  const before = workers(node.pid!);
  const ingestPid = before.get(2)!, apiPid = before.get(1)!;
  const m1 = `heal-${run}-kill`;
  // A steady stream across the kill, to measure what the kill costs.
  const streaming = sendLines(SYSLOG, m1, 0, 300, 20, 90_000);
  await sleep(2000);
  process.kill(ingestPid, "SIGKILL");
  const tBack = await until(() => { const p = workers(node.pid!).get(2); return !!p && p !== ingestPid; }, 30_000);
  ok(tBack >= 0, `a new worker takes slot 2 (${(tBack / 1000).toFixed(1)} s after the kill)`);
  ok(workers(node.pid!).get(1) === apiPid && await healthy(PORT), "the API worker is untouched and still answering");
  const sent1 = await streaming;
  ok(sent1 === 300, `the sender got all 300 lines accepted, reconnecting through the gap (${sent1})`);
  await sleep(8000);
  const got1 = await stored(m1);
  notes.push(`SIGKILL of the ingest worker mid-stream: ${sent1} lines accepted by a socket, ${got1} stored — ${sent1 - got1} died with the worker (accepted, not yet written).`);
  const m2 = `heal-${run}-after`;
  ok((await sendLines(SYSLOG, m2, 0, 20)) === 20 && (await waitStored(m2, 20)) === 20, "after the respawn, 20 new lines are stored");

  console.log("\n=== 3. the ingest worker is stopped cleanly (SIGTERM) ===");
  const ing2 = workers(node.pid!).get(2)!;
  const m3 = `heal-${run}-term`;
  const s3 = await sendLines(SYSLOG, m3, 0, 200);
  process.kill(ing2, "SIGTERM");
  const tBack3 = await until(() => { const p = workers(node.pid!).get(2); return !!p && p !== ing2; }, 60_000);
  ok(tBack3 >= 0, `slot 2 is filled again after the clean stop (${(tBack3 / 1000).toFixed(1)} s)`);
  const got3 = await waitStored(m3, 200, 60_000);
  ok(s3 === 200 && got3 === 200, `all 200 lines it had accepted are stored — a planned stop loses nothing (${got3}/200)`);
  ok((await storedRows(m3)) === got3, "…and none is stored twice");

  console.log("\n=== 4. the API worker is killed (SIGKILL) ===");
  const ing3 = workers(node.pid!).get(2)!, api0 = workers(node.pid!).get(1)!;
  process.kill(api0, "SIGKILL");
  const m4 = `heal-${run}-apidown`;
  const s4 = await sendLines(SYSLOG, m4, 0, 50);
  const tApiBack = await until(async () => { const p = workers(node.pid!).get(1); return !!p && p !== api0 && await healthy(PORT); }, 60_000);
  ok(tApiBack >= 0, `a new worker takes slot 1 and the API answers again (${(tApiBack / 1000).toFixed(1)} s after the kill)`);
  ok(!!ing3 && workers(node.pid!).get(2) === ing3, "the ingest worker was not restarted by it");
  ok(s4 === 50 && (await waitStored(m4, 50)) === 50, "50 lines sent while the API worker was down are stored");

  killNode(node, "SIGTERM");
  await until(() => !existsSync(`/proc/${node.pid}`), 30_000);
  killNode(node);
  await q(`DELETE FROM security_logs WHERE message LIKE $1`, [`%heal-${run}-%`]);
}

async function leaderFailover() {
  console.log("\n=== 5. leader failover between two nodes ===");
  const lock = async () => q(`SELECT l.pid FROM pg_locks l WHERE l.locktype = 'advisory' AND l.granted AND l.classid = $1 AND l.objid = 1`, [0x45585349]);
  ok((await lock()).length === 0, "nobody holds leadership before the nodes start");
  const env = { CLUSTER_WORKERS: "1", CLUSTER_LEADER_ELECTION: "true", CLUSTER_LEADER_POLL_MS: "2000", SYSLOG_ENABLED: "false" };
  const a = boot(5371, env);
  ok((await until(() => healthy(5371), 90_000)) >= 0, "node A is up");
  ok((await until(async () => (await lock()).length === 1, 30_000)) >= 0, "node A holds leadership");
  const holderA = (await lock())[0]?.pid;
  const b = boot(5381, env);
  ok((await until(() => healthy(5381), 90_000)) >= 0, "node B is up");
  await sleep(5000);
  const mid = await lock();
  ok(mid.length === 1 && mid[0].pid === holderA, "with both up there is exactly one leader, and it is still A");
  killNode(a);
  const tTake = await until(async () => { const l = await lock(); return l.length === 1 && l[0].pid !== holderA; }, 60_000);
  ok(tTake >= 0, `after A is killed outright, B takes leadership (${(tTake / 1000).toFixed(1)} s, poll 2 s)`);
  ok(await healthy(5381), "B is still answering");
  ok((await lock()).length === 1, "…and there is still exactly one leader");
  killNode(b, "SIGTERM");
  await until(() => !existsSync(`/proc/${b.pid}`), 30_000);
  killNode(b);
  ok((await until(async () => (await lock()).length === 0, 20_000)) >= 0, "a clean stop gives leadership up");
}

void (async () => {
  try {
    await singleNode();
    await leaderFailover();
  } catch (e) {
    failed++; console.error(e);
  } finally {
    for (const c of children) killNode(c);
    await sqlPool.end().catch(() => {});
  }
  if (notes.length) console.log(`\nmeasured, not asserted:\n  - ${notes.join("\n  - ")}`);
  console.log(`\n=== a-node-heals-itself-live: ${passed} passed, ${failed} failed ===`);
  process.exit(failed ? 1 : 0);
})();
