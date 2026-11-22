/** ExSIEM — release regression test. */
/**
 * On a volume several server instances share, every spool directory has exactly
 * one owner — and a backlog whose owner is gone is adopted, never stranded and
 * never evicted.
 *
 * WHY (security review 2026-11-21, A3). The Helm chart mounts one data volume
 * into every replica. Each pod got the same INGEST_SPOOL_DIR and appended only
 * its worker index, so worker 0 of every pod opened `spool/w0`. Two spool
 * instances on one directory each read the same segment and each handed it on:
 * the same events delivered twice, by pods that cannot see each other's replay
 * guard. Part 1 below reproduces exactly that with two spools on one directory,
 * so the rest of the file is measured against a defect that is real.
 *
 * WHAT IS PINNED, with real spools on a real directory:
 *   1. the defect, on a shared directory (two readers, the same events);
 *   2. two owners → two directories → every event delivered once;
 *   3. an owner whose lease is fresh is left alone;
 *   4. an owner that is gone: its backlog is adopted by a running one, every
 *      event delivered exactly once, nothing left on disk, its directory gone;
 *   5. two running owners race for the same dead one: each directory goes to
 *      exactly one of them, and between them every event is delivered once;
 *   6. adoption never evicts: with no room under the disk bound the segments
 *      stay where they are, and are taken as the spool drains;
 *   7. a backlog from before owners existed (`<root>/w0`) is adopted once it
 *      has been quiet, and not while it is still being written;
 *   8. a restarted container of the same pod (same owner) resumes its own
 *      directory — it is not treated as someone else's;
 *   9. an owner that was only stalled loses nothing when it writes again;
 *  10. with no owner, the directory is `<root>/w<N>` exactly as before and
 *      nothing is ever claimed;
 *  11. the chart sets the owner from the pod name, and both spool users take
 *      their directory from the ownership module.
 *
 * Red-proof (done, then restored): make ownedSpoolDir ignore the owner. Parts 2,
 * 4, 5 and 8 go red — the two "pods" are back on one directory.
 *
 * Run: npx tsx tests/spool-directories-have-one-owner.test.ts   (no database)
 */
import { mkdtempSync, mkdirSync, rmSync, readdirSync, existsSync, utimesSync, readFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createIngestSpool, workerSpoolDir, type IngestSpool } from "../server/ingestSpool";
import { createSpoolOwnership, ownedSpoolDir, spoolOwnerFromEnv, spoolLeaseTtlMs } from "../server/spoolOwnership";

const repo = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

type Ev = { id: string };
const TTL = 60_000;
const base = mkdtempSync(join(tmpdir(), "exsiem-spool-owner-"));
let n = 0;
const newRoot = () => { const r = join(base, `root${n++}`); mkdirSync(r, { recursive: true }); return r; };
const events = (prefix: string, count: number): Ev[] => Array.from({ length: count }, (_, i) => ({ id: `${prefix}-${i}` }));

/** One "pod": its ownership, and a spool in the directory ownership gave it. */
function pod(root: string, owner: string | null, opts: { maxDiskMb?: number; settleMs?: number; legacyQuietMs?: number; worker?: number } = {}) {
  const ownership = createSpoolOwnership({ root, owner, workerId: opts.worker ?? 0, ttlMs: TTL, settleMs: opts.settleMs ?? 0, legacyQuietMs: opts.legacyQuietMs ?? 600_000 });
  const spool = createIngestSpool<Ev>({ dir: ownership.dir, maxDiskMb: opts.maxDiskMb ?? 50, segmentMaxBytes: 256 });
  ownership.attach(spool);
  return { ownership, spool, dir: ownership.dir, owner };
}
/** Deliver everything a spool holds, as the writer's replay loop does. */
function drain(spool: IngestSpool<Ev>, limit = 1_000): string[] {
  const out: string[] = [];
  for (let i = 0; i < limit; i++) {
    const b = spool.nextBatch(50);
    if (!b) break;
    for (const e of b.events) out.push(e.id);
    b.ack();
  }
  return out;
}
/** Make an owner look gone: its lease (and directory) last written long ago. */
function age(root: string, owner: string, msAgo: number) {
  const t = new Date(Date.now() - msAgo);
  const d = join(root, "owners", owner);
  try { utimesSync(join(d, ".lease"), t, t); } catch { /* no lease */ }
  utimesSync(d, t, t);
}
const sameSet = (a: string[], b: string[]) => a.length === b.length && [...a].sort().join() === [...b].sort().join();
const segmentsUnder = (d: string): string[] => {
  const out: string[] = [];
  const walk = (p: string) => { for (const e of readdirSync(p, { withFileTypes: true })) { const f = join(p, e.name); if (e.isDirectory()) walk(f); else if (/^spool-\d+-\d+\.ndjson$/.test(e.name)) out.push(f); } };
  if (existsSync(d)) walk(d);
  return out;
};

try {
  console.log("\n=== 1. the defect: two spools on ONE directory hand out the same events ===");
  {
    const dir = join(newRoot(), "w0");
    const writer = createIngestSpool<Ev>({ dir, maxDiskMb: 50 });
    writer.append(events("shared", 5));
    const podA = createIngestSpool<Ev>({ dir, maxDiskMb: 50 });
    const podB = createIngestSpool<Ev>({ dir, maxDiskMb: 50 });
    const a = podA.nextBatch(50), b = podB.nextBatch(50);
    ok(a !== null && b !== null && a.events.length === 5 && sameSet(a.events.map((e) => e.id), b.events.map((e) => e.id)),
      `both readers were given all 5 events before either acknowledged — this is what two pods on spool/w0 did  [a: ${a?.events.length ?? 0}, b: ${b?.events.length ?? 0}]`);
  }

  console.log("\n=== 2. two owners on one volume: two directories, every event once ===");
  {
    const root = newRoot();
    const a = pod(root, "exsiem-7c9d-aaaaa"), b = pod(root, "exsiem-7c9d-bbbbb");
    ok(a.dir !== b.dir && a.dir === join(root, "owners", "exsiem-7c9d-aaaaa", "w0"), `worker 0 of each pod has its own directory  [${a.dir.replace(root, "<root>")} / ${b.dir.replace(root, "<root>")}]`);
    a.spool.append(events("a", 7)); b.spool.append(events("b", 4));
    a.ownership.pass(); b.ownership.pass();
    const gotA = drain(a.spool), gotB = drain(b.spool);
    ok(sameSet(gotA, events("a", 7).map((e) => e.id)) && sameSet(gotB, events("b", 4).map((e) => e.id)),
      `each pod replays its own events and none of the other's  [a: ${gotA.length}, b: ${gotB.length}]`);
    ok(pod(root, "exsiem-7c9d-aaaaa", { worker: 3 }).dir.endsWith(join("exsiem-7c9d-aaaaa", "w3")), "…and a pod's workers still each have their own, under the pod's name");
  }

  console.log("\n=== 3. a live owner is left alone ===");
  {
    const root = newRoot();
    const a = pod(root, "pod-a"), b = pod(root, "pod-b");
    a.spool.append(events("a", 6));
    a.ownership.pass();
    const p = b.ownership.pass();
    ok(p.claimed === 0 && drain(b.spool).length === 0 && segmentsUnder(a.dir).length > 0, "a pod whose lease was just renewed keeps its backlog — nothing is claimed from it");
    age(root, "pod-a", TTL - 5_000);
    ok(b.ownership.pass().claimed === 0, "…and still nothing when its lease is old but inside the TTL");
  }

  console.log("\n=== 4. an owner that is gone: its backlog is adopted, once, completely ===");
  {
    const root = newRoot();
    const dead = pod(root, "pod-dead");
    const want = events("d", 40).map((e) => e.id);
    dead.spool.append(events("d", 40));
    dead.ownership.pass();
    const segsBefore = segmentsUnder(dead.dir).length;
    age(root, "pod-dead", TTL + 30_000);                       // it stopped renewing 90 s ago
    const live = pod(root, "pod-live");
    live.spool.append(events("l", 3));
    const p = live.ownership.pass();
    ok(segsBefore > 1 && p.claimed === 1 && p.adoptedSegments === segsBefore && p.waiting === 0, `the running pod claimed the dead pod's directory and adopted all ${segsBefore} of its segments  [claimed ${p.claimed}, adopted ${p.adoptedSegments}, waiting ${p.waiting}]`);
    const got = drain(live.spool);
    ok(sameSet(got, [...want, "l-0", "l-1", "l-2"]), `every one of the 40 events is delivered exactly once, with the pod's own 3  [${got.length} delivered, ${new Set(got).size} distinct]`);
    ok(got.indexOf("d-0") < got.indexOf("d-39"), "…in the order they were spooled");
    ok(!existsSync(join(root, "owners", "pod-dead")) && segmentsUnder(root).length === 0, "nothing of the dead pod is left on the volume, and no segment is left anywhere");
    ok(live.ownership.pass().claimed === 0, "a second pass finds nothing more to claim");
  }

  console.log("\n=== 5. two running owners, one dead one: no directory is taken twice ===");
  {
    const root = newRoot();
    const dead0 = pod(root, "pod-dead", { worker: 0 }), dead1 = pod(root, "pod-dead", { worker: 1 });
    dead0.spool.append(events("w0", 25)); dead1.spool.append(events("w1", 25));
    dead0.ownership.pass();
    age(root, "pod-dead", TTL * 3);
    const a = pod(root, "pod-a"), b = pod(root, "pod-b");
    const pa = a.ownership.pass(), pb = b.ownership.pass();
    ok(pa.claimed + pb.claimed === 2, `the dead pod's two worker directories were claimed exactly once each between the two  [a: ${pa.claimed}, b: ${pb.claimed}]`);
    a.ownership.pass(); b.ownership.pass();
    const got = [...drain(a.spool), ...drain(b.spool)];
    ok(sameSet(got, [...events("w0", 25), ...events("w1", 25)].map((e) => e.id)), `between them all 50 events are delivered, none twice  [${got.length} delivered, ${new Set(got).size} distinct]`);

    // The pod that adopted dies too, with claimed segments it never got to.
    const root2 = newRoot();
    const first = pod(root2, "pod-first");
    first.spool.append(events("x", 30)); first.ownership.pass();
    age(root2, "pod-first", TTL * 2);
    const second = pod(root2, "pod-second", { settleMs: 3_600_000 });      // claims, then dies before the settle time is up
    ok(second.ownership.pass().claimed === 1 && second.ownership.pass().adoptedSegments === 0, "a pod claims a backlog and is killed before adopting it");
    age(root2, "pod-second", TTL * 2);
    const third = pod(root2, "pod-third");
    third.ownership.pass(); third.ownership.pass();
    ok(sameSet(drain(third.spool), events("x", 30).map((e) => e.id)), "…the next pod takes over the claimed-but-unadopted backlog too: all 30 events delivered");

    // Two WORKERS of one pod: one claims, the other must wait out the settle
    // time too, though it never saw the claim happen.
    const root3 = newRoot();
    const gone = pod(root3, "pod-gone");
    gone.spool.append(events("y", 8)); gone.ownership.pass();
    age(root3, "pod-gone", TTL * 2);
    const w0 = pod(root3, "pod-two", { worker: 0, settleMs: 400 }), w1 = pod(root3, "pod-two", { worker: 1, settleMs: 400 });
    ok(w0.ownership.pass().claimed === 1, "worker 0 of a pod claims a dead pod's backlog");
    const early = w1.ownership.pass();
    ok(early.adoptedSegments === 0 && early.waiting > 0, `worker 1 of the same pod does not read it before the settle time either  [adopted ${early.adoptedSegments}, waiting ${early.waiting}]`);
    await sleep(450);
    w1.ownership.pass(); w0.ownership.pass();
    ok(sameSet([...drain(w0.spool), ...drain(w1.spool)], events("y", 8).map((e) => e.id)), "…and after it, the two workers deliver all 8 events between them, once");
  }

  console.log("\n=== 6. adoption never evicts ===");
  {
    const root = newRoot();
    const dead = pod(root, "pod-dead");
    dead.spool.append(events("big", 400));                     // ~6 KB across many 256-byte segments
    dead.ownership.pass();
    const total = segmentsUnder(dead.dir).reduce((s, f) => s + statSync(f).size, 0);
    age(root, "pod-dead", TTL * 2);
    const live = pod(root, "pod-live", { maxDiskMb: 2048 / (1024 * 1024) });   // a 2 KB bound: the backlog does not fit
    live.spool.append(events("own", 20));
    const ownBefore = live.spool.sizeBytes();
    const p1 = live.ownership.pass();
    ok(total > 4096 && p1.claimed === 1 && p1.waiting > 0, `a backlog larger than the adopter's disk bound is claimed but not all taken at once  [${total} bytes against a 2048-byte bound, ${p1.waiting} segment(s) waiting]`);
    ok(live.spool.sizeBytes() <= 2048 && live.spool.sizeBytes() >= ownBefore, "…the adopter stays inside its bound, and none of ITS events were evicted to make room");
    const got: string[] = [];
    for (let round = 0; round < 200 && (live.spool.hasData() || live.ownership.pass().waiting > 0); round++) got.push(...drain(live.spool));
    got.push(...drain(live.spool));
    ok(sameSet(got, [...events("big", 400), ...events("own", 20)].map((e) => e.id)), `as the spool drains, the rest is taken — all 420 events delivered, none evicted  [${got.length} delivered, ${new Set(got).size} distinct]`);
    ok(segmentsUnder(root).length === 0, "nothing is left on the volume");
  }

  console.log("\n=== 7. a backlog from before owners existed ===");
  {
    const root = newRoot();
    const old = createIngestSpool<Ev>({ dir: workerSpoolDir(root, 0), maxDiskMb: 50, segmentMaxBytes: 256 });
    old.append(events("legacy", 12));
    const live = pod(root, "pod-new", { legacyQuietMs: 600_000 });
    ok(live.ownership.pass().claimed === 0, "<root>/w0 written a moment ago is NOT claimed — a pod of the old version may still be writing there");
    const t = new Date(Date.now() - 900_000);
    for (const f of segmentsUnder(join(root, "w0"))) utimesSync(f, t, t);
    utimesSync(join(root, "w0"), t, t);
    const p = live.ownership.pass();
    ok(p.claimed === 1 && sameSet(drain(live.spool), events("legacy", 12).map((e) => e.id)), `untouched for 15 minutes, it is adopted and all 12 events delivered  [claimed ${p.claimed}]`);
    ok(segmentsUnder(root).length === 0, "…and nothing is left behind");
  }

  console.log("\n=== 8. a restarted container of the same pod carries on in its own directory ===");
  {
    const root = newRoot();
    const before = pod(root, "pod-same");
    before.spool.append(events("r", 9)); before.ownership.pass();
    const other = pod(root, "pod-other");
    age(root, "pod-same", TTL - 20_000);                         // down for 40 s: inside the TTL
    ok(other.ownership.pass().claimed === 0, "while it is restarting (inside the TTL) nobody claims its backlog");
    const after = pod(root, "pod-same");                          // same name, new process
    ok(after.dir === before.dir && after.ownership.pass().claimed === 0, "the new process has the same directory and claims nothing from itself");
    ok(sameSet(drain(after.spool), events("r", 9).map((e) => e.id)), "…and replays what the old process had spooled");
  }

  console.log("\n=== 9. an owner that was only stalled loses nothing ===");
  {
    const root = newRoot();
    const stalled = pod(root, "pod-stalled");
    stalled.spool.append(events("before", 10)); stalled.ownership.pass();
    age(root, "pod-stalled", TTL * 2);
    const live = pod(root, "pod-live");
    live.ownership.pass();
    const taken = drain(live.spool);
    // It wakes up, and spools again into a directory that was renamed away.
    const res = stalled.spool.append(events("after", 5));
    stalled.ownership.pass();
    const own = drain(stalled.spool);
    ok(res.appended === 5 && res.dropped === 0, `its next append is accepted (the directory is recreated)  [appended ${res.appended}]`);
    ok(sameSet([...taken, ...own], [...events("before", 10), ...events("after", 5)].map((e) => e.id)), `the 10 events it had are delivered by the pod that adopted them and the 5 new ones by itself — all 15, once  [adopter ${taken.length}, itself ${own.length}]`);
    ok(stalled.spool.health().unreadableSegments === 0, "…and the segments it no longer finds are not reported as a disk fault");
  }

  console.log("\n=== 10. no owner: the single-host layout, unchanged ===");
  {
    const root = newRoot();
    ok(ownedSpoolDir(root, null, 0) === workerSpoolDir(root, 0) && ownedSpoolDir(root, null, 2) === join(root, "w2"), "without an owner the directory is <root>/w<N>, exactly as before");
    const stale = pod(root, "someone-gone"); stale.spool.append(events("s", 3)); stale.ownership.pass(); age(root, "someone-gone", TTL * 5);
    const single = pod(root, null);
    const p = single.ownership.pass();
    ok(p.claimed === 0 && !existsSync(join(root, ".lease")) && segmentsUnder(join(root, "owners", "someone-gone")).length > 0, "…and an instance with no owner writes no lease and claims nothing");
    ok(spoolOwnerFromEnv({}) === null && spoolOwnerFromEnv({ EXSIEM_SPOOL_OWNER: "  " }) === null, "EXSIEM_SPOOL_OWNER unset or blank means no owner");
    ok(spoolOwnerFromEnv({ EXSIEM_SPOOL_OWNER: "exsiem-6d5f7c9b8-x2k4q" }) === "exsiem-6d5f7c9b8-x2k4q", "a pod name is used as it is");
    const hostile = spoolOwnerFromEnv({ EXSIEM_SPOOL_OWNER: "../../etc/cron.d" })!;
    ok(!hostile.includes("/") && !hostile.startsWith(".") && ownedSpoolDir(root, hostile, 0).startsWith(join(root, "owners") + "/"), `a value with path separators cannot leave the spool root  [${hostile}]`);
    ok(spoolLeaseTtlMs({}) === 60_000 && spoolLeaseTtlMs({ EXSIEM_SPOOL_LEASE_TTL_SEC: "120" }) === 120_000 && spoolLeaseTtlMs({ EXSIEM_SPOOL_LEASE_TTL_SEC: "1" }) === 60_000,
      "the lease TTL defaults to 60 s, takes EXSIEM_SPOOL_LEASE_TTL_SEC, and ignores a value low enough to call a live pod dead");
  }

  console.log("\n=== 11. the chart names the owner, and both spools take their directory from it ===");
  {
    const dep = readFileSync(join(repo, "deploy", "helm", "exsiem", "templates", "deployment.yaml"), "utf8");
    ok(/- name: EXSIEM_SPOOL_OWNER\s*\n\s*valueFrom:\s*\n\s*fieldRef:\s*\n\s*fieldPath: metadata\.name/.test(dep), "the Helm deployment sets EXSIEM_SPOOL_OWNER to the pod's name");
    for (const f of ["batchLogWriter.ts", "ingestForwarder.ts"]) {
      const src = readFileSync(join(repo, "server", f), "utf8").split("\n").filter((l) => !/^\s*(\/\/|\*)/.test(l)).join("\n");
      ok(/createSpoolOwnership\(\{[\s\S]{0,200}owner: spoolOwnerFromEnv\(\)/.test(src) && /dir: ownership\.dir,/.test(src) && /ownership\.start\(/.test(src) && !/workerSpoolDir\(/.test(src),
        `server/${f} opens its spool in the directory ownership gives it, and starts the lease`);
    }
  }
  await sleep(0);
} finally {
  rmSync(base, { recursive: true, force: true });
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
