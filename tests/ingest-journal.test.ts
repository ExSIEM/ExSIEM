/** ExSIEM — release regression test. */
/**
 * The write-ahead journal keeps exactly what was accepted and not yet made durable.
 *
 * WHY. Accepted events wait in memory — raw lines for the parser, parsed
 * entries for the next insert. A killed process took them with it, and syslog
 * has no retry. server/ingestJournal.ts writes each item down as it is accepted
 * and forgets it once it is durable elsewhere; what is left on disk after a
 * kill is what must be replayed. This file pins the journal itself; the live
 * kill is tests/a-killed-node-loses-no-accepted-lines.test.ts.
 *
 * WHAT IS PINNED
 *   1. a kill: a child process journals items, marks some done and is
 *      SIGKILLed — the next journal on that directory finds every item that
 *      was not done, and none is lost;
 *   2. a segment whose items are all done is deleted; one with a single item
 *      outstanding is kept;
 *   3. items still not done after a while are handed back, without the ones
 *      that were done, and the retry is spaced out while it keeps recurring;
 *   4. the disk bound: past it new items are not journaled (and that is
 *      counted) — nothing already journaled is deleted to make room;
 *   5. a torn last line (the kill landed mid-write) is skipped, the rest read;
 *   6. an unwritable directory disables journaling and says so, without throwing.
 *
 * Run: npx tsx tests/ingest-journal.test.ts   (no database)
 */
import { spawn } from "node:child_process";
import { mkdtempSync, readdirSync, rmSync, writeFileSync, appendFileSync, existsSync, statSync, chmodSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createIngestJournal, readJournalSegment } from "../server/ingestJournal";

const here = dirname(fileURLToPath(import.meta.url));
let passed = 0, failed = 0;
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); } else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const base = mkdtempSync(join(tmpdir(), "exsiem-journal-"));
let n = 0;
const dir = () => join(base, `j${n++}`);
const segs = (d: string) => (existsSync(d) ? readdirSync(d).filter((f) => /^spool-\d+-\d+\.ndjson$/.test(f)) : []);
type Item = { id: number };
const items = (from: number, count: number): Item[] => Array.from({ length: count }, (_, i) => ({ id: from + i }));

try {
  console.log("\n=== 1. a process is killed with items journaled and not done ===");
  {
    const d = dir();
    const child = join(base, "child.mts");
    writeFileSync(child, `
import { createIngestJournal } from ${JSON.stringify(join(here, "..", "server", "ingestJournal.ts"))};
const j = createIngestJournal<{ id: number }>({ dir: ${JSON.stringify(d)}, segmentMaxBytes: 64 * 1024 });
const tokens = j.append(Array.from({ length: 5000 }, (_, i) => ({ id: i })));
for (let i = 0; i < 5000; i += 2) j.done(tokens[i]);            // every even id is "stored"
setImmediate(() => { console.log("READY"); setInterval(() => {}, 1000); });
`);
    // Node itself with the tsx loader, not the tsx command: the command starts
    // a second process and SIGKILL reached only the first, so the one holding
    // the journal lived on after the test — forever, with its interval timer.
    const c = spawn(process.execPath, ["--import", "tsx", child], { cwd: join(here, ".."), stdio: ["ignore", "pipe", "inherit"] });
    await new Promise<void>((resolve, reject) => {
      c.stdout!.on("data", (b) => { if (String(b).includes("READY")) resolve(); });
      c.on("exit", () => reject(new Error("the child exited before it was ready")));
    }).catch((e) => ok(false, String(e)));
    await sleep(50);
    c.kill("SIGKILL");
    await new Promise((r) => c.once("exit", r));

    const j = createIngestJournal<Item>({ dir: d });
    const left = j.takeLeftovers();
    const found = new Set<number>();
    for (const f of left) for (const it of readJournalSegment<Item>(f)) found.add(it.id);
    const odd = Array.from({ length: 2500 }, (_, i) => 2 * i + 1);
    ok(left.length > 0 && odd.every((id) => found.has(id)), `every one of the 2,500 items that was not done is on disk after the kill  [${odd.filter((id) => found.has(id)).length}/2500 in ${left.length} segment(s)]`);
    ok(j.takeLeftovers().length === 0, "leftovers are handed over once");
    ok(j.stats().leftover === 0, "…and the journal no longer counts them");
    j.close();
  }

  console.log("\n=== 2. done means gone; one outstanding item keeps its segment ===");
  {
    const d = dir();
    const j = createIngestJournal<Item>({ dir: d, segmentMaxBytes: 64 * 1024, segmentMaxAgeMs: 300 });
    const a = j.append(items(0, 100));
    j.flush();
    ok(a.every((t) => t >= 0) && segs(d).length === 1, "100 items are journaled into one segment");
    j.doneMany(a.slice(0, 99));
    await sleep(700);                                            // the open segment is rolled when it is old enough
    ok(segs(d).length === 1, "99 of 100 done: the segment is kept for the one that is not");
    ok(readJournalSegment<Item>(join(d, segs(d)[0])).some((it) => it.id === 99), "…and that item is in it");
    j.done(a[99]);
    ok(segs(d).length === 0, "the last one done: the segment is deleted");
    j.done(a[99]); j.done(-1); j.done(123456789);
    ok(j.stats().done === 100, "marking done twice, or with a token that means nothing, changes nothing");
    const b = j.append(items(100, 10)); j.doneMany(b); j.close();
    ok(segs(d).length === 0, "closing a journal whose items are all done leaves nothing on disk");
  }

  console.log("\n=== 3. what is still not done comes back, and only that ===");
  {
    const d = dir();
    const j = createIngestJournal<Item>({ dir: d, segmentMaxBytes: 64 * 1024, segmentMaxAgeMs: 250 });
    const a = j.append(items(0, 50));
    j.doneMany(a.filter((_, i) => i % 5 !== 0));                  // 0,5,10,… stay outstanding
    ok(j.takeStale(200).length === 0, "nothing is stale while the segment is still open and young");
    await sleep(600);
    const stale = j.takeStale(200);
    const back = stale.flatMap((f) => readJournalSegment<Item>(f)).map((it) => it.id);
    ok(stale.length === 1 && back.length === 10 && back.every((id) => id % 5 === 0), `the 10 outstanding items are handed back, without the 40 that were done  [${back.join(",")}]`);
    ok(segs(d).length === 1 && join(d, segs(d)[0]) === stale[0], "…in a file named like a segment (a start after a kill would find it), and the old segment is gone");
    // The caller replays them: they are journaled afresh and the file is deleted.
    // They keep failing; each round the wait before the next offer doubles.
    const replay = (files: string[]) => { const ids = files.flatMap((f) => readJournalSegment<Item>(f)).map((it) => it.id); for (const f of files) rmSync(f); const t = j.append(ids.map((id) => ({ id }))); j.flush(); return t; };
    let live = replay(stale);
    await sleep(600);
    const second = j.takeStale(200);
    ok(second.length === 1, "still not done after the first retry: offered again");
    live = replay(second);
    await sleep(300);                                            // closed and old enough, but inside the doubled wait
    ok(j.takeStale(200).length === 0, "…and after that the next offer waits longer: a failing item is retried without spinning");
    j.doneMany(live); j.close();
    ok(segs(d).length === 0, "once the retried items are done nothing is left");
  }

  console.log("\n=== 3b. an item still in hand is slow, not failed ===");
  {
    // A batch that is still running has its items outstanding too. Offering
    // them for retry stored each of them twice when the batch then finished —
    // 25,000 rows for 20,000 lines, on a slow machine with a short retry.
    const d = dir();
    const j = createIngestJournal<Item>({ dir: d, segmentMaxBytes: 64 * 1024, segmentMaxAgeMs: 250 });
    const a = j.append(items(0, 20));
    j.doneMany(a.slice(0, 10));
    const inHand = new Set(a.slice(10, 15));                     // a batch is working on these five
    await sleep(600);
    ok(j.takeStale(200, (t) => inHand.has(t)).length === 0 && segs(d).length === 1, "a segment with an item still in hand is not offered, and stays where it is");
    j.doneMany([...inHand]); inHand.clear();                     // the batch finishes and stores them
    const stale = j.takeStale(200, (t) => inHand.has(t));
    const back = stale.flatMap((f) => readJournalSegment<Item>(f)).map((it) => it.id);
    ok(stale.length === 1 && back.join(",") === "15,16,17,18,19", `then only what no batch finished comes back — not the five it stored  [${back.join(",")}]`);
    for (const f of stale) rmSync(f);
    j.close();
  }

  console.log("\n=== 3c. a clean stop leaves only what is not done ===");
  {
    // A segment is replayed whole by the next start. One that is half done and
    // left as it was has its done half stored a second time.
    const d = dir();
    const j = createIngestJournal<Item>({ dir: d });
    const t = j.append(items(0, 10));
    j.doneMany(t.filter((_, i) => i % 2 === 0));          // 0, 2, 4, 6, 8 are stored
    j.checkpoint();
    const t2 = j.append(items(100, 4));                    // a later segment, nothing done
    j.checkpoint();
    const rewritten = j.compact();
    const left = segs(d).sort().flatMap((f) => readJournalSegment<Item>(join(d, f)).map((x) => x.id));
    ok(rewritten === 1, `one segment was partly done and is rewritten  [${rewritten}]`);
    ok(left.join(",") === "1,3,5,7,9,100,101,102,103", `what the next start finds is exactly what was not done  [${left.join(",")}]`);
    const again = createIngestJournal<Item>({ dir: d });
    const replayed = again.takeLeftovers().flatMap((f) => readJournalSegment<Item>(f).map((x) => x.id)).sort((a, b) => a - b);
    ok(replayed.join(",") === "1,3,5,7,9,100,101,102,103", "…and a new process is offered those, and no item that was done");
    ok(t2.length === 4 && j.compact() === 0, "compacting again changes nothing");
    j.close(); again.close();
  }

  console.log("\n=== 4. the disk bound never deletes to make room ===");
  {
    const d = dir();
    const j = createIngestJournal<{ id: number; pad: string }>({ dir: d, segmentMaxBytes: 64 * 1024, maxDiskMb: 0.25 });
    const big = (id: number) => ({ id, pad: "x".repeat(1000) });
    const t = j.append(Array.from({ length: 600 }, (_, i) => big(i)));   // ~600 KB against a 256 KB bound
    j.flush();
    const kept = t.filter((x) => x >= 0).length;
    const onDisk = segs(d).reduce((s, f) => s + statSync(join(d, f)).size, 0);
    ok(kept > 0 && kept < 600 && onDisk <= 0.25 * 1024 * 1024 + 70_000, `past the bound, new items are not journaled  [${kept} journaled, ${600 - kept} not, ${onDisk} bytes on disk]`);
    ok(j.stats().unjournaled === 600 - kept && /journal full/.test(j.stats().lastError ?? ""), `…and that is counted and reported  [${j.stats().lastError}]`);
    const firstIds = segs(d).sort().flatMap((f) => readJournalSegment<{ id: number }>(join(d, f))).map((x) => x.id);
    ok(firstIds[0] === 0 && firstIds.length === kept, "what was journaled first is all still there — nothing was evicted for the newcomers");
    j.doneMany(t.filter((x) => x >= 0));
    const more = j.append([big(1000)]);
    ok(more[0] >= 0, "once those are done there is room again");
    j.doneMany(more); j.close();
  }

  console.log("\n=== 5. a line torn by the kill ===");
  {
    const d = dir();
    const j = createIngestJournal<Item>({ dir: d });
    j.append(items(0, 3)); j.close();
    const f = join(d, segs(d)[0]);
    appendFileSync(f, '{"id":3}\n{"id":4,"pa');                  // the write the kill interrupted
    const got = readJournalSegment<Item>(f).map((it) => it.id);
    ok(got.join(",") === "0,1,2,3", `the complete lines are read and the torn one is skipped  [${got.join(",")}]`);
  }

  console.log("\n=== 6. a directory that cannot be used ===");
  {
    const parent = dir();
    writeFileSync(parent, "not a directory");
    let threw = false;
    let j: ReturnType<typeof createIngestJournal<Item>> | null = null;
    try { j = createIngestJournal<Item>({ dir: join(parent, "under-a-file") }); } catch { threw = true; }
    const t = j ? j.append(items(0, 3)) : [];
    ok(!threw && t.length === 3 && t.every((x) => x === -1), "creating and appending do not throw; every item comes back unjournaled");
    ok(j !== null && j.stats().enabled === false && j.stats().unjournaled === 3 && !!j.stats().lastError, `…and the journal says it is off and why  [${j?.stats().lastError}]`);
    if (process.getuid?.() !== 0) chmodSync(parent, 0o600);
  }
} finally {
  rmSync(base, { recursive: true, force: true });
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
