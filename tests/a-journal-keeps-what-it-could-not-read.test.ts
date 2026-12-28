/** ExSIEM — release regression test. */
/**
 * A journal segment that could not be read is kept, not deleted.
 *
 * EXSIEM-SYSLOG-122-02 (syslog restart investigation, 2026-12-28). Reading a
 * segment caught its own failure and returned an empty list, and "empty" is
 * what compaction deletes: one EIO while a partly-done segment was being
 * compacted removed the only copy of an unfinished line, with `lastError` null
 * and `unjournaled` 0. The raw replay had the same shape — an unreadable file
 * looked like a file with no lines, and was unlinked.
 *
 * Real segment files in a temporary directory; the read failure is one EIO
 * thrown from fs.readFileSync for that file, as in the investigation's probe.
 *
 *   npx tsx tests/a-journal-keeps-what-it-could-not-read.test.ts   (no database)
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createIngestJournal, readJournalSegment, readJournalSegmentChecked } from "../server/ingestJournal";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const base = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-journal-read-"));
const segs = (dir: string) => fs.readdirSync(dir).filter((n) => /^spool-.*\.ndjson$/.test(n)).sort();
const realRead = fs.readFileSync;
/** The next `times` reads of a file under `dir` fail with EIO. */
const failReads = (dir: string, times: number) => {
  let left = times, hit = 0;
  (fs as any).readFileSync = (f: any, ...rest: any[]) => {
    if (left > 0 && typeof f === "string" && f.startsWith(dir)) { left--; hit++; throw Object.assign(new Error("EIO: i/o error, read"), { code: "EIO" }); }
    return (realRead as any)(f, ...rest);
  };
  return { hits: () => hit, restore: () => { (fs as any).readFileSync = realRead; } };
};

try {
  console.log("\n1. Reading a segment says whether the read worked");
  {
    const dir = path.join(base, "r"); fs.mkdirSync(dir);
    const f = path.join(dir, "spool-1-000001.ndjson");
    fs.writeFileSync(f, `{"a":1}\n{"a":2}\n{"a":`);
    const r = readJournalSegmentChecked<{ a: number }>(f);
    ok(r.ok && r.items.length === 2 && r.torn === 1, "a file with a torn last line: two items, one torn line counted");
    const missing = readJournalSegmentChecked(path.join(dir, "nope.ndjson"));
    ok(!missing.ok && missing.error === "ENOENT", "a file that cannot be read is an error, not an empty list");
    let threw = ""; try { readJournalSegment(path.join(dir, "nope.ndjson")); } catch (e: any) { threw = e.code; }
    ok(threw === "ENOENT", "the plain reader throws on it — a caller cannot go on to delete what it did not read");
  }

  console.log("\n2. Compaction over a segment it cannot read (the investigation's probe)");
  {
    const dir = path.join(base, "c");
    const j = createIngestJournal<{ n: number }>({ dir, fsync: "os" });
    const [t1] = j.append([{ n: 1 }, { n: 2 }]);
    j.done(t1);
    j.checkpoint();
    ok(segs(dir).length === 1, "one closed segment: item 1 done, item 2 not");
    const inj = failReads(dir, 1);
    const rewritten = j.compact();
    inj.restore();
    ok(inj.hits() === 1 && rewritten === 0, "the read failed once and nothing was rewritten");
    ok(segs(dir).length === 1, `the segment is still on disk — it was deleted, with the only copy of item 2  [${segs(dir).length} segment(s)]`);
    ok(/EIO/.test(j.stats().lastError ?? ""), `the journal reports the read error  [${j.stats().lastError}]`);
    ok(j.stats().segments === 1, "and still tracks the segment");
    const again = j.compact();
    const left = segs(dir);
    ok(again === 1 && left.length === 1 && JSON.stringify(readJournalSegment(path.join(dir, left[0]))) === `[{"n":2}]`, `once it can be read, compaction keeps exactly the unfinished item  [${left.join()}]`);
    j.close();
    const next = createIngestJournal<{ n: number }>({ dir, fsync: "os" });
    const lo = next.takeLeftovers();
    ok(lo.length === 1 && readJournalSegment<{ n: number }>(lo[0])[0]?.n === 2, "the next start finds item 2 to replay");
    next.close();
  }

  console.log("\n3. A stale retry over a segment it cannot read, or that comes back short");
  {
    const dir = path.join(base, "s");
    const j = createIngestJournal<{ n: number }>({ dir, fsync: "os", segmentMaxAgeMs: 100 });
    j.append([{ n: 1 }, { n: 2 }, { n: 3 }]);
    j.checkpoint();
    await new Promise((r) => setTimeout(r, 30));
    const inj = failReads(dir, 1);
    const none = j.takeStale(10);
    inj.restore();
    ok(none.length === 0 && segs(dir).length === 1 && j.stats().segments === 1, "unreadable: nothing is handed back and the segment stays, tracked");
    // The file loses its last line behind the journal's back (a partial read looks the same).
    const f = path.join(dir, segs(dir)[0]);
    const whole = fs.readFileSync(f, "utf8");
    fs.writeFileSync(f, whole.split("\n").slice(0, 2).join("\n") + "\n");
    const short = j.takeStale(10);
    ok(short.length === 0 && segs(dir).length === 1 && /2 whole item\(s\) of 3/.test(j.stats().lastError ?? ""), `two items read where three were appended: the segment is kept and the shortfall reported  [${j.stats().lastError}]`);
    fs.writeFileSync(f, whole);
    const back = j.takeStale(10);
    ok(back.length === 1 && readJournalSegment(back[0]).length === 3 && segs(dir).length === 1, "whole again: all three unfinished items are handed back, in a new file, and the old one is gone");
    j.close();
  }

  console.log("\n4. A write that fails does not misnumber what is kept");
  {
    const dir = path.join(base, "w");
    const j = createIngestJournal<{ n: number }>({ dir, fsync: "os", segmentMaxAgeMs: 100 });
    const a = j.append([{ n: 1 }]);
    ok(j.flush() === true, "flush says the write landed");
    const realWrite = fs.writeSync;
    (fs as any).writeSync = () => { throw Object.assign(new Error("ENOSPC"), { code: "ENOSPC" }); };
    j.append([{ n: 2 }]);
    const landed = j.flush();
    (fs as any).writeSync = realWrite;
    ok(landed === false && /ENOSPC/.test(j.stats().lastError ?? ""), "a failed write: flush says so, and the error is recorded");
    const c = j.append([{ n: 3 }]);
    ok(j.flush() === true && segs(dir).length === 2, "what follows goes to a new segment");
    j.done(c[0]);
    // Item 1 was never marked done. Item 2 never reached the file: line 2 of the first segment does not exist.
    await new Promise((r) => setTimeout(r, 30));
    const back = j.takeStale(10);
    const kept = back.flatMap((f) => readJournalSegment<{ n: number }>(f)).map((x) => x.n);
    ok(kept.includes(1), `the unfinished item that WAS written is handed back for a retry  [${kept}]`);
    void a;
    j.close();
  }

  console.log("\n5. The raw replay keeps a file it could not read or re-journal");
  {
    const src = fs.readFileSync(path.join(import.meta.dirname, "..", "server", "syslogServer.ts"), "utf8");
    const fn = src.slice(src.indexOf("function replayRawJournalFile"), src.indexOf("/** The line journal's state, for health and tests. */"));
    ok(/readJournalSegmentChecked<JournaledLine>\(file\)/.test(fn) && /if \(!read\.ok\) \{[\s\S]{0,220}return false;/.test(fn), "an unreadable file is reported and returned without being unlinked");
    ok(fn.indexOf("fs.unlinkSync(file)") > fn.indexOf("if (!landed)") && /journal\.flush\(\) && journal\.stats\(\)\.unjournaled === notJournaledBefore/.test(fn),
      "the old file goes only after the flush landed and every line was journaled — an append token alone is not a write");
    ok((fn.match(/fs\.unlinkSync\(file\)/g) ?? []).length === 1, "there is one unlink, on that path only");
  }
} finally {
  (fs as any).readFileSync = realRead;
  fs.rmSync(base, { recursive: true, force: true });
}

console.log(`\n${failed === 0 ? "✅" : "❌"} a-journal-keeps-what-it-could-not-read: ${passed} passed, ${failed} failed`);
process.exit(failed > 0 ? 1 : 0);
