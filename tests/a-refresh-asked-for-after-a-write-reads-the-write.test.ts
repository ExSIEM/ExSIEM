/** ExSIEM — release regression test. */
/**
 * A refresh asked for after a write reads the write.
 *
 * The custom-parser set and the export drains are cached and re-read from the
 * database on a timer, and again right after a write so the change takes
 * effect now. Both guarded the re-read with "if a refresh is running, return
 * it". A write landing during a timer refresh therefore got that refresh back,
 * which had read the table BEFORE the write: the route answered 200 and the old
 * set stayed in force until the next tick. CI caught it on 2026-11-08
 * (tenant-parser-propagation: "L's stream parses with the new definition (the
 * route hot-reloaded the set)" — red on one run, green on others, by timing).
 *
 * This gate drives server/lib/freshRefresh.ts with runs the test controls, so
 * the interleaving is exact rather than hoped for, and pins both refreshers to
 * it.
 *
 * Run: npx tsx tests/a-refresh-asked-for-after-a-write-reads-the-write.test.ts
 */
import { readFileSync } from "fs";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { freshSingleFlight } from "../server/lib/freshRefresh";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const tick = () => new Promise((r) => setImmediate(r));
/** A promise's value, or "error" — so a broken refresher reports, not crashes. */
const settle = <T,>(p: Promise<T>) => p.then((v) => v as T | "error", () => "error" as const);

/** A table with a version, and refresh runs that read it when they START and finish when released. */
function harness(opts: { failFirst?: boolean } = {}) {
  let version = 1;
  const runs: Array<{ read: number; release: () => void }> = [];
  const r = freshSingleFlight<number>(() => {
    const read = version;               // the snapshot: what this run will publish
    const n = runs.length;
    return new Promise<number>((resolve, reject) => {
      runs.push({ read, release: () => (opts.failFirst && n === 0 ? reject(new Error("pool busy")) : resolve(read)) });
    });
  });
  return { r, runs, write: (v: number) => { version = v; } };
}

console.log("\n1. a write during a running refresh, then a refresh");
{
  const h = harness();
  const r1 = h.r.refresh();                       // the timer's refresh: reads v1
  ok(h.runs.length === 1 && h.runs[0].read === 1 && h.r.busy(), "the first refresh starts at once and reads version 1");
  h.write(2);                                     // the route's write lands mid-refresh
  const r2 = h.r.refresh();                       // …and the route asks for a refresh
  const r3 = h.r.refresh();                       // another writer, same moment
  ok(h.runs.length === 1, "no second run starts while the first is running (the pool protection stays)");
  h.runs[0].release();
  ok((await r1) === 1, "the timer's caller gets the run it started (version 1)");
  await tick();
  ok(h.runs.length === 2 && h.runs[1].read === 2, `one follow-up run starts after it and reads the write (runs ${h.runs.length}, read ${h.runs[1]?.read})`);
  h.runs[1]?.release();
  const [v2, v3] = await Promise.all([settle(r2), settle(r3)]);
  ok(v2 === 2, `the route's refresh resolves with the written version (got ${v2})`);
  ok(v3 === 2 && h.runs.length === 2, "callers arriving together share the one follow-up");
  ok(!h.r.busy(), "and nothing is left running");
}

console.log("\n2. the running refresh fails");
{
  const h = harness({ failFirst: true });
  const r1 = h.r.refresh();
  h.write(2);
  const r2 = h.r.refresh();
  h.runs[0].release();
  let failedFirst = false;
  try { await r1; } catch { failedFirst = true; }
  ok(failedFirst, "the failing run's own caller sees the failure");
  await tick();
  ok(h.runs.length === 2, "the follow-up still runs");
  h.runs[1]?.release();
  const v2 = await settle(r2);
  ok(v2 === 2, `and the route's refresh resolves with the written version (got ${v2})`);
}

console.log("\n3. nothing running");
{
  const h = harness();
  const r1 = h.r.refresh();
  ok(h.runs.length === 1 && h.r.busy(), "a refresh with nothing running starts immediately");
  h.runs[0].release(); await r1; await tick();
  const r2 = h.r.refresh();
  ok(h.runs.length === 2, "and so does the next one once it is done — no follow-up is left queued");
  h.runs[1]?.release(); await settle(r2);
}

console.log("\n4. both cached sets refresh through it");
{
  const engine = readFileSync(join(ROOT, "server/customParserEngine.ts"), "utf8");
  ok(/const _parserRefresh = freshSingleFlight<number>\(/.test(engine) && /return _parserRefresh\.refresh\(\);/.test(engine),
    "customParserEngine: refreshCustomParsers is a freshSingleFlight refresh");
  ok(/if \(_parserRefresh\.busy\(\)\) return false;/.test(engine), "…and the per-log-line background check asks it whether one is running");
  const exp = readFileSync(join(ROOT, "server/dataExportRoutes.ts"), "utf8");
  ok(/const exportDrainRefresh = freshSingleFlight<void>\(/.test(exp) && /return exportDrainRefresh\.refresh\(\);/.test(exp),
    "dataExportRoutes: refreshExportDrains is a freshSingleFlight refresh");
  for (const [name, src] of [["customParserEngine", engine], ["dataExportRoutes", exp]] as const) {
    ok(!/if \(_?refreshInFlight\) return _?refreshInFlight;/.test(src), `${name}: no refresh hands back the run already in flight`);
  }
}

console.log(`\n${failed === 0 ? "✅" : "❌"} a refresh asked for after a write reads the write: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
