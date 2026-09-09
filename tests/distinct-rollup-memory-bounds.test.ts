/**
 * The distinct-count rollup must not grow without bound.
 *
 * When PostgreSQL has no `hll` extension — which is the case on a stock install,
 * this one included — the refresher falls back to a JavaScript HyperLogLog. It
 * built one cell per (tenant, hour, source, level, category) in an UNBOUNDED
 * Map and allocated BOTH sketches eagerly. Each dense sketch serialises to
 * 16,388 bytes, so a cell cost 32.6 KB the moment it existed:
 *
 *     2,000 cells, both sketches allocated   62.5 MB
 *     2,000 cells, lazy (one dimension used) 31.3 MB
 *
 * measured with process.memoryUsage().arrayBuffers — typed arrays live outside
 * the JS heap, so heapUsed reports ~0.5 MB for the same objects and makes the
 * cost invisible.
 *
 * Two changes: sketches are allocated on first add (the upsert already wrote
 * NULL for an unused dimension, so eager allocation bought nothing), and the
 * cell map is capped with a logged coverage gap rather than growing until the
 * worker dies.
 *
 * Run: npx tsx tests/distinct-rollup-memory-bounds.test.ts
 */
import { readFileSync } from "fs";
import { resolve } from "path";

let passed = 0, failed = 0;
const ok = (c: boolean, msg: string) => { if (c) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); } };
const src = readFileSync(resolve(process.cwd(), "server/distinctRollupRefresher.ts"), "utf8");

async function main() {
  console.log("\n── sketches are allocated on first use ──");
  ok(/users: HLL \| null; ips: HLL \| null;/.test(src), "a cell holds nullable sketches");
  ok(/users: null, ips: null,/.test(src), "…a new cell allocates neither");
  ok(/\(cell\.users \?\?= HLL\.empty\(\)\)\.add\(/.test(src) && /\(cell\.ips \?\?= HLL\.empty\(\)\)\.add\(/.test(src),
    "…and each is created only when that dimension actually gets a value");
  ok(!/userAdded|ipAdded/.test(src), "the redundant added-flags are gone (null carries it)");
  ok(/\$\{c\.users\s*\?\s*c\.users\.serialize\(\)\s*:\s*null\}/.test(src) && /\$\{c\.ips\s*\?\s*c\.ips\.serialize\(\)\s*:\s*null\}/.test(src),
    "…and the upsert still writes NULL for a dimension that was never seen");

  console.log("\n── the cell map is bounded, and says so ──");
  ok(/const MAX_CELLS = Math\.max\(100, parseInt\(process\.env\.DISTINCT_ROLLUP_MAX_CELLS/.test(src),
    "the cap is operator-tunable with a floor");
  ok(/if \(cells\.size >= MAX_CELLS\) \{ cellsDropped\+\+; return null; \}/.test(src),
    "…past it a NEW cell is refused rather than allocated");
  ok(/cell\(s\) past the \$\{MAX_CELLS\}-cell cap were not aggregated/.test(src),
    "…and the gap is logged, so stale buckets are visible rather than silent");
  ok(/if \(!cell\) \{ if \(\+\+n % YIELD_EVERY === 0\) await yieldToLoop\(\); continue; \}/.test(src),
    "…and a refused cell still yields to the loop, so the pass cannot starve the process");

  console.log("\n── measured: lazy really is half ──");
  {
    const { HLL } = await import("../server/hyperloglog");
    ok(HLL.empty().serialize().length === 16388, "one dense sketch is 16,388 bytes");
    const N = 500;
    let m0 = process.memoryUsage().arrayBuffers;
    const eager: any[] = [];
    for (let i = 0; i < N; i++) eager.push({ users: HLL.empty(), ips: HLL.empty() });
    const eagerMb = (process.memoryUsage().arrayBuffers - m0) / 1048576;
    m0 = process.memoryUsage().arrayBuffers;
    const lazy: any[] = [];
    for (let i = 0; i < N; i++) { const c: any = { users: null, ips: null }; (c.ips ??= HLL.empty()).add("1.2.3.4"); lazy.push(c); }
    const lazyMb = (process.memoryUsage().arrayBuffers - m0) / 1048576;
    ok(lazyMb < eagerMb * 0.6,
      `allocating only the dimension in use costs ${lazyMb.toFixed(1)} MB against ${eagerMb.toFixed(1)} MB for ${N} cells`);
    if (eager.length !== N || lazy.length !== N) throw new Error("unreachable");
  }

  console.log(`\nDistinct rollup memory bounds: ${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}
main().catch((e) => { console.error(e); process.exit(1); });
