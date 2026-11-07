/**
 * ExQL cross-tier offset paging must be GLOBAL, not per-tier (audit F-004,
 * backlog #243 — the last open finding of the 2.626.0 production-readiness audit).
 *
 * The defect: PG pushed `offset` down to SQL, but the ClickHouse fan-out always
 * fetched from offset 0 and the cold tier has no offset at all. The merge then
 * selected top-N from "PG's [offset, offset+N) window + each tier's [0, N)" — so
 * page 2 of a long-range search re-served CH/cold rows already shown on page 1
 * and omitted the PG rows they displace. Silent, and worst exactly where paging
 * is used most: long investigation windows.
 *
 * The fix: when a historical tier will be consulted and offset > 0 (head-mode —
 * the way the UI pages), the PG window is re-fetched as [0, offset+limit)
 * (bounded at TIER_PAGE_CAP), every tier is asked for the same enlarged window,
 * the merge keeps offset+limit rows, and the PAGE is sliced from the merged
 * result — before the head/tail pipe chain, which would otherwise reselect
 * page 1. tail-mode + offset stays PG-local and the query plan says so.
 *
 * Halves pinned here:
 *   1. a pure simulation of the OLD merge showing the duplicate/omission, and of
 *      the NEW merge showing pages partition cleanly;
 *   2. source invariants on the real wiring in server/exqlEngine.ts.
 *
 * Run: npx tsx tests/exql-cross-tier-paging.test.ts   (no DB required)
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = join(__dirname, "..");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

async function main() {
  const { sliceTierEnd } = await import("../server/exqlEngine.ts");

  // 20 rows interleaved across tiers by recency: even ids live in PG (hot/warm),
  // odd ids in a historical tier (CH/cold). Display order is newest-first.
  const all = Array.from({ length: 20 }, (_, i) => ({ id: i + 1, t: 1000 + i }));
  const byDisplay = (a: any, b: any) => b.t - a.t;
  const pgAll = all.filter(r => r.id % 2 === 0);
  const tierAll = all.filter(r => r.id % 2 === 1);
  const N = 5;
  const ids = (rows: any[]) => rows.map(r => r.id);
  const globalTruth = [...all].sort(byDisplay); // what an omniscient single store would return

  console.log("\n=== the OLD per-tier merge: page 2 duplicates page-1 tier rows and drops PG rows ===");
  const oldPage = (offset: number) => {
    const pgWindow = [...pgAll].sort(byDisplay).slice(offset, offset + N); // offset pushed to PG only
    const tierTop = [...tierAll].sort(byDisplay).slice(0, N);              // tier always from 0
    return sliceTierEnd([...pgWindow, ...tierTop].sort(byDisplay), N, false);
  };
  const oldP1 = ids(oldPage(0));
  const oldP2 = ids(oldPage(N));
  const oldOverlap = oldP2.filter(id => oldP1.includes(id));
  ok(oldOverlap.length > 0, `old merge: page 2 re-serves page-1 rows (${JSON.stringify(oldOverlap)}) — the F-004 defect reproduced`);
  const oldUnion = new Set([...oldP1, ...oldP2]);
  const truthTop10 = ids(globalTruth.slice(0, 2 * N));
  ok(truthTop10.some(id => !oldUnion.has(id)), "old merge: rows in the true top-10 never appear on either page (omission half of the defect)");

  console.log("\n=== the NEW global merge: pages partition the true global order ===");
  const newPage = (offset: number) => {
    const need = offset + N;                                             // tierPageNeed
    const pgWindow = [...pgAll].sort(byDisplay).slice(0, need);          // PG re-fetched [0, offset+limit)
    const tierTop = [...tierAll].sort(byDisplay).slice(0, need);         // every tier asked for the full window
    const merged = sliceTierEnd([...pgWindow, ...tierTop].sort(byDisplay), need, false);
    return merged.slice(offset, offset + N);                             // the global page slice
  };
  const p1 = ids(newPage(0));
  const p2 = ids(newPage(N));
  const p3 = ids(newPage(2 * N));
  ok(p2.every(id => !p1.includes(id)) && p3.every(id => !p1.includes(id) && !p2.includes(id)),
    "no row appears on two pages");
  ok(JSON.stringify([...p1, ...p2, ...p3]) === JSON.stringify(ids(globalTruth.slice(0, 3 * N))),
    "pages 1+2+3 concatenate to exactly the true global top-15, in order (no omissions, stable)");
  ok(JSON.stringify(p1) === JSON.stringify(ids(oldPage(0))).slice(0, 999) && JSON.stringify(p1) === JSON.stringify(oldP1),
    "page 1 (offset 0) is unchanged by the fix — only deeper pages were wrong");

  console.log("\n=== source invariants: the real engine wires exactly this ===");
  const src = readFileSync(join(root, "server/exqlEngine.ts"), "utf8");
  ok(/const pageOffset = \(!needsPool && !tailOnlyPlain\) \? Math\.max\(0, offset\) : 0;/.test(src),
    "pageOffset: head-mode only (pooled paths re-apply offset in memory; tail-mode stays PG-local)");
  ok(/const tierPageNeed = Math\.min\(requestedLimit \+ pageOffset, TIER_PAGE_CAP\);/.test(src),
    "tierPageNeed is offset+limit, bounded by TIER_PAGE_CAP");
  ok(/if \(pageOffset > 0 && \(useFanout \|\| willConsultCold\)\)/.test(src),
    "the PG [0, offset+limit) window re-fetch runs only when a historical tier will be consulted");
  ok(/\.limit\(tierPageNeed\)\.offset\(0\)/.test(src),
    "the re-fetch reads from row 0 with the full page window");
  // Q16 (Assessment 110): as deep as the page window serves (TIER_PAGE_CAP), not 5000 under it.
  ok(/limit: Math\.min\(tierMergeNeed, TIER_PAGE_CAP\)/.test(src),
    "ClickHouse is asked for the full page window (bounded by its fetch cap)");
  ok((src.match(/sliceTierSelection\(sortMergedTierRows\(rows\.concat\(\w+\)\), tierMergeNeed\)/g) ?? []).length === 3,
    "all three tier merges (CH, cold gap-fill, cold-only) keep the full page window");
  ok(/Math\.max\(0, tierMergeNeed - rows\.length\)/.test(src) && !/Math\.max\(0, requestedLimit - rows\.length\)/.test(src),
    "cold fill-the-page math uses the page window, not the bare limit");
  const finalSlice = src.indexOf("rows = rows.slice(pageOffset, pageOffset + requestedLimit)");
  const headTailChain = src.indexOf("Apply the head/tail pipe chain in pipe order");
  ok(finalSlice > 0 && headTailChain > 0 && finalSlice < headTailChain,
    "the global page slice runs BEFORE the head/tail pipe chain (a head N would reselect page 1)");
  ok(/NOTE: offset paging combined with tail is applied per-tier/.test(src),
    "tail-mode + offset across tiers is disclosed in the query plan instead of implied-correct");
  ok(/WARNING: page depth exceeds the \$\{TIER_PAGE_CAP\}-row cross-tier paging cap/.test(src),
    "pages deeper than the cap warn honestly instead of silently truncating");

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) process.exit(1);
}

main().catch((e) => { console.error(e); process.exit(1); });
