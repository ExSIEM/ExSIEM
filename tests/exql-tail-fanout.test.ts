/**
 * ExQL multi-tier `tail N` end-selection (backlog #175).
 *
 * `head N` and `tail N` select from OPPOSITE ends of the result. The single-tier
 * path was fixed earlier, but once a query is long-range enough to fan out to the
 * ClickHouse / cold-Parquet tiers the merges were head-oriented: every tier was
 * READ newest-first and the merge kept `.slice(0, N)`, so `tail N` returned the
 * same N NEWEST rows as `head N` — silently, with no error. That's the case a
 * `tail` is most often asked for (the oldest rows live in the historical tiers).
 *
 * Two pure decisions carry the fix, pinned here:
 *   - sliceTierEnd      — cut the tail-side N out of a display-sorted merged pool.
 *   - tierReadsOldestFirst — which END each tier must be READ from, so the pool
 *     actually CONTAINS the rows the cut is supposed to choose among. Getting only
 *     the cut right still returns the wrong rows; the end-to-end block below proves
 *     both halves are needed.
 *
 * Run: npx tsx tests/exql-tail-fanout.test.ts   (no DB required)
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

let passed = 0, failed = 0; const failures: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

async function main() {
  const { sliceTierEnd, tierReadsOldestFirst } = await import("../server/exqlEngine.ts");

  console.log("\n=== sliceTierEnd: head takes the first N, tail takes the last N ===");
  const pool = [5, 4, 3, 2, 1]; // display order (newest-first)
  ok(JSON.stringify(sliceTierEnd(pool, 2, false)) === "[5,4]", "head 2 → first two of display order");
  ok(JSON.stringify(sliceTierEnd(pool, 2, true)) === "[2,1]", "tail 2 → last two of display order");
  ok(JSON.stringify(sliceTierEnd(pool, 99, true)) === "[5,4,3,2,1]", "tail N > pool → whole pool (no wrap)");
  ok(JSON.stringify(sliceTierEnd(pool, 99, false)) === "[5,4,3,2,1]", "head N > pool → whole pool");
  ok(sliceTierEnd(pool, 0, true).length === 0 && sliceTierEnd(pool, 0, false).length === 0, "N=0 → empty for both ends");
  ok(sliceTierEnd([], 5, true).length === 0, "empty pool → empty");
  // The pre-fix behaviour was `.slice(0, n)` unconditionally: assert tail differs.
  ok(JSON.stringify(sliceTierEnd(pool, 2, true)) !== JSON.stringify(pool.slice(0, 2)),
    "tail is NOT the old unconditional slice(0,N) (the actual #175 bug)");

  console.log("\n=== tierReadsOldestFirst: tiers are read from the end the cut needs ===");
  ok(tierReadsOldestFirst(false, false) === false, "head + newest-first display → read newest-first");
  ok(tierReadsOldestFirst(true, false) === true, "tail + newest-first display → read OLDEST-first");
  ok(tierReadsOldestFirst(false, true) === true, "head + `sort asc` display → read oldest-first (pre-existing)");
  ok(tierReadsOldestFirst(true, true) === false, "tail + `sort asc` display → read newest-first (flipped back)");

  console.log("\n=== end-to-end: a fan-out `tail 3` over PG + a historical tier ===");
  // 10 rows spread across two tiers: PG holds the recent 4, the historical tier the
  // older 6. Each tier is capped at N rows by its own fetch, which is the whole
  // reason the READ end matters.
  const all = Array.from({ length: 10 }, (_, i) => ({ id: i + 1, t: 1000 + i })); // t asc = older→newer
  const pgAll = all.slice(6);   // ids 7..10 (newest)
  const tierAll = all.slice(0, 6); // ids 1..6 (oldest)
  const N = 3;
  const byDisplay = (a: any, b: any) => b.t - a.t; // newest-first

  const runMerge = (tailMode: boolean) => {
    const readOldest = tierReadsOldestFirst(tailMode, /*displayAsc*/ false);
    // Each tier returns at most N rows, from the end `readOldest` selects.
    const take = (rows: any[]) => (readOldest
      ? [...rows].sort((a, b) => a.t - b.t).slice(0, N)   // oldest N
      : [...rows].sort(byDisplay).slice(0, N));           // newest N
    const merged = take(pgAll).concat(take(tierAll)).sort(byDisplay);
    return sliceTierEnd(merged, N, tailMode).map((r: any) => r.id);
  };

  const headIds = runMerge(false);
  const tailIds = runMerge(true);
  ok(JSON.stringify(headIds) === "[10,9,8]", `head 3 → the 3 newest (got ${JSON.stringify(headIds)})`);
  ok(JSON.stringify(tailIds) === "[3,2,1]", `tail 3 → the 3 OLDEST, from the historical tier (got ${JSON.stringify(tailIds)})`);
  ok(JSON.stringify(tailIds) !== JSON.stringify(headIds), "tail and head no longer return the same rows");

  // Prove BOTH halves are load-bearing: fixing only the cut, while still reading
  // each tier newest-first, cannot reach the true oldest rows — they were never
  // fetched. This is what a cut-only fix would have shipped.
  const cutOnly = (() => {
    const take = (rows: any[]) => [...rows].sort(byDisplay).slice(0, N); // still newest-first reads
    const merged = take(pgAll).concat(take(tierAll)).sort(byDisplay);
    return sliceTierEnd(merged, N, true).map((r: any) => r.id);
  })();
  ok(JSON.stringify(cutOnly) !== "[3,2,1]",
    `cut-only fix still returns the wrong rows (${JSON.stringify(cutOnly)}) — the ascending tier READ is required`);

  console.log("\n=== chained pipes: `tail N | head M` selects WITHIN the tail region ===");
  // The chain is applied to the merged display-ordered pool. `tail 3` picks the 3
  // oldest ([3,2,1] in newest-first display order), then `head 2` picks the newest
  // 2 of THAT region → [3,2]. The pre-fix engine applied the chain to PG's rows
  // before the tier merge, whose slice-to-N then overrode it — a long-range
  // `tail 3 | head 2` could return 3 rows, not 2.
  const chain = (pipes: Array<{ type: string; n: number }>, tailMode: boolean) => {
    const readOldest = tierReadsOldestFirst(tailMode, false);
    const take = (rows: any[]) => (readOldest
      ? [...rows].sort((a, b) => a.t - b.t).slice(0, N)
      : [...rows].sort(byDisplay).slice(0, N));
    // First pipe's N bounds the merge (as the engine does), then the chain re-applies.
    let rows = sliceTierEnd(take(pgAll).concat(take(tierAll)).sort(byDisplay), N, tailMode);
    for (const p of pipes) {
      if (p.type === "head") rows = rows.slice(0, p.n);
      else if (p.type === "tail") rows = p.n > 0 ? rows.slice(-p.n) : [];
    }
    return rows.map((r: any) => r.id);
  };
  const tailHead = chain([{ type: "tail", n: 3 }, { type: "head", n: 2 }], true);
  ok(JSON.stringify(tailHead) === "[3,2]",
    `tail 3 | head 2 → newest 2 of the oldest 3 (got ${JSON.stringify(tailHead)})`);
  ok(tailHead.length === 2, "chained result honors the LAST pipe's bound (the pre-fix bug returned N, not M)");
  const headTail = chain([{ type: "head", n: 3 }, { type: "tail", n: 2 }], false);
  ok(JSON.stringify(headTail) === "[9,8]",
    `head 3 | tail 2 → oldest 2 of the newest 3 (got ${JSON.stringify(headTail)})`);
  const single = chain([{ type: "tail", n: 3 }], true);
  ok(JSON.stringify(single) === "[3,2,1]", "re-applying a single pipe after the merge slice is a no-op");

  console.log("\n=== wiring: the engine + cold tier actually use these ===");
  const { readFileSync } = await import("fs");
  const engine = readFileSync(new URL("../server/exqlEngine.ts", import.meta.url), "utf8");
  const cold = readFileSync(new URL("../server/coldTierQuery.ts", import.meta.url), "utf8");
  const mergeSites = (engine.match(/sliceTierSelection\(sortMergedTierRows\(/g) || []).length;
  ok(mergeSites === 3, `all 3 tier-merge sites take the tail-side N (found ${mergeSites})`);
  ok(!/sortMergedTierRows\([^)]*\)\.slice\(0,/.test(engine), "no merge site kept the head-only slice(0, N)");
  ok(/orderDir: \(tierFetchOldestFirst/.test(engine), "ClickHouse fetch direction follows tierFetchOldestFirst");
  ok(/order: coldFetchOrder/.test(engine) && (engine.match(/order: coldFetchOrder/g) || []).length === 2,
    "both cold-tier reads (gap-fill + cold-only) pass the fetch order");
  ok(/input\.order === "oldest"/.test(cold) && /asc\(logObjectReferences\.partitionDate\)/.test(cold),
    "coldTierQuery scans oldest-partition-first when asked");

  // F3 wiring: the head/tail pipe chain runs AFTER the tier merges, inside the
  // fan-out block — applying it before the merge let the merge's slice-to-N
  // override the chain (`tail 50 | head 10` returned up to 50 rows).
  const chainIdx = engine.indexOf("Apply the head/tail pipe chain in pipe order");
  const lastMergeIdx = engine.lastIndexOf("sliceTierSelection(sortMergedTierRows(");
  ok(chainIdx > 0, "the pipe-chain application site exists");
  ok(chainIdx > lastMergeIdx, "the pipe chain is applied AFTER all 3 tier-merge sites (post-merge pool)");
  ok(/applied AFTER the fan-out block below/.test(engine),
    "the old pre-merge site documents where the chain moved (no second application)");
}

main().then(() => {
  console.log(`\nexql-tail-fanout: ${passed} passed, ${failed} failed`);
  if (failed) { for (const f of failures) console.log("  ✗ " + f); process.exit(1); }
  process.exit(0);
}).catch((e) => { console.error(e); process.exit(1); });
