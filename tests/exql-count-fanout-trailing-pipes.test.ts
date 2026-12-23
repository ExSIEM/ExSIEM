/**
 * Cross-tier COUNT fan-out must PRESERVE the caller's trailing `sort`/`head`/`tail`.
 *
 * A long-range `stats count by X` is completed across tiers by fanoutCountAggregation:
 * executeAggregation returns PG's per-group counts (already ordered + head/tail-sliced
 * per the caller's pipes), then mergeGroupCounts SUMS in ClickHouse's counts for the
 * older window — but mergeGroupCounts re-sorts the merged pool by total-count DESC and
 * returns the FULL union of groups. The bug: the fan-out returned that merged pool
 * verbatim, so
 *   `logs last 60d | stats count by source | sort source asc`
 *      → came back in count-DESC order (the caller's `sort source asc` silently lost), and
 *   `logs last 60d | stats count by source | head 5`
 *      → returned every merged group (up to CH's 5000-group slice), not 5.
 *
 * The fix re-applies the trailing pipes AFTER the merge via the shared, pure
 * applyAggTrailingPipes(); this test pins both that helper's behaviour and the wiring
 * that routes the merged pool through it (the revert detector).
 *
 * Run: npx tsx tests/exql-count-fanout-trailing-pipes.test.ts   (no DB required)
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

let passed = 0, failed = 0; const failures: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

// Pipe shims matching the parser's shapes (only the fields the helper reads).
const statsPipe = { type: "count", args: { field: "source" } } as any;
const sortPipe = (field: string, direction: "asc" | "desc") => ({ type: "sort", args: { field, direction } } as any);
const headPipe = (n: number) => ({ type: "head", args: { n } } as any);
const tailPipe = (n: number) => ({ type: "tail", args: { n } } as any);

async function main() {
  const { mergeGroupCounts, applyAggTrailingPipes } = await import("../server/exqlEngine.ts");

  // The merged PG+CH pool as fanoutCountAggregation builds it: sorted total-count DESC.
  // PG returned {alpha:10, mike:80}; CH adds {zeta:500, alpha:5}. Overlap sums (alpha=15).
  const pg = [{ source: "alpha", count: 10 }, { source: "mike", count: 80 }];
  const ch = [{ grp: "zeta", cnt: 500 }, { grp: "alpha", cnt: 5 }];
  const merged = mergeGroupCounts(pg, "source", "count", ch);

  console.log("\n=== the merged pool is count-DESC and the full union (mergeGroupCounts contract) ===");
  ok(merged.map((r: any) => r.source).join(",") === "zeta,mike,alpha", "merged order is zeta(500),mike(80),alpha(15)");
  ok(merged.length === 3, "merged holds every group (this is why head/sort must re-apply)");

  console.log("\n=== `| sort source asc` survives the cross-tier merge ===");
  const sortedAsc = applyAggTrailingPipes(merged, [statsPipe, sortPipe("source", "asc")]);
  ok(sortedAsc[0].source === "alpha", `first group is alphabetically-smallest 'alpha' (got '${sortedAsc[0].source}')`);
  ok(sortedAsc.map((r: any) => r.source).join(",") === "alpha,mike,zeta", "full order is source-ascending");
  // Contrast with the buggy behaviour: returning `merged` verbatim would be count-desc.
  ok(sortedAsc[0].source !== merged[0].source, "fixed order differs from the raw count-desc merged pool (the bug)");

  console.log("\n=== `| sort count asc` is honoured (not force-flipped to desc) ===");
  const sortedByCountAsc = applyAggTrailingPipes(merged, [statsPipe, sortPipe("count", "asc")]);
  ok(sortedByCountAsc.map((r: any) => r.count).join(",") === "15,80,500", "counts ascending, not the merge's forced desc");

  console.log("\n=== `| head N` limits the MERGED pool to N (not CH's whole group slice) ===");
  const head1 = applyAggTrailingPipes(merged, [statsPipe, headPipe(1)]);
  ok(head1.length === 1, `head 1 → exactly 1 row (got ${head1.length})`);
  ok(head1[0].source === "zeta", "head 1 keeps the true top group across tiers (zeta=500)");
  const head2 = applyAggTrailingPipes(merged, [statsPipe, headPipe(2)]);
  ok(head2.length === 2 && head2.map((r: any) => r.source).join(",") === "zeta,mike", "head 2 → top 2 by total count");

  console.log("\n=== `| sort source asc | head 2`: order THEN limit, across tiers ===");
  const sortHead = applyAggTrailingPipes(merged, [statsPipe, sortPipe("source", "asc"), headPipe(2)]);
  ok(sortHead.map((r: any) => r.source).join(",") === "alpha,mike", "source-asc then head 2 → alpha,mike");

  console.log("\n=== `| tail N` selects the tail end of the merged (count-desc) pool ===");
  const tail1 = applyAggTrailingPipes(merged, [statsPipe, tailPipe(1)]);
  ok(tail1.length === 1 && tail1[0].source === "alpha", "tail 1 → the lowest-count group (alpha)");
  ok(applyAggTrailingPipes(merged, [statsPipe, tailPipe(0)]).length === 0, "tail 0 → empty");

  console.log("\n=== no trailing pipes → merged pool passes through unchanged ===");
  const passthru = applyAggTrailingPipes(merged, [statsPipe]);
  ok(passthru.length === 3 && passthru[0].source === "zeta", "no sort/head/tail → count-desc union preserved");
  ok(applyAggTrailingPipes(merged, undefined).length === 3, "undefined pipes → unchanged");

  console.log("\n=== wiring: the fan-out routes the merged pool through applyAggTrailingPipes ===");
  const { readFileSync } = await import("fs");
  const engine = readFileSync(new URL("../server/exqlEngine.ts", import.meta.url), "utf8");

  // Revert detector #1: fanoutCountAggregation must feed mergeGroupCounts's result
  // through applyAggTrailingPipes before returning (the actual bug fix).
  ok(/const merged = mergeGroupCounts\([^)]*\);[\s\S]{0,600}?applyAggTrailingPipes\(merged, ctx\.parsed\.pipes\)/.test(engine),
    "fanoutCountAggregation applies applyAggTrailingPipes(merged, ctx.parsed.pipes)");
  ok(!/rows: merged, totalCount: merged\.length/.test(engine),
    "the fan-out no longer returns the raw count-desc merged pool verbatim");

  // Revert detector #2: executeAggregation shares the same helper (so the pure
  // behaviour pinned above is the one production actually runs).
  // The single-tier path now runs its trailing pipes in written order over EVERY
  // group (finishAggregate, tests/an-aggregate-counts-every-matching-row.test.ts);
  // the helper moved to the same module and the engine re-exports it.
  ok(/const fin = finishAggregate\(rows, pipe, allPipes, /.test(engine),
    "executeAggregation routes its trailing pipes through finishAggregate");
  const exact = readFileSync(new URL("../server/exqlExactAggregate.ts", import.meta.url), "utf8");
  ok(/export function applyAggTrailingPipes\(/.test(exact) && /export \{ applyAggTrailingPipes \};/.test(engine),
    "the helper is defined once and still exported from the engine for the cross-tier site");
}

main().then(() => {
  console.log(`\nexql-count-fanout-trailing-pipes: ${passed} passed, ${failed} failed`);
  if (failed) { for (const f of failures) console.log("  ✗ " + f); process.exit(1); }
  process.exit(0);
}).catch((e) => { console.error(e); process.exit(1); });
