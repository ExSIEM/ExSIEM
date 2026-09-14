/**
 * Long-range COUNT fan-out to the historical tier (unified hot+cold query planner).
 *
 * `stats count` is mergeable, so instead of only labeling a long-range count as
 * partial, the planner completes it by adding ClickHouse's count for the older,
 * PG-evicted window. Correctness hinges on two pure pieces pinned here:
 *   - mergeGroupCounts: PG + CH per-group counts SUM (disjoint time windows, no
 *     double-count); a group only in CH appears; ordering is by total desc.
 *   - extractPushableCountFilters: the fan-out is REFUSED whenever a filter can't
 *     be pushed to CH (else CH would over-count) — the guard that keeps the
 *     completed number correct.
 *
 * Stub env lets exqlEngine import without a DB/ClickHouse.
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
import { readFileSync } from "fs";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// Minimal ParsedQuery shim — only the fields extractPushableCountFilters reads.
const pq = (filters: any[], pipes: any[] = []) => ({ filters, pipes } as any);

async function main() {
  const { mergeGroupCounts, extractPushableCountFilters } = await import("../server/exqlEngine.ts");

  console.log("\n=== mergeGroupCounts: PG + CH counts sum, disjoint windows ===");
  const pg = [{ source: "web-01", count: 100 }, { source: "db-01", count: 40 }];
  const ch = [{ grp: "web-01", cnt: 900 }, { grp: "api-07", cnt: 250 }];
  const merged = mergeGroupCounts(pg, "source", "count", ch);
  const bySrc: Record<string, number> = Object.fromEntries(merged.map((r: any) => [r.source, r.count]));
  ok(bySrc["web-01"] === 1000, "overlapping group sums (100 PG + 900 CH = 1000)");
  ok(bySrc["db-01"] === 40, "PG-only group is preserved");
  ok(bySrc["api-07"] === 250, "CH-only group is added");
  ok(merged[0].source === "web-01", "result is ordered by total count desc");
  ok(merged.length === 3, "exactly the union of groups");

  console.log("\n=== mergeGroupCounts edge cases ===");
  ok(mergeGroupCounts([], "source", "count", []).length === 0, "empty in → empty out");
  ok(mergeGroupCounts([{ source: "x", count: 5 }], "source", "count", []).length === 1, "no CH rows → PG unchanged");
  const numericGrp = mergeGroupCounts([{ level: "info", count: 3 }], "level", "count", [{ grp: "info", cnt: 7 }]);
  ok(numericGrp[0].count === 10, "same group across tiers sums (3+7=10)");

  console.log("\n=== extractPushableCountFilters: only CH-pushable filters allow fan-out ===");
  ok(extractPushableCountFilters(pq([])).ok === true, "no filters → pushable");
  ok(extractPushableCountFilters(pq([{ field: "level", operator: "=", value: "error" }])).level === "error", "level= is pushable");
  ok(extractPushableCountFilters(pq([{ field: "source", operator: "=", value: "fw" }])).source === "fw", "source= is pushable");
  ok(extractPushableCountFilters(pq([{ field: "category", operator: "=", value: "auth" }])).category === "auth", "category= is pushable");
  ok(extractPushableCountFilters(pq([{ field: "message", operator: "contains", value: "failed" }])).search === "failed", "message contains → search pushable");

  console.log("\n=== destinationIp is pushable — and the ip:X OR-pair still is NOT ===");
  // dest_ip has had its own ClickHouse column since the table was created but no
  // predicate, so `dst:X` refused the fan-out outright and a long-range count of
  // "traffic to this C2 address" silently degraded to the warm window.
  ok(extractPushableCountFilters(pq([{ field: "destinationIp", operator: "=", value: "10.0.0.5" }])).destIp === "10.0.0.5",
    "destinationIp= is pushable (dst:/dest:/destinationIp: all normalise to this field)");
  ok(extractPushableCountFilters(pq([{ field: "dest_ip", operator: "=", value: "10.0.0.5" }])).destIp === "10.0.0.5",
    "…and its snake_case alias too");
  const srcAndDst = extractPushableCountFilters(pq([
    { field: "sourceIp", operator: "=", value: "10.0.0.5" },
    { field: "destinationIp", operator: "=", value: "10.0.0.9" },
  ]));
  ok(srcAndDst.ok === true && srcAndDst.sourceIp === "10.0.0.5" && srcAndDst.destIp === "10.0.0.9",
    "a genuine src->dst PAIR with DIFFERENT values is a real AND and pushes both halves");

  // The trap. `ip:X` desugars to an equal-valued sourceIp+destinationIp pair that
  // means source OR destination. Every pushed filter is ANDed into the CH WHERE,
  // so pushing both halves asks for source_ip = X AND dest_ip = X — only
  // self-to-self traffic. The fan-out then hands its answer to stripIfComplete,
  // which REMOVES the coverage warning, so a near-zero UNDERCOUNT would have been
  // presented as exact for the query shape most likely to be run mid-incident.
  const ipEither = extractPushableCountFilters(pq([
    { field: "sourceIp", operator: "=", value: "10.0.0.5" },
    { field: "destinationIp", operator: "=", value: "10.0.0.5" },
  ]));
  ok(ipEither.ok === false,
    "the ip:X pair (SAME value on both sides = source OR destination) REFUSES the fan-out — ANDing it would count only self-to-self traffic and present that undercount as exact");

  // action / port / protocol / user / category ARE pushable now: each is a real
  // ClickHouse column with an exact-equality predicate emitted by
  // applyEntityPushdowns, which buildCountWhere (countTotal + countBy) and
  // queryLogs both call. Before that they were residual-only — CH handed back an
  // unfiltered newest-N page that Node filtered — so `stats count by source
  // action:denied last 60d` refused the fan-out and returned a floor.
  //
  // The rule this replaces is not "these fields are unsafe" but "a field is
  // pushable only if the count path actually applies it". So the pin below is on
  // THAT, not on a list of names: anything extractPushableCountFilters declares
  // pushable must produce a predicate in applyEntityPushdowns. A field added to
  // one and not the other silently over-counts, and this is what catches it.
  console.log("\n=== extractPushableCountFilters: the pushable set is exactly what the count path applies ===");
  const chSrc = readFileSync(new URL("../server/clickhouseClient.ts", import.meta.url), "utf8");
  const pushdownBody = chSrc.slice(chSrc.indexOf("function applyEntityPushdowns"));
  for (const [field, value, column] of [
    ["action", "denied", "action"], ["protocol", "tcp", "protocol"],
    ["user", "root", "user"], ["category", "firewall", "category"],
  ] as Array<[string, string, string]>) {
    const got = extractPushableCountFilters(pq([{ field, operator: "=", value }]));
    ok(got.ok === true && (got as any)[field] === value, `${field}= is pushable and carries its value`);
    ok(new RegExp(`conditions\\.push\\("${column} = \\{${field}:`).test(pushdownBody),
      `…and applyEntityPushdowns emits an exact \`${column} = …\` predicate for it, so the count path really filters on it`);
  }
  const p22 = extractPushableCountFilters(pq([{ field: "port", operator: "=", value: "22" }]));
  ok(p22.ok === true && p22.port === 22, "port=22 is pushable as a UInt16");
  ok(/conditions\.push\("port = \{port:UInt16\}"\)/.test(pushdownBody),
    "…and is pushed as UInt16, matching the column's declared type");
  ok(extractPushableCountFilters(pq([{ field: "port", operator: "=", value: "70000" }])).ok === false,
    "a port outside UInt16 is NOT pushable — ClickHouse could not apply the predicate, so the count would be an over-count");
  ok(extractPushableCountFilters(pq([{ field: "action", operator: "!=", value: "denied" }])).ok === false,
    "a non-equality operator on a pushable FIELD is still refused — only exact `=` is pushed");

  console.log("\n=== extractPushableCountFilters: a non-pushable filter REFUSES fan-out ===");
  ok(extractPushableCountFilters(pq([{ field: "rawLog", operator: "=", value: "x" }])).ok === false, "a field with no ClickHouse column → refuse (would over-count)");
  ok(extractPushableCountFilters(pq([{ field: "level", operator: "!=", value: "info" }])).ok === false, "a non-equality operator → refuse");
  ok(extractPushableCountFilters(pq([{ field: "level", operator: "in", value: "a,b" }])).ok === false, "an `in` filter → refuse (conservative)");
  ok(extractPushableCountFilters(pq([], [{ type: "where_or", args: {} }])).ok === false, "an OR (where_or) pipe → refuse");
  ok(extractPushableCountFilters(pq(
    [{ field: "level", operator: "=", value: "error" }, { field: "rawLog", operator: "=", value: "x" }],
  )).ok === false, "ANY non-pushable filter in the set → refuse the whole fan-out");

  console.log("\n=== the group cap must be reported, not silently applied ===");
  // countBy is `GROUP BY … ORDER BY cnt DESC LIMIT n`: it returns the n MOST
  // FREQUENT groups. The engine already refuses the fan-out for top/rare because
  // of this cap. Plain `count by` ran into it, and the damage is worse than a
  // missing row: a group present in Postgres's recent window whose HISTORICAL
  // contribution fell below the cut is DISPLAYED with only its Postgres count.
  // `stats count by user last 90d` on a 20k-user tenant shows `alice: 3` for
  // someone with 400 events — then stripIfComplete removed the coverage warning
  // and that became the answer.
  const eng = readFileSync(new URL("../server/exqlEngine.ts", import.meta.url), "utf8");
  const engCode = eng.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  ok(/groupsTruncated = chRows\.length >= CH_GROUP_CAP/.test(engCode),
    "a full page back from countBy is detected as truncation — there were at least as many distinct groups as we asked for, so the ones below the cut are unaccounted for");
  // Pin the INVARIANT, not the expression's shape: whatever the truncated branch
  // is spelled as, it must not reach stripIfComplete (which removes the coverage
  // warning) and it must carry the warnings through.
  const truncBranch = (engCode.match(/if \(groupsTruncated\)\s*\{[\s\S]{0,1200}?\n    \}/) ?? [""])[0];
  ok(truncBranch.length > 0 && /warnings/.test(truncBranch) && !/stripIfComplete/.test(truncBranch),
    "…and a truncated merge returns WITHOUT stripIfComplete, so the coverage warning survives instead of the result reading as complete");
  ok(/its number is a floor, not a total/.test(eng),
    "…and the added warning says the specific thing: not merely 'partial', but that a group SHOWN may be counted from the recent window only");
  ok(/EXQL_CH_GROUP_CAP/.test(engCode),
    "the cap is tunable — it has to exist (an unbounded GROUP BY over 90 days of raw logs is the query that takes the tier down), so the fix is to make it visible and adjustable, not to remove it");
  ok(/Math\.min\(Math\.max\(parseInt\(process\.env\.EXQL_CH_GROUP_CAP/.test(engCode),
    "…and clamped, so an operator cannot set it to 0 (silently empty) or to a value that outruns countBy's own 100k ceiling");
  ok(!/countBy\(\{ \.\.\.chOpts, groupColumn: chCol, limit: 5000 \}\)/.test(engCode),
    "…and the hard-coded 5000 is gone from the call site");

  console.log(`\n=== exql-count-fanout: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("FAILURES"); process.exit(1); }
  console.log("Long-range count fan-out merges correctly and refuses when a filter can't be pushed.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
