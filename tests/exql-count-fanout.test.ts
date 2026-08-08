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

  console.log("\n=== extractPushableCountFilters: a non-pushable filter REFUSES fan-out ===");
  ok(extractPushableCountFilters(pq([{ field: "action", operator: "=", value: "denied" }])).ok === false, "action= is NOT pushable → refuse (would over-count)");
  ok(extractPushableCountFilters(pq([{ field: "port", operator: "=", value: "22" }])).ok === false, "port= is NOT pushable → refuse");
  ok(extractPushableCountFilters(pq([{ field: "level", operator: "!=", value: "info" }])).ok === false, "a non-equality operator → refuse");
  ok(extractPushableCountFilters(pq([{ field: "level", operator: "in", value: "a,b" }])).ok === false, "an `in` filter → refuse (conservative)");
  ok(extractPushableCountFilters(pq([], [{ type: "where_or", args: {} }])).ok === false, "an OR (where_or) pipe → refuse");
  ok(extractPushableCountFilters(pq(
    [{ field: "level", operator: "=", value: "error" }, { field: "user", operator: "=", value: "root" }],
  )).ok === false, "ANY non-pushable filter in the set → refuse the whole fan-out");

  console.log(`\n=== exql-count-fanout: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("FAILURES"); process.exit(1); }
  console.log("Long-range count fan-out merges correctly and refuses when a filter can't be pushed.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
