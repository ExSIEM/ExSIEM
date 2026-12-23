/** ExSIEM — release regression test. */
/**
 * A search by user, action or protocol reaches every matching event in the
 * cold archive — not just the ones in the first page it happens to read.
 *
 * Found on a 90-day replay after the tiering cycle moved the older weeks to the
 * archive. `user:root` over a window that lived entirely in cold returned 14
 * events; the archive held 957 and the hot table 7 more. The cold readers have
 * always accepted exact `user`, `action` and `protocol` filters, and the
 * ClickHouse path passes them — but the two cold call sites each built their
 * own filter object and passed only level, source, the two addresses and
 * category. So on an install without ClickHouse (the default) the archive was
 * read newest-first UNFILTERED up to the page size, the non-matches were
 * dropped in memory, and whatever lay past that page did not exist. The plan
 * said "lower bound"; the analyst saw 14.
 *
 *   npx tsx tests/the-cold-archive-filters-as-it-reads.test.ts
 */
import { readFileSync } from "node:fs";
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused"; // imported modules open no connection here
const { coldPushDown } = await import("../server/exqlTierResidual");
const { scanNdjson } = await import("../server/coldTierQuery");

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };

console.log("\n1. the filter object both cold reads are given");
{
  const eq = (f: string) => ({ user: "root", action: "login_failed", protocol: "tcp" } as Record<string, string>)[f];
  const f = coldPushDown({ level: "warn", source: "linux-auth", source_ip: "203.0.113.2", destination_ip: undefined, category: "authentication" }, eq);
  ok(f.user === "root" && f.action === "login_failed" && f.protocol === "tcp", `user, action and protocol are pushed  [${JSON.stringify(f)}]`);
  ok(f.level === "warn" && f.source === "linux-auth" && f.source_ip === "203.0.113.2" && f.category === "authentication", "the five that were already pushed still are");
  ok(f.destination_ip === undefined, "an absent filter stays absent");
  const none = coldPushDown({}, () => undefined);
  ok(Object.values(none).every((v) => v === undefined), "a query with no exact predicate pushes nothing");
  ok(coldPushDown({ level: "" }, () => undefined).level === undefined, "an empty value is not a filter");
  ok(coldPushDown({ source_ip: 10 as any }, () => undefined).source_ip === "10", "values are handed over as text");
}

console.log("\n2. the archive's reader applies them while it reads");
{
  // 3,000 ordinary rows, newest first, with 40 `root` rows buried at the old end.
  const lines: string[] = [];
  const t0 = Date.parse("2026-10-19T00:00:00Z");
  for (let i = 0; i < 3000; i++) {
    lines.push(JSON.stringify({ id: `n${i}`, tenantId: "t1", timestamp: new Date(t0 - i * 1000).toISOString(), user: "asmith", action: "login_success", protocol: "tcp", port: 443, message: "ok" }));
  }
  for (let i = 0; i < 40; i++) {
    lines.push(JSON.stringify({ id: `r${i}`, tenantId: "t1", timestamp: new Date(t0 - (3000 + i) * 1000).toISOString(), user: "root", action: "login_failed", protocol: "tcp", port: 22, message: "Failed password for root" }));
  }
  const text = lines.join("\n");
  const page = 200;

  const unfiltered = scanNdjson(text, { tenantId: "t1" }, page);
  ok(unfiltered.length === page && unfiltered.every((r: any) => r.user === "asmith"), `an unfiltered page of ${page} holds none of the root rows — what the engine used to filter in memory`);

  const byUser = scanNdjson(text, { tenantId: "t1", filters: { user: "root" } }, page);
  ok(byUser.length === 40 && byUser.every((r: any) => r.user === "root"), `with the filter pushed, all 40 come back  [${byUser.length}]`);

  const byAction = scanNdjson(text, { tenantId: "t1", filters: { action: "login_failed" } }, page);
  ok(byAction.length === 40, `action is applied the same way  [${byAction.length}]`);

  const both = scanNdjson(text, { tenantId: "t1", filters: { user: "root", protocol: "tcp" } }, page);
  ok(both.length === 40, "two filters are ANDed");
  ok(scanNdjson(text, { tenantId: "t1", filters: { user: "root", protocol: "udp" } }, page).length === 0, "…and a second one that does not match excludes the row");
  ok(scanNdjson(text, { tenantId: "t1", filters: { user: "Root" } }, page).length === 0, "exact means exact, as on the hot tier");
  ok(scanNdjson(text, { tenantId: "t2", filters: { user: "root" } }, page).length === 0, "another tenant's rows are never returned");
  // A number in the archive and text in the query are the same value.
  ok(scanNdjson(text, { tenantId: "t1", filters: { port: "22" } as any }, page).length === 40, "a numeric column matches the query's text value");
  ok(scanNdjson(text, { tenantId: "t1", filters: { user: "nobody" } }, page).length === 0, "a row without the value is not a match");
}

console.log("\n3. both call sites use the one builder");
{
  const eng = readFileSync("server/exqlEngine.ts", "utf8");
  const calls = [...eng.matchAll(/searchColdTier\(\{[\s\S]*?\n\s*\}\);/g)].map((m) => m[0]);
  ok(calls.length === 2, `the engine reads the cold archive in two places  [${calls.length}]`);
  for (const [i, c] of calls.entries()) {
    ok(/filters: coldPushDown\(\{[^}]*\}, _eqPush\),/.test(c), `call ${i + 1} builds its filters with coldPushDown(…, _eqPush)`);
    ok(!/filters: \{\s*\n/.test(c), `call ${i + 1} has no hand-written filter object left to drift`);
  }
  const eqAt = eng.indexOf("const _eqPush = (field: string)");
  const fanAt = eng.indexOf("if (useFanout) {");
  const coldOnlyAt = eng.indexOf("} else if (rowsAreRawLogRows && isLongRange && tenantId && coldOnlyWanted > 0) {");
  ok(eqAt > 0 && fanAt > eqAt && coldOnlyAt > fanAt, "the equality reader is defined before the ClickHouse branch, so the cold-only branch can use it");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} the-cold-archive-filters-as-it-reads: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
