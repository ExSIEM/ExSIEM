/** ExSIEM — release regression test. */
/**
 * "At least N" is completed, not left standing.
 *
 * A row search over a window holding more than 200,000 archived events showed
 * the resident count as a floor and never the total. The server now marks such
 * a floor `totalPending`; the search screen asks once more for the total alone
 * (`completeTotal`) and replaces the floor when the number arrives
 * (client/src/lib/pendingTotal.ts). The counting itself is checked against
 * real archive objects in tests/a-statistic-counts-the-archive.test.ts.
 *
 *   npx tsx tests/a-pending-total-is-completed.test.ts
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { totalCanBeCompleted, totalRequestBody, withTotalReply } from "../client/src/lib/pendingTotal";
import { searchCompleteness } from "../shared/searchCompleteness";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const read = (f: string) => fs.readFileSync(path.join(ROOT, f), "utf8");
let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };

console.log("\n1. Which results are asked about again");
const floor = { query: "logs after 2026-01-01 | head 100", totalCount: 10_604, completeness: searchCompleteness({ tiers: ["hot_warm"], reason: "the hot/warm tier filled the page", totalCountIsLowerBound: true, totalPending: true } as any) };
ok(totalCanBeCompleted(floor), "a floor the server marked as completable");
ok(!totalCanBeCompleted({ ...floor, completeness: searchCompleteness({ tiers: ["hot_warm"], reason: "r", totalCountIsLowerBound: true }) }), "a floor it did not mark (a count that stopped at its cap) is not asked about");
ok(!totalCanBeCompleted({ ...floor, sweep: true }) && !totalCanBeCompleted({ ...floor, hotStoreFallback: true }) && !totalCanBeCompleted({ ...floor, query: " " }) && !totalCanBeCompleted(null),
  "nor a sweep, an evidence-store fallback, or a result with no executed query");
ok(JSON.stringify(totalRequestBody(floor)) === JSON.stringify({ query: floor.query, completeTotal: true }), "the request is the executed query and completeTotal — no bounded count, no new window");

console.log("\n2. How the reply is read");
{
  const exact = withTotalReply(floor, { success: true, totalCount: 263_000, plan: { tiers: ["hot_warm", "cold_parquet"], reason: "counted across the archive" } });
  ok(exact.totalCount === 263_000 && exact.completeness?.totalIsLowerBound === false && !("totalPending" in exact.completeness!) && exact.completeness?.tiers.join() === "hot_warm,cold_parquet",
    "an exact reply replaces the floor, and the receipt names both tiers");
  ok(!totalCanBeCompleted(exact), "…and it is not asked about again");
  for (const [name, reply] of [
    ["a reply that is still a floor", { success: true, totalCount: 10_604, plan: { tiers: ["hot_warm"], reason: "r", totalCountIsLowerBound: true } }],
    ["an incomplete reply", { success: true, totalCount: 99_999, plan: { tiers: ["hot_warm"], reason: "r", incomplete: true } }],
    ["a reply with a tier that did not answer", { success: true, totalCount: 99_999, plan: { tiers: ["hot_warm"], reason: "r", degraded: [{ tier: "cold_parquet", error: "x" }] } }],
    ["a refused query", { success: false }],
    ["a number below the floor", { success: true, totalCount: 5, plan: { tiers: ["hot_warm", "cold_parquet"], reason: "r" } }],
    ["no reply at all (the request failed)", null],
  ] as Array<[string, any]>) {
    const kept = withTotalReply(floor, reply);
    ok(kept.totalCount === 10_604 && kept.completeness?.totalIsLowerBound === true && !totalCanBeCompleted(kept), `${name}: the floor stays "at least", and the page stops asking`);
  }
}

console.log("\n2b. A count made a slice at a time");
{
  const p1 = { before: "2026-06-20T00:00:00.000Z", start: "2026-01-01T00:00:00.000Z", counted: 400_000 };
  const step1 = withTotalReply(floor, { success: true, totalCount: 10_604, plan: { tiers: ["hot_warm"], reason: "r", totalCountIsLowerBound: true, totalPending: true, totalProgress: p1 } });
  ok(step1.totalCount === 10_604 && step1.completeness?.totalIsLowerBound === true && totalCanBeCompleted(step1) && step1.totalProgress?.counted === 400_000, "a reply that is not finished keeps the floor, records how far it got, and is asked about again");
  ok(JSON.stringify(totalRequestBody(step1).totalCursor) === JSON.stringify(p1), "the next request starts where that one stopped");
  const p2 = { ...p1, before: "2026-03-01T00:00:00.000Z", counted: 900_000 };
  const step2 = withTotalReply(step1, { success: true, totalCount: 10_604, plan: { tiers: ["hot_warm"], reason: "r", totalCountIsLowerBound: true, totalPending: true, totalProgress: p2 } });
  ok(totalCanBeCompleted(step2) && step2.totalProgress?.counted === 900_000, "further on: asked again");
  const stuck = withTotalReply(step2, { success: true, totalCount: 10_604, plan: { tiers: ["hot_warm"], reason: "r", totalCountIsLowerBound: true, totalPending: true, totalProgress: p2 } });
  ok(!totalCanBeCompleted(stuck) && stuck.totalProgress === null && stuck.completeness?.totalIsLowerBound === true, "a reply that got no further ends the asking: the floor stays — a page cannot loop for ever");
  const bad = withTotalReply(step1, { success: true, totalCount: 10_604, plan: { tiers: ["hot_warm"], reason: "r", totalCountIsLowerBound: true, totalPending: true, totalProgress: { before: 5, counted: "x" } } });
  ok(!totalCanBeCompleted(bad), "nor does a progress note that is not one");
  const done = withTotalReply(step2, { success: true, totalCount: 1_263_000, plan: { tiers: ["hot_warm", "cold_parquet"], reason: "counted across the archive" } });
  ok(done.totalCount === 1_263_000 && done.completeness?.totalIsLowerBound === false && done.totalProgress === null && !totalCanBeCompleted(done), "the last slice replaces the floor with the exact total");
}

console.log("\n3. The wiring");
{
  const page = read("client/src/pages/log-search.tsx");
  ok(/apiJson<any>\("\/api\/exql\/execute", "POST", totalRequestBody\(asked\)\)/.test(page) && /now === asked \? withTotalReply\(asked, reply\) : now/.test(page),
    "the search page asks for the total and settles it only when that result is still on screen");
  ok(/data-testid="text-total-counting"/.test(page) && /totalProgress\.counted\)\} archived so far/.test(page), "while it counts, the page says so beside \"at least\", with how many it has counted");
  const routes = read("server/routes/featureRoutes.ts");
  ok((routes.match(/completeTotal: req\.body\?\.completeTotal === true, totalCursor: req\.body\?\.totalCursor \}/g) ?? []).length === 2, "both execute routes pass completeTotal and the cursor to the engine");
  const agg = read("server/exqlArchiveAggregate.ts");
  ok(/inArchive > ROW_TOTAL_MAX_ARCHIVE_ROWS && !patient\) return \{ \.\.\.first, plan: \{ \.\.\.plan, totalPending: true \}/.test(agg), "past the inline limit the engine marks the floor pending instead of leaving it");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} a-pending-total-is-completed: ${passed} passed, ${failed} failed`);
process.exit(failed > 0 ? 1 : 0);
