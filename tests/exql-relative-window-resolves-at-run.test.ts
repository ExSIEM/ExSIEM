/**
 * A relative ExQL window moves with the clock, and the engine knows which
 * windows the analyst actually wrote.
 *
 * WHAT WAS WRONG. parseTimeRange() resolved `last 24h` to two absolute Dates
 * at parse time, and the parse went into a 512-entry cache keyed by the raw
 * query text that was never cleared. The same text run again reused the
 * first run's window — Log Search repeated a minute later, a scheduled saved
 * search and a scheduled hunt all re-checked a window that stopped moving the
 * moment the query was first parsed, so new events never appeared.
 *
 * The parser also prepended a textual `last 24h | ` to any pipe-first query
 * (`where …`, `top …`, `count by …`), so queryHasExplicitTimeToken() — the
 * Log Search route's "add the dropdown window only when the query has none"
 * guard — answered true for a query with no token at all, and those queries
 * always ran over 24 hours whatever the dropdown said. And the route put the
 * Level/Category/Source dropdowns in front of the query as text, so
 * `alerts severity:high` became `level:error alerts severity:high` and the
 * source router, anchored at the start, sent it to the logs table.
 *
 * WHAT THIS PINS, by calling the real functions:
 *   1. The CACHED parse path (parseExQLCached) returns moving bounds for a
 *      relative window: the same text parsed again after the clock has moved
 *      has moved bounds, and the second parse genuinely came from the cache.
 *   2. An absolute window stays exactly where it was written.
 *   3. A mixed window (`last 24h before <date>`) moves only its relative side.
 *   4. A pipe-first query's default window is flagged implicit, so
 *      queryHasExplicitTimeToken() says false for it and true for a written
 *      token — and the quoted-literal guard still holds.
 *   5. placeInBaseSegment() puts a window or a dropdown token where the
 *      parser reads it as part of the base: AFTER the source keyword, or AS
 *      the base of a pipe-first query.
 *
 * Run: npx tsx tests/exql-relative-window-resolves-at-run.test.ts   (no database)
 *
 * #StumpIndustriesLLC;)
 */
process.env.SESSION_SECRET ||= "x".repeat(64);
process.env.FIELD_ENCRYPTION_KEY ||= "y".repeat(64);
process.env.EXSIEM_OFFLINE ||= "true";
process.env.DATABASE_URL ||= "postgresql://u:u@127.0.0.1:1/unused";

const { parseExQLCached, parseExQLQuery, queryHasExplicitTimeToken } = await import("../server/exqlEngine");
const { placeInBaseSegment, resolveTimeRange } = await import("../server/exqlTimeWindow");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const HOUR = 3600000, DAY = 86400000;

console.log("\n=== 1. the cached parse resolves a relative window against the clock of THIS run ===");
{
  const text = `last 1h | count by level -- ${Date.now()}`;
  const first = parseExQLCached(text);
  await sleep(1100);
  const second = parseExQLCached(text);
  ok(first.filters === second.filters, "the second parse came from the cache (it shares the first parse's filter array)");
  const e1 = first.timeRange?.end?.getTime() ?? NaN, e2 = second.timeRange?.end?.getTime() ?? NaN;
  const s1 = first.timeRange?.start?.getTime() ?? NaN, s2 = second.timeRange?.start?.getTime() ?? NaN;
  ok(e2 - e1 >= 1000, `…and its END moved with the clock  [+${e2 - e1}ms]`);
  ok(s2 - s1 >= 1000, `…and its START moved with it  [+${s2 - s1}ms]`);
  ok(Math.abs((e2 - s2) - HOUR) < 50, `…keeping the window one hour wide  [${e2 - s2}ms]`);
  ok(first.timeRange?.relative?.spec.kind === "last", "the cache entry carries the relative spec, not just two dates");
}

console.log("\n=== 2. an absolute window stays where it was written ===");
{
  const text = `after 2026-01-01T00:00:00Z before 2026-01-02T00:00:00Z sshd -- ${Date.now()}`;
  const first = parseExQLCached(text);
  await sleep(20);
  const second = parseExQLCached(text);
  ok(first.timeRange?.start?.toISOString() === "2026-01-01T00:00:00.000Z" && second.timeRange?.start?.toISOString() === "2026-01-01T00:00:00.000Z",
    "an `after` bound is the date the analyst wrote, both times");
  ok(first.timeRange?.end?.toISOString() === "2026-01-02T00:00:00.000Z" && second.timeRange?.end?.toISOString() === "2026-01-02T00:00:00.000Z",
    "…and so is a `before` bound");
  ok(!first.timeRange?.relative, "…with no relative spec attached, so nothing can move it");
}

console.log("\n=== 3. a mixed window moves only its relative side ===");
{
  const p = parseExQLQuery("last 24h before 2026-01-02T00:00:00Z sshd");
  const later = resolveTimeRange(p.timeRange!, new Date(Date.now() + DAY));
  ok(p.timeRange?.end?.toISOString() === "2026-01-02T00:00:00.000Z" && later.end?.toISOString() === "2026-01-02T00:00:00.000Z",
    "the written `before` bound is fixed");
  ok((later.start!.getTime() - p.timeRange!.start!.getTime()) >= DAY - 50, "…while the `last 24h` start moves a day when the clock does");
  ok(p.timeRange?.relative?.endFixed === true && p.timeRange?.relative?.startFixed === false, "the parse records which side is fixed");
  const named = parseExQLQuery("yesterday sshd");
  ok(named.timeRange?.relative?.spec.kind === "named" && (named.timeRange.relative.spec as any).name === "yesterday",
    "a named range (`yesterday`) is kept as a spec too");
}

console.log("\n=== 4. the engine's own default window is not the analyst's token ===");
{
  const p = parseExQLQuery('where user = "bob"');
  ok(p.timeRange?.implicit === true, "a pipe-first query carries the 24-hour default flagged IMPLICIT");
  ok(Math.abs((p.timeRange!.end!.getTime() - p.timeRange!.start!.getTime()) - DAY) < 50, "…and it is still 24 hours wide (behaviour unchanged for a query that never gets a window)");
  ok(p.pipes.some((x) => x.type === "where"), "…and the where pipe still parsed");
  ok(queryHasExplicitTimeToken('where user = "bob"') === false, 'queryHasExplicitTimeToken(`where user = "bob"`) is FALSE — the route may add the dropdown window');
  ok(queryHasExplicitTimeToken('count by level') === false, "…same for `count by level`");
  ok(queryHasExplicitTimeToken('last 1h | where user = "bob"') === true, "…but a written `last 1h` is the analyst's token");
  ok(queryHasExplicitTimeToken('sshd after 2026-01-01') === true, "…and so is a written `after`");
  ok(queryHasExplicitTimeToken('message:"last 1h"') === false, "…and a quoted literal is still not a token (M-102-01 holds)");
  ok(parseExQLQuery("alerts severity:high").timeRange === undefined, "a base query with no token has NO window at all — nothing implicit is invented for it");
}

console.log("\n=== 5. placeInBaseSegment puts tokens where the parser reads them as the base ===");
{
  const q1 = placeInBaseSegment('where user = "bob"', "last 7d");
  ok(q1 === 'last 7d | where user = "bob"', `a window becomes the base of a pipe-first query  [${q1}]`);
  const p1 = parseExQLQuery(q1);
  ok(Math.abs((p1.timeRange!.end!.getTime() - p1.timeRange!.start!.getTime()) - 7 * DAY) < 50 && !p1.timeRange?.implicit,
    "…and the parser runs it over 7 days, not the implicit 24 hours");
  const q2 = placeInBaseSegment("alerts severity:high", "level:error");
  ok(q2 === "alerts severity:high level:error", `a dropdown token lands AFTER the source keyword  [${q2}]`);
  const p2 = parseExQLQuery(q2);
  ok(p2.source === "alerts", `…so the source is still alerts  [${p2.source}]`);
  ok(p2.filters.some((f) => f.field === "level" && f.value === "error") && p2.filters.some((f) => f.field === "severity" && f.value === "high"),
    "…with both the typed filter and the dropdown filter applied");
  ok(parseExQLQuery("level:error alerts severity:high").source === "logs",
    "(the old text prefix really did reroute it to logs — the defect this guards against)");
  const q3 = placeInBaseSegment("logs | count by level", "last 7d category:auth");
  ok(q3 === "logs last 7d category:auth | count by level", `tokens go into the base segment, before the first pipe  [${q3}]`);
  const q4 = placeInBaseSegment('message:"a | b" | head 5', "last 1h");
  ok(q4 === 'message:"a | b" last 1h | head 5', `…and a pipe inside a quoted literal is not the first pipe  [${q4}]`);
  ok(placeInBaseSegment("| where x = 1", "last 1h") === "last 1h | where x = 1", "a leading `|` is pipe-first too");
  ok(placeInBaseSegment("sshd", "") === "sshd" && placeInBaseSegment("", "last 1h") === "last 1h", "nothing to add, or nothing to add to, is handled");
}

console.log(`\n=== exql-relative-window-resolves-at-run: ${passed} passed, ${failed} failed ===`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
