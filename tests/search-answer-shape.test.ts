/**
 * What a log search hands back has to be worth reading.
 *
 * WHAT THIS REPRODUCES. The AI search answer opened with a row count and a
 * level tally:
 *
 *     Found 12 log entries. 12 error-level events detected. Sources: sshd.
 *
 * Twelve failed logins, one service account, one source address, inside eleven
 * minutes — and the sentence said none of who, where or when. All three were in
 * the rows, so an analyst got them by scrolling two hundred cards and tallying
 * in their head: the work the machine was already holding the data to do.
 *
 * The row renderer had the matching problem. `rawPayload.raw` is the verbatim
 * device line — the ONLY thing on the row an analyst can treat as evidence,
 * since every other field is a parser derivation of it — and it was hidden
 * behind a Parsed/Raw toggle that defaults to Parsed. So the default view of
 * every search showed a derivation and made the evidence cost a click, on every
 * row, every time.
 *
 * WHAT IS EASY TO GET WRONG HERE IS HONESTY, not arithmetic. Facets are counted
 * from a capped page (200 rows), not the whole result set. A "top talker" drawn
 * from the first 200 of 40,000 matches is a SAMPLE, and a panel that presents
 * one as the whole picture is worse than no panel — so `partial`, `basedOn` and
 * the header text that carries them are pinned here as hard as the counts.
 *
 * DB-free. Run: npx tsx tests/search-answer-shape.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { stripComments } from "./_strip-comments";
import { readRouteSource } from "./_route-source";
import { computeSearchFacets, buildSearchSummary, FACET_VALUE_LIMIT } from "../server/searchFacets";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

/** The reproduction case: twelve failed logins, one account, one address. */
const brute = Array.from({ length: 12 }, (_, i) => ({
  id: `l${i}`,
  timestamp: new Date(Date.UTC(2026, 8, 24, 3, 10 + i)).toISOString(),
  level: "error", source: "sshd", category: "authentication",
  user: "svc_backup", sourceIp: "192.0.2.45", destinationIp: "10.0.0.7",
  action: "login_failed", message: `Failed password for svc_backup from 192.0.2.45 port ${4000 + i}`,
}));
const resultOf = (rows: any[], totalCount = rows.length) =>
  ({ success: true, totalCount, rows, analysis: null, projectionApplied: false }) as any;

console.log("\n=== 1. the answer says WHO, WHERE and WHEN, not just how many ===");
{
  const f = computeSearchFacets(brute, 12);
  const summary = buildSearchSummary("failed logins", resultOf(brute), f);
  ok(/Found 12 log entries/.test(summary), "it still says how many");
  ok(/svc_backup/.test(summary), `…and names the account  [${summary.slice(0, 120)}…]`);
  ok(/192\.0\.2\.45/.test(summary), "…and the source address");
  ok(/11 minute/.test(summary), "…and the window the events span");
  ok(summary.includes("2026-09-24T03:10:00.000Z") && summary.includes("2026-09-24T03:21:00.000Z"),
    "…with both ends of it, so the window can be reproduced");

  // The three facets an analyst reads first, each with its count.
  const by = (k: string) => f.facets.find((x) => x.key === k);
  ok(by("user")?.values[0]?.value === "svc_backup" && by("user")?.values[0]?.count === 12,
    "the user facet carries the value AND how many rows it accounted for");
  ok(by("sourceIp")?.values[0]?.value === "192.0.2.45", "the source-IP facet");
  ok(by("action")?.values[0]?.value === "login_failed", "the action facet");
  ok(f.timeSpan?.from === "2026-09-24T03:10:00.000Z" && f.timeSpan?.to === "2026-09-24T03:21:00.000Z",
    "the span is the real first and last event, not the query's window");
}

console.log("\n=== 2. a sample is never presented as the whole result ===");
{
  // 200 rows read out of 40,000 matches — the shape this panel must not lie about.
  const page = Array.from({ length: 200 }, (_, i) => ({ ...brute[0], id: `p${i}`, sourceIp: `10.0.0.${i % 50}` }));
  const f = computeSearchFacets(page, 40000);
  ok(f.partial === true, "a result larger than the page read is marked partial");
  ok(f.basedOn === 200, `…and says how many rows it actually read  [${f.basedOn}]`);
  ok(f.totalCount === 40000, "…alongside the total the query reported");

  const summary = buildSearchSummary("everything", resultOf(page, 40000), f);
  ok(/not all 40000/.test(summary),
    `the sentence says the counts are from the page, not the total  [${summary.slice(-90)}]`);

  const whole = computeSearchFacets(brute, 12);
  ok(whole.partial === false, "…and a result that fits the page is NOT marked partial");
  ok(!/not all/.test(buildSearchSummary("x", resultOf(brute), whole)),
    "…nor does its sentence carry the caveat");
}

console.log("\n=== 3. an absent field is unknown, never a value ===");
{
  // A `table`/`fields` projection legitimately strips columns. Counting those
  // rows as a blank user is the same defect the level badge already guards.
  const projected = brute.map((r) => ({ timestamp: r.timestamp, message: r.message }));
  const f = computeSearchFacets(projected, 12);
  ok(!f.facets.some((x) => x.key === "user"),
    "a facet whose field was projected away is OMITTED, not rendered empty");
  ok(f.facets.length === 0, "…and with every field stripped, there are no facets at all");
  ok(f.timeSpan !== null, "…while the timestamps that survived still give a span");

  const blanks = [{ ...brute[0], user: "   ", sourceIp: "" }];
  const bf = computeSearchFacets(blanks, 1);
  ok(!bf.facets.some((x) => x.key === "user" || x.key === "sourceIp"),
    "whitespace and empty string are absence, not values");
}

console.log("\n=== 4. counting is bounded, ordered and reproducible ===");
{
  const many = Array.from({ length: 300 }, (_, i) => ({ ...brute[0], id: `m${i}`, user: `u${i}` }));
  const f = computeSearchFacets(many, 300);
  const users = f.facets.find((x) => x.key === "user")!;
  ok(users.values.length === FACET_VALUE_LIMIT,
    `a facet lists at most ${FACET_VALUE_LIMIT} values  [${users.values.length}]`);
  ok(users.distinct === 300,
    `…while still reporting how many distinct values there were  [${users.distinct}]`);

  // Descending by count, then by value — so two runs of the same data agree.
  const skew = [
    ...Array.from({ length: 3 }, (_, i) => ({ ...brute[0], id: `a${i}`, user: "bbb" })),
    ...Array.from({ length: 5 }, (_, i) => ({ ...brute[0], id: `b${i}`, user: "aaa" })),
    { ...brute[0], id: "c", user: "zzz" },
    { ...brute[0], id: "d", user: "mmm" },
  ];
  const sv = computeSearchFacets(skew, skew.length).facets.find((x) => x.key === "user")!.values;
  ok(sv[0].value === "aaa" && sv[0].count === 5, "the busiest value leads");
  ok(sv[1].value === "bbb" && sv[1].count === 3, "…then the next");
  ok(sv[2].value === "mmm" && sv[3].value === "zzz",
    "…and a tie breaks on the value, so the order is reproducible between calls");

  ok(computeSearchFacets(null as any, 0).facets.length === 0
     && computeSearchFacets([], 0).basedOn === 0,
    "no rows is no facets, not a crash");
  ok(computeSearchFacets([{ timestamp: "not a date", user: "x" }], 1).timeSpan === null,
    "an unparseable timestamp produces no span rather than an Invalid Date");
}

console.log("\n=== 5. the route hands the facets back, once ===");
{
  // The corpus, not routes.ts alone: the ai-search handler is being moved into
  // server/routes/*.ts a domain at a time, and a pin that names one file goes
  // red on the move rather than on the behaviour. That is the same defect this
  // very commit is repairing in v75-search-integrity.
  const routes = stripComments(readRouteSource());
  ok(/facets,/.test(routes), "the AI search answer carries `facets`");
  ok((routes.match(/computeSearchFacets\(/g) ?? []).length === 1,
    "…computed ONCE, so the sentence and the panel cannot disagree about who was in the results");
  ok(/buildSearchSummary\(query, result, facets\)/.test(routes),
    "…and the summary is given the same object the panel renders");
  ok(!/function buildSearchSummary\(/.test(routes),
    "the summary builder no longer lives in routes.ts, 46 lines from the data it summarises");
}

console.log("\n=== 6. the evidence is on the row, not behind a toggle ===");
{
  const page = stripComments(read("client/src/pages/log-search.tsx"));
  ok(/data-testid=\{`text-message-\$\{log\.id\}`\}/.test(page),
    "the parsed summary is the headline");
  ok(/data-testid=\{`text-raw-\$\{log\.id\}`\}/.test(page), "…and the raw device line is rendered too");
  // The defect: the raw line only existed inside the `showRaw ?` branch, so the
  // default view had no evidence on it at all.
  ok(!/\{showRaw \? \(/.test(page),
    "the raw line is NOT gated behind the Parsed/Raw toggle any more");
  ok(/<details open=\{showRaw\}/.test(page),
    "…the toggle now only decides whether it starts expanded");
  ok(/data-testid=\{`text-no-raw-\$\{log\.id\}`\}/.test(page)
     && /not evidence/.test(page),
    "a row with no retained payload SAYS the summary is not evidence, rather than passing a derivation off as one");

  ok(/<SearchFacetsPanel/.test(page), "the page renders the facet panel");
  // refineSearch re-runs with the window, filters and tenant scope of the
  // current search ("a narrowed search keeps its window"), not a bare query.
  // The narrowed query runs deterministically (it is exact ExQL built on the
  // query that ran — tests/log-search-narrows-what-ran.test.ts); the receipt
  // is still the builder's body.
  ok(/const ranFields = resultFieldsRef\.current;\s*const fields: SearchRunFields = ranFields \? \{ \.\.\.ranFields, query: next, broadenToRawEvidence: undefined, executionMode: "deterministic" \} : \{ \.\.\.searchFieldsRef\.current\(next\), executionMode: "deterministic" \};\s*searchMutation\.mutate\(fields\);/.test(page),
    "…and a facet click re-runs the search rather than only rewriting the box");

  const panel = stripComments(read("client/src/components/SearchFacets.tsx"));
  ok(/data\.partial/.test(panel) && /a sample, not the whole result/.test(panel),
    "the panel's own header says when its counts are a sample");
  ok(/data\.facets\.length === 0\) return null/.test(panel),
    "…and it renders nothing at all rather than an empty card");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} search-answer-shape: ${passed} passed, ${failed} failed`);
if (failures.length) for (const f of failures) console.log(`   - ${f}`);
process.exit(failed > 0 ? 1 : 0);
