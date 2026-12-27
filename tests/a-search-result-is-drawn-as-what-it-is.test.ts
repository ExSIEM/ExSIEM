/** ExSIEM — release regression test. */
/**
 * Log Search draws a result as what it is, and suggests only what is right.
 *
 * From the analyst search assessment of 2.1406.0 (2026-12-27):
 *
 *   ExSIEM-ANALYST-003  `stats count by category` returned four groups, drawn as
 *       "4 Total Logs", four blank log cards with Create Offense, and a category
 *       facet of one each.
 *   ExSIEM-ANALYST-002  typing the valid `| sort category asc` offered
 *       `category:asc`, labelled as a fix.
 *
 *   npx tsx tests/a-search-result-is-drawn-as-what-it-is.test.ts
 */
import { readFileSync } from "node:fs";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };
const src = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), "utf8");

const { resultShape, queryAggregates, cellText } = await import("../client/src/lib/resultShape");
const { getSearchSuggestions, insidePipeCommand } = await import("../client/src/lib/searchSuggestions");

console.log("\n1. ExSIEM-ANALYST-003 — groups are groups");
{
  const groups = [{ category: "authentication", count: 30 }, { category: "application", count: 15 }, { category: "network", count: 15 }, { category: "ingested", count: 12 }];
  const q = `logs last 24h | where message contains "X" | stats count by category | sort category asc`;
  const s: any = resultShape(groups, q);
  ok(s.kind === "groups" && s.columns.join() === "category,count", `the reported result is groups with its own columns  [${s.kind}: ${s.columns?.join()}]`);
  ok(s.underlyingEvents === 72, `…over 72 underlying events  [${s.underlyingEvents}]`);
  ok(resultShape([{ id: "a", timestamp: "t", message: "m" }], "logs last 24h").kind === "events", "rows with an id are events");
  ok(resultShape([{ id: "a", timestamp: "t" }], "logs | table id,timestamp").kind === "events", "a projection that keeps the id is still events");
  const proj: any = resultShape([{ user: "a", sourceIp: "1.1.1.1" }], "logs | table user,sourceIp");
  ok(proj.kind === "rows" && proj.underlyingEvents === null, "a projection with no id is rows — and claims no event count");
  ok(resultShape([], q).kind === "events" && resultShape(null).kind === "events", "an empty result keeps the ordinary empty state");
  const total: any = resultShape([{ count: 72 }], "logs last 24h | count");
  ok(total.kind === "groups" && total.underlyingEvents === 72, "`| count` is one row over 72 events");
  ok((resultShape([{ user: "a", avg_bytes: 3 }], "logs | stats avg(bytes) by user") as any).underlyingEvents === null, "with no count column the event total is not invented");
  ok((resultShape([{ category: "a", count: 3 }, { category: "b", count: null }], q) as any).underlyingEvents === null, "…nor summed past a missing count");
  ok((resultShape([{ a: 1, _internal: 2 }], "logs | stats count by a") as any).columns.join() === "a", "internal underscore fields are not columns");
  for (const a of ["logs | stats count by x", "logs | count by user", "logs | top 5 user", "logs | rare 3 action", "logs | timechart count", "count by user"]) ok(queryAggregates(a), `aggregates: ${a}`);
  for (const a of ["logs last 24h", `logs | where message contains "| stats count"`, "logs | sort count desc | head 5", "logs | table id,user", ""]) ok(!queryAggregates(a), `does not: ${a || "(empty)"}`);
  ok(cellText({ a: 1 }) === '{"a":1}' && cellText(null) === "" && cellText(0) === "0", "a cell: an object as JSON, nothing as empty, zero as 0");

  const page = src("client/src/pages/log-search.tsx");
  ok(/const shape = useMemo\(\(\) => resultShape\(searchResults\?\.logs, searchResults\?\.query\), \[searchResults\]\);/.test(page), "Log Search works out the shape of each result");
  ok(/shape\.kind !== "events" \? \(\s*<ResultTable columns=\{shape\.columns\} rows=\{searchResults\.logs \?\? \[\]\} \/>/.test(page), "groups and projected rows go to the table, not to log cards");
  ok(/shape\.kind === "groups"[\s\S]{0,260}\? `Groups \(\$\{\(searchResults\.logs \?\? \[\]\)\.length\}\)/.test(page) && /"Groups"\) : shape\.kind === "rows" \? "Rows" : searchResults\.hotStoreFallback/.test(page), "the heading and the tile say Groups, with the underlying events when known");
  ok(/\{shape\.kind === "events" && <SearchFacetsPanel/.test(page), "event facets are not drawn over groups");
  ok(/const exportColumns = shape\.kind === "events" \? COLUMNS : shape\.columns\.map/.test(page), "the export carries the groups' own columns, count included");
  const table = src("client/src/components/ResultTable.tsx");
  ok(!/Create Offense|onCreateOffense|onSelectLog/.test(table), "the table offers no event action — there is no event in a group");
}

console.log("\n2. ExSIEM-ANALYST-002 — a valid pipe command is not \"fixed\"");
{
  const fixes = (q: string) => getSearchSuggestions(q, q.length).filter((s: any) => s.kind === "colon-fix").map((s: any) => s.label).join();
  for (const q of ["logs last 24h | stats count by category | sort category asc", "logs | sort timestamp desc", "logs | stats count by category", "logs | table id user", "logs | dedup user host"])
    ok(fixes(q) === "", `no field:value "fix" inside a pipe: ${q}  [${fixes(q)}]`);
  ok(fixes("sourceip 8.8.8.8") === "sourceip:8.8.8.8", "the fix it exists for still fires: sourceip 8.8.8.8");
  ok(fixes("logs last 24h user bob") === "user:bob", "…and in the search terms before any pipe");
  ok(fixes(`message "a | b" user bob`) === "user:bob", "a pipe inside a quoted value is not a pipe");
  ok(insidePipeCommand("a | b", 4) && !insidePipeCommand("a | b", 1) && !insidePipeCommand(`"a|b" c`, 6), "insidePipeCommand: after an unquoted pipe only");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} a-search-result-is-drawn-as-what-it-is: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
