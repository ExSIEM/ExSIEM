/** ExSIEM — release regression test. */
/**
 * The analyst-facing half of Assessment 110's query findings: what a search
 * SAYS about its answer, and what the page does with it.
 *
 *   Q20   a sweep leg that threw left the receipt reading "every tenant's
 *         answer is complete" beside reliability "partial".
 *   Q21   an empty PARTIAL answer was summarised "No results found" at risk low.
 *   Q22   a model's own time token beat the analyst's explicit custom dates.
 *   Q23   POST /api/siem/ai-log-search accepted dateRange and storageBackend,
 *         applied neither, echoed the backend, and capped the count silently.
 *   Q-R02 the NL intent accepted any IP-shaped string as an exact address.
 *   Q12   a pivot on `dns.answers.0.data` read property "0" of every answer on
 *         the historical tiers (memory), where PostgreSQL indexes the array.
 *   Q13   a disagreeing ECS twin (`source.ip` ≠ the sourceIp column) pivoted on
 *         the alias, i.e. the column, so the click excluded its own event.
 *   Q-R03 the field table counted only its 80-field cap, not the depth cap or
 *         the object-array cap.
 *   Q-R04 a pivot combined the executed query with controls changed since.
 *   EXSIEM-110-R05  a desktop session resized to 390 px kept its expanded
 *         224-px sidebar beside the page (query input 100 px wide).
 *   EXSIEM-110-R06  the summary said HIGH while the "High Risk" counter read 0:
 *         two rules (level/severity/score ≥ 7 vs score > 70).
 *
 * Pure checks plus source pins for the wiring; no database. NOT exercised: a
 * browser at 390 px (the layout decision is pinned as a pure function and its
 * use in AppShell from source).
 *
 * Run: npx tsx tests/search-receipts-and-analyst-surfaces.test.ts
 */
import fs from "node:fs";
import path from "node:path";

process.env.DATABASE_URL ??= "postgresql://test:test@localhost:5432/test";
process.env.SESSION_SECRET ??= "q".repeat(20) + Date.now();

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const read = (p: string) => fs.readFileSync(path.join(process.cwd(), p), "utf8");

console.log("\n── Q20: an errored sweep leg is a partial sweep ──");
{
  const { sweepCompleteness } = await import("../shared/searchCompleteness");
  const ok1 = { tiers: ["hot_warm"], partial: false, totalIsLowerBound: false, degraded: [], reason: "hot only" };
  const c = sweepCompleteness([
    { tenantName: "A", completeness: ok1, status: "searched" },
    { tenantName: "B", completeness: null, status: "error", error: "statement timeout" },
  ])!;
  ok(c && c.partial === true && c.notAnswered?.[0]?.tenantName === "B" && /1 of 2 tenant\(s\) failed and answered nothing: \[B\] statement timeout/.test(c.reason),
    `searched + error → partial, the failed tenant named with its error  [${JSON.stringify(c)}]`);
  const all = sweepCompleteness([{ tenantName: "A", completeness: ok1, status: "searched" }])!;
  ok(all.partial === false && all.notAnswered === undefined, "control: every leg answered → not partial");
  ok(sweepCompleteness([{ tenantName: "B", completeness: null, status: "error", error: "x" }])?.partial === true, "…even when the only leg failed (it used to be no receipt)");
}

console.log("\n── Q21: an empty partial answer draws no conclusion ──");
{
  const { buildSearchSummary } = await import("../server/searchFacets");
  const s = buildSearchSummary("x", { success: true, totalCount: 0, rows: [], plan: { tiers: ["hot_warm"], incomplete: true, reason: "the cold archive failed" } });
  ok(/No matches in the part of the window that was searched/.test(s) && /not verified/.test(s) && !/^No results found/.test(s), `partial empty → "searched subset", not "No results found"  [${s}]`);
  ok(/^No results found/.test(buildSearchSummary("x", { success: true, totalCount: 0, rows: [], plan: { tiers: ["hot_warm"], reason: "hot" } })), "control: a complete empty answer still says no results");
  const routes = read("server/routes.ts");
  ok(/if \(result\.totalCount === 0 && !fallbackServed && searchCompleteness\(result\.plan\)\?\.partial\) \{[\s\S]{0,300}?riskLevel: "unverified"/.test(routes), "the route gives a partial empty answer risk \"unverified\", not low");
}

console.log("\n── Q22: explicit dates beat every model time bound ──");
{
  const { withoutTimeTokens } = await import("../server/exqlTimeWindow");
  for (const [q, want] of [
    ["logs last 24h | head 50", "logs | head 50"],
    ["logs failed after 2026-01-01 before 2026-01-31 | count by user", "logs failed | count by user"],
    [`auth since:2025-12-01 message:"last 24h" | bin span=1h`, `auth message:"last 24h" | bin span=1h`],
    ["logs today | timechart span=1h count", "logs | timechart span=1h count"],
  ] as const) ok(withoutTimeTokens(q) === want, `${JSON.stringify(q)} → ${JSON.stringify(withoutTimeTokens(q))}`);
  const routes = read("server/routes.ts");
  ok(/if \(aiGenerated && _hasExplicitDates\) \{\s*exqlQuery = withoutTimeTokens\(exqlQuery\);/.test(routes) && !/aiGenerated && _hasExplicitDates && !queryHasExplicitTimeToken/.test(routes),
    "the route strips the model's bounds whenever the analyst sent dates (no longer only when the model wrote none)");
}

console.log("\n── Q23: the alternative AI log search applies what it accepts ──");
{
  const ps = read("server/routes/productionSiem.ts");
  ok(/const \{ query, storageBackend, maxResults, dateRange \} = validation\.data;/.test(ps), "dateRange is read");
  ok(/if \(storageBackend && storageBackend !== "local"\) return res\.status\(400\)/.test(ps), "a backend it does not search is refused, not echoed");
  ok(/securityLogs\.timestamp\} >= \$\{win\.start\.toISOString\(\)\}/.test(ps) && /executeNlIntentSearch\(tenantId, it, maxResults \|\| 100, win\)/.test(ps), "the dates bound the literal/structured path and the model path");
  ok(/backend: "local", tiersSearched: \["hot_warm"\], totalIsLowerBound: !aiOutcome && totalCount >= LOG_COUNT_CAP,/.test(ps), "the response says hot store only and marks a capped count as a floor");
  const ex = read("server/nlSearchExecutor.ts");
  ok(/if \(it\.lastHours && !window\?\.start && !window\?\.end\)/.test(ex), "the analyst's window replaces the model's lastHours");
}

console.log("\n── Q-R02: an exact IP is an IP ──");
{
  const { nlSearchIntentSchema } = await import("../server/lib/nlSearchIntent");
  for (const bad of ["abc", "1.2.3.4.5", "::::", "999.1.1.1", "dead"]) ok(!nlSearchIntentSchema.safeParse({ sourceIp: bad }).success, `rejects sourceIp ${JSON.stringify(bad)}`);
  for (const good of ["198.51.100.44", "2001:db8::1"]) ok(nlSearchIntentSchema.safeParse({ destinationIp: good }).success, `accepts ${good}`);
}

console.log("\n── Q12: a numeric path segment indexes the array ──");
{
  const { readPayloadPath } = await import("../server/exqlPayloadFields");
  const doc = { dns: { answers: [{ data: "1.1.1.1" }, { data: "2.2.2.2" }] }, user: [{ name: "a" }, { name: "b" }] };
  ok(readPayloadPath(doc, "dns.answers.1.data") === "2.2.2.2", `dns.answers.1.data → the second answer  [${JSON.stringify(readPayloadPath(doc, "dns.answers.1.data"))}]`);
  ok(JSON.stringify(readPayloadPath(doc, "user.name")) === '["a","b"]', "member-wise read of an object array is unchanged");
  const { documentFilterMatches } = await import("../server/exqlEngine");
  ok(documentFilterMatches(doc, { field: "np.dns.answers.0.data", operator: "=", value: "1.1.1.1" } as any)
     && !documentFilterMatches(doc, { field: "np.dns.answers.0.data", operator: "=", value: "2.2.2.2" } as any),
    "the historical-tier predicate on the pivot matches its own event, and only by that index");
}

console.log("\n── Q13 / Q-R03: the field table ──");
{
  const { collectLogFields, pivotFragment } = await import("../client/src/lib/logFields");
  const set = collectLogFields({ sourceIp: "198.51.100.1", normalizedPayload: { source: { ip: "198.51.100.2" } } } as any);
  const twin = set.fields.find((f: any) => f.key === "source.ip");
  ok(twin?.exql === "np.source.ip" && pivotFragment(twin as any)?.startsWith("np.source.ip"), `a disagreeing source.ip pivots on the document path  [${twin?.exql}]`);
  const agree = collectLogFields({ sourceIp: "198.51.100.1", normalizedPayload: { source: { ip: "198.51.100.1", port: 5 } } } as any);
  ok(!agree.fields.some((f: any) => f.key === "source.ip"), "control: an agreeing twin is still folded into its column");
  const deep = { a: { b: { c: { d: { e: { f: { g: { h: "too deep" } } } } } } }, list: Array.from({ length: 8 }, (_, i) => ({ v: i })) };
  const d = collectLogFields({ normalizedPayload: deep } as any);
  ok(d.omittedDeep === 1 && d.omittedArrayItems === 3, `the depth cap and the object-array cap are counted  [deep ${d.omittedDeep}, items ${d.omittedArrayItems}]`);
  const table = read("client/src/components/LogFieldTable.tsx");
  ok(/omittedDeep > 0 &&/.test(table) && /omittedArrayItems > 0 &&/.test(table), "…and the panel says so");
}

console.log("\n── Q-R04 / R05 / R06: the page ──");
{
  const page = read("client/src/pages/log-search.tsx");
  ok(/const ranFields = resultFieldsRef\.current;\s*const fields: SearchRunFields = ranFields \? \{ \.\.\.ranFields, query: next, broadenToRawEvidence: undefined, executionMode: "deterministic" \}/.test(page),
    "Q-R04: a pivot narrows the EXECUTED run (its window, filters and scope), not controls changed since");
  const { sidebarPresentation } = await import("../client/src/lib/phoneShell");
  ok(sidebarPresentation(true, false) === "overlay" && sidebarPresentation(true, true) === "hidden"
     && sidebarPresentation(false, false) === "full" && sidebarPresentation(false, true) === "rail",
    "R05: at phone width the sidebar never takes layout width (hidden or overlay); desktop unchanged");
  const shell = read("client/src/components/AppShell.tsx");
  ok(/mq\.addEventListener\?\.\("change", onChange\)/.test(shell) && /const phoneLayout = usesPhoneLayout\(\{ phone: isPhoneBrowser\(\), narrow: mq\.matches \}\);/.test(shell) && /setCollapsed\(phoneLayout \? true :/.test(shell),
    "R05: the shell follows a resize into phone width (collapses) instead of keeping the first render's state");
  ok(/\{\(presentation === "full" \|\| presentation === "rail"\) && <Sidebar/.test(shell) && /presentation === "overlay" &&/.test(shell),
    "R05: the in-flow sidebar renders only on desktop; at phone width it is an overlay");
  const routes = read("server/routes.ts");
  ok(/highSeverityEvents: errors\.length, elevatedEvents: warnings\.length \};/.test(routes), "R06: the risk verdict returns the counts it was decided from");
  ok(/highRisk: searchResults\?\.threatAnalysis\?\.highSeverityEvents \?\?/.test(page) && !/highRisk: logs\.filter\(log => log\.threatScore && log\.threatScore > 70\)/.test(page) && /High-Severity Events/.test(page),
    "R06: the counter shows that same count under a name that says what it counts");
}

console.log(`\n=== search receipts and analyst surfaces: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { for (const f of failures) console.log("  - " + f); process.exit(1); }
process.exit(0);
