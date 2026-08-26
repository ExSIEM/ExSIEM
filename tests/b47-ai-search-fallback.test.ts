/**
 * B47-UI-P2-11 — the keyword fallback must find what the analyst asked for.
 *
 * When no AI model is configured the Log Search page tells the operator it has
 * fallen back to keyword search, then passed the ENTIRE human sentence to ExQL as
 * one literal keyword. The audit asked for
 *   "Find the event labeled AUDIT-B47-LIVE-STREAM in the current tenant only."
 * and got zero results; `AUDIT-B47-LIVE-STREAM` alone returned the event in
 * 14 ms, and ExQL Explorer independently returned it for the same token. So the
 * page reported "no such event" about an event it could retrieve — a false
 * negative delivered at the exact moment the operator has been told the safety
 * fallback is in play.
 *
 * The rule this suite pins: extract the searchable literals, join with OR, never
 * AND. A superset is an answer an analyst can narrow. A false "no results" ends
 * the investigation.
 *
 * Needs no database and no session secret: the function under test is pure.
 *
 * Run: npx tsx tests/b47-ai-search-fallback.test.ts
 */
import { keywordFromProse } from "../server/aiLogSearchFallback";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, label: string) {
  if (cond) { passed++; console.log(`  ✅ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ❌ ${label}`); }
}

console.log("=== the audit's own reproduction ===");
{
  const kw = keywordFromProse("Find the event labeled AUDIT-B47-LIVE-STREAM in the current tenant only.");
  ok(kw === "AUDIT-B47-LIVE-STREAM",
    `the label is extracted and the grammar is dropped (got "${kw}")`);
  ok(!/\bFind\b|\bcurrent\b|\btenant\b/i.test(kw),
    "…so the sentence is no longer searched as a literal keyword");
}

console.log("\n=== high-value literals survive intact ===");
{
  const cases: Array<[string, string, string]> = [
    ["IPv4", "show me anything from 203.0.113.9 please", "203.0.113.9"],
    ["CVE", "any exploitation of CVE-2021-44228 we should know about", "CVE-2021-44228"],
    ["sha256", "did we ever see e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
    ["email", "find logs involving jsmith@contoso.com", "jsmith@contoso.com"],
    ["domain", "anything talking to evil.example.com", "evil.example.com"],
    ["path", "show me events for C:\\Windows\\Temp\\payload.dll", "C:\\Windows\\Temp\\payload.dll"],
    ["hostname id", "what happened on host-01 yesterday", "host-01"],
  ];
  for (const [name, sentence, want] of cases) {
    const kw = keywordFromProse(sentence);
    ok(kw.includes(want), `${name}: "${want}" preserved (got "${kw}")`);
  }
}

console.log("\n=== a quoted phrase is honoured exactly ===");
{
  ok(keywordFromProse('search for "failed password for root" in the last day') === "failed password for root",
    "a quoted span is used verbatim, not tokenised");
}

console.log("\n=== terms are OR-ed, never AND-ed ===");
{
  const kw = keywordFromProse("find AUDIT-B47-LIVE-STREAM or host-01 activity");
  ok(kw.includes(" OR "), `multiple literals are OR-ed so the result is a superset (got "${kw}")`);
  ok(!/\bAND\b/.test(kw), "…never AND-ed, which is what would re-create the false negative");
}

console.log("\n=== prose with no literal does not become a match-everything query ===");
{
  ok(keywordFromProse("show me the recent events please") === "",
    "a sentence that is only grammar yields no keyword, leaving the caller's time-bounded base query");
  ok(keywordFromProse("find all logs from today") === "",
    "…and a pure time question likewise");
  // But a real content word is still worth searching for.
  const kw = keywordFromProse("anything about mimikatz");
  ok(kw === "mimikatz", `a lone content word is kept (got "${kw}")`);

  // Pluralised severity words are grammar too. "any errors in the last 4
  // hours" is a fully understood severity+time question — the singular
  // "error" was already a stopword, but the plural survived as a literal
  // keyword, ANDed with the derived level filter in the translated query,
  // and returned zero rows over a tenant holding 5,264 matching error
  // events (found live against the /api/logs/ai-search route, 2026-08-26).
  // The exact false negative this module's header warns about.
  ok(keywordFromProse("any errors in the last 4 hours") === "",
    "pluralised severity prose ('errors') yields no keyword");
  ok(keywordFromProse("show warnings from today") === "",
    "…and 'warnings' likewise");
}

console.log("\n=== the term list is bounded ===");
{
  const many = keywordFromProse("find host-01 host-02 host-03 host-04 host-05 host-06 host-07 host-08");
  ok(many.split(" OR ").length <= 6, `at most six terms reach ExQL (got ${many.split(" OR ").length})`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); for (const f of fails) console.log("  - " + f); process.exit(1); }
