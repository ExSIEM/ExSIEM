/**
 * Every artifact pivots into Log Search, and the offense IOC list can show them all.
 *
 * WHAT WAS WRONG. The case's Artifacts panel offered Enrich, Block/Isolate/
 * Disable and Copy for each artifact — and no search, although the first
 * question every artifact raises is "what else did this do?" and
 * logSearchHref(value, caseId) already existed for the Observables chips.
 * Those chips read free text only, so an address recorded as an artifact
 * (or the offense's own sourceIp) was pivotable only when the prose
 * happened to repeat it. The offense page's IOC list sliced to ten while
 * the card's badge counted all, and a row click only copied.
 *
 * WHAT THIS PINS. Section 1 exercises logSearchHref directly (the shape the
 * buttons produce, with and without the case). Section 2 pins the panel's
 * per-row Search-logs button carrying the case, both pages feeding artifact
 * values (and the offense's sourceIp) into ObservablePivots, the IOC list's
 * show-all control rendering the full sorted list, and its per-row search
 * that does not trigger the row's copy.
 *
 * Run: npx tsx tests/artifacts-pivot-to-log-search.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripCommentsUnlessProse } from "./_strip-comments";
import { logSearchHref } from "../client/src/lib/observables";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== 1. the pivot the buttons produce ===");
{
  ok(logSearchHref("10.0.0.9", "case-1") === "/log-search?q=10.0.0.9&case=case-1", "an artifact from a case searches with the case attached");
  ok(logSearchHref("evil.example") === "/log-search?q=evil.example", "an offense IOC searches without one");
  ok(logSearchHref("a b&c", "x/y") === "/log-search?q=a%20b%26c&case=x%2Fy", "…both encoded");
}

console.log("\n=== 2. the case's Artifacts panel ===");
{
  const panel = read("client/src/components/CaseInvestigationPanel.tsx");
  ok(/import \{ logSearchHref \} from "@\/lib\/observables";/.test(panel), "the panel uses the shared pivot helper");
  ok(/data-testid="artifact-search"\s*onClick=\{\(\) => setLocation\(logSearchHref\(a\.value, caseId\)\)\}/.test(panel),
    "every artifact row has a Search-logs button that carries the case");
  const searchAt = panel.indexOf('data-testid="artifact-search"');
  const enrichAt = panel.indexOf('data-testid="artifact-enrich"');
  ok(searchAt > 0 && enrichAt > searchAt, "…placed first in the row's actions, before Enrich");
}

console.log("\n=== 3. both Observables panels read the artifacts ===");
{
  const detail = read("client/src/pages/case-detail.tsx");
  ok(/queryKey: \[`\/api\/offense-artifacts\?offenseId=\$\{caseData\?\.offenseId\}`\],\s*enabled: !!caseData\?\.offenseId,/.test(detail),
    "the case page reads the offense's artifacts under the panel's own cached key");
  ok(/\.\.\.\(caseData\.evidence \?\? \[\]\)\.flatMap\(\(e\) => \[e\.title, e\.description, e\.content\]\),\s*\.\.\.linkedArtifacts\.map\(\(a\) => a\.value\),/.test(detail),
    "…and feeds their values into ObservablePivots beside the case's own words");
  const od = read("client/src/pages/offense-detail.tsx");
  ok(/sources=\{\[offense\.title, offense\.description, offense\.impactAssessment, offense\.sourceIp, \.\.\.artifacts\.map\(\(a\) => a\.value\)\]\}/.test(od),
    "the offense page feeds its sourceIp and every artifact value into ObservablePivots");
}

console.log("\n=== 4. the offense IOC list ===");
{
  const od = read("client/src/pages/offense-detail.tsx");
  ok(/const IOC_PREVIEW = 10;/.test(od) && /const shown = showAll \? sorted : sorted\.slice\(0, IOC_PREVIEW\);/.test(od),
    "the list previews ten and can show all");
  ok(/\{shown\.map\(\(art\) => \{/.test(od), "…rendering the shown set");
  ok(!/\.sort\(\(a, b\) => b\.confidence - a\.confidence\)\.slice\(0, 10\)/.test(od), "…the silent slice in the sort is gone");
  ok(/\{sorted\.length > IOC_PREVIEW && \(/.test(od) && /data-testid="ioc-show-all"/.test(od) && /`Show all \$\{sorted\.length\}`/.test(od),
    "a Show-all control appears only when there is more, and says how many");
  ok(/onClick=\{\(e\) => \{ e\.stopPropagation\(\); setLocation\(logSearchHref\(art\.value, null, span\)\); \}\}/.test(od) && /data-testid="ioc-search"/.test(od),
    "each row has a search button that does not trigger the row's copy");
  ok(/aria-label=\{`Search the logs for \$\{art\.value\}`\}/.test(od), "…labelled for a screen reader");
}

console.log("\n=== 5. README ===");
ok(/\*\*Every artifact pivots into Log Search\*\*/.test(read("README.md")), "README's Cases row says every artifact pivots");

console.log(`\n=== artifacts-pivot-to-log-search: ${passed} passed, ${failed} failed ===`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
