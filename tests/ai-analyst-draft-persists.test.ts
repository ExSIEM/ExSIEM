/**
 * The AI Analyst page wiped an in-progress question — or a completed result —
 * the moment something else took the analyst away from it.
 *
 * WHAT THIS REPRODUCES. client/src/pages/ai-analyst.tsx held its question
 * (analysisQuery), its settings (analysisType, selectedOffense) and its last
 * completed investigation (currentResult) in plain useState, with no
 * persistence anywhere. That state lives only as long as the component is
 * mounted: clicking an offense link, using the sidebar, or the global search
 * palette all navigate AWAY from /ai-analyst rather than staying on it, which
 * unmounts the page. Typing a question, then following a lead the question
 * itself surfaced, silently discarded everything typed — and reading a
 * finished report, clicking through to check one of its findings, and coming
 * back showed a blank page instead of the report just read.
 *
 * WHAT IT IS NOW. All four are mirrored to sessionStorage (a per-tab
 * convenience — the URL pattern the queue pages use for "the last run" does
 * not fit a full investigation object, and this is a draft, not a link
 * anyone would share) and restored via lazy useState initializers, so a
 * remount reads the page exactly as it was left. Running a fresh analysis or
 * clicking "Clear Result" still clears what they always cleared — the sync
 * effect just means that clearing is now ALSO remembered, rather than only
 * the previous, lost value being remembered.
 *
 * HOW IT IS CHECKED. Source pins only — this is a pure client-state fix, no
 * server route changed. Every piece is pinned individually so a partial
 * revert (initializers restored but the write-back effect dropped, or vice
 * versa) is caught rather than only a wholesale one.
 *
 * Run: npx tsx tests/ai-analyst-draft-persists.test.ts   (no database)
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripComments } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== the draft is restored on mount and written back on every change ===");
{
  const src = stripComments(read("client/src/pages/ai-analyst.tsx"));

  ok(/import \{ useEffect, useState \} from "react";/.test(src), "useEffect is imported alongside useState");

  ok(/function loadAiAnalystDraft\(\): AIAnalystDraft \| null \{/.test(src), "a loader function exists");
  ok(/sessionStorage\.getItem\(AI_ANALYST_DRAFT_KEY\)/.test(src),
    "…reading from sessionStorage — a per-tab convenience, not the URL (a full report does not belong in a query string)");
  ok(/const AI_ANALYST_DRAFT_KEY = "exsiem:ai-analyst:draft";/.test(src), "…under a namespaced key, not a bare 'draft' that could collide with another page");

  ok(/const \[analysisQuery, setAnalysisQuery\] = useState\(\(\) => loadAiAnalystDraft\(\)\?\.query \?\? ""\);/.test(src),
    "the question restores from the draft, defaulting to empty — not always starting blank");
  ok(/const \[analysisType, setAnalysisType\] = useState<'offense' \| 'log' \| 'general'>\(\(\) => loadAiAnalystDraft\(\)\?\.type \?\? 'general'\);/.test(src),
    "…the analysis type restores too");
  ok(/const \[selectedOffense, setSelectedOffense\] = useState<string>\(\(\) => loadAiAnalystDraft\(\)\?\.offenseId \?\? ""\);/.test(src),
    "…and the offense picked for it");
  ok(/const \[currentResult, setCurrentResult\] = useState<AnalysisResult \| null>\(\(\) => loadAiAnalystDraft\(\)\?\.result \?\? null\);/.test(src),
    "…and a completed investigation is not discarded by leaving the page");

  ok(/useEffect\(\(\) => \{\s*try \{\s*sessionStorage\.setItem\(AI_ANALYST_DRAFT_KEY, JSON\.stringify\(\{\s*query: analysisQuery, type: analysisType, offenseId: selectedOffense, result: currentResult,\s*\}\)\);/.test(src),
    "a sync effect writes all four fields back on every change");
  ok(/\}, \[analysisQuery, analysisType, selectedOffense, currentResult\]\);/.test(src),
    "…keyed on exactly those four values, so any one of them changing is remembered — not just the query");
  ok(/sessionStorage\.setItem\(AI_ANALYST_DRAFT_KEY, JSON\.stringify\([^]*?\}\)\);\s*\} catch \{\s*\}/.test(src),
    "…and a storage failure (private browsing, quota) degrades to no persistence rather than crashing the page — the catch swallows, it does not rethrow");
}

console.log(`\n${"═".repeat(60)}\n  ai-analyst-draft-persists: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
