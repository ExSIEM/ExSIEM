/**
 * CC-08 / L-101-01 (Hotfix Bug Assessment, 2026-10-01, severity Low, evidence
 * grade code-path-confirmed) — the deterministic Search screen stayed
 * AI-branded.
 *
 * Search (exact ExQL, never a model) is the default mode — Ask AI only
 * renders once useAiSearchAvailable() confirms a model is actually reachable
 * (task #176), and the mode-tab header already said so correctly
 * (log-search.tsx:1126-1129, :1137-1141). But the page title and the
 * empty-state copy a first-time visitor sees before touching either mode
 * still read "AI Log Search" / "AI-Powered Log Search" / "The AI will
 * understand your intent" — promising a model that may not even be
 * configured for this tenant.
 *
 * THE FIX: the page title is "Log Search" (matching the sidebar's own
 * label — client/src/lib/navigation.ts), and the empty state's heading and
 * copy are neutral, naming ExQL directly rather than assuming AI.
 *
 * Source-pin only: this reads the compiled page source, no DOM render.
 *
 * Run: npx tsx tests/log-search-not-ai-branded-by-default.test.ts
 */
import { readFileSync } from "fs";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, label: string) {
  if (cond) { passed++; console.log(`  ✓ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ✗ FAIL: ${label}`); }
}
const read = (p: string) => readFileSync(new URL("../" + p, import.meta.url), "utf8");

console.log("=== CC-08: the page title no longer promises AI by default ===");
{
  const page = read("client/src/pages/log-search.tsx");
  ok(/<SIEMNavigation[\s\S]{0,80}title="Log Search"/.test(page),
    'the page title is "Log Search" — matching the sidebar label, not AI-branded');
  ok(!/title="AI Log Search"/.test(page),
    'the old AI-branded title ("AI Log Search") is gone');
}

console.log("\n=== CC-08: the empty state (the FIRST thing shown, before any mode is chosen) is neutral ===");
{
  const page = read("client/src/pages/log-search.tsx");
  ok(!/AI-Powered Log Search/.test(page),
    '"AI-Powered Log Search" heading is gone');
  ok(!/The AI will understand your intent/.test(page),
    '"The AI will understand your intent" copy is gone');
  ok(/Search your logs/.test(page),
    'the empty state heading names the feature neutrally ("Search your logs")');
  // The empty state must still be honest about WHICH mode is active — it
  // reuses the same aiAvailable flag the (correctly-worded) mode tabs use,
  // rather than re-introducing a fixed, possibly-wrong claim.
  const emptyStateBlock = page.slice(page.indexOf("Search your logs") - 200, page.indexOf("Search your logs") + 600);
  ok(/aiAvailable/.test(emptyStateBlock),
    "the empty state's copy branches on the real aiAvailable flag, not a hard-coded AI claim");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
process.exit(0);
