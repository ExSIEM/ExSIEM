/**
 * Breach Calculator: "Export as PDF" downloaded a CSV, and "Create Compliance
 * Case" created nothing.
 *
 * WHAT THIS REPRODUCES. client/src/pages/breach-calculator.tsx's exposure
 * report had two buttons whose labels did not match what clicking them did:
 *
 *   1. handleExportPdf() built a CSV — csvCell-joined rows, a Blob typed
 *      "text/csv;charset=utf-8", a filename ending ".csv" — and its own
 *      success toast correctly said "downloaded as CSV". The button eight
 *      lines below it said "Export as PDF". No PDF library was imported or
 *      used anywhere in the file. Elsewhere in this codebase "Export as PDF"
 *      is a real promise (vulnerabilities.tsx, agent-hub.tsx both fetch an
 *      actual PDF from a server report endpoint), so an analyst attaching
 *      this "PDF" to an email for legal/compliance/a regulator got a CSV
 *      with nothing on screen warning them.
 *   2. handleCreateComplianceCase() showed a toast and navigated to /cases —
 *      no API call, no data passed. The exposure just computed (assessment
 *      name, dollar range, applicable regulations, reputation score) was
 *      dropped on the floor; the analyst landed on a blank case queue and
 *      retyped it from memory.
 *
 * WHAT IT IS NOW. (1) The button and its handler are renamed to say CSV,
 * matching what the toast/filename/MIME type already said — no behavior
 * changed, only the lie removed. (2) The button now builds a real prefill
 * (title + a description carrying the exposure range, applicable
 * regulations and reputation score) and passes it to /cases as a one-shot
 * deep-link trigger (?create=1&title=…&description=…), which cases.tsx
 * reads once, uses to open Create New Case pre-filled, and strips from the
 * URL — the same one-shot-trigger shape log-search.tsx's ?q= and the case
 * observable pivot's ?case= already use, deliberately NOT folded into
 * CASE_QUEUE_SPEC (that spec round-trips into the URL on every subsequent
 * view change, which would leave a stale title/description parked in the
 * address bar forever).
 *
 * HOW IT IS CHECKED. Source pins only — no server route changed by either
 * fix. Section 1 pins breach-calculator.tsx's honest naming and the built
 * prefill URL. Section 2 pins cases.tsx's consumption: the dialog accepts
 * and applies a prefill on open, the one-shot effect reads and strips the
 * trigger, and the prefill is cleared on close so a later plain "New Case"
 * click never inherits a stale one.
 *
 * Run: npx tsx tests/breach-calculator-honest-actions.test.ts   (no database)
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripCommentsUnlessProse } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== 1. breach-calculator.tsx says what its buttons actually do ===");
{
  const src = read("client/src/pages/breach-calculator.tsx");

  ok(/const handleExportCsv = \(\) => \{/.test(src), "the export handler is named for what it builds (a CSV), not what it used to claim");
  ok(!/const handleExportPdf/.test(src), "…the old misleading name is gone");
  ok(/onClick=\{handleExportCsv\}>\s*<FileText className="w-4 h-4" \/>\s*Export as CSV/.test(src),
    "…the button label says CSV — matching the toast and filename, which already did");
  ok(!/Export as PDF/.test(src), "…\"Export as PDF\" appears nowhere in the file");

  ok(/setLocation\(`\/cases\?create=1&title=\$\{encodeURIComponent\(title\)\}&description=\$\{encodeURIComponent\(description\)\}`\)/.test(src),
    "\"Create Compliance Case\" now builds a real prefill deep link instead of a bare setLocation(\"/cases\")");
  ok(/formatCurrency\(exposure\.totalLikelyFineUSD\)/.test(src) && /appliedRegs\.map\(r => r\.regulation\)/.test(src) && /exposure\.reputationScore/.test(src),
    "…carrying the actual computed exposure (dollar figure, applicable regulations, reputation score), not a generic message");
}

console.log("\n=== 2. cases.tsx opens Create New Case pre-filled from the deep link, once ===");
{
  const src = read("client/src/pages/cases.tsx");

  ok(/prefill\?: \{ title\?: string; description\?: string \} \| null;/.test(src),
    "CreateCaseDialog accepts an optional prefill");
  ok(/useEffect\(\(\) => \{\s*if \(open\) setForm\(\{ \.\.\.defaultForm, \.\.\.\(prefill \?\? \{\}\) \}\);\s*\}, \[open, prefill\]\);/.test(src),
    "…and applies it fresh every time the dialog opens, keyed on both open and prefill");

  ok(/if \(params\.get\("create"\) !== "1"\) return;/.test(src), "the one-shot trigger is read from the URL, not folded into the persistent queue-view spec");
  ok(/setCreatePrefill\(\{ title: params\.get\("title"\) \?\? undefined, description: params\.get\("description"\) \?\? undefined \}\);/.test(src),
    "…decodes the title and description it carries");
  ok(/setCreateOpen\(true\);/.test(src), "…and opens the dialog");
  ok(/params\.delete\("create"\); params\.delete\("title"\); params\.delete\("description"\);/.test(src),
    "…then strips exactly those three keys, not the whole query string (a case queue view could legitimately share the URL with other params)");
  ok(/window\.history\.replaceState\(window\.history\.state, "", window\.location\.pathname \+ \(rest \? `\?\$\{rest\}` : ""\)\);/.test(src),
    "…written back with replaceState, the same technique syncQueueUrl already uses elsewhere in this file — no new history entry, no double-consumption on Back");

  ok(/onClose=\{\(\) => \{ setCreateOpen\(false\); setCreatePrefill\(null\); \}\}/.test(src),
    "closing the dialog (cancel or a successful create) clears the prefill — a later plain \"New Case\" click never inherits a stale exposure summary");
  ok(/prefill=\{createPrefill\}/.test(src), "…and the dialog actually receives it");
}

console.log(`\n${"═".repeat(60)}\n  breach-calculator-honest-actions: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
