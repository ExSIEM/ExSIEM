/**
 * On a case, the controls come before the context.
 *
 * WHAT THIS REPRODUCES. The case page's right column ran: AI briefing,
 * observables, linked offense, linked ticket, case info — and then, sixth,
 * Quick Actions: the status select, the assignee select, Take next, and Tune.
 * Those four are how a case is WORKED. On a laptop every state change started
 * with a scroll past five cards of things to read. Context reads perfectly
 * well below the controls; the controls do not read well below the context.
 *
 * WHAT HOLDS NOW, read from the right column of client/src/pages/case-detail.tsx
 * (the slice between the column's opening comment and the closing of the
 * two-column layout), not from the whole file:
 *
 *   1. Quick Actions is the FIRST card in the right column.
 *   2. It still holds all four controls — moving it did not lose one.
 *   3. Everything that used to sit above it is still present, below it.
 *
 * Source pins, scoped to the column. There is no DOM harness in this repo, so
 * this is the strongest available check — and scoping it to the column is what
 * keeps "Quick Actions" appearing in a comment elsewhere from satisfying it.
 *
 * Run: npx tsx tests/case-quick-actions-first.test.ts   (no database)
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripComments } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const src = readFileSync(join(ROOT, "client/src/pages/case-detail.tsx"), "utf8");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

// The column: from its marker comment to the AddEvidenceDialog that follows
// the two-column layout. Comments are kept for the slice boundaries, then
// stripped for the content checks so a comment cannot stand in for a card.
const colStart = src.indexOf("{/* Right column:");
const colEnd = src.indexOf("<AddEvidenceDialog", colStart);
const column = colStart > 0 && colEnd > colStart ? stripComments(src.slice(colStart, colEnd)) : "";

console.log("\n=== 1. the controls are the first card in the right column ===");
{
  ok(column.length > 0, "the right column was located");
  // `<Card` alone prefix-matches <CardHeader> and <CardTitle> INSIDE the card
  // being checked — the first draft of this assertion failed on the very
  // layout it was written for. A tag boundary is required.
  const cardOpens = [...column.matchAll(/<Card[\s>]/g)].map((m) => m.index ?? -1);
  const quick = column.indexOf("Quick Actions");
  ok(cardOpens.length >= 3, `the column holds several cards  [${cardOpens.length}]`);
  ok(quick > cardOpens[0] && quick < cardOpens[1],
    `Quick Actions is the first card  [cards open at ${cardOpens.slice(0, 3).join(", ")}; its title at ${quick}]`);
  ok(quick < column.indexOf("<AiBriefingCard"), "…above the AI briefing");
  ok(quick < column.indexOf("Case Info"), "…above the case info");
  ok(quick < column.indexOf("Evidence"), "…above evidence");
}

console.log("\n=== 2. all four controls survived the move ===");
{
  const quickCard = column.slice(column.indexOf("Quick Actions"), column.indexOf("</Card>", column.indexOf("Quick Actions")));
  ok(/data-testid="button-take-next"/.test(quickCard), "Take next");
  ok(/data-testid="button-tune-case"/.test(quickCard), "Tune this out");
  ok(/updateMutation\.mutate\(\{ status: v \}\)/.test(quickCard), "the status select");
  ok(/updateMutation\.mutate\(\{ assignedTo: v === "unassigned" \? null : v \}\)/.test(quickCard), "the assignee select");
}

console.log("\n=== 3. the context is still there, below ===");
{
  const quick = column.indexOf("Quick Actions");
  for (const [needle, what] of [
    ["<AiBriefingCard", "AI briefing"],
    ["<ObservablePivots", "observables"],
    ["<LinkedOffenseCard", "linked offense"],
    ["Case Info", "case info"],
    ["<SoarActionsPanel", "SOAR actions"],
    ["Evidence", "evidence"],
  ] as Array<[string, string]>) {
    const at = column.indexOf(needle);
    ok(at > quick, `${what} is present and below the controls  [${at > quick ? "yes" : at < 0 ? "MISSING" : "above"}]`);
  }
}

console.log(`\n${failed === 0 ? "✅" : "❌"} case-quick-actions-first: ${passed} passed, ${failed} failed`);
if (failures.length) for (const f of failures) console.log(`   - ${f}`);
process.exit(failed > 0 ? 1 : 0);
