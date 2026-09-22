/**
 * The SOAR console's list contract.
 *
 * What this pins, and why each line exists:
 *
 *  • DENSITY. The old page spent ~220px of height per playbook on three lines of
 *    content, so the 52 shipped playbooks were a ~12,000px scroll and the screen
 *    held two and a half of them. Rows are ~53px compact / ~67px comfortable now.
 *    A regression here is invisible to every other test in this repo — nothing
 *    else measures the page — and it is exactly the kind of thing a later "just
 *    add one more line to the card" change undoes.
 *
 *  • HONEST HEALTH. The success-rate tile carried a GREEN CheckCircle at 22%,
 *    reading as healthy while being the worst number on the page. Its icon and
 *    colour must be derived from the VALUE, never constant. This is the same
 *    class of defect as a containment step reporting success without acting.
 *
 *  • NO LOST ACTIONS. Consolidating eight per-row controls into one primary
 *    button plus a menu is only an improvement if nothing was dropped on the way.
 *    Every action the old row offered — run, dry-run, builder, AI refine, run
 *    history, edit, delete — must still be reachable from a row.
 *
 *  • LIGHT MODE. The old row hardcoded `border-blue-700 text-blue-400` and the
 *    builder panel `bg-gray-900`, which are dark-theme literals: they survive a
 *    dark screenshot and fail a light one. Surfaces must use theme tokens.
 *
 * relativeTime is exercised behaviourally (it is a pure function in its own
 * module); the rest is pinned against the page source, which is what a JSX
 * regression actually changes.
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { relativeTime } from "../client/src/lib/relativeTime";
import { stripComments } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
};

const page = read("client/src/pages/soar-playbooks.tsx");
// A comment-stripped copy, for assertions whose subject is CODE. Matching a
// try/catch by the sentence inside it pins the sentence, not the guard.
const pageCode = stripComments(page);

console.log("\n=== the list renders dense rows, not the old stacked cards ===");
ok(/data-testid="playbook-row"/.test(page), "each playbook renders a row carrying data-testid=playbook-row");
ok(/visiblePlaybooks\.map\(\(playbook[^)]*\)\s*=>\s*\{/.test(page), "rows are produced from the filtered list");
{
  // The row's padding IS the density contract; a fixed py-6 would restore the
  // old card height while keeping the test id.
  const m = /density === "compact"\s*\?\s*"py-([\d.]+)"\s*:\s*"py-([\d.]+)"/.exec(page);
  ok(!!m, "row vertical padding is driven by the density mode");
  if (m) {
    ok(parseFloat(m[1]) < parseFloat(m[2]), `compact padding (py-${m[1]}) is tighter than comfortable (py-${m[2]})`);
    ok(parseFloat(m[2]) <= 4, `comfortable padding (py-${m[2]}) stays dense — the old card used p-6`);
  }
}
ok(/density === "comfortable" && playbook\.description/.test(page),
  "the description is dropped in compact mode (that is what makes it compact)");
ok(/flex-nowrap overflow-hidden/.test(page),
  "compact rows never wrap — a wrapping badge silently restores variable row heights");

console.log("\n=== density is a real, persisted control ===");
ok(/data-testid=\{`density-\$\{mode\}`\}/.test(page) &&
   /\[\["comfortable", Rows3, "Comfortable"\], \["compact", AlignJustify, "Compact"\]\]/.test(page),
  "both density modes are selectable controls, each with a stable test id");
ok(/aria-pressed=\{density === mode\}/.test(page), "the active mode is exposed to assistive tech");
ok(/localStorage\.setItem\("soar-density"/.test(page), "the choice is persisted");
// Both halves anchored on the try/catch AROUND each storage call, on
// comment-stripped source. The old pattern was `/catch\s*\{[^}]*storage
// unavailable/` — the only thing distinguishing that catch from any other was
// the COMMENT inside it, so deleting the sentence broke the assertion and
// deleting the try/catch did not.
ok(/try \{ return localStorage\.getItem\("soar-density"\)[\s\S]{0,120}?\}\s*catch\s*\{/.test(pageCode)
   && /try \{ localStorage\.setItem\("soar-density", density\); \}\s*catch\s*\{/.test(pageCode),
  "…and both the read and the write tolerate storage throwing (private mode, sandboxed embeds)");

console.log("\n=== the health strip states a number AND what it means ===");
ok(/19 playbooks never run|neverRunCount > 0 \?/.test(page), "the execution count says how many playbooks have never run");
ok(/failedExecutions > 0/.test(page), "the success rate says how many runs failed");
{
  // The defect: a constant green CheckCircle beside "22%".
  const toneExpr = /tone: successRate >= 80 \? "text-emerald-500" : successRate >= 50 \? "text-amber-500" : "text-red-500"/.test(page);
  const iconExpr = /icon: successRate >= 80 \? TrendingUp : AlertTriangle/.test(page);
  ok(toneExpr, "the success-rate COLOUR is derived from the value, not fixed");
  ok(iconExpr, "…and so is its ICON — 22% must not wear a green check");
}

console.log("\n=== consolidating the controls dropped none of them ===");
for (const [needle, label] of [
  ["executeMutation.mutate(playbook.id)", "run"],
  ["dryRunMutation.mutate({ playbookId: playbook.id", "dry run"],
  ["openVisualBuilder(playbook)", "visual builder"],
  ["<AiRefinePlaybookDialog playbook={playbook} />", "AI refine"],
  ["<PlaybookHistoryDialog playbook={playbook} />", "run history"],
  ["setIsEditOpen(true)", "edit"],
  ["deleteMutation.mutate(playbook.id)", "delete"],
] as const) {
  ok(page.includes(needle), `the row still offers: ${label}`);
}
ok(/DropdownMenuItem[\s\S]{0,400}?text-red-600[\s\S]{0,200}?Delete playbook/.test(page),
  "delete lives in the menu, marked destructive — it used to be an unlabelled icon beside edit");
ok(/confirm\(`Delete playbook/.test(page), "…and still confirms before destroying anything");

console.log("\n=== surfaces are theme tokens, so light mode is not an afterthought ===");
{
  // Scope to the row block: the visual-builder canvas legitimately styles its
  // own dark surface, and the old Visual Builder BUTTON is what broke light mode.
  const rowStart = page.indexOf('data-testid="playbook-row"');
  const rowBlock = page.slice(rowStart, rowStart + 7000);
  ok(!/border-blue-700|text-blue-400/.test(rowBlock),
    "the row carries no hardcoded dark-only blue (the old Visual Builder button was unreadable on white)");
  ok(/bg-card/.test(rowBlock) && /border-border/.test(rowBlock),
    "the row is painted with theme tokens");
  ok(/text-amber-600 dark:text-amber-400/.test(rowBlock),
    "the approval chip states BOTH themes rather than assuming one");
}

console.log("\n=== relativeTime is right at the boundaries a screenshot cannot check ===");
{
  const NOW = Date.UTC(2026, 7, 27, 12, 0, 0);
  const ago = (ms: number) => relativeTime(new Date(NOW - ms), NOW);
  ok(ago(0) === "0s ago", "now → 0s ago");
  ok(ago(45_000) === "45s ago", "45s → 45s ago");
  // 59.999s rounds to 60 seconds, and the seconds branch is `secs < 60`, so the
  // helper can never emit the awkward "60s ago" — it promotes to minutes.
  ok(ago(59_999) === "1m ago", "59.999s promotes to 1m rather than emitting '60s ago'");
  ok(!/^60s/.test(ago(59_999)) && !/^60s/.test(ago(59_500)), "'60s ago' is unreachable at any input");
  ok(ago(60_000) === "1m ago", "exactly a minute → 1m ago");
  ok(ago(90 * 60_000) === "1h ago", "90 minutes floors to 1h, never rounds up to 2h");
  ok(ago(23 * 3_600_000) === "23h ago", "23 hours stays in hours");
  ok(ago(24 * 3_600_000) === "1d ago", "24 hours → 1d ago");
  ok(ago(29 * 86_400_000) === "29d ago", "29 days stays in days");
  ok(ago(31 * 86_400_000) === "1mo ago", "31 days → months");
  ok(ago(400 * 86_400_000) === "1y ago", "400 days → years");
  ok(relativeTime(new Date(NOW + 5_000), NOW) === "just now", "a future timestamp (clock skew) is not rendered negative");
  ok(relativeTime(new Date(NaN), NOW) === "—", "an invalid date renders an em dash, never 'NaN ago'");
}

console.log("\n=== the execution timeline shows the shape of a run ===");
ok(/data-testid="execution-row"/.test(page), "executions render as identifiable rows");
ok(/Math\.min\(100, Math\.round\(\(done \/ total\) \* 100\)\)/.test(page),
  "each run carries step progress as a proportion, not just '6/7 steps' text");
ok(/execution\.status === "completed_with_errors" \? "bg-amber-500"/.test(page),
  "…and the bar is tinted by the run's outcome");

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
