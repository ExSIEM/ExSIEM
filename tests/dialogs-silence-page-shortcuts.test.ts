/**
 * Every dialog a record page can open silences that page's single-key shortcuts.
 *
 * WHAT WAS WRONG. The offense and case pages answer bare keys (a assign,
 * r resolve, c create case, t tune …). Their guards skipped keystrokes typed
 * into an input, textarea or select and returned while SOME dialogs were
 * open — but not all: the offense page's Add Artifact dialog and the case
 * page's Tune dialog were missing. Focus on a dialog's button or radio is not
 * "typed into" anything, so pressing "a" inside Add Artifact assigned the
 * offense, and "r" inside Tune resolved the case.
 *
 * WHAT THIS PINS. Every `useState` on each page whose name ends in Open (or
 * is an is…DialogOpen) appears in that page's guard AND in the effect's
 * dependency list — read from the page source, so a dialog added tomorrow
 * without a guard entry turns this red.
 *
 * Run: npx tsx tests/dialogs-silence-page-shortcuts.test.ts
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

/** The dialog-open states a page declares: `const [xOpen, setXOpen] = useState(` and `const [isXDialogOpen, …]`. */
function dialogStates(src: string): string[] {
  const out = new Set<string>();
  for (const m of src.matchAll(/const \[(\w+(?:Open|DialogOpen)), set\w+\] = useState\(/g)) out.add(m[1]);
  return [...out].sort();
}
/** The guard line and the dependency array of the key effect that follows `const onKey = (e: KeyboardEvent)`. */
function keyEffect(src: string): { guard: string; deps: string } | null {
  const at = src.indexOf("const onKey = (e: KeyboardEvent)");
  if (at === -1) return null;
  const body = src.slice(at, at + 6000);
  const guard = body.match(/\n\s*if \(([^)]*Open[^)]*)\) return;/)?.[1] ?? "";
  const deps = body.match(/\}, \[([\s\S]*?)\]\);/)?.[1] ?? "";
  return { guard, deps };
}

for (const [page, label] of [["client/src/pages/offense-detail.tsx", "offense page"], ["client/src/pages/case-detail.tsx", "case page"]] as const) {
  console.log(`\n=== ${label} ===`);
  const src = read(page);
  const states = dialogStates(src);
  const eff = keyEffect(src);
  ok(states.length >= 3, `${label} declares dialog states: ${states.join(", ")}`);
  ok(!!eff && eff.guard.length > 0, `…and has a key effect with an open-dialog guard  [${eff?.guard}]`);
  for (const s of states) {
    ok(!!eff && new RegExp(`\\b${s}\\b`).test(eff.guard), `${s} silences the shortcuts`);
    ok(!!eff && new RegExp(`\\b${s}\\b`).test(eff.deps), `${s} is a dependency of the key effect (a stale closure would guard on the old value)`);
  }
  ok(/if \(tag === "input" \|\| tag === "textarea" \|\| tag === "select" \|\| t\?\.isContentEditable\) return;/.test(src), "typing targets are still skipped first");
}

console.log("\n=== the artifact dialog's state is declared before the effect that reads it ===");
{
  const src = read("client/src/pages/offense-detail.tsx");
  ok(src.indexOf("const [isArtifactDialogOpen, setIsArtifactDialogOpen] = useState(false);") < src.indexOf("const onKey = (e: KeyboardEvent)"),
    "isArtifactDialogOpen is declared above the key effect (its dependency array reads it at render)");
}

console.log("\n=== README ===");
{
  const readme = read("README.md");
  ok(/every dialog the page can open silences its single-key shortcuts/.test(readme), "README says so");
}

console.log(`\n${"═".repeat(60)}\n  dialogs-silence-page-shortcuts: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
