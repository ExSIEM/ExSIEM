/**
 * The offense page answers the same keys as the case page.
 *
 * WHAT THIS REPRODUCES. case-detail.tsx binds t / r / i / a / s / u / ? with
 * a guard for anything being typed into and for open dialogs, and a `?`
 * sheet that lists them. offense-detail.tsx bound nothing: every state
 * change on the page an analyst reads an offense on was a mouse trip to the
 * action row, and the letters they had just learned on the case page did
 * nothing here.
 *
 * WHAT IT IS NOW. The offense page binds a (assign to me), i (investigating),
 * r (resolved), s (search the first observable), t (Tune), c (open the case
 * or create one — the LinkedCaseButton's own action, exposed through a ref
 * so there is one copy of that logic), u (back to the queue) and ? (the
 * sheet), with the same guards. A closed or false-positive offense answers
 * a / i / r with WHY it will not change, not with a request the server
 * refuses.
 *
 * HOW IT IS CHECKED. The keys the handler handles are DERIVED from its
 * switch; the help sheet must list exactly those, and the letters the two
 * pages share must mean the same thing on both. Then each binding is pinned
 * to the action it takes, and the guards to their conditions.
 *
 * Run: npx tsx tests/offense-page-keys.test.ts   (no database)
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

const page = stripComments(read("client/src/pages/offense-detail.tsx"));
const casePage = stripComments(read("client/src/pages/case-detail.tsx"));

/** The keys a page's keydown switch handles, from the switch itself. */
function boundKeys(src: string): string[] {
  const start = src.indexOf("const onKey = (e: KeyboardEvent) => {");
  const end = src.indexOf('window.addEventListener("keydown", onKey);', start);
  const body = start >= 0 && end > start ? src.slice(start, end) : "";
  return [...body.matchAll(/case "(.)":/g)].map((m) => m[1]);
}
/** The keys a page's help sheet lists, from its Shortcut array. */
function listedKeys(src: string, name: string): string[] {
  const start = src.indexOf(`const ${name}: ReadonlyArray<Shortcut> = [`);
  const end = src.indexOf("];", start);
  const body = start >= 0 ? src.slice(start, end) : "";
  return [...body.matchAll(/\["(.)", "/g)].map((m) => m[1]);
}

console.log("\n=== 1. the handler exists, and the sheet lists exactly what it handles ===");
const keys = boundKeys(page);
{
  ok(keys.length >= 8, `the offense page handles keys  [${keys.join(" ")}]`);
  const listed = listedKeys(page, "OFFENSE_SHORTCUTS");
  ok(listed.length > 0 && [...keys].sort().join("") === [...listed].sort().join(""),
    `the ? sheet lists exactly the keys the handler handles  [sheet: ${listed.join(" ")}]`);
  ok(/<ShortcutsDialog\s+open=\{shortcutsOpen\}\s+onClose=\{\(\) => setShortcutsOpen\(false\)\}\s+shortcuts=\{OFFENSE_SHORTCUTS\}/.test(page),
    "…and the sheet the page mounts is rendered from that list, not another");
  for (const k of ["a", "i", "r", "s", "t", "c", "u", "?"]) ok(keys.includes(k), `${k} is bound`);
}

console.log("\n=== 2. the letters the two pages share mean the same thing ===");
{
  const caseKeys = boundKeys(casePage);
  const shared = keys.filter((k) => caseKeys.includes(k));
  ok(shared.length >= 5, `the pages share keys  [${shared.join(" ")}]`);
  const meaning: Record<string, [RegExp, RegExp]> = {
    a: [/case "a":[\s\S]{0,200}?assign\.mutate\(myUserId\)/, /case "a":[\s\S]{0,200}?updateMutation\.mutate\(\{ assignedTo: myUserId \}\)/],
    s: [/case "s":[\s\S]{0,200}?setLocation\(logSearchHref\(firstObservable\.value, null, evidenceSpan\(offense\?\.firstSeen, offense\?\.lastUpdated\)\)\)/, /case "s":[\s\S]{0,200}?setLocation\(logSearchHref\(firstObservable\.value, caseData\.id\)\)/],
    u: [/case "u":[\s\S]{0,120}?setLocation\("\/offenses"\)/, /case "u":[\s\S]{0,120}?setLocation\("\/cases"\)/],
    "?": [/case "\?":[\s\S]{0,120}?setShortcutsOpen\(true\)/, /case "\?":[\s\S]{0,120}?setShortcutsOpen\(true\)/],
  };
  for (const [k, [here, there]] of Object.entries(meaning)) {
    ok(here.test(page) && there.test(casePage), `${k} does on the offense page what it does on the case page (assign / search / back / help)`);
  }
  ok(/case "i":[\s\S]{0,200}?setStatus\.mutate\("investigating"\)/.test(page) && /case "i":[\s\S]{0,200}?status: "in_progress"/.test(casePage),
    "i is the active state on both — investigating here, in progress there");
  // Since tests/case-settles-its-offense.test.ts, r opens a picker (resolve / false
  // positive / close) rather than resolving blind; the case page's r opens its
  // disposition dialog, so the two keys mean the same thing again.
  ok(/case "r":[\s\S]{0,200}?setSettleOpen\(true\)/.test(page), "r opens the settle picker");
}

console.log("\n=== 3. each binding does its thing, and the guards hold ===");
{
  ok(/case "t":[\s\S]{0,120}?setTuneOpen\(true\)/.test(page), "t opens Tune");
  ok(/case "c":[\s\S]{0,120}?linkedCaseAction\.current\?\.\(\);/.test(page), "c presses the linked-case button's own action");
  ok(/actionRef\.current = \(\) => \{\s*if \(existing\) setLocation\(`\/cases\/\$\{existing\.id\}`\);\s*else if \(!linkedLoading && !createCase\.isPending\) createCase\.mutate\(\);\s*\};/.test(page),
    "…which is the ONE copy of open-or-create, filled by the button itself");
  ok(/<LinkedCaseButton offense=\{offense\} actionRef=\{linkedCaseAction\} \/>/.test(page), "…and the page hands the button that ref");

  ok(/if \(tag === "input" \|\| tag === "textarea" \|\| tag === "select" \|\| t\?\.isContentEditable\) return;/.test(page),
    "nothing is stolen from a field being typed into");
  ok(/if \(tuneOpen \|\| shortcutsOpen \|\| isArtifactDialogOpen \|\| settleOpen\) return;/.test(page), "…nor while a dialog is open (Tune, Shortcuts, Add Artifact, Settle)");
  ok(/if \(e\.metaKey \|\| e\.ctrlKey \|\| e\.altKey\) return;/.test(page), "…nor from a modifier combination (⌘K stays the palette's)");
  ok(/const frozen = isFrozenStatus\(offense\.status\);/.test(page), "a terminal offense is recognised with the same predicate the controls use");
  for (const k of ["a", "i", "r"]) {
    ok(new RegExp(`case "${k}":\\s*e\\.preventDefault\\(\\);\\s*if \\(frozen\\) \\{ refuse\\(\\); return; \\}`).test(page),
      `…and ${k} on a frozen offense explains rather than asks the server`);
  }
  ok(/const firstObservable = extractObservablesFrom\(offense\?\.title, offense\?\.description, offense\?\.impactAssessment\)\[0\];/.test(page),
    "s searches the same first observable the Observables panel shows");
  ok(/\[offense, myUserId, firstObservable, tuneOpen, shortcutsOpen, isArtifactDialogOpen, settleOpen, assign, setStatus, setLocation, toast\]\);/.test(page),
    "the handler is re-bound when what it reads changes");
  const readme = read("README.md");
  ok(/answers the keys the case page taught you/.test(readme), "README says so");
}

console.log(`\n${"═".repeat(60)}\n  offense-page-keys: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
