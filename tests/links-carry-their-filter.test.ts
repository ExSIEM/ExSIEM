/**
 * Links carry the filter or prefill the target page supports; the attack-path
 * header renders the freshest copy of the selected path.
 *
 *   - home.tsx: "Critical offenses" and "Open offenses" tiles both opened the
 *     unfiltered queue, although the queue decodes ?severity= and ?status=
 *     (client/src/lib/queueUrlState.ts). They carry their filter.
 *   - executive-dashboard.tsx: "Assign" on a recommendation opened the bare
 *     case list, although cases.tsx supports ?create=1&title&description
 *     prefill. It opens a new case pre-filled with the recommendation.
 *   - attack-path.tsx: the detail header rendered selectedPath (the card that
 *     was clicked) while the detail query — refetched after Causality
 *     Analysis — was read only for its nodes. The header renders shownPath.
 *
 * Run: npx tsx tests/links-carry-their-filter.test.ts   (no database)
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

console.log("\n=== 1. home.tsx — the offense tiles carry their filter ===");
{
  const s = read("client/src/pages/home.tsx");
  ok(/label="Critical offenses"[\s\S]*?href="\/offenses\?severity=critical"/.test(s), "Critical offenses opens the queue filtered to critical");
  ok(/label="Open offenses"[\s\S]*?href="\/offenses\?status=open"/.test(s), "Open offenses opens the queue filtered to open");
  const spec = read("client/src/lib/queueUrlState.ts");
  ok(/OFFENSE_QUEUE_SPEC = \{[\s\S]*?status: \{ default: "all" \},\s*severity: \{ default: "all" \},/.test(spec), "…and the queue decodes status and severity from the URL");
}
console.log("\n=== 2. executive-dashboard.tsx — Assign pre-fills a new case ===");
{
  const s = read("client/src/pages/executive-dashboard.tsx");
  ok(/onClick=\{\(\) => setLocation\(`\/cases\?create=1&title=\$\{encodeURIComponent\(rec\.title\)\}&description=\$\{encodeURIComponent\(rec\.description \?\? ""\)\}`\)\}/.test(s),
    "Assign carries create=1 with the recommendation's title and description");
  const cases = read("client/src/pages/cases.tsx");
  ok(/params\.get\("create"\) !== "1"/.test(cases) && /params\.get\("title"\)/.test(cases) && /params\.get\("description"\)/.test(cases), "…which the Cases page reads as a create prefill");
}
console.log("\n=== 3. attack-path.tsx — the header renders the freshest copy ===");
{
  const s = read("client/src/pages/attack-path.tsx");
  ok(/const shownPath = selectedPath \? \(pathDetails\?\.id === selectedPath\.id \? \{ \.\.\.selectedPath, \.\.\.pathDetails \} : selectedPath\) : null;/.test(s),
    "shownPath is the detail response when it is for the selected path, else the snapshot");
  ok(/<CardTitle>\{shownPath!\.name\}<\/CardTitle>\s*<CardDescription>\{shownPath!\.description\}<\/CardDescription>/.test(s) && /getSeverityColor\(shownPath!\.severity\)/.test(s) && /shownPath!\.killChainPhases\?\.includes\(phase\)/.test(s),
    "name, description, severity and kill-chain phases render from it");
  ok(!/<CardTitle>\{selectedPath\.name\}/.test(s), "…not from the snapshot");
}

console.log(`\n${"═".repeat(60)}\n  links-carry-their-filter: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
