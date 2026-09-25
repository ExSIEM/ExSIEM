/**
 * MITRE Coverage's "Add Detection Rule" deep link actually opens the form.
 *
 * WHAT THIS REPRODUCES. mitre-coverage.tsx sends an analyst to
 * `/correlation-rules?mitre=<techniqueId>` from two places: the technique
 * tooltip's "Add Detection Rule" button and the coverage-gap table's
 * "Create Rule" button. correlation-rules.tsx tried to read that query
 * param off wouter's `useLocation()`:
 *
 *   const [location] = useLocation();
 *   const params = new URLSearchParams(location.split("?")[1] ?? "");
 *
 * wouter v3's `useLocation()` returns `[usePathname(), navigate]` —
 * `location` here is ALWAYS the bare pathname, never the query string
 * (confirmed in node_modules/wouter/src/use-browser-location.js:
 * `useBrowserLocation = (opts) => [usePathname(opts), navigate]`, and
 * `usePathname` reads `location.pathname`, not `location.search`).
 * `location.split("?")[1]` was therefore always `undefined`, `initialMitre`
 * was always `""`, and the effect that opens the create dialog and
 * pre-fills the MITRE ATT&CK ID never fired. An analyst clicking "Add
 * Detection Rule" for an uncovered technique landed on a plain Correlation
 * Rules list — dialog closed, field empty — identical to typing the URL by
 * hand with no query string. Every other page that reads a query param
 * (offenses.tsx, cases.tsx, log-search.tsx) already uses wouter's
 * `useSearch()`, the hook that actually reads `location.search`;
 * correlation-rules.tsx was the one page that didn't.
 *
 * WHAT IT IS NOW. correlation-rules.tsx reads the param via `useSearch()`,
 * matching the pattern already used elsewhere in the app.
 *
 * HOW IT IS CHECKED. Section 1 pins wouter's own useLocation()/useSearch()
 * split as ground truth (so this gate would go red on a wouter upgrade that
 * changed the contract, not just silently pass). Section 2 pins both
 * mitre-coverage.tsx call sites and that correlation-rules.tsx now derives
 * initialMitre from useSearch(), not from useLocation()'s first element.
 *
 * Run: npx tsx tests/mitre-deep-link-opens-rule.test.ts   (no database)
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

console.log("\n=== 1. wouter's own contract: useLocation() never carries the query string ===");
{
  const src = read("node_modules/wouter/src/use-browser-location.js");
  ok(/export const useBrowserLocation = \(opts = \{\}\) => \[usePathname\(opts\), navigate\];/.test(src),
    "useBrowserLocation (what useLocation resolves to) returns [usePathname(), navigate]");
  ok(/const currentPathname = \(\) => location\.pathname;/.test(src),
    "…usePathname reads location.pathname, never location.search");
  ok(/const currentSearch = \(\) => location\.search;/.test(src) && /export const useSearch = /.test(src),
    "…useSearch is the separate hook that reads location.search — that is the one a query-param reader needs");
}

console.log("\n=== 2. the deep link: mitre-coverage.tsx sends it, correlation-rules.tsx now reads it ===");
{
  const coverage = stripComments(read("client/src/pages/mitre-coverage.tsx"));
  const hits = coverage.match(/navigate\(`\/correlation-rules\?mitre=\$\{[^}]+\}`\)/g) ?? [];
  ok(hits.length === 2, `mitre-coverage.tsx still sends exactly two /correlation-rules?mitre=… deep links  [found ${hits.length}]`);

  const rules = stripComments(read("client/src/pages/correlation-rules.tsx"));
  ok(/import \{ useSearch, Link \} from "wouter";/.test(rules),
    "correlation-rules.tsx imports useSearch from wouter (not useLocation for this purpose)");
  ok(/const searchString = useSearch\(\);/.test(rules),
    "…reads the URL's query string through useSearch()");
  ok(/const initialMitre = new URLSearchParams\(searchString\)\.get\("mitre"\) \?\? "";/.test(rules),
    "…and derives initialMitre from THAT, not from useLocation()'s pathname-only first element");
  ok(!/const \[location\] = useLocation\(\);/.test(rules) && !/location\.split\("\?"\)/.test(rules),
    "…the old pathname-only read (location.split(\"?\")[1]) is gone");
  ok(/useEffect\(\(\) => \{\s*if \(initialMitre\) \{\s*setFormData\(prev => \(\{ \.\.\.prev, mitreAttackIds: initialMitre \}\)\);\s*setIsCreateOpen\(true\);\s*\}\s*\}, \[initialMitre\]\);/.test(rules),
    "…and the effect that pre-fills the form and opens the create dialog is unchanged, keyed on the now-correct value");
}

console.log(`\n${"═".repeat(60)}\n  mitre-deep-link-opens-rule: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
