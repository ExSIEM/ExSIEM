/**
 * A default the reference states is the default the code uses.
 *
 * docs/CONFIGURATION.md carries a Default column. It is copied by operators
 * and read by the support channel, and nothing checked it against the code:
 * DB_POOL_MIN read `5` while server/db.ts defaults to 2, and the in-flight
 * ExQL cap's second, private counter had defaults the table never mentioned.
 *
 * For every row whose Default is a plain integer, this finds the setting's
 * literal default in server/ — `process.env.X ?? "n"`, `process.env.X || "n"`,
 * `process.env.X || n`, or `envInt("X", n, …)` — evaluates simple arithmetic
 * (`512 * 1024`), and compares. A row whose code default is not a literal
 * (computed, or read through a helper this walk does not know) is skipped and
 * counted, so a refactor that hides every default from the walk is visible.
 *
 * Usage: npx tsx tests/config-reference-defaults.test.ts
 */
import { readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0; const fails: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };

const reference = readFileSync(join(ROOT, "docs/CONFIGURATION.md"), "utf8");
const rows = [...reference.matchAll(/^\| `([A-Z][A-Z0-9_]+)` \| `([0-9][0-9_,]*)` \|/gm)].map((m) => [m[1], Number(m[2].replace(/[_,]/g, ""))] as const);
ok(rows.length >= 60, `the reference states an integer default for a plausible number of settings (${rows.length})`);

// Collect literal defaults from the server sources.
const sources: string[] = [];
const walk = (dir: string) => {
  for (const name of readdirSync(join(ROOT, dir)).sort()) {
    if (name === "node_modules" || name.startsWith(".")) continue;
    const rel = `${dir}/${name}`;
    if (statSync(join(ROOT, rel)).isDirectory()) { walk(rel); continue; }
    if (name.endsWith(".ts") && !name.endsWith(".test.ts") && !name.endsWith(".d.ts")) sources.push(readFileSync(join(ROOT, rel), "utf8").replace(/\/\/[^\n]*/g, ""));
  }
};
walk("server");
const code = sources.join("\n");
const ARITH = /^[0-9_\s*+()-]+$/;
const evalArith = (expr: string): number | null => {
  const e = expr.replace(/_/g, "").trim();
  if (!ARITH.test(e)) return null;
  try { return Number(Function(`"use strict"; return (${e});`)()); } catch { return null; }
};
function codeDefault(name: string): number | null | "unresolved" {
  const shapes = [
    new RegExp(`process\\.env\\.${name}\\s*(?:\\?\\?|\\|\\|)\\s*["']([^"']+)["']`),
    new RegExp(`process\\.env\\.${name}\\s*\\|\\|\\s*([0-9][0-9_]*)\\b`),
    new RegExp(`envInt\\(\\s*["']${name}["']\\s*,\\s*([^,)]+)`),
    new RegExp(`env(?:Num|Number|Integer)\\(\\s*["']${name}["']\\s*,\\s*([^,)]+)`),
  ];
  const found: number[] = [];
  for (const re of shapes) {
    const m = code.match(re);
    if (!m) continue;
    const v = evalArith(m[1]);
    if (v === null) return "unresolved";
    found.push(v);
  }
  if (!found.length) return null;
  return found[0];
}

let compared = 0, skipped = 0; const mismatches: string[] = [];
for (const [name, documented] of rows) {
  const actual = codeDefault(name);
  if (actual === null || actual === "unresolved") { skipped++; continue; }
  compared++;
  if (actual !== documented) mismatches.push(`${name}: reference says ${documented}, code defaults to ${actual}`);
}
ok(compared >= 30, `enough rows have a literal code default to compare (${compared} compared, ${skipped} without a literal default)`);
ok(mismatches.length === 0, `every compared default matches${mismatches.length ? ":\n    " + mismatches.join("\n    ") : ""}`);

console.log(`\n  Reference defaults match the code: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFAILURES:\n  - " + fails.map((f) => f.split("\n")[0]).join("\n  - ")); process.exit(1); }
