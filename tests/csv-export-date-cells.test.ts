/**
 * Regression: every timestamp cell in every CSV table export was triple-quoted.
 *
 * DEFECT (server/backupService.ts, exportTableData CSV path): field values were
 * serialised with
 *   typeof val === 'object' ? JSON.stringify(val) : String(val)
 * and a Date is typeof 'object', so JSON.stringify(date) produced the ISO
 * string WITH surrounding quote characters ("2026-07-26T07:25:39.537Z"). The
 * RFC-4180 escaping below then saw those quotes, doubled them and wrapped the
 * field — so first_seen / created_at / every other timestamp column in the
 * forensic/compliance exports rendered as
 *   """2026-07-26T07:25:39.537Z"""
 * Excel displays the literal quote marks and cannot parse the cell as a date.
 * Verified live before the fix on GET /api/exports/offenses?format=csv.
 *
 * FIX: Date instances serialise as their bare toISOString(); real objects
 * (jsonb columns) still JSON.stringify. Verified live after the fix: the same
 * export emits bare ISO timestamps.
 *
 * Run:
 *   npx tsx tests/csv-export-date-cells.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const src = readFileSync(join(here, "..", "server", "backupService.ts"), "utf8");
const code = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");

// ── 1. The serialiser distinguishes Dates from objects ──────────────────────
ok(/val instanceof Date \? val\.toISOString\(\)/.test(code),
  "Date values serialise as bare toISOString()");
ok(/typeof val === 'object' \? JSON\.stringify\(val\)/.test(code),
  "real objects (jsonb columns) still JSON.stringify");
ok(!/const str = typeof val === 'object' \? JSON\.stringify\(val\) : String\(val\);/.test(code),
  "the old Date-swallowing ternary is gone");

// ── 2. Replicate the full cell pipeline and check the outcomes ──────────────
const cell = (val: any): string => {
  if (val === null || val === undefined) return '';
  const str = val instanceof Date ? val.toISOString()
    : typeof val === 'object' ? JSON.stringify(val) : String(val);
  const safe = /^[=+\-@\t\r]/.test(str) ? `\t${str}` : str;
  return safe.includes(',') || safe.includes('"') || safe.includes('\n') || safe.includes('\r')
    ? `"${safe.replace(/"/g, '""')}"` : safe;
};

const d = new Date("2026-07-26T07:25:39.537Z");
ok(cell(d) === "2026-07-26T07:25:39.537Z",
  "a Date cell is a bare ISO string — no quotes at all");
ok(!cell(d).includes('"'),
  'the """..."""-style triple quoting cannot occur for a Date');

// The old pipeline, for contrast — proves the defect mechanism:
const oldCell = (val: any): string => {
  const str = typeof val === 'object' ? JSON.stringify(val) : String(val);
  return str.includes(',') || str.includes('"') || str.includes('\n')
    ? `"${str.replace(/"/g, '""')}"` : str;
};
ok(oldCell(d) === '"""2026-07-26T07:25:39.537Z"""',
  "(mechanism check) the old pipeline really did emit the triple-quoted form");

// Everything else must be unchanged:
ok(cell({ a: 1 }) === '"{""a"":1}"',
  "a jsonb object still JSON-stringifies and CSV-escapes correctly");
ok(cell(["x", "y"]) === '"[""x"",""y""]"',
  "an array column still serialises as escaped JSON");
ok(cell("plain text") === "plain text", "plain strings pass through");
ok(cell('say "hi", ok') === '"say ""hi"", ok"',
  "strings containing quotes/commas still get RFC-4180 treatment");
ok(cell("=cmd()") === "\t=cmd()",
  "formula-injection defanging is preserved");
ok(cell(null) === "" && cell(undefined) === "", "null/undefined stay empty");
ok(cell(42) === "42", "numbers pass through");


// ── 3. The report-download csvCell helpers are Date-aware too ───────────────
// routes.ts has two inline csvCell helpers (report :id download and the
// reports CSV list) that used String(val) — a Date became the locale long form
// ("Sat Aug 01 2026 ... GMT+0000 (...)"), which sorts wrong in spreadsheets.
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";
const routesSrc = readRouteSource();
const helperCount = (routesSrc.match(/const csvCell = \(val: any\): string => \{/g) ?? []).length;
const dateAwareCount = (routesSrc.match(/val instanceof Date \? val\.toISOString\(\) : String\(val \?\? ''\)/g) ?? []).length;
ok(helperCount >= 2, `both inline csvCell helpers exist (found ${helperCount})`);
ok(dateAwareCount === helperCount,
  `every inline csvCell helper is Date-aware (${dateAwareCount}/${helperCount})`);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("ALL PASS");
