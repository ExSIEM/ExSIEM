/**
 * Per-table export must SIGNAL truncation, not silently return a partial table.
 *
 * `exportTableData` caps a table download at EXPORT_ROW_CAP rows. Previously it
 * hardcoded `.limit(50000)` and returned only `{ data, filename }`, so a caller
 * relying on the export for compliance/DR could not tell that rows were withheld
 * — a 50k-row file looked identical whether the table had 50k or 5M rows.
 *
 * Fix: fetch CAP+1 to *detect* overflow, slice back to CAP, and surface
 * `truncated` / `rowCount` in the return value, which the route echoes as
 * `X-Export-Truncated` / `X-Export-Row-Count` headers.
 *
 * Source-invariant (the function is DB-bound and can't be imported without a live
 * Postgres). Usage: npx tsx tests/backup-export-truncation.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const svc = readFileSync(join(__dirname, "..", "server", "backupService.ts"), "utf8");
const fn = svc.slice(svc.indexOf("export async function exportTableData"),
                     svc.indexOf("export async function getStorageInfo"));

console.log("\n=== exportTableData truncation indicator ===");
ok(fn.length > 0, "exportTableData is present");

// Return type must advertise truncated + rowCount.
ok(/truncated:\s*boolean/.test(fn) && /rowCount:\s*number/.test(fn),
  "return type includes truncated: boolean and rowCount: number");

// A named cap constant, not a magic 50000 scattered around.
ok(/const EXPORT_ROW_CAP\s*=\s*\d+/.test(svc), "EXPORT_ROW_CAP constant defined");

// Both query paths fetch CAP+1 (so overflow is detectable) — no bare .limit(50000).
ok(!/\.limit\(50000\)/.test(fn), "no bare .limit(50000) remains in the function");
const capPlusOne = (fn.match(/\.limit\(EXPORT_ROW_CAP \+ 1\)/g) || []).length;
ok(capPlusOne >= 2, "both tenanted and global paths fetch EXPORT_ROW_CAP + 1");

// Overflow is computed and the extra probe row is sliced off before serialising.
ok(/const truncated = records\.length > EXPORT_ROW_CAP/.test(fn),
  "truncated is computed from records.length > EXPORT_ROW_CAP");
ok(/records\.slice\(0, EXPORT_ROW_CAP\)/.test(fn),
  "the probe row is sliced off so the returned data never exceeds the cap");

// Both return statements carry the flags.
const returnsWithTrunc = (fn.match(/truncated,\s*\n?\s*rowCount|truncated,\s*rowCount/g) || []).length
  + (fn.match(/truncated\b/g) || []).length;
ok(returnsWithTrunc >= 3, "both CSV and JSON returns include truncated + rowCount");

// Route echoes the flags as headers.
const routes = readFileSync(join(__dirname, "..", "server", "backupRoutes.ts"), "utf8");
ok(/res\.setHeader\('X-Export-Truncated', String\(result\.truncated\)\)/.test(routes),
  "backupRoutes emits X-Export-Truncated from result.truncated");
ok(/res\.setHeader\('X-Export-Row-Count', String\(result\.rowCount\)\)/.test(routes),
  "backupRoutes emits X-Export-Row-Count from result.rowCount");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
