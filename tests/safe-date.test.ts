/**
 * Regression for the mutation-endpoint date-validation cluster (v11 FIND-6..11):
 * several create/update handlers built `new Date(userValue)` unguarded, so a
 * malformed string became an Invalid Date that RangeErrors at Drizzle's
 * .toISOString() → a misleading 500. They now route through the shared safeDate,
 * which coerces a bad value to null. This pins safeDate's contract.
 *
 * Run:  npx tsx tests/safe-date.test.ts
 */
import { safeDate } from "../server/lib/dates";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

// Malformed → null (the bug: these used to become an Invalid Date → RangeError 500).
ok(safeDate("not-a-date") === null, "malformed string → null");
ok(safeDate("2026-13-99") === null, "impossible date → null");
ok(safeDate({}) === null, "object → null");
// Empty / absent → null.
ok(safeDate(null) === null, "null → null");
ok(safeDate(undefined) === null, "undefined → null");
ok(safeDate("") === null, "empty string → null");
// Valid → a real Date with the right instant.
const iso = "2026-07-16T12:00:00.000Z";
const d = safeDate(iso);
ok(d instanceof Date && !isNaN(d!.getTime()), "valid ISO → Date");
ok(d!.toISOString() === iso, "valid ISO round-trips to the same instant");
ok(safeDate(new Date(iso))?.toISOString() === iso, "Date input → same instant (no crash)");
// A valid Date never throws on the .toISOString() Drizzle would call.
let threw = false;
try { (safeDate("garbage") ?? new Date(0)).toISOString(); } catch { threw = true; }
ok(!threw, "safeDate output is always .toISOString()-safe (never an Invalid Date)");

console.log("\n═══════════════════════════════════════════════════");
console.log(`  safeDate contract: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════");
if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
console.log("✅ safeDate contract holds!");
