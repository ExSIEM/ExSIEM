/**
 * Correlation-rule suppression `hours` must be bounded.
 *
 * POST /api/siem/correlation-rules/:id/suppress read `hours` from the body and only
 * checked `typeof hours === "number" && hours > 0` — no upper bound, no finiteness
 * check — then computed `new Date(Date.now() + hours * 3_600_000)`:
 *   - hours = 1e16  → Date.now() + 3.6e22 exceeds the JS Date max (8.64e15 ms) → an
 *     Invalid Date whose `.toISOString()` throws RangeError → a reproducible HTTP 500.
 *   - hours = 1e9   → a valid year-~116000 date → the rule is suppressed effectively
 *     FOREVER, a silent detection blind spot the field is meant to bound.
 * (Content-dev-gated, so not an unauthenticated DoS, but a real robustness/correctness
 * defect.) Fixed by capping at one year (8760h) and rejecting NaN/Infinity.
 *
 * This proves the overflow vector is real, that the shipped clamp rejects the
 * dangerous inputs and accepts legitimate ones, and (source-invariant) that the
 * handler carries the bound.
 *
 * Usage: npx tsx tests/suppress-hours-bound.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// ── The vector is real: the pre-fix computation throws / goes absurd ───────────
console.log("The unbounded computation is genuinely dangerous:");
let threw = false;
try { new Date(Date.now() + 1e16 * 3_600_000).toISOString(); } catch { threw = true; }
ok(threw, "hours=1e16 → Invalid Date → .toISOString() throws (the reproducible 500)");
const farYear = new Date(Date.now() + 1e9 * 3_600_000).getUTCFullYear();
ok(farYear > 9999, `hours=1e9 → suppressedUntil in year ${farYear} (effectively-permanent suppression)`);

// ── The shipped clamp predicate: reject dangerous, accept legitimate ───────────
// Mirrors the handler exactly (kept in lockstep by the source-invariant below).
const MAX_SUPPRESS_HOURS = 24 * 365;
const accepts = (hours: any) =>
  !(typeof hours !== "number" || !Number.isFinite(hours) || hours <= 0 || hours > MAX_SUPPRESS_HOURS);

console.log("\nClamp rejects the dangerous inputs:");
for (const bad of [1e16, 1e9, Infinity, -Infinity, NaN, 0, -1, MAX_SUPPRESS_HOURS + 1, "24" as any, null as any, undefined as any]) {
  ok(!accepts(bad), `rejects ${String(bad)}`);
}
console.log("\nClamp accepts legitimate durations:");
for (const good of [1, 24, 168, MAX_SUPPRESS_HOURS]) {
  ok(accepts(good), `accepts ${good}h`);
  // and the accepted value never overflows Date
  ok(!isNaN(new Date(Date.now() + good * 3_600_000).getTime()), `  …and ${good}h yields a valid Date`);
}

// ── Source-invariant: the handler ships the bound ──────────────────────────────
const src = readFileSync(join(ROOT, "server", "routes", "productionSiem.ts"), "utf8");
ok(/const MAX_SUPPRESS_HOURS = 24 \* 365;/.test(src),
  "productionSiem defines MAX_SUPPRESS_HOURS = 24 * 365");
ok(/!Number\.isFinite\(hours\) \|\| hours <= 0 \|\| hours > MAX_SUPPRESS_HOURS/.test(src),
  "the suppress handler guards NaN/Infinity + upper bound before computing suppressedUntil");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
