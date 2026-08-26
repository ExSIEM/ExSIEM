/**
 * BLADE (UEBA) offense noise valves.
 *
 * A fresh estate put 1,484 open BLADE offenses — and their auto-created cases
 * (1,648 open) — into the queues within nine hours of first boot, at ~190 new
 * offenses per hour. Everything worked "correctly": thin baselines make every
 * entity look anomalous, BLADE titles carry the entity id so the exact-title
 * stitch rightly cannot collapse distinct entities, and each high/critical
 * offense drags a case with it. Correct, and useless — no analyst triages
 * behavioral anomalies at that rate.
 *
 * Two valves, both leaving ALERTS untouched (every anomaly still persists,
 * is visible, and stitches; only offense/case minting is shaped):
 *
 *   BLADE_BASELINE_WARMUP_DAYS  (default 7; 0 off) — estates younger than
 *     this mint offenses only for CRITICAL anomalies.
 *   BLADE_OFFENSE_MAX_PER_CYCLE (default 10; 0 off) — at most N new BLADE
 *     offenses per tenant per 5-minute sweep.
 *
 * Run: npx tsx tests/blade-noise-control.test.ts   (no DB needed)
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { bladeWarmupDays, bladeOffenseMaxPerCycle, bladeOffenseGate } from "../server/lib/bladeNoise";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const clearEnv = () => { delete process.env.BLADE_BASELINE_WARMUP_DAYS; delete process.env.BLADE_OFFENSE_MAX_PER_CYCLE; };

console.log("\n=== defaults: warm-up 7 days, 10 offenses per cycle ===");
{
  clearEnv();
  ok(bladeWarmupDays() === 7, "unset BLADE_BASELINE_WARMUP_DAYS → 7 days");
  ok(bladeOffenseMaxPerCycle() === 10, "unset BLADE_OFFENSE_MAX_PER_CYCLE → 10 per sweep");
  process.env.BLADE_BASELINE_WARMUP_DAYS = "banana";
  process.env.BLADE_OFFENSE_MAX_PER_CYCLE = "-3";
  ok(bladeWarmupDays() === 7 && bladeOffenseMaxPerCycle() === 10,
    "garbage/negative env values fall back to the defaults rather than disabling the valves");
  clearEnv();
}

console.log("\n=== warm-up: young estates mint only critical ===");
{
  clearEnv();
  ok(bladeOffenseGate("high", 2.5, 0).allowed === false && bladeOffenseGate("high", 2.5, 0).reason === "warmup",
    "a HIGH anomaly on a 2.5-day-old estate is suppressed (reason: warmup)");
  ok(bladeOffenseGate("critical", 2.5, 0).allowed === true,
    "a CRITICAL anomaly mints even during warm-up — severity earns the exception");
  ok(bladeOffenseGate("high", 8, 0).allowed === true,
    "past the warm-up window (8 days), HIGH mints normally");
  ok(bladeOffenseGate("high", null, 0).allowed === true,
    "UNKNOWN estate age never suppresses — a failed probe must not silence detections");
  process.env.BLADE_BASELINE_WARMUP_DAYS = "0";
  ok(bladeOffenseGate("high", 0.1, 0).allowed === true,
    "BLADE_BASELINE_WARMUP_DAYS=0 disables the warm-up valve");
  clearEnv();
}

console.log("\n=== per-cycle cap ===");
{
  clearEnv();
  ok(bladeOffenseGate("critical", 30, 9).allowed === true, "the 10th offense of a sweep is admitted (cap 10)");
  const denied = bladeOffenseGate("critical", 30, 10);
  ok(denied.allowed === false && denied.reason === "cycle_cap", "the 11th is suppressed (reason: cycle_cap) — even critical: 10 new behavioral incidents in 5 minutes is already beyond triage");
  process.env.BLADE_OFFENSE_MAX_PER_CYCLE = "0";
  ok(bladeOffenseGate("high", 30, 5000).allowed === true, "BLADE_OFFENSE_MAX_PER_CYCLE=0 disables the cap");
  clearEnv();
}

const src = readFileSync(join(ROOT, "server", "uebaEngine.ts"), "utf8");

console.log("\n=== wiring: the valves gate the INSERT, never alerts or reuse ===");
{
  const gateIdx = src.indexOf("bladeOffenseGate(String(anomaly.severity)");
  const insertIdx = src.indexOf("tx.insert(offenses)");
  ok(gateIdx >= 0 && insertIdx >= 0 && gateIdx < insertIdx,
    "createBladeOffense consults bladeOffenseGate BEFORE its NEW-offense insert");
  const reuseIdx = src.indexOf("status IN ('open','investigating') AND last_updated");
  ok(reuseIdx >= 0 && reuseIdx < gateIdx,
    "…and AFTER the same-title reuse probe — recurrences keep enriching existing offenses in every mode");
  const alertInsertIdx = src.indexOf("db.insert(alerts).values(alertRow");
  ok(alertInsertIdx >= 0 && !/bladeOffenseGate[\s\S]{0,400}db\.insert\(alerts\)\.values\(alertRow/.test(src),
    "the BLADE ALERT insert is not behind the gate — every anomaly still persists as an alert");
  ok(src.includes("_bladeCreated.set(tenantId,") && src.indexOf("outcome.created") < src.indexOf("_bladeCreated.set(tenantId,"),
    "the per-cycle counter counts only offenses actually CREATED (reuse and suppressed attempts don't consume the budget)");
  const metrics = readFileSync(join(ROOT, "server", "routes", "metrics.ts"), "utf8");
  ok(metrics.includes("exsiem_blade_offenses_suppressed_total") && metrics.includes("getBladeOffensesSuppressed"),
    "/metrics exposes exsiem_blade_offenses_suppressed_total");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);
