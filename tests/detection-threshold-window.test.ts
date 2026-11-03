/**
 * Detection-engine correctness — threshold-window fixes in server/realtimePipeline.ts
 * (fireIfThresholdMet). Two silent-miss / false-positive defects:
 *
 * T-F1 (MEDIUM, silent missed detection) — the window COUNT was anchored to WALL
 *   clock (`Date.now() - timeWindowMs`) but counts rows by their EVENT time
 *   (security_logs.timestamp is source event time). A batch that arrives late
 *   (ingestion lag / backpressure, spool replay, backfill) or a source that clocks
 *   its own events lands rows OLDER than now-window; the wall-clock window excludes
 *   them, the count returns 0, and a genuine multi-event detection (SSH brute-force,
 *   password spray) is silently dropped even though the in-memory match fired. The
 *   COUNT window is now anchored to the triggering log's own event time; the
 *   wall-clock window still gates the rule's last_triggered cooldown.
 *
 * T-F2 (MEDIUM, false positive + lost grouping) — a rule grouped by a field the log
 *   doesn't populate (groupVal === "") skipped the group restriction, so the window
 *   COUNT ran tenant-wide across ALL sources and fired as though unrelated
 *   group-less events shared one group (and per-group cooldown was lost). A log with
 *   no group value can't satisfy the "same <group>" premise, so it is now skipped.
 *
 * The firing path is DB-bound; the window-anchor arithmetic and the group-skip
 * decision are proven behaviorally, and the engine is pinned with source invariants.
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// Faithful model of the FIXED count-window anchor.
function countWindowStartMs(nowMs: number, logEventMs: number | undefined, windowMs: number): number {
  const evtMs = new Date(logEventMs ?? nowMs).getTime();
  return (Number.isNaN(evtMs) ? nowMs : evtMs) - windowMs;
}
// Whether an event-timestamped row is inside the window.
function rowInWindow(rowEventMs: number, windowStartMs: number): boolean {
  return rowEventMs >= windowStartMs;
}

console.log("\n=== T-F1: lagged multi-event batch is still counted (was silently dropped) ===");
{
  const now = 1_000_000_000_000;
  const windowMs = 5 * 60_000; // 5 min
  // Five failed logins occurred ~6 min ago (their EVENT time), the batch flushes now.
  const eventMs = now - 6 * 60_000;
  const rows = [eventMs, eventMs + 1000, eventMs + 2000, eventMs + 3000, eventMs + 4000];

  // OLD (wall-clock) window would exclude every lagged row → count 0 → miss.
  const wallStart = now - windowMs;
  const wallCount = rows.filter(r => rowInWindow(r, wallStart)).length;
  ok(wallCount === 0, "old wall-clock window excludes all 5 lagged events (the silent miss)");

  // NEW (event-time) window, anchored to the triggering log (the newest event).
  const trigger = rows[rows.length - 1];
  const evtStart = countWindowStartMs(now, trigger, windowMs);
  const evtCount = rows.filter(r => rowInWindow(r, evtStart)).length;
  ok(evtCount === 5, "event-time window counts all 5 → threshold 5 met → detection fires");
  ok(evtStart < trigger, "the triggering event is always inside its own window");
}

console.log("\n=== T-F1: fresh (non-lagged) events behave exactly as before ===");
{
  const now = 1_000_000_000_000;
  const windowMs = 5 * 60_000;
  const rows = [now - 4000, now - 3000, now - 2000, now - 1000, now];
  const evtStart = countWindowStartMs(now, now, windowMs);
  ok(rows.filter(r => rowInWindow(r, evtStart)).length === 5, "in-window fresh events all count (no regression)");
  // A truly old straggler outside the window is still excluded.
  ok(!rowInWindow(now - windowMs - 1, evtStart), "an event older than the full window is still excluded");
}

console.log("\n=== T-F1: bad/missing log timestamp falls back to now (never NaN window) ===");
{
  const now = 1_000_000_000_000;
  const windowMs = 60_000;
  ok(!Number.isNaN(countWindowStartMs(now, undefined, windowMs)), "missing timestamp → finite window");
  ok(countWindowStartMs(now, undefined, windowMs) === now - windowMs, "missing timestamp anchors to now");
  ok(!Number.isNaN(countWindowStartMs(now, NaN, windowMs)), "NaN timestamp → finite window (falls back to now)");
}

// Faithful model of the FIXED grouped-rule decision.
function groupedRuleAction(groupByField: string | undefined, log: Record<string, any>): "skip" | "group" | "ungrouped" {
  if (!groupByField) return "ungrouped";
  const groupVal = String(log[groupByField] ?? "");
  if (!groupVal) return "skip";           // T-F2: unsatisfiable "same <group>" → skip
  return "group";                          // count restricted to this group value
}

console.log("\n=== T-F2: grouped rule on a log missing the group field is SKIPPED (not tenant-wide) ===");
{
  ok(groupedRuleAction("sourceIp", { sourceIp: "" }) === "skip", "empty group value → skip (no tenant-wide count)");
  ok(groupedRuleAction("sourceIp", {}) === "skip", "absent group field → skip");
  ok(groupedRuleAction("sourceIp", { sourceIp: "10.0.0.9" }) === "group", "present group value → per-group count");
  ok(groupedRuleAction(undefined, { sourceIp: "" }) === "ungrouped", "non-grouped rule is unaffected");
}

console.log("\n=== source invariants: the engine matches ===");
{
  const src = read("server/realtimePipeline.ts");
  // The check is two functions since the streaming engine landed: the window
  // recount (fireIfThresholdMet) and the firing half it hands to
  // (fireThresholdGroup, shared with server/thresholdCounters.ts); the pins
  // below cover both, up to the next top-level function.
  const fnStart = src.indexOf("export async function fireIfThresholdMet");
  const fn = src.slice(fnStart, src.indexOf("\nfunction evaluateCondition", fnStart));
  // The anchor is hoisted into a single `evtAnchorMs` (shared by the count window
  // AND the per-group cooldown): pin all three steps — event-time source, NaN→now
  // fallback, and the count window derived from the anchor — so reverting any one
  // (e.g. back to a wall-clock `Date.now()` anchor) fails this assertion.
  ok(/const evtMs = new Date\(\(log as any\)\.timestamp \?\? Date\.now\(\)\)\.getTime\(\)/.test(fn)
    && /const evtAnchorMs = Number\.isNaN\(evtMs\) \? Date\.now\(\) : evtMs;/.test(fn)
    && /const countWindowStart = new Date\(evtAnchorMs - rule\.timeWindowMs\)/.test(fn),
    "count window anchored to the log's event time (with now fallback)");
  ok(/fetchThresholdCandidates\(tenantId, countWindowStart, evtEnd/.test(fn), "the candidate count fetch uses the event-time window (countWindowStart..evtEnd)");
  ok(/const windowStart = new Date\(Date\.now\(\) - rule\.timeWindowMs\)/.test(fn),
    "the wall-clock windowStart is retained for the last_triggered cooldown");
  ok(/last_triggered < \$\{windowStart\}/.test(fn), "last_triggered cooldown still uses the wall-clock window");
  // The grouped path now resolves the group value from a column OR the payload —
  // via resolveGroupKey, the case-folded wrapper over resolveEntryField (so group
  // counting agrees with the case-insensitive condition matcher) — and FAILS CLOSED
  // (return) when it can't be attributed: never a tenant-wide count.
  ok(/groupVal = resolveGroupKey\(log, rule\.groupByField\);[^\n]*\n\s*if \(!groupVal\) return;/.test(fn),
    "a grouped rule with an unresolvable group value returns (skips) instead of counting tenant-wide");
  ok(/export function resolveGroupKey\(entry: any, field: string\): string \{\s*\n\s*return resolveEntryField\(entry, field\)\.toLowerCase\(\);/.test(src),
    "resolveGroupKey is the case-folded resolveEntryField (group key can't be split by case rotation)");
}

console.log(`\n=== detection-threshold-window: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ threshold window counts by event time (no lag miss); grouped rules skip logs lacking the group value.");
process.exit(0);
