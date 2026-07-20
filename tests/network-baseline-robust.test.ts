/**
 * Network-baseline poisoning resistance (asset/network audit: MEDIUM).
 *
 * The volume detector used mean + stdDev, which a gradual "boiling-frog" attacker
 * defeats: slowly ramping traffic drags the mean/stdDev up so `mean + 3·stdDev`
 * climbs and a later spike stays under threshold; and the off_hours detector could
 * be disabled by emitting one low-volume event per hour to mark every hour typical.
 *
 * Fixes verified here (pure helpers, no DB):
 *  - median + scaledMAD are outlier/ramp-resistant vs mean/stdDev;
 *  - selectTypicalActiveHoursWeighted requires ≥1% volume share, so a per-hour
 *    beacon can't mark an hour typical;
 *  - computeBaselineDrift surfaces a sustained ramp (recent vs older median).
 *
 * Usage: npx tsx tests/network-baseline-robust.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://u:p@localhost:5432/db";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "x".repeat(40);

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const { median, scaledMAD, computeBaselineDrift, selectTypicalActiveHoursWeighted, selectTypicalActiveHours } =
  await import("../server/networkBaseline");

console.log("\n=== median / scaledMAD basics ===");
ok(median([]) === 0, "median of empty is 0");
ok(median([5]) === 5, "median of single");
ok(median([3, 1, 2]) === 2, "median odd (unsorted input)");
ok(median([1, 2, 3, 4]) === 2.5, "median even");
ok(scaledMAD([5, 5, 5, 5]) === 0, "MAD of constant series is 0");
ok(scaledMAD([]) === 0, "MAD of empty is 0");

console.log("\n=== robust stats resist OUTLIER-inflated thresholds (mean/stdDev do not) ===");
// A stable host ~50/day with natural jitter, into which an attacker injects a few
// huge days to balloon stdDev so a later real spike hides under mean + 3·stdDev.
const base: number[] = [];
for (let d = 0; d < 30; d++) base.push(40 + (d % 5) * 5); // 40,45,50,55,60 repeating (median 50)
const poisoned = [...base, 2000, 2100, 1900]; // 3 injected outlier days
const mean = poisoned.reduce((a, b) => a + b, 0) / poisoned.length;
const stdDev = Math.sqrt(poisoned.reduce((a, v) => a + (v - mean) * (v - mean), 0) / poisoned.length);
const med = median(poisoned);
const mad = scaledMAD(poisoned, med);
const meanThreshold = mean + 3 * stdDev;
const robustThreshold = med + 3 * mad;
ok(mad > 0, "MAD is non-zero (real jitter present, so the robust path is used)");
ok(robustThreshold < meanThreshold / 3,
  `robust threshold (${robustThreshold.toFixed(0)}) is far below the outlier-inflated mean threshold (${meanThreshold.toFixed(0)})`);
// A genuine 200/day spike is CAUGHT by the robust threshold but MISSED by the
// outlier-ballooned mean threshold — exactly the evasion the fix closes.
const spike = 200;
ok(spike > robustThreshold, `a ${spike}/day spike clears the robust threshold (${robustThreshold.toFixed(0)}) → detected`);
ok(spike < meanThreshold, `the same spike is BELOW the mean+3σ threshold (${meanThreshold.toFixed(0)}) → the old detector missed it`);

console.log("\n=== computeBaselineDrift surfaces a boiling-frog ramp (quiet → ramp) ===");
// The realistic poisoning shape: a compromised host that was quiet, then the
// attacker slowly ramps volume to raise the baseline before operating.
const boilingFrog: number[] = [];
for (let d = 0; d < 15; d++) boilingFrog.push(4 + (d % 3)); // ~5/day, quiet
for (let d = 0; d < 15; d++) boilingFrog.push(30 + d * 12); // ramp 30 → ~200
const drift = computeBaselineDrift(boilingFrog);
ok(drift.recentMedian > drift.olderMedian, "recent median exceeds the older (quiet) reference");
ok(drift.driftRatio >= 3, `drift ratio ${drift.driftRatio.toFixed(1)}× ≥ 3 → baseline_drift fires`);
// A host with modest, organic growth (say ~1.5×) must NOT trip the drift alarm.
const organic: number[] = [];
for (let d = 0; d < 30; d++) organic.push(Math.round(80 + d * 1.3)); // ~80 → ~120, gentle
ok(computeBaselineDrift(organic).driftRatio < 3, "gentle organic growth (~1.5×) does not trip drift");
// A flat baseline does NOT drift.
const flat = new Array(30).fill(50);
ok(computeBaselineDrift(flat).driftRatio === 1, "a flat baseline has drift ratio 1 (no false drift)");
// Newly-sustained activity after silence → Infinity (fires).
ok(computeBaselineDrift([0, 0, 0, 0, 0, 0, 40, 42, 45, 43]).driftRatio === Infinity,
  "activity after prior silence yields Infinity drift (fires)");
// Too little history → no drift.
ok(computeBaselineDrift([1, 2, 3]).driftRatio === 1, "fewer than 4 days → no drift signal");

console.log("\n=== volume-weighted typical hours resist a per-hour beacon ===");
// A real host active 09:00–17:00 with high volume, PLUS an attacker beacon of 1
// event/hour across all 24 hours for many days to try to mark every hour typical.
const rows: { day: string; hour: number; events: number }[] = [];
for (let d = 0; d < 20; d++) {
  const day = `2026-01-${String(d + 1).padStart(2, "0")}`;
  for (let h = 9; h <= 17; h++) rows.push({ day, hour: h, events: 500 }); // real business-hours traffic
  for (let h = 0; h < 24; h++) rows.push({ day, hour: h, events: 1 });    // poisoning beacon
}
const weighted = selectTypicalActiveHoursWeighted(rows);
ok(weighted.every((h) => h >= 9 && h <= 17), "only genuine high-volume business hours are typical");
ok(!weighted.includes(2) && !weighted.includes(23), "low-volume beacon hours (02:00, 23:00) are NOT marked typical");
// The presence-only selector WOULD be fooled — every hour recurs on every day.
const presence = selectTypicalActiveHours(rows.map((r) => ({ day: r.day, hour: r.hour })));
ok(presence.length === 24 && weighted.length < presence.length,
  "the presence-only selector is poisoned to all 24 hours; the weighted one is not");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
