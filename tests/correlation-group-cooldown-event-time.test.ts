/**
 * Grouped correlation rules: the per-group re-fire cooldown must be measured in
 * EVENT time, not wall clock (replay/backfill detection-blindness).
 *
 * fireIfThresholdMet() anchors its "N events in M minutes" COUNT window to the
 * triggering log's own EVENT time (security_logs.timestamp is source event time), so
 * a batch that arrives late — ingestion lag / backpressure, spool replay, backfill, a
 * lagged offline-agent flush — is counted over the window that actually surrounds the
 * events, not a wall-clock window that would miss them. But the per-group cooldown
 * that decides whether to even run that count (isGroupOnCooldown / markGroupFired) was
 * measured with Date.now() — wall clock.
 *
 * Mixing the two domains defeats the anchoring: two genuinely distinct bursts for the
 * same group an hour apart in EVENT time, but replayed together in one wall-clock
 * instant, collapse into a single alert — the second burst is suppressed by the
 * wall-clock cooldown before its window is ever counted. Two incidents (and the true
 * attack scope/timeline) become one. An attacker who can induce ingestion lag (flood
 * to trip backpressure/spooling, then let it drain) gets their grouped-rule violations
 * across a wide event-time span coalesced into one alert.
 *
 * The fix keys the cooldown on the event-time anchor (abs(evtMs - lastFiredEvtMs), so
 * out-of-order replay doesn't wrongly suppress an older burst). For live traffic
 * evtMs ≈ now, so this is identical to the old behavior — only lagged/replayed data
 * changes.
 *
 * Behavioral: exercises the exported isGroupOnCooldown / markGroupFired directly.
 * Reverting either to Date.now() makes the replay assertion fail (the second burst,
 * marked in the same wall-clock instant, is reported on-cooldown).
 *
 * Usage: npx tsx tests/correlation-group-cooldown-event-time.test.ts
 */
// realtimePipeline pulls in server/db.ts, which throws unless DATABASE_URL is set.
// This is a pure in-memory logic test (it never runs a query — the pg pool connects
// lazily), so a dummy URL lets the module load standalone, no provisioned DB needed.
// Set it BEFORE the (dynamic) import so db.ts sees it.
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://exsiem:exsiem@127.0.0.1:5432/exsiem_test";
const { isGroupOnCooldown, markGroupFired } = await import("../server/realtimePipeline");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const W = 5 * 60_000; // 5-minute window
const rid = "rule-brute-force";

const t10_00 = new Date("2026-07-02T10:00:00Z").getTime();
const t10_02 = new Date("2026-07-02T10:02:00Z").getTime();
const t11_00 = new Date("2026-07-02T11:00:00Z").getTime();

console.log("Per-group cooldown is event-time based:");

// A group with no prior fire is never on cooldown.
ok(!isGroupOnCooldown(rid, "alice", W, t10_00), "a group with no prior fire is not on cooldown");

// Fire alice's window at event-time 10:00.
markGroupFired(rid, "alice", t10_00);

// A second trigger 2 min later (inside the same 5-min window) IS on cooldown — the
// cooldown still dedups genuine intra-window re-fires.
ok(isGroupOnCooldown(rid, "alice", W, t10_02), "an event 2 min later (same window) is on cooldown");

// THE HEADLINE: a burst an hour later in EVENT time is a distinct incident and must
// NOT be suppressed — even though markGroupFired was just called in this same
// wall-clock instant (exactly the replay/backfill condition). A wall-clock cooldown
// would report this on-cooldown and drop the second detection.
ok(!isGroupOnCooldown(rid, "alice", W, t11_00),
  "a burst an hour later in EVENT time is NOT suppressed (replay/backfill fires it independently)");

// Out-of-order replay: record a fire at 11:00, then a trigger an hour EARLIER (10:00)
// is also a distinct incident and must fire (abs() guards the negative delta).
markGroupFired(rid, "bob", t11_00);
ok(!isGroupOnCooldown(rid, "bob", W, t10_00),
  "an out-of-order earlier burst (processed after a newer one) is not wrongly suppressed");

// Groups are independent: bob's fire never affects carol.
ok(!isGroupOnCooldown(rid, "carol", W, t10_00), "a different group is unaffected by another group's fire");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
