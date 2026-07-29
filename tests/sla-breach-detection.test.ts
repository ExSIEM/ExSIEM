/**
 * Regression: GET /api/production/alerts/sla/breaches must actually detect
 * SLA breaches.
 *
 * The bug: the handler selected the tenant SLA policy with
 *   slaConfigs.find(s => s.severity === alert.severity)
 * but `sla_configurations` has NO `severity` column — per-severity targets are
 * COLUMNS on a single policy row. That `.find` always returned undefined, the
 * subsequent `if (!slaConfig) continue;` skipped EVERY alert, and the endpoint
 * always reported zero breaches/warnings even for grossly overdue alerts.
 *
 * The fixed handler picks the default/any policy row and delegates the math to
 * the pure, exported `computeSlaBreaches`, which we drive here with crafted
 * alerts + hand-calculated expected breaches.
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "ci-test-session-secret-0123456789abcdef";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const { computeSlaBreaches } = await import("../server/routes/productionSiem.ts");

const now = new Date("2026-07-29T12:00:00.000Z");
const minutesAgo = (m: number) => new Date(now.getTime() - m * 60_000);

// A realistic tenant policy row (as the DB would return it): per-severity
// targets on ONE row, keyed by isDefault. NO `severity` field.
const policy = {
  isDefault: true,
  criticalResponseMinutes: 15,
  highResponseMinutes: 60,
  mediumResponseMinutes: 240,
  lowResponseMinutes: 1440,
  criticalResolutionMinutes: 60,
  highResolutionMinutes: 240,
  mediumResolutionMinutes: 1440,
  lowResolutionMinutes: 4320,
};

// ── 1. A critical alert 30 min old, unacknowledged, ack SLA = 15 min ──
//    → ack breach (30 > 15), breachMinutes = 15. Resolve SLA = 60 min, age 30 → no resolve breach.
{
  const alerts = [{
    id: "a1", alertNumber: 1, title: "crit", severity: "critical",
    status: "new", createdAt: minutesAgo(30), acknowledgedAt: null, resolvedAt: null,
  }];
  const { breaches, warnings } = computeSlaBreaches(alerts, policy, now);
  ok(breaches.length === 1, "critical 30m-old → exactly one breach");
  ok(breaches[0]?.slaType === "acknowledge", "breach is an acknowledge breach");
  ok(breaches[0]?.thresholdMinutes === 15, "ack threshold read from policy column (15)");
  ok(breaches[0]?.breachMinutes === 15, "breachMinutes = age(30) - threshold(15) = 15");
  ok(warnings.length === 0, "no warnings for a 30m-old critical");
}

// ── 2. Regression guard: policy row has NO `severity` field, yet breaches still fire.
//    (Under the bug, .find(s => s.severity === 'critical') === undefined → skipped.)
{
  const alerts = [{
    id: "a2", alertNumber: 2, title: "crit2", severity: "critical",
    status: "new", createdAt: minutesAgo(120), acknowledgedAt: null, resolvedAt: null,
  }];
  const { breaches } = computeSlaBreaches(alerts, policy, now);
  // 120 min old critical: ack SLA 15 (breach) + resolve SLA 60 (breach) = 2 breaches.
  ok(breaches.length === 2, "2h-old critical → ack + resolve breaches (both fire)");
  ok(breaches.some(b => b.slaType === "acknowledge") && breaches.some(b => b.slaType === "resolve"),
     "both ack and resolve breaches present");
  ok(!("severity" in policy), "sanity: policy row has no `severity` column");
}

// ── 3. Warning zone: high alert at 55 min, ack SLA 60 → within 80% (48) so warn, not breach.
{
  const alerts = [{
    id: "a3", alertNumber: 3, title: "high", severity: "high",
    status: "new", createdAt: minutesAgo(55), acknowledgedAt: null, resolvedAt: null,
  }];
  const { breaches, warnings } = computeSlaBreaches(alerts, policy, now);
  ok(breaches.length === 0, "high 55m-old (< 60 ack SLA) → no ack breach");
  ok(warnings.length === 1 && warnings[0].slaType === "acknowledge", "high 55m (> 48 = 80%*60) → ack warning");
  ok(warnings[0].remainingMinutes === 5, "remainingMinutes = 60 - 55 = 5");
}

// ── 4. Acknowledged alert: ack SLA no longer applies; only resolve is checked. ──
{
  const alerts = [{
    id: "a4", alertNumber: 4, title: "ackd", severity: "critical",
    status: "in_progress", createdAt: minutesAgo(30), acknowledgedAt: minutesAgo(10), resolvedAt: null,
  }];
  const { breaches } = computeSlaBreaches(alerts, policy, now);
  ok(breaches.length === 0, "acknowledged critical at 30m (< 60 resolve SLA) → no breach");
}

// ── 5. Empty policy (no tenant config) still falls back to sane defaults (does not crash / skip). ──
{
  const alerts = [{
    id: "a5", alertNumber: 5, title: "def", severity: "medium",
    status: "new", createdAt: minutesAgo(300), acknowledgedAt: null, resolvedAt: null,
  }];
  const { breaches } = computeSlaBreaches(alerts, {}, now);
  // medium default ack SLA = 240; age 300 → ack breach.
  ok(breaches.some(b => b.slaType === "acknowledge" && b.thresholdMinutes === 240),
     "empty policy → medium ack default (240) applied, breach fires");
}

console.log(`\n=== sla-breach-detection: ${passed} passed, ${failed} failed ===`);
if (failed > 0) process.exit(1);
