/** ExSIEM — release regression test. */
/**
 * A detection that stopped being able to fire is reported — once, and only
 * when it was the telemetry that went.
 *
 * WHY. The coverage report says, on request, which techniques are covered and
 * which are blind. A detection does not die when someone is looking: a
 * forwarder is decommissioned, an audit policy is reset, a connector's token
 * expires, and the rules that needed it sit enabled, able to fire on nothing.
 * Nothing compared one look with the next.
 *
 * WHAT IS PINNED.
 *   1. The comparison: COVERED then, BLIND now → reported, with the telemetry
 *      that stopped and the rules that went with it. A rule switched off, a
 *      technique that was already blind, and a new rule that never had its
 *      telemetry are not decays. No "before" is not a change.
 *   2. The alert: what it names, and when it is high.
 *   3. Live, on a real database: the first look alerts on nothing and is
 *      remembered; an unchanged look alerts on nothing; a decay raises ONE
 *      alert; the same state again raises none; a look that cannot be computed
 *      alerts on nothing and does not forget — the decay is still caught after.
 *   4. The real coverage report goes through the same path without error.
 *
 * Run: npx tsx --env-file=.env tests/a-detection-that-went-blind-is-reported-once.test.ts
 */
import { randomUUID } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";
import { snapshotOf, diffDecay, decayAlert, DECAY_WINDOW_DAYS, MANY_TECHNIQUES } from "../server/detectionDecay";
import type { DataSourceCoverageReport } from "../server/detectionCoverage";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };

type Cell = { id: string; name: string; status: "COVERED" | "BLIND" | "GAP" | "UNMONITORED"; rules: number; need: string[]; severity?: string | null; confidence?: string };
/** A coverage report with just the fields the comparison reads. */
function report(cells: Cell[], at: string): DataSourceCoverageReport {
  return {
    tenantId: "t", windowDays: DECAY_WINDOW_DAYS, computedAt: at, caveats: [], tactics: [], telemetry: {} as any, summary: {} as any,
    techniques: cells.map((c) => ({
      id: c.id, name: c.name, status: c.status, ruleCount: c.rules, blindRuleCount: c.status === "BLIND" ? c.rules : 0, liveRuleCount: c.status === "COVERED" ? c.rules : 0,
      severity: c.severity ?? null, confidence: c.status === "BLIND" ? (c.confidence ?? "probable") : "n/a",
      requiredDataSources: c.need, dataSourcesPresent: c.status === "COVERED" ? c.need : [], missingDataSources: c.status === "BLIND" ? c.need : [],
    })) as any,
  } as DataSourceCoverageReport;
}
const T0 = "2026-11-20T09:00:00.000Z", T1 = "2026-11-21T09:00:00.000Z";
const BEFORE: Cell[] = [
  { id: "T1059", name: "Command and Scripting Interpreter", status: "COVERED", rules: 41, need: ["process"], severity: "high" },
  { id: "T1003", name: "OS Credential Dumping", status: "COVERED", rules: 12, need: ["process"], severity: "critical" },
  { id: "T1078", name: "Valid Accounts", status: "COVERED", rules: 20, need: ["auth"] },
  { id: "T1110", name: "Brute Force", status: "COVERED", rules: 9, need: ["auth"] },
  { id: "T1566", name: "Phishing", status: "BLIND", rules: 6, need: ["email"] },
  { id: "T1190", name: "Exploit Public-Facing Application", status: "UNMONITORED", rules: 0, need: ["web"] },
];

console.log("\n=== 1. the comparison ===");
{
  ok(diffDecay(null, report(BEFORE, T0)) === null, "no earlier look is not a change");
  ok(diffDecay(snapshotOf(report(BEFORE, T0)), report(BEFORE, T1)) === null, "nothing changed, nothing reported");
  const after = BEFORE.map((c) => c.id === "T1059" || c.id === "T1003" ? { ...c, status: "BLIND" as const, confidence: "confirmed" }       // process logging stopped
    : c.id === "T1110" ? { ...c, status: "GAP" as const, rules: 0 }                                                                          // its rule was switched off
    : c.id === "T1190" ? { ...c, status: "BLIND" as const, rules: 3 }                                                                        // a new rule that never had telemetry
    : c);
  const d = diffDecay(snapshotOf(report(BEFORE, T0)), report(after, T1));
  ok(d && d.wentBlind.map((t) => t.id).join(",") === "T1003,T1059", `covered then, blind now: reported  [${d?.wentBlind.map((t) => t.id).join(", ")}]`);
  ok(d?.rulesAffected === 53 && d.lostTelemetry.join(",") === "process" && d.since === T0, `…with the rules that went with them, the telemetry that stopped, and since when  [${d?.rulesAffected} rules, ${d?.lostTelemetry}]`);
  ok(!d?.wentBlind.some((t) => t.id === "T1110"), "a technique whose rule was switched off is not a decay — somebody did that");
  ok(!d?.wentBlind.some((t) => t.id === "T1566"), "one that was already blind is not reported again");
  ok(!d?.wentBlind.some((t) => t.id === "T1190"), "a new rule that never had its telemetry is not a decay");

  console.log("\n=== 2. the alert ===");
  const a = decayAlert(d!);
  ok(/^\[COVERAGE\] 2 detections went blind: process telemetry stopped arriving$/.test(a.title), `the title says how many and what stopped  [${a.title}]`);
  ok(/53 enabled rules/.test(a.description) && /T1003 OS Credential Dumping; T1059 Command and Scripting Interpreter/.test(a.description) && /will fire on nothing/.test(a.description) && /2026-11-20 09:00 UTC/.test(a.description),
    "the description names the techniques, the rules and since when, and says the rules are still enabled");
  ok(a.severity === "high", "high when a catalogued critical or high technique is among them");
  const minor = diffDecay(snapshotOf(report(BEFORE, T0)), report(BEFORE.map((c) => c.id === "T1078" ? { ...c, status: "BLIND" as const } : c), T1))!;
  ok(decayAlert(minor).severity === "medium" && /None of these is confirmed/.test(decayAlert(minor).description), "medium otherwise — and it says so when no loss is confirmed");
  const many = Array.from({ length: MANY_TECHNIQUES }, (_, i) => ({ id: `T9${String(i).padStart(3, "0")}`, name: `Technique ${i}`, status: "COVERED" as const, rules: 1, need: ["dns"] }));
  ok(decayAlert(diffDecay(snapshotOf(report(many, T0)), report(many.map((c) => ({ ...c, status: "BLIND" as const })), T1))!).severity === "high", `high when ${MANY_TECHNIQUES} go at once`);
}

if (!requireLiveDb("the watch against a real database")) {
  console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}

console.log("\n=== 3. live: one look after another ===");
const TENANT = `decay-${randomUUID().slice(0, 13)}`;
const { db } = await import("../server/db");
const { sql } = await import("drizzle-orm");
const { runDecayWatch, loadDecaySnapshot } = await import("../server/detectionDecay");
const alertsNow = async () => ((await db.execute(sql`SELECT title, severity, iocs FROM alerts WHERE tenant_id = ${TENANT} AND title LIKE '[COVERAGE]%' ORDER BY created_at`)) as any).rows as any[];
try {
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, 'detection decay', 'decay@example.test') ON CONFLICT (id) DO NOTHING`);
  const blind = BEFORE.map((c) => c.id === "T1059" || c.id === "T1003" ? { ...c, status: "BLIND" as const } : c);
  let next: () => Promise<DataSourceCoverageReport> = async () => report(BEFORE, T0);
  const compute = () => next();

  const r1 = await runDecayWatch(TENANT, compute);
  ok(r1.status === "first" && (await alertsNow()).length === 0 && (await loadDecaySnapshot(TENANT))?.techniques.T1059?.status === "COVERED", "the first look alerts on nothing and is remembered");
  const r2 = await runDecayWatch(TENANT, compute);
  ok(r2.status === "unchanged" && (await alertsNow()).length === 0, "an unchanged look alerts on nothing");

  next = async () => { throw Object.assign(new Error("telemetry inventory could not be read"), { code: "TELEMETRY_UNAVAILABLE" }); };
  const r3 = await runDecayWatch(TENANT, compute);
  ok(r3.status === "unavailable" && (await alertsNow()).length === 0 && (await loadDecaySnapshot(TENANT))?.techniques.T1059?.status === "COVERED",
    "a look that cannot be computed alerts on nothing — and does not forget what was covered");

  next = async () => report(blind, T1);
  const r4 = await runDecayWatch(TENANT, compute);
  const a = await alertsNow();
  ok(r4.status === "decayed" && a.length === 1 && /2 detections went blind: process telemetry/.test(a[0].title) && a[0].severity === "high", `the decay raises one alert  [${a.length}: ${a[0]?.title}]`);
  ok(a[0]?.iocs?.detectionDecay === true && a[0]?.iocs?.rulesAffected === 53 && a[0]?.iocs?.techniques?.length === 2 && a[0]?.iocs?.lostTelemetry?.[0] === "process", "…with the techniques, rules and lost telemetry on it as fields");
  const r5 = await runDecayWatch(TENANT, compute);
  ok(r5.status === "unchanged" && (await alertsNow()).length === 1, "the same state at the next look raises nothing more: reported once");
  next = async () => report(BEFORE, "2026-11-23T09:00:00.000Z");
  await runDecayWatch(TENANT, compute);
  next = async () => report(blind, "2026-11-24T09:00:00.000Z");
  const r7 = await runDecayWatch(TENANT, compute);
  ok(r7.status === "decayed" && (await alertsNow()).length === 2, "telemetry that came back and went again is a new decay");

  console.log("\n=== 4. the real coverage report ===");
  await db.execute(sql`DELETE FROM system_settings WHERE key = ${"detection-decay:" + TENANT}`);
  const real = await runDecayWatch(TENANT);
  ok(real.status === "first" || real.status === "unavailable", `goes through the same path without error  [${real.status}]`);
} finally {
  await db.execute(sql`DELETE FROM alerts WHERE tenant_id = ${TENANT}`).catch(() => {});
  await db.execute(sql`DELETE FROM system_settings WHERE key = ${"detection-decay:" + TENANT}`).catch(() => {});
  await db.execute(sql`DELETE FROM tenants WHERE id = ${TENANT}`).catch(() => {});
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) console.log("FAILURES:\n - " + fails.join("\n - "));
process.exit(failed ? 1 : 0);
