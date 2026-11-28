/** ExSIEM — release regression test. */
/**
 * An account that does a day's work in ten minutes is noticed — judged against
 * its own history, so a busy administrator and a hot automation account are not.
 *
 * WHY. Stolen sessions and tokens driven by an agent do not keep a person's
 * pace: the same account lists users, reads mailboxes, enumerates buckets and
 * creates a key within minutes, on more than one system. Where there is no
 * shell, agent_pace sees nothing. BLADE built a per-user events-per-hour
 * baseline and no detector read it.
 *
 * WHAT IS PINNED.
 *   1. What counts as one kind of action: the source's own action when it
 *      gives one; otherwise the message with everything per-event removed.
 *   2. The verdict against an account's own history:
 *        a day's variety at several times its busiest window → reported,
 *        high on two systems or more, medium on one;
 *        the same burst from an account with too little history → not judged;
 *        an automation account at its usual (high) rate → not;
 *        a busy spell only twice the account's busiest → not;
 *        many events of few kinds (a loop) → not.
 *   3. Live, through the real analysis cycle and database: the account raises
 *      one tempo_shift anomaly with the numbers; the others raise none.
 *
 * Not shown: a real stolen session. The activity here is generated.
 *
 * Run: npx tsx --env-file=.env tests/an-account-out-of-its-own-pace-is-noticed.test.ts
 */
import { randomUUID } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";
import {
  actionKey, summariseTempoHistory, assessTempo, describeTempo,
  MIN_ACTIVE_DAYS, MIN_WINDOW_ACTIONS, TIMES_BUSIEST, type TempoLog,
} from "../server/identityTempo";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };

const WINDOW = 10 * 60_000;
const DAY = 86_400_000;
const NOW = Date.now();
// What an office account does: a few kinds of thing on two systems.
const ROUTINE: Array<[string, string, string]> = [
  ["okta", "authentication", "user.session.start"], ["okta", "authentication", "user.authentication.sso"], ["m365", "email", "MailItemsAccessed"],
  ["m365", "file", "FileAccessed"], ["m365", "file", "FileModified"], ["m365", "collaboration", "TeamsSessionStarted"], ["okta", "authentication", "user.mfa.okta_verify"],
  ["m365", "email", "Send"], ["m365", "file", "FileDownloaded"], ["vpn", "network", "session-connect"],
];
// What a stolen session does when nothing waits for a click.
const SWEEP: Array<[string, string, string]> = [
  ...["ListUsers", "ListRoles", "ListAccessKeys", "GetAccountAuthorizationDetails", "ListBuckets", "GetBucketPolicy", "DescribeInstances", "ListSecrets", "GetSecretValue",
      "CreateAccessKey", "AttachUserPolicy", "ListFunctions", "DescribeDBInstances", "GetCallerIdentity", "ListAttachedUserPolicies", "DescribeSecurityGroups"].map((a) => ["aws-cloudtrail", "cloud", a] as [string, string, string]),
  ...["Search-Mailbox", "New-InboxRule", "MailItemsAccessed", "FileDownloaded", "Add-MailboxPermission", "Set-Mailbox", "SearchQueryPerformed", "FileSyncDownloadedFull",
      "Add member to role", "Consent to application", "Update application", "Add service principal credentials"].map((a) => ["m365", "cloud", a] as [string, string, string]),
  ...["system.api_token.create", "user.account.privilege.grant", "application.user_membership.add", "group.user_membership.add", "user.mfa.factor.deactivate", "policy.lifecycle.update"].map((a) => ["okta", "identity", a] as [string, string, string]),
];
const mk = (t: number, [source, category, action]: [string, string, string], i = 0): TempoLog => ({ timestamp: new Date(t), source, category, action, message: `${action} ok id=${i}`, id: `l${i}` });
/** `days` working days of routine activity: `perDay` events, a handful at a time. */
function routineHistory(days: number, perDay: number, kinds = ROUTINE): TempoLog[] {
  const out: TempoLog[] = [];
  // Each day's routine starts at 08:00 UTC of that day, not at the time of day
  // the test happens to run. A "day" here is 24 events 11 minutes apart — 4.4
  // hours — and the history is bucketed by UTC calendar day: counted back from
  // the real clock, a day begun after 19:36 UTC ran past midnight and counted
  // as two, "8 active days" read 9, and this gate failed for every run between
  // 19:36 and 24:00 UTC (found on an unmodified tree, 2026-11-27 23:32 UTC).
  const dayStart = (d: number) => Math.floor((NOW - d * DAY) / DAY) * DAY + 8 * 3_600_000;
  for (let d = 1; d <= days; d++) for (let i = 0; i < perDay; i++) out.push(mk(dayStart(d) + i * 11 * 60_000, kinds[i % kinds.length], out.length));
  return out;
}
const burst = (kinds: Array<[string, string, string]>, n: number): TempoLog[] => Array.from({ length: n }, (_, i) => mk(NOW - 8 * 60_000 + i * 3000, kinds[i % kinds.length], 100_000 + i));

console.log("\n=== 1. one kind of action ===");
{
  ok(actionKey({ timestamp: 0, source: "AWS-CloudTrail", category: "cloud", action: "ListUsers" }) === "aws-cloudtrail|cloud|listusers", "the source's own action, when it gives one");
  const a = actionKey({ timestamp: 0, source: "fw-1", category: "network", message: "Accepted connection from 10.1.2.3 port 50211 session 7f3a9c2e41b0aa11" });
  const b = actionKey({ timestamp: 0, source: "fw-1", category: "network", message: "Accepted connection from 192.168.9.20 port 443 session 0011223344556677" });
  ok(a === b, `otherwise the message with addresses, numbers and ids removed — two of the same kind agree  [${a}]`);
  ok(actionKey({ timestamp: 0, source: "fw-1", category: "network", message: "Denied connection from 10.1.2.3" }) !== a, "and a different kind differs");
  ok(actionKey({ timestamp: 0, source: "x", category: "c", action: "unknown", message: "User jdoe created API key" }).includes("~"), "an action of \"unknown\" is not an action");
}

console.log("\n=== 2. the verdict, against the account's own history ===");
{
  const hist = summariseTempoHistory(routineHistory(8, 24), WINDOW);
  ok(hist.activeDays === 8 && hist.typicalDailyActions === 10 && hist.peakWindowEvents <= 2, `eight working days: ${hist.typicalDailyActions} kinds of action a day, never more than ${hist.peakWindowEvents} events in ten minutes`);
  const v = assessTempo(burst(SWEEP, 120), hist);
  ok(v && v.severity === "high" && v.actions === SWEEP.length && v.systems.length === 3, `a sweep — ${SWEEP.length} kinds of action, 120 events, three systems — is reported, high  [${v ? `${v.daysWorth}× a day's variety, ${v.timesBusiest}× its busiest` : "not reported"}]`);
  ok(/performed 34 different actions in 10 min across 3 systems/.test(describeTempo("erin", v!, hist, 10)) && /over 8 active days/.test(describeTempo("erin", v!, hist, 10)), "the alert gives the numbers and what they are measured against");
  const one = assessTempo(burst(SWEEP.filter((k) => k[0] === "aws-cloudtrail").concat(SWEEP.filter((k) => k[0] === "aws-cloudtrail").map(([s, c, a]) => [s, c, a + "V2"] as [string, string, string])), 120), hist);
  ok(one?.severity === "medium", `the same on one system is medium  [${one?.severity}]`);
  ok(assessTempo(burst(SWEEP, 120), summariseTempoHistory(routineHistory(MIN_ACTIVE_DAYS - 1, 40), WINDOW)) === null, `an account with ${MIN_ACTIVE_DAYS - 1} days of history is not judged`);
  ok(assessTempo(burst(SWEEP, 120), undefined) === null, "nor one with none");
  // An automation account: hundreds of events every window, many kinds, always.
  const hot: TempoLog[] = [];
  for (let d = 1; d <= 8; d++) for (let i = 0; i < 2000; i++) hot.push(mk(NOW - d * DAY + i * 2500, SWEEP[i % SWEEP.length], i));
  const hotHist = summariseTempoHistory(hot, WINDOW);
  ok(assessTempo(burst(SWEEP, 240), hotHist) === null, `an automation account at its usual rate is not  [its busiest window: ${hotHist.peakWindowEvents} events]`);
  // A busy administrator whose busiest ten minutes was 50 events: 100 now is only twice that.
  const admin = routineHistory(8, 24).concat(Array.from({ length: 50 }, (_, i) => mk(NOW - 3 * DAY + 5 * 3600_000 + Math.floor(WINDOW / 2) + i * 4000, SWEEP[i % SWEEP.length], 50_000 + i)));
  const adminHist = summariseTempoHistory(admin, WINDOW);
  const twice = assessTempo(burst(SWEEP, adminHist.peakWindowEvents * 2), adminHist);
  ok(twice === null && TIMES_BUSIEST > 2, `a spell twice an account's busiest is not — the bar is ${TIMES_BUSIEST}×  [busiest ${adminHist.peakWindowEvents}, now ${adminHist.peakWindowEvents * 2}]`);
  ok(assessTempo(burst(ROUTINE.slice(0, 4), 400), hist) === null, `400 events of four kinds — a loop — is not: fewer than ${MIN_WINDOW_ACTIONS} different actions`);
}

if (!requireLiveDb("the live analysis cycle")) {
  console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}

console.log("\n=== 3. live: the real analysis cycle on a real database ===");
const TENANT = `tempo-${randomUUID().slice(0, 13)}`;
const { db } = await import("../server/db");
const { sql } = await import("drizzle-orm");
const { runUebaAnalysis } = await import("../server/uebaEngine");
const cleanup = async () => {
  await new Promise((r) => setTimeout(r, 2500));   // background escalation (offense, case) lands first
  for (const t of ["cases", "ueba_anomalies", "ueba_user_profiles", "alerts", "offenses", "security_logs"])
    await db.execute(sql.raw(`DELETE FROM ${t} WHERE tenant_id='${TENANT}'`)).catch(() => {});
  await db.execute(sql.raw(`DELETE FROM tenants WHERE id='${TENANT}'`)).catch(() => {});
};
try {
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, 'identity tempo', 'tempo@example.test') ON CONFLICT (id) DO NOTHING`);
  const q = (x: string) => `'${x.replace(/'/g, "''")}'`;
  const rows: string[] = [];
  const add = (user: string, logs: TempoLog[]) => {
    for (const l of logs) rows.push(`('${randomUUID()}','${TENANT}',to_timestamp(${new Date(l.timestamp).getTime() / 1000}),${q(String(l.source))},'info',${q(String(l.message))},${q(String(l.category))},${q(String(l.action))},${q(user)})`);
  };
  add("erin", routineHistory(8, 24)); add("erin", burst(SWEEP, 120));          // out of her pace
  add("newbie", burst(SWEEP, 120));                                            // no history
  add("pat", routineHistory(8, 24)); add("pat", burst(ROUTINE, 12));           // an ordinary ten minutes
  for (let i = 0; i < rows.length; i += 500)
    await db.execute(sql.raw(`INSERT INTO security_logs (id,tenant_id,timestamp,source,level,message,category,action,"user") VALUES ${rows.slice(i, i + 500).join(",")}`));

  await runUebaAnalysis(TENANT);
  const got = ((await db.execute(sql`SELECT severity, description, evidence_data FROM ueba_anomalies WHERE tenant_id = ${TENANT} AND anomaly_type = 'tempo_shift'`)) as any).rows as any[];
  const of = (u: string) => got.filter((r) => r.description.startsWith(`"${u}"`));
  ok(of("erin").length === 1 && of("erin")[0].severity === "high", `the account out of its pace raises one anomaly, high  [${of("erin").length}: ${of("erin")[0]?.description.slice(0, 80)}…]`);
  ok(of("erin")[0]?.evidence_data?.actions === SWEEP.length && of("erin")[0]?.evidence_data?.systems?.length === 3 && of("erin")[0]?.evidence_data?.activeDays >= MIN_ACTIVE_DAYS, "…with the numbers and the history they are measured against as fields");
  ok(of("newbie").length === 0, "the same burst from an account with no history raises none");
  ok(of("pat").length === 0, "and an ordinary ten minutes raises none");
} finally {
  await cleanup();
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) console.log("FAILURES:\n - " + fails.join("\n - "));
process.exit(failed ? 1 : 0);
