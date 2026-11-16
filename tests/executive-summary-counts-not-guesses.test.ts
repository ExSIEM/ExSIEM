/** ExSIEM — release regression test. */
/**
 * The executive summary and the board briefing say what was counted — and
 * nothing that was not.
 *
 * WHERE THIS CAME FROM. Looking at the Executive screen on an install that had
 * ingested nothing: Security Posture **A**, Breach Probability **5%** (next 30
 * days), Estimated Breach Cost **$146K**, and two "Top Business Risks" —
 * "Credential-Based Attack Risk, likelihood 35%" and "Third-Party Supply Chain
 * Exposure, likelihood 20%". The page has a Generate Board Report button, and
 * the briefing closes "generated automatically from live security telemetry".
 *
 * None of it was telemetry:
 *   - the breach probability was one of four literals (5/12/25/45) picked by
 *     the risk score, never under 5%; the cost was that times an industry
 *     average times a "size factor" guessed from log volume;
 *   - the two risks, and three recommendations ("61% of breaches…", "~40%",
 *     "15% of breaches"), were appended for every tenant;
 *   - every risk carried a "likelihood" with no model behind it;
 *   - the weekly chart's "Risk Score" was today's score scaled per day;
 *   - no events and no alerts scored 0 and graded A.
 *
 * WHAT IT HOLDS, against a real database:
 *   1. A tenant with nothing in 30 days is NOT RATED: score and grade null, no
 *      risks, no recommendations, and the briefing says so and says it is not
 *      a low-risk result.
 *   2. A tenant with alerts is scored, and its risks quote the counts.
 *   3. Neither summary nor briefing carries a breach probability, a cost, a
 *      likelihood, a per-day score, or the canned entries — for either tenant.
 *   4. The screen has no tile or bar for them.
 *
 * Shown to fail: push the "Credential-Based Attack Risk" entry back in
 * buildTopRisks; or drop the `enoughData` guard so an empty tenant grades A.
 *
 * Run: DATABASE_URL=… npx tsx tests/executive-summary-counts-not-guesses.test.ts
 */
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { requireLiveDb } from "./_require-live-db";

if (!requireLiveDb("the executive summary exercise")) process.exit(0);
process.env.SESSION_SECRET ??= "x".repeat(48);
process.env.FIELD_ENCRYPTION_KEY ??= "x".repeat(64);

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pg = (await import("pg")).default;
const { purgeTenant } = await import("./_tenant-cleanup");
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const QUIET = `exec-quiet-${randomUUID().slice(0, 8)}`;
const BUSY = `exec-busy-${randomUUID().slice(0, 8)}`;

async function seed(): Promise<void> {
  for (const t of [QUIET, BUSY]) {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3) ON CONFLICT (id) DO NOTHING`, [t, `exec probe ${t}`, `${t}@example.test`]);
  }
  await pool.query(
    `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message)
     SELECT $1 || '-' || i, $1, now() - (i * interval '1 minute'), 'sshd', 'info', 'authentication', 'Accepted password for svc_x'
     FROM generate_series(1, 400) AS g(i)`, [BUSY]);
  const sev = [...Array(3).fill("critical"), ...Array(8).fill("high"), ...Array(4).fill("medium")];
  for (const [i, s] of sev.entries()) {
    await pool.query(`INSERT INTO alerts (tenant_id, title, severity, category, status, created_at) VALUES ($1,$2,$3,'authentication','new', now() - ($4 * interval '1 hour'))`, [BUSY, `probe alert ${i}`, s, i + 1]);
  }
}

/** Every key anywhere in a value. */
function keysOf(v: unknown, out = new Set<string>()): Set<string> {
  if (Array.isArray(v)) v.forEach((x) => keysOf(x, out));
  else if (v && typeof v === "object") for (const [k, x] of Object.entries(v)) { out.add(k); keysOf(x, out); }
  return out;
}
const CANNED = /Credential-Based Attack|Third-Party Supply Chain|Multi-Factor Authentication Enforcement|Tabletop Exercise|Review Third-Party Access|61% of breaches|15% of breaches|industry-wide/i;
const GUESSES = /probability of a security breach|financial exposure is approximately|\$4\.88M|risk-adjusted/i;

async function main(): Promise<void> {
  const { buildRiskSummary, renderBriefing } = await import("../server/executiveRiskRoutes");
  try {
    for (const t of [QUIET, BUSY]) await purgeTenant(pool as any, t).catch(() => undefined);
    await seed();

    console.log("\n=== 1. nothing in 30 days: not rated ===");
    const quiet = await buildRiskSummary(QUIET) as any;
    ok(quiet.enoughData === false && quiet.overallRiskScore === null && quiet.securityPostureGrade === null, `no score and no grade  [score ${quiet.overallRiskScore}, grade ${quiet.securityPostureGrade}]`);
    ok(quiet.alertsLast30Days.total === 0 && quiet.eventsLast30Days === 0, "it says what it counted: 0 alerts, 0 events");
    ok(quiet.topRisks.length === 0 && quiet.recommendations.length === 0, `no risk and no recommendation is listed  [${quiet.topRisks.length} risks, ${quiet.recommendations.length} recommendations]`);
    const quietText = renderBriefing(quiet);
    ok(/OVERALL SECURITY POSTURE: NOT RATED/.test(quietText) && /This is not a low-risk result/.test(quietText), "the briefing says NOT RATED, and that this is not a low-risk result");
    ok(!/rated "/.test(quietText) && !/Risk Score: /.test(quietText), "…and prints no grade or score");
    ok(/Nothing in the last 30 days of alerts calls for a recommendation\./.test(quietText) && !/top priority/i.test(quietText), "…and no \"top priority recommendation\"");

    console.log("\n=== 2. a tenant with alerts: scored, and the risks quote the counts ===");
    const busy = await buildRiskSummary(BUSY) as any;
    ok(busy.enoughData === true && typeof busy.overallRiskScore === "number" && /^[A-F]$/.test(busy.securityPostureGrade), `scored and graded  [score ${busy.overallRiskScore}, grade ${busy.securityPostureGrade}]`);
    ok(busy.alertsLast30Days.total === 15 && busy.alertsLast30Days.critical === 3 && busy.alertsLast30Days.high === 8 && busy.eventsLast30Days === 400,
      `the counts are the seeded ones  [${JSON.stringify(busy.alertsLast30Days)}, ${busy.eventsLast30Days} events]`);
    const ev = busy.topRisks.map((r: any) => r.evidence);
    ok(ev.includes("3 critical alerts") && ev.includes("8 high-severity alerts"), `each risk says what was counted  [${ev.join(" | ")}]`);
    ok(busy.recommendations.some((r: any) => /Critical Incidents/.test(r.title)), "the recommendation the criticals call for is there");
    const busyText = renderBriefing(busy);
    ok(/Alerts raised: 15 \(3 critical, 8 high, 4 medium\)/.test(busyText) && /Events analysed: 400/.test(busyText), "the briefing reports the same counts");
    const day = busy.weeklyTrend.reduce((n: number, d: any) => n + d.incidents, 0);
    ok(busy.weeklyTrend.length === 7 && day === 15, `the week's chart adds up to the alerts raised  [${day}]`);

    console.log("\n=== 3. nothing guessed, for either ===");
    for (const [name, s, text] of [["quiet", quiet, quietText], ["busy", busy, busyText]] as const) {
      const keys = keysOf(s);
      const banned = ["breachProbability30Days", "estimatedBreachCost", "likelihood", "riskScore"].filter((k) => keys.has(k));
      ok(banned.length === 0, `${name}: the summary carries no breach probability, cost, likelihood or per-day score${banned.length ? `  [${banned.join(", ")}]` : ""}`);
      ok(!CANNED.test(JSON.stringify(s)) && !CANNED.test(text), `${name}: none of the entries that used to be appended for every tenant`);
      ok(!GUESSES.test(text) && /does not estimate the probability or the cost of a breach/.test(text), `${name}: the briefing quotes no probability or dollar figure, and says why`);
    }

    console.log("\n=== 4. the screen ===");
    {
      const ROOT = path.resolve(import.meta.dirname, "..");
      const page = fs.readFileSync(path.join(ROOT, "client/src/pages/executive-dashboard.tsx"), "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "").replace(/\{\/\*[\s\S]*?\*\/\}/g, "");
      ok(!/Breach Probability|Estimated Breach Cost|risk\.likelihood|"Risk Score": d\./.test(page), "no tile for a breach probability or cost, no likelihood bar, no per-day score line");
      ok(/title="Alerts, Last 30 Days"/.test(page) && /title="Events Analysed"/.test(page) && /\{risk\.evidence\}/.test(page), "in their place: the alerts and events counted, and each risk's evidence");
      ok(/data-testid="risk-not-rated"/.test(page) && /score === null \|\| grade === null/.test(page), "with nothing to score the gauge reads Not rated");
      ok(/data-testid="no-top-risks"/.test(page) && /data-testid="no-recommendations"/.test(page), "and an empty list of risks or recommendations says so, not nothing");
    }
  } finally {
    for (const t of [QUIET, BUSY]) {
      await purgeTenant(pool as any, t).catch(() => undefined);
      await pool.query(`DELETE FROM tenants WHERE id = $1`, [t]).catch(() => undefined);
    }
    await pool.end().catch(() => undefined);
  }
  console.log(`\n${failed === 0 ? "✅" : "❌"} executive-summary-counts-not-guesses: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  process.exit(0);
}

void main().catch((err) => { console.error(err); process.exit(1); });
