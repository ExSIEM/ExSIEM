/**
 * The scoreboard has to move when somebody does the work.
 *
 * WHAT THIS REPRODUCES. ExSIEM ships a full analyst-scoring system —
 * soc_analyst_metrics, ranks, badges, streaks, a leaderboard page, a team
 * summary — and exactly one way for a point to ever be awarded:
 * POST /api/soc-metrics/record. Nothing in the product called it. Not a server
 * path, not a page, not a background job. An analyst could resolve cases, close
 * offenses, conclude hunts and submit detection verdicts for a month and their
 * score stayed at zero, because every point the system could award required a
 * hand-made HTTP request nobody was making.
 *
 * That is worse than having no scoreboard. A rank that never changes teaches
 * the team the rank is decoration, and the product is then measuring people
 * with an instrument it never reads.
 *
 * So there are two halves here, and the STATIC half is the one that would have
 * caught it:
 *
 *   1. Every action in AUTO_CREDITED has a creditAnalystAction() call site in
 *      the product, outside the gamification module itself. An action the
 *      catalogue prices and nothing ever awards is the original defect, and
 *      this goes red the moment one comes back.
 *   2. Against the live database: closing a case credits the analyst who closed
 *      it, exactly once, with the catalogue's points — and credits nobody when
 *      the closer is not the claimant.
 *
 * Run: DATABASE_URL=… npx tsx tests/gamification-credits-real-work.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { randomUUID } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";
import { stripComments } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

// ── 1. Static: every priced action the product claims to credit has a caller ──

function serverFiles(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) { serverFiles(p, out); continue; }
    if (p.endsWith(".ts") && !p.endsWith(".d.ts")) out.push(p);
  }
  return out;
}

console.log("\n=== 1. every auto-credited action is actually called by the product ===");
const GAM = join(ROOT, "server", "socGamificationRoutes.ts");
const gamSrc = readFileSync(GAM, "utf8");

// Read the declared set out of the source rather than importing it — this half
// must run with no database and no app boot.
const autoBlock = /export const AUTO_CREDITED[\s\S]*?\]\);/.exec(gamSrc)?.[0] ?? "";
const declared = [...autoBlock.matchAll(/"([a-z_0-9]+)"/g)].map((m) => m[1]);
ok(declared.length >= 6, `AUTO_CREDITED declares ${declared.length} action(s): ${declared.join(", ")}`);

const productSrc = serverFiles(join(ROOT, "server"))
  .filter((p) => p !== GAM)
  .map((p) => ({ p, src: stripComments(readFileSync(p, "utf8")) }));

for (const action of declared) {
  const callers = productSrc.filter(({ src }) =>
    new RegExp(`creditAnalystAction\\([\\s\\S]{0,240}?"${action}"`).test(src));
  ok(callers.length > 0,
    `${action} is credited from ${callers.map(({ p }) => p.slice(ROOT.length + 8)).join(", ") || "NOWHERE — the catalogue prices it and no code path awards it"}`);
}

// The priced catalogue and the claimable set must not drift apart either: an
// action worth points that nothing can claim is the same defect one level up.
const pricedBlock = /const ACTION_POINTS[\s\S]*?\n};/.exec(gamSrc)?.[0] ?? "";
const priced = [...pricedBlock.matchAll(/^\s{2}([a-z_0-9]+):\s*\d+,/gm)].map((m) => m[1]);
const claimBlock = /const CLAIMABLE_ACTIONS[\s\S]*?\]\);/.exec(gamSrc)?.[0] ?? "";
const claimable = [...claimBlock.matchAll(/"([a-z_0-9]+)"/g)].map((m) => m[1]);
const derivedBlock = /const DERIVED_ACTIONS[\s\S]*?\]\);/.exec(gamSrc)?.[0] ?? "";
const derived = [...derivedBlock.matchAll(/"([a-z_0-9]+)"/g)].map((m) => m[1]);
ok(priced.length > 0 && claimable.length > 0, `catalogue read: ${priced.length} priced, ${claimable.length} claimable, ${derived.length} derived`);
const orphanPriced = priced.filter((a) => !claimable.includes(a) && !derived.includes(a));
ok(orphanPriced.length === 0,
  `every priced action is either claimable or derived${orphanPriced.length ? ` — orphaned: ${orphanPriced.join(", ")}` : ""}`);
const unpricedClaimable = claimable.filter((a) => !priced.includes(a));
ok(unpricedClaimable.length === 0,
  `every claimable action has a price${unpricedClaimable.length ? ` — unpriced: ${unpricedClaimable.join(", ")}` : ""}`);
ok(declared.every((a) => claimable.includes(a)),
  "every auto-credited action is one verifyClaim can actually verify");

console.log("\n=== 1b. the README's point table is the catalogue, not a story about it ===");
{
  // README headline numbers have drifted before, always in the flattering
  // direction (SOAR playbooks read "400+" against an actual 52). A point table
  // an operator reads to decide what to prioritise is the same hazard, so it is
  // recomputed from ACTION_POINTS rather than pinned as a copy.
  const priceOf = Object.fromEntries(
    [...pricedBlock.matchAll(/^\s{2}([a-z_0-9]+):\s*(\d+),/gm)].map((m) => [m[1], Number(m[2])]));
  const readme = readFileSync(join(ROOT, "README.md"), "utf8");
  const claimed = [...readme.matchAll(/`([a-z_0-9]+)`\s*—\s*(\d+)/g)]
    .filter((m) => m[1] in priceOf)
    .map((m) => ({ action: m[1], points: Number(m[2]) }));
  ok(claimed.length >= 6, `README prices ${claimed.length} action(s) by name`);
  const wrong = claimed.filter((c) => priceOf[c.action] !== c.points);
  ok(wrong.length === 0,
    `every point value README states is the catalogue's${wrong.length
      ? ` — ${wrong.map((c) => `${c.action}: README ${c.points}, code ${priceOf[c.action]}`).join("; ")}`
      : ""}`);
  // Every action the product credits by itself has to be findable by an analyst
  // reading the front door, or the incentive it creates is invisible.
  const missing = declared.filter((a) => !claimed.some((c) => c.action === a));
  ok(missing.length === 0,
    `README names every auto-credited action${missing.length ? ` — missing: ${missing.join(", ")}` : ""}`);
}

// ── 2. Live: the work moves the score, once ───────────────────────────────────

if (!requireLiveDb("gamification credit for real work")) {
  console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed  (source half only)`);
  if (failures.length) for (const f of failures) console.log(`   - ${f}`);
  process.exit(failed > 0 ? 1 : 0);
}

const { db } = await import("../server/db");
const { sql } = await import("drizzle-orm");
const { ensureCaseTables } = await import("../server/caseRoutes");
const { ensureTables, recordVerifiedAction, verifyClaim } = await import("../server/socGamificationRoutes");
const { purgeTenantVia } = await import("./_tenant-cleanup");

const TENANT = `gamcredit-${Date.now()}-${randomUUID().slice(0, 8)}`;
const exec = async (text: string) => { await db.execute(sql.raw(text)); };
const rows = async (q: ReturnType<typeof sql>): Promise<any[]> => ((await db.execute(q)).rows ?? []) as any[];

async function main(): Promise<void> {
  await ensureCaseTables();
  await ensureTables();
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, ${TENANT}, ${`${TENANT}@gam.test`}) ON CONFLICT DO NOTHING`);
  const CLOSER = randomUUID(), BYSTANDER = randomUUID();
  for (const [u, tag] of [[CLOSER, "closer"], [BYSTANDER, "bystander"]] as const) {
    await db.execute(sql`INSERT INTO users (id, email, tenant_id) VALUES (${u}, ${`${TENANT}-${tag}@gam.test`}, ${TENANT}) ON CONFLICT DO NOTHING`);
  }

  const caseId = randomUUID();
  await db.execute(sql`
    INSERT INTO cases (id, tenant_id, title, status, priority, severity, assigned_to, closed_by, closed_at, created_at, updated_at)
    VALUES (${caseId}, ${TENANT}, 'ransomware on FIN-03', 'resolved', 'critical', 'critical',
            ${CLOSER}, ${CLOSER}, NOW(), NOW() - INTERVAL '3 hours', NOW())`);

  console.log("\n=== 2. closing a case is worth what the catalogue says ===");
  const verdict = await verifyClaim("case_resolved" as any, caseId, CLOSER, TENANT);
  ok(verdict.ok, `the case's own record verifies the closer  [${verdict.ok ? verdict.evidence : verdict.reason}]`);
  ok(verdict.ok && Math.round(verdict.mttrMinutes ?? 0) === 180,
    `…and MTTR comes from the case's own clock, not a request body  [${verdict.ok ? Math.round(verdict.mttrMinutes ?? -1) : "n/a"} min]`);

  const first: any = await recordVerifiedAction(TENANT, CLOSER, "case_resolved" as any, caseId);
  ok(first.awarded === true, `the award lands  [${first.awarded ? "awarded" : first.reason}]`);
  // 15 for the case + 10 for an MTTR under 30… no: 180 minutes earns no speed
  // bonus, so the points are exactly the catalogue's. Asserting the number
  // rather than ">0" is the difference between pinning the price and pinning
  // that something happened.
  ok(first.pointsEarned === 15, `…worth exactly the catalogue's 15 points  [${first.pointsEarned}]`);
  const after = (await rows(sql`
    SELECT score, cases_resolved, mttr_sample_count, mean_time_to_resolve
      FROM soc_analyst_metrics WHERE tenant_id = ${TENANT} AND user_id = ${CLOSER} AND period_type = 'all_time'`))[0];
  ok(Number(after?.score) === 15, `…and the analyst's score is 15  [${after?.score}]`);
  ok(Number(after?.cases_resolved) === 1, `…with the cases-resolved counter at 1  [${after?.cases_resolved}]`);
  ok(Math.round(Number(after?.mean_time_to_resolve)) === 180,
    `…and the case's 3 hours folded into their mean time to resolve  [${after?.mean_time_to_resolve}]`);

  console.log("\n=== 3. the same work cannot be paid twice ===");
  const second: any = await recordVerifiedAction(TENANT, CLOSER, "case_resolved" as any, caseId);
  ok(second.awarded === true && second.duplicate === true,
    `a second credit for the same case is a duplicate, not more points  [${second.awarded ? (second.duplicate ? "duplicate" : "PAID AGAIN") : second.reason}]`);
  const afterTwice = (await rows(sql`
    SELECT score, cases_resolved FROM soc_analyst_metrics
     WHERE tenant_id = ${TENANT} AND user_id = ${CLOSER} AND period_type = 'all_time'`))[0];
  ok(Number(afterTwice?.score) === 15, `…the score did not move  [${afterTwice?.score}]`);
  ok(Number(afterTwice?.cases_resolved) === 1, `…nor the counter  [${afterTwice?.cases_resolved}]`);

  console.log("\n=== 4. points follow the record, not the asking ===");
  const bystander: any = await recordVerifiedAction(TENANT, BYSTANDER, "case_resolved" as any, caseId);
  ok(bystander.awarded === false,
    `somebody who did not close it earns nothing  [${bystander.awarded ? "PAID ANYWAY" : bystander.reason}]`);
  const bystanderRow = (await rows(sql`
    SELECT count(*)::int AS n FROM soc_analyst_metrics WHERE tenant_id = ${TENANT} AND user_id = ${BYSTANDER}`))[0];
  ok(Number(bystanderRow?.n) === 0, "…and no metrics row was even created for them");

  const other = `${TENANT}-other`;
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${other}, ${other}, ${`${other}@gam.test`}) ON CONFLICT DO NOTHING`);
  const across: any = await recordVerifiedAction(other, CLOSER, "case_resolved" as any, caseId);
  ok(across.awarded === false && across.notFound === true,
    `a case in another workspace is not found, not credited  [${across.awarded ? "PAID ANYWAY" : across.reason}]`);

  console.log("\n=== 5. an open case is not finished work ===");
  const openCase = randomUUID();
  await db.execute(sql`
    INSERT INTO cases (id, tenant_id, title, status, priority, severity, assigned_to, created_at, updated_at)
    VALUES (${openCase}, ${TENANT}, 'still being worked', 'in_progress', 'high', 'high', ${CLOSER}, NOW(), NOW())`);
  const openClaim: any = await recordVerifiedAction(TENANT, CLOSER, "case_resolved" as any, openCase);
  ok(openClaim.awarded === false,
    `an in-progress case earns nothing however it is claimed  [${openClaim.awarded ? "PAID ANYWAY" : openClaim.reason}]`);

  // An automated close (the ticket sync, the sweeper) stamps no closed_by and
  // writes no status_change by a person — nobody did it, so nobody is paid.
  const autoCase = randomUUID();
  await db.execute(sql`
    INSERT INTO cases (id, tenant_id, title, status, priority, severity, assigned_to, closed_by, closed_at, created_at, updated_at)
    VALUES (${autoCase}, ${TENANT}, 'closed by the ticket sync', 'closed', 'medium', 'medium', ${CLOSER}, NULL, NOW(), NOW() - INTERVAL '1 hour', NOW())`);
  const autoClaim: any = await recordVerifiedAction(TENANT, CLOSER, "case_resolved" as any, autoCase);
  ok(autoClaim.awarded === false,
    `being assigned a case an automation closed is not doing the work  [${autoClaim.awarded ? "PAID ANYWAY" : autoClaim.reason}]`);

  // …but the timeline IS evidence. Cases closed before closed_by was stamped —
  // and the shared applyCaseStatusChange path — leave a status_change row naming
  // the actor, and that branch has to actually work rather than merely exist.
  const timelineCase = randomUUID();
  await db.execute(sql`
    INSERT INTO cases (id, tenant_id, title, status, priority, severity, assigned_to, closed_by, closed_at, created_at, updated_at)
    VALUES (${timelineCase}, ${TENANT}, 'closed before closed_by existed', 'resolved', 'high', 'high', NULL, NULL, NOW(), NOW() - INTERVAL '2 hours', NOW())`);
  await db.execute(sql`
    INSERT INTO case_activities (id, case_id, tenant_id, activity_type, content, old_value, new_value, performed_by, created_at)
    VALUES (${randomUUID()}, ${timelineCase}, ${TENANT}, 'status_change', 'Status changed from open to resolved', 'open', 'resolved', ${CLOSER}, NOW())`);
  const viaTimeline: any = await recordVerifiedAction(TENANT, CLOSER, "case_resolved" as any, timelineCase);
  ok(viaTimeline.awarded === true && viaTimeline.duplicate === false,
    `the chain-of-custody timeline is evidence too, not just closed_by  [${viaTimeline.awarded ? (viaTimeline.duplicate ? "DUPLICATE" : viaTimeline.verdict.evidence) : viaTimeline.reason}]`);
  const viaTimelineOther: any = await recordVerifiedAction(TENANT, BYSTANDER, "case_resolved" as any, timelineCase);
  ok(viaTimelineOther.awarded === false,
    `…and it names ONE actor, so the other analyst still earns nothing  [${viaTimelineOther.awarded ? "PAID ANYWAY" : viaTimelineOther.reason}]`);

  console.log("\n=== 6. nothing is left behind ===");
  await db.execute(sql`DELETE FROM soc_scored_actions WHERE tenant_id = ${TENANT}`).catch(() => {});
  await db.execute(sql`DELETE FROM soc_analyst_metrics WHERE tenant_id = ${TENANT}`).catch(() => {});
  await db.execute(sql`DELETE FROM soc_achievements WHERE tenant_id = ${TENANT}`).catch(() => {});
  await purgeTenantVia(exec, TENANT);
  await purgeTenantVia(exec, other);
  const left = await rows(sql`SELECT count(*)::int AS n FROM cases WHERE tenant_id IN (${TENANT}, ${other})`);
  ok(Number(left[0]?.n ?? -1) === 0, "every case this gate created is gone");
}

main()
  .then(() => {
    console.log(`\n${failed === 0 ? "✅" : "❌"} gamification-credits-real-work: ${passed} passed, ${failed} failed`);
    if (failures.length) for (const f of failures) console.log(`   - ${f}`);
    process.exit(failed > 0 ? 1 : 0);
  })
  .catch(async (err) => {
    console.error("SUITE ERROR:", err?.message ?? err);
    try {
      await db.execute(sql`DELETE FROM soc_scored_actions WHERE tenant_id = ${TENANT}`);
      await db.execute(sql`DELETE FROM soc_analyst_metrics WHERE tenant_id = ${TENANT}`);
      await purgeTenantVia(exec, TENANT);
      await purgeTenantVia(exec, `${TENANT}-other`);
    } catch { /* best effort */ }
    process.exit(1);
  });
