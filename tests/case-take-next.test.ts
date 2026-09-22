/**
 * "Give me the next case" must hand two analysts two DIFFERENT cases.
 *
 * The triage loop used to be: read the queue, pick a row, open it, find
 * assignment, choose yourself, confirm. Six interactions before any
 * investigation starts, every case, all day — and every one of those seconds
 * lands in the analyst's own mean-time-to-acknowledge, which this product
 * scores them on. takeNextCaseRow collapses that to one action.
 *
 * The thing that can quietly be wrong is the concurrency. A plain
 * `SELECT … ORDER BY … LIMIT 1` followed by an `UPDATE` reads correctly in
 * every single-user test and hands the SAME case to two analysts who press the
 * button at the same moment — one of them silently loses the work they just
 * started. `FOR UPDATE SKIP LOCKED` is what prevents it, and a test that only
 * ever calls the function once cannot tell the two apart.
 *
 * So the lock is exercised DETERMINISTICALLY rather than by racing: a held
 * transaction locks the top row, and the claim must step over it and take the
 * next one down. Racing two callers and hoping to catch the interleaving is how
 * a concurrency test passes on a fast machine and fails in production.
 *
 * This drives the exported statement itself, not a retyped copy — a concurrency
 * guarantee asserted against a paraphrase is a guarantee about the paraphrase.
 *
 * Run: DATABASE_URL=… npx tsx tests/case-take-next.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { randomUUID } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

if (!requireLiveDb("take-next case claiming")) process.exit(0);

const { db } = await import("../server/db");
const { sql } = await import("drizzle-orm");
const { ensureCaseTables, takeNextCaseRow } = await import("../server/caseRoutes");
const { rescoreCases } = await import("../server/caseTriage");
const { purgeTenantVia } = await import("./_tenant-cleanup");

const TENANT = `takenext-${Date.now()}-${randomUUID().slice(0, 8)}`;
const exec = async (text: string) => { await db.execute(sql.raw(text)); };
const rows = async (q: ReturnType<typeof sql>): Promise<any[]> => ((await db.execute(q)).rows ?? []) as any[];

async function main(): Promise<void> {
  await ensureCaseTables();
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, ${TENANT}, ${`${TENANT}@take.test`}) ON CONFLICT DO NOTHING`);
  const ANALYST_A = randomUUID(), ANALYST_B = randomUUID();
  for (const [u, tag] of [[ANALYST_A, "a"], [ANALYST_B, "b"]] as const) {
    await db.execute(sql`INSERT INTO users (id, email, tenant_id) VALUES (${u}, ${`${TENANT}-${tag}@take.test`}, ${TENANT}) ON CONFLICT DO NOTHING`);
  }

  const mk = async (title: string, severity: string, slaHours: number | null, assigned: string | null = null, status = "open") => {
    const id = randomUUID();
    await db.execute(sql`
      INSERT INTO cases (id, tenant_id, title, status, priority, severity, assigned_to, sla_deadline, created_at, updated_at)
      VALUES (${id}, ${TENANT}, ${title}, ${status}, 'medium', ${severity}, ${assigned},
              ${slaHours === null ? null : sql`NOW() + (${slaHours} || ' hours')::interval`}, NOW(), NOW())`);
    return id;
  };

  console.log("\n=== 1. it hands over the top of the queue, already assigned ===");
  const worst = await mk("critical, breached, nobody on it", "critical", -6);
  const middle = await mk("high, some runway", "high", 12);
  const mild = await mk("low, plenty of runway", "low", 96);
  const takenAlready = await mk("someone else is on this", "critical", -20, ANALYST_B);
  const closed = await mk("already finished", "critical", -30, null, "closed");
  await rescoreCases([worst, middle, mild, takenAlready, closed]);

  const first = await takeNextCaseRow(TENANT, ANALYST_A);
  ok(first?.id === worst, `the worst case is the one handed over  [${first?.title}]`);
  ok((first?.triage_score ?? 0) > 0, `…carrying its triage score  [${first?.triage_score}]`);
  const owner = (await rows(sql`SELECT assigned_to FROM cases WHERE id = ${worst}`))[0];
  ok(owner.assigned_to === ANALYST_A,
    "…and it is ALREADY theirs when it comes back — no second call to assign it");

  console.log("\n=== 2. it never takes work that is not waiting ===");
  const second = await takeNextCaseRow(TENANT, ANALYST_A);
  ok(second?.id === middle, `the next call moves down the queue  [${second?.title}]`);
  const third = await takeNextCaseRow(TENANT, ANALYST_A);
  ok(third?.id === mild, "…and down again");
  const fourth = await takeNextCaseRow(TENANT, ANALYST_A);
  ok(fourth === null, "…then reports an empty queue rather than an error");
  const stillB = (await rows(sql`SELECT assigned_to FROM cases WHERE id = ${takenAlready}`))[0];
  ok(stillB.assigned_to === ANALYST_B,
    "a case somebody else already owns was never taken from them, however bad it is");
  const closedRow = (await rows(sql`SELECT assigned_to FROM cases WHERE id = ${closed}`))[0];
  ok(closedRow.assigned_to === null, "…and a closed case is not work, so it was never handed out");

  console.log("\n=== 3. two analysts at the same moment get two different cases ===");
  // Deterministic rather than racy: hold a lock on the top row in one
  // transaction, and require the claim to step over it.
  const a = await mk("top of the queue", "critical", -8);
  const b = await mk("second in the queue", "high", -1);
  await rescoreCases([a, b]);
  const ranked = await rows(sql`SELECT id, triage_score FROM cases WHERE id IN (${a}, ${b}) ORDER BY triage_score DESC`);
  ok(ranked[0].id === a, `the two are ranked as expected  [${ranked[0].triage_score} > ${ranked[1].triage_score}]`);

  let claimedWhileLocked: string | null = null;
  await db.transaction(async (tx: any) => {
    // Analyst A's claim has the top row locked and not yet committed.
    await tx.execute(sql`SELECT id FROM cases WHERE id = ${a} FOR UPDATE`);
    // Analyst B presses the button in the same instant, on another connection.
    const got = await takeNextCaseRow(TENANT, ANALYST_B);
    claimedWhileLocked = got?.id ?? null;
  });
  ok(claimedWhileLocked === b,
    `the second analyst got the NEXT case, not the locked one — SKIP LOCKED is doing its job  [${claimedWhileLocked === b ? "second" : claimedWhileLocked === a ? "THE SAME CASE" : "nothing"}]`);
  const aOwner = (await rows(sql`SELECT assigned_to FROM cases WHERE id = ${a}`))[0];
  ok(aOwner.assigned_to === null,
    "…and the locked case was left untouched for the analyst whose transaction held it");

  console.log("\n=== 4. one tenant's queue is not another's ===");
  const OTHER = `${TENANT}-other`;
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${OTHER}, ${OTHER}, ${`${OTHER}@take.test`}) ON CONFLICT DO NOTHING`);
  const foreign = randomUUID();
  await db.execute(sql`
    INSERT INTO cases (id, tenant_id, title, status, priority, severity, assigned_to, created_at, updated_at)
    VALUES (${foreign}, ${OTHER}, 'another tenant''s critical', 'open', 'critical', 'critical', NULL, NOW(), NOW())`);
  await rescoreCases([foreign]);
  // Drain this tenant first — section 3 deliberately leaves the locked case
  // unassigned, so the queue is NOT empty at this point. Asserting "returns
  // null" without draining tests nothing about isolation; it just observes
  // that this tenant still had work.
  let drained = 0;
  while (await takeNextCaseRow(TENANT, ANALYST_A)) { if (++drained > 20) break; }
  const emptyHere = (await rows(sql`
    SELECT count(*)::int AS n FROM cases
     WHERE tenant_id = ${TENANT} AND assigned_to IS NULL AND status NOT IN ('resolved','closed')`))[0];
  ok(Number(emptyHere.n) === 0, `this tenant's queue is now genuinely empty (drained ${drained})`);
  const foreignWaiting = (await rows(sql`
    SELECT count(*)::int AS n FROM cases
     WHERE tenant_id = ${OTHER} AND assigned_to IS NULL AND status NOT IN ('resolved','closed')`))[0];
  ok(Number(foreignWaiting.n) === 1, "…while the other tenant has an unassigned critical waiting");

  const crossed = await takeNextCaseRow(TENANT, ANALYST_A);
  ok(crossed === null, "…and the claim still returns nothing rather than reaching across the tenant boundary");
  const foreignRow = (await rows(sql`SELECT assigned_to FROM cases WHERE id = ${foreign}`))[0];
  ok(foreignRow.assigned_to === null, "…leaving that tenant's case untouched");

  console.log("\n=== 5. nothing is left behind ===");
  await purgeTenantVia(exec, TENANT);
  await purgeTenantVia(exec, OTHER);
  const left = await rows(sql`SELECT count(*)::int AS n FROM cases WHERE tenant_id IN (${TENANT}, ${OTHER})`);
  ok(Number(left[0]?.n ?? -1) === 0, "every case this gate created is gone");
}

main()
  .then(async () => {
    console.log(`\n${failed === 0 ? "✅" : "❌"} case-take-next: ${passed} passed, ${failed} failed`);
    if (failed > 0) for (const f of failures) console.log(`   - ${f}`);
    process.exit(failed > 0 ? 1 : 0);
  })
  .catch(async (err) => {
    console.error("SUITE ERROR:", err?.message ?? err);
    try { await purgeTenantVia(exec, TENANT); await purgeTenantVia(exec, `${TENANT}-other`); } catch { /* best effort */ }
    process.exit(1);
  });
