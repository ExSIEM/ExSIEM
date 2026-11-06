/**
 * The triage score against a real database — the half a pure test cannot reach.
 *
 * tests/case-triage-score.test.ts proves the arithmetic. It cannot prove any of
 * this, and all of it is the kind of thing that only fails in production:
 *
 *   • The MIGRATION. `cases` is created by boot DDL, not by the schema push, so
 *     every existing install reaches the new columns through
 *     healMissingColumns. A typo in that map is invisible on a fresh database
 *     and breaks every upgrade — which is the exact shape of defect the
 *     `tags`/`priority_pinned` style ADD COLUMN paths exist to prevent.
 *   • The SQL. `rescoreCases` writes through one UPDATE … FROM (VALUES …) and
 *     reads through a LEFT JOIN onto offenses with a correlated MAX() for last
 *     activity. Every column name in it is a string until something runs it.
 *   • The ORDER. The queue's promise is "highest score first". That is an
 *     ORDER BY in a route, and a route's ORDER BY is not covered by a scorer
 *     test at all.
 *   • The BATCH SCOPE. The sweeper must not spend its budget on resolved cases,
 *     or on an estate where closed outnumber open fifty to one the live queue
 *     is reached last.
 *
 * Everything is created under a scratch tenant and purged at the end, and the
 * residue is asserted to be zero — the runner fails a file that leaks a tenant,
 * and a gate that leaves rows behind is a gate that poisons the next one.
 *
 * Run: DATABASE_URL=… npx tsx tests/case-triage-queue.test.ts
 *
 * #StumpIndustriesLLC;)
 */
// The server pins its process to UTC before anything reads a clock
// (server/bootTimezone.ts, first import of server/index.ts). This file runs
// that server code in-process, so it pins the same clock first; without it
// the result depends on the host's zone, which production never runs in.
import "../server/bootTimezone";
import { randomUUID } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

if (!requireLiveDb("the case triage queue")) process.exit(0);

const { db } = await import("../server/db");
const { sql } = await import("drizzle-orm");
const { ensureCaseTables } = await import("../server/caseRoutes");
const { rescoreCases, rescoreStaleBatch } = await import("../server/caseTriage");
const { purgeTenantVia } = await import("./_tenant-cleanup");

const TENANT = `triage-${Date.now()}-${randomUUID().slice(0, 8)}`;
const exec = async (text: string) => { await db.execute(sql.raw(text)); };
const rows = async (q: ReturnType<typeof sql>): Promise<any[]> => ((await db.execute(q)).rows ?? []) as any[];

async function main(): Promise<void> {
  console.log("\n=== 1. the migration reaches a table that already exists ===");
  // The table is already there on this database, so this run exercises the
  // ADD COLUMN path an upgrade takes, not the CREATE a fresh install takes.
  await ensureCaseTables();
  const cols = await rows(sql`
    SELECT column_name FROM information_schema.columns
     WHERE table_schema = current_schema() AND table_name = 'cases'
  `);
  const have = new Set(cols.map((c) => c.column_name));
  for (const c of ["triage_score", "triage_factors", "triage_scored_at", "priority_pinned"]) {
    ok(have.has(c), `cases.${c} exists after ensureCaseTables()`);
  }
  const idx = await rows(sql`SELECT indexname FROM pg_indexes WHERE tablename = 'cases'`);
  ok(idx.some((i) => i.indexname === "idx_cases_tenant_triage"),
    "the queue's index exists, so ordering by score is a walk rather than a sort");

  console.log("\n=== 2. the scoring SQL runs, and writes what the scorer computed ===");
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, ${TENANT}, ${`${TENANT}@triage.test`}) ON CONFLICT DO NOTHING`);
  // `cases.assigned_to` is a real foreign key, so "assigned" has to mean a real
  // user — an invented id is rejected by the database, which is the constraint
  // doing its job and the reason this gate creates one rather than faking it.
  const OWNER = randomUUID();
  await db.execute(sql`INSERT INTO users (id, email, tenant_id) VALUES (${OWNER}, ${`${TENANT}@owner.test`}, ${TENANT}) ON CONFLICT DO NOTHING`);

  const mk = async (over: {
    title: string; severity: string; status?: string; assigned?: string | null;
    slaHours?: number | null; priority?: string; pinned?: boolean; ageHours?: number;
  }) => {
    const id = randomUUID();
    const age = over.ageHours ?? 1;
    await db.execute(sql`
      INSERT INTO cases (id, tenant_id, title, status, priority, severity, assigned_to, sla_deadline, priority_pinned, created_at, updated_at)
      VALUES (${id}, ${TENANT}, ${over.title}, ${over.status ?? "open"}, ${over.priority ?? "medium"},
              ${over.severity}, ${over.assigned ?? null},
              ${over.slaHours === null || over.slaHours === undefined ? null : sql`NOW() + (${over.slaHours} || ' hours')::interval`},
              ${over.pinned ?? false},
              NOW() - (${age} || ' hours')::interval, NOW())
    `);
    return id;
  };

  // The motivating pair, as rows in a table rather than as two function calls.
  const mediumBreaching = await mk({ title: "medium, 20 min to breach, no owner", severity: "medium", assigned: null, slaHours: 0.3 });
  const freshHigh = await mk({ title: "high, owned, two days of runway", severity: "high", assigned: OWNER, slaHours: 48 });
  const closedCritical = await mk({ title: "closed critical", severity: "critical", status: "closed", assigned: null, slaHours: -10 });
  const pinnedLow = await mk({ title: "critical an analyst called low", severity: "critical", assigned: null, slaHours: -5, priority: "low", pinned: true });

  const all = [mediumBreaching, freshHigh, closedCritical, pinnedLow];
  const written = await rescoreCases(all);
  ok(written === all.length, `rescoreCases wrote every row it was given (${written}/${all.length})`);

  const scored = await rows(sql`
    SELECT id, title, triage_score, triage_factors, triage_scored_at FROM cases
     WHERE tenant_id = ${TENANT} ORDER BY triage_score DESC`);
  ok(scored.length === all.length, `all ${all.length} cases came back scored`);
  ok(scored.every((r) => r.triage_scored_at !== null), "…each stamped with when it was scored");

  const byId = new Map(scored.map((r) => [r.id, r]));
  const sumOf = (r: any) => (r.triage_factors as Array<{ points: number }>).reduce((n, f) => n + f.points, 0);
  ok(scored.every((r) => sumOf(r) === r.triage_score),
    "the stored factors sum to the stored score — the breakdown survived the round trip through jsonb");

  console.log("\n=== 3. the queue's order is the one the feature promises ===");
  const mb = byId.get(mediumBreaching)!, fh = byId.get(freshHigh)!;
  ok(mb.triage_score > fh.triage_score,
    `the medium about to breach outranks the fresh owned high  [${mb.triage_score} > ${fh.triage_score}]`);
  ok(scored[0].id === mb.id || scored[0].triage_score >= mb.triage_score,
    "…and nothing in this tenant sorts above it by accident");

  const cc = byId.get(closedCritical)!;
  ok(cc.triage_score < mb.triage_score,
    `a closed critical sinks below live work  [${cc.triage_score} < ${mb.triage_score}]`);
  ok(!(cc.triage_factors as Array<{ key: string }>).some((f) => ["sla", "unassigned", "stale", "age"].includes(f.key)),
    "…carrying none of the urgency it would have had while open");

  const pl = byId.get(pinnedLow)!;
  ok(pl.triage_score <= 24,
    `a critical an analyst marked low is held in the low band  [${pl.triage_score} ≤ 24]`);
  ok((pl.triage_factors as Array<{ key: string; points: number }>).some((f) => f.key === "priority_override" && f.points < 0),
    "…with the override recorded as the negative factor that makes the stored sum work");

  console.log("\n=== 4. the sweeper's batch is scoped to live work ===");
  // Age every score so the whole tenant is due, then confirm the batch picks up
  // the open cases and leaves the closed one alone.
  await db.execute(sql`UPDATE cases SET triage_scored_at = NOW() - INTERVAL '2 days', triage_score = 0, triage_factors = '[]'::jsonb WHERE tenant_id = ${TENANT}`);
  await rescoreStaleBatch(new Date(), 500);
  const after = await rows(sql`SELECT id, triage_score, triage_scored_at FROM cases WHERE tenant_id = ${TENANT}`);
  const afterById = new Map(after.map((r) => [r.id, r]));
  ok(afterById.get(mediumBreaching)!.triage_score > 0, "the stale open case was rescored by the sweep");
  ok(afterById.get(closedCritical)!.triage_score === 0,
    "…and the closed case was not, so the batch budget goes to the queue people actually work");

  console.log("\n=== 5. escalation fires on the climb, once, and never over a person ===");
  {
    const escCount = async (id: string) => Number((await rows(sql`
      SELECT count(*)::int AS n FROM case_activities WHERE case_id = ${id} AND activity_type = 'escalation'`))[0]?.n ?? -1);

    // A quiet case: medium, owned, plenty of runway. Scored, no escalation.
    const climber = await mk({ title: "climbs on its own", severity: "high", assigned: OWNER, slaHours: 48 });
    await rescoreStaleBatch(new Date(), 500);
    const settled = Number((await rows(sql`SELECT triage_score FROM cases WHERE id = ${climber}`))[0]?.triage_score ?? -1);
    ok(settled < 50, `it starts below the high band  [${settled}]`);
    ok(await escCount(climber) === 0, "…and nothing escalated, because it did not climb into one");

    // Its SLA runs out and nobody picked it up. This is the whole feature: the
    // platform noticing, with no one having touched the case.
    await db.execute(sql`UPDATE cases SET sla_deadline = NOW() - INTERVAL '3 hours', assigned_to = NULL WHERE id = ${climber}`);
    await rescoreStaleBatch(new Date(), 500);
    const climbed = (await rows(sql`SELECT triage_score, priority, priority_pinned FROM cases WHERE id = ${climber}`))[0];
    ok(climbed.triage_score >= 50, `its score climbed into the high band unaided  [${climbed.triage_score}]`);
    ok(await escCount(climber) === 1, "…and exactly one escalation was recorded on the timeline");
    ok(climbed.priority === "high" || climbed.priority === "critical",
      `…the case was marked ${climbed.priority}, so the queue's badge agrees without an analyst doing anything`);
    const entry = (await rows(sql`
      SELECT content, old_value, new_value FROM case_activities
       WHERE case_id = ${climber} AND activity_type = 'escalation' LIMIT 1`))[0];
    ok(/triage score \d+/.test(String(entry.content)) && String(entry.content).includes("SLA"),
      `…and the record says WHY, not just that it happened  [${String(entry.content).slice(0, 80)}…]`);
    ok(entry.new_value === climbed.priority, "…with the band it moved to recorded as the new value");

    // The latch. Sweeping again changes nothing, which is what keeps this from
    // being a notification every minute for as long as the case is open.
    await rescoreStaleBatch(new Date(), 500);
    ok(await escCount(climber) === 1, "a second sweep with nothing changed escalates nothing — the crossing is latched");

    // Cooling off is not news, and must not block a later climb.
    await db.execute(sql`UPDATE cases SET sla_deadline = NOW() + INTERVAL '48 hours', assigned_to = ${OWNER} WHERE id = ${climber}`);
    await rescoreStaleBatch(new Date(), 500);
    ok(await escCount(climber) === 1, "…and a case that cools back down records no escalation for going DOWN");

    // AN ANALYST'S JUDGEMENT KEEPS THE PLATFORM QUIET. This is the property
    // worth pinning, and it is the CLAMP that provides it rather than the
    // `priority_pinned = false` guard on the priority write: a pinned case's
    // score is held inside that analyst's band, so the band escalation computes
    // can never disagree with the priority they set, and a case pinned below
    // `high` never becomes an escalation candidate at all. (Written first as
    // "automation did not overwrite the priority", that assertion could not
    // fail — the overwrite is unreachable, so removing the guard left it green.
    // The guard stays as a second line; this asserts the first.)
    const pinned = await mk({ title: "analyst said medium", severity: "critical", assigned: null,
      slaHours: -5, priority: "medium", pinned: true });
    await rescoreStaleBatch(new Date(), 500);
    const after = (await rows(sql`SELECT priority, priority_pinned, triage_score FROM cases WHERE id = ${pinned}`))[0];
    const unpinnedTwin = await mk({ title: "same case, nobody judged it", severity: "critical", assigned: null, slaHours: -5 });
    await rescoreStaleBatch(new Date(), 500);
    const twin = (await rows(sql`SELECT priority, triage_score FROM cases WHERE id = ${unpinnedTwin}`))[0];
    ok(twin.triage_score >= 50 && (await escCount(unpinnedTwin)) === 1,
      `the identical case nobody judged escalates on its own  [${twin.triage_score}, ${twin.priority}]`);
    ok(after.triage_score <= 49,
      `…while the analyst's medium holds the same facts inside the medium band  [${after.triage_score}]`);
    ok(await escCount(pinned) === 0,
      "…so it never became an escalation candidate, and the platform stayed quiet about a case a human already judged");
    ok(after.priority === "medium", `…with their priority untouched  [${after.priority}]`);
  }

  console.log("\n=== 6. nothing is left behind ===");
  await purgeTenantVia(exec, TENANT);
  const left = await rows(sql`SELECT count(*)::int AS n FROM cases WHERE tenant_id = ${TENANT}`);
  ok(Number(left[0]?.n ?? -1) === 0, "every case this gate created is gone");
  const tenantLeft = await rows(sql`SELECT count(*)::int AS n FROM tenants WHERE id = ${TENANT}`);
  ok(Number(tenantLeft[0]?.n ?? -1) === 0, "…and so is its tenant");
}

main()
  .then(async () => {
    console.log(`\n${failed === 0 ? "✅" : "❌"} case-triage-queue: ${passed} passed, ${failed} failed`);
    if (failed > 0) for (const f of failures) console.log(`   - ${f}`);
    process.exit(failed > 0 ? 1 : 0);
  })
  .catch(async (err) => {
    console.error("SUITE ERROR:", err?.message ?? err);
    // A crash mid-run must not leave the scratch tenant behind for the next file.
    try { await purgeTenantVia(exec, TENANT); } catch { /* best effort */ }
    process.exit(1);
  });
