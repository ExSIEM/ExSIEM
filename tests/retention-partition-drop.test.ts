/**
 * DROP PARTITION retention refuses every partition it is not certain about.
 *
 * WHY THIS GATE EXISTS. `dropExpiredLogPartitions` is the one retention path
 * that is irreversible and TENANT-BLIND: a partition is a day of every tenant's
 * logs, and `DROP TABLE` takes the whole day in one catalog operation with no
 * per-row predicate to save anyone. The batched row delete it replaces applies
 * legal hold, the auto-delete opt-in, the warm-tier clamp and the open-offense
 * check per ROW. So every one of those rules has to be re-applied per PARTITION
 * before the drop, and a bug here is not "some rows survived that should not" —
 * it is a tenant under legal hold losing a day of evidence, permanently.
 *
 * The refusals are therefore what this gate spends its assertions on. Each case
 * builds a partition that differs from the droppable one in exactly ONE way, so
 * a refusal can only be attributed to the rule under test:
 *
 *   1. expired for every purgeable tenant, nothing else in it   → DROPPED
 *   2. …but one row belongs to a tenant under legal hold        → kept
 *   3. …but one row belongs to a tenant with auto-delete off    → kept
 *   4. …but one row has a NULL tenant_id (owner unknowable)     → kept
 *   5. …but one row belongs to a tenant id that does not exist  → kept
 *   6. …but one row is evidence of a still-open offense         → kept
 *   7. …but the day is not yet past the cutoff                  → kept
 *   8. the DEFAULT partition (late / far-future rows)           → never dropped
 *
 * And two facts about a drop that does happen: the log_offense_mapping rows for
 * that day are removed (the partition has no FK to cascade for them), and a
 * CLOSED offense does not protect a day — only an open investigation does.
 *
 * RED-PROOF: in server/retentionEngine.ts delete the `WHERE tenant_id IS NULL OR
 * tenant_id <> ALL(...)` probe (rule 2) and cases 2-5 go red together — the
 * legal-hold, opt-out, NULL-tenant and unknown-tenant days are all dropped.
 * Delete the open-offense probe and case 6 goes red on its own.
 *
 * Runs against a live PostgreSQL. It builds its OWN partitioned table
 * (`sec_logs_partdrop_<run>`) rather than touching `security_logs`, so it is
 * safe beside every other suite and needs no ALLOW_DESTRUCTIVE opt-in.
 *
 * #StumpIndustriesLLC;)
 */
import { randomBytes } from "node:crypto";
import pg from "pg";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("retention-partition-drop: DATABASE_URL is not set — this gate needs a live PostgreSQL.");
  process.exit(1);
}

const RUN = randomBytes(4).toString("hex");
const TABLE = `sec_logs_partdrop_${RUN}`;
const T_OK = `t-ok-${RUN}`;          // purgeable: auto-delete on, no hold
const T_HOLD = `t-hold-${RUN}`;      // legal hold
const T_NOAUTO = `t-noauto-${RUN}`;  // auto-delete off
const T_GHOST = `t-ghost-${RUN}`;    // never inserted into tenants

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const client = new pg.Client({ connectionString: DATABASE_URL });

/** A day partition named the way the engine's NAME_RE requires. */
function dayName(d: Date): string {
  const p = (n: number) => String(n).padStart(2, "0");
  return `${TABLE}_${d.getUTCFullYear()}_${p(d.getUTCMonth() + 1)}_${p(d.getUTCDate())}`;
}
function iso(d: Date): string { return d.toISOString().slice(0, 19).replace("T", " "); }
function daysAgo(n: number): Date {
  const d = new Date(Date.UTC(2026, 5, 15, 0, 0, 0));
  d.setUTCDate(d.getUTCDate() - n);
  return d;
}
const NOW = new Date(Date.UTC(2026, 5, 15, 12, 0, 0));

async function makeDay(d: Date): Promise<string> {
  const name = dayName(d);
  const to = new Date(d.getTime() + 24 * 3600 * 1000);
  await client.query(
    `CREATE TABLE ${name} PARTITION OF ${TABLE} FOR VALUES FROM ('${iso(d)}') TO ('${iso(to)}')`);
  return name;
}
async function addLog(id: string, tenantId: string | null, ts: Date) {
  await client.query(
    `INSERT INTO ${TABLE} (id, tenant_id, timestamp, message) VALUES ($1, $2, $3, $4)`,
    [id, tenantId, ts.toISOString(), `partdrop gate ${RUN}`]);
}
async function partitionExists(name: string): Promise<boolean> {
  const r = await client.query(`SELECT to_regclass($1) AS oid`, [`public.${name}`]);
  return r.rows[0]?.oid != null;
}

async function main() {
  await client.connect();
  console.log(`\n=== building a partitioned ${TABLE} with tenants and policies (run ${RUN}) ===`);

  // A stand-in for security_logs carrying only the columns the drop path reads.
  await client.query(`
    CREATE TABLE ${TABLE} (
      id varchar NOT NULL,
      tenant_id varchar,
      timestamp timestamp NOT NULL,
      message text,
      PRIMARY KEY (id, timestamp)
    ) PARTITION BY RANGE (timestamp)`);
  await client.query(`CREATE TABLE ${TABLE}_default PARTITION OF ${TABLE} DEFAULT`);

  await client.query(
    `INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$5),($3,$4,$6),($7,$8,$9)
     ON CONFLICT (id) DO NOTHING`,
    [T_OK, `PartDrop OK ${RUN}`, T_HOLD, `PartDrop Hold ${RUN}`,
     `${T_OK}@example.test`, `${T_HOLD}@example.test`,
     T_NOAUTO, `PartDrop NoAuto ${RUN}`, `${T_NOAUTO}@example.test`]);

  // 30-day logs / 7-day warm → cutoff is 30 days back (the OLDER of the two).
  await client.query(
    `INSERT INTO retention_policies (name, tenant_id, log_retention_days, warm_retention_days, auto_delete_enabled, compliance_mode)
     VALUES ($1,$2,30,7,true,NULL), ($3,$4,30,7,true,'legal_hold'), ($5,$6,30,7,false,NULL)`,
    [`p-ok-${RUN}`, T_OK, `p-hold-${RUN}`, T_HOLD, `p-noauto-${RUN}`, T_NOAUTO]);

  const { dropExpiredLogPartitions } = await import("../server/retentionEngine");

  // ── Each day differs from the droppable one in exactly one way ──
  const dDrop   = daysAgo(60), dHold = daysAgo(61), dNoAuto = daysAgo(62);
  const dNull   = daysAgo(63), dGhost = daysAgo(64), dOpen  = daysAgo(65);
  const dClosed = daysAgo(66), dRecent = daysAgo(3);

  const nDrop = await makeDay(dDrop);
  await addLog(`l-drop-a-${RUN}`, T_OK, dDrop);
  await addLog(`l-drop-b-${RUN}`, T_OK, dDrop);

  const nHold = await makeDay(dHold);
  await addLog(`l-hold-ok-${RUN}`, T_OK, dHold);
  await addLog(`l-hold-x-${RUN}`, T_HOLD, dHold);

  const nNoAuto = await makeDay(dNoAuto);
  await addLog(`l-noauto-ok-${RUN}`, T_OK, dNoAuto);
  await addLog(`l-noauto-x-${RUN}`, T_NOAUTO, dNoAuto);

  const nNull = await makeDay(dNull);
  await addLog(`l-null-ok-${RUN}`, T_OK, dNull);
  await addLog(`l-null-x-${RUN}`, null, dNull);

  const nGhost = await makeDay(dGhost);
  await addLog(`l-ghost-ok-${RUN}`, T_OK, dGhost);
  await addLog(`l-ghost-x-${RUN}`, T_GHOST, dGhost);

  // Open-offense evidence, and the closed-offense control beside it.
  const nOpen = await makeDay(dOpen);
  await addLog(`l-open-${RUN}`, T_OK, dOpen);
  const nClosed = await makeDay(dClosed);
  await addLog(`l-closed-${RUN}`, T_OK, dClosed);

  const offOpen = `off-open-${RUN}`, offClosed = `off-closed-${RUN}`;
  await client.query(
    `INSERT INTO offenses (id, tenant_id, title, description, category, source, status, severity)
     VALUES ($1,$2,$3,$3,'test','partdrop-gate','investigating','high'),
            ($4,$5,$6,$6,'test','partdrop-gate','closed','high')`,
    [offOpen, T_OK, `PartDrop open ${RUN}`, offClosed, T_OK, `PartDrop closed ${RUN}`]);
  // log_offense_mapping.log_id has an FK to the REAL security_logs, so the two
  // evidence ids have to exist there for the mapping rows to be insertable. The
  // engine's open-offense probe still asks whether the id is in the PARTITION
  // under test (`EXISTS (SELECT 1 FROM <partition> l WHERE l.id = m.log_id)`),
  // which is what these assertions are about; the security_logs rows are only
  // there to satisfy the constraint, and are cleaned up at the end.
  for (const id of [`l-open-${RUN}`, `l-closed-${RUN}`]) {
    await client.query(
      `INSERT INTO security_logs (id, tenant_id, timestamp, level, source, category, message)
       VALUES ($1,$2,NOW(),'info','partdrop-gate','test',$3) ON CONFLICT DO NOTHING`,
      [id, T_OK, `partdrop gate ${RUN}`]);
  }
  await client.query(`INSERT INTO log_offense_mapping (log_id, offense_id) VALUES ($1,$2),($3,$4)`,
    [`l-open-${RUN}`, offOpen, `l-closed-${RUN}`, offClosed]);

  // A day well inside the 30-day window.
  const nRecent = await makeDay(dRecent);
  await addLog(`l-recent-${RUN}`, T_OK, dRecent);

  // A row that lands in DEFAULT (far future, no day partition covers it).
  await addLog(`l-default-${RUN}`, T_OK, new Date(Date.UTC(2030, 0, 1)));

  console.log("\n=== dropExpiredLogPartitions ===");
  const res = await dropExpiredLogPartitions({ table: TABLE, now: NOW });
  const droppedNames = res.dropped.map((d) => d.name);
  const skippedOf = (n: string) => res.skipped.find((s) => s.name === n)?.reason ?? "(not reported)";
  console.log(`  dropped: ${droppedNames.join(", ") || "(none)"}`);
  for (const s of res.skipped) console.log(`  kept ${s.name}: ${s.reason}`);

  ok(res.partitioned === true, "the table is recognised as partitioned");

  console.log("\n=== 1. a day expired for every purgeable tenant, holding nothing else, is dropped ===");
  ok(droppedNames.includes(nDrop), "the clean expired day is dropped");
  ok(!(await partitionExists(nDrop)), "…and the partition is really gone from the catalog");
  ok((res.dropped.find((d) => d.name === nDrop)?.estimatedRows ?? -1) >= 0,
    "…and the result reports an estimated row count for the audit trail");

  console.log("\n=== 2-5. a day holding ANY row that may not be purged is refused ===");
  for (const [name, why] of [
    [nHold, "a tenant under LEGAL HOLD"],
    [nNoAuto, "a tenant with auto-delete OFF"],
    [nNull, "a row with a NULL tenant_id (owner unknowable)"],
    [nGhost, "a tenant id that does not exist"],
  ] as Array<[string, string]>) {
    ok(!droppedNames.includes(name) && (await partitionExists(name)),
      `a day holding ${why} is KEPT — reason: ${skippedOf(name)}`);
  }
  const survived = await client.query(`SELECT count(*)::int AS n FROM ${TABLE} WHERE tenant_id = $1`, [T_HOLD]);
  ok(survived.rows[0].n === 1, "the held tenant's row is still there — a drop would have taken it with no per-row rule to save it");

  console.log("\n=== 6. a day holding evidence of a still-OPEN offense is refused; a CLOSED one does not protect ===");
  ok(!droppedNames.includes(nOpen) && (await partitionExists(nOpen)),
    `a day holding evidence of an open offense is KEPT — reason: ${skippedOf(nOpen)}`);
  ok(droppedNames.includes(nClosed),
    "…while a day whose only offense is CLOSED is dropped — otherwise one old offense pins a day forever");
  const mapGone = await client.query(`SELECT count(*)::int AS n FROM log_offense_mapping WHERE log_id = $1`, [`l-closed-${RUN}`]);
  ok(mapGone.rows[0].n === 0,
    "…and its log_offense_mapping rows are removed with it — a partition has no FK to cascade them, so they would dangle");
  const mapKept = await client.query(`SELECT count(*)::int AS n FROM log_offense_mapping WHERE log_id = $1`, [`l-open-${RUN}`]);
  ok(mapKept.rows[0].n === 1, "the open offense's mapping is untouched");

  console.log("\n=== 7-8. not-yet-expired days, and DEFAULT, are never dropped ===");
  ok(!droppedNames.includes(nRecent) && (await partitionExists(nRecent)),
    `a day inside the retention window is KEPT — reason: ${skippedOf(nRecent)}`);
  ok(!droppedNames.includes(`${TABLE}_default`) && (await partitionExists(`${TABLE}_default`)),
    "the DEFAULT partition is never dropped — late and far-future rows land there and it spans no bounded day");
  ok(/not a daily range partition/i.test(skippedOf(`${TABLE}_default`)),
    "…and it is reported as skipped with that reason rather than silently ignored");

  console.log("\n=== 9. nothing may be dropped when no tenant may be purged at all ===");
  await client.query(`UPDATE retention_policies SET auto_delete_enabled = false WHERE tenant_id = $1`, [T_OK]);
  const dOther = daysAgo(70);
  const nOther = await makeDay(dOther);
  await addLog(`l-other-${RUN}`, T_OK, dOther);
  const res2 = await dropExpiredLogPartitions({ table: TABLE, now: NOW });
  ok(res2.dropped.length === 0, "with auto-delete off for every tenant, NOTHING is dropped (the master opt-in gates the whole path)");
  ok(await partitionExists(nOther), "…and the expired day is still there");

  console.log("\n=== 10. a non-partitioned table is a no-op, not an error ===");
  const PLAIN = `sec_logs_plain_${RUN}`;
  await client.query(`CREATE TABLE ${PLAIN} (id varchar PRIMARY KEY, tenant_id varchar, timestamp timestamp)`);
  const res3 = await dropExpiredLogPartitions({ table: PLAIN, now: NOW });
  ok(res3.partitioned === false && res3.dropped.length === 0,
    "a plain table reports partitioned:false and drops nothing — the row delete is what handles it");
  await client.query(`DROP TABLE IF EXISTS ${PLAIN}`);
}

main()
  .then(async () => {
    await client.query(`DROP TABLE IF EXISTS ${TABLE} CASCADE`).catch(() => {});
    await client.query(`DELETE FROM log_offense_mapping WHERE log_id LIKE $1`, [`%-${RUN}`]).catch(() => {});
    await client.query(`DELETE FROM security_logs WHERE id LIKE $1`, [`%-${RUN}`]).catch(() => {});
    await client.query(`DELETE FROM offenses WHERE id LIKE $1`, [`%-${RUN}`]).catch(() => {});
    await client.query(`DELETE FROM retention_policies WHERE name LIKE $1`, [`%-${RUN}`]).catch(() => {});
    await client.query(`DELETE FROM tenants WHERE id LIKE $1`, [`%-${RUN}`]).catch(() => {});
    await client.end().catch(() => {});
    console.log(`\n${"═".repeat(51)}`);
    console.log(`  Retention partition drop: ${passed} passed, ${failed} failed`);
    console.log(`${"═".repeat(51)}`);
    if (failed) { console.log("\nFailures:"); for (const f of fails) console.log(`  - ${f}`); }
    console.log(failed
      ? "\n❌ A partition can be dropped that holds data someone may not delete."
      : "\n✅ A day is dropped only when every rule the row delete applies per row holds for the whole partition.");
    process.exit(failed ? 1 : 0);
  })
  .catch(async (e) => {
    console.error(e);
    await client.query(`DROP TABLE IF EXISTS ${TABLE} CASCADE`).catch(() => {});
    await client.end().catch(() => {});
    process.exit(1);
  });
