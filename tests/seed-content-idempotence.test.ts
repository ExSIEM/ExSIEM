/**
 * B52-TEST-001 — boot-time seeding must not re-derive "unchanged" every start.
 *
 * `seedOutOfBoxRules` tops every tenant up to the full out-of-box library. It
 * did that by loading EVERY correlation rule of EVERY tenant into memory and
 * comparing each against the built-in definitions — work whose answer, in the
 * steady state, is "nothing to do". The cost is paid per boot and scales with
 * tenant count, and test tenants that nobody removed pushed the audit database
 * to 68 tenants and 112,526 rules: six figures of comparisons on every start,
 * before any of it was thrown away.
 *
 * A tenant now records the library fingerprint and rule count it was last
 * seeded with, and one aggregate answers "who needs work" for the whole
 * database. This test holds the two halves that have to be true together:
 * the skip must actually skip, and it must never skip a tenant that genuinely
 * needs content — a fast seeder that silently stops seeding is worse than a
 * slow one.
 */
if (!process.env.DATABASE_URL) {
  // "runs in the db-simulation CI job" was not true: no step names this file,
  // it runs through the unwired-gates catch-all. requireLiveDb fails CI rather
  // than reporting a pass for an exercise that did not happen.
  requireLiveDb("the content-seeding idempotence exercise");
  process.exit(0);
}
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { sql } from "drizzle-orm";
import { requireLiveDb } from "./_require-live-db";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string, detail?: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}${detail ? ` — ${detail}` : ""}`); }
}

const TENANT = "seed-idempotence-probe-tenant";

async function main() {
  const { db } = await import("../server/db");
  const { seedOutOfBoxRules } = await import("../server/outOfBoxRules");
  const { purgeTenantVia } = await import("./_tenant-cleanup");

  const purge = () => purgeTenantVia((text) => db.execute(sql.raw(text)), TENANT);
  const ruleCount = async (): Promise<number> => {
    const r: any = await db.execute(sql`SELECT count(*)::int AS n FROM correlation_rules WHERE tenant_id = ${TENANT}`);
    return Number((r?.rows?.[0] ?? r?.[0])?.n ?? 0);
  };

  await purge();

  try {
    // ── 1. A brand-new tenant is seeded ───────────────────────────────────────
    console.log("\n=== a new tenant is seeded, not skipped ===");
    await db.execute(sql`
      INSERT INTO tenants (id, name, contact_email)
      VALUES (${TENANT}, 'Seed idempotence probe', 'probe@test')
      ON CONFLICT (id) DO NOTHING`);

    const first = await seedOutOfBoxRules();
    const afterFirst = await ruleCount();
    ok(afterFirst > 100, `the new tenant received the library (${afterFirst} rules)`);
    ok(first.seeded >= afterFirst, `the seeder reports what it inserted (seeded=${first.seeded})`);

    // ── 2. The next boot does no work ─────────────────────────────────────────
    // This is the property the defect is about. Timing is the honest measure —
    // the old path re-read every rule of every tenant to reach the same answer.
    console.log("\n=== an unchanged library is a no-op on the next boot ===");
    const t0 = Date.now();
    const second = await seedOutOfBoxRules();
    const noopMs = Date.now() - t0;
    ok(second.seeded === 0, `nothing is re-inserted (seeded=${second.seeded})`);
    ok(await ruleCount() === afterFirst, "the tenant's rule count is unchanged");
    // The threshold has to be tight enough to be load-bearing. Measured on this
    // database: ~5ms with the skip, ~1500ms without it, on only a couple of
    // tenants — and the old path scales with tenant count, so the gap is far
    // wider on any database big enough for this to matter. 500ms sits two
    // orders of magnitude above the fixed cost and well below the old one.
    ok(noopMs < 500, `the no-op boot is cheap (${noopMs}ms)`, "seeding still walks every tenant's rules");

    const marked: any = await db.execute(sql`
      SELECT fingerprint, rule_count FROM tenant_content_seed WHERE tenant_id = ${TENANT}`);
    const markRow = marked?.rows?.[0] ?? marked?.[0];
    ok(!!markRow?.fingerprint, "the tenant records the library fingerprint it was seeded with");
    ok(Number(markRow?.rule_count) === afterFirst,
      "the recorded rule count matches what the tenant holds",
      `recorded=${markRow?.rule_count} actual=${afterFirst}`);

    // ── 3. Deleted rules are noticed and restored ─────────────────────────────
    // The fingerprint alone would happily skip a tenant somebody had emptied.
    // The count is what stops that, and it is the half most easily lost.
    console.log("\n=== a tenant whose rules were removed is topped back up ===");
    const removed: any = await db.execute(sql`
      DELETE FROM correlation_rules WHERE tenant_id = ${TENANT} AND name LIKE 'A%'`);
    const gone = afterFirst - (await ruleCount());
    ok(gone > 0, `rules were removed for the probe (${gone} deleted)`, JSON.stringify(removed?.rowCount));

    const third = await seedOutOfBoxRules();
    ok(third.seeded === gone, `exactly the missing rules are restored (seeded=${third.seeded}, missing=${gone})`);
    ok(await ruleCount() === afterFirst, "the tenant is whole again");

    // ── 4. …and then it is quiet again ────────────────────────────────────────
    // A tenant that needed work must go back to being skipped, or the fix only
    // moves the cost rather than removing it.
    console.log("\n=== the skip re-establishes itself after a repair ===");
    const t1 = Date.now();
    const fourth = await seedOutOfBoxRules();
    const quietMs = Date.now() - t1;
    ok(fourth.seeded === 0 && quietMs < 500,
      `the boot after a repair is a no-op again (${quietMs}ms)`, `seeded=${fourth.seeded}`);

    // ── 5. A library change invalidates every tenant ──────────────────────────
    // Content edits must still reach existing installs — that is what the
    // refresh pass is for, and skipping must never outrank it.
    console.log("\n=== a library change sends every tenant back through the full pass ===");
    await db.execute(sql`UPDATE tenant_content_seed SET fingerprint = 'forced-stale'`);
    const t2 = Date.now();
    await seedOutOfBoxRules();
    const fullMs = Date.now() - t2;
    ok(fullMs > quietMs, `the invalidated pass does real work again (${fullMs}ms vs ${quietMs}ms quiet)`);
    ok(await ruleCount() === afterFirst, "the full pass leaves a current tenant intact");
  } finally {
    await purge();
    await db.execute(sql`DELETE FROM tenant_content_seed WHERE tenant_id = ${TENANT}`);
  }

  // The probe must leave nothing behind — this test is about residue.
  const left: any = await db.execute(sql`SELECT count(*)::int AS n FROM tenants WHERE id = ${TENANT}`);
  ok(Number((left?.rows?.[0] ?? left?.[0])?.n ?? 0) === 0, "the probe tenant is removed");

  console.log(`\n=== seed-content-idempotence: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("✅ Unchanged content costs nothing per boot, and changed content is never skipped.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
