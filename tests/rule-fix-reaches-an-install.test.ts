/**
 * A fix to a shipped detection rule must reach installs that already have it —
 * and must not overwrite a rule the customer has tuned.
 *
 * WHY BEHAVIOURALLY, when the shape is already pinned. security-regression's
 * invariant 864 reads server/outOfBoxRules.ts and asserts the refresh UPDATE
 * writes the right columns and the currency test compares them. That is a
 * source check, and source checks pass while the mechanism in front of them is
 * skipped: this refresh runs only for tenants the content FINGERPRINT marks
 * stale, and a fingerprint that never changes means the loop those assertions
 * describe is never entered. Nothing exercised the path end to end.
 *
 * It matters because the failure is invisible from the console. A shipped rule
 * whose regex was corrected keeps firing the old pattern on every existing
 * install, the rule list looks complete, and the only symptom is detections
 * that never arrive — the shape of bug that left ~30 Windows rules requiring a
 * literal "EventID" prefix live in the field.
 *
 * It also pins the OTHER half, which is the one a naive "just overwrite
 * everything" fix would break: a rule the customer edited is theirs.
 *
 * Run:
 *   DATABASE_URL=postgres://… npx tsx tests/rule-fix-reaches-an-install.test.ts
 */
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

// Not a bare `if (!DATABASE_URL) exit 0`. CI HAS a database, so a missing one
// there is a broken job, not a reason to report a pass for a verification that
// never ran — requireLiveDb exits non-zero in CI and prints NOT VERIFIED on a
// laptop. tests/db-gates-fail-closed.test.ts enforces this, and caught this
// file doing the naive thing.
import { requireLiveDb } from "./_require-live-db";
if (!requireLiveDb("the rule-refresh path")) process.exit(0);

const { db } = await import("../server/db");
const { sql } = await import("drizzle-orm");
const { seedOutOfBoxRules } = await import("../server/outOfBoxRules");

const rows = async (q: any): Promise<any[]> => { const r: any = await db.execute(q); return r.rows ?? r ?? []; };

// Only seed if the database has no rules yet: a full pass costs about a minute
// per call on a database with many tenants, and this test already needs two.
const [{ n: have }] = await rows(sql`SELECT count(*)::int AS n FROM correlation_rules WHERE tenant_id IS NOT NULL`);
if (Number(have) === 0) await seedOutOfBoxRules();
const [target] = await rows(sql`
  SELECT id, name, tenant_id, conditions::text AS cond
    FROM correlation_rules
   WHERE tenant_id IS NOT NULL AND conditions::text LIKE '%regex%'
   ORDER BY name LIMIT 1`);

if (!target) {
  console.log("(skipping — no seeded built-in rule found to exercise)");
  process.exit(0);
}
console.log(`\nexercising: ${target.name}`);

/** The shape a previous release might have shipped: same rule, different regex. */
const CORRUPT = JSON.stringify([{ field: "message", operator: "regex", value: "(?i)a-previous-release-pattern-that-must-not-survive" }]);

async function setRule(cond: string, tunedSeconds: number) {
  await db.execute(sql`
    UPDATE correlation_rules
       SET conditions = ${cond}::jsonb,
           updated_at = created_at + (${tunedSeconds}::int || ' seconds')::interval
     WHERE id = ${target.id}`);
  // A real upgrade ships a changed library, which is what marks a tenant stale.
  // Without this the fingerprint fast path skips the refresh loop entirely —
  // the very gap that makes a source-only assertion insufficient.
  await db.execute(sql`DELETE FROM tenant_content_seed WHERE tenant_id = ${target.tenant_id}`);
}
const current = async () => (await rows(sql`SELECT conditions::text AS cond FROM correlation_rules WHERE id = ${target.id}`))[0]?.cond ?? "";
const isStale = (c: string) => c.includes("a-previous-release-pattern-that-must-not-survive");

try {
  console.log("\n=== 1. a shipped fix reaches a rule the customer has not touched ===");
  {
    await setRule(CORRUPT, 0);
    ok(isStale(await current()), "the install is carrying the previous release's pattern");
    await seedOutOfBoxRules();
    const after = await current();
    ok(!isStale(after), "…and seeding brings it up to the shipped definition");
    ok(after === target.cond, "…exactly the shipped definition, not an approximation of it");
  }

  console.log("\n=== 2. a rule the customer tuned is left alone ===");
  {
    // updatedAt more than 2s after createdAt is how the seeder recognises an
    // edit. Overwriting here would silently destroy a customer's detection work.
    await setRule(CORRUPT, 10);
    await seedOutOfBoxRules();
    ok(isStale(await current()),
      "a rule edited after creation keeps its own logic — the seeder does not clobber customer tuning");
  }
} finally {
  // Put the row back exactly as found, untouched, and let the next seed settle.
  await db.execute(sql`
    UPDATE correlation_rules SET conditions = ${target.cond}::jsonb, updated_at = created_at
     WHERE id = ${target.id}`);
  await db.execute(sql`DELETE FROM tenant_content_seed WHERE tenant_id = ${target.tenant_id}`);
}

const restored = await current();
ok(restored === target.cond, "the test restored the rule it borrowed");

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failures.length) for (const f of failures) console.log(`  - ${f}`);
process.exit(failed > 0 ? 1 : 0);
