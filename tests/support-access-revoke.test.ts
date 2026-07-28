/**
 * Withdrawing support access must actually remove the stored grant — and must
 * report honestly whether it removed anything.
 *
 * A support key unlocks nothing, so the only thing it does is record that a
 * third party has the operator's consent to look at this deployment. That makes
 * *ending* the grant the load-bearing operation, and until now there was no way
 * to do it: no DELETE route, no button, no service function. The only options
 * were editing `system_settings` by hand or waiting out up to 7 days.
 *
 * This drives the REAL `deactivateLicense()` against a REAL Postgres, because
 * the failure modes are all in the database layer:
 *
 *  - `.delete(...).returning()` must actually return the deleted rows. If the
 *    driver returns `[]` on a successful delete, `removed` is always false and
 *    the operator is told "no stored support key to remove" immediately after
 *    successfully removing one — so they go looking for a grant that is gone,
 *    or worse, assume the revoke failed and leave access in place.
 *  - The delete must be keyed to `license_key` alone. `system_settings` is a
 *    shared key/value table; a mis-scoped delete would take unrelated settings
 *    with it.
 *  - Revoking twice must be safe and must say something different the second
 *    time.
 *
 * The grant is seeded directly rather than through `activateLicense()`: minting
 * a key that satisfies the shipped verifier needs the operator's OFFLINE
 * private key, which by design is not in this repository. Signature
 * verification is covered separately in `license-support-only.test.ts`; what is
 * exercised here is the storage and removal of whatever was activated.
 *
 * Requires DATABASE_URL (runs in the db-simulation CI job).
 * Usage: npx tsx tests/support-access-revoke.test.ts
 */
import { sql } from "drizzle-orm";

process.env.SESSION_SECRET = process.env.SESSION_SECRET || "K7x2mNp9vRt4wZs6yBc8dFg1hJl3nQ5aE0uY";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const { db } = await import("../server/db");
const { deactivateLicense, getActiveLicense } = await import("../server/licenseService");

const KEY = "EXS2-c2VlZGVkLXN1cHBvcnQtZ3JhbnQ.c2ln";

async function seedGrant() {
  await db.execute(sql`
    INSERT INTO system_settings (key, value, updated_at)
    VALUES ('license_key', ${KEY}, now())
    ON CONFLICT (key) DO UPDATE SET value = ${KEY}, updated_at = now()
  `);
}
async function storedKeys(): Promise<string[]> {
  const r: any = await db.execute(sql`SELECT key FROM system_settings ORDER BY key`);
  return (r.rows ?? r).map((x: any) => x.key);
}

console.log("\n=== a stored grant is genuinely removed ===");
await db.execute(sql`DELETE FROM system_settings WHERE key IN ('license_key', 'support_unrelated_setting')`);
// An unrelated neighbour in the same key/value table — a mis-scoped delete
// would take it too.
await db.execute(sql`
  INSERT INTO system_settings (key, value, updated_at)
  VALUES ('support_unrelated_setting', 'keep-me', now())
  ON CONFLICT (key) DO UPDATE SET value = 'keep-me'
`);
await seedGrant();
ok((await storedKeys()).includes("license_key"), "a support grant is stored");

const first = await deactivateLicense();
ok(first.removed === true,
  "deactivateLicense() reports removed:true — .delete().returning() really does return the row");
const after = await storedKeys();
ok(!after.includes("license_key"), "…and the grant is gone from system_settings");
ok(after.includes("support_unrelated_setting"),
  "…while an unrelated setting in the same key/value table survives (the delete is scoped)");

console.log("\n=== revoking nothing says so, instead of claiming a revocation ===");
const second = await deactivateLicense();
ok(second.removed === false,
  "a second revoke reports removed:false (the operator is not told they ended access that was already gone)");
ok((await storedKeys()).includes("support_unrelated_setting"),
  "…and still touches nothing else");

console.log("\n=== status reflects the removal, not a cached grant ===");
await seedGrant();
await getActiveLicense();           // populate the 5-minute process cache
await deactivateLicense();
const status = await getActiveLicense();
ok(status.valid === false && status.type === "none",
  "after revocation the status is 'none' on the very next read — the cache was dropped, not left to expire");
ok(!(await storedKeys()).includes("license_key"), "…and the row stays gone");

// Leave the table as we found it.
await db.execute(sql`DELETE FROM system_settings WHERE key = 'support_unrelated_setting'`);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
process.exit(0);
