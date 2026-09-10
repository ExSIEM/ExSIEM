/**
 * Fleet enrollment against a LIVE PostgreSQL.
 *
 * tests/agent-enrollment.test.ts proves the bounds against the in-memory store
 * and pins the SQL by reading it. Neither can observe what PostgreSQL actually
 * does with the statement, and that gap hid a real defect: `expires_at` was
 * declared `timestamp WITHOUT time zone`, so `expires_at > NOW()` made PostgreSQL
 * cast NOW() into the SESSION's local timezone before comparing. Measured here on
 * PostgreSQL 16 with a token one hour from expiry:
 *
 *     TimeZone='UTC'              → valid    (correct)
 *     TimeZone='America/New_York' → valid, and stays valid ~5h PAST its expiry
 *     TimeZone='Asia/Tokyo'       → ALREADY EXPIRED, 8h early
 *
 * A database east of UTC kills tokens before their stated expiry; one west of it
 * keeps a shared fleet credential alive after expiry, which is the direction that
 * matters for a credential whose expiry is one of only three things bounding it.
 * Both directions are silent. The in-memory store cannot reproduce either,
 * because JS Date arithmetic has no session timezone.
 *
 * So this file drives the REAL DatabaseStorage and deliberately runs the expiry
 * checks under three session timezones.
 *
 * Standalone: DATABASE_URL=postgresql://… npx tsx tests/agent-enrollment-live.test.ts
 */

import { requireLiveDb } from "./_require-live-db";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✅ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ❌ ${msg}`); }
}
function section(n: string) { console.log(`\n── ${n} ──`); }

console.log("═══════════════════════════════════════════════════════════════");
console.log("  Fleet enrollment — live PostgreSQL");
console.log("═══════════════════════════════════════════════════════════════");

if (!requireLiveDb("fleet enrollment live path")) process.exit(0);

const { storage } = await import("../server/storage");
const { db } = await import("../server/db");
const { sql } = await import("drizzle-orm");

const TENANT = "e7f1a2b3-0000-4000-8000-0000000f1ee7";

async function main() {
  await db.execute(sql`
    INSERT INTO tenants (id, name, contact_email)
    VALUES (${TENANT}, ${"enroll-live-test"}, ${"enroll-live@test.local"})
    ON CONFLICT (id) DO NOTHING
  `);

  try {
    // ── The happy path, actually executed ────────────────────────────────────
    section("real consume against PostgreSQL");
    const { token, plaintext } = await storage.createAgentEnrollmentToken({
      tenantId: TENANT, name: "live-happy", expiresInDays: 30,
    });
    const c1 = await storage.consumeAgentEnrollmentToken(plaintext);
    ok(c1 !== null, "a valid token is consumed by the real SQL statement");
    ok(c1?.tenantId === TENANT, "the row's tenant binding survives the raw-SQL round trip");
    ok(c1?.useCount === 1, "use_count is incremented in the database");
    const c2 = await storage.consumeAgentEnrollmentToken(plaintext);
    ok(c2?.useCount === 2, "a second enrollment increments again (multi-use holds live)");
    ok(await storage.consumeAgentEnrollmentToken("exse_nope") === null,
      "an unknown token is refused by the real statement");

    // ── THE TIMEZONE DEFECT ──────────────────────────────────────────────────
    // A token 1 hour from expiry must be valid under EVERY session timezone.
    // With `timestamp without time zone` this failed under Asia/Tokyo.
    section("expiry is correct under any server timezone");
    const soon = await storage.createAgentEnrollmentToken({
      tenantId: TENANT, name: "live-tz-soon", expiresInDays: 1,
    });
    await db.execute(sql`
      UPDATE agent_enrollment_tokens SET expires_at = NOW() + interval '1 hour'
      WHERE id = ${soon.token.id}
    `);
    for (const tz of ["UTC", "America/New_York", "Asia/Tokyo", "Pacific/Kiritimati"]) {
      await db.execute(sql.raw(`SET TimeZone='${tz}'`));
      const got = await storage.consumeAgentEnrollmentToken(soon.plaintext);
      ok(got !== null, `a token 1h from expiry is still valid under TimeZone='${tz}'`);
    }

    // And one an hour PAST expiry must be refused under every timezone — the
    // other direction, where a stale fleet credential keeps working.
    const stale = await storage.createAgentEnrollmentToken({
      tenantId: TENANT, name: "live-tz-stale", expiresInDays: 1,
    });
    await db.execute(sql`
      UPDATE agent_enrollment_tokens SET expires_at = NOW() - interval '1 hour'
      WHERE id = ${stale.token.id}
    `);
    for (const tz of ["UTC", "America/New_York", "Asia/Tokyo", "Pacific/Kiritimati"]) {
      await db.execute(sql.raw(`SET TimeZone='${tz}'`));
      const got = await storage.consumeAgentEnrollmentToken(stale.plaintext);
      ok(got === null, `a token 1h PAST expiry is refused under TimeZone='${tz}'`);
    }
    await db.execute(sql.raw("SET TimeZone='UTC'"));

    // ── Revocation and cap, in the database ──────────────────────────────────
    section("revocation and max-uses hold in SQL");
    const rev = await storage.createAgentEnrollmentToken({
      tenantId: TENANT, name: "live-revoked", expiresInDays: 30,
    });
    // null, not a placeholder: revoked_by REFERENCES users(id) and this test has
    // no user row. Passing a string here is what surfaced the route's own
    // "unknown" fallback as a foreign-key violation.
    await storage.revokeAgentEnrollmentToken(rev.token.id, null);
    ok(await storage.consumeAgentEnrollmentToken(rev.plaintext) === null,
      "a revoked token is refused by the WHERE clause");

    const cap = await storage.createAgentEnrollmentToken({
      tenantId: TENANT, name: "live-capped", expiresInDays: 30, maxUses: 3,
    });
    ok(await storage.consumeAgentEnrollmentToken(cap.plaintext) !== null, "capped use 1 of 3");
    ok(await storage.consumeAgentEnrollmentToken(cap.plaintext) !== null, "capped use 2 of 3");
    ok(await storage.consumeAgentEnrollmentToken(cap.plaintext) !== null, "capped use 3 of 3");
    ok(await storage.consumeAgentEnrollmentToken(cap.plaintext) === null, "capped use 4 refused");

    // ── Concurrency: the reason the bounds live in the WHERE clause ──────────
    // A fleet rollout is a thundering herd. Fire 20 simultaneous enrollments at
    // a token capped at 5 and exactly 5 must win. A read-then-write would let
    // most of them through.
    section("a cap holds under a concurrent herd");
    const herd = await storage.createAgentEnrollmentToken({
      tenantId: TENANT, name: "live-herd", expiresInDays: 30, maxUses: 5,
    });
    const results = await Promise.all(
      Array.from({ length: 20 }, () => storage.consumeAgentEnrollmentToken(herd.plaintext)),
    );
    const winners = results.filter((r) => r !== null).length;
    ok(winners === 5, `exactly 5 of 20 concurrent enrollments succeeded (got ${winners})`);
    const [row] = (await db.execute(sql`
      SELECT use_count FROM agent_enrollment_tokens WHERE id = ${herd.token.id}
    `)).rows as any[];
    ok(Number(row.use_count) === 5, `use_count settled at exactly 5 (got ${row.use_count})`);

  } finally {
    // Leave zero rows behind — leaked test tenants compound.
    await db.execute(sql`DELETE FROM agent_enrollment_tokens WHERE tenant_id = ${TENANT}`);
    await db.execute(sql`DELETE FROM agents WHERE tenant_id = ${TENANT}`);
    await db.execute(sql`DELETE FROM tenants WHERE id = ${TENANT}`);
  }

  console.log("\n═══════════════════════════════════════════════════════════════");
  console.log(`  Live enrollment tests: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════════════════");
  if (failed > 0) { failures.forEach((f) => console.log(`  ❌ ${f}`)); process.exit(1); }
  console.log("✅ Fleet enrollment holds against a real database, in every timezone.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
