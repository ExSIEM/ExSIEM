/**
 * Integration test (DB-optional) for reference-set tenant isolation (fix 2.155.0).
 *
 * getReferenceSet / updateReferenceSet / deleteReferenceSet take an OPTIONAL
 * tenantId; when supplied, the query is scoped by tenant so a foreign id can't be
 * read/updated/deleted across tenants (these were the only by-id refset methods
 * without a tenant filter). This drives the REAL storage methods against a live DB
 * and asserts a tenant-B caller cannot touch tenant-A's reference set, while
 * same-tenant and privileged (no-tenant) callers work as before.
 *
 * Requires a provisioned DATABASE_URL with the ExSIEM schema; if the DB is
 * unreachable or the `referencesets` table is absent, the test SKIPS (exit 0)
 * so it is safe in a DB-less runner.
 *
 * Run:  DATABASE_URL=postgres://… npx tsx tests/reference-set-tenant-isolation.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log("  ✅", msg); }
  else { failed++; failures.push(msg); console.log("  ❌", msg); }
};
const skip = (why: string) => { console.log(`\n⏭  SKIP reference-set tenant-isolation test — ${why}\n`); process.exit(0); };

async function main() {
  if (!process.env.DATABASE_URL) skip("DATABASE_URL not set");

  const pgMod: any = await import("pg");
  const Pool = pgMod.default?.Pool ?? pgMod.Pool;
  const pool = new Pool({ connectionString: process.env.DATABASE_URL, connectionTimeoutMillis: 3000 });
  try {
    await pool.query("SELECT 1 FROM referencesets LIMIT 0");
  } catch (e: any) {
    await pool.end().catch(() => {});
    skip(`DB unreachable or schema not provisioned (${e?.code ?? e?.message ?? e})`);
  }

  const { storage } = await import("../server/storage");
  const A = "ten-refA-" + Date.now(), B = "ten-refB-" + Date.now();
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,'A','a@x.com'),($2,'B','b@x.com')
                    ON CONFLICT (id) DO NOTHING`, [A, B]);

  try {
    const refA = await storage.createReferenceSet({ name: "A-set", category: "ip", owner: "sys", tenantId: A } as any);
    const refB = await storage.createReferenceSet({ name: "B-set", category: "ip", owner: "sys", tenantId: B } as any);
    console.log(`\n[seed] refA=${refA.id.slice(0, 8)} (tenant ${A})  refB=${refB.id.slice(0, 8)} (tenant ${B})\n`);

    // ── READ isolation ──
    ok((await storage.getReferenceSet(refA.id, B)) === undefined, "tenant B cannot READ tenant A's reference set");
    ok((await storage.getReferenceSet(refA.id, A))?.id === refA.id, "tenant A can read its own reference set");
    ok((await storage.getReferenceSet(refA.id))?.id === refA.id, "privileged (no-tenant) caller can read any reference set");

    // ── UPDATE isolation ──
    await storage.updateReferenceSet(refA.id, { name: "HACKED-BY-B" } as any, B);
    ok((await storage.getReferenceSet(refA.id))?.name === "A-set", "tenant B's UPDATE did not modify tenant A's reference set");
    await storage.updateReferenceSet(refA.id, { name: "A-set-v2" } as any, A);
    ok((await storage.getReferenceSet(refA.id))?.name === "A-set-v2", "tenant A CAN update its own reference set");

    // ── DELETE isolation ──
    await storage.deleteReferenceSet(refA.id, B);
    ok((await storage.getReferenceSet(refA.id)) !== undefined, "tenant B's DELETE did not remove tenant A's reference set");
    await storage.deleteReferenceSet(refA.id, A);
    ok((await storage.getReferenceSet(refA.id)) === undefined, "tenant A CAN delete its own reference set");

    // refB untouched throughout
    ok((await storage.getReferenceSet(refB.id, B))?.id === refB.id, "tenant B's own reference set untouched throughout");
  } finally {
    await pool.query(`DELETE FROM tenants WHERE id IN ($1,$2)`, [A, B]).catch(() => {}); // cascade removes refsets
    await pool.end().catch(() => {});
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Reference-set tenant-isolation tests: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("\n✅ Reference-set tenant-isolation invariants hold!");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
