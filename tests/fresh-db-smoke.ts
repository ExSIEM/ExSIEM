/**
 * Fresh-DB smoke test — runtime-confidence check for a clean install.
 *
 * Source-level assertions (e.g. tests/v7-audit-regression.test.ts) can prove
 * that shared/schema.ts *declares* a table, but they cannot prove that
 * `drizzle-kit push` actually *creates* every table on a clean Postgres. That
 * gap is exactly where a stale-deploy audit went wrong: a running instance was
 * missing `agent_groups` because an old DB had been reused instead of pushed.
 *
 * This test closes that gap. It is meant to run in CI against a *fresh* Postgres
 * that has just had `npm run db:push:force` applied to it:
 *
 *   1. Enumerate every Drizzle pgTable exported from shared/schema.ts (using
 *      drizzle's own getTableConfig, so the names match what drizzle-kit emits).
 *   2. Query information_schema against the live DB and assert that not a single
 *      declared table is missing.
 *   3. Do a real tenant-scoped round-trip (insert → select → delete) against a
 *      foundational table so we know the DB is not just present but writable.
 *
 * Requires DATABASE_URL. Exits non-zero on any missing table or failed
 * round-trip so CI blocks the merge.
 */
import { getTableConfig, PgTable } from "drizzle-orm/pg-core";
import { is } from "drizzle-orm";
import { Pool } from "pg";
import * as schema from "../shared/schema";

function fail(msg: string): never {
  console.error(`\n❌ fresh-db-smoke: ${msg}\n`);
  process.exit(1);
}

const databaseUrl = process.env.DATABASE_URL;
if (!databaseUrl) {
  fail("DATABASE_URL must be set (point it at the freshly-pushed Postgres).");
}

// ── 1. Collect the declared table names straight from the Drizzle objects. ────
// getTableConfig().name is the exact identifier drizzle-kit push writes to the
// database, so this can never drift from a hand-maintained list.
const declared = new Map<string, PgTable>();
for (const value of Object.values(schema)) {
  if (is(value, PgTable)) {
    const { name } = getTableConfig(value);
    declared.set(name, value);
  }
}

if (declared.size === 0) {
  fail("no pgTable exports found in shared/schema.ts — import likely broke.");
}

// A short list of tables whose absence has previously caused (or been mistaken
// for) release blockers. Kept explicit so a schema refactor that silently drops
// one of them trips this test loudly.
const CRITICAL_TABLES = [
  "tenants",
  "roles",
  "users",
  "security_logs",
  "offenses",
  "alerts",
  "correlation_rules",
  "agent_groups",
];

async function main() {
  const pool = new Pool({ connectionString: databaseUrl });
  try {
    const { rows } = await pool.query<{ table_name: string }>(
      `SELECT table_name FROM information_schema.tables
       WHERE table_schema = 'public' AND table_type = 'BASE TABLE'`,
    );
    const live = new Set(rows.map((r) => r.table_name));

    // ── 2. Every declared table must exist in the fresh DB. ──────────────────
    const missing = [...declared.keys()].filter((t) => !live.has(t)).sort();
    if (missing.length > 0) {
      fail(
        `${missing.length} declared table(s) were NOT created by drizzle-kit push:\n` +
          missing.map((t) => `   - ${t}`).join("\n"),
      );
    }

    // Critical tables get a named check so the failure message is unambiguous.
    const missingCritical = CRITICAL_TABLES.filter((t) => !live.has(t));
    if (missingCritical.length > 0) {
      fail(`critical table(s) missing: ${missingCritical.join(", ")}`);
    }

    console.log(
      `✓ all ${declared.size} declared tables present in fresh DB ` +
        `(${live.size} public base tables total).`,
    );

    // ── 2b. Critical indexes must exist. Table-existence alone can't catch a ─
    // missing ON CONFLICT arbiter: the realtime pipeline dedups alerts with
    // `INSERT … ON CONFLICT (fingerprint) WHERE fingerprint IS NOT NULL`, which
    // fails at runtime ("no unique or exclusion constraint matching the ON
    // CONFLICT specification") unless a matching *partial unique* index exists.
    // That is precisely the kind of schema→runtime gap this smoke test guards.
    const { rows: idxRows } = await pool.query<{ indexname: string; indexdef: string }>(
      `SELECT indexname, indexdef FROM pg_indexes WHERE schemaname = 'public'`,
    );
    const idxByName = new Map(idxRows.map((r) => [r.indexname, r.indexdef]));

    const fpIdx = idxByName.get("idx_alerts_fingerprint_uniq");
    if (!fpIdx) {
      fail(
        "partial UNIQUE index idx_alerts_fingerprint_uniq is missing — the alerts " +
          "dedup upsert (ON CONFLICT (fingerprint)) has no conflict arbiter and " +
          "every grouped/threshold alert insert would throw on a fresh DB.",
      );
    }
    if (!/UNIQUE/i.test(fpIdx)) {
      fail(`idx_alerts_fingerprint_uniq exists but is not UNIQUE: ${fpIdx}`);
    }

    console.log("✓ critical index idx_alerts_fingerprint_uniq present and UNIQUE.");

    // ── 3. Round-trip on a foundational table so we know it is writable, not ─
    // just present. tenants is the root of the multi-tenant model.
    const tenantCols = await pool.query<{ column_name: string; is_nullable: string; column_default: string | null }>(
      `SELECT column_name, is_nullable, column_default
       FROM information_schema.columns
       WHERE table_schema = 'public' AND table_name = 'tenants'`,
    );
    if (tenantCols.rows.length === 0) {
      fail("tenants table has no columns — schema push is incomplete.");
    }

    // Build a minimal INSERT covering every NOT NULL column without a default.
    const probeId = "smoke_test_tenant_fresh_db";
    const required = tenantCols.rows.filter(
      (c) => c.is_nullable === "NO" && c.column_default == null,
    );
    const colNames = required.map((c) => c.column_name);
    // Ensure our probe id column is included so we can find + clean up the row.
    const idCol = tenantCols.rows.some((c) => c.column_name === "id") ? "id" : colNames[0];
    if (!colNames.includes(idCol)) colNames.unshift(idCol);

    const values = colNames.map((c) => (c === idCol ? probeId : `smoke:${c}`));
    const placeholders = colNames.map((_, i) => `$${i + 1}`);

    await pool.query(`DELETE FROM tenants WHERE ${idCol} = $1`, [probeId]);
    await pool.query(
      `INSERT INTO tenants (${colNames.map((c) => `"${c}"`).join(", ")}) VALUES (${placeholders.join(", ")})`,
      values,
    );
    const readBack = await pool.query(`SELECT ${idCol} FROM tenants WHERE ${idCol} = $1`, [probeId]);
    if (readBack.rowCount !== 1) {
      fail("tenant round-trip failed: inserted row could not be read back.");
    }
    await pool.query(`DELETE FROM tenants WHERE ${idCol} = $1`, [probeId]);

    console.log("✓ tenants round-trip (insert → select → delete) succeeded.");
    console.log("\n✅ fresh-db-smoke passed: clean install creates a working schema.\n");
  } finally {
    await pool.end();
  }
}

main().catch((err) => {
  console.error(err);
  fail(`unexpected error: ${err?.message ?? err}`);
});
