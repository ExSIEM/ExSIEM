/**
 * migrations/0030_drop_orphan_retention_policies.sql removes exactly the rows the
 * old PATCH /api/tenants/current defect created — and nothing else.
 *
 * The defect wrote retention_policies rows with tenant_id NULL and is_default
 * FALSE, one per call. The ONE legitimate NULL-tenant shape is the global
 * default (is_default TRUE), which both retention engines fall back on; deleting
 * that would strip every tenant without its own policy of any retention rule at
 * all. So the migration is judged on three rows in one transaction, rolled back
 * afterwards: the orphan must go, the global default and a tenant-scoped row
 * must survive, and a second run must be a no-op.
 *
 * Usage: npx tsx tests/orphan-retention-policy-migration.test.ts  (needs DATABASE_URL)
 */
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { randomUUID } from "node:crypto";
import pg from "pg";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const FILE = "0030_drop_orphan_retention_policies.sql";
const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) { console.error("DATABASE_URL must be set"); process.exit(1); }

let passed = 0, failed = 0; const fails: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };

const sqlText = readFileSync(join(ROOT, "migrations", FILE), "utf8");
const statements = sqlText.replace(/--[^\n]*/g, "");

console.log("\n── the file is a migration the applier will run ──");
{
  const files = readdirSync(join(ROOT, "migrations")).filter((f) => f.endsWith(".sql")).sort();
  ok(files.includes(FILE), "the migration exists under migrations/");
  ok(files[files.length - 1] === FILE || files.indexOf(FILE) > files.indexOf("0029_webauthn_credentials.sql"),
    "it sorts after 0029, so an install that applied every earlier file picks it up next");
  ok(/DELETE FROM retention_policies/i.test(statements) && /tenant_id IS NULL/i.test(statements) && /is_default/i.test(statements),
    "it deletes from retention_policies on tenant_id IS NULL and consults is_default");
  ok(!/DROP|ALTER|TRUNCATE/i.test(statements), "it is a row-level cleanup — no DDL, nothing for schema.ts or the boot DDL to converge on");
}

const pool = new pg.Pool({ connectionString: DATABASE_URL });
const client = await pool.connect();
try {
  await client.query("BEGIN");
  const tenantId = randomUUID();
  await client.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1, $2, $3)`, [tenantId, `orphan-gate-${tenantId.slice(0, 6)}`, `og-${tenantId.slice(0, 6)}@example.test`]);
  const tag = `orphan-gate-${randomUUID().slice(0, 8)}`;
  const ins = async (name: string, tid: string | null, isDefault: boolean | null) =>
    (await client.query(`INSERT INTO retention_policies (name, tenant_id, is_default, log_retention_days) VALUES ($1, $2, $3, 30) RETURNING id`, [name, tid, isDefault])).rows[0].id as string;
  const orphan   = await ins(`${tag} Default policy`, null, false);
  const orphanNul = await ins(`${tag} Default policy (null flag)`, null, null);
  const global   = await ins(`${tag} Default Retention Policy`, null, true);
  const scoped   = await ins(`${tag} tenant policy`, tenantId, false);
  const alive = async (id: string) => (await client.query(`SELECT 1 FROM retention_policies WHERE id = $1`, [id])).rowCount === 1;

  console.log("\n── what the migration removes, and what it must not ──");
  const r1 = await client.query(statements);
  const removed1 = (Array.isArray(r1) ? r1 : [r1]).reduce((n: number, r: any) => n + (r.rowCount ?? 0), 0);
  ok(!(await alive(orphan)), "the orphan (tenant_id NULL, is_default FALSE) is deleted");
  ok(!(await alive(orphanNul)), "an orphan whose is_default is NULL (older rows) is deleted too — COALESCE treats it as FALSE");
  ok(await alive(global), "the global default (tenant_id NULL, is_default TRUE) SURVIVES — every tenant without its own policy depends on it");
  ok(await alive(scoped), "a tenant-scoped policy survives");
  ok(removed1 >= 2, `at least the two seeded orphans were removed (rows affected: ${removed1})`);

  console.log("\n── idempotent ──");
  const r2 = await client.query(statements);
  const removed2 = (Array.isArray(r2) ? r2 : [r2]).reduce((n: number, r: any) => n + (r.rowCount ?? 0), 0);
  ok(removed2 === 0, `a second run deletes nothing (rows affected: ${removed2})`);
} finally {
  await client.query("ROLLBACK").catch(() => {});
  client.release();
  await pool.end().catch(() => {});
}

console.log(`\n${"═".repeat(60)}`);
console.log(`  Orphan retention-policy migration: ${passed} passed, ${failed} failed`);
console.log(`${"═".repeat(60)}`);
if (failed) { console.log("\nFailures:"); for (const f of fails) console.log(`  - ${f}`); }
process.exit(failed ? 1 : 0);
