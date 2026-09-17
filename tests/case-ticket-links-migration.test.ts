/**
 * migrations/0031_case_ticket_links_indexes.sql does its work on exactly one
 * path — an install that booted an older version (cases exists) and is being
 * upgraded to one with ticket links — and stays out of the way everywhere else.
 *
 * Both installer paths apply migrations/*.sql after the schema push and BEFORE
 * the first boot, and both cases and case_ticket_links are boot DDL. The first
 * version of the file indexed the table without creating it and stopped every
 * fresh install ("relation does not exist"); the second created it and failed
 * on the foreign key to cases. So, in one rolled-back transaction:
 *
 *   - with no cases table the block is a no-op (a pushed-only database — the
 *     shape of every CI job and of a fresh install before its first boot);
 *   - once cases exists it creates case_ticket_links and the three indexes
 *     server/ticketLinks.ts declares, under the names the boot DDL uses;
 *   - a second run changes nothing.
 *
 * Usage: npx tsx tests/case-ticket-links-migration.test.ts  (needs DATABASE_URL)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const FILE = "0031_case_ticket_links_indexes.sql";
const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) { console.error("DATABASE_URL must be set"); process.exit(1); }
let passed = 0, failed = 0; const fails: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };

const sqlText = readFileSync(join(ROOT, "migrations", FILE), "utf8");
console.log("\n── the file's shape ──");
ok(/to_regclass\('public\.cases'\) IS NULL/.test(sqlText), "it guards on the parent table, cases, which is boot DDL and absent on every pushed-only database");
ok(!/CONCURRENTLY/.test(sqlText), "it names no concurrent build — the applier refuses one beside a dollar-quoted body, and the guard block cannot carry one");
ok(/CREATE TABLE IF NOT EXISTS case_ticket_links/.test(sqlText), "it creates the table before indexing it");
const INDEXES = ["uq_case_ticket_links_case_provider", "idx_case_ticket_links_tenant_key", "idx_case_ticket_links_tenant_ext"];
ok(INDEXES.every((i) => sqlText.includes(i)), "the three index names match server/ticketLinks.ts and the boot DDL");

const pool = new pg.Pool({ connectionString: DATABASE_URL });
const client = await pool.connect();
const indexes = async () => (await client.query(`SELECT indexname FROM pg_indexes WHERE tablename = 'case_ticket_links' ORDER BY 1`)).rows.map((r: any) => r.indexname);
const exists = async (t: string) => (await client.query(`SELECT to_regclass($1) IS NOT NULL AS e`, [`public.${t}`])).rows[0].e === true;
try {
  await client.query("BEGIN");
  const hadCases = await exists("cases");
  const hadLinks = await exists("case_ticket_links");
  console.log(`\n── this database: cases ${hadCases ? "present" : "absent"}, case_ticket_links ${hadLinks ? "present" : "absent"} ──`);
  if (!hadCases) {
    await client.query(sqlText);
    ok(!(await exists("case_ticket_links")), "with no cases table the block does nothing — the first boot creates all three together");
    // The install that booted an older version: cases exists, ticket links do not.
    await client.query(`CREATE TABLE cases (id varchar PRIMARY KEY DEFAULT gen_random_uuid(), offense_id varchar, tenant_id varchar)`);
  } else {
    console.log("  (cases already exists here, so the no-op branch is exercised on a pushed-only database — CI's http-integration job)");
  }
  await client.query(sqlText);
  ok(await exists("case_ticket_links"), "once cases exists, the block creates case_ticket_links");
  const after = await indexes();
  ok(INDEXES.every((i) => after.includes(i)), `…with its three indexes  [${after.join(", ")}]`);
  await client.query(sqlText);
  const again = await indexes();
  ok(again.length === after.length && await exists("case_ticket_links"), "a second run is a no-op — every statement is IF NOT EXISTS");
} finally {
  await client.query("ROLLBACK").catch(() => {});
  client.release();
  await pool.end();
}

console.log(`\n  case_ticket_links migration: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFAILURES:\n  - " + fails.join("\n  - ")); process.exit(1); }
