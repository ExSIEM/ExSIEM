/** ExSIEM — release regression test. */
/**
 * A composite primary key in shared/schema.ts lists its columns in TABLE order,
 * and a repeat `drizzle-kit push` applies without error.
 *
 * WHAT HAPPENED. osv_mirror_advisories declared its key as
 * `primaryKey({ columns: [table.archive, table.id] })` — key order — on a table
 * whose columns are (id, archive, …). drizzle-kit push reads a composite key back
 * from the live database with a catalogue query that has no ORDER BY, so the
 * columns come back in table order: (id, archive). Different array, "changed" key,
 * and every push proposed
 *
 *     ALTER TABLE "osv_mirror_advisories" DROP CONSTRAINT "osv_mirror_advisories_archive_id_pk";
 *     ALTER TABLE "osv_mirror_advisories" ADD CONSTRAINT  "osv_mirror_advisories_archive_id_pk" PRIMARY KEY("archive","id");
 *
 * The DROP cannot run — osv_mirror_affected_advisory_fk depends on that key's
 * index (SQLSTATE 2BP01) — and drizzle-kit catches the error, prints it, skips
 * every statement after it and EXITS 0. Reproduced here on a clean database: a
 * fresh push, then a second push with nothing changed, fails the same way. So it
 * was not one install's history; it was every install's next upgrade after the
 * mirror shipped. Seen live on a 2.1405.0 update, where the schema step stopped
 * on exactly this error.
 *
 * Two halves:
 *   1. the schema, from drizzle-orm's own table config: every composite key's
 *      columns in the order the table declares them — DB-free, runs anywhere;
 *   2. live, against a throwaway database: the tables created the way an upgrade
 *      or a worker boot creates them (migrations/0038_osv_mirror.sql), then a
 *      first push, then a second push with nothing changed. Neither may print a
 *      database error, and neither may touch a composite primary key.
 *
 * Reintroduce `[table.archive, table.id]` and both halves go red.
 *
 * Run:
 *   npx tsx tests/composite-key-columns-in-table-order.test.ts
 *   DATABASE_URL=postgres://user:pass@localhost:5432/anything \
 *     npx tsx tests/composite-key-columns-in-table-order.test.ts
 */
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { is } from "drizzle-orm";
import { getTableConfig, PgTable } from "drizzle-orm/pg-core";
import * as schema from "../shared/schema";
import { requireLiveDb } from "./_require-live-db";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
function finish(): never {
  console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
  if (failed > 0) console.log("FAILURES:\n - " + failures.join("\n - "));
  process.exit(failed > 0 ? 1 : 0);
}

console.log("\n=== 1. every composite primary key lists its columns in table order ===");
{
  let composite = 0;
  for (const [, value] of Object.entries(schema)) {
    if (!is(value, PgTable)) continue;
    const cfg = getTableConfig(value as any);
    const tableOrder = cfg.columns.map((c) => c.name);
    for (const pk of cfg.primaryKeys) {
      const declared = pk.columns.map((c) => c.name);
      if (declared.length < 2) continue;
      composite++;
      const inTableOrder = [...declared].sort((a, b) => tableOrder.indexOf(a) - tableOrder.indexOf(b));
      ok(declared.join(",") === inTableOrder.join(","),
        `${cfg.name}.${pk.getName()} declares (${declared.join(", ")})` +
        (declared.join(",") === inTableOrder.join(",")
          ? ""
          : ` — the table's order is (${inTableOrder.join(", ")}); drizzle-kit reads the key back in table order and will drop and re-add it on every push`));
    }
  }
  ok(composite >= 4, `the schema has composite keys for this to hold (${composite} found)`);
}

// The live half is gated through requireLiveDb, not a bare DATABASE_URL check:
// in CI a missing database is a broken job, not a pass.
if (!requireLiveDb("the repeat-push behaviour")) finish();

const { Client } = await import("pg");
const { DRIZZLE_DB_ERROR_RE } = await import("../tools/db-push.cjs");
const base = new URL(process.env.DATABASE_URL!);
const dbName = `exsiem_keyorder_${process.pid}_${Date.now().toString(36)}`;
const adminUrl = new URL(base.toString()); adminUrl.pathname = "/postgres";
const target = new URL(base.toString()); target.pathname = `/${dbName}`;
const TARGET = target.toString();

async function withClient<T>(url: string, fn: (c: any) => Promise<T>): Promise<T> {
  const c = new Client({ connectionString: url });
  await c.connect();
  try { return await fn(c); } finally { await c.end().catch(() => {}); }
}

/** Real drizzle-kit, real database, statements listed before they run. */
function push(): { status: number | null; out: string } {
  const res = spawnSync("npx", ["drizzle-kit", "push", "--force", "--verbose"], {
    cwd: ROOT, encoding: "utf8", timeout: 600_000,
    env: { ...process.env, DATABASE_URL: TARGET },
  });
  const out = `${res.stdout ?? ""}${res.stderr ?? ""}`.replace(/\x1b\[[0-9;]*[A-Za-z]/g, "");
  return { status: res.status, out };
}
const COMPOSITE_PK_STATEMENT = /^ALTER TABLE "[^"]+" (?:DROP CONSTRAINT "[^"]+_pke?y?"|ADD CONSTRAINT "[^"]+" PRIMARY KEY\()/m;
function judge(label: string, r: { status: number | null; out: string }) {
  ok(r.status === 0, `${label}: drizzle-kit exited ${r.status}`);
  ok(/Changes applied|No changes detected/.test(r.out), `${label}: drizzle-kit reports what it did`);
  ok(!DRIZZLE_DB_ERROR_RE.test(r.out),
    `${label}: no database error in drizzle-kit's output${DRIZZLE_DB_ERROR_RE.test(r.out) ? `\n${r.out.match(/^error: .*$/m)?.[0] ?? r.out.slice(-800)}` : ""}`);
  const touched = r.out.match(COMPOSITE_PK_STATEMENT);
  ok(!touched, `${label}: no composite primary key is dropped or re-added${touched ? ` — proposed: ${touched[0]}` : ""}`);
}

await withClient(adminUrl.toString(), (c) => c.query(`CREATE DATABASE ${dbName}`));
try {
  console.log(`\n=== 2. the tables an upgrade or a worker boot creates, then a push (${dbName}) ===`);
  await withClient(TARGET, async (c) => {
    await c.query("CREATE EXTENSION IF NOT EXISTS pg_trgm");
    await c.query("CREATE EXTENSION IF NOT EXISTS pgcrypto");
    await c.query(readFileSync(join(ROOT, "migrations", "0038_osv_mirror.sql"), "utf8"));
  });
  judge("first push onto migration-created tables", push());

  console.log("\n=== 3. a second push with nothing changed ===");
  judge("repeat push", push());

  const pk = await withClient(TARGET, async (c) =>
    (await c.query("SELECT conname, pg_get_constraintdef(oid) AS def FROM pg_constraint WHERE conrelid = 'osv_mirror_advisories'::regclass AND contype = 'p'")).rows[0]);
  ok(pk && pk.conname === "osv_mirror_advisories_archive_id_pk" && pk.def === "PRIMARY KEY (archive, id)",
    `the migration's key is still in place, untouched (${pk ? `${pk.conname}: ${pk.def}` : "no primary key!"})`);
} finally {
  await withClient(adminUrl.toString(), (c) => c.query(`DROP DATABASE IF EXISTS ${dbName} WITH (FORCE)`)).catch((e) =>
    console.warn(`  (could not drop ${dbName}: ${e?.message ?? e})`));
}
finish();
