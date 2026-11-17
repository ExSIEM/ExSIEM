/** ExSIEM — release regression test. */
/**
 * A composite primary key is read back in its own column order on whatever
 * PostgreSQL this is, and a repeat `drizzle-kit push` drops none.
 *
 * WHAT HAPPENED. drizzle-kit push learns a composite key's columns from a
 * catalogue query with no ORDER BY and takes the rows as they come — so the
 * order is whatever the query plan produces. Observed for a key that is
 * (archive, id) on a table whose columns are (id, archive):
 *
 *     PostgreSQL 16.15                               →  id, archive
 *     PostgreSQL 18.6, database with the full schema →  archive, id
 *     PostgreSQL 18.6, near-empty database           →  either one
 *
 * shared/schema.ts can say only one order, so wherever the plan gave the other
 * one every push read the key as changed and proposed
 *
 *     ALTER TABLE "osv_mirror_advisories" DROP CONSTRAINT "osv_mirror_advisories_archive_id_pk";
 *     ALTER TABLE "osv_mirror_advisories" ADD CONSTRAINT  "osv_mirror_advisories_archive_id_pk" PRIMARY KEY("archive","id");
 *
 * The DROP cannot run — osv_mirror_affected_advisory_fk depends on that key's
 * index (SQLSTATE 2BP01) — and drizzle-kit prints the error, skips every later
 * statement and exits 0. Seen on a 2.1405.0 update running PostgreSQL 16 with
 * the key declared (archive, id). The first fix declared it (id, archive) —
 * table order — which matched on 16 and not on 18 with the full schema: CI's
 * runners are on 18,
 * and main went red on three jobs (2026-11-17, run 44014246605). Every other
 * composite key was being dropped and re-added on each push there too, quietly.
 *
 * No declaration order can suit both. The read-back is now ordered by each
 * column's position in the key (tools/lib/drizzle-kit-readback.cjs, applied by
 * drizzle.config.ts), and the schema declares the key as the database has it.
 *
 * WHAT IT HOLDS
 *   1. The installed drizzle-kit still contains the statement the fix
 *      recognises — exactly once — and the fix rewrites it and nothing else.
 *      (A drizzle-kit upgrade that changes the query fails here, loudly.)
 *   2. drizzle.config.ts applies it.
 *   3. Live, on THIS server: drizzle-kit's own statement, as shipped, is run on
 *      a table whose key order differs from its column order and the order it
 *      returns is REPORTED (it is what differs between servers); the rewritten
 *      statement returns the key's order — for a key created either way round.
 *   4. Live: the tables an upgrade or a worker boot creates (migration 0038),
 *      a push, a second push with nothing changed. No database error, and no
 *      composite primary key dropped or re-added — any table's.
 *   5. Every composite key shared/schema.ts declares is, in the pushed
 *      database, in the order declared.
 *   6. THE SAME MECHANISM, TWICE MORE. Found on 2026-11-17 by running db:migrate
 *      against a database a server had booted on, once it could see swallowed
 *      errors: drizzle-kit also proposed DROP SEQUENCE for the sequence a
 *      boot-created SERIAL table owns, and DROP VIEW for pg_stat_statements'
 *      views — both refused, both printed and skipped past. The sequence list
 *      now leaves out column-owned sequences and the extension's views are
 *      filtered; step 4 runs with such a table (and the extension, where the
 *      server has it) in place.
 *
 * Verified on PostgreSQL 16.15 and 18.6 (2026-11-17). Without the ordering,
 * 3 and 4 fail on 18; with the key declared (id, archive) and no ordering, they
 * pass on 16 and fail on 18 — which is exactly how main went red.
 *
 * Run:
 *   DATABASE_URL=postgres://user:pass@localhost:5432/anything \
 *     npx tsx tests/composite-keys-survive-a-repeat-push.test.ts
 */
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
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

const require_ = createRequire(import.meta.url);
const { KEY_READBACK_RE, SEQUENCE_LIST_RE, orderKeyReadback, standaloneSequencesOnly, patchDrizzleReadback } = require_("../tools/lib/drizzle-kit-readback.cjs");

console.log("\n=== 1. the fix still recognises drizzle-kit's statement ===");
const kitSource = readFileSync(join(ROOT, "node_modules", "drizzle-kit", "bin.cjs"), "utf8");
// The statement as drizzle-kit writes it, with a table and schema filled in.
const shipped = [...kitSource.matchAll(/`(SELECT c\.column_name, c\.data_type, constraint_type, constraint_name, constraint_schema\s+FROM information_schema\.table_constraints tc[\s\S]*?)`/g)].map((m) => m[1]);
ok(shipped.length === 1, `the installed drizzle-kit contains the key read-back statement exactly once (${shipped.length})`);
const asRun = (table: string) => (shipped[0] ?? "").replace("${tableName}", table).replace("${tableSchema}", "public");
{
  const raw = asRun("t");
  ok(KEY_READBACK_RE.test(raw), "…and the fix recognises it");
  const ordered = orderKeyReadback(raw);
  ok(ordered !== raw && /ORDER BY tc\.constraint_name,[\s\S]*key_column_usage[\s\S]*c\.ordinal_position;\s*$/.test(ordered), "…and orders it by position in the key, then in the table");
  ok(orderKeyReadback(ordered) === ordered, "rewriting it twice changes nothing more");
  for (const other of ["SELECT 1", "SELECT conname FROM pg_constraint WHERE contype = 'p'", "SELECT * FROM information_schema.table_constraints tc WHERE tc.table_name = 't'"]) {
    ok(orderKeyReadback(other) === other, `another statement is left alone: ${other.slice(0, 50)}`);
  }
  const calls: unknown[] = [];
  class FakeClient { query(q: unknown) { calls.push(q); return "ran"; } }
  const stats = patchDrizzleReadback({ Client: FakeClient });
  const c = new FakeClient();
  ok(c.query(raw) === "ran" && calls[0] === ordered && stats.rewritten === 1, "the wrapped client sends the ordered statement, and still returns what the real one returns");
  c.query({ text: raw, values: [] });
  ok((calls[1] as any).text === ordered && Array.isArray((calls[1] as any).values) && stats.rewritten === 2, "…in the { text } form too");
  c.query("SELECT 1");
  ok(calls[2] === "SELECT 1" && stats.rewritten === 2, "…and passes everything else through untouched");
  ok(patchDrizzleReadback({ Client: FakeClient }) === stats, "patching twice wraps once");
}

console.log("\n=== 1b. …and its list of sequences ===");
{
  const seqShipped = [...kitSource.matchAll(/`(select schemaname, sequencename, start_value, min_value, max_value, increment_by, cycle, cache_size from pg_sequences as seq)\$\{/g)];
  ok(seqShipped.length === 1, `the installed drizzle-kit contains the sequence list statement exactly once (${seqShipped.length})`);
  const withWhere = `${seqShipped[0]?.[1] ?? ""} WHERE schemaname = 'public' or schemaname = 'other';`;
  const bare = `${seqShipped[0]?.[1] ?? ""};`;
  ok(SEQUENCE_LIST_RE.test(withWhere) && SEQUENCE_LIST_RE.test(bare), "…and the fix recognises it, with a schema filter and without");
  const fixed = standaloneSequencesOnly(withWhere);
  ok(/WHERE \(schemaname = 'public' or schemaname = 'other'\) AND NOT EXISTS \(/.test(fixed) && /d\.deptype = 'a'/.test(fixed), "the schema filter is kept whole (parenthesised) and column-owned sequences are left out");
  ok(/ WHERE NOT EXISTS \(/.test(standaloneSequencesOnly(bare)), "…and with no schema filter the condition stands alone");
  ok(standaloneSequencesOnly(fixed) === fixed && standaloneSequencesOnly("select 1 from pg_sequences") === "select 1 from pg_sequences", "rewriting twice changes nothing more, and another statement is left alone");
}

console.log("\n=== 2. drizzle.config.ts applies it ===");
{
  const config = readFileSync(join(ROOT, "drizzle.config.ts"), "utf8").split("\n").filter((l) => !/^\s*\/\//.test(l)).join("\n");
  ok(/EXTENSION_OWNED_VIEWS = \["pg_stat_statements", "pg_stat_statements_info"\]/.test(config) && /\.concat\(EXTENSION_OWNED_VIEWS\.map/.test(config),
    "…and keeps the push away from the views an extension owns");
  ok(/import pg from "pg";/.test(config) && /from "\.\/tools\/lib\/drizzle-kit-readback\.cjs";/.test(config) && /patchDrizzleReadback\(pg\);/.test(config),
    "the drizzle-kit process wraps pg before it reads the schema back");
}

/** The composite keys shared/schema.ts declares: table → [constraint name, columns as declared]. */
const declaredKeys: Array<{ table: string; name: string; columns: string[] }> = [];
for (const [, value] of Object.entries(schema)) {
  if (!is(value, PgTable)) continue;
  const cfg = getTableConfig(value as any);
  for (const pk of cfg.primaryKeys) {
    const columns = pk.columns.map((c) => c.name);
    if (columns.length >= 2) declaredKeys.push({ table: cfg.name, name: pk.getName(), columns });
  }
}
ok(declaredKeys.length >= 4, `the schema has composite keys for this to hold (${declaredKeys.length} found)`);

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
  console.log(`\n=== 3. the read-back on this server (${dbName}) ===`);
  await withClient(TARGET, async (c) => {
    const version = (await c.query("SHOW server_version")).rows[0].server_version;
    await c.query("CREATE TABLE keyorder_k (id text NOT NULL, archive text NOT NULL, x int, CONSTRAINT keyorder_k_pk PRIMARY KEY (archive, id))");
    await c.query("CREATE TABLE keyorder_t (id text NOT NULL, archive text NOT NULL, x int, CONSTRAINT keyorder_t_pk PRIMARY KEY (id, archive))");
    const cols = async (sqlText: string) => (await c.query(sqlText)).rows.filter((r: any) => r.constraint_type === "PRIMARY KEY").map((r: any) => r.column_name).join(", ");
    const rawK = await cols(asRun("keyorder_k"));
    console.log(`  · PostgreSQL ${version}: drizzle-kit's statement AS SHIPPED returns (${rawK}) for a key that is (archive, id) on a table that is (id, archive)`);
    ok(await cols(orderKeyReadback(asRun("keyorder_k"))) === "archive, id", "ordered, a key created (archive, id) reads back (archive, id)");
    ok(await cols(orderKeyReadback(asRun("keyorder_t"))) === "id, archive", "ordered, a key created (id, archive) reads back (id, archive)");
    await c.query("DROP TABLE keyorder_k, keyorder_t");
  });

  console.log("\n=== 4. the tables an upgrade or a worker boot creates, then a push ===");
  await withClient(TARGET, async (c) => {
    await c.query("CREATE EXTENSION IF NOT EXISTS pg_trgm");
    await c.query("CREATE EXTENSION IF NOT EXISTS pgcrypto");
    await c.query(readFileSync(join(ROOT, "migrations", "0038_osv_mirror.sql"), "utf8"));
    // What a server that has BOOTED leaves behind and the push must not trip on:
    // a boot-created table with a SERIAL column (excluded from the push by
    // tablesFilter — but its sequence used to be listed as a stray to DROP)…
    await c.query("CREATE TABLE IF NOT EXISTS breach_likelihood_scores (id SERIAL PRIMARY KEY, tenant_id TEXT NOT NULL, score REAL)");
    // …and, where the server has it, an extension that puts views in public.
    const ext = await c.query("CREATE EXTENSION IF NOT EXISTS pg_stat_statements").then(() => true, () => false);
    console.log(`  · a boot-created SERIAL table is in place; pg_stat_statements ${ext ? "is installed (its views are in public)" : "is not available on this server — that half is not exercised here"}`);
  });
  judge("first push onto migration-created tables", push());

  console.log("\n=== … and a second push with nothing changed ===");
  judge("repeat push", push());

  const pk = await withClient(TARGET, async (c) =>
    (await c.query("SELECT conname, pg_get_constraintdef(oid) AS def FROM pg_constraint WHERE conrelid = 'osv_mirror_advisories'::regclass AND contype = 'p'")).rows[0]);
  ok(pk && pk.conname === "osv_mirror_advisories_archive_id_pk" && pk.def === "PRIMARY KEY (archive, id)",
    `the migration's key is still in place, untouched (${pk ? `${pk.conname}: ${pk.def}` : "no primary key!"})`);

  const seq = await withClient(TARGET, async (c) => (await c.query("SELECT 1 FROM pg_sequences WHERE schemaname = 'public' AND sequencename = 'breach_likelihood_scores_id_seq'")).rowCount);
  ok(seq === 1, "the boot-created table's sequence is still there after both pushes");

  console.log("\n=== 5. every declared composite key is, in the pushed database, in the order declared ===");
  await withClient(TARGET, async (c) => {
    for (const k of declaredKeys) {
      const row = (await c.query("SELECT pg_get_constraintdef(oid) AS def FROM pg_constraint WHERE conrelid = to_regclass($1) AND contype = 'p'", [`public.${k.table}`])).rows[0];
      const live = String(row?.def ?? "").replace(/^PRIMARY KEY \(|\)$/g, "").replace(/"/g, "");
      ok(live === k.columns.join(", "), `${k.table}.${k.name}: declared (${k.columns.join(", ")}), database (${live || "none"})`);
    }
  });
} finally {
  await withClient(adminUrl.toString(), (c) => c.query(`DROP DATABASE IF EXISTS ${dbName} WITH (FORCE)`)).catch((e) =>
    console.warn(`  (could not drop ${dbName}: ${e?.message ?? e})`));
}
finish();
