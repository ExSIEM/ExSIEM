/**
 * An index build must not stop ingest, and a failed one must not stay invalid
 * forever.
 *
 * Two defects, one subject.
 *
 * 1. A plain `CREATE INDEX` takes a SHARE lock on the table: reads continue,
 *    every write blocks until the build finishes. On a SIEM the tables that
 *    most need indexes are the ones under continuous write load, so an upgrade
 *    that builds one is an upgrade that stops recording. Twelve indexes across
 *    three shipped migrations landed on pre-existing tables that way —
 *    security_audit_events, alerts (a trigram GIN, the slowest build of the
 *    set), log_offense_mapping, offense_activities, agent_activity and the
 *    rest. Building a table's index in the same file that CREATEs the table is
 *    fine and stays plain: nothing else can be writing to it yet.
 *
 * 2. `CREATE INDEX CONCURRENTLY` does not roll back. When it fails — a
 *    cancelled deploy, a lock timeout, a duplicate key, a full disk — the index
 *    stays behind with pg_index.indisvalid = false, and re-running the
 *    IDENTICAL `IF NOT EXISTS` statement answers "already exists, skipping" and
 *    leaves it invalid. Measured here against the live server, not quoted from
 *    the manual. So the applier's "a mid-file failure heals on re-run" property
 *    was exactly false for the statements that depend on it: every later run
 *    reports success while the planner ignores the index and the query it was
 *    built for is back to a sequential scan, with nothing to say so.
 *
 * The live half runs only with DATABASE_URL; the source half always runs.
 *
 * Run: npx tsx tests/migration-index-concurrency.test.ts
 */
import { readdirSync, readFileSync, existsSync } from "fs";
import { resolve } from "path";
import { requireLiveDb } from "./_require-live-db";

let passed = 0, failed = 0;
const ok = (c: boolean, msg: string) => { if (c) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); } };

const root = process.cwd();
const dirs = [resolve(root, "migrations"), resolve(root, "server", "migrations")].filter((d) => existsSync(d));

type Mig = { key: string; text: string };
const migs: Mig[] = [];
for (const d of dirs) {
  for (const name of readdirSync(d).sort()) {
    if (!name.endsWith(".sql")) continue;
    // 0000_* is drizzle's baseline dump. The applier skips it outright (push
    // has already created the schema), so its DDL never runs against a live
    // table and its lock behaviour is not this gate's business.
    if (/^0000_/.test(name)) continue;
    migs.push({ key: `${d.endsWith("server/migrations") ? "server/" : ""}migrations/${name}`, text: readFileSync(resolve(d, name), "utf8") });
  }
}

console.log("\n── an index on a table the file did not create is built CONCURRENTLY ──");
{
  const offenders: string[] = [];
  for (const m of migs) {
    // Tables this file creates itself — indexing those cannot block anyone.
    const created = new Set<string>();
    for (const c of m.text.matchAll(/CREATE\s+(?:UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?"?([\w$]+)"?/gi)) {
      created.add(c[1].toLowerCase());
    }
    for (const c of m.text.matchAll(/CREATE\s+(?:UNIQUE\s+)?INDEX\s+(CONCURRENTLY\s+)?(?:IF\s+NOT\s+EXISTS\s+)?"?([\w$]+)"?\s+ON\s+(?:ONLY\s+)?"?([\w$]+)"?/gi)) {
      const [, concurrently, idxName, table] = c;
      if (concurrently) continue;
      if (created.has(table.toLowerCase())) continue;
      offenders.push(`${m.key}: ${idxName} ON ${table}`);
    }
  }
  ok(offenders.length === 0,
    offenders.length === 0
      ? `none of the ${migs.length} applied migrations blocks writes to build an index`
      : `these block every write to an existing table for the length of the build: ${offenders.join("; ")}`);
}

console.log("\n── an index is dropped CONCURRENTLY too ──");
{
  // The other direction has the worse lock. A plain DROP INDEX takes ACCESS
  // EXCLUSIVE: reads wait as well as writes, and because Postgres queues lock
  // requests in order, a DROP parked behind one long-running SELECT puts every
  // INSERT on that table behind itself for as long as that read lasts —
  // measured elsewhere in this repo at 22.5 s for a one-row insert. The first
  // migration to drop an index (0033, the audit's prefix-redundant four) lands
  // on security_audit_events, which is written on every administrative action.
  const offenders: string[] = [];
  let drops = 0;
  for (const m of migs) {
    // Statements only: a migration's header explains the lock it avoids, and
    // "a plain DROP INDEX takes…" in a comment is not a statement.
    const code = m.text.replace(/--[^\n]*/g, "");
    for (const c of code.matchAll(/DROP\s+INDEX\s+(CONCURRENTLY\s+)?(?:IF\s+EXISTS\s+)?"?([\w$]+)"?/gi)) {
      const [, concurrently, idxName] = c;
      drops++;
      if (!concurrently) offenders.push(`${m.key}: ${idxName}`);
    }
  }
  ok(drops > 0, `${drops} DROP INDEX statement(s) across the applied migrations — the scan has something to check`);
  ok(offenders.length === 0,
    offenders.length === 0
      ? "every one of them is CONCURRENTLY, so reads and writes continue while the index goes"
      : `these take ACCESS EXCLUSIVE on a live table and queue ingest behind whatever read holds it: ${offenders.join("; ")}`);
}

console.log("\n── the applier clears an invalid index rather than skipping it ──");
{
  const src = readFileSync(resolve(root, "tools", "apply-sql-migrations.cjs"), "utf8");
  ok(/function concurrentIndexName\(/.test(src), "it can tell which index a CONCURRENTLY statement builds");
  ok(/indisvalid/.test(src) && /DROP INDEX CONCURRENTLY IF EXISTS/.test(src),
    "…and drops an existing invalid one before rebuilding, because IF NOT EXISTS would skip it");
  ok(/pg_locks/.test(src) && /pg_backend_pid\(\)/.test(src),
    "…but never drops one another session is still building (indisvalid=false is also how a live build looks)");
  ok(/if \(idx\) await sweepInvalidIndex\(client, idx\);\s*\n\s*await client\.query\(stmt\);/.test(src),
    "…and the sweep runs BEFORE the create, not after");
  ok(/if \(idx\) await assertIndexValid\(client, idx\)/.test(src),
    "…and a build that comes out invalid stops the file being recorded as applied");
}

async function live() {
  // Exit 0 must not mean two different things: CI has a database, so a missing
  // one there is a broken job rather than a pass.
  if (!requireLiveDb("the invalid-index proof")) return;
  const { Client } = await import("pg");
  const client = new (Client as any)({ connectionString: process.env.DATABASE_URL });
  await client.connect();
  const T = "mic_probe";
  const IDX = "idx_mic_probe_v";
  try {
    console.log("\n── measured: a failed CONCURRENTLY build leaves an index that IF NOT EXISTS then skips ──");
    await client.query(`DROP TABLE IF EXISTS ${T}`);
    await client.query(`CREATE TABLE ${T} (id int, v int)`);
    // Every row shares v, so a UNIQUE build is guaranteed to fail — a
    // deterministic stand-in for the cancelled deploy or full disk.
    await client.query(`INSERT INTO ${T} SELECT g, 1 FROM generate_series(1, 100) g`);

    let threw = false;
    try { await client.query(`CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS ${IDX} ON ${T}(v)`); }
    catch { threw = true; }
    ok(threw, "the build fails, as it must");

    const state = async () => (await client.query(
      `SELECT i.indisvalid FROM pg_class c JOIN pg_index i ON i.indexrelid = c.oid WHERE c.relname = $1`, [IDX])).rows[0];
    ok((await state())?.indisvalid === false, "…and it did NOT roll back — the index is there, marked invalid");

    await client.query(`CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS ${IDX} ON ${T}(v)`);
    ok((await state())?.indisvalid === false,
      "…and re-running the identical statement skips it, so a re-run does NOT heal it");

    console.log("\n── …and the applier's sweep does heal it ──");
    // The applier's OWN sweep, not a copy of it — a gate that reimplements the
    // behaviour it is checking proves only that the copy works.
    const applier: any = await import(resolve(root, "tools", "apply-sql-migrations.cjs"));
    const mod = applier.default ?? applier;
    ok(mod.concurrentIndexName(`CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS ${IDX} ON ${T}(v)`) === IDX,
      "the applier reads the index name out of the statement");
    ok(mod.concurrentIndexName(`CREATE INDEX IF NOT EXISTS ${IDX} ON ${T}(v)`) === null,
      "…and does not claim a non-concurrent statement");
    await mod.sweepInvalidIndex(client, IDX);
    ok((await state()) === undefined, "…and its sweep drops the invalid index");
    // Remove the duplicate that made the build fail, then rebuild for real.
    await client.query(`DELETE FROM ${T} WHERE id > 1`);
    await client.query(`CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS ${IDX} ON ${T}(v)`);
    ok((await state())?.indisvalid === true, "…and the rebuild is valid, so the planner will use it");

    // The second helper: the loop body calls it after every concurrent build so
    // an index that came out unusable stops the file being recorded as applied.
    let validThrew = false;
    try { await mod.assertIndexValid(client, IDX); } catch { validThrew = true; }
    ok(!validThrew, "assertIndexValid accepts the valid index");
    // Put it back into the invalid state and check the guard actually fires.
    await client.query(`DROP INDEX CONCURRENTLY IF EXISTS ${IDX}`);
    await client.query(`INSERT INTO ${T} SELECT g, 1 FROM generate_series(2, 50) g`);
    try { await client.query(`CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS ${IDX} ON ${T}(v)`); } catch { /* expected */ }
    let invalidThrew = false;
    try { await mod.assertIndexValid(client, IDX); } catch { invalidThrew = true; }
    ok(invalidThrew, "…and refuses the invalid one, so the ledger is not written over a broken index");
  } finally {
    await client.query(`DROP TABLE IF EXISTS ${T}`).catch(() => {});
    await client.end().catch(() => {});
  }
}

await live();
console.log(`\nMigration index concurrency: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
