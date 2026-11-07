/** ExSIEM — release regression test. */
/**
 * OPS-01 / OPS-02 — a migration may not report success over an index it owns
 * that is missing or INVALID.
 *
 * OPS-01: tools/apply-sql-migrations.cjs keeps a file's header comment glued to
 * the first statement after it, and concurrentIndexName anchored on CREATE — so
 * 49 of the 86 shipped `CREATE INDEX CONCURRENTLY` statements (those preceded by
 * a comment, idx_security_logs_level among them) were never swept when an
 * earlier build had left them INVALID, nor checked afterwards. And a file the
 * ledger recorded as applied was skipped without looking at its indexes at all.
 *
 * OPS-02: tools/db-push.cjs caught every index-rebuild failure, returned a
 * count, and recorded the push fingerprint as a success — so the next run
 * skipped the push and nothing ever restored the dropped index.
 *
 * The live half uses DATABASE_URL (any scratch database; it creates and drops
 * its own tables).
 *
 * Run: npx tsx tests/ops-migration-index-integrity.test.ts
 */
import { readdirSync, readFileSync, existsSync } from "fs";
import { resolve } from "path";
import { requireLiveDb } from "./_require-live-db";

let passed = 0, failed = 0;
const ok = (c: boolean, msg: string) => { if (c) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); } };

const root = process.cwd();
const applierMod: any = await import(resolve(root, "tools", "apply-sql-migrations.cjs"));
const applier = applierMod.default ?? applierMod;
const pushMod: any = await import(resolve(root, "tools", "db-push.cjs"));
const push = pushMod.default ?? pushMod;

console.log("\n── OPS-01: every shipped CONCURRENTLY statement is recognised ──");
{
  let total = 0, recognised = 0;
  const missed: string[] = [];
  for (const d of [resolve(root, "migrations"), resolve(root, "server", "migrations")]) {
    if (!existsSync(d)) continue;
    for (const name of readdirSync(d).sort()) {
      if (!name.endsWith(".sql") || /^0000_/.test(name)) continue;
      const text = readFileSync(resolve(d, name), "utf8");
      if (!/CONCURRENTLY/i.test(text)) continue;
      total += (text.match(/CREATE\s+(?:UNIQUE\s+)?INDEX\s+CONCURRENTLY/gi) || []).length;
      // The applier's own statement walk — the same one the loop body uses.
      for (const stmt of applier.splitStatements(text)) {
        if (!/CREATE\s+(?:UNIQUE\s+)?INDEX\s+CONCURRENTLY/i.test(stmt)) continue;
        if (applier.concurrentIndexName(stmt)) recognised++;
        else missed.push(`${name}: ${stmt.slice(0, 80).replace(/\s+/g, " ")}`);
      }
    }
  }
  ok(total > 0 && recognised === total,
    `${recognised}/${total} shipped CREATE INDEX CONCURRENTLY statements get the invalid-index sweep and validity check` +
    (missed.length ? ` — missed: ${missed.slice(0, 5).join(" | ")}` : ""));
  ok(applier.concurrentIndexName("-- header\n/* block /* nested */ */\nCREATE INDEX CONCURRENTLY IF NOT EXISTS idx_x ON t(a)") === "idx_x",
    "a statement preceded by line and (nested) block comments is recognised");
  ok(applier.concurrentIndexName("-- CREATE INDEX CONCURRENTLY idx_fake ON t(a)\nSELECT 1") === null,
    "a commented-out CREATE is not mistaken for a statement");
}

console.log("\n── OPS-02: the push fingerprint is recorded only after every restore succeeded ──");
{
  const src = readFileSync(resolve(root, "tools", "db-push.cjs"), "utf8");
  const iRestore = src.indexOf("const restoreResult = await restoreDroppedIndexes(url, before);");
  const iGuard = src.indexOf("if (restoreResult.failed.length > 0)");
  const iRecord = src.indexOf("[PUSH_FINGERPRINT_KEY, fingerprint]");
  ok(iRestore > 0 && iGuard > iRestore && iRecord > iGuard,
    "main() checks restore failures between the rebuild and the fingerprint write");
  const iDebt = src.indexOf("const unpaid = await reconcileIndexDebt(url);");
  const iSkipDecision = src.indexOf("const before = await snapshotIndexes(url);");
  ok(iDebt > 0 && iDebt < iSkipDecision, "owed indexes are repaired on every run, including fingerprint-skip runs");
}

async function live() {
  if (!requireLiveDb("OPS-01/OPS-02 live index integrity")) return;
  const { Client } = await import("pg");
  const url = process.env.DATABASE_URL!;
  const client = new Client({ connectionString: url });
  await client.connect();
  const T = "ops_gate_idx_t";
  const IDX = "ops_gate_idx_u";
  const IDX2 = "ops_gate_idx_plain";
  try {
    await client.query(`DROP TABLE IF EXISTS ${T}`);
    await client.query(`DROP TABLE IF EXISTS schema_index_debt`);
    await client.query(`CREATE TABLE ${T} (id int, v int)`);
    await client.query(`INSERT INTO ${T} SELECT g, 1 FROM generate_series(1, 50) g`);

    console.log("\n── OPS-01 live: the ledger path still checks the indexes a file owns ──");
    await client.query(`CREATE INDEX CONCURRENTLY ${IDX2} ON ${T}(id)`);
    const fileText = `-- header comment\nCREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS ${IDX} ON ${T}(v);\n-- another\nCREATE INDEX CONCURRENTLY IF NOT EXISTS ${IDX2} ON ${T}(id);\n`;
    const owned = applier.concurrentIndexesOf(fileText);
    ok(owned.names.join(",") === `${IDX},${IDX2}` && owned.unrecognised.length === 0, "both comment-prefixed statements are owned by the file");
    try { await client.query(`CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS ${IDX} ON ${T}(v)`); } catch { /* duplicate key — leaves it INVALID */ }
    const unhealthy: string[] = await applier.unhealthyOwnedIndexes(client, owned.names);
    ok(unhealthy.length === 1 && unhealthy[0] === IDX, `an INVALID owned index is reported even though the ledger would say applied (got ${JSON.stringify(unhealthy)})`);
    await client.query(`DROP INDEX CONCURRENTLY IF EXISTS ${IDX}`);
    const unhealthy2: string[] = await applier.unhealthyOwnedIndexes(client, owned.names);
    ok(unhealthy2.length === 1 && unhealthy2[0] === IDX, "a MISSING owned index is reported too");

    console.log("\n── OPS-02 live: a failed restore is a structured failure, kept as debt ──");
    const before = new Map<string, string>([[IDX, `CREATE UNIQUE INDEX ${IDX} ON public.${T} USING btree (v)`]]);
    const res = await push.restoreDroppedIndexes(url, before);
    ok(typeof res === "object" && res.restored === 0 && Array.isArray(res.failed) && res.failed.length === 1 && res.failed[0].name === IDX,
      `restoreDroppedIndexes reports the rejected rebuild (got ${JSON.stringify({ restored: res?.restored, failed: res?.failed?.map((f: any) => f.name) })})`);
    const debt = await client.query(`SELECT name FROM schema_index_debt`);
    ok(debt.rows.length === 1 && debt.rows[0].name === IDX, "…and the owed index is persisted, so a later skip-run can still repair it");
    const stillOwed = await push.reconcileIndexDebt(url);
    ok(stillOwed.length === 1, "reconcile reports it still unpaid while the cause persists");
    await client.query(`DELETE FROM ${T} WHERE id > 1`);
    const nowOwed = await push.reconcileIndexDebt(url);
    const valid = await client.query(`SELECT i.indisvalid FROM pg_class c JOIN pg_index i ON i.indexrelid = c.oid WHERE c.relname = $1`, [IDX]);
    ok(nowOwed.length === 0 && valid.rows[0]?.indisvalid === true, "once the cause is fixed, reconcile rebuilds it valid");
    ok((await client.query(`SELECT 1 FROM schema_index_debt`)).rowCount === 0, "…and clears the debt");
  } finally {
    await client.query(`DROP TABLE IF EXISTS ${T}`).catch(() => {});
    await client.query(`DROP TABLE IF EXISTS schema_index_debt`).catch(() => {});
    await client.end().catch(() => {});
  }
}

await live();
console.log(`\nOPS migration index integrity: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
