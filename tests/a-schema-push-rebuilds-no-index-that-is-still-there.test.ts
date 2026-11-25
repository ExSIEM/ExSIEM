/** ExSIEM — release regression test. */
/**
 * An upgrade does not rebuild the indexes it already has.
 *
 * WHY. An upgrade on an install with months of logs took about an hour. Two
 * things did it, and neither showed as an error:
 *
 *   1. `drizzle-kit push` compares the live database with shared/schema.ts and
 *      nothing else. Most indexes are created by SQL migrations and by the
 *      server, so every push began with DROP INDEX for each of them — 63 on a
 *      database that had been installed and started once, 14 on security_logs,
 *      two trigram GINs and a JSONB GIN among them — and tools/db-push.cjs then
 *      rebuilt every one over the full tables. That ran whenever a release
 *      touched shared/schema.ts at all.
 *
 *   2. The server retires a list of indexes at every start (dbOptimize.ts,
 *      DROP_HEAVY_INDEXES). The SQL-migration applier did not know the list:
 *      on EVERY update it found them "missing", re-applied the migration and
 *      built them again — nine on security_logs — for the next start to drop.
 *
 * Now a DROP INDEX from drizzle-kit is not run, a CREATE INDEX for an index
 * that is already there is run only if PostgreSQL says the definition differs
 * (tools/lib/drizzle-kit-readback.cjs), and a retired index is neither counted
 * as missing nor built (tools/apply-sql-migrations.cjs).
 *
 * WHAT IS PINNED, with the real tools on a scratch database:
 *   1. the statements are recognised as drizzle-kit writes them;
 *   2. after an install and a start, a schema-changing update leaves EVERY
 *      index on the very same file — none dropped, none rebuilt — and builds
 *      none of the retired ones;
 *   3. an index whose definition really changed is rebuilt, and only that one;
 *   4. a declared index that is missing is created;
 *   5. an update with nothing changed does not touch an index either.
 *
 * "The same file" is pg_relation_filenode: a rebuilt index gets a new one, so
 * this cannot pass on an index that was dropped and quietly put back.
 *
 * Run: DATABASE_URL=postgres://… npx tsx tests/a-schema-push-rebuilds-no-index-that-is-still-there.test.ts
 */
import { spawnSync } from "node:child_process";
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
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
function finish(): never {
  console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
  if (failed > 0) console.log("FAILURES:\n - " + failures.join("\n - "));
  process.exit(failed > 0 ? 1 : 0);
}

const require_ = createRequire(import.meta.url);
const { DROP_INDEX_RE, CREATE_INDEX_RE, indexShape, guardIndexStatement } = require_("../tools/lib/drizzle-kit-readback.cjs");
const { retiredIndexes } = require_("../tools/apply-sql-migrations.cjs");

console.log("\n=== 1. drizzle-kit's index statements are recognised ===");
{
  ok(DROP_INDEX_RE.exec('DROP INDEX "idx_security_logs_message_trgm";')?.[1] === "idx_security_logs_message_trgm", "DROP INDEX \"name\";");
  ok(DROP_INDEX_RE.exec('DROP INDEX IF EXISTS "public"."idx_x" CASCADE;')?.[1] === "idx_x", "…with IF EXISTS, a schema and CASCADE");
  const c = CREATE_INDEX_RE.exec('CREATE INDEX "idx_a" ON "security_logs" USING btree ("tenant_id",lower(source_ip),"timestamp");');
  ok(c?.[2] === "idx_a" && c?.[3] === '"security_logs"' && /^USING btree/.test(c?.[4] ?? ""), "CREATE INDEX \"name\" ON \"table\" USING …");
  ok(CREATE_INDEX_RE.exec('CREATE UNIQUE INDEX IF NOT EXISTS "u" ON "public"."t" USING btree ("a") WHERE "t"."b" IS NOT NULL;')?.[1]?.trim() === "UNIQUE", "…and the UNIQUE form");
  for (const other of ['ALTER TABLE "t" DROP COLUMN "x";', 'DROP TABLE "t";', "SELECT 1", 'ALTER TABLE "t" DROP CONSTRAINT "c";']) {
    ok(guardIndexStatement(other, async () => ({ rows: [] })) === null, `another statement is left to run as written: ${other}`);
  }
  let ran = 0;
  const res = await guardIndexStatement('DROP INDEX "idx_x";', async () => { ran++; return { rows: [] }; });
  ok(ran === 0 && Array.isArray(res?.rows), "a DROP INDEX reaches the database as nothing at all");
  ok(indexShape("CREATE INDEX a ON public.t USING btree (x, lower(y)) WHERE (z IS NOT NULL)") === indexShape("CREATE INDEX b ON pg_temp_3.p USING btree (x, lower(y)) WHERE (z IS NOT NULL)")
    && indexShape("CREATE INDEX a ON public.t USING btree (x)") !== indexShape("CREATE UNIQUE INDEX a ON public.t USING btree (x)")
    && indexShape("CREATE INDEX a ON public.t USING btree (x)") !== indexShape("CREATE INDEX a ON public.t USING btree (x DESC)"),
    "two definitions are the same index when only the name and the table's name differ");
  const retired = retiredIndexes();
  ok(retired.size >= 10 && retired.has("idx_security_logs_level") && retired.has("idx_security_logs_message_tsv"), `the retired list is read from server/dbOptimize.ts  [${retired.size} names]`);
}

if (!requireLiveDb("what an update does to the indexes")) finish();

const { Client } = await import("pg");
const base = new URL(process.env.DATABASE_URL!);
const dbName = `exsiem_keepidx_${process.pid}_${Date.now().toString(36)}`;
const adminUrl = new URL(base.toString()); adminUrl.pathname = "/postgres";
const target = new URL(base.toString()); target.pathname = `/${dbName}`;
const TARGET = target.toString();
async function withClient<T>(url: string, fn: (c: any) => Promise<T>): Promise<T> {
  const c = new Client({ connectionString: url });
  await c.connect();
  try { return await fn(c); } finally { await c.end().catch(() => {}); }
}
/** `npm run db:migrate`, as exsiem-update runs it. */
function migrate(env: Record<string, string> = {}): { status: number | null; out: string } {
  const res = spawnSync(process.execPath, ["tools/db-push.cjs"], {
    cwd: ROOT, encoding: "utf8", timeout: 900_000, env: { ...process.env, DATABASE_URL: TARGET, ...env },
  });
  return { status: res.status, out: `${res.stdout ?? ""}${res.stderr ?? ""}`.replace(/\x1b\[[0-9;]*[A-Za-z]/g, "") };
}
type Idx = { node: string; def: string; table: string };
const indexes = () => withClient(TARGET, async (c) => {
  const r = await c.query(`SELECT i.indexrelid::regclass::text AS name, pg_relation_filenode(i.indexrelid)::text AS node, pg_get_indexdef(i.indexrelid) AS def, i.indrelid::regclass::text AS tbl
                             FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public'`);
  return new Map<string, Idx>(r.rows.map((x: any) => [x.name.replace(/^"|"$/g, ""), { node: x.node, def: x.def, table: x.tbl }]));
});
const moved = (before: Map<string, Idx>, after: Map<string, Idx>) => ({
  gone: [...before.keys()].filter((n) => !after.has(n)),
  rebuilt: [...before.keys()].filter((n) => after.has(n) && after.get(n)!.node !== before.get(n)!.node),
});

await withClient(adminUrl.toString(), (c) => c.query(`CREATE DATABASE ${dbName}`));
try {
  console.log(`\n=== 2. install, start, then an update that changes the schema (${dbName}) ===`);
  const first = migrate();
  ok(first.status === 0, `the install's schema step succeeds  [exit ${first.status}]${first.status === 0 ? "" : "\n" + first.out.slice(-1500)}`);
  const retired = [...retiredIndexes()];
  // What a start does to the index set: the retired ones go. And an index the
  // server builds for itself, declared nowhere in shared/schema.ts.
  await withClient(TARGET, async (c) => {
    for (const n of retired) await c.query(`DROP INDEX IF EXISTS "${n}"`);
    await c.query(`CREATE INDEX idx_keepidx_boot_made ON security_logs USING gin (message gin_trgm_ops)`);
    // A release that touches the schema: here, a column the schema file does not have.
    await c.query(`ALTER TABLE alert_rules ADD COLUMN zz_keepidx_drift text`);
  });
  const before = await indexes();
  const onLogs = [...before.values()].filter((i) => i.table === "security_logs").length;
  const update = migrate({ EXSIEM_FORCE_DB_PUSH: "1" });
  const after = await indexes();
  ok(update.status === 0 && /Changes applied/.test(update.out), `the update's schema push runs and applies its changes  [exit ${update.status}]${update.status === 0 ? "" : "\n" + update.out.slice(-1500)}`);
  const m = moved(before, after);
  ok(m.gone.length === 0, `not one of the ${before.size} indexes is gone  [${m.gone.slice(0, 5).join(", ") || "none"}]`);
  ok(m.rebuilt.length === 0, `not one was rebuilt — each is still the same file, ${onLogs} of them on security_logs  [${m.rebuilt.slice(0, 5).join(", ") || "none"}]`);
  ok(!/rebuilding \d+ index|restored index dropped by push/.test(update.out), "the updater had nothing to put back");
  const kept = Number(/(\d+) index\(es\) drizzle-kit listed to drop were KEPT/.exec(update.out)?.[1] ?? 0);
  ok(kept >= 20, `it says how many it kept that drizzle-kit listed to drop  [${kept}]`);
  ok(after.has("idx_keepidx_boot_made"), "an index only the server made is among them");
  const back = retired.filter((n) => after.has(n));
  ok(back.length === 0 && !/re-applying/.test(update.out), `none of the ${retired.length} retired indexes is built again  [${back.slice(0, 5).join(", ") || "none"}]`);
  const drift = await withClient(TARGET, (c) => c.query(`SELECT 1 FROM information_schema.columns WHERE table_name = 'alert_rules' AND column_name = 'zz_keepidx_drift'`));
  ok(drift.rowCount === 0, "and the schema change itself was applied");

  console.log("\n=== 3. an index whose definition really changed ===");
  // A declared, single-table btree index; give the live one a different column.
  const declared: { name: string; table: string }[] = [];
  for (const t of Object.values(schema)) {
    if (!is(t, PgTable)) continue;
    const cfg = getTableConfig(t as any);
    for (const ix of cfg.indexes) {
      const n = (ix as any).config?.name as string | undefined;
      if (n && after.has(n) && /USING btree \(tenant_id, /.test(after.get(n)!.def) && !/WHERE|lower\(|DESC/.test(after.get(n)!.def)) declared.push({ name: n, table: cfg.name });
    }
  }
  const pick = declared[0];
  ok(!!pick, `a declared two-column index to change is found  [${pick?.name} on ${pick?.table}]`);
  if (pick) {
    const original = after.get(pick.name)!;
    await withClient(TARGET, async (c) => {
      await c.query(`DROP INDEX "${pick.name}"`);
      await c.query(`CREATE INDEX "${pick.name}" ON "${pick.table}" USING btree (tenant_id)`);
    });
    const b3 = await indexes();
    const r3 = migrate({ EXSIEM_FORCE_DB_PUSH: "1" });
    const a3 = await indexes();
    ok(r3.status === 0 && a3.get(pick.name)?.def === original.def, `it is rebuilt to the declared definition  [${a3.get(pick.name)?.def.replace(/^.* USING /, "USING ")}]`);
    ok(new RegExp(`rebuilt because their definition changed: [^\\n]*${pick.name}`).test(r3.out), "and the update says which one and why");
    const m3 = moved(b3, a3);
    ok(m3.gone.length === 0 && m3.rebuilt.length === 1 && m3.rebuilt[0] === pick.name, `only that one: every other index is still the same file  [rebuilt: ${m3.rebuilt.join(", ")}]`);

    console.log("\n=== 4. a declared index that is missing ===");
    await withClient(TARGET, (c) => c.query(`DROP INDEX "${pick.name}"`));
    const r4 = migrate({ EXSIEM_FORCE_DB_PUSH: "1" });
    const a4 = await indexes();
    ok(r4.status === 0 && a4.get(pick.name)?.def === original.def, "is created");
    ok(moved(a3, a4).rebuilt.filter((n) => n !== pick.name).length === 0, "and nothing else is touched");
  }

  console.log("\n=== 5. an update with nothing changed ===");
  const b5 = await indexes();
  const r5 = migrate();
  const a5 = await indexes();
  const m5 = moved(b5, a5);
  ok(r5.status === 0 && m5.gone.length === 0 && m5.rebuilt.length === 0 && retired.every((n) => !a5.has(n)), `leaves every index where it was and builds no retired one  [exit ${r5.status}]`);
} finally {
  await withClient(adminUrl.toString(), (c) => c.query(`DROP DATABASE IF EXISTS ${dbName} WITH (FORCE)`)).catch((e) =>
    console.log(`  (could not drop ${dbName}: ${e?.message ?? e})`));
}
finish();
