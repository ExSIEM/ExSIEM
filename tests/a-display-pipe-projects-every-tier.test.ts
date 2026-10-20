/** ExSIEM — release regression test. */
/**
 * A display pipe projects every tier's rows, once, after the merge.
 *
 * `| table a, b` and `| fields …` are a projection. On a long-range query the
 * engine ran them on the hot (PostgreSQL) rows BEFORE merging the ClickHouse
 * and cold-Parquet rows, so the merge sorted hot rows whose `timestamp` the
 * projection had just dropped, and the historical rows were never projected at
 * all: a 95-day `| table id, process.name` returned cold rows with every
 * column — recorded as open in docs/EXNORM.md on 2026-10-14 when the document
 * reached the tiers. Now a raw-row query's display pipes are split off
 * (splitDisplayPipes), the row-shaping pipes run on the hot rows and on each
 * historical batch, and the display pipes run once over the merged, sliced
 * rows. Hot rows and cold rows come back the same shape.
 *
 * Two halves: the splitter and the engine wiring are checked without a
 * database; the end-to-end half seeds hot rows into security_logs and cold
 * rows into a Parquet object under a temporary COLD_STORAGE_PATH, referenced
 * from log_object_references, and runs real 95-day queries (ClickHouse off, so
 * the cold-only fan-out serves the older window).
 *
 * Run: npx tsx tests/a-display-pipe-projects-every-tier.test.ts
 */
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { readFileSync } from "node:fs";
import { requireLiveDb } from "./_require-live-db";

process.env.SESSION_SECRET ??= "x".repeat(48);
process.env.FIELD_ENCRYPTION_KEY ??= "x".repeat(64);
process.env.EXSIEM_COLD_MASTER_KEY ??= "y".repeat(64);
process.env.EXSIEM_OFFLINE ??= "true";
delete process.env.CLICKHOUSE_URL;
// The cold tier's root, decided before any server module is imported (both the
// writer and the reader read it at module load).
const COLD = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-display-gate-"));
process.env.COLD_STORAGE_PATH = COLD;

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const keysOf = (r: any) => Object.keys(r ?? {}).sort().join(",");

console.log("\n── the splitter, and the engine's wiring (no database) ──");
{
  const eng: any = await import("../server/exqlEngine");
  const pipes: any[] = [
    { type: "where", args: { field: "np.process.name", operator: "=", value: "cmd.exe" } },
    { type: "eval", args: { expression: "p = process.name" } },
    { type: "table", args: { fields: ["id", "p"] } },
    { type: "head", args: { n: 10 } },
  ];
  const split = eng.splitDisplayPipes(pipes, true);
  ok(split.display.length === 1 && split.display[0].type === "table", "a raw-row query's `table` is a display pipe");
  ok(split.shaping.map((p: any) => p.type).join() === "where,eval,head", `…and where/eval/head stay in order as row-shaping pipes  [got ${split.shaping.map((p: any) => p.type).join()}]`);
  const fieldsSplit = eng.splitDisplayPipes([{ type: "fields", args: { fields: ["id"], exclude: true } }, { type: "rename", args: {} }], true);
  ok(fieldsSplit.display.length === 1 && fieldsSplit.display[0].type === "fields" && fieldsSplit.shaping[0].type === "rename", "`fields` (include or exclude) is a display pipe too");
  const notRaw = eng.splitDisplayPipes(pipes, false);
  ok(notRaw.display.length === 0 && notRaw.shaping === pipes, "a query whose rows are not raw log rows keeps every pipe where it was (stats, dedup, transaction… are not re-ordered)");

  const src = readFileSync(path.join(process.cwd(), "server/exqlEngine.ts"), "utf8");
  ok(/const \{ shaping: hotPipes, display: displayPipes \} = splitDisplayPipes\(pipesForProcessing, rowsAreRawLogRows\);\s*rows = _applyPP\(rows, hotPipes,/.test(src), "the hot rows get the shaping pipes before the fan-out");
  ok(/if \(displayPipes\.length > 0\) rows = _applyPP\(rows, displayPipes\);/.test(src), "the display pipes run once, after the merge and the head/tail chain");
  ok(src.includes("shapeTierRows(filterTierRows(chFresh, tierResidualFilters, tierDocumentStats))") &&
     src.includes("shapeTierRows(filterTierRows(gapNorm, tierResidualFilters, tierDocumentStats))") &&
     src.includes("shapeTierRows(coldFiltered.filter((r: any) => r.id == null || !pgIds.has(r.id)))"),
    "every historical batch is shaped after its residual pass and id-dedup (ClickHouse, the gap-fill, the cold-only read)");
  ok(/const tierShapingPipes = hotPipes\.filter\(p => p\.type !== "head" && p\.type !== "tail"\);/.test(src), "…with the shaping pipes minus head/tail (the merge slices)");
  ok(/pr = _applyPP\(pr, hotPipes\.filter\(p => p\.type !== "head" && p\.type !== "tail"\), undefined\);/.test(src), "the global-page re-fetch shapes its rows the same way");
  ok(readFileSync(path.join(process.cwd(), ".github/workflows/ci.yml"), "utf8").includes("tests/a-display-pipe-projects-every-tier.test.ts"), "wired into ci.yml");
}

if (!requireLiveDb("the display-pipe tier exercise")) {
  console.log(`\n  A display pipe projects every tier: ${passed} passed, ${failed} failed (database half skipped)`);
  fs.rmSync(COLD, { recursive: true, force: true });
  process.exit(failed > 0 ? 1 : 0);
}

const pg = (await import("pg")).default;
const { purgeTenant, tenantResidue } = await import("./_tenant-cleanup");
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const TENANT = `exql-display-${randomUUID().slice(0, 8)}`;
const SOURCE = `display-gate-${TENANT}`;
const now = Date.now();
const doc = (name: string, host: string) => ({ process: { name }, host: { name: host }, winlog: { event_id: 4688 } });

try {
  console.log("\n── seed: three hot rows, three cold rows, one tenant ──");
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3) ON CONFLICT (id) DO NOTHING`, [TENANT, "display-pipe probe", `${TENANT}@example.test`]);
  for (let i = 0; i < 3; i++) {
    await pool.query(
      `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, source_ip, normalized_payload)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
      [`${TENANT}-hot-${i}`, TENANT, new Date(now - i * 60_000).toISOString(), SOURCE, "info", "process", `hot ${i}`, "10.0.0.5", JSON.stringify(doc(i ? "powershell.exe" : "cmd.exe", `hot-${i}`))],
    );
  }
  const { writeParquet } = await import("../server/parquetColdWriter");
  const t0 = now - 60 * 864e5;
  const coldRows = [0, 1, 2].map((i) => ({ id: `${TENANT}-cold-${i}`, tenantId: TENANT, timestamp: new Date(t0 + i * 60_000), source: SOURCE, level: "info", category: "process", message: `cold ${i}`, sourceIp: "10.0.0.9", normalizedPayload: doc(i ? "powershell.exe" : "cmd.exe", `cold-${i}`) }));
  const key = `display-gate/${TENANT}.parquet`;
  fs.mkdirSync(path.dirname(path.join(COLD, key)), { recursive: true });
  await writeParquet(coldRows, { outputPath: path.join(COLD, key), compression: "BROTLI" });
  await pool.query(
    `INSERT INTO log_object_references (tenant_id, object_key, storage_tier, storage_backend, bucket_name, row_count, min_timestamp, max_timestamp, partition_date, file_format, compression_format, file_size_bytes, is_encrypted)
     VALUES ($1,$2,'cold','local','local',$3,$4,$5,$4,'parquet','brotli',$6,false)`,
    [TENANT, key, coldRows.length, coldRows[0].timestamp.toISOString(), coldRows[2].timestamp.toISOString(), fs.statSync(path.join(COLD, key)).size],
  );

  const { executeExQL } = await import("../server/exqlEngine");
  const run = async (q: string) => await executeExQL(q, TENANT) as any;

  console.log("\n── `| table` on a 95-day query: every row is the projection, hot and cold alike ──");
  let r = await run(`logs source=${SOURCE} last 95d | table id, process.name`);
  ok(r.plan?.tiers?.includes("cold_parquet"), `the cold tier served the older window  [tiers ${JSON.stringify(r.plan?.tiers)}]`);
  ok(r.rows.length === 6, `all six rows are returned  [got ${r.rows.length}]`);
  ok(r.rows.every((x: any) => keysOf(x) === "id,process.name"), `every row has exactly the two projected columns  [got ${[...new Set(r.rows.map(keysOf))].join(" | ")}]`);
  const coldProjected = r.rows.filter((x: any) => String(x.id).includes("-cold-"));
  ok(coldProjected.length === 3 && coldProjected.every((x: any) => typeof x["process.name"] === "string"), `the cold rows carry the document field through the projection  [got ${JSON.stringify(coldProjected)}]`);
  ok(r.rows.slice(0, 3).every((x: any) => String(x.id).includes("-hot-")), "…and newest-first order survived the projection (the merge sorted on a timestamp the projection had not yet dropped)");

  console.log("\n── row-shaping pipes reach the cold rows too ──");
  r = await run(`logs source=${SOURCE} last 95d | eval who = process.name | rename who as program | fields id, program`);
  ok(r.rows.length === 6 && r.rows.every((x: any) => keysOf(x) === "id,program" && typeof x.program === "string"), `eval + rename + fields: six rows of {id, program}  [got ${[...new Set(r.rows.map(keysOf))].join(" | ")}]`);
  r = await run(`logs source=${SOURCE} last 95d | where process.name = cmd.exe | table id`);
  ok(r.rows.map((x: any) => x.id).sort().join() === [`${TENANT}-cold-0`, `${TENANT}-hot-0`].join(), `a document predicate and a projection compose across tiers  [got ${r.rows.map((x: any) => x.id).join()}]`);

  console.log("\n── head/tail still slice the merged pool before the projection ──");
  r = await run(`logs source=${SOURCE} last 95d | tail 2 | table id`);
  ok(r.rows.length === 2 && r.rows.every((x: any) => String(x.id).includes("-cold-")), `tail 2 keeps the two oldest (cold) rows, projected  [got ${r.rows.map((x: any) => x.id).join()}]`);

  console.log("\n── a short-range query is untouched ──");
  r = await run(`logs source=${SOURCE} last 1h | table id, process.name`);
  ok(r.rows.length === 3 && r.rows.every((x: any) => keysOf(x) === "id,process.name"), "hot-only: three projected rows, as before");
} finally {
  console.log("\n=== cleanup ===");
  await pool.query(`DELETE FROM log_object_references WHERE tenant_id = $1`, [TENANT]).catch(() => undefined);
  await purgeTenant(pool as any, TENANT);
  const residue = await tenantResidue(pool as any, TENANT);
  ok(residue.total === 0, `no residue for ${TENANT}  [${JSON.stringify(residue.byTable)}]`);
  await pool.query(`DELETE FROM tenants WHERE id = $1`, [TENANT]).catch(() => undefined);
  await pool.end();
  fs.rmSync(COLD, { recursive: true, force: true });
}

console.log(`\n=== A display pipe projects every tier: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { for (const f of failures) console.log("  - " + f); process.exit(1); }
process.exit(0);
