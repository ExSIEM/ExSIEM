/** ExSIEM — release regression test. */
/**
 * A tenant's cold tier exports as open Parquet that other engines read without
 * ExSIEM — and the archive itself stays encrypted.
 *
 * WHAT THIS DRIVES. The real tiering engine (runTieringCycle) moves aged events
 * into an ENCRYPTED cold bucket, once as Parquet and once as gzip NDJSON, with
 * events on both sides of a UTC midnight. tools/exsiem-archive-export.ts then
 * exports them (server/coldArchiveExport.ts).
 *
 * WHAT IT CHECKS.
 *   1. the stored objects are ciphertext (no Parquet magic, no plaintext);
 *   2. the export is Hive-partitioned by each ROW's UTC day — the midnight
 *      batch lands in two dt= partitions, though its cold object has one folder;
 *   3. every event comes back once, from both stored formats, with its fields
 *      and raw line intact, and no other tenant's event comes with it;
 *   4. SNAPPY, and the footer names the format, schema version, tenant and source;
 *   5. the manifest's rows, files and sha256 match what is on disk;
 *   6. --from/--to cut by event time; a re-run replaces, never doubles;
 *   7. an object that cannot be read makes the export INCOMPLETE (exit 2, named
 *      in the manifest) rather than quietly shorter; plaintext is refused inside
 *      the cold directory;
 *   8. when python3 has duckdb, DuckDB reads the export with hive partitioning
 *      and counts the same rows (otherwise reported NOT VERIFIED, not passed).
 *
 * Run: DATABASE_URL=… npx tsx tests/open-archive-export.test.ts
 */
import { mkdtempSync, readFileSync, existsSync, readdirSync, rmSync, mkdirSync } from "node:fs";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) { console.error("DATABASE_URL must be set — this gate drives the real tiering engine against a real database."); process.exit(1); }
process.env.SESSION_SECRET ||= randomUUID() + randomUUID();
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";
const COLD = mkdtempSync(join(tmpdir(), "oa-cold-"));
process.env.COLD_STORAGE_PATH = COLD;
process.env.COLD_EXPORT_DIR = COLD;
process.env.EXSIEM_COLD_MASTER_KEY = randomBytes(32).toString("hex");
delete process.env.EXSIEM_COLD_MASTER_KEY_FILE;

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const S = randomUUID().slice(0, 8);
const T = `oa-${S}`, OTHER = `oa-other-${S}`;
// A UTC midnight 40 days ago: events either side of it.
const MID = new Date(Date.UTC(new Date().getUTCFullYear(), new Date().getUTCMonth(), new Date().getUTCDate()) - 40 * 86400_000);
const DAY_BEFORE = new Date(MID.getTime() - 86400_000).toISOString().slice(0, 10), DAY_OF = MID.toISOString().slice(0, 10);
const at = (mins: number) => new Date(MID.getTime() + mins * 60_000);

async function main() {
  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  const { runTieringCycle } = await import("../server/storageTieringEngine");
  const parquet = (await import("@dsnp/parquetjs")).default;
  const q = (s: any) => db.execute(s);

  const ids: string[] = [];
  const insert = async (tenant: string, mins: number, extra = "") => {
    const id = `${tenant}-${mins}-${randomUUID().slice(0, 6)}`;
    if (tenant === T) ids.push(id);
    await q(sql`INSERT INTO security_logs (id, timestamp, source, level, message, category, tenant_id, storage_tier, source_ip, "user", port, raw_payload, created_at)
      VALUES (${id}, ${at(mins)}, ${"fw-" + S}, 'warning', ${"denied " + mins + extra}, 'network', ${tenant}, 'hot', '10.1.2.3', 'jdoe', ${443},
              ${JSON.stringify({ raw: `<134>raw line ${mins}|pipe`, parserUsed: "gate" })}::jsonb, ${at(mins)})`);
  };
  const tierAll = async () => { await runTieringCycle(); await runTieringCycle(); };

  try {
    for (const t of [T, OTHER]) {
      await q(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${t}, ${"Open archive " + t}, ${t + "@example.test"})`);
      await q(sql`INSERT INTO retention_policies (tenant_id, name, hot_retention_hours, warm_retention_days, cold_retention_days, frozen_retention_days) VALUES (${t}, 'oa', 1, 1, 3650, 0)`);
    }
    await q(sql`INSERT INTO log_storage_buckets (tenant_id, name, storage_backend, bucket_name, role, storage_format, encryption_enabled, base_path) VALUES (${T}, 'oa cold', 'local', 'oa', 'cold', 'parquet', true, '')`);
    for (const m of [-30, -10, 5, 25]) await insert(T, m);         // across midnight → Parquet object
    await insert(OTHER, 0, " other-tenant-secret");
    await tierAll();
    await q(sql`UPDATE log_storage_buckets SET storage_format = 'ndjson' WHERE tenant_id = ${T}`);
    for (const m of [-20, 15]) await insert(T, m, " via-ndjson");   // → NDJSON object
    await tierAll();

    const refs: any[] = (await q(sql`SELECT object_key, file_format, encryption_algorithm FROM log_object_references WHERE tenant_id = ${T}`) as any).rows;
    console.log("\n── 1. the archive is encrypted at rest ──");
    ok(refs.length >= 2 && refs.some((r) => r.file_format === "parquet") && refs.some((r) => r.file_format === "ndjson"), `the real tiering engine archived both formats  [${refs.map((r) => r.file_format).join(",")}]`);
    ok(refs.length > 0 && refs.every((r) => r.encryption_algorithm), "…every object encrypted");
    const blobs = refs.map((r) => readFileSync(join(COLD, r.object_key)));
    ok(blobs.length > 0 && blobs.every((b) => b.subarray(0, 4).toString() !== "PAR1" && !b.includes(Buffer.from("raw line"))), "…and no stored object holds Parquet magic or a plaintext log line");

    console.log("\n── 2–5. export ──");
    const OUT = mkdtempSync(join(tmpdir(), "oa-out-"));
    const cli = (args: string[]) => spawnSync("npx", ["tsx", join(ROOT, "tools/exsiem-archive-export.ts"), ...args], { encoding: "utf8", env: process.env, cwd: ROOT });
    const r = cli(["--tenant", T, "--out", OUT]);
    ok(r.status === 0, `the CLI exports and exits 0  [${r.status} ${(r.stderr || "").slice(-200)}]`);
    ok(/PLAINTEXT/.test(r.stdout), "…and says the output is plaintext");
    const base = join(OUT, "exsiem_logs", `tenant_id=${T}`);
    const days = existsSync(base) ? readdirSync(base).sort() : [];
    ok(JSON.stringify(days) === JSON.stringify([`dt=${DAY_BEFORE}`, `dt=${DAY_OF}`]), `partitioned by each row's UTC day  [${days.join(" ")}]`);
    const manifest = JSON.parse(readFileSync(join(OUT, "exsiem_logs", `_manifest-${T}.json`), "utf8"));
    ok(manifest.format === "exsiem-open-archive" && manifest.schemaVersion === 1 && manifest.complete === true && manifest.failed.length === 0, "the manifest names the format and schema version, and says complete");

    const got: any[] = [];
    let snappy = true, footerOk = true, shaOk = true;
    for (const f of manifest.files) {
      const p = join(OUT, "exsiem_logs", f.path);
      const body = readFileSync(p);
      if (createHash("sha256").update(body).digest("hex") !== f.sha256 || body.length !== f.bytes) shaOk = false;
      const rd = await parquet.ParquetReader.openFile(p);
      const md = rd.getMetadata();
      if (md["exsiem.format"] !== "exsiem-open-archive" || md["exsiem.schema_version"] !== "1" || md["exsiem.tenant_id"] !== T || md["exsiem.source_object"] !== f.sourceObject) footerOk = false;
      for (const rg of (rd as any).metadata.row_groups) for (const c of rg.columns) if (c.meta_data.codec !== 1) snappy = false;
      const cur = rd.getCursor();
      let n = 0;
      for (let row = await cur.next(); row; row = await cur.next()) { got.push({ ...row, _dt: f.dt }); n++; }
      if (n !== f.rows) shaOk = false;
      await rd.close();
    }
    const gotIds = got.map((x) => x.id).sort();
    ok(JSON.stringify(gotIds) === JSON.stringify([...ids].sort()), `every event exactly once, from both formats  [${got.length}/${ids.length}]`);
    ok(manifest.files.length > 0 && manifest.rows === ids.length && shaOk, "the manifest's row counts, sizes and sha256 match the files");
    ok(!JSON.stringify(got, (_k, v) => (typeof v === "bigint" ? String(v) : v)).includes("other-tenant-secret"), "no other tenant's event");
    ok(got.length > 0 && got.every((x) => x._dt === new Date(x.timestamp).toISOString().slice(0, 10)), "each row sits in its own day's partition");
    const one = got.find((x) => String(x.message).endsWith("via-ndjson"));
    ok(one && one.source_ip === "10.1.2.3" && one.user === "jdoe" && Number(one.port) === 443 && JSON.parse(one.raw_payload).raw.startsWith("<134>raw line"), "fields and the raw line survive (NDJSON-archived row)");
    const pq = got.find((x) => !String(x.message).endsWith("via-ndjson"));
    ok(pq && pq.tenant_id === T && JSON.parse(pq.raw_payload).parserUsed === "gate", "…and a Parquet-archived row");
    ok(manifest.files.length > 0 && snappy && footerOk, "SNAPPY throughout; the footer carries format, schema version, tenant and source object");

    console.log("\n── 6. windows and re-runs ──");
    const OUT2 = mkdtempSync(join(tmpdir(), "oa-win-"));
    const w = cli(["--tenant", T, "--out", OUT2, "--from", DAY_OF]);
    const m2 = JSON.parse(readFileSync(join(OUT2, "exsiem_logs", `_manifest-${T}.json`), "utf8"));
    ok(w.status === 0 && m2.rows === 3 && m2.files.every((f: any) => f.dt === DAY_OF), `--from cuts by event time, not by object  [${m2.rows} rows]`);
    cli(["--tenant", T, "--out", OUT]);
    const again = JSON.parse(readFileSync(join(OUT, "exsiem_logs", `_manifest-${T}.json`), "utf8"));
    const onDisk = days.flatMap((d) => readdirSync(join(base, d)));
    ok(again.rows === ids.length && onDisk.length === manifest.files.length && onDisk.every((n) => n.endsWith(".parquet")), "a re-run replaces the same files, never doubles them");

    console.log("\n── 7. failure is visible ──");
    await q(sql`INSERT INTO log_object_references (tenant_id, object_key, storage_backend, bucket_name, file_format, compression_format, file_size_bytes, row_count, min_timestamp, max_timestamp, partition_date)
      VALUES (${T}, ${"cold/" + T + "/gone.ndjson.gz"}, 'local', 'oa', 'ndjson', 'gzip', 10, 1, ${at(0)}, ${at(1)}, ${at(0)})`);
    const OUT3 = mkdtempSync(join(tmpdir(), "oa-bad-"));
    const bad = cli(["--tenant", T, "--out", OUT3]);
    const m3 = JSON.parse(readFileSync(join(OUT3, "exsiem_logs", `_manifest-${T}.json`), "utf8"));
    ok(bad.status === 2 && /INCOMPLETE/.test(bad.stderr), `an unreadable object makes the export INCOMPLETE, exit 2  [${bad.status}]`);
    ok(m3.complete === false && m3.failed.some((f: any) => f.sourceObject.endsWith("gone.ndjson.gz")) && m3.rows === ids.length, "…named in the manifest, with everything else still exported");
    mkdirSync(join(COLD, "inside"), { recursive: true });
    const inside = cli(["--tenant", T, "--out", join(COLD, "inside")]);
    ok(inside.status === 1 && /cold storage directory/.test(inside.stderr), "plaintext is refused inside the cold storage directory");
    ok(cli(["--tenant", "../etc", "--out", OUT3]).status === 1, "a tenant id that is not a safe directory name is refused");

    console.log("\n── 8. another engine reads it ──");
    const py = spawnSync("python3", ["-P", "-c", "import duckdb,sys\nr=duckdb.sql(\"select count(*), count(distinct dt), min(tenant_id) from read_parquet('\"+sys.argv[1]+\"/exsiem_logs/*/*/*.parquet', hive_partitioning=true)\").fetchall()[0]\nprint(r[0], r[1], r[2])", OUT], { encoding: "utf8" });
    if (py.status === 0) {
      const [n, nd, tid] = py.stdout.trim().split(" ");
      ok(Number(n) === ids.length && Number(nd) === 2 && tid === T, `DuckDB reads it with hive partitioning: ${n} rows, ${nd} days, tenant ${tid}`);
    } else if (/No module named '?duckdb/.test(py.stderr ?? "") || py.error) {
      // CI installs DuckDB in this step (ci.yml), so there a missing module is the
      // check silently not running — which happened once (-I hid the --user install).
      ok(!process.env.CI, "CI installs DuckDB for this step, so it must be importable there");
      console.log("  · NOT VERIFIED: python3 has no duckdb here, so no second engine read the export (pip install duckdb to check)");
    } else {
      ok(false, `DuckDB could not read the export: ${(py.stderr ?? "").trim().split("\n").pop()}`);
    }
    for (const d of [OUT, OUT2, OUT3]) rmSync(d, { recursive: true, force: true });
  } finally {
    for (const t of [T, OTHER]) {
      await q(sql`DELETE FROM log_object_references WHERE tenant_id = ${t}`).catch(() => {});
      await q(sql`DELETE FROM security_logs WHERE tenant_id = ${t}`).catch(() => {});
      await q(sql`DELETE FROM log_storage_buckets WHERE tenant_id = ${t}`).catch(() => {});
      await q(sql`DELETE FROM retention_policies WHERE tenant_id = ${t}`).catch(() => {});
      await q(sql`DELETE FROM tenants WHERE id = ${t}`).catch(() => {});
    }
    rmSync(COLD, { recursive: true, force: true });
  }
}

main()
  .catch((e) => { failed++; failures.push(String(e?.stack ?? e)); console.error(e); })
  .finally(() => {
    console.log(`\n${failed === 0 ? "✅" : "❌"} open-archive-export: ${passed} passed, ${failed} failed`);
    if (failed) { for (const x of failures) console.log(`  - ${x.split("\n")[0]}`); process.exit(1); }
    process.exit(0);
  });
