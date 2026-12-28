/** ExSIEM — release regression test. */
/**
 * A failed cold tier is never a complete answer (EXSIEM-109-010).
 *
 * A long-range search reads the cold archive in two places: the gap-fill past
 * ClickHouse's TTL, and the cold-only read when ClickHouse is off. Both caught
 * a thrown read, logged a warning, and carried on:
 *   • the gap-fill plan still read complete — `hot_warm + clickhouse`, no
 *     `degraded`, no `incomplete` — over a window that had not been searched;
 *   • the cold-only catch left the plan unset, so the fallback below wrote
 *     "time range within the 7d warm-retention boundary — no long-range fanout
 *     needed" over a 95-day search whose cold read had failed.
 * The ClickHouse leg has said "degraded, incomplete" when it fails since
 * tests/exql-tier-degraded.test.ts; the cold tier now says the same, by name.
 *
 * Found reproducing the finding, and fixed with it (the same "a window that
 * looks searched and was not" class):
 *   • a long-range raw-row query whose page Postgres filled reads no historical
 *     tier at all — and got the same "within the boundary, no fanout needed"
 *     sentence. Its plan now says no historical tier was read and marks the
 *     total a lower bound;
 *   • a cold read that filled its row limit left a floor reported as a count,
 *     and unreadable cold objects set no flag beyond WARNING text.
 *
 * How the failure is forced: the executor's real gap-fill and cold-only paths,
 * with the cold reader replaced through coldTierQuery's test hook by one that
 * throws (an outage of the database or object store under the read cannot be
 * caused from inside a test without taking the shared database down). With the
 * hook cleared, the same query finds the known cold-only event through a real
 * Parquet object — so the event the failure hid is proven to exist. The
 * shortfall cases run on the real reader, no hook. ClickHouse is a stand-in
 * (client enabled against a closed port, queryLogs replaced); a real
 * ClickHouse is not exercised here.
 *
 * Run: npx tsx tests/a-failed-cold-tier-is-never-a-complete-answer.test.ts
 */
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { requireLiveDb } from "./_require-live-db";

process.env.SESSION_SECRET ??= "x".repeat(48);
process.env.FIELD_ENCRYPTION_KEY ??= "x".repeat(64);
process.env.EXSIEM_OFFLINE ??= "true";
process.env.CLICKHOUSE_URL = "http://127.0.0.1:59993";
const COLD = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-cold-fail-gate-"));
process.env.COLD_STORAGE_PATH = COLD;

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const read = (p: string) => fs.readFileSync(path.join(process.cwd(), p), "utf8");

const { noteColdTierFailure, coldOnlyFailurePlan, noteColdReadShortfall } = await import("../server/exqlTierResidual");

console.log("\n── 1. what the plan says (no database) ──");
{
  const plan: any = { tiers: ["hot_warm", "clickhouse"], reason: "long range", perTier: [] };
  noteColdTierFailure(plan, new Error("connect ECONNREFUSED"), "the (90d, retention] window");
  ok(plan.incomplete === true && plan.degraded?.[0]?.tier === "cold_parquet" && /ECONNREFUSED/.test(plan.degraded[0].error),
    "a gap-fill that threw: the cold tier is named in `degraded` with its error, and the plan is incomplete");
  ok(/BUT the cold tier FAILED — the \(90d, retention\] window is not in these results/.test(plan.reason) && plan.tiers.join() === "hot_warm,clickhouse",
    "…the reason says which window is missing; the tiers that DID answer stay listed");
  const p2 = coldOnlyFailurePlan(7, 3, new Error("bucket unreachable"));
  ok(p2.incomplete === true && p2.degraded?.[0]?.tier === "cold_parquet" && p2.tiers.join() === "hot_warm" && p2.perTier[0].rows === 3,
    "a cold-only read that threw: hot/warm answered, the cold tier is degraded, incomplete");
  ok(/ClickHouse off — BUT the Parquet cold tier FAILED; these results cover only what Postgres still retains/.test(p2.reason) && !/no long-range fanout needed/.test(p2.reason),
    "…and never the 'no fan-out needed' sentence");
  const p3: any = { tiers: ["hot_warm", "cold_parquet"], reason: "r", perTier: [] };
  noteColdReadShortfall(p3, { truncated: false, filesFailed: 2 }, false);
  ok(p3.incomplete === true && !p3.totalCountIsLowerBound, "unreadable cold objects mark the answer incomplete (the WARNING text alone set no flag)");
  const p4: any = { tiers: ["hot_warm", "cold_parquet"], reason: "r", perTier: [] };
  noteColdReadShortfall(p4, { truncated: true }, false);
  ok(p4.totalCountIsLowerBound === true && !p4.incomplete, "a cold read that filled its limit: the total is a floor (the page is whole)");
  noteColdReadShortfall(p4, { truncated: true }, true);
  ok(p4.incomplete === true && /dropped rows of it in memory/.test(p4.reason), "…and when the residual pass dropped rows of that read, the page may be short too: incomplete");
  const p5: any = { tiers: ["hot_warm", "cold_parquet"], reason: "r", perTier: [] };
  noteColdReadShortfall(p5, { truncated: false }, true);
  ok(p5.reason === "r" && !p5.incomplete && !p5.totalCountIsLowerBound, "a read that did not reach its limit says nothing");

  const src = read("server/exqlEngine.ts");
  ok(/log\.warn\(`cold-tier gap-fill after CH fan-out failed: \$\{String\(gapErr\)\}`\);\s*noteColdTierFailure\(queryPlan, gapErr,/.test(src),
    "the gap-fill catch records the failure on the plan, not only in the log");
  ok(/log\.warn\(`cold-tier fan-out failed: \$\{err\?\.message \?\? String\(err\)\}`\);\s*queryPlan = coldOnlyFailurePlan\(fanoutBoundaryDays, rows\.length, err\);/.test(src),
    "the cold-only catch builds the failure plan instead of leaving it to the 'no fan-out' fallback");
  ok((src.match(/noteColdReadShortfall\(queryPlan, (?:gapCold|cold), /g) ?? []).length === 2, "both cold reads turn their shortfalls into flags");
  ok(/no historical tier was read/.test(src), "the fallback plan of a long-range query that read no historical tier says so");
  const hook = read("server/coldTierQuery.ts");
  ok(/if \(fn && process\.env\.NODE_ENV === "production"\) throw new Error\("__setColdTierSearchForTests is a test hook"\);/.test(hook),
    "the reader's test hook refuses to be set in production");
  ok(read(".github/workflows/ci.yml").includes("tests/a-failed-cold-tier-is-never-a-complete-answer.test.ts"), "wired into ci.yml");
}

if (!requireLiveDb("the forced cold-tier failure through the executor")) {
  console.log(`\n  A failed cold tier is never a complete answer: ${passed} passed, ${failed} failed (database half skipped)`);
  fs.rmSync(COLD, { recursive: true, force: true });
  process.exit(failed > 0 ? 1 : 0);
}

const pg = (await import("pg")).default;
const { purgeTenant, tenantResidue } = await import("./_tenant-cleanup");
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const TENANT = `cold-fail-gate-${randomUUID().slice(0, 8)}`;
const SRC = `cold-fail-${TENANT.slice(-8)}`;
const { __setColdTierSearchForTests } = await import("../server/coldTierQuery");
const { executeExQL } = await import("../server/exqlEngine");
const { clickhouse } = await import("../server/clickhouseClient") as any;
const realEnabled = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(clickhouse), "isEnabled")!;
const chOff = () => Object.defineProperty(clickhouse, "isEnabled", { get: () => false, configurable: true });
const chOn = () => Object.defineProperty(clickhouse, "isEnabled", { get: realEnabled.get!.bind(clickhouse), configurable: true });
const realQueryLogs = clickhouse.queryLogs;
const now = Date.now();
const ids = (r: any) => r.rows.map((x: any) => String(x.id).slice(TENANT.length + 1)).sort().join(",");
const throwing = async () => { throw new Error("cold store unreachable (forced by the gate)"); };

async function coldObject(name: string, rows: Array<{ id: string; at: number; action?: string }>, opts: { missing?: boolean } = {}) {
  const { writeParquet } = await import("../server/parquetColdWriter");
  const key = `cold-fail-gate/${TENANT}-${name}.parquet`;
  const full = path.join(COLD, key);
  const data = rows.map((r) => ({ id: `${TENANT}-${r.id}`, tenantId: TENANT, timestamp: new Date(r.at), source: SRC, level: "info", category: "network", message: `cold ${r.id}`, action: r.action ?? "allow" }));
  fs.mkdirSync(path.dirname(full), { recursive: true });
  await writeParquet(data as any, { outputPath: full, compression: "UNCOMPRESSED" });
  const size = fs.statSync(full).size;
  if (opts.missing) fs.rmSync(full);
  const ts = data.map((d) => d.timestamp.getTime()).sort((a, b) => a - b);
  await pool.query(
    `INSERT INTO log_object_references (tenant_id, object_key, storage_tier, storage_backend, bucket_name, row_count, min_timestamp, max_timestamp, partition_date, file_format, compression_format, file_size_bytes, is_encrypted)
     VALUES ($1,$2,'cold','local','local',$3,$4,$5,$4,'parquet','none',$6,false)`,
    [TENANT, key, data.length, new Date(ts[0]).toISOString(), new Date(ts[ts.length - 1]).toISOString(), size],
  );
  return key;
}

try {
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [TENANT, "cold-failure gate", `${TENANT}@example.test`]);
  await pool.query(`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, action) VALUES ($1,$2,NOW(),$3,'info','network','hot recent','allow')`, [`${TENANT}-hot1`, TENANT, SRC]);
  // The known cold-only matching events: one inside ClickHouse's 90-day window
  // (cold-only path), one past it (the gap-fill's window).
  const k60 = await coldObject("d60", [{ id: "cold60", at: now - 60 * 864e5 }]);
  await coldObject("d100", [{ id: "cold100", at: now - 100 * 864e5 }]);

  console.log("\n── 2a. cold-only (ClickHouse off): the read throws ──");
  chOff();
  __setColdTierSearchForTests(throwing);
  let r: any = await executeExQL(`logs source=${SRC} last 95d`, TENANT);
  ok(r.success && ids(r) === "hot1", `the answer still comes back with what Postgres holds  [${ids(r)}]`);
  ok(r.plan?.incomplete === true && r.plan?.degraded?.some((d: any) => d.tier === "cold_parquet" && /forced by the gate/.test(d.error)),
    `the plan is incomplete and names the cold tier with its error  [${JSON.stringify(r.plan?.degraded)}]`);
  ok(!/no long-range fanout needed/.test(r.plan?.reason ?? "") && /Parquet cold tier FAILED/.test(r.plan?.reason ?? ""),
    `the reason says the cold tier failed — not "no fan-out needed"  [${r.plan?.reason}]`);
  __setColdTierSearchForTests(null);
  r = await executeExQL(`logs source=${SRC} last 95d`, TENANT);
  ok(ids(r) === "cold60,hot1" && r.plan?.tiers?.includes("cold_parquet") && !r.plan?.incomplete,
    `with the reader back, the same query finds the cold-only event the failure hid  [${ids(r)}; ${JSON.stringify(r.plan?.tiers)}]`);

  console.log("\n── 2b. the gap-fill past ClickHouse's TTL (ClickHouse answers): the cold read throws ──");
  chOn();
  ok(clickhouse.isEnabled === true, "the ClickHouse client is enabled for this section");
  clickhouse.queryLogs = async () => ({ rows: [], total: 0, totalIsLowerBound: false });
  __setColdTierSearchForTests(throwing);
  r = await executeExQL(`logs source=${SRC} last 120d`, TENANT);
  ok(r.success && ids(r) === "hot1", `rows: what answered  [${ids(r)}]`);
  ok(r.plan?.tiers?.includes("clickhouse") && r.plan?.incomplete === true && r.plan?.degraded?.some((d: any) => d.tier === "cold_parquet"),
    `ClickHouse stays listed (it answered); the cold tier is degraded; the plan is incomplete  [${JSON.stringify({ tiers: r.plan?.tiers, degraded: r.plan?.degraded })}]`);
  ok(/BUT the cold tier FAILED — the \(\d+d, retention\] window ClickHouse's TTL no longer covers is not in these results/.test(r.plan?.reason ?? ""),
    `the reason names the missing window  [${r.plan?.reason}]`);
  __setColdTierSearchForTests(null);
  r = await executeExQL(`logs source=${SRC} last 120d`, TENANT);
  ok(ids(r).split(",").includes("cold100") && r.plan?.tiers?.includes("cold_parquet") && !r.plan?.degraded,
    `with the reader back, the gap-fill finds the event past the TTL that the failure hid  [${ids(r)}]`);
  // The gap-fill's rows carry `severity` as hot rows do, so a severity leg of an
  // OR (re-applied by the pipe pass) does not drop them (EXSIEM-109-009).
  r = await executeExQL(`logs source=${SRC} last 120d | where severity=low OR action=deny`, TENANT);
  ok(ids(r).split(",").includes("cold100") && ids(r).split(",").includes("hot1"), `a severity leg holds on the gap-fill's rows too  [${ids(r)}]`);
  clickhouse.queryLogs = realQueryLogs;
  chOff();

  console.log("\n── 3. real cold reads that stop short (no hook) ──");
  // A cold object whose file is gone: a real failed read, counted by the reader.
  await pool.query(`DELETE FROM log_object_references WHERE tenant_id = $1 AND object_key = $2`, [TENANT, k60]);
  const gone = await coldObject("gone", [{ id: "lost", at: now - 50 * 864e5 }], { missing: true });
  r = await executeExQL(`logs source=${SRC} last 95d`, TENANT);
  ok(r.plan?.incomplete === true && /local cold object\(s\) could not be read/.test(r.plan?.reason ?? ""),
    `an unreadable cold object marks the answer incomplete, not only the WARNING text  [${r.plan?.reason}]`);
  await pool.query(`DELETE FROM log_object_references WHERE tenant_id = $1 AND object_key = $2`, [TENANT, gone]);

  // Five cold rows; `| head 2` with one hot row leaves the cold read a limit of 1.
  await coldObject("five", [0, 1, 2, 3, 4].map((k) => ({ id: `c${k}`, at: now - (40 + k) * 864e5, action: k === 4 ? "deny" : "allow" })));
  r = await executeExQL(`logs source=${SRC} last 95d | head 2`, TENANT);
  // The read stopped at its limit, so the total it could give was a floor ("at
  // least 2"). Since 2026-12-28 that floor is completed: the archive is counted
  // (server/exqlArchiveAggregate.ts completeRowTotal), and the total is the number
  // of matching events — one resident, five archived. The flag itself is pinned
  // in section 1 (noteColdReadShortfall).
  ok(r.rows.length === 2 && r.totalCount === 6 && !r.plan?.totalCountIsLowerBound && r.plan?.tiers?.includes("cold_parquet"),
    `a cold read that filled its limit: the total is counted across the archive, not left at the size of the page  [${r.totalCount}; ${String(r.plan?.reason).slice(0, 70)}]`);
  r = await executeExQL(`logs source=${SRC} last 95d | where action=deny | head 1`, TENANT);
  ok((ids(r) === "c4" && r.totalCount === 1 && !r.plan?.totalCountIsLowerBound) || r.plan?.incomplete === true,
    `with a residual filter: the one match and a total of 1 — or the plan says matches past the limit are missing  [${ids(r)}; total ${r.totalCount}; ${r.plan?.reason}]`);

  console.log("\n── 4. a long-range query whose page Postgres filled ──");
  await pool.query(`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, action) VALUES ($1,$2,NOW() - interval '1 minute',$3,'info','network','hot 2','allow')`, [`${TENANT}-hot2`, TENANT, SRC]);
  r = await executeExQL(`logs source=${SRC} last 95d | head 2`, TENANT);
  ok(ids(r) === "hot1,hot2", `the page is the two newest rows  [${ids(r)}]`);
  // Since 2026-12-27 the total of such a page is counted across the archive as
  // well (completeRowTotal in server/exqlArchiveAggregate.ts): two resident rows
  // and the five archived ones. Before that it was a floor — and before THAT the
  // plan claimed the range was inside the boundary. Neither may come back.
  ok(!/within the \d+d warm-retention boundary/.test(r.plan?.reason ?? "") && !r.plan?.totalCountIsLowerBound && r.plan?.tiers?.join() === "hot_warm,cold_parquet" && r.totalCount === 7,
    `the plan does not claim the range is within the boundary, and the total counts the archive: 2 resident + 5 archived  [${r.totalCount}; ${r.plan?.reason}]`);
  r = await executeExQL(`logs source=${SRC} last 1h`, TENANT);
  ok(/within the \d+d warm-retention boundary — no long-range fanout needed/.test(r.plan?.reason ?? "") && !r.plan?.totalCountIsLowerBound,
    "a range inside the boundary still says so, unflagged");
} finally {
  __setColdTierSearchForTests(null);
  clickhouse.queryLogs = realQueryLogs;
  console.log("\n── cleanup ──");
  await pool.query(`DELETE FROM log_object_references WHERE tenant_id = $1`, [TENANT]).catch(() => undefined);
  await purgeTenant(pool as any, TENANT);
  const residue = await tenantResidue(pool as any, TENANT);
  ok(residue.total === 0, `no residue for ${TENANT}  [${JSON.stringify(residue.byTable)}]`);
  await pool.query(`DELETE FROM tenants WHERE id = $1`, [TENANT]).catch(() => undefined);
  await pool.end();
  fs.rmSync(COLD, { recursive: true, force: true });
}

console.log(`\n=== A failed cold tier is never a complete answer: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { for (const f of failures) console.log("  - " + f); process.exit(1); }
process.exit(0); // the engine import holds timers open
