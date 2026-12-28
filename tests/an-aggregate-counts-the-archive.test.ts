/** ExSIEM — release regression test. */
/**
 * An aggregate over a window that reaches into the archive counts the archive.
 *
 * The analyst assessment of 2.1406.0 grouped four February 2019 events by
 * category and got an empty table; it counted a marker stored 8 times across
 * two archive dates and got 0. Both answers were labelled incomplete — the
 * aggregate read PostgreSQL only. server/exqlArchiveAggregate.ts reads the
 * archive's share and merges it.
 *
 * Real PostgreSQL rows, two real Parquet objects under a temporary cold root
 * (12,500 archived events, more than one page), and three events that are in
 * BOTH. Every expectation is worked out here from the seeded rows.
 *
 *   DATABASE_URL=… npx tsx tests/an-aggregate-counts-the-archive.test.ts
 */
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { requireLiveDb } from "./_require-live-db";

process.env.NODE_ENV ??= "test";
process.env.SESSION_SECRET ??= "x".repeat(48);
process.env.FIELD_ENCRYPTION_KEY ??= "x".repeat(64);
process.env.EXSIEM_COLD_MASTER_KEY ??= "y".repeat(64);
process.env.EXSIEM_OFFLINE ??= "true";
delete process.env.CLICKHOUSE_URL;
const COLD = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-archive-agg-"));
process.env.COLD_STORAGE_PATH = COLD;

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };

const { archiveReadFacts, isResidentOnlyAggregate, completeFromArchive, __setArchiveLimitsForTests } = await import("../server/exqlArchiveAggregate");
// The engine reads the archive 50,000 events a page; 10,000 here, so 12,500 seeded events take more than one.
const ARCHIVE_PAGE = 10_000;
__setArchiveLimitsForTests({ page: ARCHIVE_PAGE });

console.log("\n1. The pieces (no database)");
{
  const f = archiveReadFacts({ rows: [{ timestamp: "2019-02-01T00:00:03Z" }, { timestamp: new Date("2019-02-01T00:00:01Z") }, { timestamp: "nonsense" }], truncated: true });
  ok(f.coldRead === 3 && f.coldTruncated && f.coldOldest === "2019-02-01T00:00:01.000Z", "an archive read reports how much it returned, whether it filled, and the oldest instant it reached");
  ok(archiveReadFacts({ rows: [] }).coldOldest === null, "an empty read has no oldest instant");
  const partial: any = { success: true, rows: [], warnings: ["W"], plan: { tiers: ["hot_warm"], reason: "W", perTier: [], incomplete: true } };
  ok(isResidentOnlyAggregate(partial), "the receipt of an aggregate that read PostgreSQL only is recognised");
  ok(!isResidentOnlyAggregate({ ...partial, plan: { ...partial.plan, incomplete: false } }) && !isResidentOnlyAggregate({ ...partial, plan: { ...partial.plan, tiers: ["hot_warm", "clickhouse"] } }) && !isResidentOnlyAggregate({ ...partial, plan: { ...partial.plan, degraded: [{}] } }),
    "a complete answer, one another tier already joined, or a degraded one is left alone");
  const untouched = await completeFromArchive(partial, "logs last 90d | stats count by category", "t", undefined, { core: async () => { throw new Error("must not run"); }, pipes: () => [], match: () => true, run: (r) => r, archiveOff: () => true, range: () => undefined } as any);
  ok(untouched === partial, "with ClickHouse answering the historical tier, nothing is read here");
}

if (!requireLiveDb("the archive aggregate exercise")) {
  console.log(`\nan-aggregate-counts-the-archive: ${passed} passed, ${failed} failed (database half skipped)`);
  fs.rmSync(COLD, { recursive: true, force: true });
  process.exit(failed > 0 ? 1 : 0);
}

const pg = (await import("pg")).default;
const { purgeTenant } = await import("./_tenant-cleanup");
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const TENANT = `archagg-${randomUUID().slice(0, 8)}`;
type Row = { id: string; timestamp: Date; category: string; user: string; action: string; port: number; outcome: string; level: string };
const CATS = ["authentication", "network", "application"], USERS = ["alice", "bob", "carol", "dave", "erin"];
const mk = (id: string, ts: number, i: number): Row => ({ id, timestamp: new Date(ts), category: CATS[i % 3], user: USERS[i % 5], action: i % 4 === 0 ? "login_failed" : "login_success", port: 1000 + (i % 7), outcome: i % 4 === 0 ? "failure" : "success", level: i % 6 === 0 ? "warn" : "info" });

try {
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3) ON CONFLICT (id) DO NOTHING`, [TENANT, "archive aggregate gate", `${TENANT}@example.test`]);
  const now = Date.now();
  // Resident: 40 recent events.
  const hot: Row[] = Array.from({ length: 40 }, (_, i) => mk(`${TENANT}-hot-${i}`, now - (i + 1) * 60_000, i));
  // Archive A: February 2019 — 9,000 events one second apart, plus a burst of 600 at one instant.
  const t19 = Date.parse("2019-02-01T00:00:00Z");
  const a: Row[] = Array.from({ length: 9_000 }, (_, i) => mk(`${TENANT}-a-${i}`, t19 + i * 1000, i));
  for (let i = 0; i < 600; i++) a.push(mk(`${TENANT}-burst-${i}`, t19 + 4_000_500, i + 1));
  // Archive B: 60 days ago — 2,900 events.
  const t60 = now - 60 * 864e5;
  const b: Row[] = Array.from({ length: 2_900 }, (_, i) => mk(`${TENANT}-b-${i}`, t60 + i * 1000, i + 2));
  // Three events of B are ALSO still resident (a tier move in progress).
  const both = b.slice(0, 3);
  const insert = async (r: Row) => pool.query(
    `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, "user", action, port, normalized_payload) VALUES ($1,$2,$3,'archagg',$4,$5,$6,$7,$8,$9,$10)`,
    [r.id, TENANT, r.timestamp.toISOString(), r.level, r.category, `archagg ${r.id}`, r.user, r.action, r.port, JSON.stringify({ event: { outcome: r.outcome } })]);
  for (const r of [...hot, ...both]) await insert(r);

  const { writeParquet } = await import("../server/parquetColdWriter");
  const put = async (name: string, rows: Row[], tier: string) => {
    const key = `archagg/${TENANT}-${name}.parquet`;
    fs.mkdirSync(path.dirname(path.join(COLD, key)), { recursive: true });
    await writeParquet(rows.map((r) => ({ id: r.id, tenantId: TENANT, timestamp: r.timestamp, source: "archagg", level: r.level, category: r.category, message: `archagg ${r.id}`, user: r.user, action: r.action, port: r.port,
      normalizedPayload: { event: { outcome: r.outcome } }, rawPayload: { raw: `line ${r.id}` } })) as any, { outputPath: path.join(COLD, key), compression: "BROTLI" });
    const ts = rows.map((r) => r.timestamp.getTime());
    await pool.query(
      `INSERT INTO log_object_references (tenant_id, object_key, storage_tier, storage_backend, bucket_name, row_count, min_timestamp, max_timestamp, partition_date, file_format, compression_format, file_size_bytes, is_encrypted)
       VALUES ($1,$2,$3,'local','local',$4,$5,$6,$5,'parquet','brotli',$7,false)`,
      [TENANT, key, tier, rows.length, new Date(Math.min(...ts)).toISOString(), new Date(Math.max(...ts)).toISOString(), fs.statSync(path.join(COLD, key)).size]);
  };
  await put("a", a, "frozen"); await put("b", b, "cold");
  ok(a.length + b.length === 12_500 && a.length + b.length > ARCHIVE_PAGE, `seeded: 40 resident, ${a.length + b.length} archived (more than one ${ARCHIVE_PAGE}-row page), 3 in both`);

  const ALL = [...hot, ...a, ...b]; // `both` are members of b: one event each
  const { executeExQL } = await import("../server/exqlEngine");
  const run = async (q: string) => await executeExQL(q, TENANT) as any;
  const W = `after 2019-01-01T00:00:00Z before ${new Date(now + 60_000).toISOString()}`;
  const W19 = "after 2019-02-01T00:00:00Z before 2019-02-02T12:00:00Z";
  const tally = (rows: Row[], key: (r: Row) => string) => { const m = new Map<string, number>(); for (const r of rows) m.set(key(r), (m.get(key(r)) ?? 0) + 1); return m; };
  const asMap = (rows: any[], k: string, v = "count") => new Map(rows.map((r) => [String(r[k]), Number(r[v])]));
  const same = (x: Map<string, number>, y: Map<string, number>) => x.size === y.size && [...x].every(([k, n]) => y.get(k) === n);
  const complete = (r: any) => r.success && !r.plan?.incomplete && !(r.warnings ?? []).some((w: string) => /hot\/warm|incomplete|only what/i.test(w));

  console.log("\n2. The reported cases");
  {
    const r = await run(`logs ${W19} | stats count by category`);
    ok(same(asMap(r.rows, "category"), tally(a, (x) => x.category)), `February 2019 by category is the archive's own tally — it was an empty table  [${JSON.stringify(r.rows).slice(0, 110)}]`);
    ok(complete(r) && r.plan?.tiers?.join() === "hot_warm,cold_parquet", `…and the receipt says both tiers answered, nothing incomplete  [${r.plan?.tiers?.join()} / ${String(r.warnings ?? "").slice(0, 60)}]`);
    const c = await run(`logs ${W} | where message contains "archagg" | count`);
    ok(Number(c.rows[0]?.count) === ALL.length, `a count across both archive dates and the resident rows is ${ALL.length} — it was 0  [${c.rows[0]?.count}]`);
  }

  console.log("\n3. Every mergeable shape, against the seeded rows");
  {
    const r1 = await run(`logs ${W} | stats count by category`);
    ok(same(asMap(r1.rows, "category"), tally(ALL, (x) => x.category)), `count by category over everything — the 3 events in both tiers counted once  [${JSON.stringify(r1.rows).slice(0, 100)}]`);
    ok(/3 also still resident and counted once/.test(r1.plan?.reason ?? ""), "the receipt says the overlap was seen");
    const r2 = await run(`logs ${W} | count by user`);
    ok(same(asMap(r2.rows, "user"), tally(ALL, (x) => x.user)), "count by user");
    const r3 = await run(`logs ${W} | stats count`);
    ok(Number(r3.rows[0]?.count) === ALL.length, `a single total  [${r3.rows[0]?.count} / ${ALL.length}]`);
    const r4 = await run(`logs ${W} | where action = "login_failed" | count by user`);
    ok(same(asMap(r4.rows, "user"), tally(ALL.filter((x) => x.action === "login_failed"), (x) => x.user)), "a filter before the aggregate holds in the archive");
    const r5 = await run(`logs ${W} | where event.outcome = "failure" | count by category`);
    ok(same(asMap(r5.rows, "category"), tally(ALL.filter((x) => x.outcome === "failure"), (x) => x.category)), "a filter on a document field holds in the archive");
    const r6 = await run(`logs ${W} | stats count by event.outcome`);
    const got6 = new Map(r6.rows.map((x: any) => [String(Object.values(x)[0]), Number(x.count)]));
    ok(same(got6 as any, tally(ALL, (x) => x.outcome)), `grouping by a document field reads the archive's documents  [${JSON.stringify(r6.rows).slice(0, 90)}]`);
    const top = [...tally(ALL, (x) => x.user)].sort((x, y) => y[1] - x[1]).slice(0, 2);
    const r7 = await run(`logs ${W} | top 2 user`);
    ok(r7.rows.length === 2 && r7.rows.every((x: any, i: number) => Number(x.count) === top[i][1]), `top 2 is ranked once, over the merged counts  [${JSON.stringify(r7.rows)}]`);
    const sum = new Map<string, number>(); for (const x of ALL) sum.set(x.category, (sum.get(x.category) ?? 0) + x.port);
    const r8 = await run(`logs ${W} | stats sum(port) as total by category`);
    ok(same(asMap(r8.rows, "category", "total"), sum), "sum by category");
    const r9 = await run(`logs ${W} | stats max(port) as hi by category`);
    ok(r9.rows.length === 3 && r9.rows.every((x: any) => Number(x.hi) === Math.max(...ALL.filter((y) => y.category === x.category).map((y) => y.port))), "max by category");
    const r10 = await run(`logs ${W} | stats avg(port) as mean by category`);
    ok(r10.rows.length === 3 && r10.rows.every((x: any) => { const v = ALL.filter((y) => y.category === x.category).map((y) => y.port); return Math.abs(Number(x.mean) - v.reduce((s, n) => s + n, 0) / v.length) < 0.001; }), `an average is divided once, over both tiers  [${JSON.stringify(r10.rows).slice(0, 90)}]`);
    const r11 = await run(`logs ${W} | stats count by category | where count > ${tally(ALL, (x) => x.category).get("network")! } | sort category asc`);
    const want11 = [...tally(ALL, (x) => x.category)].filter(([, n]) => n > tally(ALL, (x) => x.category).get("network")!).map(([k]) => k).sort().join();
    ok(r11.rows.map((x: any) => x.category).join() === want11, `the pipes after the aggregate run once, on the merged groups  [${r11.rows.map((x: any) => x.category).join()} / ${want11}]`);
    for (const r of [r1, r2, r3, r4, r5, r7, r8, r9, r10]) if (!complete(r)) { ok(false, `a completed answer still carries an incomplete notice: ${r.query}`); break; }
  }

  console.log("\n4. Release report on c209b38 — filters after the aggregate, timestamps, refusals, text statistics");
  {
    const byCat = (rows: Row[]) => tally(rows, (x) => x.category);
    // EXSIEM-121-01: a filter after the aggregate was skipped on merged groups.
    const k = await run(`logs ${W19} | stats count by category | where category = "authentication"`);
    ok(k.rows.length === 1 && k.rows[0].category === "authentication" && Number(k.rows[0].count) === byCat(a).get("authentication") && complete(k),
      `a group-key filter after the aggregate keeps that group only — every category survived  [${JSON.stringify(k.rows).slice(0, 90)}]`);
    const none = await run(`logs ${W19} | stats count by category | where count > 100000000 OR count < 0`);
    ok(none.success && none.rows.length === 0, `an OR over the statistic that nothing satisfies returns no groups — both survived  [${none.rows.length}]`);
    const net = byCat(a).get("network")!;
    const or2 = await run(`logs ${W19} | stats count by category | where count > 100000000 OR category = "network"`);
    ok(or2.rows.length === 1 && or2.rows[0].category === "network" && Number(or2.rows[0].count) === net, "an OR mixing the statistic and a key is evaluated on the merged groups");
    const andOr = await run(`logs ${W} | stats count by category | where (count > 1 AND category = "application") OR count < 0`);
    ok(andOr.rows.length === 1 && andOr.rows[0].category === "application" && Number(andOr.rows[0].count) === byCat(ALL).get("application"), "an OR of ANDs, across every tier");
    const rowf = await run(`logs ${W} | stats count by category | where user = "alice"`);
    ok(same(asMap(rowf.rows, "category"), byCat(ALL.filter((x) => x.user === "alice"))), `a log-column filter written after the aggregate is applied before grouping, in the archive as in the database  [${JSON.stringify(rowf.rows).slice(0, 90)}]`);
    const resOnly = await run(`logs last 1h | stats count by category | where category = "network"`);
    ok(resOnly.rows.length === 1 && Number(resOnly.rows[0].count) === byCat(hot).get("network"), "the resident-only form is unchanged");
    const gt = await run(`logs ${W} | stats count by category | where count > ${byCat(ALL).get("network")! - 1} | sort category asc`);
    ok(gt.rows.every((x: any) => Number(x.count) > byCat(ALL).get("network")! - 1) && gt.rows.length >= 1, "a plain filter on the statistic still runs once, on the merged counts");

    // EXSIEM-121-02: a timestamp compared with an ISO string was NaN on archive rows.
    const { orderOperands } = await import("../server/exqlCompareValues");
    const d = new Date("2019-02-01T00:00:03Z");
    ok(orderOperands(d, "2019-02-01T00:00:00Z", "timestamp").every(Number.isFinite) && orderOperands(d, "2019-02-01T00:00:00Z", "timestamp")[0] > orderOperands(d, "2019-02-01T00:00:00Z", "timestamp")[1], "a Date against an ISO string compares as instants");
    const eq = (x: unknown, y: unknown) => { const [p, q] = orderOperands(x, y, "timestamp"); return p === q; };
    ok(eq(d, "2019-02-01T00:00:03.000Z") && eq(d, "2019-02-01T00:00:03+00:00") && eq(d, "2019-02-01 00:00:03") && eq(d, "2019-01-31T19:00:03-05:00") && eq(d, String(d.getTime() / 1000)) && eq(d.toISOString(), "2019-02-01T00:00:03Z"),
      "fractional seconds, an offset, a space separator, another zone, epoch seconds and an ISO row value all name the same instant");
    ok(orderOperands(443, "80", "port").join() === "443,80" && Number.isNaN(orderOperands("abc", "80", "port")[0]), "a number is still a number, and text is still not comparable");
    const t1 = await run(`logs ${W19} | where timestamp >= "2019-02-01T00:00:00Z" | count`);
    ok(Number(t1.rows[0]?.count) === a.length && complete(t1), `an equivalent timestamp predicate counts all ${a.length} archived events — it counted 0  [${t1.rows[0]?.count}]`);
    const cutoff = "2019-02-01T00:10:00Z", before = a.filter((x) => x.timestamp.getTime() < Date.parse(cutoff));
    const t2 = await run(`logs ${W19} | where timestamp < "${cutoff}" | count`);
    ok(Number(t2.rows[0]?.count) === before.length, `a bound inside the window counts the events before it  [${t2.rows[0]?.count} / ${before.length}]`);
    const t3 = await run(`logs ${W19} | where timestamp < "2019-02-01T00:00:04Z" | sort timestamp asc | head 10`);
    ok(t3.rows.map((x: any) => x.id).join() === a.filter((x) => x.timestamp.getTime() < Date.parse("2019-02-01T00:00:04Z")).map((x) => x.id).join(), `the row form returns those events  [${t3.rows.length}]`);
    const t4 = await run(`logs ${W19} | where timestamp >= ${Date.parse(cutoff) / 1000} | count`);
    ok(Number(t4.rows[0]?.count) === a.length - before.length, `epoch seconds mean the same instant  [${t4.rows[0]?.count}]`);

    // EXSIEM-121-03: a predicate the archive rows cannot be evaluated against.
    const rowsForm = await run(`logs ${W19} | where createdAt is null`);
    const counted = await run(`logs ${W19} | where createdAt is null | count`);
    ok(rowsForm.plan?.incomplete === true, "the row form says the predicate could not be evaluated on archived rows");
    ok(counted.plan?.incomplete === true && !counted.plan?.tiers?.includes("cold_parquet"), `adding count does not turn that into a complete zero  [${counted.rows[0]?.count}, incomplete=${counted.plan?.incomplete}]`);

    // EXSIEM-121-04: a numeric statistic over a text column.
    const { structuredExQLPreflight } = await import("../server/exqlEngine");
    const pre: any = structuredExQLPreflight(`logs ${W19} | stats min(user) as lo by category`);
    const said = JSON.stringify(pre?.body ?? {});
    ok(pre?.status === 400 && /min works on numbers and user is text/.test(said) && /sort user asc \| head 1/.test(said), `the search endpoints refuse min(user), with what to write instead — it answered 0  [${pre?.status}]`);
    const mn = await run(`logs ${W19} | stats min(user) as lo by category`);
    ok((mn.warnings ?? []).some((w: string) => /min works on numbers and user is text/.test(w)), "and a direct execution carries the same sentence as a warning");
    ok(structuredExQLPreflight(`logs ${W19} | stats min(port) as lo, max(threatScore) by category`) === null && structuredExQLPreflight(`logs ${W19} | stats dc(user), count by category`) === null, "numeric columns, and statistics that read text, are not refused");
    const first = await run(`logs ${W19} | stats count by user | sort user asc | head 1`);
    ok(first.rows[0]?.user === [...new Set(a.map((x) => x.user))].sort()[0], `…and the suggested query gives the first user  [${first.rows[0]?.user}]`);
    const mp = await run(`logs ${W} | stats min(port) as lo by category`);
    ok(mp.rows.length === 3 && mp.rows.every((x: any) => Number(x.lo) === Math.min(...ALL.filter((y) => y.category === x.category).map((y) => y.port))), "min over a number is unchanged, across tiers");
  }

  console.log("\n5. What it does not claim");
  {
    const dc = await run(`logs ${W} | stats dc(user) as users`);
    // A distinct count is worked out from its table of values since 2026-12-28
    // (tests/a-statistic-counts-the-archive.test.ts); what still does not merge is
    // a statistic that depends on the order of single events.
    ok(dc.success && !dc.plan?.incomplete && Number(dc.rows[0]?.users) === new Set(ALL.map((x) => x.user)).size, `a distinct count is the number of users across every tier  [${JSON.stringify(dc.rows[0])}]`);
    const fu = await run(`logs ${W} | stats first(user) as u`);
    ok(fu.success && fu.plan?.incomplete === true, "first(user) depends on the order of single events — it keeps its incomplete receipt");
    const recent = await run(`logs last 1h | stats count by category`);
    ok(same(asMap(recent.rows, "category"), tally(hot, (x) => x.category)) && !recent.plan?.tiers?.includes("cold_parquet"), "a window inside the resident tiers does not touch the archive");
    // An archive object that cannot be read: the partial answer stands, labelled.
    const keyB = path.join(COLD, `archagg/${TENANT}-b.parquet`);
    fs.writeFileSync(keyB, "not a parquet file");
    const broken = await run(`logs ${W} | stats count by category`);
    ok(broken.success && broken.plan?.incomplete === true, `with an unreadable archive object the answer stays labelled incomplete  [${broken.plan?.tiers?.join()}]`);
    ok(!same(asMap(broken.rows, "category"), tally(ALL, (x) => x.category)) || broken.plan?.incomplete, "…and is not presented as the whole");
  }

  const src = fs.readFileSync(path.join(process.cwd(), "server/exqlEngine.ts"), "utf8");
  ok(/completeFromArchive\(await exactWhenSampled\(query, tenantId, offset, execOpts, _sd\), query, tenantId, execOpts,/.test(src), "every ExQL execution passes through the archive completion");
  ok(/if \(execOpts\?\.window\?\.archiveOnly\) conditions\.push\(sql`false`\);/.test(src), "archive-only mode reads no resident row");
} finally {
  await pool.query(`DELETE FROM log_object_references WHERE tenant_id = $1`, [TENANT]).catch(() => undefined);
  await purgeTenant(pool as any, TENANT).catch(() => undefined);
  await pool.query(`DELETE FROM tenants WHERE id = $1`, [TENANT]).catch(() => undefined);
  await pool.end();
  fs.rmSync(COLD, { recursive: true, force: true });
}

console.log(`\n${failed === 0 ? "✅" : "❌"} an-aggregate-counts-the-archive: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
