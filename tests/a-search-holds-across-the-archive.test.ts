/** ExSIEM — release regression test. */
/**
 * A search means the same thing over the archive as over the resident tiers.
 *
 * Found on 2026-12-27 by seeding one tenant with resident, cold and frozen
 * events and comparing about fifty searches with the seeded rows:
 *
 *   - `hostname:host-2` over February 2019 found 0 of 84 archived events. The
 *     shortcut reads host.name from the normalized document, and the archive
 *     read did not fetch the document for it.
 *   - `net:10.0.2.0/24 … | head 3` returned 1 row where 167 matched: the archive
 *     was asked for the page (3 rows of any kind) and the subnet was applied to
 *     those three.
 *   - `count by port` across tiers returned ten groups for five ports: one tier
 *     hands a port back as 443, the other as "443".
 *   - `sourceIp:10.0.2.0/24` matched nothing and said nothing.
 *
 * Real PostgreSQL rows and two real Parquet objects under a temporary cold root.
 *
 *   DATABASE_URL=… npx tsx tests/a-search-holds-across-the-archive.test.ts
 */
import { randomUUID } from "node:crypto";
import fs from "node:fs"; import os from "node:os"; import path from "node:path";
process.env.NODE_ENV ??= "test"; process.env.SESSION_SECRET ??= "x".repeat(48); process.env.FIELD_ENCRYPTION_KEY ??= "x".repeat(64);
process.env.EXSIEM_COLD_MASTER_KEY ??= "y".repeat(64); process.env.EXSIEM_OFFLINE ??= "true"; delete process.env.CLICKHOUSE_URL;
const COLD = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-across-archive-")); process.env.COLD_STORAGE_PATH = COLD;
let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };
const { coldReadDepth, shortcutsReadDocument, COLD_RESIDUAL_READ_DEPTH } = await import("../server/exqlTierResidual");
const { subnetOnAddressFieldWarnings } = await import("../server/exqlIpShortcuts");
const { mergeGroups } = await import("../server/exqlSlicedAggregate");

console.log("\n1. The pieces (no database)");
{
  ok(coldReadDepth(3, []) === 3 && coldReadDepth(3, [{ field: "user", operator: "=" }, { field: "message", operator: "contains" }]) === 3, "a filter the archive reader applies itself reads only the page");
  for (const f of [{ field: "_cidr", operator: "=" }, { field: "port", operator: "=" }, { field: "user", operator: "!=" }, { field: "np.event.outcome", operator: "=" }, { field: "message", operator: "contains", anywhere: true }])
    ok(coldReadDepth(3, [f]) === COLD_RESIDUAL_READ_DEPTH, `a filter left for the returned rows (${f.field} ${f.operator}) reads ${COLD_RESIDUAL_READ_DEPTH} deep`);
  ok(coldReadDepth(0, [{ field: "port", operator: "=" }]) === 0 && coldReadDepth(20_000, [{ field: "port", operator: "=" }]) === 20_000, "nothing wanted reads nothing; a deeper page is not shortened");
  ok(shortcutsReadDocument([{ field: "_hostname" }]) && shortcutsReadDocument([{ field: "user" }, { field: "_process" }]) && !shortcutsReadDocument([{ field: "user" }, { field: "_domain" }]), "hostname: and process: ask for the document; the shortcuts that do not read it do not");
  const m = new Map<string, any>(); mergeGroups(m, [{ port: 443, count: 60 }, { port: 22, count: 60 }], "sum"); mergeGroups(m, [{ port: "443", count: 240 }, { port: "53", count: 5 }], "sum");
  ok(m.size === 3 && [...m.values()].find((r) => String(r.port) === "443").count === 300, "a group keyed 443 in one tier and \"443\" in another is one group");
  const n = new Map<string, any>(); mergeGroups(n, [{ user: null, count: 1 }, { user: "null", count: 2 }], "sum");
  ok(n.size === 2, "…and a missing key is still not the text \"null\"");
  ok(subnetOnAddressFieldWarnings("logs last 24h sourceIp:10.0.2.0/24").length === 1 && /net:192\.168\.1\.0\/30/.test(subnetOnAddressFieldWarnings("logs | where dst = \"192.168.1.0/30\"")[0] ?? ""), "a subnet given to a single-address field is called out, with the filter that was meant");
  ok(subnetOnAddressFieldWarnings("net:10.0.2.0/24 last 24h").length === 0 && subnetOnAddressFieldWarnings("ip:10.0.2.0/24").length === 0 && subnetOnAddressFieldWarnings("sourceIp:10.0.2.7").length === 0, "the subnet filters themselves, and a plain address, are not");
}

import { requireLiveDb } from "./_require-live-db";
if (!requireLiveDb("the mixed-tier search exercise")) {
  console.log(`\na-search-holds-across-the-archive: ${passed} passed, ${failed} failed (database half skipped)`);
  fs.rmSync(COLD, { recursive: true, force: true });
  process.exit(failed > 0 ? 1 : 0);
}
const pg = (await import("pg")).default;
const { purgeTenant } = await import("./_tenant-cleanup");
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const T = `across-${randomUUID().slice(0, 8)}`;
type R = { id: string; ts: number; category: string; user: string; action: string; port: number; outcome: string; level: string; ip: string; dst: string; msg: string; host: string; tier: string };
const CATS = ["authentication", "network", "application"], USERS = ["alice", "bob", "carol", "dave", "Erin"], LV = ["info", "warn", "error", "debug"];
const mk = (id: string, ts: number, i: number, tier: string): R => ({ id, ts, category: CATS[i % 3], user: USERS[i % 5], action: i % 4 === 0 ? "login_failed" : i % 4 === 1 ? "login_success" : i % 4 === 2 ? "deny" : "allow",
  port: [22, 443, 3389, 8080, 53][i % 5], outcome: i % 4 === 0 ? "failure" : "success", level: LV[i % 4], ip: `10.0.${i % 3}.${i % 7}`, dst: `192.168.1.${i % 4}`,
  msg: i % 9 === 0 ? `Failed password for ${USERS[i % 5]} from 10.0.${i % 3}.${i % 7} port 22 ssh2` : i % 9 === 1 ? `Accepted publickey for ${USERS[i % 5]}` : `event ${i} kind=${CATS[i % 3]} path=/api/v${i % 3}/items?id=${i}`, host: `host-${i % 6}`, tier });
const now = Date.now();
const hot: R[] = Array.from({ length: 300 }, (_, i) => mk(`${T}-h${String(i).padStart(4, "0")}`, now - (i + 1) * 60_000, i, "hot"));
const t60 = now - 60 * 864e5, t19 = Date.parse("2019-02-01T00:00:00Z");
const c1: R[] = Array.from({ length: 700 }, (_, i) => mk(`${T}-c${String(i).padStart(4, "0")}`, t60 + i * 30_000, i + 3, "cold"));
const c2: R[] = Array.from({ length: 500 }, (_, i) => mk(`${T}-f${String(i).padStart(4, "0")}`, t19 + i * 1000, i + 7, "frozen"));
try {
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3) ON CONFLICT (id) DO NOTHING`, [T, "hunt", `${T}@example.test`]);
  const doc = (r: R) => ({ event: { outcome: r.outcome, action: r.action }, host: { name: r.host }, user: { name: r.user }, source: { ip: r.ip } });
  for (const r of hot) await pool.query(`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, "user", action, port, source_ip, destination_ip, normalized_payload, raw_payload) VALUES ($1,$2,$3,'huntsrc',$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
    [r.id, T, new Date(r.ts).toISOString(), r.level, r.category, r.msg, r.user, r.action, r.port, r.ip, r.dst, JSON.stringify(doc(r)), JSON.stringify({ raw: `RAW ${r.msg}` })]);
  const { writeParquet } = await import("../server/parquetColdWriter");
  const put = async (name: string, rows: R[], tier: string) => {
    const key = `hunt/${T}-${name}.parquet`; fs.mkdirSync(path.dirname(path.join(COLD, key)), { recursive: true });
    await writeParquet(rows.map((r) => ({ id: r.id, tenantId: T, timestamp: new Date(r.ts), source: "huntsrc", level: r.level, category: r.category, message: r.msg, user: r.user, action: r.action, port: r.port, sourceIp: r.ip, destinationIp: r.dst, normalizedPayload: doc(r), rawPayload: { raw: `RAW ${r.msg}` } })) as any, { outputPath: path.join(COLD, key), compression: "BROTLI" });
    const ts = rows.map((r) => r.ts);
    await pool.query(`INSERT INTO log_object_references (tenant_id, object_key, storage_tier, storage_backend, bucket_name, row_count, min_timestamp, max_timestamp, partition_date, file_format, compression_format, file_size_bytes, is_encrypted) VALUES ($1,$2,$3,'local','local',$4,$5,$6,$5,'parquet','brotli',$7,false)`,
      [T, key, tier, rows.length, new Date(Math.min(...ts)).toISOString(), new Date(Math.max(...ts)).toISOString(), fs.statSync(path.join(COLD, key)).size]);
  };
  await put("c1", c1, "cold"); await put("c2", c2, "frozen");
  const ALL = [...hot, ...c1, ...c2];
  const { executeExQL } = await import("../server/exqlEngine");
  const W = `after 2019-01-01T00:00:00Z before ${new Date(now + 60_000).toISOString()}`;
  const W19 = "after 2019-02-01T00:00:00Z before 2019-02-02T00:00:00Z";
  const run = async (q: string, offset = 0) => await executeExQL(q, T, offset) as any;
  const ids = (rows: any[]) => rows.map((r) => r.id).sort().join(",");
  const desc = (a: R, b: R) => b.ts - a.ts || (a.id < b.id ? 1 : -1);

  console.log("\n2. hostname: / host: over the archive");
  {
    const want = c2.filter((r) => r.host === "host-2");
    for (const q of [`hostname:host-2 ${W19}`, `host:host-2 ${W19}`]) {
      const r = await run(q);
      ok(r.success && r.totalCount === want.length && ids(r.rows) === ids(want), `${q.split(" ")[0]} over February 2019 finds the ${want.length} archived events — it found 0  [${r.totalCount}]`);
    }
    const same = await run(`logs ${W19} | where host.name = "host-2"`);
    ok(ids(same.rows) === ids(want), "…the same events the document predicate finds");
    const hotWant = hot.filter((r) => r.host === "host-2"), h = await run(`hostname:host-2 last 24h`);
    ok(h.totalCount === hotWant.length, `and over the last day it still finds the resident ones  [${h.totalCount} / ${hotWant.length}]`);
    const mixed = await run(`hostname:host-2 ${W} | count`);
    ok(Number(mixed.rows[0]?.count) === ALL.filter((r) => r.host === "host-2").length, `counted across every tier  [${mixed.rows[0]?.count}]`);
  }

  console.log("\n3. A small page over the archive, with a filter the reader cannot apply");
  {
    const cases: Array<[string, string, (r: R) => boolean]> = [
      ["a subnet", `net:10.0.2.0/24 ${W19}`, (r) => r.ip.startsWith("10.0.2.")],
      ["a port", `logs ${W19} | where port = 3389`, (r) => r.port === 3389],
      ["a comparison", `logs ${W19} | where port > 443`, (r) => r.port > 443],
      ["a negation", `logs ${W19} | where action != "allow"`, (r) => r.action !== "allow"],
      ["a document field", `logs ${W19} | where event.outcome = "failure"`, (r) => r.outcome === "failure"],
      ["an OR", `logs ${W19} | where action = "deny" OR port = 53`, (r) => r.action === "deny" || r.port === 53],
    ];
    for (const [name, q, pred] of cases) {
      const want = c2.filter(pred).sort(desc);
      const r = await run(`${q} | sort timestamp desc | head 3`);
      ok(r.success && r.rows.map((x: any) => x.id).join() === want.slice(0, 3).map((x) => x.id).join(), `${name}: head 3 is the newest 3 of the ${want.length} that match  [${r.rows.length} row(s)]`);
      ok(r.totalCount === want.length && !r.plan?.incomplete, `${name}: and the total is all ${want.length}, complete  [${r.totalCount}${r.plan?.incomplete ? ", incomplete" : ""}]`);
    }
  }

  console.log("\n4. One group per value across tiers");
  {
    const r = await run(`logs ${W} | count by port`);
    const want = new Map<string, number>(); for (const x of ALL) want.set(String(x.port), (want.get(String(x.port)) ?? 0) + 1);
    ok(r.rows.length === want.size && r.rows.every((x: any) => want.get(String(x.port)) === Number(x.count)), `count by port is ${want.size} groups with the seeded counts — it was ${want.size * 2}  [${JSON.stringify(r.rows).slice(0, 110)}]`);
    const two = await run(`logs ${W} | stats count by category, level`);
    const want2 = new Map<string, number>(); for (const x of ALL) want2.set(`${x.category}|${x.level}`, (want2.get(`${x.category}|${x.level}`) ?? 0) + 1);
    ok(two.rows.length === want2.size && two.rows.every((x: any) => want2.get(`${x.category}|${x.level}`) === Number(x.count)), `two grouping keys merge key by key  [${two.rows.length} groups]`);
  }

  console.log("\n5. A subnet on a single-address field says so");
  {
    const r = await run(`logs last 24h sourceIp:10.0.2.0/24`);
    ok(r.success && r.totalCount === 0 && (r.warnings ?? []).some((w: string) => /matches nothing/.test(w) && /net:10\.0\.2\.0\/24/.test(w)), `the zero comes with the reason and the filter that was meant  [${String((r.warnings ?? [])[0]).slice(0, 80)}]`);
    const n = await run(`net:10.0.2.0/24 last 24h | count`);
    ok(Number(n.rows[0]?.count) === hot.filter((x) => x.ip.startsWith("10.0.2.")).length && !(n.warnings ?? []).some((w: string) => /matches nothing/.test(w)), `net: finds them, with no such note  [${n.rows[0]?.count}]`);
  }

  console.log("\n6. Paging a filtered search across every tier returns each event once, in order");
  {
    const want = ALL.filter((r) => r.user === "bob").sort(desc); const seen: string[] = [];
    for (let off = 0; off < want.length + 50; off += 50) { const r = await run(`logs ${W} user:bob | sort timestamp desc | head 50`, off); if (!r.success || !r.rows.length) break; seen.push(...r.rows.map((x: any) => x.id)); }
    ok(seen.join() === want.map((x) => x.id).join(), `${seen.length} of ${want.length}, no duplicate, newest first`);
  }
} finally {
  await pool.query(`DELETE FROM log_object_references WHERE tenant_id = $1`, [T]).catch(() => undefined);
  await purgeTenant(pool as any, T).catch(() => undefined); await pool.query(`DELETE FROM tenants WHERE id = $1`, [T]).catch(() => undefined); await pool.end(); fs.rmSync(COLD, { recursive: true, force: true });
}
console.log(`\n${failed === 0 ? "✅" : "❌"} a-search-holds-across-the-archive: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
