/**
 * Live-Postgres regression for deferred item #208: when a log's sourceIp AND
 * destinationIp each match a DIFFERENT IOC, the live matcher's old
 * `srcIoc || lookupIoc(dstIp)` short-circuit dropped the dst-side indicator
 * entirely — no alert, no detection_count / last_seen bump — silently
 * under-counting hits on the destination indicator. matchIpIocs must now return
 * BOTH distinct indicators, and exactly ONE hit when both sides resolve the
 * SAME indicator (same address, or IPv6 spelling variants of one entry) so a
 * single indicator is never double-counted for one log.
 *
 * Drives the REAL cache builder (buildIocCache), the REAL matcher (matchIpIocs)
 * and the REAL fireIocAlert bookkeeping against the real tables.
 *
 * Requires DATABASE_URL. Run:  DATABASE_URL=... npx tsx tests/ioc-dst-detection-count.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { db } from "../server/db";
import { __setIocCacheForTests, matchIpIocs, fireIocAlert } from "../server/realtimePipeline";
import { sql } from "drizzle-orm";
import { purgeTenantVia } from "./_tenant-cleanup";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }
const sleep = (ms: number) => new Promise(r => setTimeout(r, ms));

const T = "ioc-dstcount-tenant";
const SRC_IP = "203.0.113.66";   // src-side indicator
const DST_IP = "198.51.100.99";  // a DIFFERENT dst-side indicator
const BENIGN = "10.20.30.40";
const V6 = "2001:db8::1";                // one IPv6 indicator…
const V6_EXPANDED = "2001:db8:0:0:0:0:0:1"; // …spelled differently in the log

async function detCount(value: string): Promise<number> {
  const r: any = await db.execute(sql`SELECT detection_count n FROM ioc_entries WHERE tenant_id = ${T} AND value = ${value}`);
  return Number((r.rows ?? r)[0]?.n ?? -1);
}
async function lastSeen(value: string): Promise<number> {
  const r: any = await db.execute(sql`SELECT last_seen ts FROM ioc_entries WHERE tenant_id = ${T} AND value = ${value}`);
  const v = (r.rows ?? r)[0]?.ts; return v ? new Date(v).getTime() : 0;
}
async function alertCount(): Promise<number> {
  const r: any = await db.execute(sql`SELECT count(*)::int n FROM alerts WHERE tenant_id = ${T}`);
  return Number((r.rows ?? r)[0]?.n ?? -1);
}

async function main() {
  if (!process.env.DATABASE_URL) { console.log("⚠️  DATABASE_URL not set — skipping."); return; }

  // ── Matcher semantics (pure, against the real cache index) ────────────────
  __setIocCacheForTests([
    { tenantId: T, type: "IP", value: SRC_IP, threatLevel: "high",     description: "src-side ioc" },
    { tenantId: T, type: "IP", value: DST_IP, threatLevel: "critical", description: "dst-side ioc" },
    { tenantId: T, type: "IP", value: V6,     threatLevel: "high",     description: "v6 ioc" },
  ]);

  const both = matchIpIocs(T, SRC_IP, DST_IP);
  ok(both.length === 2, `src+dst both IOCs → TWO hits (got ${both.length})`);
  ok(both[0]?.hitValue === SRC_IP && both[0]?.ioc.value === SRC_IP, "first hit is the src-side indicator, attributed to the src address");
  ok(both[1]?.hitValue === DST_IP && both[1]?.ioc.value === DST_IP, "second hit is the dst-side indicator, attributed to the dst address");

  const srcOnly = matchIpIocs(T, SRC_IP, BENIGN);
  ok(srcOnly.length === 1 && srcOnly[0].hitValue === SRC_IP, "src-only match → one hit on src");
  const dstOnly = matchIpIocs(T, BENIGN, DST_IP);
  ok(dstOnly.length === 1 && dstOnly[0].hitValue === DST_IP && dstOnly[0].ioc.value === DST_IP, "dst-only match → one hit on dst");

  ok(matchIpIocs(T, SRC_IP, SRC_IP).length === 1, "same indicator on BOTH sides → ONE hit (no double count)");
  const v6hits = matchIpIocs(T, V6, V6_EXPANDED);
  ok(v6hits.length === 1 && v6hits[0].ioc.value === V6,
    `IPv6 variant spellings of ONE indicator on both sides → ONE hit (got ${v6hits.length})`);
  ok(matchIpIocs(T, BENIGN, "10.9.8.7").length === 0, "no IOC on either side → no hits");
  ok(matchIpIocs(T, "", "").length === 0, "empty addresses → no hits");

  // ── DB bookkeeping: BOTH indicators get detection_count + last_seen bumped ─
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${T}, ${T}, ${T + "@local"}) ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM alerts WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM ioc_entries WHERE tenant_id = ${T}`);
  const staleSeen = new Date(Date.now() - 3600_000);
  for (const [v, lvl] of [[SRC_IP, "high"], [DST_IP, "critical"], [V6, "high"]] as const) {
    await db.execute(sql`INSERT INTO ioc_entries (tenant_id, source, type, value, threat_level, description, is_active, detection_count, last_seen)
      VALUES (${T}, 'test', 'IP', ${v}, ${lvl}, 'item-208 regression', true, 0, ${staleSeen})`);
  }

  const log: any = { tenantId: T, sourceIp: SRC_IP, destinationIp: DST_IP, source: "test", message: "bad talking to bad", timestamp: new Date() };
  // Mirror EXACTLY what the batch loop does per log.
  for (const hit of matchIpIocs(T, SRC_IP, DST_IP)) fireIocAlert(log, T, hit.hitValue, "IP", hit.ioc);

  let cSrc = 0, cDst = 0;
  for (let i = 0; i < 60 && (cSrc < 1 || cDst < 1); i++) { await sleep(50); cSrc = await detCount(SRC_IP); cDst = await detCount(DST_IP); }
  ok(cSrc === 1, `src indicator detection_count bumped to 1 (got ${cSrc})`);
  ok(cDst === 1, `dst indicator detection_count ALSO bumped to 1 — the under-count defect (got ${cDst})`);
  ok(await lastSeen(DST_IP) > staleSeen.getTime(), "dst indicator last_seen advances on the shared hit");
  ok(await alertCount() === 2, "one alert per DISTINCT matched indicator (2 total, distinct fingerprints)");

  // Same indicator via IPv6 variants → a single increment for that log.
  const v6log: any = { tenantId: T, sourceIp: V6, destinationIp: V6_EXPANDED, source: "test", message: "v6 both sides", timestamp: new Date() };
  for (const hit of matchIpIocs(T, V6, V6_EXPANDED)) fireIocAlert(v6log, T, hit.hitValue, "IP", hit.ioc);
  let cV6 = 0;
  for (let i = 0; i < 60 && cV6 < 1; i++) { await sleep(50); cV6 = await detCount(V6); }
  await sleep(300); // grace: a buggy double-fire would land a 2nd increment here
  cV6 = await detCount(V6);
  ok(cV6 === 1, `one indicator matched on both sides counts ONCE (got ${cV6})`);

  await db.execute(sql`DELETE FROM alerts WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM ioc_entries WHERE tenant_id = ${T}`);
}

main().then(async () => {
  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  IOC dst-side detection count: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  // Own the cleanup: the tenant row and every per-tenant row its creation seeded
  // (tools/run-tests.cjs named this file as leaving its tenant behind).
  await purgeTenantVia((stmt) => db.execute(sql.raw(stmt)), T);
  if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("✅ Both-side IOC matches each get counted — no dst under-count, no double count!");
  process.exit(0);
}).catch((e) => { console.error("crash:", e); process.exit(2); });
