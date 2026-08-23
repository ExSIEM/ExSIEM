/**
 * Regressions for the two defects that together made the ORIGINAL log line
 * unreachable — the thing a SIEM exists to keep.
 *
 * 1. SEARCH ROUTING (server/exqlGenerator.ts, looksLikeExQL)
 *    `message:`, `msg:`, `logtext:` and `source:` are real ExQL shortcuts —
 *    parseExQLQuery turns them into `message contains` / `source contains`
 *    filters. They were missing from the classifier's field:value list, so
 *    /api/logs/ai-search treated them as NATURAL LANGUAGE, handed them to the
 *    translator, and executed a rewritten query that matched nothing. Measured
 *    on a live 3.5k-row corpus: `message:denied` returned 0 while the engine
 *    itself returned 224, and the UI told the analyst "No results found. Try
 *    broadening your search." `source:` mattered twice over — performAiLogSearch
 *    injects the Source dropdown as a `source:<x>` base filter, so the dropdown
 *    alone could push an otherwise-structured query onto the NL path.
 *
 * 2. RAW PAYLOAD RETENTION (server/storageTieringEngine.ts)
 *    transitionHotToWarm unconditionally did `raw_payload = NULL`, destroying
 *    the verbatim device line at hotRetentionHours (default 24h). The cold
 *    writer then omitted raw_payload from its NDJSON projection as well, so
 *    even had the column survived it would not have been exported — and
 *    warm→cold hard-deletes the PG rows immediately after. Net effect: a
 *    6-month cold retention held only the PARSER'S SUMMARY of each event.
 *    A SonicWall port-scan line parses to "Possible port scan detected",
 *    dropping src/dst, ports, interface and firewall serial.
 *
 * Requires DATABASE_URL pointing at a schema'd DB.
 * Run:  DATABASE_URL=... npx tsx tests/raw-log-retention-and-search-routing.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { db } from "../server/db";
import { sql } from "drizzle-orm";
import { looksLikeExQL } from "../server/exqlGenerator";
import { parseExQLQuery } from "../server/exqlEngine";
import { runTieringCycle } from "../server/storageTieringEngine";
import { searchColdTier } from "../server/coldTierQuery";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log("  ✓ " + msg); }
  else { failed++; fails.push(msg); console.log("  ❌ " + msg); }
}

const TENANT = "raw-log-retention-tenant";
// A real SonicWall line: the parser reduces this to "Possible port scan
// detected", so everything that makes it evidence lives only in the raw text.
const RAW_LINE =
  '<109>Aug 19 20:52:08 app-05 exsiem: id=firewall sn=2DF7240375B2 time="2026/08/19 20:52:08" ' +
  'fw=172.21.223.248 pri=5 c=348 m=893 msg="Possible port scan detected" n=93239 ' +
  'src=198.51.100.56:35057:X1 dst=10.4.19.22:23:X0 proto=tcp/telnet';

async function main() {
  if (!process.env.DATABASE_URL) {
    console.log("WARN  DATABASE_URL not set — skipping (needs a live schema'd DB).");
    return;
  }

  // ── 1. Search routing ──────────────────────────────────────────────────────
  console.log("\n=== ExQL shortcut routing ===");
  for (const q of ["message:denied", "msg:denied", "logtext:denied", "source:fw-17"]) {
    ok(looksLikeExQL(q), `"${q}" classified as ExQL (not handed to the NL translator)`);
    const parsed: any = parseExQLQuery(q);
    ok(
      Array.isArray(parsed.filters) && parsed.filters.length > 0,
      `"${q}" parses to a real filter (${JSON.stringify(parsed.filters)})`,
    );
  }
  // The classifier must still send genuine prose to the translator — the
  // shortcut list is an addition, not a widening of what counts as structured.
  for (const q of [
    "show me failed logins",
    "what is the source of the attack",
    "how many events per user",
    "which host sent the most data",
  ]) {
    ok(!looksLikeExQL(q), `"${q}" still routes to the NL translator`);
  }

  // ── 2. Raw payload survives hot → warm → cold ──────────────────────────────
  console.log("\n=== raw_payload retention through the tiers ===");
  await db.execute(sql`INSERT INTO tenants (id,name,contact_email) VALUES (${TENANT},'RawRetain','r@local') ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id=${TENANT}`);
  await db.execute(sql`DELETE FROM log_object_references WHERE tenant_id=${TENANT}`);
  await db.execute(sql`DELETE FROM retention_policies WHERE tenant_id=${TENANT}`);

  // Old enough to fall past both the hot and the warm cutoff below.
  const ts = new Date(Date.now() - 30 * 24 * 3600 * 1000);
  const ID = "raw-retain-row-1";
  await db.execute(sql`
    INSERT INTO security_logs (id,timestamp,source,level,message,category,tenant_id,storage_tier,raw_payload,created_at)
    VALUES (${ID},${ts},'app-05','warn','Possible port scan detected','firewall',${TENANT},'hot',
            ${JSON.stringify({ raw: RAW_LINE, parserUsed: "sonicwall" })}::jsonb,${ts})`);

  await db.execute(sql`
    INSERT INTO retention_policies (tenant_id,name,hot_retention_hours,warm_retention_days,cold_retention_days,frozen_retention_days)
    VALUES (${TENANT},'raw-retain',1,1,3650,0)`);

  await runTieringCycle();   // hot → warm  (must NOT null out raw_payload)
  await runTieringCycle();   // warm → cold (must export raw_payload)

  const pgLeft = (await db.execute(
    sql`SELECT count(*)::int n FROM security_logs WHERE tenant_id=${TENANT}`,
  ) as any).rows?.[0]?.n;
  ok(Number(pgLeft) === 0, `row left PG for the cold tier (rows still in PG: ${pgLeft})`);

  const cold = await searchColdTier({ tenantId: TENANT, limit: 1000, maxFiles: 100 });
  const row: any = (cold.rows as any[]).find(r => r.id === ID);
  ok(!!row, "the row is readable back out of cold storage");
  const raw = row?.rawPayload?.raw ?? row?.raw_payload?.raw;
  ok(!!raw, "cold row still carries rawPayload.raw (was destroyed at hot→warm before the fix)");
  ok(raw === RAW_LINE, "the raw line round-trips byte-for-byte through gzip NDJSON");
  // The point of keeping it: the raw line holds evidence the parsed message drops.
  ok(
    typeof raw === "string" && raw.includes("src=198.51.100.56:35057") && raw.includes("sn=2DF7240375B2"),
    "raw line retains src/port/serial that the parsed message ('Possible port scan detected') omits",
  );

  // ── 3. The opt-out still works, and still emits valid SQL ─────────────────
  // hot→warm builds its UPDATE by interpolating a conditional sql`` fragment, so
  // the EXSIEM_WARM_KEEP_RAW=false branch is a DIFFERENT statement that nothing
  // else exercises. If it were malformed, tiering would break outright for the
  // operators who chose the smaller warm footprint — the ones least likely to be
  // watching for it. Read per call (not at module load) so setting it here
  // actually takes effect; a load-time constant silently ignored this.
  console.log("\n=== EXSIEM_WARM_KEEP_RAW=false opt-out ===");
  const T2 = TENANT + "-optout";
  await db.execute(sql`INSERT INTO tenants (id,name,contact_email) VALUES (${T2},'OptOut','o@local') ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id=${T2}`);
  await db.execute(sql`DELETE FROM retention_policies WHERE tenant_id=${T2}`);
  const ts2 = new Date(Date.now() - 5 * 24 * 3600 * 1000);
  await db.execute(sql`
    INSERT INTO security_logs (id,timestamp,source,level,message,category,tenant_id,storage_tier,raw_payload,created_at)
    VALUES ('optout-row',${ts2},'p','info','m','test',${T2},'hot',${JSON.stringify({ raw: RAW_LINE })}::jsonb,${ts2})`);
  // warm kept long so the row stays in PG and its raw_payload is inspectable.
  await db.execute(sql`
    INSERT INTO retention_policies (tenant_id,name,hot_retention_hours,warm_retention_days,cold_retention_days,frozen_retention_days)
    VALUES (${T2},'optout',1,3650,3650,0)`);
  const prev = process.env.EXSIEM_WARM_KEEP_RAW;
  process.env.EXSIEM_WARM_KEEP_RAW = "false";
  try { await runTieringCycle(); } finally {
    if (prev === undefined) delete process.env.EXSIEM_WARM_KEEP_RAW; else process.env.EXSIEM_WARM_KEEP_RAW = prev;
  }
  const [o] = (await db.execute(
    sql`SELECT storage_tier, raw_payload FROM security_logs WHERE id='optout-row'`,
  ) as any).rows ?? [];
  ok(o?.storage_tier === "warm", `opt-out branch produced valid SQL and moved the row (tier=${o?.storage_tier})`);
  ok(o?.raw_payload === null, "opt-out branch actually strips raw_payload when asked");
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id=${T2}`);
  await db.execute(sql`DELETE FROM retention_policies WHERE tenant_id=${T2}`);
  await db.execute(sql`DELETE FROM tenants WHERE id=${T2}`);

  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id=${TENANT}`);
  await db.execute(sql`DELETE FROM log_object_references WHERE tenant_id=${TENANT}`);
  await db.execute(sql`DELETE FROM retention_policies WHERE tenant_id=${TENANT}`);

  console.log(`\n${passed} passed, ${failed} failed`);
  if (fails.length) { console.log("FAILURES:"); fails.forEach(f => console.log(" - " + f)); }
  process.exit(failed > 0 ? 1 : 0);
}
main().catch((e) => { console.error(e); process.exit(1); });
