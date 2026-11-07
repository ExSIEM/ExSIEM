/** ExSIEM — release regression test. */
/**
 * EXSIEM-110-R04 — the shipped six-event Windows 4625 burst was accepted but
 * raised no brute-force alert and no offense.
 *
 * ROOT CAUSE (reproduced live against a fresh database, 5/7 in 32s — the
 * assessor's exact signature): readiness latched on "≥1 rule in the cache".
 * The agent, cloud and AI-security packs are inserted into correlation_rules
 * seconds before the 1,249-rule shipped library, so the first refresh after
 * boot loaded ~42 rows, /api/readiness answered 200, and the library —
 * `Failed Login Attempt`, `Brute Force - 5 Failed Logins in 5 Minutes` — only
 * reached the cache at the next 120s interval refresh. Nothing reloaded the
 * cache when seeding finished. An event sent "after ready" inside that window
 * was stored and never correlated.
 *
 * A SECOND, INDEPENDENT GAP on the same path: a structured record shipped to
 * the push routes with no `category` of its own stored the route placeholder
 * (`ingested`) in the category column even when the normalizer had classified
 * it (`event.category: authentication`). The brute-force rule reads
 * `category contains auth`, so a winlogbeat-shaped 4625 burst could never be
 * counted, whatever the readiness timing.
 *
 * This gate drives the REAL route (POST /api/logs/ingest with a real
 * write:logs key), the REAL batch writer and the REAL pipeline flush against a
 * live Postgres and asserts every stage:
 *
 *   1. With the boot content gate installed, a tenant whose library is not
 *      seeded keeps readiness false even when other rules are in the cache.
 *   2. seedOutOfBoxRules() → shippedRuleContentSettled() → ensureRulesLoaded()
 *      latches ready, and the cache then holds both T1110 rules.
 *   3. The collector-shaped 4625 burst: 6 accepted, 6 persisted, normalized
 *      (category auth*, event.outcome failure), and BOTH the Failed Login
 *      Attempt alert AND the brute-force alert are raised, AND an offense.
 *   4. A winlogbeat-shaped structured burst (no category, no parseable text)
 *      stores category `authentication` and raises the brute-force alert.
 *   5. Near-miss: five failures from one address plus one from another stay
 *      under the threshold and raise NO brute-force alert.
 *
 * Run: DATABASE_URL=… npx tsx tests/exsiem-110-r04-shipped-4625-burst-raises-brute-force.test.ts
 */
// The server's first import pins TZ=UTC (server/bootTimezone.ts); the threshold
// recount compares event time across JS and a timestamp-without-zone column, so
// the gate must run the way the server runs.
import "../server/bootTimezone";
import express from "express";
import { randomUUID, createHash, randomBytes } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";

if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = randomBytes(32).toString("base64");
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

if (!requireLiveDb("the R04 ingest-to-detection gate")) process.exit(0);

const pg = (await import("pg")).default;
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });

const S = randomUUID().slice(0, 8);
const tenantId = `r04-${S}`;
const userId = randomUUID();
const apiKey = `exs_${randomBytes(24).toString("hex")}`;
const apiKeyHash = createHash("sha256").update(apiKey).digest("hex");
const BRUTE = "Brute Force - 5 Failed Logins in 5 Minutes";
const FAILED = "Failed Login Attempt";

async function cleanup() {
  const q = async (sqlText: string) => { try { await pool.query(sqlText, [tenantId]); } catch { /* best effort */ } };
  await q(`UPDATE alerts SET offense_id = NULL WHERE tenant_id = $1`);
  await q(`DELETE FROM offense_activities WHERE offense_id IN (SELECT id FROM offenses WHERE tenant_id = $1)`);
  await q(`DELETE FROM log_offense_mapping WHERE offense_id IN (SELECT id FROM offenses WHERE tenant_id = $1)`);
  await q(`DELETE FROM offense_artifacts WHERE offense_id IN (SELECT id FROM offenses WHERE tenant_id = $1)`);
  await q(`DELETE FROM offenses WHERE tenant_id = $1`);
  await q(`DELETE FROM alerts WHERE tenant_id = $1`);
  await q(`DELETE FROM security_logs WHERE tenant_id = $1`);
  await q(`DELETE FROM api_keys WHERE tenant_id = $1`);
  await q(`DELETE FROM correlation_rules WHERE tenant_id = $1`);
  await q(`DELETE FROM tenant_content_seed WHERE tenant_id = $1`);
  try { await pool.query(`DELETE FROM users WHERE id = $1`, [userId]); } catch { /* best effort */ }
  await q(`DELETE FROM tenants WHERE id = $1`);
}

async function waitFor<T>(fn: () => Promise<T | null | undefined>, timeoutMs = 20_000): Promise<T | null> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const r = await fn();
    if (r) return r;
    await new Promise((r2) => setTimeout(r2, 250));
  }
  return null;
}

const collectorRecord = (ip: string, i: number) => {
  const data = {
    SubjectUserSid: "S-1-0-0", TargetUserName: `r04-${S}-u${i}`, TargetDomainName: "CORP",
    Status: "0xc000006d", FailureReason: "%%2313", SubStatus: "0xc000006a", LogonType: "3",
    WorkstationName: "WS01", IpAddress: ip, IpPort: String(49000 + i),
  };
  return {
    message: `Security EventID 4625 (Microsoft-Windows-Security-Auditing) Information — ${Object.entries(data).map(([k, v]) => `${k}=${v}`).join(" ")}`,
    source: "windows-eventlog", level: "info", category: "endpoint",
    metadata: { collector: "winlog", channel: "Security", event_id: 4625, provider: "Microsoft-Windows-Security-Auditing", computer: "DC01", event_data: data },
  };
};
// winlogbeat-style: structured only, no category, text that no parser claims.
const structuredRecord = (ip: string, i: number) => ({
  EventID: 4625, Channel: "Security", Computer: "DC01", TargetUserName: `r04s-${S}-u${i}`,
  IpAddress: ip, LogonType: 3, Status: "0xC000006D", SubStatus: "0xC000006A",
  message: `An account failed to log on. Account Name: r04s-${S}-u${i}`,
});

async function main() {
  const rp = await import("../server/realtimePipeline");
  const oob = await import("../server/outOfBoxRules");
  const { batchLogWriter } = await import("../server/batchLogWriter");

  // Boot order as server/index.ts has it: gate installed, THEN the pipeline.
  rp.setRuleContentGate(oob.shippedRuleContentSettled);
  batchLogWriter.start();
  rp.startRealtimePipeline();

  const app = express();
  app.use(express.json());
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;
  const ingest = async (body: unknown) => {
    const res = await fetch(`http://127.0.0.1:${port}/api/logs/ingest`, {
      method: "POST", headers: { "content-type": "application/json", "x-api-key": apiKey }, body: JSON.stringify(body),
    });
    const j: any = await res.json().catch(() => ({}));
    return Number(j?.accepted ?? 0);
  };
  const alertsFor = async (ruleName: string) => (await pool.query(
    `SELECT a.id, a.title, a.offense_id FROM alerts a JOIN correlation_rules r ON r.id = a.correlation_rule_id
      WHERE a.tenant_id = $1 AND r.name = $2`, [tenantId, ruleName])).rows;

  try {
    // The attribution row server/index.ts seeds at boot (offenses.created_by FK).
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, is_active)
                      VALUES ('system', 'system@exsiem.local', 'ExSIEM', 'System', false) ON CONFLICT (id) DO NOTHING`);
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantId, `r04-${S}`, `${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'R','Four',$3,'admin')`,
      [userId, `r04-${S}@example.test`, tenantId]);
    await pool.query(`INSERT INTO api_keys (tenant_id, user_id, name, key_hash, key_prefix, scopes, is_active)
                      VALUES ($1,$2,'r04-gate',$3,$4,ARRAY['write:logs'],true)`, [tenantId, userId, apiKeyHash, apiKey.slice(0, 12)]);

    console.log("\n=== 1. a pack seeded ahead of the library does not make the node ready ===");
    // The shape of the race: a small pack is in the table, the library is not.
    await pool.query(`INSERT INTO correlation_rules (id, tenant_id, name, rule_type, conditions, is_enabled)
                      VALUES ($1,$2,'r04-early-pack-rule','pattern_match','[{"field":"message","operator":"contains","value":"r04-early-pack-sentinel"}]'::jsonb,true)`,
      [randomUUID(), tenantId]);
    ok(await oob.shippedRuleContentSettled() === false, "content gate reports NOT settled for a tenant whose library is unseeded");
    await rp.refreshCorrelationRulesNow();
    ok(rp._compiledRulesSnapshot().some((r: any) => r.tenantId === tenantId), "the early-pack rule is in the cache (≥1 rule loaded)");
    ok(rp.areRulesReady() === false, "readiness stays false while the shipped library is not seeded (R04 root cause)");

    console.log("\n=== 2. seeding the library settles the gate and loads it ===");
    await oob.seedOutOfBoxRules();
    ok(await oob.shippedRuleContentSettled() === true, "content gate settles once seedOutOfBoxRules() marks every tenant");
    ok(await rp.ensureRulesLoaded(60_000) === true, "ensureRulesLoaded() latches ready");
    ok(rp.areRulesReady() === true, "areRulesReady() is true");
    const cached = rp._compiledRulesSnapshot().filter((r: any) => r.tenantId === tenantId).map((r: any) => r.name);
    ok(cached.includes(FAILED), `cache holds "${FAILED}" for the tenant`);
    ok(cached.includes(BRUTE), `cache holds "${BRUTE}" for the tenant`);

    console.log("\n=== 3. the collector-shaped 4625 burst: every stage ===");
    const ipA = "203.0.113.141";
    let acc = 0;
    for (let i = 1; i <= 6; i++) acc += await ingest(collectorRecord(ipA, i));
    ok(acc === 6, `ingest accepted 6/6 (got ${acc})`);
    const rowsA = await waitFor(async () => {
      const r = (await pool.query(`SELECT category, normalized_payload->'event'->>'outcome' AS outcome FROM security_logs WHERE tenant_id = $1 AND source_ip = $2`, [tenantId, ipA])).rows;
      return r.length >= 6 ? r : null;
    });
    ok(rowsA?.length === 6, `six rows persisted (got ${rowsA?.length ?? 0})`);
    ok(rowsA?.every((r: any) => /auth/i.test(r.category) && r.outcome === "failure"),
      `rows normalized: category auth*, event.outcome failure (got ${rowsA?.[0]?.category}/${rowsA?.[0]?.outcome})`);
    const fl = await waitFor(async () => (await alertsFor(FAILED))[0]);
    ok(!!fl, `"${FAILED}" alert raised`);
    const bf = await waitFor(async () => (await alertsFor(BRUTE))[0]);
    ok(!!bf, `"${BRUTE}" alert raised`);
    const off = await waitFor(async () => (await pool.query(`SELECT id, title FROM offenses WHERE tenant_id = $1`, [tenantId])).rows[0]);
    ok(!!off, `an offense was created (got ${off?.title ?? "none"})`);
    const linked = await waitFor(async () => (await alertsFor(BRUTE)).find((a: any) => a.offense_id) ?? null);
    ok(!!linked, "the brute-force alert is linked to the offense");

    console.log("\n=== 4. a structured (winlogbeat-shaped) burst is counted too ===");
    const ipB = "203.0.113.142";
    acc = 0;
    for (let i = 1; i <= 6; i++) acc += await ingest(structuredRecord(ipB, i));
    ok(acc === 6, `structured ingest accepted 6/6 (got ${acc})`);
    const rowsB = await waitFor(async () => {
      const r = (await pool.query(`SELECT category FROM security_logs WHERE tenant_id = $1 AND source_ip = $2`, [tenantId, ipB])).rows;
      return r.length >= 6 ? r : null;
    });
    ok(rowsB?.every((r: any) => r.category === "authentication"),
      `structured rows store the normalizer's category, not the route placeholder (got ${rowsB?.[0]?.category})`);
    const bfB = await waitFor(async () => (await alertsFor(BRUTE)).length >= 2 ? true : null);
    ok(!!bfB, "the structured burst raises its own brute-force alert");

    console.log("\n=== 5. near-miss: below threshold per source raises nothing ===");
    const ipC = "203.0.113.143", ipD = "203.0.113.144";
    const before = (await alertsFor(BRUTE)).length;
    acc = 0;
    for (let i = 1; i <= 4; i++) acc += await ingest(collectorRecord(ipC, 10 + i));
    acc += await ingest(collectorRecord(ipD, 20));
    ok(acc === 5, `near-miss ingest accepted 5/5 (got ${acc})`);
    await waitFor(async () => {
      const n = Number((await pool.query(`SELECT count(*) n FROM security_logs WHERE tenant_id = $1 AND source_ip IN ($2,$3)`, [tenantId, ipC, ipD])).rows[0].n);
      return n >= 5 ? true : null;
    });
    await new Promise((r) => setTimeout(r, 4_000));
    ok((await alertsFor(BRUTE)).length === before, "four failures from one address and one from another raise no brute-force alert");
  } finally {
    await cleanup().catch(() => {});
    server.close();
    await pool.end().catch(() => {});
  }
  console.log(`\n${failed === 0 ? "✅" : "❌"} exsiem-110-r04: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  process.exit(0);
}

void main().catch((err) => { console.error(err); void cleanup().finally(() => process.exit(1)); });
