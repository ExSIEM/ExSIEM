/** ExSIEM — release regression test. */
/**
 * The three counting rules in the agentic-attack pack fire on the burst they
 * describe, once, and stay quiet one event short of it and when the same
 * number of events is spread over different hosts or identities.
 *
 * WHY. tests/rule-fixtures.ts proves each of these rules MATCHES one event.
 * For a pattern rule that is the whole rule. For these three it is half: the
 * signal is the count — a single remote `tasklist`, a single EC2 DryRun, a
 * single deployment validate is ordinary administration — and the count, the
 * window and the grouping live in ruleLogic, which a one-line fixture never
 * exercises. A rule whose groupBy names a field no event carries counts every
 * event into one bucket (or none), and reads exactly the same in a fixture.
 *
 *   Remote Process Listing Fan-Out With tasklist   10 in 10 min, per host
 *   Burst of EC2 DryRun Permission Tests           10 in 5 min,  per identity
 *   Azure Resource Manager Validate Sweep           5 in 1 min,  per caller
 *
 * WHAT THIS DRIVES. The real ingest route (POST /api/logs/ingest with a real
 * write:logs key), the real batch writer and the real pipeline, against a live
 * Postgres, in a tenant of its own with the shipped library seeded. For each
 * rule:
 *   1. threshold − 1 events from one group  → no alert;
 *   2. threshold events spread over as many different groups → no alert;
 *   3. one more event from the first group  → exactly one alert.
 *
 * Run: DATABASE_URL=… npx tsx tests/the-agentic-counting-rules-fire-on-the-burst-and-not-below-it.test.ts
 */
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

if (!requireLiveDb("the agentic counting-rules gate")) process.exit(0);

const pg = (await import("pg")).default;
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });

const S = randomUUID().slice(0, 8);
const tenantId = `agc-${S}`;
const userId = randomUUID();
const apiKey = `exs_${randomBytes(24).toString("hex")}`;
const apiKeyHash = createHash("sha256").update(apiKey).digest("hex");
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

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

interface Case {
  rule: string;
  threshold: number;
  /** One event of the burst, attributed to group `g` (a host or an identity); `i` keeps events distinct. */
  event: (g: string, i: number) => Record<string, unknown>;
  groups: (k: number) => string;
  what: string;
  whats: string;
}

const cases: Case[] = [
  {
    rule: "Remote Process Listing Fan-Out With tasklist", threshold: 10, what: "host", whats: "hosts",
    groups: (k) => `AGC-${S}-WS${k}`.toUpperCase(),
    event: (g, i) => ({
      message: `Sysmon: Process Create: Image: C:\\Windows\\System32\\tasklist.exe CommandLine: tasklist /s SRV-${S}-${i} /fo csv User: CORP\\svc`,
      source: g, hostname: g, level: "info", category: "endpoint",
    }),
  },
  {
    rule: "Burst of EC2 DryRun Permission Tests", threshold: 10, what: "identity", whats: "identities",
    groups: (k) => `agc-${S}-user${k}`,
    event: (g, i) => ({
      eventVersion: "1.08", eventTime: new Date().toISOString(), eventSource: "ec2.amazonaws.com",
      eventName: ["RunInstances", "CreateVolume", "CreateSnapshot", "ModifyInstanceAttribute", "CreateKeyPair"][i % 5],
      awsRegion: "us-east-1", sourceIPAddress: "198.51.100.9", userAgent: "aws-cli/2.15.0",
      userIdentity: { type: "IAMUser", arn: `arn:aws:iam::111122223333:user/${g}`, userName: g },
      errorCode: "Client.DryRunOperation", errorMessage: "Request would have succeeded, but DryRun flag is set.",
      requestID: `${S}-${g}-${i}`, eventID: randomUUID(),
    }),
  },
  {
    rule: "Azure Resource Manager Validate Sweep", threshold: 5, what: "caller", whats: "callers",
    groups: (k) => `agc-${S}-sp${k}@corp.example`,
    event: (g, i) => ({
      time: new Date().toISOString(), category: "Administrative", resultType: "Success",
      resourceId: `/SUBSCRIPTIONS/${S}-${i}/RESOURCEGROUPS/RG${i}/PROVIDERS/MICROSOFT.RESOURCES/DEPLOYMENTS/D${i}`,
      operationName: "Microsoft.Resources/deployments/validate/action",
      callerIpAddress: "198.51.100.9", caller: g, identity: { claims: { name: g } },
      properties: { statusCode: "OK" }, correlationId: `${S}-${g}-${i}`,
    }),
  },
];

async function main() {
  const rp = await import("../server/realtimePipeline");
  const oob = await import("../server/outOfBoxRules");
  const { batchLogWriter } = await import("../server/batchLogWriter");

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
    `SELECT a.id FROM alerts a JOIN correlation_rules r ON r.id = a.correlation_rule_id
      WHERE a.tenant_id = $1 AND r.name = $2`, [tenantId, ruleName])).rows.length;
  const storedCount = async () => Number((await pool.query(`SELECT count(*)::int AS n FROM security_logs WHERE tenant_id = $1`, [tenantId])).rows[0].n);
  /** Wait until `want` rows are stored, then long enough for the pipeline to have judged them. */
  const settle = async (want: number) => {
    const deadline = Date.now() + 30_000;
    while (Date.now() < deadline && (await storedCount()) < want) await sleep(250);
    await sleep(4_000);
    return storedCount();
  };

  try {
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, is_active)
                      VALUES ('system', 'system@exsiem.local', 'ExSIEM', 'System', false) ON CONFLICT (id) DO NOTHING`);
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantId, `agc-${S}`, `${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'A','Gc',$3,'admin')`,
      [userId, `agc-${S}@example.test`, tenantId]);
    await pool.query(`INSERT INTO api_keys (tenant_id, user_id, name, key_hash, key_prefix, scopes, is_active)
                      VALUES ($1,$2,'agc-gate',$3,$4,ARRAY['write:logs'],true)`, [tenantId, userId, apiKeyHash, apiKey.slice(0, 12)]);
    await oob.seedOutOfBoxRules();
    ok(await rp.ensureRulesLoaded(120_000) === true, "the shipped library is seeded and loaded for a tenant of its own");
    const cached = new Map(rp._compiledRulesSnapshot().filter((r: any) => r.tenantId === tenantId).map((r: any) => [r.name, r]));
    let want = 0;

    for (const c of cases) {
      console.log(`\n=== ${c.rule} — ${c.threshold} per ${c.what} ===`);
      ok(cached.has(c.rule), "the rule is in the tenant's compiled cache");
      const first = c.groups(0);

      let acc = 0;
      for (let i = 1; i <= c.threshold - 1; i++) acc += await ingest(c.event(first, i));
      want += c.threshold - 1;
      ok(acc === c.threshold - 1, `${c.threshold - 1} events from one ${c.what} are accepted  [${acc}]`);
      const s1 = await settle(want);
      ok(s1 >= want, `…and stored  [${s1}/${want}]`);
      ok((await alertsFor(c.rule)) === 0, `one short of the threshold raises nothing  [${await alertsFor(c.rule)} alerts]`);

      acc = 0;
      for (let k = 1; k <= c.threshold; k++) acc += await ingest(c.event(c.groups(k), 100 + k));
      want += c.threshold;
      ok(acc === c.threshold, `${c.threshold} more events are accepted, each from a different ${c.what}  [${acc}]`);
      await settle(want);
      ok((await alertsFor(c.rule)) === 0, `the same number spread over ${c.threshold} ${c.whats} raises nothing — the count is per ${c.what}  [${await alertsFor(c.rule)} alerts]`);

      acc = await ingest(c.event(first, c.threshold));
      want += 1;
      ok(acc === 1, `one more event from the first ${c.what} is accepted`);
      const deadline = Date.now() + 30_000;
      while (Date.now() < deadline && (await alertsFor(c.rule)) < 1) await sleep(300);
      await sleep(3_000);
      ok((await alertsFor(c.rule)) === 1, `the ${c.threshold}th event from one ${c.what} raises exactly one alert  [${await alertsFor(c.rule)} alerts]`);
    }
  } finally {
    await cleanup().catch(() => {});
    server.close();
    await pool.end().catch(() => {});
  }
  console.log(`\n${failed === 0 ? "✅" : "❌"} agentic counting rules: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  process.exit(0);
}

void main().catch((err) => { console.error(err); void cleanup().finally(() => process.exit(1)); });
