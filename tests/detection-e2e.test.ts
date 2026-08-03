/**
 * Detection end-to-end regression — drives the REAL correlation-rule threshold
 * evaluator (fireIfThresholdMet) against a live Postgres and asserts the alerts
 * that actually land in the DB. These are the tests that would have caught the
 * missed-detection defects fixed in 2.50.0:
 *
 *   1. Grouped-rule fingerprint collapse — a password spray grouped by `user`
 *      where every attempt shares one sourceIp (or a null sourceIp) must produce
 *      ONE alert PER user, not a single collapsed alert.
 *   2. Grouped-by-user count query — the count filter must reference the real
 *      `"user"` column (reserved word), not a nonexistent `user_field`, or the
 *      query throws and the rule never fires.
 *   3. Single-event (threshold<=1) numeric rule — a `port > 1000` / exfil rule
 *      must fire on the matching event; the old count gate ILIKE'd the message
 *      column and returned 0.
 *   4. Threshold>1 negation rule — `not_contains` must count NULL/absent-field
 *      rows (NULL-inclusive), so an allowlist-violation hunt isn't under-counted.
 *
 * Requires DATABASE_URL pointing at a schema'd DB (drizzle-kit push).
 * Run:  npx tsx tests/detection-e2e.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import pg from "pg";
import { randomUUID } from "crypto";
import { fireIfThresholdMet, alertFingerprint, type CompiledRule } from "../server/realtimePipeline";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const TENANT = "detection-e2e-tenant";

function makeLog(over: Record<string, any>): any {
  return {
    id: randomUUID(),
    tenantId: TENANT,
    timestamp: new Date(),
    source: "detect-e2e",
    level: "info",
    category: "auth",
    message: "event",
    sourceIp: null,
    ...over,
  };
}

async function main() {
  if (!process.env.DATABASE_URL) {
    console.log("⚠️  DATABASE_URL not set — skipping detection-e2e (needs a live schema'd DB).");
    return;
  }
  const c = new pg.Client({ connectionString: process.env.DATABASE_URL });
  await c.connect();

  // Clean slate + isolated tenant so no other test's suppression rules interfere.
  await c.query(`DELETE FROM alerts WHERE tenant_id = $1`, [TENANT]);
  await c.query(`DELETE FROM security_logs WHERE tenant_id = $1`, [TENANT]);
  await c.query(`DELETE FROM correlation_rules WHERE tenant_id = $1`, [TENANT]);
  await c.query(
    `INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3) ON CONFLICT (id) DO NOTHING`,
    [TENANT, "Detection E2E", "detect-e2e@local"]
  );
  // F-006: seed the canonical "system" attribution actor exactly as startup does
  // (server/index.ts). High-severity fires create an offense with createdBy:"system"
  // (FK → users.id); without this the offense INSERT FK-fails and is swallowed inside
  // createOffenseFromAlert, letting the test go green while the offense path is broken.
  await c.query(
    `INSERT INTO users (id, email, first_name, last_name, is_active)
     VALUES ('system','system@exsiem.local','ExSIEM','System',false) ON CONFLICT (id) DO NOTHING`
  );
  await c.query(`DELETE FROM offenses WHERE tenant_id = $1`, [TENANT]);

  // Helper: insert a correlation_rules row (last_triggered NULL so it can fire).
  // The rule's threshold/conditions are carried by the in-memory CompiledRule the
  // test passes to fireIfThresholdMet (that's what the evaluator reads); this row
  // only needs to EXIST so the atomic `UPDATE correlation_rules … WHERE id=` in the
  // fire path matches. We insert just the always-present columns so the test is
  // portable across schema revisions.
  async function seedRule(id: string, ruleLogic: any, _threshold: number) {
    await c.query(
      `INSERT INTO correlation_rules (id, tenant_id, name, rule_type, is_enabled, conditions, rule_logic, time_window_minutes, output_severity, output_category, alert_title, last_triggered)
       VALUES ($1,$2,$3,'threshold',true,$4,$5,60,'high','other',$3,NULL)`,
      [id, TENANT, "rule-" + id.slice(0, 6), JSON.stringify([]), JSON.stringify(ruleLogic)]
    );
  }
  async function insLog(over: Record<string, any>) {
    const l = makeLog(over);
    await c.query(
      `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, source_ip, "user", action, port)
       VALUES ($1,$2,$3,'detect-e2e','info',$4,$5,$6,$7,$8,$9)`,
      [l.id, TENANT, l.timestamp, l.category, l.message, l.sourceIp, over.user ?? null, over.action ?? null, over.port ?? null]
    );
    return l;
  }
  const alertCount = async (ruleId: string) =>
    Number((await c.query(`SELECT COUNT(*)::int n FROM alerts WHERE correlation_rule_id=$1`, [ruleId])).rows[0].n);

  // ── Test 1 & 2: password spray grouped by user, shared/null sourceIp ──────────
  console.log("\n── grouped-by-user password spray fires one alert PER user ──");
  const sprayRuleId = randomUUID();
  await seedRule(sprayRuleId, { groupBy: "user" }, 1);
  const sprayRule: CompiledRule = {
    id: sprayRuleId, name: "spray", tenantId: TENANT, severity: "high",
    conditions: [{ field: "message", operator: "contains", value: "failed login" }],
    timeWindowMs: 60 * 60 * 1000, threshold: 1, groupByField: "user", enabled: true,
  };
  const users = ["alice", "bob", "carol"];
  for (const u of users) {
    const log = await insLog({ user: u, message: "failed login attempt", sourceIp: null });
    await fireIfThresholdMet(sprayRule, log);
  }
  const sprayAlerts = await alertCount(sprayRuleId);
  ok(sprayAlerts === users.length, `password spray → one alert per user (got ${sprayAlerts}, expected ${users.length})`);

  // Fingerprint is distinct per group even with a null sourceIp (Finding 1 unit check)
  const fpA = alertFingerprint(sprayRule, makeLog({ user: "alice", sourceIp: null }), "alice");
  const fpB = alertFingerprint(sprayRule, makeLog({ user: "bob", sourceIp: null }), "bob");
  ok(fpA !== fpB, "grouped fingerprint differs per user with null sourceIp");

  // ── Test 3: single-event numeric exfil rule fires ────────────────────────────
  console.log("\n── single-event numeric rule (port > 1000) fires ──");
  const numRuleId = randomUUID();
  await seedRule(numRuleId, {}, 1);
  const numRule: CompiledRule = {
    id: numRuleId, name: "exfil", tenantId: TENANT, severity: "high",
    conditions: [{ field: "port", operator: "gt", value: "1000" }],
    timeWindowMs: 60 * 60 * 1000, threshold: 1, groupByField: null, enabled: true,
  };
  const numLog = await insLog({ port: 9999, message: "outbound transfer" });
  await fireIfThresholdMet(numRule, numLog);
  const numAlerts = await alertCount(numRuleId);
  ok(numAlerts === 1, `single-event numeric rule fired (got ${numAlerts}, expected 1)`);

  // ── F-006: the high-severity fire above must ALSO create a real offense, linked
  // to the alert and mapped to the triggering log. Before the system-actor seed,
  // this offense INSERT FK-failed and was swallowed — the test still "passed".
  const offRow = await c.query(
    `SELECT o.id FROM offenses o
       JOIN alerts a ON a.offense_id = o.id
      WHERE a.correlation_rule_id = $1 AND o.tenant_id = $2 LIMIT 1`,
    [numRuleId, TENANT]
  );
  ok(offRow.rows.length === 1, `high-severity single-event rule creates a linked offense (got ${offRow.rows.length})`);
  if (offRow.rows.length === 1) {
    const mapRow = await c.query(
      `SELECT COUNT(*)::int n FROM log_offense_mapping WHERE offense_id = $1 AND log_id = $2`,
      [offRow.rows[0].id, numLog.id]
    );
    ok(Number(mapRow.rows[0].n) >= 1, "offense has a log_offense_mapping evidence row for the triggering log");
  }
  // No offense FK errors were swallowed: with the actor seeded, the offense exists.

  // ── Test 4: threshold>1 not_contains counts NULL-field rows ──────────────────
  console.log("\n── threshold>1 not_contains is NULL-inclusive ──");
  const negRuleId = randomUUID();
  await seedRule(negRuleId, {}, 2);
  const negRule: CompiledRule = {
    id: negRuleId, name: "allowlist", tenantId: TENANT, severity: "high",
    conditions: [{ field: "action", operator: "not_contains", value: "block" }],
    timeWindowMs: 60 * 60 * 1000, threshold: 2, groupByField: null, enabled: true,
  };
  // Two events whose action is NULL — an old ILIKE-based count would count 0.
  const negLog1 = await insLog({ action: null, message: "access with no action field" });
  await insLog({ action: null, message: "second no-action event" });
  await fireIfThresholdMet(negRule, negLog1);
  const negAlerts = await alertCount(negRuleId);
  ok(negAlerts === 1, `not_contains threshold=2 fired on 2 NULL-action rows (got ${negAlerts}, expected 1)`);

  // ── Test 5: uniqueField counts DISTINCT entities, not raw event volume ───────
  // The shipped DHCP-starvation rule is `threshold: 60, groupBy: "source",
  // uniqueField: "src_mac"` — the attack is hundreds of SPOOFED MACs draining the
  // pool, so counting raw DHCPDISCOVER events would fire on one chatty client
  // retrying, and counting nothing at all (which is what happened while the MAC
  // was unreachable — every candidate resolved to "" so the distinct count was
  // permanently 0) meant it could never fire however large the flood. Both
  // failure directions are pinned here.
  console.log("\n── uniqueField counts DISTINCT entities, not event volume ──");
  const mac = (i: number) => `00:0c:29:${(i >> 8 & 0xff).toString(16).padStart(2, "0")}:${(i & 0xff).toString(16).padStart(2, "0")}:01`;
  const dhcpRuleId = randomUUID();
  await seedRule(dhcpRuleId, { groupBy: "source", uniqueField: "src_mac" }, 60);
  const dhcpRule: CompiledRule = {
    id: dhcpRuleId, name: "dhcp-starvation", tenantId: TENANT, severity: "high",
    conditions: [{ field: "message", operator: "contains", value: "DHCPDISCOVER" }],
    timeWindowMs: 5 * 60 * 1000, threshold: 60,
    groupByField: "source", uniqueField: "src_mac", enabled: true,
  };
  const dhcpLog = async (m: string) => {
    const l = makeLog({ message: `DHCPDISCOVER from ${m} via eth0` });
    await c.query(
      `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, normalized_payload)
       VALUES ($1,$2,$3,'detect-e2e','info','dhcp',$4,$5)`,
      [l.id, TENANT, l.timestamp, l.message, JSON.stringify({ source: { mac: m } })]
    );
    return { ...l, normalizedPayload: { source: { mac: m } } };
  };

  // (a) 200 DISCOVERs, all from ONE client (a laptop stuck in a retry loop).
  // Raw volume is 200 — more than triple the threshold — but there is one
  // distinct MAC, so this must NOT fire.
  let last: any = null;
  for (let i = 0; i < 200; i++) last = await dhcpLog("aa:bb:cc:dd:ee:ff");
  await fireIfThresholdMet(dhcpRule, last);
  ok(await alertCount(dhcpRuleId) === 0,
    "200 DISCOVERs from ONE MAC do not fire a distinct-MAC threshold of 60");

  // (b) 59 distinct MACs — one short. Still no fire. Clear the window first so
  // this counts 59 and not 59 + the chatty client's own (distinct) MAC from (a).
  await c.query(`DELETE FROM security_logs WHERE tenant_id = $1`, [TENANT]);
  for (let i = 0; i < 59; i++) last = await dhcpLog(mac(i));
  await fireIfThresholdMet(dhcpRule, last);
  ok(await alertCount(dhcpRuleId) === 0,
    "59 distinct MACs stay below the threshold of 60");

  // (c) The 60th distinct MAC crosses it.
  last = await dhcpLog(mac(59));
  await fireIfThresholdMet(dhcpRule, last);
  const dhcpAlerts = await alertCount(dhcpRuleId);
  ok(dhcpAlerts === 1,
    `the 60th distinct MAC fires exactly one alert (got ${dhcpAlerts}, expected 1)`);

  // (d) An unresolvable uniqueField still fails CLOSED — a rule keyed on a field
  // the resolver cannot reach must never fire on volume alone.
  const deadRuleId = randomUUID();
  await seedRule(deadRuleId, { groupBy: "source", uniqueField: "no_such_attribute" }, 2);
  const deadRule: CompiledRule = {
    ...dhcpRule, id: deadRuleId, name: "unresolvable", threshold: 2,
    uniqueField: "no_such_attribute",
  };
  await fireIfThresholdMet(deadRule, last);
  ok(await alertCount(deadRuleId) === 0,
    "an unresolvable uniqueField fails closed — no fire from raw volume");

  // Cleanup
  await c.query(`DELETE FROM log_offense_mapping WHERE offense_id IN (SELECT id FROM offenses WHERE tenant_id = $1)`, [TENANT]);
  await c.query(`DELETE FROM alerts WHERE tenant_id = $1`, [TENANT]);
  await c.query(`DELETE FROM offenses WHERE tenant_id = $1`, [TENANT]);
  await c.query(`DELETE FROM security_logs WHERE tenant_id = $1`, [TENANT]);
  await c.query(`DELETE FROM correlation_rules WHERE tenant_id = $1`, [TENANT]);
  await c.end();

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Detection e2e: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("\n✅ All detection-e2e tests passed!");
}

// Importing the pipeline pulls in server modules that start background timers /
// DB pools, so the process won't exit on its own — force it after main resolves.
main().then(() => process.exit(0)).catch(e => { console.error("crash:", e); process.exit(2); });
