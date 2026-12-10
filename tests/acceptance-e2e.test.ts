/**
 * Independent acceptance run — items 1-3 (live Postgres, in-process REAL code).
 *
 * Drives the exact functions the HTTP/ingest routes call after auth, against a
 * FRESH schema-only database, so the evidence is behavioural, not mocked:
 *
 *   1. Readiness 503 → 200 only after rules load.
 *      Calls the REAL readinessCheck() Express handler (server/routes/health.ts)
 *      with a mock res: on a fresh DB the rule cache is empty → 503 rules_loading;
 *      after ensureRulesLoaded() latches areRulesReady() → 200.
 *
 *   2. An attack sent after ready creates a searchable log, alert, offense, and
 *      evidence mapping. Seeds a real critical correlation rule, inserts the
 *      attack into security_logs (the searchable log), confirms the REAL compiled
 *      matcher fires, runs the REAL fireIfThresholdMet → createAlertFromRule →
 *      createOffenseFromAlert, then asserts the alert (with source_log_ids),
 *      offense, and log_offense_mapping evidence row all exist and stitch back to
 *      the triggering log.
 *
 *   3. Identical direct and agent syslog events store equivalent forensic fields
 *      and trigger equivalent detections. Runs one raw syslog attack line through
 *      the direct worker (syslogWorker default export) and the agent relay path
 *      (normalizeRelayedSyslog) and asserts host/app/category/parser parity plus a
 *      shared compiled rule matches both normalized messages.
 *
 * Requires DATABASE_URL pointed at a fresh DB. Invoked by scripts/acceptance.sh.
 * Standalone: DATABASE_URL=... npx tsx tests/acceptance-e2e.test.ts
 */
// The server pins its process to UTC before anything reads a clock
// (server/bootTimezone.ts, first import of server/index.ts). This file runs
// that server code in-process, so it pins the same clock first; without it
// the result depends on the host's zone, which production never runs in.
import "../server/bootTimezone";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { db } from "../server/db";
import {
  areRulesReady,
  ensureRulesLoaded,
  compileRule,
  buildLowerCache,
  fireIfThresholdMet,
  type CompiledRule,
} from "../server/realtimePipeline";
import { readinessCheck } from "../server/routes/health";
import { normalizeRelayedSyslog } from "../server/syslogWorker";
import syslogWorker from "../server/syslogWorker";
import { sql } from "drizzle-orm";
import { randomUUID } from "crypto";

import { requireLiveDb } from "./_require-live-db";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log("  ✅ " + msg); }
  else { failed++; fails.push(msg); console.log("  ❌ " + msg); }
}

const T = "acceptance-tenant";

// Minimal Express-ish res double that captures status + json body.
function mockRes(): { status: (n: number) => any; json: (b: any) => any; _code: number; _body: any } {
  const r: any = { _code: 0, _body: null };
  r.status = (n: number) => { r._code = n; return r; };
  r.json = (b: any) => { r._body = b; return r; };
  return r;
}
async function callReadiness(): Promise<{ code: number; body: any }> {
  const res = mockRes();
  await readinessCheck({} as any, res as any);
  return { code: res._code, body: res._body };
}

function mkCompiled(overrides: Partial<CompiledRule>): CompiledRule {
  const base: CompiledRule = {
    id: randomUUID(),
    name: "acceptance-rule",
    tenantId: T,
    severity: "critical",
    conditions: [{ field: "message", operator: "contains", value: "vssadmin delete shadows" }],
    timeWindowMs: 300_000,
    threshold: 1,
    groupByField: null,
    uniqueField: null,
    enabled: true,
    ...overrides,
  };
  base.match = compileRule(base);
  return base;
}

async function seedBaseline() {
  // system attribution user (offense.createdBy FK) + tenant — mirrors startup.
  await db.execute(sql`
    INSERT INTO users (id, email, first_name, last_name, is_active)
    VALUES ('system', 'system@exsiem.local', 'ExSIEM', 'System', false)
    ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`
    INSERT INTO tenants (id, name, contact_email)
    VALUES (${T}, ${T}, ${T + "@local"}) ON CONFLICT (id) DO NOTHING`);
}

async function cleanup() {
  await db.execute(sql`DELETE FROM log_offense_mapping WHERE offense_id IN (SELECT id FROM offenses WHERE tenant_id = ${T})`);
  await db.execute(sql`DELETE FROM alerts WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM offenses WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM correlation_rules WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${T}`);
}

async function main() {
  if (!requireLiveDb("the acceptance end-to-end exercise")) return;

  // ══ ITEM 1: readiness 503 → 200 only after rules load ══════════════════════
  console.log("\n── Item 1: readiness 503 → 200 only after rules load ──");
  ok(areRulesReady() === false, "fresh process: areRulesReady() false before any rule load");
  const before = await callReadiness();
  ok(before.code === 503, `fresh DB readiness returns 503 (got ${before.code})`);
  ok(before.body?.reason === "rules_loading", `503 reason is rules_loading (got ${before.body?.reason})`);

  await seedBaseline();
  // A real install seeds ~1,800 built-ins; one enabled rule is enough to latch ready.
  // It must be a rule that COMPILES: one with no conditions is refused by the
  // compiler, so on a truly empty database the cache stayed at 0 rules and this
  // item passed only when an earlier step had left compiled rules behind.
  const readyRuleId = randomUUID();
  await db.execute(sql`
    INSERT INTO correlation_rules (id, tenant_id, name, rule_type, conditions, is_enabled)
    VALUES (${readyRuleId}, ${T}, ${"acceptance-ready-probe"}, ${"pattern_match"},
            ${sql`'[{"field":"message","operator":"contains","value":"acceptance-ready-probe"}]'::jsonb`}, true)`);
  const latched = await ensureRulesLoaded(15_000);
  ok(latched === true, "ensureRulesLoaded() returns true once rules present");
  ok(areRulesReady() === true, "areRulesReady() latches true after rules load");
  const after = await callReadiness();
  ok(after.code === 200 && after.body?.status === "ready", `readiness returns 200 ready after load (got ${after.code}/${after.body?.status})`);

  // ══ ITEM 2: attack after ready → searchable log + alert + offense + evidence ═
  console.log("\n── Item 2: attack after ready → log + alert + offense + evidence ──");
  const logId = randomUUID();
  const attackMsg = "vssadmin delete shadows /all /quiet";
  await db.execute(sql`
    INSERT INTO security_logs (id, tenant_id, source, level, category, message, source_ip, timestamp)
    VALUES (${logId}, ${T}, ${"host-acc-1"}, ${"error"}, ${"security"}, ${attackMsg}, ${"10.10.0.9"}, NOW())`);

  // Searchable: the log must be retrievable by content, tenant-scoped.
  const foundLog: any = await db.execute(sql`
    SELECT id FROM security_logs WHERE tenant_id = ${T} AND message ILIKE ${"%vssadmin delete shadows%"} LIMIT 1`);
  ok((foundLog.rows ?? foundLog)[0]?.id === logId, "attack log is searchable by content in security_logs");

  // Real compiled matcher must fire on the attack (the same compile the cache uses).
  const rule = mkCompiled({ id: randomUUID(), name: "Ransomware Shadow Copy Deletion" });
  await db.execute(sql`
    INSERT INTO correlation_rules (id, tenant_id, name, rule_type, conditions, is_enabled)
    VALUES (${rule.id}, ${T}, ${rule.name}, ${"pattern_match"}, ${sql`'{}'::jsonb`}, true)`);
  const logEntry: any = { id: logId, tenantId: T, source: "host-acc-1", message: attackMsg, sourceIp: "10.10.0.9", level: "error", category: "security", timestamp: new Date() };
  ok(rule.match!(logEntry, buildLowerCache(logEntry)) === true, "REAL compiled matcher fires on the attack line");

  // Real firing path: fireIfThresholdMet → createAlertFromRule → createOffenseFromAlert.
  await fireIfThresholdMet(rule, logEntry);

  const alertRow: any = await db.execute(sql`
    SELECT id, source_log_ids, offense_id FROM alerts WHERE tenant_id = ${T} AND correlation_rule_id = ${rule.id} LIMIT 1`);
  const alert = (alertRow.rows ?? alertRow)[0];
  ok(!!alert?.id, "attack created an alert");
  ok(Array.isArray(alert?.source_log_ids) && alert.source_log_ids.includes(logId),
     "alert.source_log_ids stitches back to the triggering log");

  const offRow: any = await db.execute(sql`SELECT id, log_count FROM offenses WHERE tenant_id = ${T} LIMIT 1`);
  const off = (offRow.rows ?? offRow)[0];
  ok(!!off?.id, "attack created an offense");
  ok(alert?.offense_id === off?.id, "alert is linked to the offense");

  const mapRow: any = await db.execute(sql`
    SELECT count(*) n FROM log_offense_mapping WHERE offense_id = ${off?.id} AND log_id = ${logId}`);
  ok(Number((mapRow.rows ?? mapRow)[0]?.n) >= 1, "offense has a log_offense_mapping evidence row for the triggering log");
  ok(Number(off?.log_count) >= 1, `offense log_count >= 1 (got ${off?.log_count})`);

  // ══ ITEM 2b: threshold detections preserve ALL contributing events (F-001) ══
  console.log("\n── Item 2b: threshold fire preserves every contributing event as evidence (F-001) ──");
  const bfIp = "203.0.113.88";
  const bfLogIds: string[] = [];
  for (let i = 0; i < 6; i++) {
    const id = randomUUID();
    bfLogIds.push(id);
    await db.execute(sql`
      INSERT INTO security_logs (id, tenant_id, source, level, category, message, source_ip, "user", timestamp)
      VALUES (${id}, ${T}, ${"host-acc-1"}, ${"warn"}, ${"auth"},
              ${"Failed password for invalid user root from " + bfIp + " port 500" + i + " ssh2"},
              ${bfIp}, ${"root"}, NOW())`);
  }
  const bfRule = mkCompiled({
    id: randomUUID(), name: "SSH Brute Force", severity: "high",
    conditions: [{ field: "message", operator: "contains", value: "failed password" }],
    threshold: 6, groupByField: "sourceIp",
  });
  await db.execute(sql`
    INSERT INTO correlation_rules (id, tenant_id, name, rule_type, conditions, is_enabled)
    VALUES (${bfRule.id}, ${T}, ${bfRule.name}, ${"threshold"}, ${sql`'{}'::jsonb`}, true)`);
  // Fire on the last contributing log (its sourceIp is the group value).
  const bfTrigger: any = { id: bfLogIds[5], tenantId: T, source: "host-acc-1",
    message: "Failed password for invalid user root from " + bfIp + " port 5005 ssh2",
    sourceIp: bfIp, level: "warn", category: "auth", timestamp: new Date() };
  await fireIfThresholdMet(bfRule, bfTrigger);

  const bfAlert: any = await db.execute(sql`
    SELECT id, source_log_ids, offense_id FROM alerts WHERE tenant_id = ${T} AND correlation_rule_id = ${bfRule.id} LIMIT 1`);
  const bfa = (bfAlert.rows ?? bfAlert)[0];
  ok(!!bfa?.id, "threshold rule created a brute-force alert");
  ok(Array.isArray(bfa?.source_log_ids) && bfa.source_log_ids.length === 6,
     `alert preserves all 6 contributing events (got ${bfa?.source_log_ids?.length})`);
  const bfOff: any = await db.execute(sql`SELECT id, log_count FROM offenses WHERE tenant_id = ${T} AND id = ${bfa?.offense_id} LIMIT 1`);
  const bfo = (bfOff.rows ?? bfOff)[0];
  ok(!!bfo?.id, "threshold alert created a linked offense");
  const bfMap: any = await db.execute(sql`SELECT count(*) n FROM log_offense_mapping WHERE offense_id = ${bfo?.id}`);
  ok(Number((bfMap.rows ?? bfMap)[0]?.n) === 6, `offense maps all 6 contributing logs as evidence (got ${(bfMap.rows ?? bfMap)[0]?.n})`);
  ok(Number(bfo?.log_count) === 6, `offense log_count reflects all 6 events (got ${bfo?.log_count})`);

  // ── Item 2c: rows the database stamped inside the trigger's own millisecond ──
  // security_logs.timestamp defaults to NOW(), which has microsecond precision; a
  // JS Date has millisecond precision. A row stamped 600µs into the trigger's
  // millisecond is not "after" the trigger — but `timestamp <= trigger` excluded it,
  // so a burst could miss its own threshold (seen in CI as Item 2b failing at random
  // when the last insert and the trigger shared a millisecond).
  console.log("\n── Item 2c: the window's end includes the trigger's whole millisecond ──");
  const msIp = "203.0.113.89";
  const anchor = new Date(Math.floor(Date.now() / 1000) * 1000 + 123); // exact ms
  const msLogIds: string[] = [];
  for (let i = 0; i < 3; i++) {
    const id = randomUUID();
    msLogIds.push(id);
    await db.execute(sql`
      INSERT INTO security_logs (id, tenant_id, source, level, category, message, source_ip, "user", timestamp)
      VALUES (${id}, ${T}, ${"host-acc-2"}, ${"warn"}, ${"auth"},
              ${"Failed password for invalid user root from " + msIp + " port 600" + i + " ssh2"},
              ${msIp}, ${"root"}, ${anchor.toISOString()}::timestamp + interval '600 microseconds')`);
  }
  const msRule = mkCompiled({
    id: randomUUID(), name: "SSH Brute Force (sub-ms)", severity: "high",
    conditions: [{ field: "message", operator: "contains", value: "failed password" }],
    threshold: 3, groupByField: "sourceIp",
  });
  await db.execute(sql`
    INSERT INTO correlation_rules (id, tenant_id, name, rule_type, conditions, is_enabled)
    VALUES (${msRule.id}, ${T}, ${msRule.name}, ${"threshold"}, ${sql`'{}'::jsonb`}, true)`);
  await fireIfThresholdMet(msRule, { id: msLogIds[2], tenantId: T, source: "host-acc-2",
    message: "Failed password for invalid user root from " + msIp + " port 6002 ssh2",
    sourceIp: msIp, level: "warn", category: "auth", timestamp: anchor } as any);
  const msAlert: any = await db.execute(sql`
    SELECT source_log_ids FROM alerts WHERE tenant_id = ${T} AND correlation_rule_id = ${msRule.id} LIMIT 1`);
  const msa = (msAlert.rows ?? msAlert)[0];
  ok(Array.isArray(msa?.source_log_ids) && msa.source_log_ids.length === 3,
     `rows stamped 600µs into the trigger's millisecond count toward its threshold (got ${msa?.source_log_ids?.length})`);

  // ══ ITEM 3: direct vs agent syslog — forensic-field + detection parity ══════
  console.log("\n── Item 3: direct vs agent syslog parity ──");
  const senderIp = "203.0.113.44";
  const rawSyslog = "<38>Jul 18 10:15:00 fw-edge sshd[2211]: Failed password for invalid user admin from 203.0.113.44 port 51900 ssh2";

  // Direct listener path (syslogWorker default export, one line).
  const [direct] = syslogWorker({ lines: [rawSyslog], sourceIp: senderIp });
  // Agent relay path.
  const agent = normalizeRelayedSyslog(rawSyslog, senderIp);
  ok(!!direct && !!agent, "both direct worker and agent relay normalized the line");

  if (direct && agent) {
    ok(direct.hostname === agent.hostname, `hostname parity (direct=${direct.hostname} agent=${agent.hostname})`);
    ok(direct.appName === agent.appName, `appName parity (direct=${direct.appName} agent=${agent.appName})`);
    ok(direct.effectiveCategory === agent.category, `category parity (direct=${direct.effectiveCategory} agent=${agent.category})`);
    ok(direct.parserUsed === agent.parserUsed, `parserUsed parity (direct=${direct.parserUsed} agent=${agent.parserUsed})`);

    // Equivalent detection: one compiled rule matches BOTH normalized messages.
    const sshRule = mkCompiled({
      id: randomUUID(), name: "SSH Invalid User", severity: "high",
      conditions: [{ field: "message", operator: "contains", value: "failed password for invalid user" }],
    });
    const dLog: any = { tenantId: T, source: direct.hostname, message: direct.parsedMessage, level: direct.effectiveLevel, category: direct.effectiveCategory };
    const aLog: any = { tenantId: T, source: agent.hostname, message: agent.message, level: agent.level, category: agent.category };
    const dMatch = sshRule.match!(dLog, buildLowerCache(dLog));
    const aMatch = sshRule.match!(aLog, buildLowerCache(aLog));
    ok(dMatch === true && aMatch === true, `same rule matches both paths (direct=${dMatch} agent=${aMatch})`);
  }

  await cleanup();
  console.log(`\n${failed === 0 ? "✅" : "❌"} acceptance-e2e (items 1-3): ${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log("\nFAILURES:\n  - " + fails.join("\n  - ")); process.exit(1); }
}

main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });
