/**
 * Live-Postgres regression for the multi-event threshold "burst in one flush batch"
 * miss (defect found in the Round 236 adversarial sweep).
 *
 * A threshold-N rule's window COUNT is upper-bounded at the trigger log's own event
 * time (evtEnd) in fireIfThresholdMet. The batch path picks ONE trigger per (rule,
 * group) per flush; if it anchors on the EARLIEST event of a burst, every later event
 * in the same batch is > evtEnd and excluded from the count → count=1 < N → the rule
 * never fires (SSH brute force / password spray / port scan completing inside a single
 * batch is silently missed). The fix anchors on the LATEST event so the window covers
 * the whole burst. This test proves both halves against the REAL fireIfThresholdMet.
 *
 * Requires DATABASE_URL. Run: DATABASE_URL=... npx tsx tests/detection-burst-window.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { db } from "../server/db";
import { fireIfThresholdMet, compileRule, type CompiledRule } from "../server/realtimePipeline";
import { sql } from "drizzle-orm";
import { randomUUID } from "crypto";

import { requireLiveDb } from "./_require-live-db";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(c: any, m: string) { if (c) { passed++; console.log("  ✅ " + m); } else { failed++; fails.push(m); console.log("  ❌ " + m); } }

const T = "burst-window-tenant";

async function alertCount(ruleId: string): Promise<number> {
  const r: any = await db.execute(sql`SELECT count(*) n FROM alerts WHERE tenant_id = ${T} AND correlation_rule_id = ${ruleId}`);
  return Number((r.rows ?? r)[0].n);
}

async function main() {
  if (!requireLiveDb("the burst-window detection exercise")) return;
  await db.execute(sql`INSERT INTO users (id,email,first_name,last_name,is_active) VALUES ('system','system@exsiem.local','E','S',false) ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`INSERT INTO tenants (id,name,contact_email) VALUES (${T},${T},${T+'@local'}) ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM alerts WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM offenses WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM correlation_rules WHERE tenant_id = ${T}`);

  const MARK = "failed login burst probe";
  const ruleId = randomUUID();
  await db.execute(sql`
    INSERT INTO correlation_rules (id, tenant_id, name, rule_type, conditions, is_enabled)
    VALUES (${ruleId}, ${T}, ${"Burst Brute Force"}, ${"threshold"}, ${sql`'{}'::jsonb`}, true)`);
  const rule: CompiledRule = {
    id: ruleId, name: "Burst Brute Force", tenantId: T, severity: "high",
    conditions: [{ field: "message", operator: "contains", value: "failed login" }],
    timeWindowMs: 5 * 60 * 1000, threshold: 3, groupByField: null, enabled: true,
  };
  rule.match = compileRule(rule);

  // A 3-event burst that all landed in one flush batch: distinct timestamps in the
  // recent past (already persisted), spanning ~8s, all inside the 5-minute window.
  const now = Date.now();
  const logs = [0, 4000, 8000].map((off, i) => ({
    id: randomUUID(),
    ts: new Date(now - 60_000 + off),
    entry: null as any,
  }));
  for (const l of logs) {
    await db.execute(sql`
      INSERT INTO security_logs (id, tenant_id, source, level, category, message, source_ip, timestamp)
      VALUES (${l.id}, ${T}, ${"host-b"}, ${"warn"}, ${"auth"}, ${MARK + " for root ssh2"}, ${"203.0.113.5"}, ${l.ts})`);
    l.entry = { id: l.id, tenantId: T, source: "host-b", message: MARK + " for root ssh2", sourceIp: "203.0.113.5", level: "warn", category: "auth", timestamp: l.ts };
  }
  const earliest = logs[0].entry;   // ts = now-60s
  const latest = logs[2].entry;     // ts = now-52s

  // ── Bug repro: firing on the EARLIEST event caps the count window at its time, so
  //    the two later burst events are excluded → count=1 < 3 → NO alert. This is the
  //    behaviour the old first-match dedup produced.
  console.log("\n── anchoring on the earliest burst event misses the threshold ──");
  await fireIfThresholdMet(rule, earliest);
  ok(await alertCount(ruleId) === 0, "earliest-anchored fire does NOT alert (later burst events excluded from count)");

  // reset so the rule can fire again (no alert was created, but be explicit)
  await db.execute(sql`UPDATE correlation_rules SET last_triggered = NULL WHERE id = ${ruleId}`);
  await db.execute(sql`DELETE FROM alerts WHERE tenant_id = ${T}`);

  // ── Fix: firing on the LATEST event (what the corrected dedup selects) makes the
  //    window cover the whole burst → count=3 ≥ 3 → the brute force fires.
  console.log("\n── anchoring on the latest burst event fires the threshold ──");
  await fireIfThresholdMet(rule, latest);
  ok(await alertCount(ruleId) === 1, "latest-anchored fire raises the brute-force alert (whole burst counted)");

  // cleanup
  await db.execute(sql`DELETE FROM log_offense_mapping WHERE offense_id IN (SELECT id FROM offenses WHERE tenant_id = ${T})`);
  await db.execute(sql`DELETE FROM alerts WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM offenses WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM correlation_rules WHERE tenant_id = ${T}`);

  console.log(`\n${failed === 0 ? "✅" : "❌"} detection-burst-window: ${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log("\n  - " + fails.join("\n  - ")); process.exit(1); }
}

main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });
