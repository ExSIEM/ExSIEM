/**
 * Live-Postgres regression for the v13 SOC-audit offense-integrity fixes.
 *
 * F-003 — one source log matched by several overlapping rules must produce ONE
 *          canonical offense (all alerts attached), not one offense per rule.
 * F-002 — an offense created from an alert that carries source_log_ids must get a
 *          log_offense_mapping row + a matching log_count (analyst can pivot to
 *          the triggering event).
 *
 * Drives the REAL createOffenseFromAlert against the REAL tables.
 * Requires DATABASE_URL. Run: DATABASE_URL=... npx tsx tests/offense-stitch-and-evidence.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { db } from "../server/db";
import { createOffenseFromAlert } from "../server/realtimePipeline";
import { sql } from "drizzle-orm";
import { randomUUID } from "crypto";

import { requireLiveDb } from "./_require-live-db";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const T = "offstitch-tenant";

async function mkAlert(ruleId: string | null, logId: string, title: string): Promise<any> {
  const r: any = await db.execute(sql`
    INSERT INTO alerts (tenant_id, title, description, severity, category, status, correlation_rule_id, source_log_ids, threat_score, fingerprint, duplicate_count)
    VALUES (${T}, ${title}, ${title}, ${"critical"}, ${"other"}, ${"new"}, ${ruleId}, ${sql`ARRAY[${logId}]::text[]`}, ${9.0}, ${randomUUID()}, 1)
    RETURNING *`);
  return (r.rows ?? r)[0];
}
async function offenseCount(): Promise<number> {
  const r: any = await db.execute(sql`SELECT count(*) n FROM offenses WHERE tenant_id = ${T}`);
  return Number((r.rows ?? r)[0]?.n ?? -1);
}

async function main() {
  if (!requireLiveDb("the offense stitch-and-evidence exercise")) return;
  // F-004: seed the canonical "system" attribution user the same way startup does
  // (server/index.ts) so this test is isolated from application bootstrap — offenses
  // are created with createdBy:"system" (FK → users.id), which would FK-fail on a
  // schema-only fresh DB where startup hasn't run.
  await db.execute(sql`
    INSERT INTO users (id, email, first_name, last_name, is_active)
    VALUES ('system', 'system@exsiem.local', 'ExSIEM', 'System', false)
    ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${T}, ${T}, ${T + "@local"}) ON CONFLICT (id) DO NOTHING`);
  // clean
  await db.execute(sql`DELETE FROM log_offense_mapping WHERE offense_id IN (SELECT id FROM offenses WHERE tenant_id = ${T})`);
  await db.execute(sql`DELETE FROM alerts WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM offenses WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${T}`);

  // ── F-003: five overlapping rules matching ONE source log → ONE offense ──────
  const logId = randomUUID();
  await db.execute(sql`
    INSERT INTO security_logs (id, tenant_id, source, level, category, message, timestamp)
    VALUES (${logId}, ${T}, ${"host1"}, ${"error"}, ${"security"}, ${"vssadmin delete shadows /all /quiet"}, NOW())`);

  const ruleNames = ["Shadow Copy Deletion", "Ransomware Shadow Copy Deletion", "Volume Shadow Copy Mass Deletion",
                     "Shadow Copy Deletion Detected", "Ransomware Pre-Deployment Reconnaissance"];
  const log = { id: logId, tenantId: T, source: "host1", message: "vssadmin delete shadows", sourceIp: "10.0.0.9" } as any;
  for (let i = 0; i < ruleNames.length; i++) {
    // Seed a real correlation_rules row so the alert's FK holds and this faithfully
    // reproduces "5 DISTINCT rules matching one log" (distinct correlation_rule_id
    // was exactly why the per-rule dedup never collapsed them).
    const ruleId = randomUUID();
    await db.execute(sql`INSERT INTO correlation_rules (id, tenant_id, name, rule_type, conditions)
      VALUES (${ruleId}, ${T}, ${ruleNames[i]}, ${"pattern_match"}, ${sql`'{}'::jsonb`})`);
    const alert = await mkAlert(ruleId, logId, ruleNames[i]);
    await createOffenseFromAlert(alert, T, log);
  }
  const nOff = await offenseCount();
  ok(nOff === 1, `F-003: five overlapping rules on one source log must yield ONE offense (got ${nOff})`);

  // All five alerts must be attached to that one offense (retained as evidence).
  const attached: any = await db.execute(sql`SELECT count(*) n FROM alerts WHERE tenant_id = ${T} AND offense_id IS NOT NULL`);
  ok(Number((attached.rows ?? attached)[0]?.n) === 5, "F-003: all five rule alerts must link to the single offense");

  // ── F-002: the offense has a log_offense_mapping row + non-zero log_count ─────
  const offRow: any = await db.execute(sql`SELECT id, log_count FROM offenses WHERE tenant_id = ${T} LIMIT 1`);
  const offId = (offRow.rows ?? offRow)[0]?.id;
  const mapRows: any = await db.execute(sql`SELECT count(*) n FROM log_offense_mapping WHERE offense_id = ${offId} AND log_id = ${logId}`);
  ok(Number((mapRows.rows ?? mapRows)[0]?.n) >= 1, "F-002: offense must have a log_offense_mapping row for the triggering log");
  const lc = Number((offRow.rows ?? offRow)[0]?.log_count);
  ok(lc >= 1, `F-002: offense log_count must be >= 1 (got ${lc})`);

  // ── Control: a DIFFERENT source log must create a SEPARATE offense (no over-merge) ──
  const logId2 = randomUUID();
  await db.execute(sql`
    INSERT INTO security_logs (id, tenant_id, source, level, category, message, timestamp)
    VALUES (${logId2}, ${T}, ${"host2"}, ${"error"}, ${"security"}, ${"different incident"}, NOW())`);
  const rule2 = randomUUID();
  await db.execute(sql`INSERT INTO correlation_rules (id, tenant_id, name, rule_type, conditions)
    VALUES (${rule2}, ${T}, ${"Different Rule"}, ${"pattern_match"}, ${sql`'{}'::jsonb`})`);
  const alert2 = await mkAlert(rule2, logId2, "Different Rule");
  await createOffenseFromAlert(alert2, T, { id: logId2, tenantId: T, source: "host2", message: "different", sourceIp: "10.0.0.10" } as any);
  const nOff2 = await offenseCount();
  ok(nOff2 === 2, `F-003 control: a different source log must create a separate offense (got ${nOff2} total)`);

  // cleanup
  await db.execute(sql`DELETE FROM log_offense_mapping WHERE offense_id IN (SELECT id FROM offenses WHERE tenant_id = ${T})`);
  await db.execute(sql`DELETE FROM alerts WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM offenses WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM correlation_rules WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${T}`);

  console.log(`\n${failed === 0 ? "✅" : "❌"} offense-stitch-and-evidence: ${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log("  - " + fails.join("\n  - ")); process.exit(1); }
}

main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });
