/**
 * Live-Postgres regression for the threshold detection-integrity fixes (audit F-001/F-002/F-008).
 *
 * fireIfThresholdMet used to build the window COUNT from a single-condition SQL
 * predicate that DROPPED to an empty clause (count-all) for regex/unmapped-field
 * conditions (F-001) and ran an UNGROUPED tenant-wide count for payload-only groupBy
 * fields (F-002) — firing false offenses on unrelated events. The count is now
 * computed by evaluating the COMPLETE rule against the bounded candidate window in
 * memory, grouping precisely by a column-or-payload resolved value (fail-closed when
 * unresolvable), and the evidence is the exact set of surviving log ids (F-008).
 *
 * This proves BOTH directions (must-not-fire on unrelated events, must-still-fire on
 * a real burst) against the REAL fireIfThresholdMet.
 *
 * Requires DATABASE_URL. Run: DATABASE_URL=... npx tsx tests/detection-threshold-precision.test.ts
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

const T = "threshold-precision-tenant";
async function alertCount(ruleId: string): Promise<number> {
  const r: any = await db.execute(sql`SELECT count(*) n FROM alerts WHERE tenant_id = ${T} AND correlation_rule_id = ${ruleId}`);
  return Number((r.rows ?? r)[0].n);
}
async function evidenceCount(ruleId: string): Promise<number> {
  const r: any = await db.execute(sql`
    SELECT COALESCE(MAX(m.cnt),0) n FROM (
      SELECT lom.offense_id, count(*) cnt FROM log_offense_mapping lom
        JOIN offenses o ON o.id = lom.offense_id
       WHERE o.tenant_id = ${T} GROUP BY lom.offense_id
    ) m`);
  return Number((r.rows ?? r)[0].n);
}
async function mkRule(id: string, name: string, conditions: any[], threshold: number, groupByField: string | null, uniqueField?: string | null): Promise<CompiledRule> {
  await db.execute(sql`INSERT INTO correlation_rules (id, tenant_id, name, rule_type, conditions, is_enabled) VALUES (${id}, ${T}, ${name}, ${"threshold"}, ${sql`'{}'::jsonb`}, true)`);
  const rule: CompiledRule = { id, name, tenantId: T, severity: "high", conditions, timeWindowMs: 5 * 60 * 1000, threshold, groupByField, uniqueField: uniqueField ?? null, enabled: true };
  rule.match = compileRule(rule);
  return rule;
}
let clk = 0;
async function insLog(opts: { message: string; sourceIp?: string; np?: any; tsOffMs?: number }): Promise<{ id: string; entry: any }> {
  const id = randomUUID();
  const ts = new Date(Date.now() - 60_000 + (opts.tsOffMs ?? (clk++ * 1000)));
  await db.execute(sql`
    INSERT INTO security_logs (id, tenant_id, source, level, category, message, source_ip, normalized_payload, timestamp)
    VALUES (${id}, ${T}, ${"h"}, ${"warn"}, ${"auth"}, ${opts.message}, ${opts.sourceIp ?? null},
            ${opts.np ? sql`${JSON.stringify(opts.np)}::jsonb` : sql`NULL`}, ${ts})`);
  return { id, entry: { id, tenantId: T, source: "h", level: "warn", category: "auth", message: opts.message, sourceIp: opts.sourceIp, normalizedPayload: opts.np, timestamp: ts } };
}
async function reset() {
  await db.execute(sql`DELETE FROM log_offense_mapping WHERE offense_id IN (SELECT id FROM offenses WHERE tenant_id = ${T})`);
  await db.execute(sql`DELETE FROM alerts WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM offenses WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM correlation_rules WHERE tenant_id = ${T}`);
}

async function main() {
  if (!requireLiveDb("the threshold-precision detection exercise")) return;
  await db.execute(sql`INSERT INTO users (id,email,first_name,last_name,is_active) VALUES ('system','system@exsiem.local','E','S',false) ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`INSERT INTO tenants (id,name,contact_email) VALUES (${T},${T},${T+'@l'}) ON CONFLICT (id) DO NOTHING`);
  await reset();

  const RX = /RANSOMWARE/i;

  // ── F-001: a regex condition must count ONLY matching events (not all tenant events) ──
  console.log("\n── F-001: regex-condition threshold counts only matching events ──");
  {
    const id = randomUUID();
    const rule = await mkRule(id, "Ransomware burst", [{ field: "message", operator: "regex", value: "RANSOMWARE", regex: RX }], 3, null);
    await insLog({ message: "routine backup completed" });
    await insLog({ message: "user logged in" });
    const trig = await insLog({ message: "RANSOMWARE note dropped: readme.txt" });
    await fireIfThresholdMet(rule, trig.entry);
    ok(await alertCount(id) === 0, "2 benign + 1 regex-match, threshold 3 → NO alert (old bug counted all 3 via count-all)");
    await reset();
  }
  {
    const id = randomUUID();
    const rule = await mkRule(id, "Ransomware burst+", [{ field: "message", operator: "regex", value: "RANSOMWARE", regex: RX }], 3, null);
    await insLog({ message: "benign 1" });                       // in window, must be excluded from evidence
    await insLog({ message: "RANSOMWARE hit 1" });
    await insLog({ message: "RANSOMWARE hit 2" });
    const trig = await insLog({ message: "RANSOMWARE hit 3" });
    await fireIfThresholdMet(rule, trig.entry);
    ok(await alertCount(id) === 1, "3 regex-matches, threshold 3 → alert fires (real burst still detected)");
    ok(await evidenceCount(id) === 3, "evidence = exactly the 3 matching events (benign event excluded; not the old count-all) [F-008]");
    await reset();
  }

  // ── F-002: payload-only groupBy (host) must count PER host, not tenant-wide ──
  console.log("\n── F-002: payload-only groupBy counts per group, not tenant-wide ──");
  {
    const id = randomUUID();
    const rule = await mkRule(id, "Failed logins per host", [{ field: "message", operator: "contains", value: "Failed password" }], 2, "host");
    await insLog({ message: "Failed password for root", np: { host: { name: "host-A" } } });
    const trig = await insLog({ message: "Failed password for root", np: { host: { name: "host-B" } } });
    await fireIfThresholdMet(rule, trig.entry);
    ok(await alertCount(id) === 0, "host-A×1 + host-B×1, threshold 2 groupBy host → NO alert (old bug counted 2 tenant-wide)");
    await reset();
  }
  {
    const id = randomUUID();
    const rule = await mkRule(id, "Failed logins per host+", [{ field: "message", operator: "contains", value: "Failed password" }], 2, "host");
    await insLog({ message: "Failed password for root", np: { host: { name: "host-A" } } });  // other host, must not count
    await insLog({ message: "Failed password for root", np: { host: { name: "host-B" } } });
    const trig = await insLog({ message: "Failed password for admin", np: { host: { name: "host-B" } } });
    await fireIfThresholdMet(rule, trig.entry);
    ok(await alertCount(id) === 1, "host-B×2 (host-A×1 ignored), threshold 2 groupBy host → alert fires (real per-host burst)");
    await reset();
  }

  // ── Positive control: real-column groupBy (sourceIp) still precise ──
  console.log("\n── real-column groupBy (sourceIp) remains precise ──");
  {
    const id = randomUUID();
    const rule = await mkRule(id, "Denied per IP", [{ field: "message", operator: "contains", value: "denied" }], 3, "sourceIp");
    await insLog({ message: "access denied", sourceIp: "10.0.0.9" });
    await insLog({ message: "access denied", sourceIp: "10.0.0.9" });
    await insLog({ message: "access denied", sourceIp: "10.0.0.7" });  // different IP, must not count
    const trig = await insLog({ message: "access denied", sourceIp: "10.0.0.9" });
    await fireIfThresholdMet(rule, trig.entry);
    ok(await alertCount(id) === 1, "10.0.0.9×3 (10.0.0.7 ignored), threshold 3 groupBy sourceIp → alert fires");
    await reset();
  }
  {
    const id = randomUUID();
    const rule = await mkRule(id, "Denied per IP-", [{ field: "message", operator: "contains", value: "denied" }], 3, "sourceIp");
    await insLog({ message: "access denied", sourceIp: "10.0.0.9" });
    await insLog({ message: "access denied", sourceIp: "10.0.0.9" });
    const trig = await insLog({ message: "access denied", sourceIp: "10.0.0.9" });  // only 3 same IP? no — 3 total, threshold 3 → fires; use 2 for negative
    // Re-do as a true negative: 2 same IP, threshold 3.
    await db.execute(sql`DELETE FROM security_logs WHERE id = ${trig.id}`);
    const trig2 = await insLog({ message: "access denied", sourceIp: "10.0.0.9" });
    // now 10.0.0.9 has 2 rows (the two inserts above minus deleted + trig2) → threshold 3 not met
    await db.execute(sql`DELETE FROM security_logs WHERE tenant_id=${T} AND source_ip='10.0.0.9'`);
    const a = await insLog({ message: "access denied", sourceIp: "10.0.0.9" });
    const b = await insLog({ message: "access denied", sourceIp: "10.0.0.9" });
    await fireIfThresholdMet(rule, b.entry);
    ok(await alertCount(id) === 0, "10.0.0.9×2, threshold 3 groupBy sourceIp → NO alert (per-column count precise)");
    await reset();
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} detection-threshold-precision: ${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log("\n  - " + fails.join("\n  - ")); process.exit(1); }
}

main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });
