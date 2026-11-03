/** ExSIEM — release regression test. */
/**
 * DET-38 — a grouped threshold rule counts rows whose group value lives only
 * in the normalized document.
 *
 * resolveGroupKey falls back from an EMPTY column to normalized_payload
 * (agent, OTLP and webhook rows often carry `source.ip` / `user.name` there
 * with the column NULL), but fireIfThresholdMet narrowed its candidate fetch
 * with `lower(<column>) = <group>` — which no NULL column satisfies. A burst
 * from one address that arrived document-only could therefore never reach its
 * threshold: the SQL dropped every row, the trigger's own included.
 *
 * The narrowing is now a superset (matching column OR empty column) and the
 * in-memory resolveGroupKey filter stays authoritative. Live Postgres:
 *   - 4 document-only rows from one address fire a threshold-4 rule grouped by `source.ip`;
 *   - a MIXED group (2 column rows + 2 document-only rows) fires;
 *   - near-miss: 3 document-only rows plus 1 from ANOTHER address do not.
 *
 * Run: DATABASE_URL=… npx tsx tests/a-grouped-threshold-counts-document-only-rows.test.ts
 */
import "../server/bootTimezone";
import { randomBytes, randomUUID } from "node:crypto";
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
if (!requireLiveDb("the DET-38 grouped-threshold exercise")) process.exit(0);

const { db } = await import("../server/db");
const { sql } = await import("drizzle-orm");
const rp = await import("../server/realtimePipeline");
const { compileRuleBody } = await import("../server/ruleEvaluator");

const T = `det38-${randomUUID().slice(0, 8)}`;
const cleanup = async () => {
  await db.execute(sql`DELETE FROM alerts WHERE tenant_id = ${T}`).catch(() => {});
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${T}`).catch(() => {});
  await db.execute(sql`DELETE FROM correlation_rules WHERE tenant_id = ${T}`).catch(() => {});
  await db.execute(sql`DELETE FROM tenants WHERE id = ${T}`).catch(() => {});
};

async function scenario(label: string, rows: Array<{ col: string | null; doc: string | null }>, expectFire: boolean) {
  const ruleId = randomUUID();
  const name = `det38 ${label}`;
  await db.execute(sql`INSERT INTO correlation_rules (id, tenant_id, name, rule_type, conditions, rule_logic, time_window_minutes, output_severity, is_enabled)
    VALUES (${ruleId}, ${T}, ${name}, 'threshold', ${JSON.stringify([{ field: "message", operator: "contains", value: "det38-deny" }])}::jsonb,
            ${JSON.stringify({ threshold: 4, groupBy: "source.ip" })}::jsonb, 5, 'medium', true)`);
  const rule: any = compileRuleBody({ id: ruleId, name, tenantId: T, conditions: [{ field: "message", operator: "contains", value: "det38-deny" }], ruleLogic: { threshold: 4, groupBy: "source.ip" }, timeWindowMinutes: 5, outputSeverity: "medium" });
  const now = Date.now();
  let last: any = null;
  for (let i = 0; i < rows.length; i++) {
    const id = randomUUID();
    const ts = new Date(now - (rows.length - i) * 1000);
    const np = rows[i].doc ? { source: { ip: rows[i].doc } } : {};
    await db.execute(sql`INSERT INTO security_logs (id, tenant_id, source, level, category, message, source_ip, normalized_payload, timestamp)
      VALUES (${id}, ${T}, 'agent', 'warn', 'network', ${`det38-deny ${label} ${i}`}, ${rows[i].col}, ${JSON.stringify(np)}::jsonb, ${ts})`);
    last = { id, tenantId: T, source: "agent", level: "warn", category: "network", message: `det38-deny ${label} ${i}`, sourceIp: rows[i].col ?? undefined, normalizedPayload: np, timestamp: ts };
  }
  ok(rp.resolveGroupKey(last, "source.ip") !== "", `${label}: the trigger resolves a group value (${rp.resolveGroupKey(last, "source.ip")})`);
  await rp.fireIfThresholdMet(rule, last);
  const n = Number(((await db.execute(sql`SELECT count(*) n FROM alerts WHERE tenant_id = ${T} AND correlation_rule_id = ${ruleId}`)) as any).rows[0].n);
  ok(expectFire ? n === 1 : n === 0, `${label}: ${expectFire ? "fires" : "does not fire"} (alerts=${n})`);
}

try {
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${T}, ${T}, ${T + "@x.test"})`);
  console.log("\n=== DET-38 grouped threshold with document-only group values ===");
  await scenario("document-only", [{ col: null, doc: "198.51.100.38" }, { col: null, doc: "198.51.100.38" }, { col: null, doc: "198.51.100.38" }, { col: null, doc: "198.51.100.38" }], true);
  await scenario("mixed", [{ col: "198.51.100.39", doc: null }, { col: null, doc: "198.51.100.39" }, { col: "198.51.100.39", doc: null }, { col: null, doc: "198.51.100.39" }], true);
  await scenario("near-miss", [{ col: null, doc: "198.51.100.40" }, { col: null, doc: "198.51.100.41" }, { col: null, doc: "198.51.100.40" }, { col: null, doc: "198.51.100.40" }], false);
} finally {
  await cleanup();
}
console.log(`\n${failed === 0 ? "✅" : "❌"} a-grouped-threshold-counts-document-only-rows: ${passed} passed, ${failed} failed`);
if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
process.exit(0);
