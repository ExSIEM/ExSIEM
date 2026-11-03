/** ExSIEM — release regression test. */
/**
 * A correlation rule must be live within seconds of landing in the table —
 * created in the UI, imported from Sigma, seeded at first run or propagated
 * from a parent tenant — on every worker. The cache used to reload only every
 * RULES_REFRESH_INTERVAL (120 s). On 2026-11-03 the ingest-conformance lane
 * booted a fresh install, the pipeline latched "ready" on the 73 cloud/AI-pack
 * rules, the 1,249-rule main library landed two seconds later, and the four
 * brute-force rules it carried stayed invisible for the full two minutes: eight
 * failed logins from one IP, matched by nothing, no alert.
 *
 * Now each worker compares a fingerprint of the rule table (count + newest
 * change) every RULES_CHANGE_POLL_MS and reloads only when it moved; the
 * seeders call the same check the moment their rows land.
 *
 * Pins (live database):
 *   1. a rule inserted straight into the table is compiled after one
 *      refreshRulesIfChanged() — and evaluates: a matching event raises its alert;
 *   2. an unchanged table does not reload (the poll stays cheap);
 *   3. an edit (updated_at) goes live — the compiled rule evaluates the new
 *      condition, not the old — and a disable takes the rule out;
 *   4. the poll is armed by startRealtimePipeline(), both seeders kick it, and
 *      the PATCH route stamps updated_at so an edit is a visible change.
 *
 * Shown to fail: make refreshRulesIfChanged() return false without comparing —
 * pins 1 and 3 go red; drop the timer or a seeder's kick — pin 4 goes red.
 *
 * Needs DATABASE_URL (the repo runner provides a private clone).
 */
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { eq, sql } from "drizzle-orm";
import { requireLiveDb } from "./_require-live-db";

process.env.INGEST_QUEUE_MODE = "off";

let passed = 0;
let failed = 0;
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); }
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const here = dirname(fileURLToPath(import.meta.url));
const src = (rel: string) => readFileSync(join(here, "..", rel), "utf8");

if (!requireLiveDb("rules going live within seconds")) {
  console.log("rules-go-live-within-seconds: NOT VERIFIED (no database)");
  process.exit(1);
}

const { db, pool } = await import("../server/db");
const { tenants, correlationRules, alerts } = await import("../shared/schema");
const pipeline = await import("../server/realtimePipeline");

const TENANT = "rules-go-live-test";
const RUN = randomUUID().slice(0, 8);
await db.insert(tenants).values({ id: TENANT, name: "rules go live test", slug: TENANT, contactEmail: "test@example.com" } as any).onConflictDoNothing();
await db.delete(alerts).where(eq(alerts.tenantId, TENANT));
await db.delete(correlationRules).where(eq(correlationRules.tenantId, TENANT));
await pipeline.ensureRulesLoaded(30_000);
await pipeline.refreshRulesIfChanged(); // settle: the cache now carries the table's fingerprint

const alertsLike = async (needle: string): Promise<number> => {
  const r = await pool.query(`SELECT count(*)::int AS n FROM alerts WHERE tenant_id = $1 AND title LIKE $2`, [TENANT, `%${needle}%`]);
  return Number(r.rows[0].n);
};
const eventWith = (marker: string) => ({
  id: randomUUID(), tenant_id: TENANT, timestamp: new Date(), source: "golive", level: "warn", category: "auth",
  message: `something happened ${marker}`, source_ip: "198.51.100.9", user: "root", raw_payload: {},
});
// The evaluator takes a pipeline entry (camelCase), not a drained database row.
const entryWith = (marker: string) => ({ tenantId: TENANT, timestamp: new Date(), source: "golive", level: "warn", category: "auth", message: `something happened ${marker}`, sourceIp: "198.51.100.9", user: "root" });
const waitForAlert = async (needle: string): Promise<number> => {
  for (let i = 0; i < 20; i++) { const n = await alertsLike(needle); if (n > 0) return n; await sleep(250); }
  return alertsLike(needle);
};

console.log("\n── 1. a rule inserted into the table is live after one refreshRulesIfChanged() ──");
const NAME = `Live rule ${RUN}`;
const [rule] = await db.insert(correlationRules).values({
  tenantId: TENANT, name: NAME, isEnabled: true, ruleType: "pattern",
  conditions: [{ field: "message", operator: "contains", value: `GOLIVE-A-${RUN}` }],
  ruleLogic: { threshold: 1 }, timeWindowMinutes: 5, outputSeverity: "medium",
} as any).returning({ id: correlationRules.id });
{
  ok(!pipeline._compiledRuleIdsForTests().includes(rule.id), "before the check the new rule is not compiled (the cache is stale, as in production)");
  const reloaded = await pipeline.refreshRulesIfChanged();
  ok(reloaded === true, "refreshRulesIfChanged() saw the table change and reloaded");
  ok(pipeline._compiledRuleIdsForTests().includes(rule.id), "…and the new rule is compiled");
  await pipeline.correlateDrainedRows([eventWith(`GOLIVE-A-${RUN}`)]);
  const n = await waitForAlert(NAME);
  ok(n >= 1, `…and it evaluates: a matching event raised its alert (${n})`);
}

console.log("\n── 2. an unchanged table does not reload ──");
{
  const again = await pipeline.refreshRulesIfChanged();
  ok(again === false, "a second check with nothing changed is a no-op (one small aggregate, no reload)");
}

console.log("\n── 3. an edit goes live; a disable takes the rule out ──");
{
  await db.update(correlationRules).set({ conditions: [{ field: "message", operator: "contains", value: `GOLIVE-B-${RUN}` }], updatedAt: new Date() } as any)
    .where(eq(correlationRules.id, rule.id));
  const reloaded = await pipeline.refreshRulesIfChanged();
  ok(reloaded === true, "an edit that stamps updated_at is seen as a change");
  // The rule already fired once and its cooldown would suppress a second alert,
  // so the compiled rule is evaluated directly: the new condition is live.
  const compiled = pipeline._compiledRuleForTests(rule.id)!;
  ok(!!compiled && pipeline._evaluateRuleForTests(entryWith(`GOLIVE-B-${RUN}`) as any, compiled) === true, "…and the edited condition is what evaluates now (the new marker matches)");
  ok(!!compiled && pipeline._evaluateRuleForTests(entryWith(`GOLIVE-A-${RUN}`) as any, compiled) === false, "…while the old marker no longer does");
  await db.update(correlationRules).set({ isEnabled: false } as any).where(eq(correlationRules.id, rule.id));
  const gone = await pipeline.refreshRulesIfChanged();
  ok(gone === true, "a disable is seen as a change");
  ok(!pipeline._compiledRuleIdsForTests().includes(rule.id), "…and the disabled rule is no longer compiled");
}

console.log("\n── 4. the poll is armed, the seeders kick it, the PATCH route stamps updated_at ──");
{
  const rp = src("server/realtimePipeline.ts");
  const start = rp.slice(rp.indexOf("export function startRealtimePipeline(): void {"), rp.indexOf("// ── Alert Notification Dispatch"));
  ok(/setInterval\(\(\) => \{\s*refreshRulesIfChanged\(\)/.test(start) && /RULES_CHANGE_POLL_MS\);/.test(start), "startRealtimePipeline() arms a refreshRulesIfChanged() timer at RULES_CHANGE_POLL_MS");
  ok(/const RULES_CHANGE_POLL_MS = (\d+)_?(\d*);/.test(rp) && Number(rp.match(/const RULES_CHANGE_POLL_MS = (\d+)_?(\d*);/)![1] + (rp.match(/const RULES_CHANGE_POLL_MS = (\d+)_?(\d*);/)![2] ?? "")) <= 15_000,
    "the poll interval is at most 15 s");
  const idx = src("server/index.ts");
  const seedBlock = idx.slice(idx.indexOf("seedOutOfBoxRules().then(({ seeded, skipped })"), idx.indexOf("seedOutOfBoxPlaybooks().then("));
  ok(/refreshRulesIfChanged\(\)/.test(seedBlock), "the boot seeder kicks refreshRulesIfChanged() when it seeded rules");
  const la = src("server/localAuth.ts");
  ok(/seedOutOfBoxRules\(\)\s*\.then\(\(\) => import\("\.\/realtimePipeline"\)\.then\(\(m\) => m\.refreshRulesIfChanged\(\)\)/.test(la), "the first-user seeder kicks it too");
  const ps = src("server/routes/productionSiem.ts");
  ok(/\.set\(\{ \.\.\.updateFields, updatedAt: new Date\(\) \}\)/.test(ps), "the correlation-rule PATCH route stamps updated_at, so an edit is a visible change");
  const readme = src("README.md");
  ok(/live on every node within 10 s of landing in the database/.test(readme), "README says rules go live within 10 s");
}

await db.delete(alerts).where(eq(alerts.tenantId, TENANT));
await db.delete(correlationRules).where(eq(correlationRules.tenantId, TENANT));
await db.execute(sql`DELETE FROM tenants WHERE id = ${TENANT}`);
console.log(`\n${failed ? "❌" : "✅"} rules-go-live-within-seconds: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
