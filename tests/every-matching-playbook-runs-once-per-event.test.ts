/** ExSIEM — release regression test. */
/**
 * One event, several rules, several playbooks: each distinct playbook the
 * event's alerts match runs exactly once.
 *
 * The pipeline deduped the whole SOAR fan-out per EVENT, and marked the event
 * dispatched before anyone knew which playbooks matched. With a generic
 * critical rule and a "Shadow Copies" rule both matching one log line, the
 * first alert to dispatch decided: if the generic one won, the "Shadow Copies"
 * alert was suppressed as a repeat, and a playbook keyed on that rule
 * (`ruleNames`, e.g. the out-of-box "Malware Outbreak Response") never ran.
 *
 * Product decision: dedup per (event, playbook). This drives
 *
 *   1. the REAL pipeline (correlateDrainedRows → createAlertFromRule →
 *      checkPlaybookTriggers) with two rules on one event and three
 *      approval-gated playbooks — one keyed on each rule, one on severity —
 *      and counts the execution rows: one per playbook, so the rule-keyed
 *      playbook runs whichever rule's alert dispatched first, and the playbook
 *      both alerts match still runs once, not twice;
 *   2. checkPlaybookTriggers directly, the two alerts in BOTH orders.
 *
 * Shown to fail: restoring the event-wide gate (only the first alert reaches
 * checkPlaybookTriggers) leaves one rule-keyed playbook with 0 runs in part 1
 * and in one order of part 2; dropping the per-playbook claim runs the shared
 * playbook twice.
 *
 * Needs DATABASE_URL.
 */
import "../server/bootTimezone";
import { randomUUID } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";

process.env.INGEST_QUEUE_MODE = "off";

let passed = 0, failed = 0;
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); }
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

if (!requireLiveDb("per-(event, playbook) SOAR dedup")) {
  console.log("every-matching-playbook-runs-once-per-event: NOT VERIFIED (no database)");
  process.exit(1);
}

const { db, pool } = await import("../server/db");
const { sql } = await import("drizzle-orm");
const pipeline = await import("../server/realtimePipeline");
const soar = await import("../server/soarEngine");
const { _resetPlaybookEventDedup } = await import("../server/lib/playbookEventDedup");

const TENANT = "pb-event-dedup-test";
const RUN = randomUUID().slice(0, 8);
const GENERIC = `Generic critical activity ${RUN}`;
const SHADOW = `Shadow Copies deleted ${RUN}`;

async function cleanup(): Promise<void> {
  for (const t of ["soar_playbook_executions", "soar_playbooks", "alerts", "correlation_rules"]) await pool.query(`DELETE FROM ${t} WHERE tenant_id = $1`, [TENANT]).catch(() => undefined);
}
await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, 'pb event dedup', 't@test') ON CONFLICT (id) DO NOTHING`);
await cleanup();

for (const name of [GENERIC, SHADOW]) {
  await pool.query(
    `INSERT INTO correlation_rules (tenant_id, name, description, is_enabled, rule_type, conditions, rule_logic, time_window_minutes, output_severity)
     VALUES ($1, $2, 'one event, two rules', true, 'single', $3::jsonb, '{"threshold":1}'::jsonb, 5, 'critical')`,
    [TENANT, name, JSON.stringify([{ field: "message", operator: "contains", value: `PBDEDUP-${RUN}` }])],
  );
}
async function playbook(name: string, conditions: object): Promise<string> {
  const id = randomUUID();
  await pool.query(
    // cooldown 0: the playbook-wide cooldown (default 5 min) would otherwise hide a second run for the same event.
    `INSERT INTO soar_playbooks (id, name, category, trigger_type, is_enabled, requires_approval, cooldown_minutes, trigger_conditions, tenant_id)
     VALUES ($1, $2, 'test', 'alert_based', true, true, 0, $3::jsonb, $4)`,
    [id, name, JSON.stringify(conditions), TENANT],
  );
  return id;
}
const pbGeneric = await playbook(`on generic ${RUN}`, { ruleNames: [GENERIC] });
const pbShadow = await playbook(`on shadow copies ${RUN}`, { ruleNames: [SHADOW] });
const pbAny = await playbook(`on any critical ${RUN}`, { minSeverity: "critical" });

async function runs(pb: string): Promise<number> {
  const r = await pool.query(`SELECT count(*)::int AS n FROM soar_playbook_executions WHERE playbook_id = $1`, [pb]);
  return Number(r.rows[0].n);
}
async function settle(): Promise<void> {
  let last = -1;
  for (let i = 0; i < 40; i++) {
    await sleep(150);
    const r = await pool.query(`SELECT count(*)::int AS n FROM soar_playbook_executions WHERE tenant_id = $1`, [TENANT]);
    const n = Number(r.rows[0].n);
    if (n === last && n >= 3) return;
    last = n;
  }
}

console.log("\n── 1. the real pipeline: two rules on one event ──");
{
  await pipeline.ensureRulesLoaded(30_000);
  _resetPlaybookEventDedup(); pipeline._resetResponseDedup();
  const ev = { id: randomUUID(), tenant_id: TENANT, timestamp: new Date(), source: "host-7", level: "critical", category: "process", message: `vssadmin delete shadows /all PBDEDUP-${RUN}`, raw_payload: {} };
  await pipeline.correlateDrainedRows([ev]);
  await settle();
  const a = await pool.query(`SELECT title FROM alerts WHERE tenant_id = $1`, [TENANT]);
  ok(a.rows.length === 2, `both rules wrote their alert (${a.rows.length})`);
  ok(await runs(pbGeneric) === 1, `the playbook keyed on "${GENERIC}" ran once (${await runs(pbGeneric)})`);
  ok(await runs(pbShadow) === 1, `the playbook keyed on "${SHADOW}" ran once (${await runs(pbShadow)}) — whichever alert dispatched first`);
  ok(await runs(pbAny) === 1, `the playbook BOTH alerts match ran once for the event, not twice (${await runs(pbAny)})`);
}

console.log("\n── 2. checkPlaybookTriggers in both orders ──");
for (const order of [[GENERIC, SHADOW], [SHADOW, GENERIC]]) {
  await pool.query(`DELETE FROM soar_playbook_executions WHERE tenant_id = $1`, [TENANT]);
  _resetPlaybookEventDedup(); pipeline._resetResponseDedup();
  const eventKey = randomUUID();
  for (const title of order) {
    // Alerts are what the pipeline hands over: one row per rule, the event's log id first in sourceLogIds.
    const entity = { id: randomUUID(), title, severity: "critical", category: "malware", sourceLogIds: [eventKey] };
    await soar.checkPlaybookTriggers("alert", entity, TENANT, { eventKey });
  }
  const label = order.map((t) => (t === GENERIC ? "generic" : "shadow")).join(" → ");
  ok(await runs(pbGeneric) === 1 && await runs(pbShadow) === 1, `${label}: each rule-keyed playbook ran once (${await runs(pbGeneric)}, ${await runs(pbShadow)})`);
  ok(await runs(pbAny) === 1, `${label}: the shared playbook ran once (${await runs(pbAny)})`);
}

await cleanup();
console.log(`\n${failed ? "❌" : "✅"} every-matching-playbook-runs-once-per-event: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
