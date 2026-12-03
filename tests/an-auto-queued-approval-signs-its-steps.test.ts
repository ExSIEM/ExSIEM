/** ExSIEM — release regression test. */
/**
 * An approval signs the step set it was shown — on the auto-trigger path too.
 *
 * The manual and retry paths queue a requiresApproval run with
 * `_approval.stepsHash` and executePlaybook refuses a resume whose playbook
 * changed since. checkPlaybookTriggers (alert/offense auto-trigger) queued its
 * waiting_approval row with `inputData = entity`, no hash and totalSteps 0,
 * and the resume checked the hash only `if (typeof hash === "string")` — so
 * steps edited after an auto-queued run was approved ran as edited.
 *
 * Against the real engine and database:
 *   1. an auto-queued approval carries the hash of the steps as they stood, and totalSteps
 *   2. edit a step, approve (the route's CAS + resume) → refused, row failed
 *   3. approve with the steps unchanged → the run proceeds
 *   4. an approved row with NO signature (one queued before this fix) fails closed
 *
 * Shown to fail: without the hash on the auto path, section 1 fails and
 * section 2 runs the edited step; without the fail-closed branch section 4 runs.
 *
 * Needs DATABASE_URL.
 */
import "../server/bootTimezone";
import { randomUUID } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";

let passed = 0, failed = 0;
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); }
}
if (!requireLiveDb("approval step signing")) { console.log("an-auto-queued-approval-signs-its-steps: NOT VERIFIED (no database)"); process.exit(1); }

const { pool } = await import("../server/db");
const soar = await import("../server/soarEngine");
const { _resetPlaybookEventDedup } = await import("../server/lib/playbookEventDedup");

const TENANT = "auto-approval-signing-test";
const approver = randomUUID();
async function cleanup(): Promise<void> {
  for (const t of ["soar_playbook_executions", "soar_playbook_steps", "soar_playbooks"]) {
    await pool.query(t === "soar_playbook_steps"
      ? `DELETE FROM soar_playbook_steps WHERE playbook_id IN (SELECT id FROM soar_playbooks WHERE tenant_id = $1)`
      : `DELETE FROM ${t} WHERE tenant_id = $1`, [TENANT]).catch(() => undefined);
  }
}
await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1, 'auto approval signing', 't@test') ON CONFLICT (id) DO NOTHING`, [TENANT]);
await cleanup();
await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1, $2, 'Appr', 'Over', $3, 'admin')`, [approver, `approver-${approver.slice(0, 8)}@example.test`, TENANT]);

const pb = randomUUID();
await pool.query(
  `INSERT INTO soar_playbooks (id, name, category, trigger_type, is_enabled, requires_approval, cooldown_minutes, trigger_conditions, tenant_id)
   VALUES ($1, 'approval signing probe', 'test', 'alert_based', true, true, 0, '{"minSeverity":"high"}'::jsonb, $2)`, [pb, TENANT]);
const stepId = randomUUID();
await pool.query(
  `INSERT INTO soar_playbook_steps (id, playbook_id, step_order, name, action_type, action_config)
   VALUES ($1, $2, 1, 'mark', 'set_variable', '{"name":"probe","value":"as-approved"}'::jsonb)`, [stepId, pb]);

async function queue(): Promise<any> {
  _resetPlaybookEventDedup();
  await soar.checkPlaybookTriggers("alert", { id: randomUUID(), title: "probe", severity: "critical", category: "malware" }, TENANT, { eventKey: randomUUID() });
  const r = await pool.query(`SELECT * FROM soar_playbook_executions WHERE playbook_id = $1 AND status = 'waiting_approval' ORDER BY created_at DESC LIMIT 1`, [pb]);
  return r.rows[0];
}
/** What PATCH /api/soar/executions/:id does on approve: CAS to approved, then resume with the row's own inputData. */
async function approve(row: any): Promise<{ error: string | null; status: string; message: string | null }> {
  await pool.query(`UPDATE soar_playbook_executions SET status = 'approved', approved_by = $2, approved_at = now() WHERE id = $1 AND status = 'waiting_approval'`, [row.id, approver]);
  let error: string | null = null;
  try {
    await soar.executePlaybook(pb, approver, "manual_approval", row.trigger_entity_id ?? undefined, row.trigger_entity_type ?? undefined, row.input_data ?? {}, row.id);
  } catch (e: any) { error = String(e?.message ?? e); }
  const after = (await pool.query(`SELECT status, error_message FROM soar_playbook_executions WHERE id = $1`, [row.id])).rows[0];
  return { error, status: after.status, message: after.error_message };
}

console.log("\n── 1. the auto-trigger path signs what it queues ──");
const first = await queue();
{
  const [steps] = [(await pool.query(`SELECT * FROM soar_playbook_steps WHERE playbook_id = $1 ORDER BY step_order`, [pb])).rows];
  const expected = soar.playbookStepsHash(steps.map((s: any) => ({ actionType: s.action_type, actionConfig: s.action_config, onSuccess: s.on_success, onFailure: s.on_failure })));
  ok(!!first, "the alert queued a waiting_approval run");
  ok(first?.input_data?._approval?.stepsHash === expected, `…carrying the hash of the steps as they stood (${String(first?.input_data?._approval?.stepsHash).slice(0, 12)}…)`);
  ok(Number(first?.total_steps) === 1, `…and totalSteps = 1 (${first?.total_steps})`);
}

console.log("\n── 2. a step edited after queueing is refused at approval ──");
{
  await pool.query(`UPDATE soar_playbook_steps SET action_config = '{"name":"probe","value":"EDITED"}'::jsonb WHERE id = $1`, [stepId]);
  const r = await approve(first);
  ok(r.error !== null && r.status === "failed" && /changed after approval/.test(r.message ?? ""), `refused, row failed  [${r.status}: ${r.message}]`);
}

console.log("\n── 3. unchanged steps run after approval ──");
{
  const again = await queue();
  const r = await approve(again);
  ok(r.error === null && r.status !== "failed", `the approved run proceeded  [${r.status}${r.error ? `: ${r.error}` : ""}]`);
}

console.log("\n── 4. an approved row with no signature fails closed ──");
{
  const again = await queue();
  await pool.query(`UPDATE soar_playbook_executions SET input_data = input_data - '_approval' WHERE id = $1`, [again.id]);
  const unsigned = (await pool.query(`SELECT * FROM soar_playbook_executions WHERE id = $1`, [again.id])).rows[0];
  const r = await approve(unsigned);
  ok(r.error !== null && r.status === "failed" && /no signed step set/.test(r.message ?? ""), `refused, row failed  [${r.status}: ${r.message}]`);
}

await cleanup();
await pool.query(`DELETE FROM users WHERE id = $1`, [approver]).catch(() => undefined);
console.log(`\n${failed ? "❌" : "✅"} an-auto-queued-approval-signs-its-steps: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
