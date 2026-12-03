/** ExSIEM — release regression test. */
/**
 * An approval that arrives after the playbook's approvalTimeoutMinutes does
 * not run the playbook.
 *
 * Expiry was only the leader's five-minute sweep (expireStalePendingApprovals),
 * and PATCH /api/soar/executions/:id approved whatever was still
 * waiting_approval. An approval landing in the gap between the deadline and
 * the next sweep — up to five minutes, longer if the leader was busy or down —
 * ran containment the window was meant to have closed.
 *
 * Over HTTP against the real route: a run queued 10 min ago on a 5-minute
 * window → 409, row cancelled with the timeout reason, nothing ran; a run
 * inside its window → approved and runs; a playbook with no timeout (0) →
 * approvable however old.
 *
 * Shown to fail: without the check at approval the first PATCH answers 200 and
 * the playbook runs.
 *
 * Run: DATABASE_URL=… npx tsx tests/a-late-approval-does-not-run.test.ts
 */
import express from "express";
import { randomUUID } from "node:crypto";
import pg from "pg";
import { purgeTenant } from "./_tenant-cleanup";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) { console.error("DATABASE_URL must be set — this gate drives the real route."); process.exit(1); }

let passed = 0, failed = 0;
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); } else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

const pool = new pg.Pool({ connectionString: DATABASE_URL });
const S = randomUUID().slice(0, 8);
const tenant = randomUUID();
const requester = randomUUID(), approver = randomUUID();
const pbTimed = randomUUID(), pbForever = randomUUID();

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { nativeUserId: approver, loginAt: Date.now(), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;
  const approve = async (id: string) => {
    const res = await fetch(`http://127.0.0.1:${port}/api/soar/executions/${id}`, { method: "PATCH", headers: { "content-type": "application/json", "x-requested-with": "XMLHttpRequest" }, body: JSON.stringify({ status: "approved" }) });
    const text = await res.text();
    let json: any; try { json = JSON.parse(text); } catch { json = { raw: text }; }
    return { status: res.status, json };
  };
  const { playbookStepsHash } = await import("../server/soarEngine");
  // Queued as the manual path queues it: signed with the hash of the steps the approver will be shown.
  const queued = async (pb: string, minutesAgo: number) => {
    const id = randomUUID();
    const steps = (await pool.query(`SELECT action_type, action_config, on_success, on_failure FROM soar_playbook_steps WHERE playbook_id = $1 ORDER BY step_order`, [pb])).rows
      .map((s: any) => ({ actionType: s.action_type, actionConfig: s.action_config, onSuccess: s.on_success, onFailure: s.on_failure }));
    await pool.query(
      `INSERT INTO soar_playbook_executions (id, playbook_id, status, trigger_source, triggered_by, tenant_id, total_steps, input_data, created_at, started_at)
       VALUES ($1, $2, 'waiting_approval', 'manual', $3, $4, 1, $6::jsonb, now() - make_interval(mins => $5), now() - make_interval(mins => $5))`,
      [id, pb, requester, tenant, minutesAgo, JSON.stringify({ _approval: { stepsHash: playbookStepsHash(steps) } })]);
    return id;
  };
  const row = async (id: string) => (await pool.query(`SELECT status, error_message FROM soar_playbook_executions WHERE id = $1`, [id])).rows[0];
  const settled = async (id: string) => { for (let i = 0; i < 40; i++) { const r = await row(id); if (!["approved", "running"].includes(r.status)) return r; await sleep(100); } return row(id); };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenant, `late-approval-${S}`, `l-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Req','Uester',$3,'analyst'), ($4,$5,'App','Rover',$3,'admin')`,
      [requester, `req-${S}@example.test`, tenant, approver, `app-${S}@example.test`]);
    for (const [pb, timeout] of [[pbTimed, 5], [pbForever, 0]] as const) {
      await pool.query(`INSERT INTO soar_playbooks (id, name, category, trigger_type, is_enabled, requires_approval, approval_timeout_minutes, tenant_id) VALUES ($1, $2, 'test', 'manual', true, true, $3, $4)`, [pb, `late approval ${timeout}`, timeout, tenant]);
      await pool.query(`INSERT INTO soar_playbook_steps (id, playbook_id, step_order, name, action_type, action_config) VALUES ($1, $2, 1, 'mark', 'set_variable', '{"name":"x","value":"1"}'::jsonb)`, [randomUUID(), pb]);
    }

    console.log("\n=== 1. an approval past the window is refused and the run expired ===");
    {
      const id = await queued(pbTimed, 10);
      const r = await approve(id);
      const after = await row(id);
      ok(r.status === 409 && /timed out/.test(String(r.json?.message)), `10 min into a 5-min window → 409  [${r.status} ${JSON.stringify(r.json).slice(0, 90)}]`);
      ok(after.status === "cancelled" && /timed out/i.test(after.error_message ?? ""), `…the run is cancelled with the timeout reason, not run  [${after.status}]`);
    }
    console.log("\n=== 2. an approval inside the window runs ===");
    {
      const id = await queued(pbTimed, 1);
      const r = await approve(id);
      const after = await settled(id);
      ok(r.status === 200 && after.status === "completed", `1 min into a 5-min window → 200, the run completed  [${r.status} ${after.status} ${after.error_message ?? ""}]`);
    }
    console.log("\n=== 3. a playbook with no timeout is approvable however old the request ===");
    {
      const id = await queued(pbForever, 3 * 24 * 60);
      const r = await approve(id);
      const after = await settled(id);
      ok(r.status === 200 && after.status === "completed", `3 days old, timeout 0 → 200, completed  [${r.status} ${after.status}]`);
    }
  } finally {
    server.close();
    try { await purgeTenant(pool, tenant); } catch { /* best effort */ }
    await pool.end();
  }
  console.log(`\n${failed ? "❌" : "✅"} a-late-approval-does-not-run: ${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}

main().catch(async (e) => {
  console.error(e);
  try { await purgeTenant(pool, tenant); } catch { /* best effort */ }
  process.exit(1);
});
