/**
 * SOAR cancel-path LOW fix — a CANCELLED execution no longer counts as a FAILURE
 * in the per-playbook success/failure counters.
 *
 * The terminal stats write in executePlaybook (server/soarEngine.ts) routed every
 * non-"completed" finalStatus — including "cancelled" — through
 * failure_count = failure_count + 1. But an analyst aborting a run says nothing
 * about whether the playbook works, and /api/soar/metrics already buckets
 * 'cancelled' as NEITHER successful NOR failed (routes.ts switch: completed →
 * success, completed_with_errors/failed → failure, cancelled falls through). So
 * the per-playbook counters diverged from the metrics endpoint, and exql's
 * "playbooks | where failureCount >= 5" triage signal inflated on operator action.
 *
 * Fix: cancelled increments execution_count (the run happened and stays visible
 * to the cooldown throttle) but neither success_count nor failure_count.
 *
 * Proven LIVE against real Postgres by driving the real executePlaybook:
 *  - a run cancelled mid-flight (status flipped to 'cancelled' between steps)
 *    ends 'cancelled' and bumps only execution_count;
 *  - a clean run bumps success_count;
 *  - a failing run bumps failure_count (unchanged routing for real failures).
 * Reverting the fix makes the cancelled run bump failure_count → assertions fail.
 *
 * Usage: DATABASE_URL=postgresql://exsiem:exsiem@localhost:5432/exsiem npx tsx tests/soar-cancel-metrics.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@localhost:5432/exsiem";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-secret-at-least-16-chars";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { randomUUID } from "crypto";
import { readRouteSource } from "./_route-source";

const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const TENANT = "aaaa1111-soar-cancel-metrics-tst";

async function main() {
  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  const { executePlaybook } = await import("../server/soarEngine");

  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, 'soar cancel metrics', 't@test') ON CONFLICT (id) DO NOTHING`);
  const cleanup = async () => {
    await db.execute(sql.raw(`DELETE FROM soar_playbook_executions WHERE tenant_id='${TENANT}'`)).catch(() => {});
    await db.execute(sql.raw(`DELETE FROM soar_playbook_steps WHERE playbook_id IN (SELECT id FROM soar_playbooks WHERE tenant_id='${TENANT}')`)).catch(() => {});
    await db.execute(sql.raw(`DELETE FROM soar_playbooks WHERE tenant_id='${TENANT}'`)).catch(() => {});
  };
  await cleanup();

  async function mkPlaybook(name: string, steps: Array<{ name: string; actionType: string; config: any; onFailure?: string }>): Promise<string> {
    const id = randomUUID();
    await db.execute(sql`
      INSERT INTO soar_playbooks (id, name, category, trigger_type, is_enabled, requires_approval, cooldown_minutes, tenant_id)
      VALUES (${id}, ${name}, 'test', 'manual', true, false, 0, ${TENANT})`);
    let order = 1;
    for (const s of steps) {
      await db.execute(sql`
        INSERT INTO soar_playbook_steps (id, playbook_id, step_order, name, action_type, action_config, on_failure)
        VALUES (${randomUUID()}, ${id}, ${order++}, ${s.name}, ${s.actionType}, ${JSON.stringify(s.config)}::jsonb, ${s.onFailure ?? "stop"})`);
    }
    return id;
  }
  const counters = async (id: string) => {
    const r = await db.execute(sql`SELECT execution_count, success_count, failure_count FROM soar_playbooks WHERE id = ${id}`);
    const row: any = (r as any).rows?.[0] ?? {};
    return { exec: Number(row.execution_count ?? 0), succ: Number(row.success_count ?? 0), fail: Number(row.failure_count ?? 0) };
  };

  console.log("\n=== cancelled mid-run: execution_count only (the fix) ===");
  {
    // Step 1 waits 3s; we flip the execution to 'cancelled' during it, and the
    // engine's pre-step status re-read halts before step 2 with finalStatus
    // 'cancelled' — then the terminal stats write runs.
    const pb = await mkPlaybook("cancel-me", [
      { name: "pause", actionType: "wait", config: { seconds: 3 } },
      { name: "second", actionType: "wait", config: { seconds: 1 } },
    ]);
    const run = executePlaybook(pb, null, "manual");
    // Wait for the running execution row, then cancel it (what PATCH /executions does).
    let execId: string | null = null;
    for (let i = 0; i < 40 && !execId; i++) {
      const r = await db.execute(sql`SELECT id FROM soar_playbook_executions WHERE playbook_id = ${pb} AND status = 'running'`);
      execId = (r as any).rows?.[0]?.id ?? null;
      if (!execId) await new Promise(res => setTimeout(res, 100));
    }
    ok(!!execId, "execution row reached 'running'");
    if (execId) await db.execute(sql`UPDATE soar_playbook_executions SET status = 'cancelled' WHERE id = ${execId}`);
    const result = await run;
    ok(result.status === "cancelled", `run finished 'cancelled' (got '${result.status}')`);
    const c = await counters(pb);
    ok(c.exec === 1, `execution_count incremented (got ${c.exec})`);
    ok(c.succ === 0, `success_count NOT incremented for a cancelled run (got ${c.succ})`);
    ok(c.fail === 0, `failure_count NOT incremented for a cancelled run (got ${c.fail}) — was the bug`);
    const er = await db.execute(sql`SELECT status FROM soar_playbook_executions WHERE id = ${execId}`);
    ok((er as any).rows?.[0]?.status === "cancelled", "execution row stays 'cancelled' (not resurrected)");
  }

  console.log("\n=== control: a clean run still counts as success ===");
  {
    const pb = await mkPlaybook("clean-run", [{ name: "quick", actionType: "wait", config: { seconds: 0.1 } }]);
    const result = await executePlaybook(pb, null, "manual");
    ok(result.status === "completed", `clean run completed (got '${result.status}')`);
    const c = await counters(pb);
    ok(c.exec === 1 && c.succ === 1 && c.fail === 0, `counters exec=1/succ=1/fail=0 (got ${c.exec}/${c.succ}/${c.fail})`);
  }

  console.log("\n=== control: a genuinely failed run still counts as failure ===");
  {
    const pb = await mkPlaybook("fail-run", [{ name: "boom", actionType: "no_such_action_type", config: {}, onFailure: "stop" }]);
    const result = await executePlaybook(pb, null, "manual");
    ok(result.status === "failed", `failing run ended 'failed' (got '${result.status}')`);
    const c = await counters(pb);
    ok(c.exec === 1 && c.succ === 0 && c.fail === 1, `counters exec=1/succ=0/fail=1 (got ${c.exec}/${c.succ}/${c.fail})`);
  }

  console.log("\n=== source invariants ===");
  {
    const eng = read("server/soarEngine.ts");
    ok(/finalStatus === "completed" \? sql`success_count/.test(eng),
      "success_count still keyed strictly on 'completed'");
    ok(/finalStatus === "cancelled" \? sql``/.test(eng),
      "the stats ternary carries an explicit empty branch for 'cancelled' (neither counter)");
    const rt = readRouteSource();
    ok(/case "completed_with_errors":\s*\n\s*case "failed":\s*failedExecutions\+\+;/.test(rt),
      "/api/soar/metrics still buckets cancelled as neither success nor failure (the semantics the engine now matches)");
  }

  await cleanup();
  console.log(`\n=== soar-cancel-metrics: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
  console.log("✅ cancelled runs count toward execution_count only — success/failure counters agree with /api/soar/metrics.");
  process.exit(0);
}
main().catch((e) => { console.error("FATAL", e); process.exit(1); });
