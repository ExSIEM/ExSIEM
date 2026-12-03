/**
 * `maxConcurrentExecutions` must bound the approval path too.
 *
 * executePlaybook has two branches. The one that INSERTS a new execution row
 * enforced the per-playbook concurrency cap under an advisory lock. The one that
 * RESUMES an existing row did not enforce it at all — and that is the branch
 * every manual approval and every auto-trigger takes.
 *
 * A playbook that requires approval is precisely the kind that isolates a host
 * or blocks an address. Ten alerts queue ten `waiting_approval` rows; an analyst
 * approves all ten; each approval calls executePlaybook with that row's id, hits
 * the resume branch, and runs. A playbook declared `maxConcurrentExecutions: 1`
 * ran ten containment actions at once, with the setting that was supposed to
 * stop it sitting right there on the record.
 *
 * A second defect in the same setting: the cap was read in two places with
 * DIFFERENT defaults for a NULL column — `?? 1` on the manual path, `?? 0`
 * (unlimited) on the auto-trigger path. So an unset column meant "one" when a
 * human ran it and "no limit" when an alert storm did, which is the wrong way
 * round. The schema's own default is 1; that is what a NULL means everywhere now.
 *
 * Requires a live Postgres — it drives the real engine, not a reimplementation.
 *
 * Run: DATABASE_URL=... npx tsx tests/soar-resume-concurrency-cap.test.ts
 */
import { readFileSync } from "fs";
import { resolve } from "path";
import { requireLiveDb } from "./_require-live-db";

let pass = 0, fail = 0;
const ok = (c: any, m: string) => { if (c) { pass++; console.log("  ✅ " + m); } else { fail++; console.log("  ❌ " + m); } };

const src = readFileSync(resolve(process.cwd(), "server", "soarEngine.ts"), "utf8");

console.log("\n── one definition of the cap, one lock, both branches ──");
{
  ok(/function concurrencyCapOf\(playbook: any\): number/.test(src) &&
     /raw === null \|\| raw === undefined \? 1 : Number\(raw\)/.test(src),
    "a NULL max_concurrent_executions means 1 — the schema's own default — everywhere");
  ok((src.match(/concurrencyCapOf\(/g) ?? []).length >= 3,
    "…and every path asks the same function (definition + both call sites)");
  ok(!/maxConcurrentExecutions \?\? 0/.test(src),
    "…so the auto-trigger path no longer reads an unset column as 'unlimited'");
  ok((src.match(/concurrencyLockKey\(/g) ?? []).length >= 3,
    "the advisory key has one derivation, so the paths actually exclude each other");
  const resumeBranch = src.slice(src.indexOf("if (existingExecutionId) {"), src.indexOf("} else {\n    // Atomically enforce"));
  ok(/pg_advisory_xact_lock\(\$\{lockKey\}\)/.test(resumeBranch),
    "the RESUME branch takes the lock…");
  ok(/AND id <> \$\{existingExecutionId\}/.test(resumeBranch),
    "…counts running rows excluding its own (the auto path pre-inserts it as running)…");
  ok(/Concurrent execution limit reached/.test(resumeBranch),
    "…and refuses when the playbook is already at capacity");
}

async function main() {
  if (!requireLiveDb("the SOAR resume concurrency proof")) {
    console.log(`\nSOAR resume concurrency cap: ${pass} passed, ${fail} failed`);
    process.exit(fail ? 1 : 0);
  }
  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  const { executePlaybook, playbookStepsHash } = await import("../server/soarEngine");

  const stamp = Date.now();
  const tenantId = `soarcc-t-${stamp}`;
  const pbCapped = `soarcc-cap1-${stamp}`;
  const pbNullCap = `soarcc-null-${stamp}`;

  const mkPlaybook = async (id: string, cap: number | null) => {
    await db.execute(sql`
      INSERT INTO soar_playbooks (id, name, description, category, trigger_type, is_enabled, requires_approval, max_concurrent_executions, tenant_id)
      VALUES (${id}, ${"cap " + id}, 'fixture', 'incident_response', 'manual', true, true, ${cap}, ${tenantId})`);
    await db.execute(sql`
      INSERT INTO soar_playbook_steps (playbook_id, step_order, name, action_type, action_config)
      VALUES (${id}, 1, 'Set a local variable', 'set_variable', ${JSON.stringify({ name: "triaged", value: "yes" })}::jsonb)`);
  };

  // An execution row in a given state, as the approval flow would leave it —
  // signed with the step set the approver saw (an unsigned approved row fails closed).
  const mkExec = async (playbookId: string, status: string, ageMinutes = 0) => {
    const st: any = await db.execute(sql`SELECT action_type, action_config, on_success, on_failure FROM soar_playbook_steps WHERE playbook_id = ${playbookId} ORDER BY step_order`);
    const hash = playbookStepsHash((st.rows ?? st).map((x: any) => ({ actionType: x.action_type, actionConfig: x.action_config, onSuccess: x.on_success, onFailure: x.on_failure })));
    const r: any = await db.execute(sql`
      INSERT INTO soar_playbook_executions (playbook_id, trigger_source, status, started_at, total_steps, input_data, tenant_id)
      VALUES (${playbookId}, 'manual_approval', ${status}, NOW() - make_interval(mins => ${ageMinutes}), 1, ${JSON.stringify({ _approval: { stepsHash: hash } })}::jsonb, ${tenantId})
      RETURNING id`);
    return (r.rows ?? r)[0].id as string;
  };
  const statusOf = async (id: string) => {
    const r: any = await db.execute(sql`SELECT status FROM soar_playbook_executions WHERE id = ${id}`);
    return (r.rows ?? r)[0]?.status as string;
  };

  try {
    await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${tenantId}, 'SOAR cap', 'soarcc@test.local') ON CONFLICT DO NOTHING`);
    await mkPlaybook(pbCapped, 1);
    await mkPlaybook(pbNullCap, null);

    console.log("\n── positive control: a resume works when there is room ──");
    {
      const approved = await mkExec(pbCapped, "approved");
      const run = await executePlaybook(pbCapped, null, "manual_approval", undefined, undefined, {}, approved);
      ok(run.executionId === approved, "the approved row itself runs, rather than a parallel one being spawned");
      ok(await statusOf(approved) !== "approved", "…and it leaves the approved state");
    }

    console.log("\n── the cap now applies to an approved resume ──");
    {
      // One slot, already taken by a run in flight.
      await mkExec(pbCapped, "running");
      const approved = await mkExec(pbCapped, "approved");
      let msg = "";
      try {
        await executePlaybook(pbCapped, null, "manual_approval", undefined, undefined, {}, approved);
      } catch (e: any) { msg = e?.message ?? String(e); }
      ok(/Concurrent execution limit reached \(1\)/.test(msg),
        `approving a second execution of a maxConcurrentExecutions:1 playbook is refused (${msg || "it RAN"})`);
      ok(await statusOf(approved) === "approved",
        "…and the analyst's approval survives — the row stays approved, resumable when a slot frees");
    }

    console.log("\n── a stranded run does not hold the slot forever ──");
    {
      // The in-flight row above, aged past the 6h bound the insert path uses.
      await db.execute(sql`UPDATE soar_playbook_executions SET started_at = NOW() - INTERVAL '7 hours'
                            WHERE playbook_id = ${pbCapped} AND status = 'running'`);
      const approved = await mkExec(pbCapped, "approved");
      let threw = false;
      try { await executePlaybook(pbCapped, null, "manual_approval", undefined, undefined, {}, approved); }
      catch { threw = true; }
      ok(!threw, "a 'running' row older than 6h stops counting, so the playbook is not wedged until restart");
    }

    console.log("\n── an unset cap means 1, on the resume path too ──");
    {
      await mkExec(pbNullCap, "running");
      const approved = await mkExec(pbNullCap, "approved");
      let msg = "";
      try { await executePlaybook(pbNullCap, null, "manual_approval", undefined, undefined, {}, approved); }
      catch (e: any) { msg = e?.message ?? String(e); }
      ok(/Concurrent execution limit reached \(1\)/.test(msg),
        `a NULL max_concurrent_executions is a cap of 1, not unlimited (${msg || "it RAN"})`);
    }

    console.log("\n── an explicit 0 still means unlimited ──");
    {
      await db.execute(sql`UPDATE soar_playbooks SET max_concurrent_executions = 0 WHERE id = ${pbNullCap}`);
      const approved = await mkExec(pbNullCap, "approved");
      let threw = false;
      try { await executePlaybook(pbNullCap, null, "manual_approval", undefined, undefined, {}, approved); }
      catch { threw = true; }
      ok(!threw, "a playbook that opts out of the cap keeps running beside its own in-flight execution");
    }
  } finally {
    await db.execute(sql`DELETE FROM soar_playbook_executions WHERE tenant_id = ${tenantId}`).catch(() => undefined);
    await db.execute(sql`DELETE FROM soar_playbook_steps WHERE playbook_id IN (${pbCapped}, ${pbNullCap})`).catch(() => undefined);
    await db.execute(sql`DELETE FROM soar_playbooks WHERE tenant_id = ${tenantId}`).catch(() => undefined);
    await db.execute(sql`DELETE FROM tenants WHERE id = ${tenantId}`).catch(() => undefined);
  }

  console.log(`\nSOAR resume concurrency cap: ${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(1); });
