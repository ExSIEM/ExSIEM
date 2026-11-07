/**
 * SOAR /check-triggers LOW fix — the manual trigger-check endpoint can no longer
 * bypass a playbook's cooldown.
 *
 * POST /api/soar/check-triggers → checkAndTriggerPlaybooks (routes.ts) matched
 * severity/category and then called executePlaybook DIRECTLY — none of the
 * anti-storm protections the engine's auto-trigger path (checkPlaybookTriggers,
 * soarEngine.ts) enforces. So a caller invoking the check endpoint repeatedly
 * re-fired the same playbook every time, ignoring playbook.cooldownMinutes
 * (repeated block_ip / isolate_host / webhook actions).
 *
 * Fix: soarEngine exports playbookCooldownActive() — the same MAX(created_at)
 * cooldown predicate over the same terminal-status set as the engine's
 * in-transaction check — and checkAndTriggerPlaybooks now consults it (skip +
 * continue) before executePlaybook.
 *
 * The helper is proven LIVE against real Postgres (every status that consumed the
 * slot holds the cooldown; an old run or no cooldown does not); the route wiring
 * and the engine/helper status-set lockstep are pinned with source invariants
 * (checkAndTriggerPlaybooks is an unexported closure over the express app).
 *
 * Usage: DATABASE_URL=postgresql://exsiem:exsiem@localhost:5432/exsiem npx tsx tests/soar-check-triggers-cooldown.test.ts
 */
// The server pins its process to UTC before anything reads a clock
// (server/bootTimezone.ts, first import of server/index.ts). This file runs
// that server code in-process, so it pins the same clock first; without it
// the result depends on the host's zone, which production never runs in.
import "../server/bootTimezone";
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

const TENANT = "aaaa2222-check-trigger-cooldn-tst";

async function main() {
  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  const { playbookCooldownActive } = await import("../server/soarEngine");

  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, 'check-triggers cooldown', 't@test') ON CONFLICT (id) DO NOTHING`);
  const cleanup = async () => {
    await db.execute(sql.raw(`DELETE FROM soar_playbook_executions WHERE tenant_id='${TENANT}'`)).catch(() => {});
    await db.execute(sql.raw(`DELETE FROM soar_playbooks WHERE tenant_id='${TENANT}'`)).catch(() => {});
  };
  await cleanup();

  const pbId = randomUUID();
  await db.execute(sql`
    INSERT INTO soar_playbooks (id, name, category, trigger_type, is_enabled, cooldown_minutes, tenant_id)
    VALUES (${pbId}, 'cooldown-probe', 'test', 'alert_based', true, 10, ${TENANT})`);

  const seedExec = async (status: string, minutesAgo: number) => {
    await db.execute(sql`
      INSERT INTO soar_playbook_executions (id, playbook_id, status, trigger_source, tenant_id, created_at, started_at)
      VALUES (${randomUUID()}, ${pbId}, ${status}, 'alert_based', ${TENANT},
              NOW() - make_interval(mins => ${minutesAgo}), NOW() - make_interval(mins => ${minutesAgo}))`);
  };
  const clearExecs = () => db.execute(sql`DELETE FROM soar_playbook_executions WHERE playbook_id = ${pbId}`);

  console.log("\n=== helper behavior (live Postgres) ===");
  {
    ok((await playbookCooldownActive(pbId, 10)) === false, "no prior execution → cooldown NOT active");
    // Every status that consumed the slot must hold the cooldown — same set as the
    // engine's in-transaction anti-storm check (incl. partial failures and cancels).
    for (const status of ["running", "completed", "completed_with_errors", "failed", "cancelled"]) {
      await clearExecs();
      await seedExec(status, 2);
      ok((await playbookCooldownActive(pbId, 10)) === true, `recent '${status}' run → cooldown active`);
    }
    await clearExecs();
    await seedExec("completed", 15);
    ok((await playbookCooldownActive(pbId, 10)) === false, "run older than the window → cooldown NOT active");
    ok((await playbookCooldownActive(pbId, 0)) === false, "cooldownMinutes 0 → never active");
    await seedExec("completed", 1);
    ok((await playbookCooldownActive(pbId, null)) === false, "cooldownMinutes null → never active");
    ok((await playbookCooldownActive(pbId, 10)) === true, "…but the same recent run holds a 10m cooldown");
  }

  console.log("\n=== source invariants: the route path enforces it before executePlaybook ===");
  {
    const rt = readRouteSource();
    const fnStart = rt.indexOf("async function checkAndTriggerPlaybooks(");
    ok(fnStart > 0, "found checkAndTriggerPlaybooks");
    const fnEnd = rt.indexOf("app.post(\"/api/soar/check-triggers\"", fnStart);
    const body = rt.slice(fnStart, fnEnd > fnStart ? fnEnd : fnStart + 6000);
    const guardIdx = body.indexOf("await playbookCooldownActive(playbook.id");
    const execIdx = body.indexOf("executePlaybook(");
    ok(guardIdx > 0, "checkAndTriggerPlaybooks consults playbookCooldownActive");
    ok(execIdx > guardIdx, "the cooldown check comes BEFORE executePlaybook");
    ok(/if \(await playbookCooldownActive\(playbook\.id[\s\S]{0,400}?continue;/.test(body),
      "an active cooldown skips the playbook (continue), it does not fire");
    // Either quote style: the repo writes double quotes here, so the
    // single-quote-only pattern could never match and the assertion failed for
    // a reason that had nothing to do with the drift it exists to catch.
    ok(/import \{[^}]*playbookCooldownActive[^}]*\} from ['"]\.\/soarEngine['"]/.test(rt),
      "routes.ts imports playbookCooldownActive from the engine (single predicate, no drift)");
  }

  console.log("\n=== source invariants: helper and engine agree on what counts as 'last ran' ===");
  {
    const se = read("server/soarEngine.ts");
    // Extract every cooldown status-IN list in the engine file; they must be identical.
    const lists = [...se.matchAll(/MAX\(created_at\) AS last_exec[\s\S]{0,200}?status IN \(([^)]*)\)/g)].map(m => m[1].replace(/\s+/g, " ").trim());
    ok(lists.length >= 2, `both the in-transaction check and the helper carry the cooldown query (found ${lists.length})`);
    ok(new Set(lists).size === 1, "the status IN (...) lists are byte-identical — the two paths cannot diverge");
    ok(/'completed_with_errors'/.test(lists[0] ?? "") && /'cancelled'/.test(lists[0] ?? ""),
      "the shared list still counts partial-failure and cancelled runs (anti-storm)");
  }

  await cleanup();
  console.log(`\n=== soar-check-triggers-cooldown: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
  console.log("✅ /api/soar/check-triggers honors the same cooldown as the scheduled auto-trigger path.");
  process.exit(0);
}
main().catch((e) => { console.error("FATAL", e); process.exit(1); });
