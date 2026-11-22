/** ExSIEM — release regression test. */
/**
 * Two places choose a model without being told which: the fallback, when a task
 * has no assignment, and the automatic seeding that GIVES every task one.
 * An assignment outranks the fallback. They used different rules — the fallback
 * preferred a local runtime, the seeding sorted by priority alone — so on a
 * tenant with a hosted model at priority 1 and a local Ollama at priority 2, the
 * boot that seeded assignments moved every task from the local model to the
 * hosted provider. Nobody chose that; incident and log text simply started
 * going somewhere else (security review of 2.1405.0, 2026-11-21, A1 high).
 *
 * And the seeding itself (A2, medium): two seeders that both read "nothing
 * assigned" each inserted the full set, and an insert that failed for every row
 * was reported as "0 created, 0 skipped".
 *
 * Part 1 needs no database. Part 2 uses a real PostgreSQL and the real
 * provider and is skipped, saying so, when DATABASE_URL is the import-only
 * placeholder.
 */
const PLACEHOLDER = "postgres://ci:ci@localhost:5432/ci_import_only";
process.env.DATABASE_URL ||= PLACEHOLDER;
process.env.SESSION_SECRET ||= "gate-only-0123456789abcdef0123456789abcdef";
process.env.FIELD_ENCRYPTION_KEY ||= "gate-only-fedcba9876543210fedcba9876543210";

const { planDefaultTaskAssignments } = await import("../server/aiTaskDefaults");
const sel = await import("../server/aiModelSelection");
const { AI_TASK_TYPES } = await import("../shared/schema");

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const T = "tenant-x";
const hosted = { id: "hosted", name: "gpt-4o", modelType: "openai", apiKey: "sk-test", endpoint: null, priority: 1, isEnabled: true, tenantId: null };
const local = { id: "local", name: "llama3.1:8b", modelType: "ollama", apiKey: null, endpoint: "http://localhost:11434", priority: 2, isEnabled: true, tenantId: null };
const planFor = (models: any[], preferLocal?: boolean) => planDefaultTaskAssignments({ tenantId: T, models, existingTaskTypes: [], preferLocal });
const chosen = (p: any[]) => [...new Set(p.map((r) => r.modelId))].join(",");

console.log("=== 1. the seeding chooses what the fallback would ===");
ok(sel.orderModelsForDefault([hosted, local], true)[0].id === "local", "the shared rule, local preferred: the local runtime, though the hosted model has the better priority");
ok(chosen(planFor([hosted, local], true)) === "local", `the seeding assigns every task to that same model (${chosen(planFor([hosted, local], true))}) — it used to assign the hosted one`);
ok(planFor([hosted, local], true).length === AI_TASK_TYPES.length, `…all ${AI_TASK_TYPES.length} tasks, one model`);
ok(sel.orderModelsForDefault([hosted, local], false)[0].id === "hosted" && chosen(planFor([hosted, local], false)) === "hosted", "EXSIEM_PREFER_LOCAL_AI=false: both go strictly by priority — the hosted model — and still agree");
for (const [name, models] of [
  ["two local models", [{ ...local, id: "l2", name: "qwen2.5:7b", priority: 1 }, local]],
  ["two hosted models", [hosted, { ...hosted, id: "h2", name: "claude", modelType: "anthropic", priority: 3 }]],
  ["the same priority, different names", [{ ...local, id: "b", name: "b-model", priority: 4 }, { ...local, id: "a", name: "a-model", priority: 4 }]],
  ["a priority that was never set", [{ ...local, id: "unset", priority: null }, { ...hosted, priority: 7 }]],
] as const) {
  for (const pref of [true, false]) {
    ok(chosen(planFor(models as any, pref)) === sel.orderModelsForDefault(models as any, pref)[0].id, `${name}, prefer-local ${pref}: seeding and fallback pick the same model`);
  }
}
ok(chosen(planFor([{ ...hosted, apiKey: "" }, local], false)) === "local", "a hosted model with no key is not eligible for seeding, as it is not for the fallback — priority 1 or not");
ok(planFor([{ ...hosted, apiKey: null }]).length === 0, "…and with nothing else usable, nothing is assigned at all");
ok(planFor([{ ...local, endpoint: null }]).length === 0, "a local model with no endpoint is not eligible either");
ok(sel.preferLocalAi({}) === true && sel.preferLocalAi({ EXSIEM_PREFER_LOCAL_AI: "false" }) === false, "local is preferred unless EXSIEM_PREFER_LOCAL_AI=false");

const src = (await import("node:fs")).readFileSync(new URL("../server/aiModelProvider.ts", import.meta.url), "utf8");
ok(/enabledModels = orderModelsForDefault\(enabledModels\)/.test(src) && !/const LOCAL_MODEL_TYPES = new Set/.test(src), "the provider's fallback orders with that shared rule and keeps no copy of its own");

if (process.env.DATABASE_URL === PLACEHOLDER) {
  console.log("\n=== 2. against a real database: SKIPPED (no DATABASE_URL in this job) ===");
} else {
  console.log("\n=== 2. against a real database, through the real provider ===");
  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  const { storage } = await import("../server/storage");
  const { aiModelProvider } = await import("../server/aiModelProvider");
  const { ensureDefaultTaskAssignments } = await import("../server/aiTaskDefaults");
  const rows = async (q: any) => ((await db.execute(q)) as any).rows as any[];
  const run = Date.now().toString(36);
  const tenant = `aidest-${run}`;
  const trg = `gate_fail_ai_seed_${run}`;
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${tenant}, ${tenant}, ${tenant + "@gate.invalid"}) ON CONFLICT (id) DO NOTHING`);
  try {
    const h = await storage.createAiModel({ name: `gate-hosted-${run}`, displayName: "hosted", modelType: "openai", apiKey: "sk-gate-not-a-real-key", priority: 1, isEnabled: true, tenantId: tenant } as any);
    const l = await storage.createAiModel({ name: `gate-local-${run}`, displayName: "local", modelType: "ollama", endpoint: "http://127.0.0.1:9/v1", priority: 2, isEnabled: true, tenantId: tenant } as any);
    const before = await aiModelProvider.getClientForTask(tenant, "log_classification" as any);
    ok(before?.modelId === l.id, `before seeding, a task with no assignment is served by the local model (${before?.modelName})`);

    console.log("  two seeders at once");
    const [a, b] = await Promise.all([ensureDefaultTaskAssignments(tenant), ensureDefaultTaskAssignments(tenant)]);
    const counts = await rows(sql`SELECT task_type, count(*)::int AS n, min(model_id) AS model FROM ai_task_assignments WHERE tenant_id = ${tenant} GROUP BY task_type`);
    ok(counts.length === AI_TASK_TYPES.length && counts.every((r) => r.n === 1), `every task has exactly one assignment (${counts.length} tasks, ${counts.filter((r) => r.n !== 1).length} duplicated)`);
    ok(a.created + b.created === AI_TASK_TYPES.length && Math.min(a.created, b.created) === 0, `one seeder created them all and the other created none (${a.created} + ${b.created})`);
    ok(counts.every((r) => r.model === l.id), "…and every one points at the local model");
    const after = await aiModelProvider.getClientForTask(tenant, "log_classification" as any);
    ok(after?.modelId === before?.modelId, `after seeding, the same task goes to the same model as before (${after?.modelName}) — seeding changed no destination`);
    ok(h.id !== l.id, "(the hosted model was there to be chosen the whole time)");
    const third = await ensureDefaultTaskAssignments(tenant);
    ok(third.created === 0 && third.failed === 0 && third.skippedExisting === AI_TASK_TYPES.length, "a later run finds everything in place and writes nothing");

    console.log("  an explicit assignment to the hosted model is the operator's, and is kept");
    await db.execute(sql`DELETE FROM ai_task_assignments WHERE tenant_id = ${tenant} AND task_type = 'log_classification'`);
    await storage.createAiTaskAssignment({ tenantId: tenant, modelId: h.id, taskType: "log_classification", systemPrompt: "operator's own", priority: 1, isEnabled: true } as any);
    await ensureDefaultTaskAssignments(tenant);
    const explicit = await aiModelProvider.getClientForTask(tenant, "log_classification" as any);
    ok(explicit?.modelId === h.id, "a task the operator assigned to the hosted model stays there — seeding does not touch a task that has a row");

    console.log("  an insert that fails is reported, not counted as nothing to do");
    await db.execute(sql`DELETE FROM ai_task_assignments WHERE tenant_id = ${tenant}`);
    await db.execute(sql.raw(`CREATE FUNCTION ${trg}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.tenant_id = '${tenant}' THEN RAISE EXCEPTION 'gate: write refused'; END IF; RETURN NEW; END $$`));
    await db.execute(sql.raw(`CREATE TRIGGER ${trg} BEFORE INSERT ON ai_task_assignments FOR EACH ROW EXECUTE FUNCTION ${trg}()`));
    const bad = await ensureDefaultTaskAssignments(tenant);
    ok(bad.created === 0 && bad.failed === AI_TASK_TYPES.length && /write refused/.test(bad.error ?? ""), `every insert failing is ${bad.failed} failed with the error (${bad.error}), not "0 created, 0 skipped"`);
  } finally {
    await db.execute(sql.raw(`DROP TRIGGER IF EXISTS ${trg} ON ai_task_assignments`)).catch(() => {});
    await db.execute(sql.raw(`DROP FUNCTION IF EXISTS ${trg}()`)).catch(() => {});
    await db.execute(sql`DELETE FROM ai_task_assignments WHERE tenant_id = ${tenant}`);
    await db.execute(sql`DELETE FROM ai_models WHERE tenant_id = ${tenant}`);
    await db.execute(sql`DELETE FROM tenants WHERE id = ${tenant}`);
  }
}

console.log(`\n=== ai-default-destination-is-one-rule: ${passed} passed, ${failed} failed ===`);
process.exit(failed ? 1 : 0);
