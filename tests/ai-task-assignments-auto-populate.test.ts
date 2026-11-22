/** ExSIEM — release regression test. */
/**
 * The harness assigns its own tasks, out of the box.
 *
 * WHAT WENT WRONG. `ai_task_policies` are seeded at startup. `ai_task_assignments`
 * — the rows that decide WHICH model serves each of the 20 task types, and with
 * WHAT instructions — were written by exactly one thing: an admin filling in the
 * task-assignments form, one task at a time, twenty times. A fresh install
 * therefore had a discovered, enabled, working model and an empty table.
 *
 * `aiModelProvider.getClientForTask` reads an assignment for the model AND for
 * `systemPrompt`, `maxTokens` and `temperature`. With no row it falls through to
 * `getFallbackClient`, which hands back the tenant's default model with no
 * task-specific instructions at all — so every per-task prompt this product
 * ships went unused on every install that had not been configured by hand.
 *
 * WHAT THIS PINS.
 *   1. Every declared task type has a shipped prompt. The record is typed over
 *      AI_TASK_TYPES, so adding a 21st task without a prompt fails the build —
 *      but a build error is not a runtime guarantee, and the planner skips a
 *      task it has no prompt for rather than writing an empty NOT NULL column.
 *      This pins that the skip never fires for a task we actually ship.
 *   2. The planner fills only gaps, and never touches a task an operator has
 *      already decided about — including one they deliberately DISABLED.
 *   3. It refuses to assign a model the tenant may not use, or one that is
 *      switched off.
 *   4. No prompt is a note about the assignment. The recommendation-apply path
 *      used to write "Auto-assigned from harness recommendation (…) on <date>."
 *      into this column, and that sentence became the model's entire brief.
 *
 * DB-free: the planner is pure.
 *
 * Run:  npx tsx tests/ai-task-assignments-auto-populate.test.ts
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { AI_TASK_TYPES } from "../shared/schema";
import { DEFAULT_TASK_SYSTEM_PROMPTS, planDefaultTaskAssignments } from "../server/aiTaskDefaults";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: any, m: string) => {
  if (c) { passed++; console.log(`  ✓ ${m}`); }
  else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); }
};

const T = "tenant-a";
const model = (over: any = {}) => ({ id: "m1", name: "llama3.2:1b", isEnabled: true, priority: 5, tenantId: null, modelType: "ollama", endpoint: "http://localhost:11434", ...over });

// ── 1. Every task ships with real instructions ───────────────────────────────
console.log("\n1. every declared task type has a prompt, and it is a prompt");
{
  const missing = AI_TASK_TYPES.filter((t) => !DEFAULT_TASK_SYSTEM_PROMPTS[t]?.trim());
  ok(missing.length === 0, `all ${AI_TASK_TYPES.length} task types have a shipped prompt (missing: ${JSON.stringify(missing)})`);

  const short = AI_TASK_TYPES.filter((t) => (DEFAULT_TASK_SYSTEM_PROMPTS[t] ?? "").length < 60);
  ok(short.length === 0, `none is a stub (under 60 chars: ${JSON.stringify(short)})`);

  // The defect that motivated this: a sentence ABOUT the assignment, sitting
  // where the model's instructions belong.
  const aboutTheAssignment = AI_TASK_TYPES.filter((t) =>
    /auto-assigned|assigned from|on \d{4}-\d{2}-\d{2}|recommendation \(/i.test(DEFAULT_TASK_SYSTEM_PROMPTS[t] ?? ""));
  ok(aboutTheAssignment.length === 0,
    `no prompt is a note about the assignment instead of instructions (${JSON.stringify(aboutTheAssignment)})`);

  const distinct = new Set(AI_TASK_TYPES.map((t) => DEFAULT_TASK_SYSTEM_PROMPTS[t]));
  ok(distinct.size === AI_TASK_TYPES.length,
    `each task gets its own instructions rather than one prompt copied ${AI_TASK_TYPES.length} times (${distinct.size} distinct)`);

  // The four severity bands must actually differ from one another — they are
  // the same job at four stakes, and a copy-paste here would be invisible.
  const bands = ["threat_analysis_low", "threat_analysis_medium", "threat_analysis_high", "threat_analysis_critical"] as const;
  ok(new Set(bands.map((b) => DEFAULT_TASK_SYSTEM_PROMPTS[b])).size === 4,
    "the four threat-analysis severities are told different things");
}

// ── 2. A fresh tenant gets the full set ──────────────────────────────────────
console.log("\n2. out of the box, one enabled model configures every task");
{
  const plan = planDefaultTaskAssignments({ tenantId: T, models: [model()], existingTaskTypes: [] });
  ok(plan.length === AI_TASK_TYPES.length, `all ${AI_TASK_TYPES.length} tasks are assigned (${plan.length})`);
  ok(plan.every((p) => p.modelId === "m1"), "…to the enabled model");
  ok(plan.every((p) => p.isEnabled === true), "…enabled, so they actually route");
  ok(plan.every((p) => p.tenantId === T), "…scoped to the tenant they were planned for");
  ok(plan.every((p) => (p.systemPrompt ?? "").length >= 60), "…each carrying its own task's instructions");
  ok(new Set(plan.map((p) => p.taskType)).size === plan.length, "…with no task assigned twice");
}

// ── 3. An operator's decisions are never overwritten ─────────────────────────
console.log("\n3. a task the operator has already decided about is left alone");
{
  const already = ["triage", "report_generation"];
  const plan = planDefaultTaskAssignments({ tenantId: T, models: [model()], existingTaskTypes: already });
  ok(plan.length === AI_TASK_TYPES.length - already.length, `only the gaps are filled (${plan.length})`);
  ok(!plan.some((p) => already.includes(p.taskType)), "…and neither existing task is touched");

  // Every task already present -> nothing at all. This is what makes it safe to
  // run on every boot and on every discovery.
  const none = planDefaultTaskAssignments({ tenantId: T, models: [model()], existingTaskTypes: AI_TASK_TYPES });
  ok(none.length === 0, "a fully configured tenant is a no-op, so repeated runs never duplicate");

  // A row the operator DISABLED still counts as decided. Re-creating it would
  // silently switch routing back on for a task they had deliberately stopped.
  const disabled = planDefaultTaskAssignments({ tenantId: T, models: [model()], existingTaskTypes: ["triage"] });
  ok(!disabled.some((p) => p.taskType === "triage"),
    "a task whose only row is disabled is still left alone — seeding never re-enables what an operator switched off");
}

// ── 4. Only a model the tenant may actually use ──────────────────────────────
console.log("\n4. the model chosen is one this tenant is allowed to route to");
{
  ok(planDefaultTaskAssignments({ tenantId: T, models: [model({ isEnabled: false })], existingTaskTypes: [] }).length === 0,
    "a disabled model assigns nothing — an assignment pointing at it would route nowhere");

  ok(planDefaultTaskAssignments({ tenantId: T, models: [model({ tenantId: "someone-else" })], existingTaskTypes: [] }).length === 0,
    "another tenant's private model is never assigned");

  ok(planDefaultTaskAssignments({ tenantId: T, models: [], existingTaskTypes: [] }).length === 0,
    "no models at all is a no-op, not an error");

  // Ranking: priority ascending, 1 = best — the scale discovery writes.
  const picked = planDefaultTaskAssignments({
    tenantId: T,
    models: [model({ id: "worse", name: "b", priority: 9 }), model({ id: "better", name: "a", priority: 1 })],
    existingTaskTypes: [],
  });
  ok(picked.every((p) => p.modelId === "better"), "the best-ranked model wins, not whichever row came back first");

  const tie = planDefaultTaskAssignments({
    tenantId: T,
    models: [model({ id: "z", name: "zeta", priority: 3 }), model({ id: "a", name: "alpha", priority: 3 })],
    existingTaskTypes: [],
  });
  ok(tie.every((p) => p.modelId === "a"), "…and a tie breaks by name, so the result is reproducible between runs");

  // A tenant-owned model and a platform-wide one are both usable.
  const ownScoped = planDefaultTaskAssignments({
    tenantId: T, models: [model({ id: "own", tenantId: T, priority: 1 })], existingTaskTypes: [],
  });
  ok(ownScoped.length === AI_TASK_TYPES.length, "the tenant's own model is usable too, not only a platform-wide one");
}

// ── 5. It is actually wired to run ───────────────────────────────────────────
console.log("\n5. something calls it without an admin filling in a form");
{
  const index = readFileSync(join(ROOT, "server/index.ts"), "utf8");
  // A CALL, not merely the import. The first version of this assertion was
  // /ensureDefaultTaskAssignments/ and stayed green when the call was replaced
  // with a literal — it was matching the destructuring import one line above.
  ok(/ensureDefaultTaskAssignments\s*\(/.test(index),
    "startup CALLS the seeder — this is the whole 'out of the box' claim");
  ok(index.indexOf("autoDiscoverLocalAi") < index.indexOf("ensureDefaultTaskAssignments"),
    "…after discovery, which is what supplies the model to assign on a first boot");

  const routes = readFileSync(join(ROOT, "server/routes.ts"), "utf8");
  // The post-pull path lives in server/aiModelRegistration.ts since the
  // registration moved out of the progress GET and into the install job.
  const postPull = readFileSync(join(ROOT, "server/aiModelRegistration.ts"), "utf8");
  const seeds = (routes.match(/ensureDefaultTaskAssignments\s*\(/g) ?? []).length
    + (/seedTaskDefaults: \(tenantId\) => ensureDefaultTaskAssignments\(tenantId\)/.test(postPull) && /await steps\.seedTaskDefaults\(tenantId\)/.test(postPull) ? 1 : 0);
  ok(seeds >= 3,
    `every path that registers a model also assigns tasks (${seeds}/3: discover-local, probe-endpoint, post-pull)`);

  const feedback = readFileSync(join(ROOT, "server/aiFeedbackService.ts"), "utf8");
  ok(/DEFAULT_TASK_SYSTEM_PROMPTS/.test(feedback),
    "applying a harness recommendation writes the task's prompt…");
  ok(!/systemPrompt: `Auto-assigned from harness recommendation/.test(feedback),
    "…not a sentence about the assignment, which used to become the model's entire brief");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} task assignments auto-populate: ${passed} passed, ${failed} failed`);
if (failed) { console.log("Failures:\n  - " + fails.join("\n  - ")); process.exit(1); }
