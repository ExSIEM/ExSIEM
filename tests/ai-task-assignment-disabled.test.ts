/**
 * A DISABLED AI task assignment must stop routing inference to its model.
 *
 * `getClientForTask` selected the assignment like this:
 *
 *     const assignments = await storage.getAiTaskAssignments(tenantId, actualTask);
 *     const assignment = assignments.sort((a, b) => (a.priority || 999) - (b.priority || 999))[0];
 *     …
 *     if (model && modelTenantOk && modelUserOk && model.isEnabled && …)
 *
 * `model.isEnabled` was checked; `assignment.isEnabled` never was. And
 * `DatabaseStorage.getAiTaskAssignments` does not filter it either — only the
 * `MemStorage` twin did (`if (!a.isEnabled) return false;`), which is precisely why
 * the gap was invisible to the unit tests that run against MemStorage.
 *
 * The column exists and is settable: `shared/schema.ts` declares
 * `isEnabled: boolean("is_enabled").default(true).notNull()`, and
 * `PATCH /api/siem/ai-task-assignments/:id` accepts and persists
 * `{"isEnabled": false}`.
 *
 * Failure scenario: an admin must stop sending `threat_analysis_critical` prompts
 * to a third-party cloud model — a data-residency incident, or the provider key was
 * compromised — and toggles the assignment off rather than deleting it. The API
 * returns `isEnabled: false` and the UI shows it disabled, but selection is
 * `sort(by priority)[0]`, so a DISABLED priority-1 row keeps SHADOWING an enabled
 * priority-2 row for the same task. Every subsequent
 * `aiModelProvider.chat({ taskType })` — agenticAI, autonomousInvestigator,
 * incidentNarrativeEngine, /api/ai-analyst/investigate — keeps shipping offence and
 * log content to the model the operator believes is switched off.
 *
 * Fixed at the CONSUMER, not in storage. `productionSiem.ts` routes the admin list
 * (`GET …/ai-task-assignments`) and the by-id lookup through the SAME
 * `storage.getAiTaskAssignments`, so filtering there would make a disabled
 * assignment invisible and impossible to re-enable. `MemStorage` is aligned to the
 * DB behaviour (return everything) so the two can no longer diverge and hide this
 * class of bug again.
 *
 * Usage: npx tsx tests/ai-task-assignment-disabled.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = join(__dirname, "..");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const prov = readFileSync(join(root, "server", "aiModelProvider.ts"), "utf8");
const store = readFileSync(join(root, "server", "storage.ts"), "utf8");
const psiem = readFileSync(join(root, "server", "routes", "productionSiem.ts"), "utf8");
const schema = readFileSync(join(root, "shared", "schema.ts"), "utf8");

console.log("\n=== the inference path filters disabled assignments ===");
ok(/\.filter\(\(a: any\) => a\?\.isEnabled !== false\)/.test(prov),
  "getClientForTask filters out assignments whose own isEnabled is false");
const sel = prov.slice(prov.indexOf("const assignments = (await storage.getAiTaskAssignments"), prov.indexOf("const modelTenantOk"));
ok(sel.length > 100, "located the selection block");
ok(sel.indexOf("isEnabled !== false") < sel.indexOf("sort((a, b) => (a.priority"),
  "…BEFORE the priority sort, so a disabled priority-1 row cannot shadow an enabled priority-2 one");
ok(/a\?\.isEnabled !== false/.test(prov),
  "a legacy null counts as enabled (the column defaults true) rather than silently disabling a route");

console.log("\n=== storage still returns disabled rows, so they stay manageable ===");
const dbFn = store.slice(store.indexOf("async getAiTaskAssignments(tenantId: string, taskType?: string): Promise<any[]>"),
                         store.indexOf("async getAiTaskAssignment(id: string): Promise<any>"));
ok(dbFn.length > 100, "located DatabaseStorage.getAiTaskAssignments");
ok(!/isEnabled/.test(dbFn),
  "DatabaseStorage does not filter isEnabled — the admin list and by-id routes share this method");
const memFn = store.slice(store.indexOf("async getAiTaskAssignments(tenantId: string, taskType?: string): Promise<AiTaskAssignment[]>"),
                          store.indexOf("async getAiTaskAssignment(id: string): Promise<AiTaskAssignment | undefined>"));
ok(memFn.length > 100, "located MemStorage.getAiTaskAssignments");
ok(!/if \(!a\.isEnabled\) return false;/.test(memFn),
  "MemStorage no longer filters isEnabled either — the divergence that hid this bug from unit tests is gone");

console.log("\n=== the admin surface that must keep seeing disabled rows ===");
ok(/aiModelProvider\.getTaskAssignments\(tenantId\)/.test(psiem),
  "productionSiem lists assignments through the same storage method");
ok((psiem.match(/getTaskAssignments\(tenantId\)/g) || []).length >= 2,
  "…and also resolves one by id through it (a disabled row must remain re-enablable)");
ok(/isEnabled: boolean\("is_enabled"\)\.default\(true\)\.notNull\(\)/.test(schema),
  "the assignment's isEnabled column is real, defaults true, and is not nullable");

console.log("\n=== behavioural: the shipped selection rule ===");
// Re-implement the shipped expression and drive it — the surrounding function is
// network/DB-bound, but the selection itself is pure.
function pick(rows: Array<{ id: string; priority?: number; isEnabled?: boolean | null }>) {
  const enabled = rows.filter((a: any) => a?.isEnabled !== false);
  if (enabled.length === 0) return null;
  return enabled.sort((a, b) => (a.priority || 999) - (b.priority || 999))[0];
}

// THE HEADLINE: a disabled priority-1 row must not shadow an enabled priority-2 one.
{
  const chosen = pick([
    { id: "cloud-model-assignment", priority: 1, isEnabled: false },
    { id: "onprem-assignment", priority: 2, isEnabled: true },
  ]);
  ok(chosen?.id === "onprem-assignment",
    "a DISABLED priority-1 assignment no longer shadows the enabled priority-2 one");
}
{
  const chosen = pick([{ id: "only", priority: 1, isEnabled: false }]);
  ok(chosen === null,
    "with every assignment disabled, no assignment is selected — the caller falls through to its fallback");
}
{
  const chosen = pick([
    { id: "b", priority: 2, isEnabled: true },
    { id: "a", priority: 1, isEnabled: true },
  ]);
  ok(chosen?.id === "a", "priority ordering is unchanged for enabled assignments");
}
{
  const chosen = pick([{ id: "legacy", priority: 1 }, { id: "other", priority: 2, isEnabled: true }]);
  ok(chosen?.id === "legacy", "an assignment with isEnabled undefined is treated as ENABLED (no silent outage)");
}
{
  const chosen = pick([{ id: "legacy-null", priority: 1, isEnabled: null }, { id: "other", priority: 2, isEnabled: true }]);
  ok(chosen?.id === "legacy-null", "…and so is an explicit null");
}
{
  const chosen = pick([
    { id: "d1", priority: 1, isEnabled: false },
    { id: "d2", priority: 2, isEnabled: false },
    { id: "e3", priority: 3, isEnabled: true },
  ]);
  ok(chosen?.id === "e3", "multiple disabled rows are all skipped, in priority order");
}
ok(pick([]) === null, "no assignments at all → nothing selected");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
