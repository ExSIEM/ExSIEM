/**
 * A shared mutation.isPending disabled every row's action button, not just
 * the row actually in flight — the same defect class already fixed on
 * Agent Hub/Dark Web Monitoring (tasks #113/#114) and on Agents/Log
 * Sources/EDR Integrations (task #116), found eight more times across six
 * "content management" pages.
 *
 * WHAT THIS REPRODUCES. TanStack Query's `useMutation()` returns ONE
 * `isPending` flag shared by every call to that mutation's `.mutate()`,
 * however many distinct rows call it. A disabled condition that reads only
 * `mutation.isPending` is therefore true for the WHOLE list while any ONE
 * row's mutation is in flight, even though the underlying server call is a
 * genuinely independent per-item request.
 *
 *   - correlation-rules.tsx: deleting one rule disabled Delete on every
 *     other rule — the adjacent Backtest button on the SAME row already
 *     correctly scoped itself (`backtestMutation.variables === rule.id`),
 *     making the unscoped Delete a smoking-gun inconsistency rather than a
 *     deliberate choice.
 *   - integrations.tsx: testing OR deleting one connector disabled that
 *     same action for every other connector.
 *   - sigma-rules.tsx: deleting one imported Sigma rule disabled deleting
 *     every other one.
 *   - roles.tsx: deleting one custom role disabled deleting every other
 *     role; separately, terminating one active session in the sessions
 *     table disabled terminating every other session — an admin trying to
 *     kick multiple hijacked sessions during an incident could only
 *     terminate them one at a time, waiting on each PATCH to resolve.
 *   - agent-groups.tsx: deleting one agent group disabled deleting every
 *     other group.
 *   - ip-access-rules.tsx: toggling (Activate/Deactivate) OR deleting one
 *     IP access rule disabled that same action for every other rule — an
 *     analyst locking down access during an incident would see unrelated
 *     rows freeze mid-workflow.
 *
 * WHAT IT IS NOW. Every call site checks `mutation.variables === id` (a
 * bare id was passed to `.mutate()`) or `mutation.variables?.id === id`
 * (an object like `{ id, status }` was passed) alongside `.isPending` — the
 * same idiom already established by agent-hub.tsx, dark-web-monitoring.tsx,
 * and task #116's fixes, cited here as the working precedent this reuses
 * rather than invents.
 *
 * HOW IT IS CHECKED. Source pins only — no server route changed on any of
 * the six pages. One section per page; every fixed condition is pinned
 * individually so a partial revert on any one of the eight call sites is
 * caught, and each page's negative check only targets mutations that have
 * no legitimate same-named single-instance sibling elsewhere in the file
 * (create/update dialogs, which correctly stay bare since only one such
 * dialog is ever open at a time).
 *
 * Run: npx tsx tests/row-action-shared-pending-round2.test.ts   (no database)
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripCommentsUnlessProse } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== 1. correlation-rules.tsx — Delete is scoped to its own rule ===");
{
  const src = read("client/src/pages/correlation-rules.tsx");
  ok(/disabled=\{deleteMutation\.isPending && deleteMutation\.variables === rule\.id\}/.test(src),
    "delete's disabled condition is scoped to its own rule");
  ok(!/disabled=\{deleteMutation\.isPending\}/.test(src), "…the old fleet-wide condition is gone");
  // The backtest mutation now takes { ruleId | body, days } (an unsaved body
  // can be backtested too — tests/backtest-tester-and-engine-agree.test.ts), so
  // the per-row scope reads variables?.ruleId; the property pinned is the same.
  ok(/backtestMutation\.isPending && backtestMutation\.variables\?\.ruleId === rule\.id/.test(src),
    "…the sibling Backtest button on the same row was already correctly scoped (the precedent that made the unscoped Delete a clear bug, not a design choice)");
}

console.log("\n=== 2. integrations.tsx — Test and Delete are each scoped to their own connector ===");
{
  const src = read("client/src/pages/integrations.tsx");
  ok(/disabled=\{testMutation\.isPending && testMutation\.variables === integration\.id\}/.test(src),
    "test's disabled condition is scoped to its own connector");
  ok(!/disabled=\{testMutation\.isPending\}/.test(src), "…the old fleet-wide test condition is gone");
  ok(/disabled=\{deleteMutation\.isPending && deleteMutation\.variables === integration\.id\}/.test(src),
    "delete's disabled condition is scoped to its own connector");
  ok(!/disabled=\{deleteMutation\.isPending\}/.test(src), "…the old fleet-wide delete condition is gone");
}

console.log("\n=== 3. sigma-rules.tsx — Delete is scoped to its own rule ===");
{
  const src = read("client/src/pages/sigma-rules.tsx");
  ok(/disabled=\{deleteMutation\.isPending && deleteMutation\.variables === rule\.id\}/.test(src),
    "delete's disabled condition is scoped to its own sigma rule");
  ok(!/disabled=\{deleteMutation\.isPending\}/.test(src), "…the old fleet-wide condition is gone");
}

console.log("\n=== 4. roles.tsx — role Delete and session Terminate are each scoped to their own row ===");
{
  const src = read("client/src/pages/roles.tsx");
  ok(/disabled=\{deleteRoleMutation\.isPending && deleteRoleMutation\.variables === role\.id\}/.test(src),
    "role delete's disabled condition is scoped to its own role");
  ok(!/disabled=\{deleteRoleMutation\.isPending\}/.test(src), "…the old fleet-wide role-delete condition is gone");
  ok(/disabled=\{revokeSessionMutation\.isPending && revokeSessionMutation\.variables === session\.sessionId\}/.test(src),
    "session terminate's disabled condition is scoped to its own session — found independently while verifying this task's source survey, not in the original report");
  ok(!/disabled=\{revokeSessionMutation\.isPending\}/.test(src), "…the old fleet-wide terminate-session condition is gone");
}

console.log("\n=== 5. agent-groups.tsx — Delete is scoped to its own group ===");
{
  const src = read("client/src/pages/agent-groups.tsx");
  ok(/disabled=\{deleteMutation\.isPending && deleteMutation\.variables === g\.id\}/.test(src),
    "delete's disabled condition is scoped to its own agent group");
  ok(!/disabled=\{deleteMutation\.isPending\}/.test(src), "…the old fleet-wide condition is gone");
}

console.log("\n=== 6. ip-access-rules.tsx — Activate/Deactivate and Delete are each scoped to their own rule ===");
{
  const src = read("client/src/pages/ip-access-rules.tsx");
  ok(/disabled=\{toggleMutation\.isPending && toggleMutation\.variables\?\.id === rule\.id\}/.test(src),
    "toggle's disabled condition is scoped to its own rule (mutate() is called with {id,status}, not a bare id)");
  ok(!/disabled=\{toggleMutation\.isPending\}/.test(src), "…the old fleet-wide toggle condition is gone");
  ok(/disabled=\{deleteMutation\.isPending && deleteMutation\.variables === rule\.id\}/.test(src),
    "delete's disabled condition is scoped to its own rule");
  ok(!/disabled=\{deleteMutation\.isPending\}/.test(src), "…the old fleet-wide delete condition is gone");
}

console.log("\n=== 7. the fix follows the idiom already established here, not a new one ===");
{
  const agentHub = read("client/src/pages/agent-hub.tsx");
  const darkWeb = read("client/src/pages/dark-web-monitoring.tsx");
  ok(/rescan\.isPending && rescan\.variables\?\.id === r\.id/.test(agentHub),
    "agent-hub.tsx's rescan button (task #113) uses the same variables?.id-for-an-object-arg idiom ip-access-rules.tsx's toggleMutation now reuses");
  ok(/scanDomainMutation\.isPending && scanDomainMutation\.variables === domain\.id/.test(darkWeb),
    "dark-web-monitoring.tsx's scanDomainMutation (task #114) uses the same bare variables===id idiom this fix reuses for bare-id mutate() calls");
}

console.log(`\n${"═".repeat(60)}\n  row-action-shared-pending-round2: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
