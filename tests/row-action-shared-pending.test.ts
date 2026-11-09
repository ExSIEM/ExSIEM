/**
 * A shared mutation.isPending disabled/spun every row's action button, not
 * just the row actually in flight — on three more pages, after the same
 * defect was already fixed once on Agent Hub (task #113) and once more on
 * Dark Web Monitoring (task #114).
 *
 * WHAT THIS REPRODUCES. TanStack Query's `useMutation()` returns ONE
 * `isPending` flag shared by every call to that mutation's `.mutate()`,
 * however many distinct rows call it. A disabled/spinner condition that reads
 * only `mutation.isPending` is therefore true for the WHOLE list while any
 * ONE row's mutation is in flight, even though the underlying server call
 * (`/api/agents/:id/revoke`, `/api/siem/log-sources/:id/...`,
 * `/api/edr-collectors/:id/poll`) is a genuinely independent per-item POST.
 *
 *   - client/src/pages/agents.tsx: revoking one agent's access disabled
 *     "Revoke Access" on every OTHER active agent fleet-wide until the first
 *     POST resolved — no spinner at all, so there was also no indication
 *     which agent was actually being revoked. During an active incident,
 *     containing several compromised hosts was throttled to one at a time.
 *   - client/src/pages/log-sources.tsx: FIVE independent row actions
 *     (pause/resume, test, poll now, rotate token, delete) each shared their
 *     own mutation's isPending across every configured source — testing one
 *     source disabled testing every other, polling one disabled polling
 *     every other, and so on, each action bug-for-bug independent of the
 *     other four. The SAME file's separate Custom Parsers manager (a
 *     different component, further down the file, sharing the identifier
 *     `deleteMutation` by coincidence rather than by relation) had the
 *     identical bug a sixth time: deleting one custom parser disabled the
 *     delete button for every OTHER custom parser in the list.
 *   - client/src/pages/edr-integrations.tsx: polling one EDR/cloud connector
 *     disabled "Poll now" for every other configured connector.
 *
 * WHAT IT IS NOW. Every one of the eight call sites across the three pages
 * checks `mutation.variables === id` (the mutation was called with a bare
 * id string) or `mutation.variables?.id === id` (called with an object like
 * `{ id, status }`) alongside `.isPending` — the same idiom already
 * established by agent-hub.tsx's rescan button (`rescan.variables?.id`) and
 * dark-web-monitoring.tsx's scanDomainMutation (`variables === domain.id`),
 * cited here as the working precedent this fix follows rather than invents.
 *
 * HOW IT IS CHECKED. Source pins only — no server route changed on any of
 * the three pages. One section per page; every fixed condition is pinned
 * individually (not just "the mutation is used somewhere with variables")
 * so a partial revert on any one of the eight call sites is caught.
 *
 * Run: npx tsx tests/row-action-shared-pending.test.ts   (no database)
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

console.log("\n=== 1. agents.tsx — Revoke Access is scoped to its own row ===");
{
  const src = read("client/src/pages/agents.tsx");
  ok(/revokePending=\{revokeAgentMutation\.isPending && revokeAgentMutation\.variables === agent\.id\}/.test(src),
    "revokePending is scoped to the agent actually being revoked");
  ok(!/revokePending=\{revokeAgentMutation\.isPending\}/.test(src),
    "…the old fleet-wide condition (no .variables check) is gone");
}

console.log("\n=== 2. log-sources.tsx — five row actions, each scoped to its own row ===");
{
  const src = read("client/src/pages/log-sources.tsx");

  ok((src.match(/statusMutation\.isPending && statusMutation\.variables\?\.id === source\.id/g) ?? []).length === 2,
    "pause AND resume both check statusMutation.variables?.id (mutate() is called with {id,status}, not a bare id)");
  ok(!/disabled=\{statusMutation\.isPending\}/.test(src), "…the old bare statusMutation.isPending disabled condition is gone");

  ok(/disabled=\{testMutation\.isPending && testMutation\.variables === source\.id\}/.test(src),
    "test event's disabled condition is scoped to its own source");
  ok(/\{testMutation\.isPending && testMutation\.variables === source\.id \? \(/.test(src),
    "…and so is its spinner — a DIFFERENT source's test no longer spins this one's icon");

  ok(/disabled=\{\(pollNowMutation\.isPending && pollNowMutation\.variables === source\.id\) \|\| !isAdmin\}/.test(src),
    "poll now's disabled condition is scoped to its own source, the admin-role gate untouched");
  ok(/\{pollNowMutation\.isPending && pollNowMutation\.variables === source\.id \? \(/.test(src),
    "…and its spinner too");

  ok(/disabled=\{rotateTokenMutation\.isPending && rotateTokenMutation\.variables === source\.id\}/.test(src),
    "rotate token's disabled condition is scoped to its own source");

  ok(/disabled=\{deleteMutation\.isPending && deleteMutation\.variables === source\.id\}/.test(src),
    "delete's disabled condition is scoped to its own source");

  ok(/disabled=\{deleteMutation\.isPending && deleteMutation\.variables === p\.id\}/.test(src),
    "…and the SEPARATE Custom Parsers manager further down the same file, whose own deleteMutation shares the name by coincidence, is scoped to its own parser too — the same bug, a sixth time, in a component the fix's first pass had not looked at");

  // testMutation and deleteMutation are each ALSO the name of an unrelated,
  // correctly-single-instance mutation elsewhere in this same file (the
  // Custom Parsers create/edit form's own "Test Parser" button has no other
  // rows to disable, so its bare `disabled={testMutation.isPending}` is
  // right and must NOT be asserted away here) — checked by name collision,
  // not by blast radius, so only the two unambiguous ones are checked bare.
  ok(!/disabled=\{pollNowMutation\.isPending \|\| !isAdmin\}/.test(src) &&
     !/disabled=\{rotateTokenMutation\.isPending\}/.test(src),
    "…the two old fleet-wide conditions with no same-named legitimate single-instance sibling are gone outright");
}

console.log("\n=== 3. edr-integrations.tsx — Poll now is scoped to its own connector ===");
{
  const src = read("client/src/pages/edr-integrations.tsx");
  ok(/disabled=\{pollMut\.isPending && pollMut\.variables === c\.id\}/.test(src),
    "poll now's disabled condition is scoped to its own connector");
  ok(!/disabled=\{pollMut\.isPending\}/.test(src), "…the old fleet-wide condition is gone");
}

console.log("\n=== 4. the fix follows an idiom already established here, not a new one ===");
{
  const agentHub = read("client/src/pages/agent-hub.tsx");
  const darkWeb = read("client/src/pages/dark-web-monitoring.tsx");
  ok(/rescan\.isPending && rescan\.variables\?\.id === r\.id/.test(agentHub),
    "agent-hub.tsx's rescan button (task #113) uses the same variables?.id-for-an-object-arg idiom log-sources.tsx's statusMutation now reuses");
  ok(/scanDomainMutation\.isPending && scanDomainMutation\.variables === domain\.id/.test(darkWeb),
    "dark-web-monitoring.tsx's scanDomainMutation (task #114) uses the same bare variables===id idiom this fix reuses for bare-id mutate() calls");
}

console.log(`\n${"═".repeat(60)}\n  row-action-shared-pending: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
