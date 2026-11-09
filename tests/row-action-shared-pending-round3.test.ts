/**
 * A shared mutation.isPending disabled every row's action button, not just
 * the row actually in flight — the class fixed on Agent Hub / Dark Web
 * Monitoring (#113/#114), Agents / Log Sources / EDR (#116), six content
 * pages (#118) and SOAR (#121) — found 27 more times across eleven pages the
 * sweep had not reached, two of them on the pages an analyst lives in.
 *
 * WHAT THIS REPRODUCES. TanStack Query's useMutation() returns ONE
 * `isPending` for every `.mutate()` call, however many rows call it. A
 * disabled condition that reads only `mutation.isPending` is true for the
 * WHOLE list while any one row is in flight.
 *
 *   - ueba.tsx anomalies: AI Triage is a synchronous LLM call — seconds to
 *     tens of seconds — and one click disabled AI Triage on every anomaly
 *     with no indication which one was running; Investigate / Resolve
 *     (updateAnomalyMutation) and False Positive / Confirm (feedbackMutation)
 *     froze fleet-wide the same way.
 *   - siem-alerts.tsx rows: Acknowledge froze every row during an alert
 *     storm, when rapid acknowledgement is the job; Resolve / False
 *     Positive / Escalate likewise. Two more defects on the same mutation:
 *     resolveMutation.onSuccess closed the Alert Details dialog even when
 *     the alert resolved inline was not the one the dialog showed, and the
 *     False Positive action toasted "Alert resolved".
 *   - deception.tsx: the per-trap Activate switch, Test and Delete, and the
 *     per-token Delete.
 *   - assets.tsx: per-asset and per-segment Delete.
 *   - data-export.tsx: per-webhook and per-OTLP-drain Delete.
 *   - scheduled-reports.tsx: per-schedule Run now and Delete.
 *   - ioc-management.tsx: per-MISP-config Test and Sync.
 *   - entity-profiling.tsx: the four status buttons on each profile row.
 *   - supply-chain.tsx: per-allowlist-entry Remove.
 *   - ai-task-assignments.tsx: per-assignment Delete.
 *   - artifacts.tsx: per-artifact Delete.
 *
 * DID NOT REPRODUCE. attack-chains.tsx's Dismiss (candidate :507) reads a
 * bare isPending, but its dismissMutation is declared INSIDE the
 * single-instance ChainDetailDialog, so the flag is already per chain. It
 * is left as it is and pinned below so the next sweep does not "fix" it.
 *
 * WHAT IT IS NOW. Every row condition also checks the mutation's variables
 * against the row: `variables === id` (a bare id was passed) or
 * `variables?.id === id` / `variables?.alertId === id` (an object was
 * passed) — the idiom the earlier rounds established.
 *
 * HOW IT IS CHECKED. Source pins, one per fixed condition, so a partial
 * revert of any one site is caught; each page's negative check targets only
 * the row form (create/update dialogs correctly stay bare — one is open at a
 * time). The SIEM Alerts onSuccess is pinned for both the toast and the
 * guarded dialog close.
 *
 * Run: npx tsx tests/row-action-shared-pending-round3.test.ts   (no database)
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
const count = (src: string, re: RegExp) => (src.match(re) ?? []).length;

console.log("\n=== 1. ueba.tsx — AI Triage, Investigate/Resolve, False Positive/Confirm are scoped to their own anomaly ===");
{
  const src = read("client/src/pages/ueba.tsx");
  ok(/disabled=\{!canAct \|\| \(triageMutation\.isPending && triageMutation\.variables === anomaly\.id\)\}/.test(src),
    "AI Triage is disabled only on the anomaly whose triage is running");
  ok(count(src, /disabled=\{!canAct \|\| \(updateAnomalyMutation\.isPending && updateAnomalyMutation\.variables\?\.id === anomaly\.id\)\}/g) === 3,
    "Investigate, Resolve and the confirmed-state action (3 sites) are each scoped to their own anomaly");
  ok(count(src, /disabled=\{!canAct \|\| \(feedbackMutation\.isPending && feedbackMutation\.variables\?\.id === anomaly\.id\)\}/g) === 3,
    "False Positive ×2 and Confirm (3 sites) are each scoped to their own anomaly");
  ok(!/disabled=\{!canAct \|\| (triageMutation|updateAnomalyMutation|feedbackMutation)\.isPending\}/.test(src),
    "…no anomaly action reads the bare fleet-wide flag");
}

console.log("\n=== 2. siem-alerts.tsx — row actions scoped, false-positive toast honest, dialog close guarded ===");
{
  const src = read("client/src/pages/siem-alerts.tsx");
  ok(/onClick=\{\(\) => acknowledgeMutation\.mutate\(alert\.id\)\}\s*disabled=\{acknowledgeMutation\.isPending && acknowledgeMutation\.variables === alert\.id\}/.test(src),
    "Acknowledge is disabled only on the alert being acknowledged");
  ok(/isFalsePositive: false \}\)\}\s*disabled=\{resolveMutation\.isPending && resolveMutation\.variables\?\.alertId === alert\.id\}/.test(src),
    "Resolve is scoped to its own alert");
  ok(/isFalsePositive: true \}\)\}\s*disabled=\{resolveMutation\.isPending && resolveMutation\.variables\?\.alertId === alert\.id\}/.test(src),
    "False Positive is scoped to its own alert");
  // Escalate opens a target picker now (the literal 'security-team' it used to
  // send was a users.id foreign-key violation — tests/alert-escalate-reaches-a-user.test.ts);
  // the row's button is still disabled only for the alert being escalated.
  ok(/onClick=\{\(\) => openEscalate\(alert\)\}\s*disabled=\{escalateMutation\.isPending && escalateMutation\.variables\?\.alertId === alert\.id\}/.test(src),
    "Escalate is scoped to its own alert");
  ok(!/onClick=\{\(\) => acknowledgeMutation\.mutate\(alert\.id\)\}\s*disabled=\{acknowledgeMutation\.isPending\}/.test(src)
    && !/alertId: alert\.id[^\n]*\}\)\}\s*disabled=\{(resolveMutation|escalateMutation)\.isPending\}/.test(src),
    "…no row action reads the bare fleet-wide flag (the single details dialog's buttons may)");
  ok(/onSuccess: \(_data, vars\) => \{[\s\S]*?toast\(vars\.isFalsePositive\s*\? \{ title: "Marked as false positive"/.test(src),
    "resolving as a false positive says so — it is not toasted as \"Alert resolved\"");
  ok(/if \(selectedAlert\?\.id === vars\.alertId\) setIsDetailOpen\(false\);/.test(src),
    "the details dialog closes only when the alert it shows is the one resolved");
  ok(!/toast\(\{ title: "Alert resolved", description: "The alert has been resolved\." \}\);\s*setIsDetailOpen\(false\);/.test(src),
    "…the unconditional close after the one-size toast is gone");
}

console.log("\n=== 3. deception.tsx — per-trap Activate/Test/Delete and per-token Delete ===");
{
  const src = read("client/src/pages/deception.tsx");
  ok(/onCheckedChange=\{\(\) => handleToggleActive\(hp\)\}\s*disabled=\{updateTrapMutation\.isPending && updateTrapMutation\.variables\?\.id === hp\.id\}/.test(src),
    "the Activate switch is disabled only on the trap being updated");
  ok(/disabled=\{testTrapMutation\.isPending && testTrapMutation\.variables === hp\.id\}/.test(src), "Test is scoped to its own trap");
  ok(/disabled=\{deleteTrapMutation\.isPending && deleteTrapMutation\.variables === hp\.id\}/.test(src), "Delete is scoped to its own trap");
  ok(/disabled=\{deleteTokenMutation\.isPending && deleteTokenMutation\.variables === token\.id\}/.test(src), "token Delete is scoped to its own token");
  ok(!/disabled=\{(testTrapMutation|deleteTrapMutation|deleteTokenMutation)\.isPending\}/.test(src)
    && !/handleToggleActive\(hp\)\}\s*disabled=\{updateTrapMutation\.isPending\}/.test(src),
    "…none of the four row actions reads the bare flag (the edit dialog's Save correctly still does)");
}

console.log("\n=== 4. assets.tsx — per-asset and per-segment Delete ===");
{
  const src = read("client/src/pages/assets.tsx");
  ok(/disabled=\{deleteAssetMutation\.isPending && deleteAssetMutation\.variables === asset\.id\}/.test(src), "asset Delete is scoped to its own asset");
  ok(/disabled=\{deleteSegmentMutation\.isPending && deleteSegmentMutation\.variables === segment\.id\}/.test(src), "segment Delete is scoped to its own segment");
  ok(!/disabled=\{(deleteAssetMutation|deleteSegmentMutation)\.isPending\}/.test(src), "…the bare flags are gone");
}

console.log("\n=== 5. data-export.tsx — per-webhook and per-drain Delete ===");
{
  const src = read("client/src/pages/data-export.tsx");
  // The click now asks first (deletes-ask-first); the scoping is the same.
  ok(/onClick=\{\(\) => \{ if \(confirm\(`Delete webhook "\$\{wh\.name\}"\? This cannot be undone\.`\)\) deleteMutation\.mutate\(wh\.id\); \}\}\s*disabled=\{deleteMutation\.isPending && deleteMutation\.variables === wh\.id\}/.test(src),
    "webhook Delete is scoped to its own webhook");
  ok(/onClick=\{\(\) => \{ if \(confirm\(`Delete OTLP drain "\$\{d\.name\}"\? This cannot be undone\.`\)\) deleteMutation\.mutate\(d\.id\); \}\} disabled=\{deleteMutation\.isPending && deleteMutation\.variables === d\.id\}/.test(src),
    "OTLP drain Delete is scoped to its own drain");
  ok(!/mutate\((wh|d)\.id\)\}\s*disabled=\{deleteMutation\.isPending\}/.test(src), "…the bare row flags are gone (the HEC panel's single Delete correctly stays)");
}

console.log("\n=== 6. scheduled-reports.tsx — per-schedule Run now and Delete ===");
{
  const src = read("client/src/pages/scheduled-reports.tsx");
  ok(/disabled=\{runNowMutation\.isPending && runNowMutation\.variables === sched\.id\}/.test(src), "Run now is scoped to its own schedule");
  ok(/disabled=\{deleteMutation\.isPending && deleteMutation\.variables === sched\.id\}/.test(src), "Delete is scoped to its own schedule");
  ok(!/disabled=\{(runNowMutation|deleteMutation)\.isPending\}/.test(src), "…the bare flags are gone");
}

console.log("\n=== 7. ioc-management.tsx — per-MISP-config Test and Sync ===");
{
  const src = read("client/src/pages/ioc-management.tsx");
  ok(/disabled=\{testMispMutation\.isPending && testMispMutation\.variables === config\.id\}/.test(src), "Test is scoped to its own MISP config");
  ok(/disabled=\{syncMispMutation\.isPending && syncMispMutation\.variables === config\.id\}/.test(src), "Sync is scoped to its own MISP config");
  ok(!/disabled=\{(testMispMutation|syncMispMutation)\.isPending\}/.test(src), "…the bare flags are gone");
}

console.log("\n=== 8. entity-profiling.tsx — the status buttons on each profile row ===");
{
  const src = read("client/src/pages/entity-profiling.tsx");
  ok(/disabled=\{\(updateStatusMutation\.isPending && updateStatusMutation\.variables\?\.id === profile\.id\) \|\| !canWrite\}/.test(src),
    "a profile's status buttons are disabled only while THAT profile's update is in flight");
  ok(!/disabled=\{updateStatusMutation\.isPending \|\| !canWrite\}/.test(src), "…the bare flag is gone");
}

console.log("\n=== 9. supply-chain.tsx, ai-task-assignments.tsx, artifacts.tsx — one row action each ===");
{
  const sc = read("client/src/pages/supply-chain.tsx");
  ok(/disabled=\{removeAllowlistMutation\.isPending && removeAllowlistMutation\.variables === entry\.id\}/.test(sc) && !/disabled=\{removeAllowlistMutation\.isPending\}/.test(sc),
    "supply-chain: allowlist Remove is scoped to its own entry");
  const ai = read("client/src/pages/ai-task-assignments.tsx");
  ok(/disabled=\{deleteMutation\.isPending && deleteMutation\.variables === assignment\.id\}/.test(ai) && !/disabled=\{deleteMutation\.isPending\}/.test(ai),
    "ai-task-assignments: Delete is scoped to its own assignment");
  const ar = read("client/src/pages/artifacts.tsx");
  ok(/disabled=\{deleteArtifactMutation\.isPending && deleteArtifactMutation\.variables === artifact\.id\}/.test(ar) && !/disabled=\{deleteArtifactMutation\.isPending\}/.test(ar),
    "artifacts: Delete is scoped to its own artifact");
}

console.log("\n=== 10. attack-chains.tsx — Dismiss did not reproduce: its mutation is per dialog, not shared ===");
{
  const src = read("client/src/pages/attack-chains.tsx");
  const dlg = src.indexOf("function ChainDetailDialog(");
  const page = src.indexOf("export default function AttackChains(");
  const mut = src.indexOf("const dismissMutation = useMutation(");
  ok(dlg > 0 && page > dlg && mut > dlg && mut < page,
    "dismissMutation is declared inside the single-instance ChainDetailDialog, so its isPending is already per chain — left bare on purpose");
}

console.log(`\n${"═".repeat(60)}\n  row-action-shared-pending-round3: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
