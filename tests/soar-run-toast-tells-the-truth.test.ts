/**
 * SOAR Playbooks: "Run" on an approval-gated playbook must not say "execution
 * has been started" — nothing has run, and nothing will until a DIFFERENT
 * analyst approves it.
 *
 * WHAT THIS REPRODUCES. POST /api/soar/playbooks/:id/execute has two answers:
 * an immediate 202 "Playbook execution started", or — when the playbook
 * requiresApproval, which every AI draft with containment steps is forced to
 * be — a 201 with a waiting_approval execution row and "Execution queued
 * pending approval" (server/routes.ts). client/src/pages/soar-playbooks.tsx's
 * executeMutation.onSuccess ignored the body and toasted "Playbook Triggered
 * — Playbook execution has been started" for both. An analyst who clicked Run
 * on host isolation during an incident read that the host was being contained
 * while the run sat in a queue no one had seen yet. case-detail.tsx's run
 * dialog already branched its toast; the SOAR page — where playbooks are
 * actually run from — did not.
 *
 * Same page, same defect class as tasks #113/#114/#116/#118: the Run button
 * read a bare executeMutation.isPending, so running one playbook disabled Run
 * on every other; Approve/Reject read a bare approvalMutation.isPending, so
 * approving one queued run disabled both buttons on every other queued run.
 *
 * WHAT IT IS NOW. onSuccess branches on the server's own signal
 * (data.status === "waiting_approval") and says, in words, that nothing has
 * run yet and who has to act; the three row buttons are scoped to their row.
 *
 * HOW IT IS CHECKED. Source pins on the page, on the server contract the page
 * now relies on, and on the case-detail precedent.
 *
 * Run: npx tsx tests/soar-run-toast-tells-the-truth.test.ts   (no database)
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

console.log("\n=== 1. the Run toast branches on what the server actually did ===");
{
  const src = read("client/src/pages/soar-playbooks.tsx");
  const onSuccess = src.slice(src.indexOf("const executeMutation = useMutation("), src.indexOf("const approvalMutation = useMutation("));
  ok(onSuccess.length > 0, "executeMutation is defined before approvalMutation (the slice below is the right block)");
  ok(/onSuccess: \(data: any\) => \{/.test(onSuccess), "onSuccess reads the response instead of ignoring it");
  ok(/if \(data\?\.status === "waiting_approval"\) \{/.test(onSuccess),
    "…and branches on the server's own waiting_approval status, not on a client-side guess");
  ok(/title: "Playbook queued — awaiting approval"/.test(onSuccess) && /Nothing has run yet\. A different analyst must approve it/.test(onSuccess),
    "…the queued toast says nothing has run and that a DIFFERENT analyst must approve");
  ok(/\} else \{\s*toast\(\{ title: "Playbook Triggered", description: "Playbook execution has been started" \}\);/.test(onSuccess),
    "…and \"has been started\" is only ever said on the immediate-run path");
  ok(!/onSuccess: \(\) => \{\s*toast\(\{ title: "Playbook Triggered"/.test(onSuccess),
    "…the old unconditional \"started\" toast is gone");
}

console.log("\n=== 2. the page's row buttons are scoped to their own row ===");
{
  const src = read("client/src/pages/soar-playbooks.tsx");
  ok(/disabled=\{!playbook\.isEnabled \|\| \(executeMutation\.isPending && executeMutation\.variables === playbook\.id\)\}/.test(src),
    "Run is disabled only for the playbook actually running (the enabled-gate untouched)");
  ok(!/disabled=\{!playbook\.isEnabled \|\| executeMutation\.isPending\}/.test(src), "…the old fleet-wide Run condition is gone");
  ok((src.match(/disabled=\{approvalMutation\.isPending && approvalMutation\.variables\?\.id === execution\.id\}/g) ?? []).length === 2,
    "Approve AND Reject are each scoped to the queued run they sit on (mutate() is called with {id,status})");
  ok(!/disabled=\{approvalMutation\.isPending\}/.test(src), "…the old fleet-wide Approve/Reject condition is gone");
}

console.log("\n=== 3. the server contract the toast relies on, and the precedent ===");
{
  const routes = read("server/routes.ts");
  const exec = routes.slice(routes.indexOf('if ((playbook as any).requiresApproval) {'), routes.indexOf('if ((playbook as any).requiresApproval) {') + 1600);
  ok(/status: "waiting_approval",/.test(exec) && /return res\.status\(201\)\.json\(\{ \.\.\.execution, message: "Execution queued pending approval" \}\);/.test(exec),
    "an approval-gated execute answers 201 with the waiting_approval row — the status the client branches on is in the body");
  ok(/res\.status\(202\)\.json\(\{ message: "Playbook execution started", playbookId: req\.params\.id \}\);/.test(routes),
    "…and only the immediate path says \"started\"");
  const cd = read("client/src/pages/case-detail.tsx");
  const cdRun = cd.slice(cd.indexOf("const runMutation = useMutation("), cd.indexOf("setPlaybookId(\"\");", cd.indexOf("const runMutation = useMutation(")));
  ok(/onSuccess: \(data: any\) => \{/.test(cdRun) && /toast\(data\?\.status === "waiting_approval"\s*\? \{ title: "Playbook queued — awaiting approval", description: "Nothing has run yet\. A different analyst must approve it under Executions before any action fires\." \}\s*: \{ title: "Playbook execution started" \}\);/.test(cdRun),
    "case-detail's run dialog branches on the response's waiting_approval status too, with the same words");
  ok(!/selected\?\.requiresApproval\s*\?/.test(cd), "…not on the cached playbook's requiresApproval (stale since the dialog opened)");
}

console.log(`\n${"═".repeat(60)}\n  soar-run-toast-tells-the-truth: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
