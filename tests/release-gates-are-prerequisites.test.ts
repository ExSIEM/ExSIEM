/**
 * Every workflow that gates a release is actually asked about before one is cut.
 *
 * WHY THIS EXISTS
 * ===============
 * `platform-gates.yml` was added in 2.1339.0 and runs real work: the Windows
 * single-executable build, the SYSTEM scheduled task it registers, the install
 * directory's DACL read back with `icacls`, the generated PowerShell under
 * Windows PowerShell's own parser, `log show` on macOS, a launchd plist through
 * `plutil`. Linux cannot establish any of it.
 *
 * `release.yml` never asked. It triggered on the completion of one workflow
 * named `CI`, and its exact-SHA proof queried `ci.yml` alone; the shipped
 * ruleset's required contexts listed eight `ci.yml` jobs and neither platform
 * job. So a release could publish while the only lane that exercises the
 * privileged Windows agent was still running, or red — reported as M-11, and
 * the same audit's H-02 (a caller-controlled elevated install path, Windows
 * only) is what that lane is for.
 *
 * THE PROPERTY THAT MUST SURVIVE THE FIX
 * ======================================
 * platform-gates.yml runs on EVERY branch, deliberately: ci.yml runs only on
 * push-to-main and pull requests, and a lane that can only be watched after a
 * merge is a lane nobody watches before one. Folding the jobs into ci.yml would
 * have made them a release prerequisite by losing that. So the gating is done
 * the other way round — release.yml proves a successful push-triggered platform
 * run for the exact candidate commit, and waits for it rather than racing it —
 * and this gate pins BOTH halves, so a later round cannot buy the requirement
 * back by narrowing the triggers.
 *
 * DISCOVERED, NOT LISTED. The set of release-gating workflows is derived from
 * the ruleset's required contexts: whatever a workflow must pass to reach main
 * is what a release must prove for the commit it publishes. Add a ninth
 * required context tomorrow and this turns red until release.yml asks about it.
 *
 * Run: npx tsx tests/release-gates-are-prerequisites.test.ts    (no database)
 */
import { load as loadYaml } from "js-yaml";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: boolean, msg: string) => {
  if (c) { passed++; console.log(`  ✅ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ❌ ${msg}`); }
};

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const WF_DIR = join(ROOT, ".github", "workflows");
const read = (f: string) => readFileSync(join(WF_DIR, f), "utf8");
const relSrc = read("release.yml");
const relDoc: any = loadYaml(relSrc);
const ruleset = JSON.parse(readFileSync(join(ROOT, ".github", "rulesets", "main-ci-gate.json"), "utf8"));

interface Step { name?: string; uses?: string; run?: string; if?: string }
interface Job { name?: string; "runs-on"?: string; steps?: Step[] }

/** Which workflow file declares the job that reports a given check context? */
function workflowForContext(context: string): string | null {
  for (const f of readdirSync(WF_DIR).filter((f) => /\.ya?ml$/.test(f))) {
    let doc: any;
    try { doc = loadYaml(read(f)); } catch { continue; }
    for (const [key, job] of Object.entries((doc?.jobs ?? {}) as Record<string, Job>)) {
      // GitHub reports a job by its `name:` when it has one, else by its key.
      // A matrix job's name carries the matrix expression, so compare on the
      // literal prefix before any `${{`.
      const template = String(job?.name ?? key);
      const reported = template.split("${{")[0].trim();
      if (reported === context || key === context) return f;
      // A matrix job reports one context PER matrix value — fresh-db-smoke.yml
      // reports "fresh-db-smoke (PostgreSQL 16)" and "(PostgreSQL 18)" — so
      // expand `${{ matrix.<k> }}` over a one-dimensional matrix exactly.
      const m = /\$\{\{\s*matrix\.([A-Za-z0-9_-]+)\s*\}\}/.exec(template);
      const values = m ? (job as any)?.strategy?.matrix?.[m[1]] : null;
      if (m && Array.isArray(values) && values.some((v: unknown) => template.replace(m[0], String(v)) === context)) return f;
    }
  }
  return null;
}

const requiredContexts: string[] = (ruleset.rules ?? [])
  .filter((r: any) => r.type === "required_status_checks")
  .flatMap((r: any) => (r.parameters?.required_status_checks ?? []).map((c: any) => c.context));

console.log("\n══ which workflows must pass to reach the default branch ══");
{
  ok(requiredContexts.length >= 8, `the ruleset requires ${requiredContexts.length} status check(s)`);
  const unresolved = requiredContexts.filter((c) => !workflowForContext(c));
  ok(unresolved.length === 0,
    `every required context names a job that exists in .github/workflows (unmatched: ${unresolved.join(", ") || "none"}) — a required check nothing produces blocks main forever, and a renamed job produces exactly that`);
}

const gatingWorkflows = [...new Set(requiredContexts.map(workflowForContext).filter(Boolean) as string[])].sort();
console.log(`     release-gating workflows, derived: ${gatingWorkflows.join(", ")}`);

console.log("\n══ the platform lanes are among them ══");
{
  ok(gatingWorkflows.includes("platform-gates.yml"),
    "platform-gates.yml produces at least one required status check — it used to produce none, so the Windows and macOS gates were a diagnostic, not a decision");
  const pgDoc: any = loadYaml(read("platform-gates.yml"));
  for (const key of ["windows", "macos"]) {
    const job: Job = pgDoc?.jobs?.[key];
    const reported = String(job?.name ?? key);
    ok(requiredContexts.includes(reported),
      `platform-gates.yml job "${key}" reports as "${reported}", which the ruleset requires`);
  }
}

console.log("\n══ …and release.yml proves each of them for the exact candidate commit ══");
{
  const steps: Step[] = relDoc?.jobs?.release?.steps ?? [];
  // Shell COMMENT lines are dropped: a proof that names a workflow only in its
  // explanation is not a proof (2.1402.0 RG-08 — emptying the new scan/fresh-DB
  // loop left this gate green because the comment above it still said the names).
  const code = (run: string) => run.split("\n").filter((l) => !/^\s*#/.test(l)).join("\n");
  const proofText = steps.map((s) => `${s.name ?? ""}\n${code(s.run ?? "")}`).join("\n");
  for (const wf of gatingWorkflows) {
    ok(proofText.includes(`actions/workflows/${wf}/runs`) || new RegExp(`\\b${wf.replace(".", "\\.")}\\b`).test(proofText),
      `release.yml asks the Actions API about ${wf} for the candidate commit`);
  }
  ok(/head_sha=\$SHA/.test(proofText),
    "…keyed on the exact commit (head_sha=), not a branch");
  ok(/event=push/.test(proofText),
    "…and on push-triggered runs, so a pull_request run over the same tree cannot stand in");
}

console.log("\n══ waiting, not racing: the property that makes the requirement survive ══");
{
  const steps: Step[] = relDoc?.jobs?.release?.steps ?? [];
  const wait = steps.find((s) => /platform-gates\.yml/.test(s.run ?? ""));
  ok(!!wait, "release.yml has a step that queries the platform lanes");

// The CI proof must wait for the same reason the platform proof does. Adding
// `Platform gates` to the workflow_run trigger means a release run starts when
// EITHER lane finishes, and the platform lanes are usually quicker — so a bare
// check proved "CI is green" for a commit whose CI was still running, and
// failed the first automatic release after the M-11 change. Both proofs poll.
{
  const ciProof = /Prove a push-triggered CI run succeeded[\s\S]*?(?=\n      - name: )/.exec(relSrc)?.[0] ?? "";
  ok(/while :; do/.test(ciProof),
    "release.yml: the CI proof POLLS — either lane can start the run, so it must wait for CI's answer rather than assume CI is the lane that finished");
  ok(/select\(\.status != "completed"\)/.test(ciProof),
    "…distinguishing 'still running' from 'concluded unsuccessfully', so a slow lane is not reported as a failed one");
  ok(/date \+%s.*deadline|deadline=/.test(ciProof),
    "…with a bounded wait, so a stuck lane fails the release instead of holding a runner");
}
  const run = String(wait?.run ?? "");
  ok(/while :|until |for .* in .*seq/.test(run),
    "…and polls rather than asking once — release.yml starts the moment one lane completes, and a bare check would fail on that race every time");
  ok(/deadline|timeout|date \+%s/.test(run),
    "…with a bounded wait, so a stuck lane fails the release instead of holding a runner");
  ok(/conclusion != "success"/.test(run) || /conclusion == "success"/.test(run),
    "…and distinguishes 'still running' from 'concluded unsuccessfully'");
  ok(/exit 1/.test(run), "…failing the release when it concluded unsuccessfully or never appeared");
  const timeout = Number(relDoc?.jobs?.release?.["timeout-minutes"] ?? 0);
  ok(timeout >= 30,
    `the release job's timeout (${timeout} min) leaves room for that wait — a 10-minute job cannot wait 30 minutes for a lane`);
}

console.log("\n══ the trigger list names every gating workflow, so the last one to finish starts a run ══");
{
  const on = relDoc?.on ?? relDoc?.[true as any] ?? {};
  const names: string[] = on?.workflow_run?.workflows ?? [];
  ok(names.length >= 2, `release.yml triggers on the completion of ${names.length} workflow(s): ${names.join(", ")}`);
  for (const wf of gatingWorkflows) {
    const doc: any = loadYaml(read(wf));
    const wfName = String(doc?.name ?? wf);
    ok(names.includes(wfName),
      `…including "${wfName}" (${wf}) — otherwise, whenever the platform lanes finish last, no run exists to notice they went green`);
  }
}

console.log("\n══ platform-gates.yml still runs on every branch ══");
{
  // The reason it is a separate workflow at all. If a later round makes it a
  // release prerequisite by narrowing it to main, the requirement is bought
  // with the feedback it existed to give — so that trade is pinned closed here
  // as well as in tests/platform-gates-workflow.test.ts.
  const doc: any = loadYaml(read("platform-gates.yml"));
  const on = doc?.on ?? doc?.[true as any] ?? {};
  ok("push" in on, "platform-gates.yml triggers on push");
  const push = on.push;
  ok(push === null || push === undefined || (typeof push === "object" && !("branches" in push) && !("branches-ignore" in push)),
    "…on every branch, with no branches filter — a lane that can only be watched after a merge is a lane nobody watches before one");
  ok("pull_request" in on, "…and on pull requests");
  const ciOn: any = (loadYaml(read("ci.yml")) as any)?.on ?? (loadYaml(read("ci.yml")) as any)?.[true as any];
  ok(Array.isArray(ciOn?.push?.branches) && ciOn.push.branches.includes("main"),
    "…which ci.yml does not do (it is push-to-main plus pull requests), which is why the two are separate workflows");
}

console.log("\n══ what a file in this repository cannot prove ══");
{
  // Required status checks live in GitHub's settings. The JSON here is a
  // declaration of intent; only an owner applying it makes it true. Saying so
  // is part of the gate, because a green tick on a policy file reads as
  // enforcement to everyone who did not write it.
  const contributing = readFileSync(join(ROOT, "CONTRIBUTING.md"), "utf8");
  ok(/main-ci-gate/.test(contributing),
    "CONTRIBUTING.md names the ruleset file the owner has to apply");
  ok(/gh api|Settings → Rules|Rulesets/.test(contributing),
    "…and how to apply it, rather than leaving the second half implied");
  ok(/cannot|does not prove|declaration/i.test(contributing),
    "…and states that the committed JSON does not prove the live setting");
}

console.log(`\n  Release prerequisites: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("✅ Every workflow main requires is one the release proves for the exact commit it publishes.");
