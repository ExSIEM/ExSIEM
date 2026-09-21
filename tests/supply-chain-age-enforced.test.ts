/**
 * The seven-day dependency release-age policy is RUN, not merely declared.
 *
 * WHY THIS EXISTS
 * ===============
 * `pnpm-workspace.yaml` has declared `minimumReleaseAge: 10080` for months.
 * `tools/supply-chain-age-audit.mjs` has been a good auditor for two builds: it
 * reads BOTH lockfiles (npm has no such setting at all, and `install.sh` runs
 * `npm ci`), it checks every locked entry rather than the diff, and it refuses
 * an exclusion that carries no exact pin. `package.json` exposes it as
 * `audit:age`.
 *
 * And no workflow ever invoked it. The 2.1339.0 audit scanned all six workflow
 * files for a reference and got an empty list (M-06): the policy was real, the
 * tool was real, the enforcement was a command someone might type. A lockfile
 * regenerated with npm, edited by hand, or carried in from a machine where the
 * guard was overridden reached a green release with the window never consulted
 * — which is how Build 54 shipped 34 versions younger than it, and Build 52
 * three published the day before the artifact was cut.
 *
 * A SECOND WAY IT COULD BE DECORATION
 * ===================================
 * Every answer the auditor gives comes from the npm registry. It used to print
 * the packages it could not resolve under "could not be checked" and then exit
 * 0 — so on a runner with no registry access, all 1,415 entries go unchecked
 * and the job is green. Wiring that into CI would have produced a required
 * check that passes hardest when it is doing nothing. So the tool now FAILS on
 * an unresolved package, `--allow-unresolved` is the loud manual opt-out for a
 * private registry, and this gate reads the tool's source for both.
 *
 * WHAT IS PINNED
 * ==============
 *   • ci.yml runs the full audit, in a job of its own (a required status check
 *     cannot be a step inside a job that does six other things);
 *   • that job's name matches a required context in the main ruleset;
 *   • release.yml runs it again, on the checked-out release commit, before
 *     `gh release create` — "CI was green for this SHA" and "this is the
 *     artifact being published now" are different claims, and a lockfile entry
 *     crosses the window by the clock rather than by an edit;
 *   • neither invocation passes `--changed` (it grades its own subset) or
 *     `--allow-unresolved`;
 *   • and the tool fails closed, proved by running it against an unreachable
 *     registry rather than by reading a comment that says it does.
 *
 * Run: npx tsx tests/supply-chain-age-enforced.test.ts    (no database)
 */
import { load as loadYaml } from "js-yaml";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: boolean, msg: string) => {
  if (c) { passed++; console.log(`  ✅ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ❌ ${msg}`); }
};

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const WF = (f: string) => readFileSync(join(ROOT, ".github", "workflows", f), "utf8");
const TOOL = "tools/supply-chain-age-audit.mjs";
const toolSrc = readFileSync(join(ROOT, TOOL), "utf8");

interface Step { name?: string; uses?: string; run?: string; if?: string }
interface Job { "runs-on"?: string; steps?: Step[]; if?: string }

/**
 * A run script's COMMANDS, with shell comments dropped. Both workflows explain
 * in-line why they pass no `--changed` and no `--allow-unresolved`, so a test
 * that grepped the raw script would fail on the explanation and pass on the
 * flag — the assertion reading its own documentation as the defect.
 */
const commands = (run: string) =>
  run.split("\n").filter((l) => !/^\s*#/.test(l)).join("\n");

/** Every step in a workflow that invokes the auditor, with its job name. */
function invocations(src: string): Array<{ job: string; step: Step; cmd: string }> {
  const doc: any = loadYaml(src);
  const out: Array<{ job: string; step: Step; cmd: string }> = [];
  const toolRe = new RegExp(TOOL.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  for (const [job, j] of Object.entries((doc?.jobs ?? {}) as Record<string, Job>)) {
    for (const step of j.steps ?? []) {
      const cmd = commands(step.run ?? "");
      if (toolRe.test(cmd)) out.push({ job, step, cmd });
    }
  }
  return out;
}

console.log("\n══ the policy the audit is against ══");
{
  const ws = readFileSync(join(ROOT, "pnpm-workspace.yaml"), "utf8");
  const m = /^minimumReleaseAge:\s*(\d+)/m.exec(ws);
  ok(!!m, "pnpm-workspace.yaml declares a minimumReleaseAge");
  ok(!!m && Number(m[1]) >= 10080,
    `…of at least seven days (${m ? `${m[1]} minutes = ${(Number(m[1]) / 1440).toFixed(1)} days` : "absent"})`);
}

console.log("\n══ CI runs the full audit, in a job a ruleset can require ══");
const ciSrc = WF("ci.yml");
const ciHits = invocations(ciSrc);
{
  ok(ciHits.length >= 1, `ci.yml invokes ${TOOL} in ${ciHits.length} step(s): ${ciHits.map((h) => h.job).join(", ") || "NONE — this is the finding"}`);
  for (const { job, step, cmd } of ciHits) {
    ok(!/--changed\b/.test(cmd),
      `ci.yml "${job}": no --changed — a policy check that grades its own subset reported clean while 34 young versions shipped`);
    ok(!/--allow-unresolved\b/.test(cmd),
      `ci.yml "${job}": no --allow-unresolved — an unchecked package is not an aged package`);
    ok(!step.if, `ci.yml "${job}": the step is unconditional — got if: ${JSON.stringify(step.if ?? null)}`);
  }
  const jobs = new Set(ciHits.map((h) => h.job));
  ok(jobs.size === 1, `…all in one job (${[...jobs].join(", ")}), which is what a required status check can name`);
}

console.log("\n══ …and that job is a required context on the default branch ══");
{
  const ruleset = JSON.parse(readFileSync(join(ROOT, ".github", "rulesets", "main-ci-gate.json"), "utf8"));
  const checks: string[] = (ruleset.rules ?? [])
    .filter((r: any) => r.type === "required_status_checks")
    .flatMap((r: any) => (r.parameters?.required_status_checks ?? []).map((c: any) => c.context));
  const jobName = ciHits[0]?.job;
  ok(!!jobName && checks.includes(jobName),
    `the ruleset requires the context "${jobName}" (declared contexts: ${checks.join(", ")})`);
  // This file is a DECLARATION of the ruleset, not proof GitHub has it applied
  // — the live setting is not readable from a repository checkout. The gate
  // says so out loud rather than implying otherwise.
  ok(/ruleset|Rulesets/i.test(readFileSync(join(ROOT, "CONTRIBUTING.md"), "utf8")),
    "CONTRIBUTING.md tells the owner to apply this ruleset — a JSON file in the tree cannot enforce anything by itself");
}

console.log("\n══ the release runs it again, on the commit being published ══");
const relSrc = WF("release.yml");
const relHits = invocations(relSrc);
{
  ok(relHits.length >= 1, `release.yml invokes ${TOOL} in ${relHits.length} step(s)`);
  for (const { job, cmd } of relHits) {
    ok(!/--changed\b/.test(cmd), `release.yml "${job}": no --changed`);
    ok(!/--allow-unresolved\b/.test(cmd), `release.yml "${job}": no --allow-unresolved`);
  }
  // Before the release is cut, and after the proven commit is checked out.
  const doc: any = loadYaml(relSrc);
  const steps: Step[] = doc?.jobs?.release?.steps ?? [];
  const auditAt = steps.findIndex((s) => new RegExp(TOOL.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).test(s.run ?? ""));
  const checkoutAt = steps.findIndex((s) => /^actions\/checkout@/.test(s.uses ?? ""));
  const createAt = steps.findIndex((s) => /gh release create/.test(s.run ?? ""));
  ok(auditAt >= 0 && checkoutAt >= 0 && createAt >= 0 && checkoutAt < auditAt && auditAt < createAt,
    `the audit runs after the checkout of the proven commit and before \`gh release create\` (checkout ${checkoutAt}, audit ${auditAt}, create ${createAt})`);
}

console.log("\n══ the tool fails closed on registry errors — exercised, not read ══");
{
  // A registry address that resolves to nothing on any host. Every fetch fails,
  // so every package becomes "unresolved" — which is exactly the offline shape.
  // Before this round the same run exited 0 with a green tick.
  const r = spawnSync(process.execPath, [join(ROOT, TOOL)], {
    encoding: "utf8",
    cwd: ROOT,
    timeout: 240_000,
    env: { ...process.env, NPM_CONFIG_REGISTRY: "http://127.0.0.1:1" },
  });
  const out = `${r.stdout ?? ""}${r.stderr ?? ""}`;
  ok(r.status === 1,
    `an unreachable registry exits 1, not 0 — got ${r.status}. Exiting 0 here is a required CI check that passes hardest when it checks nothing.`);
  ok(/could not be checked/.test(out),
    "…and the output names the packages it could not check");
  ok(/no network access to the registry|cannot pass offline/.test(out),
    "…and says plainly that this is what offline looks like, rather than leaving the reader to infer it");
  ok(/--allow-unresolved/.test(out),
    "…and names the manual opt-out, so an operator with a genuinely private registry is not stuck");
}

console.log("\n══ …and --allow-unresolved is opt-in, loud, and used by no workflow ══");
{
  ok(/--allow-unresolved/.test(toolSrc), `${TOOL} implements --allow-unresolved`);
  ok(/const allowUnresolved = process\.argv\.includes\("--allow-unresolved"\)/.test(toolSrc),
    "…as an explicit flag, not an environment variable something could set by accident");
  ok(/unresolvedBlocks/.test(toolSrc) && /blocking\.length \|\| unpinnedExclusions\.length \|\| unresolvedBlocks/.test(toolSrc),
    "…and the exit status counts unresolved packages as a failure");
  const anyWorkflowFlag = [...ciHits, ...relHits].some((h) => /--allow-unresolved/.test(h.cmd));
  ok(!anyWorkflowFlag, "no workflow invocation passes it");
}

console.log(`\n  Release-age enforcement: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("✅ The declared dependency-age window is enforced by CI and by the release, and cannot pass by not looking.");
