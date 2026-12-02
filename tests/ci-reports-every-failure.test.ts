/** ExSIEM — release regression test. */
/**
 * A CI job with many gates reports EVERY gate that fails, not only the first.
 *
 * WHAT WAS WRONG. GitHub runs a job's steps in order and, by default, skips
 * every step after one that failed. typecheck-and-tests has ~600 gate steps.
 * When 5304ec4a broke the clipboard gate (step 9), the ~600 after it never ran
 * on that commit or the next — including the gate written for the next change —
 * and a second, independent failure (ui-integration) stayed hidden until it was
 * run by hand. One red gate made the rest of the suite silent.
 *
 * THE RULE, as ci.yml now states it on every step of a multi-gate job:
 *   - a SETUP step (checkout, setup-*, npm ci, package installs, starting
 *     PostgreSQL, schema push, build, boot, DB reset) carries an id `setupN`;
 *   - every step after the first setup runs `if: !cancelled() && the latest
 *     setup before it succeeded`. A setup step only runs when the setup before
 *     it succeeded, so "the latest succeeded" means "all of them did".
 * So a failed GATE does not stop the job — the gates after it still run — but a
 * failed SETUP still stops everything after it, instead of producing hundreds of
 * failures that only repeat "the database never started". The job still ends
 * red when any step failed.
 *
 * This reads ci.yml and SIMULATES GitHub's step semantics on it: fail any one
 * gate and every later gate must run; fail any setup and every later step must
 * be skipped.
 *
 * Run: npx tsx tests/ci-reports-every-failure.test.ts
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { load as loadYaml } from "js-yaml";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const ciText = readFileSync(join(ROOT, ".github", "workflows", "ci.yml"), "utf8");
const doc: any = loadYaml(ciText);

// GitHub does not START a workflow whose file is over 500 KB: the run fails
// with zero jobs and no error a job log can show (docs: Actions limits). The
// first version of the per-step if: pushed ci.yml from 450 KB to 543 KB and CI
// silently stopped running on main for two commits. The condition is now
// written once per setup stage as a YAML anchor (&jNsM) and referenced as an
// alias (*jNsM) on every later step.
console.log("\n── ci.yml stays under GitHub's 500 KB workflow-file limit ──");
{
  const bytes = Buffer.byteLength(ciText, "utf8");
  const LIMIT = 500_000;
  ok(bytes <= LIMIT, `ci.yml is ${bytes.toLocaleString("en-US")} bytes, under ${LIMIT.toLocaleString("en-US")} (${(LIMIT - bytes).toLocaleString("en-US")} to spare)`);
  if (LIMIT - bytes < 25_000) console.log(`  ⚠ under 25 KB of headroom: move a lane into its own workflow file before adding many more steps`);
  const longIfs = ciText.split("\n").filter((l) => /^\s+(- )?if: (&j\d+s\d+ )?\$\{\{ !cancelled\(\)/.test(l)).length;
  const aliases = ciText.split("\n").filter((l) => /^\s+(- )?if: \*j\d+s\d+$/.test(l)).length;
  ok(aliases > longIfs * 10, `the step condition is written once per setup stage and aliased after  [${longIfs} written, ${aliases} aliased]`);
}
const jobs: Record<string, any> = doc?.jobs ?? {};

// A gate RUNS something under tests/; a setup script that only mentions tests/
// in a comment (the PostgreSQL start-up step does) is not one.
const isGate = (s: any) => /\btests\//.test(String(s?.run ?? "").split("\n").filter((l) => !l.trim().startsWith("#")).join("\n"));
const COND = /^\$\{\{ !cancelled\(\) && steps\.(setup\d+)\.outcome == 'success' \}\}$/;

/**
 * GitHub's rule for the expressions ci.yml uses: a step with no `if` runs only
 * while nothing has failed (success()); `!cancelled() && steps.X.outcome ==
 * 'success'` runs when step X ran and succeeded, whatever else failed. Anything
 * else is reported as unsupported rather than guessed at.
 */
function simulate(steps: any[], failAt: number): Array<"ran" | "skipped"> {
  const outcome: Record<string, string> = {};
  let anyFailed = false;
  const out: Array<"ran" | "skipped"> = [];
  steps.forEach((s, i) => {
    let runs: boolean;
    if (s.if === undefined) runs = !anyFailed;
    else {
      const m = COND.exec(String(s.if));
      if (!m) throw new Error(`unsupported if on step ${i}: ${s.if}`);
      runs = outcome[m[1]] === "success";
    }
    out.push(runs ? "ran" : "skipped");
    const result = runs ? (i === failAt ? "failure" : "success") : "skipped";
    if (result === "failure") anyFailed = true;
    if (s.id) outcome[s.id] = result;
  });
  return out;
}

const multiGate = Object.entries(jobs).filter(([, j]) => (j?.steps ?? []).filter(isGate).length >= 3);
console.log(`\n── ${multiGate.length} jobs with three or more gate steps ──`);
ok(multiGate.length >= 9, `the multi-gate jobs are all found (${multiGate.map(([n]) => n).join(", ")})`);
ok(multiGate.some(([n]) => n === "typecheck-and-tests"), "…typecheck-and-tests among them");

for (const [name, job] of multiGate) {
  const steps: any[] = job.steps;
  const setups = steps.map((s, i) => ({ s, i })).filter(({ s }) => /^setup\d+$/.test(String(s.id ?? "")));
  const firstSetup = setups[0]?.i ?? -1;
  ok(firstSetup === 0, `${name}: the first step is a setup step with an id  [${steps[0]?.id ?? "none"}]`);

  // Every step after the first carries the rule, naming the latest setup before it.
  const wrong: string[] = [];
  let latest = "";
  steps.forEach((s, i) => {
    if (i > 0) {
      const m = COND.exec(String(s.if ?? ""));
      if (!m || m[1] !== latest) wrong.push(`#${i} ${String(s.name ?? s.uses ?? s.run ?? "").slice(0, 50)} [if: ${s.if ?? "none"}]`);
    }
    if (/^setup\d+$/.test(String(s.id ?? ""))) latest = s.id;
    if (s["continue-on-error"]) wrong.push(`#${i} continue-on-error would turn a failure green`);
  });
  ok(wrong.length === 0, `${name}: every later step runs after a failed gate but not after a failed setup${wrong.length ? `\n      ${wrong.slice(0, 5).join("\n      ")}` : ""}`);

  // Simulated: any one gate fails → every later gate still runs.
  const gateIdx = steps.map((s, i) => (isGate(s) ? i : -1)).filter((i) => i >= 0);
  let silenced = 0;
  for (const g of gateIdx) {
    const r = simulate(steps, g);
    silenced += gateIdx.filter((k) => k > g && r[k] !== "ran").length;
  }
  ok(silenced === 0, `${name}: failing any one of ${gateIdx.length} gates leaves every later gate running  [${silenced} silenced]`);

  // Simulated: a setup fails → nothing after it runs.
  let ranAfterSetup = 0;
  for (const { i } of setups) {
    const r = simulate(steps, i);
    ranAfterSetup += r.filter((x, k) => k > i && x === "ran").length;
  }
  ok(ranAfterSetup === 0, `${name}: a failed setup step stops everything after it  [${ranAfterSetup} ran anyway]`);
}

// The pre-change shape must read as broken, or this gate proves nothing.
console.log("\n── control: the old shape (no if:) silences every gate after a failure ──");
{
  const old = [{ id: "setup1" }, { run: "npx tsx tests/a.test.ts" }, { run: "npx tsx tests/b.test.ts" }, { run: "npx tsx tests/c.test.ts" }];
  const r = simulate(old, 1);
  ok(r[2] === "skipped" && r[3] === "skipped", "with no if:, gates after a failed gate are skipped (what CI did)");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ci-reports-every-failure: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of failures) console.log(`  - ${f.split("\n")[0]}`); process.exit(1); }
