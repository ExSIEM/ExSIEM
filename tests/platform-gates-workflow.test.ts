/**
 * .github/workflows/platform-gates.yml keeps the shape that makes it honest.
 *
 * The workflow runs the agent's DB-free gates on windows-latest and
 * macos-latest so their platform branches — a SYSTEM scheduled task, an
 * icacls DACL, Windows PowerShell's parser, `log show`, a launchd plist — run
 * on the platform instead of being simulated on Linux. What could quietly
 * make that lane worth less than it claims:
 *
 *   • a gate that needs Postgres gets named on a runner that has none, and
 *     either fails closed forever (requireLiveDb under CI) or, worse, skips;
 *   • DATABASE_URL appears in the environment, so a gate that needs a database
 *     finds one that is not there and reports a connection error as its
 *     verdict;
 *   • one of the three secrets the gates read goes missing, and a gate that
 *     derives a signing key from FIELD_ENCRYPTION_KEY starts testing the
 *     fallback path;
 *   • the Node version drifts from ci.yml's, so Linux and the platform lanes
 *     test two runtimes and disagree for a reason nobody is looking for;
 *   • a gate is named ONLY here, which silently moves it out of ci.yml's
 *     `unwired-gates` lane on Linux (tools/run-tests.cjs --unwired reads every
 *     workflow) — still "run somewhere", no longer run on Linux;
 *   • a step swallows its exit with `|| true` or continue-on-error;
 *   • the triggers narrow to main, and the lane can no longer be watched on a
 *     branch before the change lands.
 *
 * Each of those is pinned below by reading the workflow (parsed YAML, plus the
 * raw text where a comment is the evidence) and the sources of the gates it
 * names. Shown red against a copy of the workflow with each defect put back.
 *
 * Standalone: npx tsx tests/platform-gates-workflow.test.ts
 */
import { load } from "js-yaml";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const ROOT = join(import.meta.dirname, "..");
const WF_PATH = join(ROOT, ".github", "workflows", "platform-gates.yml");
const CI_PATH = join(ROOT, ".github", "workflows", "ci.yml");
const stripComments = (t: string) => t.split("\n").filter((l) => !/^\s*#/.test(l)).join("\n");
const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
/** Named as its own path — the boundary match run-tests.cjs --unwired uses. */
const namedIn = (text: string, f: string) => new RegExp(`(?:^|[^A-Za-z0-9_.-])${esc(f)}(?![A-Za-z0-9_.-])`).test(text);

interface Step {
  name?: string; uses?: string; run?: string; if?: string; shell?: string;
  with?: Record<string, unknown>; env?: Record<string, unknown>; "continue-on-error"?: unknown;
}
interface Job {
  "runs-on"?: string; "timeout-minutes"?: unknown; env?: Record<string, unknown>;
  defaults?: { run?: { shell?: string } }; steps?: Step[];
}
interface Workflow {
  name?: string; on?: Record<string, unknown>; true?: Record<string, unknown>;
  permissions?: Record<string, unknown>; concurrency?: Record<string, unknown>;
  env?: Record<string, unknown>; jobs?: Record<string, Job>;
}

ok(existsSync(WF_PATH), "platform-gates.yml exists");
const raw = readFileSync(WF_PATH, "utf8");
const code = stripComments(raw);
const wf = load(raw) as Workflow;
const ciCode = stripComments(readFileSync(CI_PATH, "utf8"));

console.log("\n=== triggers: watchable on any branch, on PRs, and by hand ===");
{
  // YAML 1.1 read `on` as a boolean; js-yaml 4 does not, but accept either.
  const on = wf.on ?? wf.true ?? {};
  ok("push" in on, "push");
  const push = on.push as Record<string, unknown> | null | undefined;
  ok(push === null || push === undefined || (typeof push === "object" && !("branches" in push) && !("branches-ignore" in push)),
    "…on every branch (no branches filter), so a lane can be watched on a branch before it reaches main");
  ok("pull_request" in on, "pull_request");
  ok("workflow_dispatch" in on, "workflow_dispatch");
}

console.log("\n=== least privilege, concurrency ===");
{
  ok(wf.permissions?.contents === "read" && Object.keys(wf.permissions ?? {}).length === 1, "permissions: contents: read, nothing more");
  const group = String(wf.concurrency?.group ?? "");
  ok(/github\.ref/.test(group), `the concurrency group is per ref (${group || "absent"})`);
  ok(/github\.ref != 'refs\/heads\/main'/.test(String(wf.concurrency?.["cancel-in-progress"] ?? "")),
    "…and a main run is never cancelled — the policy ci.yml arrived at");
}

console.log("\n=== the gates' environment, minus the database ===");
{
  const env = wf.env ?? {};
  for (const k of ["FIELD_ENCRYPTION_KEY", "SESSION_SECRET", "EXSIEM_OFFLINE"]) {
    ok(k in env && String(env[k]).length > 0, `${k} is set for every job`);
  }
  ok(!("DATABASE_URL" in env), "DATABASE_URL is not in the workflow env");
  ok(!/DATABASE_URL\s*:/.test(code),
    "…nor set anywhere else in the workflow: a gate that needs a database must fail closed on these runners, not find one that is not there");
  ok(/no Postgres|no database|needs no database/i.test(raw), "…and the header says why");
}

console.log("\n=== the two runners, on the Node version ci.yml uses ===");
const jobs = wf.jobs ?? {};
const windows = jobs.windows;
const macos = jobs.macos;
ok(windows?.["runs-on"] === "windows-latest", "a `windows` job on windows-latest");
ok(macos?.["runs-on"] === "macos-latest", "a `macos` job on macos-latest");
ok(Object.keys(jobs).length === 2, `…and no other job (${Object.keys(jobs).join(", ")})`);

const ciNodeVersions = [...new Set([...ciCode.matchAll(/^\s*node-version:\s*['"]?([^'"\s]+)['"]?\s*$/gm)].map((m) => m[1]))];
ok(ciNodeVersions.length === 1, `ci.yml pins one Node version everywhere (${ciNodeVersions.join(", ") || "none found"})`);
const NODE = ciNodeVersions[0];

const GATE = /^npx tsx tests\/([A-Za-z0-9._-]+\.test\.ts)$/;
/** What makes a gate need a database, read from its own source. */
const DB_MARKERS: Array<[RegExp, string]> = [
  [/_require-live-db/, "imports tests/_require-live-db"],
  [/requireLiveDb(?:Connection)?\s*\(/, "calls requireLiveDb"],
  [/from\s+["']\.\.\/server\/db(?:\.js|\.ts)?["']/, "imports server/db"],
  [/from\s+["']pg["']/, "imports pg"],
  [/requireDisposableDatabase/, "is a destructive gate"],
];
const gatesOf = new Map<string, Set<string>>();

for (const [jobName, job] of [["windows", windows], ["macos", macos]] as Array<[string, Job | undefined]>) {
  console.log(`\n=== ${jobName} ===`);
  const named = new Set<string>();
  gatesOf.set(jobName, named);
  if (!job) { ok(false, `${jobName}: job present`); continue; }
  ok(typeof job["timeout-minutes"] === "number", `${jobName}: has a timeout (${String(job["timeout-minutes"])})`);
  const steps = job.steps ?? [];
  ok(steps.some((s) => /^actions\/checkout@/.test(s.uses ?? "")), `${jobName}: checks out the repository`);
  const setup = steps.filter((s) => /^actions\/setup-node@/.test(s.uses ?? ""));
  ok(setup.length === 1 && String(setup[0].with?.["node-version"]) === NODE,
    `${jobName}: setup-node pins Node ${NODE}, the version ci.yml uses (got ${setup.map((s) => String(s.with?.["node-version"])).join(", ") || "none"})`);
  ok(String(setup[0]?.with?.cache) === "npm", `${jobName}: …with the npm cache, as ci.yml does`);
  const installIdx = steps.findIndex((s) => /^\s*npm ci\s*$/.test(s.run ?? ""));
  ok(installIdx >= 0 && steps.filter((s) => /^\s*npm ci\s*$/.test(s.run ?? "")).length === 1,
    `${jobName}: installs with \`npm ci\` — the package manager CI uses, against the committed lockfile`);
  const setupIdx = steps.findIndex((s) => /^actions\/setup-node@/.test(s.uses ?? ""));
  const firstGateIdx = steps.findIndex((s) => GATE.test((s.run ?? "").trim()));
  ok(setupIdx >= 0 && installIdx > setupIdx && firstGateIdx > installIdx,
    `${jobName}: setup-node, then npm ci, then the gates (indices ${setupIdx}, ${installIdx}, ${firstGateIdx})`);
  if (jobName === "windows") {
    ok(job.defaults?.run?.shell === "bash", "windows: steps run under bash, so `set -euo pipefail` means what it means in ci.yml");
    ok(steps.some((s) => /core\.autocrlf false/.test(s.run ?? "")) && steps.findIndex((s) => /core\.autocrlf false/.test(s.run ?? "")) < steps.findIndex((s) => /^actions\/checkout@/.test(s.uses ?? "")),
      "windows: autocrlf is turned off BEFORE checkout, so the tree under test has the repository's line endings");
    const cleanup = steps.find((s) => s.if === "always()" && /ExSIEM Agent/.test(s.run ?? ""));
    ok(!!cleanup, "windows: an always() step checks that no 'ExSIEM Agent' task or process was left on the runner");
  }
  ok(!("DATABASE_URL" in (job.env ?? {})), `${jobName}: no job-level DATABASE_URL`);

  const swallowed = steps.filter((s) => "continue-on-error" in s || /\|\|\s*true/.test(s.run ?? ""));
  ok(swallowed.length === 0,
    `${jobName}: no step swallows its exit (continue-on-error or \`|| true\`)${swallowed.length ? ` — ${swallowed.map((s) => s.name ?? s.run).join("; ")}` : ""}`);
  ok(!steps.some((s) => "DATABASE_URL" in (s.env ?? {})), `${jobName}: no step-level DATABASE_URL`);

  const gateSteps = steps.filter((s) => GATE.test((s.run ?? "").trim()));
  ok(gateSteps.length >= 10, `${jobName}: ${gateSteps.length} gate steps`);
  for (const s of gateSteps) {
    const file = GATE.exec((s.run ?? "").trim())![1];
    named.add(file);
    ok(typeof s.name === "string" && s.name.trim().length > 0, `${file}: the step is named, so a failure reads as a gate, not a command`);
    const p = join(ROOT, "tests", file);
    ok(existsSync(p), `${file}: exists`);
    if (existsSync(p)) {
      const src = readFileSync(p, "utf8");
      const hits = DB_MARKERS.filter(([re]) => re.test(src)).map(([, why]) => why);
      ok(hits.length === 0, `${file}: needs no database — ${hits.join(", ") || "no db import, no requireLiveDb, not destructive"}`);
    }
    ok(namedIn(ciCode, file), `${file}: is also named by ci.yml, so its Linux run is unchanged and the lane partition is untouched`);
  }
  // A test named in any other shape (`npx tsx tests/a.test.ts && …`, a loop)
  // would hide which gate failed and escape the checks above.
  for (const s of steps) {
    const mentions = (s.run ?? "").match(/tests\/[A-Za-z0-9._-]+\.test\.ts/g);
    if (mentions && !GATE.test((s.run ?? "").trim())) {
      ok(false, `${jobName}: a step names ${mentions.join(", ")} but is not a bare \`npx tsx tests/<gate>\` step: ${s.name ?? s.run}`);
    }
  }
}

console.log("\n=== the point of the exercise: the platform branches run on the platform ===");
{
  const win = gatesOf.get("windows") ?? new Set<string>();
  const mac = gatesOf.get("macos") ?? new Set<string>();
  for (const f of ["agent-exe-build", "agent-installer", "agent-installer-windows-acl", "agent-review-core-fixes", "agent-file-actions", "agent-winlog-channels"]) {
    ok(win.has(`${f}.test.ts`), `windows runs ${f}`);
  }
  for (const f of ["agent-oslog-collection", "agent-installer", "agent-installer-artifacts", "agent-file-actions", "agent-review-core-fixes"]) {
    ok(mac.has(`${f}.test.ts`), `macos runs ${f}`);
  }
  ok(!win.has("agent-msi-bake.test.ts") && !mac.has("agent-msi-bake.test.ts"),
    "agent-msi-bake is on neither runner: it needs msitools (a Linux package) and fails closed without them under CI");
  ok(/msitools/.test(raw), "…and the header says so");
  ok(!mac.has("agent-exe-build.test.ts"), "agent-exe-build is not on macOS: buildSeaExecutable injects into a PE, which a Mach-O runner cannot run");
  ok(/Mach-O/.test(raw), "…and the header says so");
  ok(!win.has("agent-installer-artifacts.test.ts"), "agent-installer-artifacts is not on Windows: it unpacks the .deb with `ar`, which the image lacks");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log(`   - ${f}`); process.exit(1); }
