/**
 * A destructive gate that skips is a green tick over nothing.
 *
 * tests/_destructive-guard.ts exists so that a test which DROPs `alerts`,
 * `offenses`, `tenants` or `honeypots` cannot destroy a developer's database by
 * accident: unless ALLOW_DESTRUCTIVE_DB_TESTS=1 says the database is
 * disposable, it prints SKIP and exits 0.
 *
 * No CI job ever set that variable. Five of these tests were nevertheless named
 * as ordinary `npx tsx tests/….test.ts` steps in ci.yml's db-simulation lane,
 * so on every run they printed SKIP, exited 0, and the step went green having
 * executed no assertion at all. The first run that actually executed them found
 * threat-intel-feed-fetch red: its live assertion still demanded
 * `Authorization: Bearer <key>` three weeks after abuse.ch feeds moved to their
 * own `Auth-Key` header — a regression that had been shipping, under a green
 * tick, the whole time.
 *
 * Three things have to hold for that not to come back, and this file pins all
 * three:
 *
 *   1. The guard fails CLOSED under CI. A missing flag there is a broken job,
 *      not a skip. Exercised for real, as a subprocess, both ways.
 *   2. A dedicated lane runs the whole destructive set with --isolate, so each
 *      file gets a private CREATE DATABASE … TEMPLATE clone and the blast radius
 *      is gone rather than merely accepted.
 *   3. The set is read from the tests, not from a list in ci.yml. A file is
 *      destructive exactly when it calls requireDisposableDatabase(), so a new
 *      one joins the lane the moment it is written.
 *
 * And the inverse: no OTHER workflow step may name a destructive file bare,
 * which is the exact shape the defect had.
 */
import { readFileSync, readdirSync, writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { execFileSync } from "node:child_process";

/**
 * The filenames in a `--list`, and nothing else.
 *
 * `endsWith(".test.ts")` also matched the runner's own prose — "… excluded
 * from this SHARED run: alerts-offense.test.ts, …" ends in .test.ts too — so
 * an unwired selection read one entry longer than it was. And a piped stdout
 * can arrive short (see tools/run-tests.cjs), which would read as a smaller
 * lane rather than as the truncation it is, so the count the runner announces
 * before the names has to match what came back.
 */
function namesFrom(listed: string, mode: string): string[] {
  const names = listed.split("\n").map((l) => l.trim()).filter((l) => /^[A-Za-z0-9._-]+\.test\.ts$/.test(l));
  const announced = new RegExp(`^\\[run-tests\\] ${mode}: (\\d+) test file\\(s\\)`, "m").exec(listed);
  ok(announced !== null, `${mode} --list announces how many it selected`);
  if (announced) ok(Number(announced[1]) === names.length, `…and all ${announced[1]} name(s) arrived (read ${names.length})`);
  return names;
}

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
const ROOT = join(import.meta.dirname, "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

// The same rule tools/run-tests.cjs applies: the documented CALL shape — name,
// paren, test-name string literal — not a mention. Three files in tests/ name
// the guard and drop nothing (one of them is this file), and the assertions
// just below pin that each stays out of the set.
const DESTRUCTIVE_CALL = /\brequireDisposableDatabase\s*\(\s*["'`]/;
const TESTS = join(ROOT, "tests");
const destructiveFiles = readdirSync(TESTS)
  .filter((f) => f.endsWith(".test.ts"))
  .filter((f) => DESTRUCTIVE_CALL.test(readFileSync(join(TESTS, f), "utf8")))
  .sort();

console.log("\n=== the destructive set is non-empty and read from the tests ===");
ok(destructiveFiles.length >= 5,
  `${destructiveFiles.length} test file(s) call requireDisposableDatabase(): ${destructiveFiles.join(", ")}`);
// Two files that mention the guard without calling it. If either starts being
// selected, the marker has gone back to a substring match.
ok(!destructiveFiles.includes("review-round2-findings.test.ts"),
  "a file that only asserts ON a call site is not itself destructive");
ok(!destructiveFiles.includes("run-tests-isolation.test.ts"),
  "…nor is one that names the guard module in an assertion message");
ok(!destructiveFiles.includes("destructive-gates-run-for-real.test.ts"),
  "…nor this file, which probes the guard in a subprocess and drops nothing itself");

console.log("\n=== 1. the guard fails CLOSED under CI ===");
{
  const dir = mkdtempSync(join(tmpdir(), "destr-guard-"));
  try {
    const probe = join(dir, "probe.ts");
    // The guard is reached through a computed property, NOT written as a
    // literal call: the destructive set is selected by scanning test sources
    // for that call, and a probe spelled the obvious way makes this file
    // select itself. (The first run of this gate did exactly that: 7 files.)
    const GUARD = "require" + "DisposableDatabase";
    writeFileSync(probe, [
      `import * as guard from ${JSON.stringify(join(TESTS, "_destructive-guard.ts"))};`,
      `guard[${JSON.stringify(GUARD)}]("probe", "alerts, offenses");`,
      `console.log("REACHED THE DESTRUCTIVE SECTION");`,
    ].join("\n"));

    const run = (env: Record<string, string | undefined>) => {
      const clean = { ...process.env, CI: undefined, ALLOW_DESTRUCTIVE_DB_TESTS: undefined, ...env };
      for (const k of Object.keys(clean)) if (clean[k] === undefined) delete (clean as any)[k];
      try {
        const out = execFileSync("npx", ["tsx", probe], { env: clean as any, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 120_000 });
        return { code: 0, out };
      } catch (e: any) {
        return { code: e.status ?? -1, out: `${e.stdout ?? ""}${e.stderr ?? ""}` };
      }
    };

    const inCi = run({ CI: "true" });
    ok(inCi.code !== 0, `under CI=true with no flag the guard exits non-zero (got ${inCi.code})`);
    ok(/NOT VERIFIED/.test(inCi.out), "…and says NOT VERIFIED rather than SKIP");
    ok(!/REACHED THE DESTRUCTIVE SECTION/.test(inCi.out),
      "…while still refusing to run the destructive section — it fails closed, it does not force the DDL");
    ok(/--destructive --isolate/.test(inCi.out), "…and names the lane that runs it properly");

    const local = run({});
    ok(local.code === 0, `off CI with no flag it still skips green, so a developer's database survives (got ${local.code})`);
    ok(/^SKIP:/m.test(local.out), "…and says SKIP");
    ok(!/REACHED THE DESTRUCTIVE SECTION/.test(local.out), "…without running the destructive section");

    const allowed = run({ CI: "true", ALLOW_DESTRUCTIVE_DB_TESTS: "1" });
    ok(allowed.code === 0 && /REACHED THE DESTRUCTIVE SECTION/.test(allowed.out),
      "with the flag set, the destructive section runs — the guard is a gate, not a wall");
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

console.log("\n=== 2. a dedicated lane runs the whole set, isolated ===");
const ci = read(".github/workflows/ci.yml");
const laneStart = ci.indexOf("\n  destructive-gates:");
ok(laneStart !== -1, "ci.yml declares a destructive-gates job");
const laneEnd = (() => {
  if (laneStart === -1) return -1;
  const next = ci.slice(laneStart + 1).search(/\n {2}[a-z][a-z0-9-]*:\n/);
  return next === -1 ? ci.length : laneStart + 1 + next;
})();
const lane = laneStart === -1 ? "" : ci.slice(laneStart, laneEnd);
ok(/ALLOW_DESTRUCTIVE_DB_TESTS:\s*"1"/.test(lane),
  "the lane declares the database disposable — without it every file in it fails closed");
ok(/run-tests\.cjs --destructive --isolate/.test(lane),
  "…and runs the set through --destructive --isolate, one private clone per file");
ok(/ALTER ROLE exsiem_ci CREATEDB/.test(lane),
  "…with CREATEDB on the role, which is what --isolate needs to clone the template");
ok(/drizzle-kit push --force/.test(lane), "…against a real schema, so the clones carry real tables");
ok(!/continue-on-error/.test(lane), "the lane is not continue-on-error — a red gate here fails the run");

console.log("\n=== 3. no other step may name a destructive file bare ===");
{
  const wfDir = join(ROOT, ".github", "workflows");
  const offenders: string[] = [];
  for (const wf of readdirSync(wfDir).filter((f) => /\.ya?ml$/.test(f))) {
    const text = readFileSync(join(wfDir, wf), "utf8");
    for (const line of text.split("\n")) {
      if (/^\s*#/.test(line)) continue;                 // a comment explaining the history is not a step
      const m = /(?:npx tsx|node --import [^\s]+)\s+tests\/([\w.-]+\.test\.ts)/.exec(line);
      if (m && destructiveFiles.includes(m[1])) offenders.push(`${wf}: ${m[1]}`);
    }
  }
  ok(offenders.length === 0,
    offenders.length === 0
      ? "no workflow runs a destructive test as a bare `npx tsx` step — that form is the one that went green for months"
      : `these steps run a destructive test directly, where it will fail closed instead of running: ${offenders.join("; ")}`);
}

console.log("\n=== the runner refuses the unsafe invocation ===");
{
  // --destructive without --isolate points six table-dropping files at one
  // shared database. Behavioural, not a grep: run it and read the exit code.
  const env = { ...process.env, DATABASE_URL: process.env.DATABASE_URL ?? "postgresql://x:x@127.0.0.1:1/x" };
  let code = 0;
  try {
    execFileSync("node", [join(ROOT, "tools", "run-tests.cjs"), "--destructive"],
      { env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 60_000 });
  } catch (e: any) { code = e.status ?? -1; }
  ok(code !== 0, `\`--destructive\` without \`--isolate\` is refused (exit ${code})`);

  const listed = execFileSync("node", [join(ROOT, "tools", "run-tests.cjs"), "--destructive", "--list"],
    { env, encoding: "utf8", timeout: 60_000 });
  const selected = namesFrom(listed, "--destructive").sort();
  ok(JSON.stringify(selected) === JSON.stringify(destructiveFiles),
    `the runner selects exactly the files that call the guard (${selected.length} vs ${destructiveFiles.length})`);
}

console.log("\n=== the shared lanes do not sweep a destructive file up ===");
{
  // Behavioural, not a grep on the runner's source. --unwired runs against ONE
  // shared database and the runner hands every child it launches
  // ALLOW_DESTRUCTIVE_DB_TESTS=1, so a destructive file landing in that set
  // does not skip — it TRUNCATEs a table out from under whatever else is
  // mid-run. ingest-queue-resend-charge was doing exactly that.
  const env = { ...process.env, DATABASE_URL: process.env.DATABASE_URL ?? "postgresql://x:x@127.0.0.1:1/x" };
  const listed = execFileSync("node", [join(ROOT, "tools", "run-tests.cjs"), "--unwired", "--list"],
    { env: env as any, encoding: "utf8", timeout: 60_000 });
  const unwiredSet = namesFrom(listed, "--unwired");
  const swept = unwiredSet.filter((f) => destructiveFiles.includes(f));
  ok(swept.length === 0,
    swept.length === 0
      ? `--unwired selects ${unwiredSet.length} file(s) and none of them is destructive`
      : `--unwired runs SHARED and would TRUNCATE/DROP under the rest of the lane: ${swept.join(", ")}`);
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed > 0 ? 1 : 0);
