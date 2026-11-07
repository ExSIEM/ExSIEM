/** ExSIEM — release regression test. */
/**
 * tools/comment-only-assertions.mjs runs its test runs through a pool, and when
 * more than one runs at a time each child gets a heap limit — without one,
 * security-regression's lazily-collected heap reached 4–5 GB and two side-by-side
 * runs were OOM-killed. A limit can make a run fail or die part-way; it can
 * never make a failing assertion pass. So the pooled scan re-runs anything that
 * is not a clean zero — and anything that did not FINISH — alone and without a
 * limit, and reports that. This holds it to "the pooled report is the serial
 * report", on a synthetic repository that runs in seconds:
 *
 *   a.test.ts  a behaviour claim satisfied only by a comment: 1 finding.
 *   b.test.ts  two such claims — but under a heap limit it prints a section
 *              verdict and is then killed (SIGKILL) before checking either, as
 *              the OOM killer did to security-regression's stripped run, whose
 *              report came back three assertions short. Serial: 2 findings. A
 *              pooled scan that trusted the part-run would say 0.
 *
 * Red-on-revert: drop the "did not finish" re-run in the tool and b.test.ts is
 * reported with 0, so the two reports differ.
 *
 * Run: npx tsx tests/comment-scan-pool-reports-what-a-serial-scan-reports.test.ts
 */
import { execFileSync, spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); } else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const repo = mkdtempSync(join(tmpdir(), "comment-scan-pool-"));
try {
  mkdirSync(join(repo, "tools", "lib"), { recursive: true });
  mkdirSync(join(repo, "server"), { recursive: true });
  mkdirSync(join(repo, "tests"), { recursive: true });
  for (const f of ["comment-only-assertions.mjs", "strip-comments.mjs", "lib/memory-headroom.mjs"]) {
    copyFileSync(join(ROOT, "tools", f), join(repo, "tools", f));
  }
  symlinkSync(join(ROOT, "node_modules"), join(repo, "node_modules"));
  writeFileSync(join(repo, ".gitignore"), "node_modules\n");
  writeFileSync(join(repo, "server", "widget.ts"),
    "// The widget is always validated before use, and every write is audited.\nexport const widget = 1;\n");
  const suite = (claims: string[], killUnderLimit: boolean) => [
    `import { readFileSync } from "node:fs";`,
    `const src = readFileSync("server/widget.ts", "utf8");`,
    `let passed = 0, failed = 0;`,
    `const ok = (c: boolean, m: string) => { if (c) passed++; else { failed++; console.log("  ✗ FAIL: " + m); } };`,
    // Under the tool's heap limit: a section verdict, then killed before any
    // claim is checked — a run that printed something (so not "crashed"),
    // names no failure, and did not finish. Only the "did not finish" re-run
    // catches it.
    killUnderLimit
      ? `if ((process.env.NODE_OPTIONS ?? "").includes("--max-old-space-size=1024")) { console.log("setup: 0 passed, 0 failed"); process.kill(process.pid, "SIGKILL"); }`
      : "",
    ...claims.map((c, i) => `ok(${c}.test(src), "claim ${i + 1}: " + ${JSON.stringify(String(c))});`),
    `console.log(\`\${passed} passed, \${failed} failed\`);`,
    `process.exit(failed ? 1 : 0);`,
  ].join("\n") + "\n";
  writeFileSync(join(repo, "tests", "a.test.ts"), suite(["/always validated/"], false));
  writeFileSync(join(repo, "tests", "b.test.ts"), suite(["/always validated/", "/every write is audited/"], true));
  execFileSync("git", ["init", "-q"], { cwd: repo });

  const scan = (jobs: number) => spawnSync(process.execPath,
    [join(repo, "tools", "comment-only-assertions.mjs"), "--files", "a.test.ts,b.test.ts", "--jobs", String(jobs)],
    { cwd: repo, encoding: "utf8", timeout: 300_000, env: { ...process.env, NODE_OPTIONS: "", COMMENT_SCAN_CHILD_HEAP_MB: "1024" } });
  // Lines that describe HOW the scan ran, not what it found.
  const report = (out: string) => out.split("\n")
    .filter((l) => !/^\[comment-scan\] (mirrored|running|re-running)/.test(l)).join("\n");
  const count = (out: string, f: string) => Number(new RegExp(`^${f.replace(".", "\\.")}: (\\d+) behaviour claim`, "m").exec(out)?.[1] ?? -1);

  const serial = scan(1), pooled = scan(2);
  ok(serial.status === 0 && pooled.status === 0, `both scans complete (serial ${serial.status}, pooled ${pooled.status})`);
  ok(count(serial.stdout, "a.test.ts") === 1 && count(serial.stdout, "b.test.ts") === 2,
    `the serial scan finds the comment-only claims (a ${count(serial.stdout, "a.test.ts")}, b ${count(serial.stdout, "b.test.ts")})`);
  ok(/re-running b\.test\.ts alone, without a heap limit/.test(pooled.stdout),
    "the pooled scan saw b.test.ts killed under the heap limit and re-ran it alone, without one");
  ok(count(pooled.stdout, "b.test.ts") === 2,
    `…and reports the full run, not the part-run (b.test.ts: ${count(pooled.stdout, "b.test.ts")})`);
  ok(report(pooled.stdout) === report(serial.stdout), "the pooled report is the serial report, line for line");
  if (report(pooled.stdout) !== report(serial.stdout)) {
    console.log("--- serial ---\n" + report(serial.stdout) + "\n--- pooled ---\n" + report(pooled.stdout));
  }
} finally {
  rmSync(repo, { recursive: true, force: true });
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
