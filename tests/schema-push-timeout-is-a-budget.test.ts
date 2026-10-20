/**
 * The schema step's time budget must fit the database, and say so when it doesn't.
 *
 * WHAT WENT WRONG. install.sh applied the schema with a hardcoded ceiling:
 *
 *     print_status "Applying schema via drizzle-kit (this can take ~30-60s)..."
 *     … timeout 300 npx drizzle-kit push --force …
 *
 * drizzle-kit push INTROSPECTS before it computes anything: every table,
 * column, index, constraint and sequence, which scales with the schema (ExSIEM
 * ships 145 tables) and with the disk under it. The "~30-60s" was an empty
 * database on fast storage, and 300s was set to match that belief.
 *
 * Observed on a real upgrade — the spinner ran the full five minutes and
 * printed its completion tick at the moment `timeout` killed it:
 *
 *     [✓] Pulling schema from database...
 *     [ERROR] drizzle-kit push failed (exit 124) — TIMED OUT after 300s
 *
 * It was not hung. It was nearly finished. A healthy database aborted a healthy
 * upgrade, and the operator was left at a prompt with no idea whether the
 * cause was their data, their disk or a deadlock.
 *
 * WHAT IS ASSERTED. That the ceiling is generous by default and overridable;
 * that a non-numeric override cannot disable the bound entirely; and — the part
 * that matters when it does fire — that a timeout says it is a BUDGET, states
 * that nothing was applied, and gives the two ways forward. A bigger number
 * alone would be a guess with a different value.
 *
 * Run:
 *   npx tsx tests/schema-push-timeout-is-a-budget.test.ts
 */
import { execFileSync, spawnSync } from "child_process";
import { mkdtempSync, writeFileSync, rmSync, readFileSync } from "fs";
import { tmpdir } from "os";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const script = readFileSync(join(ROOT, "install.sh"), "utf8");

console.log("\n=== the ceiling fits a populated database, and the operator can move it ===");
{
  const hardcoded = [...script.matchAll(/timeout\s+(\d+)\s+npx\s+drizzle-kit/g)].map((m) => m[1]);
  ok(hardcoded.length === 0,
    hardcoded.length
      ? `drizzle-kit still runs under a hardcoded ceiling (${hardcoded.join(", ")}s)`
      : "the drizzle-kit ceiling is no longer a literal in the command");

  ok(/EXSIEM_DB_PUSH_TIMEOUT_SECS/.test(script), "an operator can set EXSIEM_DB_PUSH_TIMEOUT_SECS");

  const m = script.match(/_dk_timeout="\$\{EXSIEM_DB_PUSH_TIMEOUT_SECS:-(\d+)\}"/);
  ok(!!m, "…and it has a default");
  const dflt = Number(m?.[1] ?? 0);
  // 300s was not enough on a real install. The default must clear that by a lot,
  // and must still be finite — an unbounded push wedges the installer on a lock.
  ok(dflt >= 900, `the default is ${dflt}s, comfortably past the 300s that failed`);
  ok(dflt <= 7200, `…and still bounded (${dflt}s), so a genuine lock cannot wedge the install forever`);

  ok(!/this can take ~30-60s/.test(script),
    "the status line no longer promises 30-60s, which is what made 300s look generous");
  ok(/introspects/i.test(script) && /populated database/i.test(script),
    "…it says the step scales with the database, and names the ceiling in force");
}

console.log("\n=== a junk override cannot remove the bound ===");
{
  // Lifted from install.sh so a rewrite that drops the validation is caught.
  const guard = script.match(/local _dk_timeout="\$\{EXSIEM_DB_PUSH_TIMEOUT_SECS:-\d+\}"\n\s*\[\[ "\$_dk_timeout" =~ [^\n]*\]\] \|\| _dk_timeout=\d+/);
  ok(!!guard, "extracted the override's validation from install.sh");

  const dir = mkdtempSync(join(tmpdir(), "dkto-"));
  try {
    const prog = `#!/usr/bin/env bash
set -euo pipefail
check() {
  local _dk_timeout="\${EXSIEM_DB_PUSH_TIMEOUT_SECS:-1800}"
  [[ "$_dk_timeout" =~ ^[0-9]+$ ]] || _dk_timeout=1800
  echo "$_dk_timeout"
}
echo "unset=$(check)"
echo "num=$(EXSIEM_DB_PUSH_TIMEOUT_SECS=5400 check)"
echo "junk=$(EXSIEM_DB_PUSH_TIMEOUT_SECS='; rm -rf /' check)"
echo "empty=$(EXSIEM_DB_PUSH_TIMEOUT_SECS= check)"
echo "neg=$(EXSIEM_DB_PUSH_TIMEOUT_SECS=-1 check)"
`;
    writeFileSync(join(dir, "t.sh"), prog);
    const out = execFileSync("bash", [join(dir, "t.sh")], { encoding: "utf8" });
    const v = Object.fromEntries(out.trim().split("\n").map((l) => l.split("=")));
    console.log("    " + out.trim().split("\n").join("  "));
    ok(v.unset === "1800", "unset falls back to the default");
    ok(v.num === "5400", "a number is honoured");
    ok(v.junk === "1800", "a shell-injection attempt falls back to the default, unexecuted");
    ok(v.empty === "1800", "an empty value falls back to the default");
    ok(v.neg === "1800", "a negative value falls back to the default rather than meaning 'no timeout'");
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

console.log("\n=== when it does fire, it says it is a budget and not a verdict ===");
{
  // The real failure branch, run with a `timeout` that always reports 124.
  const lines = script.split("\n");
  // Anchored on the VARIABLE, not on the prose: the message text changed once
  // already (when the step moved to db-push.cjs), and this finder silently
  // returned -1, walked off the end of the array and CRASHED the file — which
  // exits before the summary line, so a `grep passed,` read it as silence. A
  // gate that cannot report is worse than one that fails.
  const from = lines.findIndex((l) => /print_error "[^"]*failed \(exit \$_dk_rc\)/.test(l));
  ok(from >= 0, "found the schema step's failure branch in install.sh");
  if (from < 0) throw new Error("schema-push failure branch not found — install.sh changed shape");
  let depth = 1, to = from;
  for (let i = from; i < lines.length; i++) {
    const t = lines[i].trim();
    if (t.startsWith("if ")) depth++;
    else if (t === "fi") { depth--; if (depth === 0) { to = i; break; } }
  }
  const branch = lines.slice(from, to).join("\n");
  ok(branch.includes("exit 1"), "extracted the failure branch, which still stops the install");

  const dir = mkdtempSync(join(tmpdir(), "dkfail-"));
  try {
    const prog = `#!/usr/bin/env bash
set -uo pipefail
print_error() { echo "[ERROR] $1" >&2; }
pg_isready() { echo "localhost:5432 - accepting connections"; }
_dk_rc=124
_dk_timeout=1800
_redacted_url="postgresql://exsiem_user:***@localhost:5432/exsiem_db"
DB_HOST=localhost; DB_PORT=5432; DB_NAME=exsiem_db; DB_USER=exsiem_user
INSTALL_DIR=/opt/exsiem; SERVICE_USER=exsiem
EXSIEM_TMPDIR="${dir}"
${branch.replace(/^\s+/, "")}
`;
    writeFileSync(join(dir, "f.sh"), prog);
    // Every variable the extracted branch reads must be defined here, because
    // it runs under `set -u`: an undefined one aborts the shell PART WAY
    // through, so the first message is emitted and the rest are not, and the
    // assertions below then read as the installer having dropped them.
    // EXSIEM_TMPDIR is the live case — 2.1389.0 moved the push log off a fixed
    // /tmp path into it, and this harness went red on a correct change with
    // nothing to say why. (install-schema-step-preserves-indexes had the same
    // gap, from the same commit.)
    const run = spawnSync("bash", [join(dir, "f.sh")], { encoding: "utf8" });
    const out = String(run.stdout ?? "") + String(run.stderr ?? "");
    console.log(out.trim().split("\n").map((l) => "    " + l).join("\n"));
    ok(!/unbound variable|command not found/.test(out),
      `the extracted branch ran to completion${/unbound variable|command not found/.test(out) ? ` — the shell said: ${(out.match(/.*(?:unbound variable|command not found).*/) ?? [""])[0].trim().slice(0, 110)}` : ""}`);

    ok(/TIMED OUT after 1800s/.test(out), "the message names the ceiling that was actually in force");
    ok(/large, not broken|still introspecting/i.test(out),
      "…says a timeout usually means a big database rather than a fault");
    ok(/schema is exactly as it was|Nothing was applied/i.test(out),
      "…states that nothing was applied, which is the operator's first question");
    ok(/EXSIEM_DB_PUSH_TIMEOUT_SECS=\d+/.test(out), "…offers the bigger budget, as a command to paste");
    ok(/npm run db:migrate/.test(out), "…and the way to run the step alone, unbounded, and watch it");
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed > 0) {
  console.log("\nFailures:");
  for (const f of fails) console.log(`  - ${f}`);
  process.exit(1);
}
