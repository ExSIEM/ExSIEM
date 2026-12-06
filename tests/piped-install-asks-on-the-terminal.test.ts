/** ExSIEM — release regression test. */
/**
 * The README's one-command install — `curl … | sudo bash -s -- --tls-self-signed`
 * — gets past the deployment-mode question, with or without a terminal.
 *
 * In a piped install stdin IS the pipe, and by the time main() runs the pipe is
 * at EOF (bash has read the script to its last `fi`). The mode question used a
 * bare `read -rp … choice`: it hit that EOF, returned non-zero, and `set -e`
 * ended the install right after printing the menu — exit 1, no message. For a
 * person at a terminal as much as for cloud-init: their keyboard is not stdin.
 * The first run of .github/workflows/installer-one-liner.yml found it; every
 * other lane runs `bash install.sh` from a clone, where stdin is not the script.
 *
 * Checked by RUNNING select_deployment_mode from the real install.sh:
 *   1. no terminal at all (setsid, stdin at EOF): standalone, said out loud;
 *   2. a terminal behind a pipe (util-linux `script` gives the pty, stdin is a
 *      pipe at EOF): the person's answer is read from the terminal;
 *   3. no prompting `read` in install.sh can end the install on EOF: each goes
 *      through _ask, falls back with `||`, or is behind a [[ -t 0 ]] check.
 *
 * Run: npx tsx tests/piped-install-asks-on-the-terminal.test.ts
 */
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const INSTALL = process.env.EXSIEM_INSTALL_SH || join(ROOT, "install.sh");
let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: unknown, m: string) => {
  if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); }
};
const plain = (s: string) => s.replace(/\x1b\[[0-9;]*m/g, "").replace(/\r/g, "");
const have = (cmd: string) => spawnSync("bash", ["-c", `command -v ${cmd}`]).status === 0;

// The function, as main() calls it: sourced from the real file (install.sh runs
// main only when executed), `set -e` on, stdin a pipe that is already at EOF.
const body = (q: string) =>
  `source ${q} >/dev/null 2>&1; set -e; ASSUME_YES=false; DEPLOY_MODE=""; ` +
  `exec 0< <(true); select_deployment_mode; echo "RESULT MODE=$DEPLOY_MODE"`;
const q = `'${INSTALL.replace(/'/g, `'\\''`)}'`;

console.log("\n── 1. no terminal at all ──");
if (!have("setsid")) ok(!process.env.CI, "setsid is available (util-linux) — required under CI");
else {
  const r = spawnSync("setsid", ["bash", "-c", body(q)], { stdio: ["ignore", "pipe", "pipe"], encoding: "utf8", timeout: 30_000 });
  const out = plain(`${r.stdout}${r.stderr}`);
  ok(r.status === 0, `select_deployment_mode returns instead of ending the install (exit ${r.status})`);
  ok(/RESULT MODE=standalone/.test(out), "…with standalone, the default");
  ok(/No terminal to ask on: defaulting to standalone/.test(out), "…and says so, naming --mode");
}

console.log("\n── 2. a terminal behind the pipe ──");
if (!have("script")) ok(!process.env.CI, "script is available (util-linux) — required under CI");
else {
  // The person types 4 (database node), then Enter at each later question.
  const typed = "4\n" + "\n".repeat(12);
  // Single-quoted: script hands this to sh -c, and double quotes would let that
  // outer shell expand $DEPLOY_MODE before bash ever ran the function.
  const inner = `bash -c '${body(q).replace(/'/g, `'\\''`)}'`;
  const r = spawnSync("script", ["-qec", inner, "/dev/null"], { input: typed, encoding: "utf8", timeout: 30_000 });
  const out = plain(`${r.stdout}${r.stderr}`);
  ok(/Deployment mode: database/.test(out), "the person's answer is read from the terminal, not the pipe (they chose 4: database)");
  ok(/RESULT MODE=database/.test(out), `…and the wizard finishes with it (exit ${r.status})`);
}

console.log("\n── 3. no prompting read can end the install on EOF ──");
{
  const lines = readFileSync(INSTALL, "utf8").split("\n");
  const askStart = lines.findIndex((l) => /^_ask\(\) \{/.test(l));
  const askEnd = askStart >= 0 ? lines.findIndex((l, i) => i > askStart && l === "}") : -1;
  const bad: string[] = [];
  lines.forEach((l, i) => {
    if (!/^\s*(?:IFS=\S*\s+)?read\b[^<|;]*\s-[a-z]*p\b/.test(l.replace(/^\s*(if|elif|then)\s+/, ""))) return;
    if (i > askStart && i < askEnd) return;                 // _ask itself
    if (/\|\|\s*\S/.test(l)) return;                         // falls back on EOF
    if (lines.slice(Math.max(0, i - 6), i).some((p) => /\[\[ -t 0 \]\]/.test(p))) return; // only with a terminal on stdin
    bad.push(`install.sh:${i + 1}: ${l.trim().slice(0, 100)}`);
  });
  ok(askStart >= 0 && askEnd > askStart, "_ask is defined");
  ok(bad.length === 0, `every prompt goes through _ask, falls back, or needs a terminal on stdin${bad.length ? ":\n      " + bad.join("\n      ") : ""}`);
}

console.log(`\n  Piped install prompts: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFAILURES:"); for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
