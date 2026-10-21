/**
 * A step that failed must not print [OK], and nothing may stop to ask a human.
 *
 * TWO DEFECTS, BOTH OBSERVED ON A REAL INSTALL, three lines apart in the log.
 *
 * 1. THE SWALLOWED VERDICT. The Windows agent .exe and .msi steps piped their
 *    output through `sed` to indent it:
 *
 *        if sudo -u "$SERVICE_USER" … fetch-agent-msi.sh 2>&1 | sed 's/^/    /'; then
 *            print_success "Windows agent MSI cached (…)"
 *
 *    A pipeline's exit status is its LAST command's. `sed` always succeeds, so
 *    the `if` took the success branch no matter what happened upstream:
 *
 *        Could not download ExSIEMAgent-1.29.7.msi from GitHub Releases.
 *        [OK]    Windows agent MSI cached (Agents page will serve ExSIEMAgent.msi)
 *
 *    The same defect class as the apt index that reported "System up to date",
 *    arrived by the same route: a cosmetic change (indent the output) silently
 *    disabled a check. Four sites — install.sh's two, and the two in the
 *    exsiem-update helper it generates.
 *
 * 2. THE PROMPT. tools/fetch-agent-msi.sh asks git for a credential with
 *    `git credential fill`. With nothing stored, git PROMPTS — on /dev/tty,
 *    which the script's `2>/dev/null` does not touch — and the install stopped
 *    dead waiting for a GitHub username and password. Under
 *    `curl … | sudo bash` it is worse than a wait: there is no human on that
 *    terminal, and the read consumes the installer's own source as the answer.
 *
 * HOW THIS TESTS THEM. The real `if` blocks are lifted out of install.sh and
 * run with a stubbed helper that fails the way the live one did; and the real
 * gh_token() is run with a `git` that prompts unless told not to. Reading the
 * script for `pipefail` would pass on a script that never runs these.
 *
 * Run:
 *   npx tsx tests/install-agent-artifact-steps-report-truthfully.test.ts
 */
import { execFileSync } from "child_process";
import { mkdtempSync, mkdirSync, writeFileSync, chmodSync, rmSync, readFileSync, existsSync } from "fs";
import { tmpdir } from "os";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const here = dirname(fileURLToPath(import.meta.url));
const ROOT = join(here, "..");
const script = readFileSync(join(ROOT, "install.sh"), "utf8");

/** The `if … fetch-agent-msi.sh …; then … fi` block, by if/fi matching. */
function extractIfBlock(needle: string): string {
  const lines = script.split("\n");
  const from = lines.findIndex((l) => l.trim().startsWith("if ") && l.includes(needle));
  if (from < 0) throw new Error(`no 'if' line containing ${needle}`);
  let depth = 0;
  for (let i = from; i < lines.length; i++) {
    const t = lines[i].trim();
    if (t.startsWith("if ")) depth++;
    else if (t === "fi") { depth--; if (depth === 0) return lines.slice(from, i + 1).join("\n"); }
  }
  throw new Error("unterminated if");
}

/**
 * The MSI step branches on the helper's EXIT CODE — 0 cached, 3 skipped
 * (release downloads are off on this server), 4 not published yet (no release
 * on the public repository carries it), anything else failed —
 * so it is a `case`, lifted from its `_msi_rc=0` through the closing `esac`.
 * `local` is dropped: the lifted block runs at top level here.
 */
function extractMsiStep(): string {
  const lines = script.split("\n");
  const from = lines.findIndex((l) => /^\s*(local )?_msi_rc=0$/.test(l));
  if (from < 0) throw new Error("no '_msi_rc=0' line in install.sh");
  const to = lines.findIndex((l, i) => i > from && l.trim() === "esac");
  if (to < 0) throw new Error("unterminated case");
  return lines.slice(from, to + 1).join("\n").replace(/^\s*local /, "");
}
void extractIfBlock;
const msiBlock = extractMsiStep();
ok(msiBlock.includes("fetch-agent-msi.sh") && msiBlock.includes("print_success") && msiBlock.includes("print_warning") && msiBlock.includes("print_status"),
  "extracted the MSI step (its three outcomes) from install.sh");

console.log("\n=== a download that failed is not reported as cached ===");
{
  const dir = mkdtempSync(join(tmpdir(), "msi-"));
  try {
    // `sudo -u <user> <cmd>` → just run <cmd>. The stubbed fetch script says
    // what the real one said on the live install, then exits non-zero.
    writeFileSync(join(dir, "sudo"), `#!/usr/bin/env bash
while [[ "\${1:-}" == -* ]]; do case "$1" in -u) shift 2 ;; *) shift ;; esac; done
env_done=0
while [[ "\${1:-}" == *=* ]]; do shift; done
exec "$@"
`);
    chmodSync(join(dir, "sudo"), 0o755);
    mkdirSync(join(dir, "tools"), { recursive: true });
    const fake = join(dir, "tools", "fetch-agent-msi.sh");
    writeFileSync(fake, `#!/usr/bin/env bash
echo "Could not download ExSIEMAgent-1.29.7.msi from GitHub Releases."
exit 1
`);
    chmodSync(fake, 0o755);

    const prog = `#!/usr/bin/env bash
set -e
export PATH="${dir}:$PATH"
print_success() { echo "[OK] $1"; }
print_warning() { echo "[WARN] $1"; }
print_status() { echo "[STATUS] $1"; }
SERVICE_USER=exsiem
INSTALL_DIR="${dir}"
${msiBlock.replace(/^\s+/, "")}
`;
    writeFileSync(join(dir, "run.sh"), prog);
    const out = execFileSync("bash", [join(dir, "run.sh")], { encoding: "utf8" });
    console.log(out.trim().split("\n").map((l) => "    " + l).join("\n"));

    // THE ASSERTION THAT MATTERS.
    ok(!/\[OK\].*MSI cached/.test(out),
      "a failed fetch does NOT print the green 'MSI cached' tick");
    ok(/\[WARN\].*not cached/.test(out),
      "…it takes the warning branch, which says what to run by hand");
    ok(/Could not download/.test(out),
      "…and the helper's own output still reaches the log, indented as before");
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

console.log("\n=== a download that succeeded still reports success ===");
{
  const dir = mkdtempSync(join(tmpdir(), "msi-ok-"));
  try {
    writeFileSync(join(dir, "sudo"), `#!/usr/bin/env bash
while [[ "\${1:-}" == -* ]]; do case "$1" in -u) shift 2 ;; *) shift ;; esac; done
while [[ "\${1:-}" == *=* ]]; do shift; done
exec "$@"
`);
    chmodSync(join(dir, "sudo"), 0o755);
    mkdirSync(join(dir, "tools"), { recursive: true });
    writeFileSync(join(dir, "tools", "fetch-agent-msi.sh"), `#!/usr/bin/env bash
echo "Cached ExSIEMAgent-1.29.7.msi"
exit 0
`);
    chmodSync(join(dir, "tools", "fetch-agent-msi.sh"), 0o755);
    const prog = `#!/usr/bin/env bash
set -e
export PATH="${dir}:$PATH"
print_success() { echo "[OK] $1"; }
print_warning() { echo "[WARN] $1"; }
print_status() { echo "[STATUS] $1"; }
SERVICE_USER=exsiem
INSTALL_DIR="${dir}"
${msiBlock.replace(/^\s+/, "")}
`;
    writeFileSync(join(dir, "run.sh"), prog);
    const out = execFileSync("bash", [join(dir, "run.sh")], { encoding: "utf8" });
    ok(/\[OK\].*MSI cached/.test(out), "the success path is untouched");
    ok(!/\[WARN\]/.test(out), "…with no warning alongside it");
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

console.log("\n=== 'switched off' (exit 3) and 'not published yet' (exit 4) are skips, not failures ===");
for (const [code, said, want] of [
  [3, "Not fetched: release downloads are switched off on this server", /\[STATUS\].*skipped — release downloads are off/],
  [4, "Not published yet: no release on the public repository carries the MSI", /\[STATUS\].*not published yet/],
] as const) {
  const dir = mkdtempSync(join(tmpdir(), "msi-skip-"));
  try {
    writeFileSync(join(dir, "sudo"), `#!/usr/bin/env bash
while [[ "\${1:-}" == -* ]]; do case "$1" in -u) shift 2 ;; *) shift ;; esac; done
while [[ "\${1:-}" == *=* ]]; do shift; done
exec "$@"
`);
    chmodSync(join(dir, "sudo"), 0o755);
    mkdirSync(join(dir, "tools"), { recursive: true });
    writeFileSync(join(dir, "tools", "fetch-agent-msi.sh"), `#!/usr/bin/env bash
echo "${said}"
exit ${code}
`);
    chmodSync(join(dir, "tools", "fetch-agent-msi.sh"), 0o755);
    const prog = `#!/usr/bin/env bash
set -e
export PATH="${dir}:$PATH"
print_success() { echo "[OK] $1"; }
print_warning() { echo "[WARN] $1"; }
print_status() { echo "[STATUS] $1"; }
SERVICE_USER=exsiem
INSTALL_DIR="${dir}"
${msiBlock.replace(/^\s+/, "")}
`;
    writeFileSync(join(dir, "run.sh"), prog);
    const out = execFileSync("bash", [join(dir, "run.sh")], { encoding: "utf8" });
    ok(want.test(out), `exit ${code} prints a status line saying what happened (${out.trim().split("\n").pop()})`);
    ok(!/\[OK\]/.test(out) && !/\[WARN\]/.test(out), "…neither a green tick nor a warning about a failed download");
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

console.log("\n=== the credential lookup never stops to ask a human ===");
{
  const src = readFileSync(join(ROOT, "tools", "fetch-agent-msi.sh"), "utf8");
  const start = src.indexOf("gh_token() {");
  const end = src.indexOf("\n}", start);
  const ghToken = src.slice(start, end + 2);
  ok(ghToken.includes("git credential fill"), "extracted gh_token() from tools/fetch-agent-msi.sh");

  const dir = mkdtempSync(join(tmpdir(), "cred-"));
  try {
    // A `git` that behaves like the real one: it prompts unless prompting is
    // disabled. The prompt goes to stdout here so the test can see it at all —
    // the real one writes to /dev/tty, which is exactly why `2>/dev/null` did
    // not hide it and why the install stopped.
    // The prompt is recorded to a FILE, not to stdout. That is not a
    // convenience — it is the defect. Real git writes "Username for
    // 'https://github.com':" to /dev/tty, so it goes neither through the
    // pipeline nor through the `2>/dev/null` the script already had, which is
    // why nothing suppressed it and why the install simply stopped.
    //
    // An earlier version of this shim echoed to stdout; the pipeline ate it and
    // the assertion passed with the defect reintroduced. A gate that cannot
    // fail is not protection.
    const promptLog = join(dir, "prompted.txt");
    writeFileSync(join(dir, "git"), `#!/usr/bin/env bash
if [[ "\${1:-}" == "credential" ]]; then
  if [[ "\${GIT_TERMINAL_PROMPT:-}" == "0" ]]; then
    echo "REFUSED: terminal prompts disabled" >&2
    exit 128
  fi
  # Stands in for /dev/tty: out of band, invisible to the caller's redirections.
  echo "Username for 'https://github.com':" >> "${promptLog}"
  exit 0
fi
exit 0
`);
    chmodSync(join(dir, "git"), 0o755);
    // Unset every variable the environment might already be supplying. This
    // bit twice while the gate was being written, both times making it green
    // on a defect that was present:
    //
    //   GITHUB_TOKEN        — gh_token answers from it first and never reaches
    //                         the git path this case is about;
    //   GIT_TERMINAL_PROMPT — already 0 in some environments, so the shim's
    //                         refuse branch fired no matter what the SCRIPT
    //                         set, and the assertion could not fail.
    //
    // Only what tools/fetch-agent-msi.sh sets for itself may count here. A test
    // states the environment it describes rather than inheriting one.
    const prog = `#!/usr/bin/env bash
set -euo pipefail
unset EXSIEM_RELEASE_TOKEN GITHUB_TOKEN GIT_TERMINAL_PROMPT GIT_ASKPASS SSH_ASKPASS
export PATH="${dir}:$PATH"
${ghToken}
tok="$(gh_token || true)"
echo "TOKEN=[$tok]"
`;
    writeFileSync(join(dir, "run.sh"), prog);
    const started = Date.now();
    const out = execFileSync("bash", [join(dir, "run.sh")], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    const took = Date.now() - started;

    ok(!existsSync(promptLog), "git is never given the chance to ask for a username");
    ok(/TOKEN=\[\]/.test(out), "…and with nothing stored it yields no token, so the caller falls back to the public URL");
    ok(took < 10_000, `…without hanging (${took}ms)`);
    ok(/GIT_ASKPASS/.test(ghToken) && /DISPLAY=/.test(ghToken),
      "a configured GUI askpass helper cannot open a dialog either");
    ok(/timeout/.test(ghToken),
      "and a credential helper that hangs is bounded, since a hang has no prompt to explain it");

    // The other half of the contract: an explicit token short-circuits git
    // entirely, so an air-gapped or credential-less host is never even at risk
    // of the prompt when the operator has supplied one.
    const withToken = `#!/usr/bin/env bash
set -euo pipefail
unset EXSIEM_RELEASE_TOKEN GIT_TERMINAL_PROMPT GIT_ASKPASS SSH_ASKPASS
export GITHUB_TOKEN=ghp_supplied
export PATH="${dir}:$PATH"
${ghToken}
echo "TOKEN=[$(gh_token || true)]"
`;
    writeFileSync(join(dir, "run2.sh"), withToken);
    const out2 = execFileSync("bash", [join(dir, "run2.sh")], { encoding: "utf8" });
    ok(/TOKEN=\[ghp_supplied\]/.test(out2), "GITHUB_TOKEN is used as-is");
    ok(!existsSync(promptLog), "…and git is not consulted at all");
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

console.log("\n=== no step anywhere decides its verdict from a formatting pipe ===");
{
  // The source-level companion: these four were found by reading, and a fifth
  // added later would not announce itself.
  const offenders = script.split("\n")
    .map((l, i) => ({ l, n: i + 1 }))
    .filter(({ l }) => /^\s*if\s+(?!\().*\|\s*sed\b/.test(l));
  for (const o of offenders) console.log(`    install.sh:${o.n}: ${o.l.trim().slice(0, 100)}`);
  ok(offenders.length === 0,
    `no 'if <cmd> | sed' remains (found ${offenders.length}) — sed's exit status is not the command's`);
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed > 0) {
  console.log("\nFailures:");
  for (const f of fails) console.log(`  - ${f}`);
  process.exit(1);
}
