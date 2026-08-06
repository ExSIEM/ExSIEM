/**
 * A failed package-index refresh must never read as "System up to date".
 *
 * WHAT WENT WRONG. `update_system()` ran `apt-get update -qq || true`, discarding
 * the exit code, then judged success purely on `apt-get upgrade`. When every
 * mirror lookup fails — no DNS, blocked egress, a dead mirror — `upgrade` still
 * exits 0, because there is nothing to upgrade against a stale or empty index.
 * The installer printed "[OK] System up to date" and carried on, then failed
 * several steps later installing PostgreSQL, with the real cause hundreds of
 * lines earlier and no longer on screen.
 *
 * The damage is not just a wrong banner. Every apt install afterwards is a
 * gamble on whatever index is on disk, so on a long-lived host this can install
 * packages that are months old and missing security updates while reporting
 * success.
 *
 * HOW THIS TESTS IT. The scenario is reproduced exactly rather than asserted
 * against the source: a shimmed `apt-get` on PATH makes `update` exit non-zero
 * and `upgrade` exit zero, and `update_system` is invoked with the surrounding
 * helpers stubbed. Reading the script for the right substrings would pass on a
 * script that never calls the function.
 *
 * Run:
 *   npx tsx tests/installer-apt-refresh.test.ts
 */
import { execFileSync } from "child_process";
import { mkdtempSync, writeFileSync, chmodSync, rmSync, readFileSync } from "fs";
import { tmpdir } from "os";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const INSTALL_SH = join(here, "..", "install.sh");
const script = readFileSync(INSTALL_SH, "utf8");

/**
 * Extract update_system() and run it in isolation.
 *
 * install.sh is a single long script that would try to install a SIEM if
 * sourced, so the function under test is lifted out and given stub helpers. The
 * function body itself is the real one, byte for byte.
 */
function extractFunction(name: string): string {
  const start = script.indexOf(`${name}() {`);
  if (start < 0) throw new Error(`${name}() not found in install.sh`);
  let depth = 0, i = script.indexOf("{", start);
  const from = i;
  for (; i < script.length; i++) {
    if (script[i] === "{") depth++;
    else if (script[i] === "}") { depth--; if (depth === 0) break; }
  }
  return `${name}() ${script.slice(from, i + 1)}`;
}

const updateSystem = extractFunction("update_system");
ok(updateSystem.length > 200, "extracted update_system() from install.sh");

function runScenario(opts: { updateRc: number; upgradeRc: number; allowStale: boolean }): { rc: number; out: string } {
  const dir = mkdtempSync(join(tmpdir(), "exsiem-apt-"));
  try {
    // Shimmed apt-get: `update` and `upgrade` get independent exit codes, which
    // is the whole point — the real bug was treating them as one signal.
    const aptShim = `#!/usr/bin/env bash
for a in "$@"; do
  case "$a" in
    update)  echo "E: Failed to fetch — mirror unreachable" >&2; exit ${opts.updateRc} ;;
    upgrade) echo "0 upgraded, 0 newly installed."; exit ${opts.upgradeRc} ;;
  esac
done
exit 0
`;
    writeFileSync(join(dir, "apt-get"), aptShim); chmodSync(join(dir, "apt-get"), 0o755);
    for (const noop of ["dpkg"]) {
      writeFileSync(join(dir, noop), "#!/usr/bin/env bash\nexit 0\n"); chmodSync(join(dir, noop), 0o755);
    }

    const harness = `#!/usr/bin/env bash
set -uo pipefail
export PATH="${dir}:$PATH"
print_step()    { echo "[STEP] $*"; }
print_success() { echo "[OK] $*"; }
print_warning() { echo "[WARN] $*"; }
print_error()   { echo "[ERROR] $*"; }
_wait_for_dpkg_lock() { :; }
NETWORK_OFFLINE=false
ALLOW_STALE_INDEX=${opts.allowStale}
${updateSystem}
update_system
echo "__EXIT__=$?"
`;
    const hp = join(dir, "harness.sh");
    writeFileSync(hp, harness); chmodSync(hp, 0o755);
    try {
      const out = execFileSync("bash", [hp], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
      return { rc: 0, out };
    } catch (e: any) {
      return { rc: e.status ?? -1, out: `${e.stdout ?? ""}${e.stderr ?? ""}` };
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// ── The reported scenario: refresh fails, upgrade "succeeds" ────────────────
const broken = runScenario({ updateRc: 100, upgradeRc: 0, allowStale: false });
ok(!/\[OK\] System up to date/.test(broken.out),
  "a failed apt-get update never produces 'System up to date' — upgrade exiting 0 against a stale index says nothing");
ok(broken.rc !== 0,
  "…and the install FAILS rather than continuing, so the operator sees the cause here instead of a confusing PostgreSQL error later");
ok(/apt-get update failed/.test(broken.out),
  "…naming the actual failure");
ok(/--allow-stale-package-index/.test(broken.out),
  "…and offering the explicit override, so an operator with a known-good cached index is not stuck");

// ── The override is explicit, and still refuses to claim success ────────────
const stale = runScenario({ updateRc: 100, upgradeRc: 0, allowStale: true });
ok(stale.rc === 0, "--allow-stale-package-index lets the install proceed");
ok(!/\[OK\] System up to date/.test(stale.out),
  "…but still does NOT claim the system is up to date — it was upgraded against an index that was never refreshed");
ok(/STALE package index|--allow-stale-package-index was given/.test(stale.out),
  "…and says so explicitly, so the state is in the install log");

// ── The healthy path is unchanged ───────────────────────────────────────────
const healthy = runScenario({ updateRc: 0, upgradeRc: 0, allowStale: false });
ok(healthy.rc === 0 && /\[OK\] System up to date/.test(healthy.out),
  "when both update and upgrade succeed, the success banner is printed exactly as before");

// ── An interrupted upgrade is still reported ────────────────────────────────
const killed = runScenario({ updateRc: 0, upgradeRc: 143, allowStale: false });
ok(!/\[OK\] System up to date/.test(killed.out) && /exited with code 143/.test(killed.out),
  "a killed upgrade (SIGTERM, exit 143) is reported rather than masked — the earlier fix for this still holds");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("ALL PASS");
