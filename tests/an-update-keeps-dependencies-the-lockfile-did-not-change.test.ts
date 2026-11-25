/** ExSIEM — release regression test. */
/**
 * exsiem-update does not reinstall dependencies the release did not change.
 *
 * WHY. Every update ran `npm ci`, which deletes node_modules and installs
 * ~950 packages again, and snapshotted node_modules first so that a failed
 * install could be undone. Most releases do not touch package-lock.json, so
 * most updates did both to end up with the tree they started with — and
 * depended on the registry (or a complete offline cache) for nothing.
 *
 * The last clean `npm ci` now leaves a stamp inside node_modules: the hash of
 * the lockfile it installed and the Node version it ran under. An update whose
 * lockfile and Node match it, and whose build tools are present, keeps
 * node_modules.
 *
 * This runs the updater's own dependency step, cut out of install.sh, in a
 * scratch install tree with `npm` replaced by a recorder that behaves like npm
 * where it matters (`npm ci` deletes node_modules before it installs):
 *
 *   1. a first update installs, and stamps what it installed;
 *   2. a second update with the same lockfile runs no npm at all, takes no
 *      snapshot, and leaves node_modules exactly as it was;
 *   3. a changed lockfile, a different Node, missing build tools, or
 *      EXSIEM_UPDATE_REINSTALL_DEPS=1 each reinstall;
 *   4. an install that needed the `npm install` fallback leaves no stamp, so
 *      the next update installs from the lockfile again;
 *   5. the setting is in the configuration reference and the README says what
 *      an update skips.
 *
 * Not covered here: a real registry, and a real exsiem-update run end to end —
 * the installer lanes (installer-ubuntu.yml, installer-rhel.yml) run that.
 *
 * Run: npx tsx tests/an-update-keeps-dependencies-the-lockfile-did-not-change.test.ts
 */
import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: unknown, m: string) => {
  if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); }
};

const install = readFileSync(join(ROOT, "install.sh"), "utf8");
const START = "# ── Step 3: Install dependencies";
const END = "# ── Step 4: Build";
const iStart = install.indexOf(START), iEnd = install.indexOf(END);
ok(iStart > 0 && iEnd > iStart, "the dependency step is in the generated updater, directly before the build");
const block = install.slice(iStart, iEnd);

const tmp = mkdtempSync(join(tmpdir(), "exsiem-upddeps-"));
const inst = join(tmp, "install"), backup = join(tmp, "backup"), bin = join(tmp, "bin");
const calls = join(tmp, "npm-calls"), nm = join(inst, "node_modules"), stamp = join(nm, ".exsiem-deps");
for (const d of [inst, backup, bin]) mkdirSync(d, { recursive: true });

// npm, as far as this step can tell: `ci` empties node_modules and installs;
// `install` installs over what is there. Either can be told to fail or to
// leave the build tools out.
writeFileSync(join(bin, "npm"), `#!/bin/bash
echo "$*" >> "${calls}"
case "$1" in
  ci)      [[ -e "${tmp}/ci-fails" ]] && exit 1; rm -rf node_modules ;;
  install) [[ -e "${tmp}/install-fails" ]] && exit 1 ;;
  *) exit 0 ;;
esac
mkdir -p node_modules/.bin node_modules/left-pad
echo "installed by npm $1" > node_modules/left-pad/index.js
if [[ ! -e "${tmp}/no-vite" ]]; then printf '#!/bin/sh\\n' > node_modules/.bin/vite; chmod +x node_modules/.bin/vite; fi
`);
chmodSync(join(bin, "npm"), 0o755);
// A second Node "version", for the case where the runtime moved under an unchanged lockfile.
const otherBin = join(tmp, "other-node");
mkdirSync(otherBin);
writeFileSync(join(otherBin, "node"), `#!/bin/bash\n[[ "$1" == "-v" ]] && { echo v99.0.0; exit 0; }\nexec "${process.execPath}" "$@"\n`);
chmodSync(join(otherBin, "node"), 0o755);

const lock = (body: string) => writeFileSync(join(inst, "package-lock.json"), body);
const lockSha = () => createHash("sha256").update(readFileSync(join(inst, "package-lock.json"))).digest("hex");
const npmCalls = () => (existsSync(calls) ? readFileSync(calls, "utf8").trim().split("\n").filter(Boolean) : []);

function update(env: Record<string, string> = {}, opts: { otherNode?: boolean } = {}): { out: string; calls: string[] } {
  rmSync(calls, { force: true });
  const script = [
    "set -euo pipefail",
    'log()  { echo "[UPDATE] $*"; }', 'warn() { echo "[WARN] $*"; }', 'die()  { echo "[DIE] $*" >&2; exit 1; }',
    "_step() { :; }",
    // Every call in the step is `sudo -u "$SVC_USER" [VAR=value …] command …`.
    'sudo() { shift 2; env "$@"; }',
    `INSTALL_DIR="${inst}"; BACKUP_DIR="${backup}"; BACKUP_ROOT="${backup}"; SVC_USER=exsiem; _STRICT_OFFLINE=false`,
    `cd "${inst}"`,
    block,
    'echo "REACHED THE BUILD"',
  ].join("\n");
  const out = execFileSync("bash", ["-c", script], {
    encoding: "utf8", env: { ...process.env, PATH: `${opts.otherNode ? otherBin + ":" : ""}${bin}:${dirname(process.execPath)}:${process.env.PATH}`, ...env },
  });
  return { out, calls: npmCalls() };
}

try {
  console.log("\n=== 1. a first update ===");
  lock('{"lockfileVersion":3,"packages":{"":{"name":"x"}}}\n');
  let r = update();
  ok(r.calls.length === 1 && r.calls[0].startsWith("ci"), `it runs npm ci once  [${r.calls.join(" | ")}]`);
  ok(existsSync(stamp) && readFileSync(stamp, "utf8") === `lock=${lockSha()} node=${process.version}`,
    `and stamps node_modules with the lockfile hash and the Node version  [${existsSync(stamp) ? readFileSync(stamp, "utf8").slice(0, 30) + "…" : "no stamp"}]`);
  ok(/REACHED THE BUILD/.test(r.out), "then goes on to the build");

  console.log("\n=== 2. a second update, same lockfile ===");
  writeFileSync(join(nm, "left-pad", "index.js"), "the tree as the last update left it");
  r = update();
  ok(r.calls.length === 0, `no npm command runs  [${r.calls.length} call(s)]`);
  ok(readFileSync(join(nm, "left-pad", "index.js"), "utf8") === "the tree as the last update left it", "node_modules is exactly as it was");
  ok(!/Snapshotting node_modules/.test(r.out) && !existsSync(join(backup, "node_modules.bak")), "no snapshot is taken of a tree nothing is about to change");
  ok(/keeping it/.test(r.out) && /EXSIEM_UPDATE_REINSTALL_DEPS=1/.test(r.out), "it says that it kept the tree, and how to reinstall anyway");
  ok(/REACHED THE BUILD/.test(r.out), "and it goes on to the build");

  console.log("\n=== 3. what does reinstall ===");
  r = update({ EXSIEM_UPDATE_REINSTALL_DEPS: "1" });
  ok(r.calls.length === 1 && r.calls[0].startsWith("ci"), "EXSIEM_UPDATE_REINSTALL_DEPS=1");
  lock('{"lockfileVersion":3,"packages":{"":{"name":"x"},"node_modules/new":{"version":"1.0.0"}}}\n');
  r = update();
  ok(r.calls.length === 1 && r.calls[0].startsWith("ci"), "a lockfile that changed by one package");
  ok(readFileSync(stamp, "utf8") === `lock=${lockSha()} node=${process.version}`, "…and the stamp now names the new lockfile");
  ok(update().calls.length === 0, "…after which the next update keeps the tree again");
  r = update({}, { otherNode: true });
  ok(r.calls.length === 1 && r.calls[0].startsWith("ci"), "a different Node under the same lockfile (native modules are built per runtime)");
  ok(/node=v99\.0\.0$/.test(readFileSync(stamp, "utf8")), "…stamped with that Node");
  r = update();
  ok(r.calls.length === 1, "…so going back to the first Node reinstalls once more");
  rmSync(join(nm, ".bin", "vite"));
  r = update();
  ok(r.calls.length === 1 && r.calls[0].startsWith("ci"), "a matching stamp over a tree whose build tools are missing");

  console.log("\n=== 4. an install that was not clean leaves no stamp ===");
  lock('{"lockfileVersion":3,"packages":{"":{"name":"y"}}}\n');
  writeFileSync(join(tmp, "ci-fails"), "");
  r = update();
  ok(r.calls.length === 2 && r.calls[0].startsWith("ci") && r.calls[1].startsWith("install"), `npm ci fails and npm install is tried  [${r.calls.join(" | ")}]`);
  ok(!existsSync(stamp) || readFileSync(stamp, "utf8") !== `lock=${lockSha()} node=${process.version}`, "no stamp claims this lockfile was installed");
  rmSync(join(tmp, "ci-fails"));
  r = update();
  ok(r.calls.length === 1 && r.calls[0].startsWith("ci"), "so the next update installs from the lockfile");
  writeFileSync(join(tmp, "no-vite"), "");
  lock('{"lockfileVersion":3,"packages":{"":{"name":"z"}}}\n');
  r = update();
  ok(!existsSync(stamp) || readFileSync(stamp, "utf8") !== `lock=${lockSha()} node=${process.version}`, "an npm ci that left the build tools out is not stamped either");

  console.log("\n=== 5. it is written down ===");
  const cfg = readFileSync(join(ROOT, "docs/CONFIGURATION.md"), "utf8");
  ok(/\| `EXSIEM_UPDATE_REINSTALL_DEPS` \|/.test(cfg), "docs/CONFIGURATION.md has an entry for EXSIEM_UPDATE_REINSTALL_DEPS");
  const readme = readFileSync(join(ROOT, "README.md"), "utf8");
  ok(/EXSIEM_UPDATE_REINSTALL_DEPS/.test(readme) && /package-lock\.json/.test(readme), "README says an update keeps dependencies when package-lock.json is unchanged, and names the override");
  ok(/sudo -u "\$SVC_USER" (head|cat)[^\n]*"\$_deps_stamp"/.test(block) && /sudo -u "\$SVC_USER" tee "\$_deps_stamp"/.test(block),
    "the stamp is read and written as the service user — root follows no link out of node_modules");
} finally {
  rmSync(tmp, { recursive: true, force: true });
}

console.log(`\n${failed === 0 ? "✅" : "❌"} update dependency step: ${passed} passed, ${failed} failed`);
if (failed) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
