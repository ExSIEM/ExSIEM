/** ExSIEM — release regression test. */
/**
 * Every system install.sh accepts has a lane that runs a whole install on it —
 * and neither lane can pass without doing the things it exists to prove.
 *
 * "Installer on Ubuntu" and "Installer on RHEL" boot real cloud images and run
 * install.sh, exsiem-update and uninstall.sh on them. They take a quarter of an
 * hour per system, so they run when the installer changes, not on every push.
 * This gate runs on every push and holds their shape:
 *
 *   1. every release check_os accepts is in a lane's matrix — a release added
 *      to the installer's list without a machine to run it on fails here;
 *   2. each host check REQUIRES the firewall (and on RHEL, SELinux enforcing):
 *      a guest with neither cannot pass;
 *   3. the sequence is the whole life of an install: install, reboot (proved by
 *      a changed boot id), re-install, an update refused for memory that
 *      changes nothing, a real update, uninstall;
 *   4. a step the installer SKIPS fails the job. The first Ubuntu runs skipped
 *      PostgreSQL tuning and the self-verification on all three releases and
 *      still ended "installed" — the reason was two yellow lines;
 *   5. images are checked against the distribution's published checksum, a
 *      missing /dev/kvm fails rather than passes, and no lane is left
 *      listening on a development branch.
 *
 * Run: npx tsx tests/install-lanes-prove-the-install.test.ts
 */
import { readFileSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: unknown, m: string) => {
  if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); }
};

const install = read("install.sh");
const ubuntuReleases = [...(/local -a supported=\(([^)]*)\)/.exec(install)?.[1] ?? "").matchAll(/"([\d.]+)"/g)].map((m) => m[1]);
const elReleases = [...(/local -a supported_el=\(([^)]*)\)/.exec(install)?.[1] ?? "").matchAll(/"(\d+)"/g)].map((m) => m[1]);
ok(ubuntuReleases.length >= 3 && elReleases.length >= 2, `check_os's lists are readable (Ubuntu ${ubuntuReleases.join(", ")}; RHEL family ${elReleases.join(", ")})`);

type Lane = { file: string; hostTest: string; require: RegExp; label: string };
const lanes: Lane[] = [
  { file: ".github/workflows/installer-ubuntu.yml", hostTest: "tests/ubuntu-installed-host.test.sh", require: /EXSIEM_EXPECT_UFW=1/, label: "Ubuntu" },
  { file: ".github/workflows/installer-rhel.yml", hostTest: "tests/rhel-installed-host.test.sh", require: /EXSIEM_EXPECT_SELINUX=enforcing EXSIEM_EXPECT_FIREWALLD=1/, label: "RHEL family" },
];

console.log("\n── 1. every accepted release has a machine ──");
{
  const u = existsSync(join(ROOT, lanes[0].file)) ? read(lanes[0].file) : "";
  ok(u !== "", `${lanes[0].file} exists`);
  for (const v of ubuntuReleases) ok(new RegExp(`version: "${v.replace(".", "\\.")}"\\n\\s+image: https://cloud-images\\.ubuntu\\.com/`).test(u), `Ubuntu ${v} is installed on Canonical's own cloud image`);
  const r = read(lanes[1].file);
  for (const id of ["almalinux", "rocky"]) for (const m of elReleases) ok(new RegExp(`id: ${id}\\n\\s+major: "${m}"`).test(r), `${id} ${m} is installed on its own cloud image`);
}

for (const lane of lanes) {
  console.log(`\n── ${lane.label}: ${lane.file} ──`);
  const wf = read(lane.file);
  const vm = wf.slice(wf.indexOf("\n  vm:"), wf.includes("\n  red-hat-ubi:") ? wf.indexOf("\n  red-hat-ubi:") : undefined);
  const base = lane.hostTest.split("/").pop()!.replace(/\./g, "\\.");
  const hostRuns = [...vm.matchAll(new RegExp(`^.*${base} (installed|uninstalled).*$`, "gm"))].map((m) => m[0]);
  ok(existsSync(join(ROOT, lane.hostTest)), `${lane.hostTest} exists`);
  ok(hostRuns.length >= 5, `the host is checked after install, reboot, re-install, update and uninstall (${hostRuns.length} runs)`);
  ok(hostRuns.every((l) => lane.require.test(l)), `every one of them requires what the lane is for (${lane.require.source})`);
  ok(hostRuns.filter((l) => / uninstalled/.test(l)).length === 1 && / uninstalled/.test(hostRuns[hostRuns.length - 1]), "the last check is of the host after uninstall.sh");

  const order = ["sudo bash install.sh --yes", "The installer skipped nothing", "systemctl reboot", "Run the installer again", "exsiem-update refuses, and changes nothing", "sudo exsiem-update --source", "uninstall.sh --force"];
  const at = order.map((n) => vm.indexOf(n));
  ok(at.every((i) => i > 0) && at.every((i, k) => k === 0 || i > at[k - 1]), "the steps run in the order of an install's life: install, nothing skipped, reboot, re-install, refused update, update, uninstall");
  ok(/boot_id[\s\S]{0,900}did not actually reboot/.test(vm), "the reboot is proved by a changed boot id");

  const skipped = vm.slice(vm.indexOf("- name: The installer skipped nothing"), vm.indexOf("- name: The installed host"));
  for (const phrase of ["Not staging", "skipping PostgreSQL tuning", "pg-tune.sh encountered a non-fatal error", "health check timed out", "Validator: [0-9]+ check\\(s\\) failed"]) {
    ok(skipped.includes(phrase), `a job fails when the install log says "${phrase.replace("[0-9]+ ", "N ").replace(/\\/g, "")}"`);
  }
  ok(/exit 1/.test(skipped), "…with a failing exit, not a note");
  // The phrases are the installer's own words: if a message is reworded, the lane must follow.
  for (const said of ["Not staging $src/$rel for root", "skipping PostgreSQL tuning", "pg-tune.sh encountered a non-fatal error", "health check timed out", "check(s) failed — inspect"]) {
    ok(install.includes(said), `install.sh still words that warning "${said}"`);
  }

  const refuse = vm.slice(vm.indexOf("- name: exsiem-update refuses, and changes nothing"), vm.indexOf("- name: sudo exsiem-update --source"));
  ok(/swapoff -a/.test(refuse) && /EXSIEM_UPDATE_MIN_FREE_MB=999999/.test(refuse), "the refusal is forced (swap off, a floor no machine meets), so it does not depend on the guest's free memory");
  ok(/"\$before" == "\$after"/.test(refuse) && /Creating rollback point/.test(refuse) && /api\/health/.test(refuse), "…and it checks nothing changed: rollback points, VERSION, the service process, and that ExSIEM still answers");
  ok(/has no swap after the reboot/.test(vm), "the real update refuses to run on a guest whose swap did not survive the reboot");

  ok(/sha256sum/.test(vm) && /does not match the published checksum/.test(vm), "the cloud image is checked against the distribution's published checksum");
  ok(/has no \/dev\/kvm[\s\S]{0,300}exit 1/.test(vm), "without KVM the job fails and says why");
  ok(/detect-zeroes=unmap/.test(vm) && /rm -rf \/usr\/share\/dotnet/.test(vm), "the runner is given room and zero writes take no image space (a full runner disk loses the job and its logs)");
  ok(/- name: sudo bash uninstall\.sh --force[^\n]*\n\s+timeout-minutes: \d+/.test(vm) && /- name: sudo exsiem-update --source[^\n]*\n\s+timeout-minutes: \d+/.test(vm), "the two longest steps are bounded, so a hang fails with its logs");
  for (const p of ["install.sh", "uninstall.sh", "scripts/pg-tune.sh", lane.hostTest]) ok(new RegExp(`^\\s+- ${p.replace(/[./]/g, "\\$&")}$`, "m").test(wf), `a change to ${p} on main runs the lane`);
  ok(/^\s+branches: \[main\]$/m.test(wf), "the lane listens on main only");
  ok(/workflow_dispatch:/.test(wf) && /schedule:/.test(wf), "…and can be run on demand and runs weekly");
}

console.log("\n── the README says how each family is checked ──");
{
  const readme = read("README.md");
  ok(readme.includes(".github/workflows/installer-ubuntu.yml") && readme.includes(".github/workflows/installer-rhel.yml"), "README links both lanes");
  ok(!/there is not yet a job that runs a whole install on an Ubuntu virtual machine/.test(readme), "…and no longer says Ubuntu has no such job");
}

console.log("\n── installer_test.sh runs somewhere ──");
{
  // It needs root and runs the real uninstaller, so no CI runner can run it —
  // and it ran nowhere while one of its checks failed. The Ubuntu lane's fresh
  // host runs it before the install.
  const wf = read(".github/workflows/installer-ubuntu.yml");
  const iTest = wf.indexOf("sudo bash installer_test.sh");
  const iInstall = wf.indexOf("sudo bash install.sh --yes");
  ok(iTest >= 0 && iTest < iInstall, "the Ubuntu lane runs installer_test.sh on the host BEFORE anything is installed");
  ok(/grep -aq "ALL \[0-9\]\* CHECKS PASSED" vm\/installer-test\.log/.test(wf), "…and the step fails unless every check passed");
}

console.log(`\n  Install lanes: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFAILURES:"); for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
console.log("✅ every supported system has a lane that installs, reboots, updates and uninstalls on it, and neither lane can pass idle.");
