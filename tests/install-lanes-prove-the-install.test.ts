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
 *   6. the README's one-liner (`curl … | sudo bash`) has its own lane, which
 *      runs README's line as written on a fresh host of each family, with no
 *      source tree copied over — the path every other lane skips.
 *
 * Run: npx tsx tests/install-lanes-prove-the-install.test.ts
 */
import { readFileSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { load as loadYaml } from "js-yaml";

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

console.log("\n── the multi-node modes have a lane of their own ──");
{
  // --mode database / manager / ingest were accepted on the RHEL family and
  // installed on none of it. This lane puts the three on three machines on one
  // LAN and checks what only a cluster can show.
  const wf = read(".github/workflows/installer-rhel-cluster.yml");
  const doc: any = loadYaml(wf);
  const names: string[] = (doc.jobs?.cluster?.strategy?.matrix?.include ?? []).map((m: any) => String(m.name));
  ok(names.some((n) => /\b9\b/.test(n)) && names.some((n) => /\b10\b/.test(n)), `it runs on a 9 and a 10 of the RHEL family (${names.join(", ")})`);
  for (const mode of ["database", "manager", "ingest"]) {
    ok(new RegExp(`install\\.sh --yes --mode ${mode}\\b`).test(wf), `it runs install.sh --mode ${mode}`);
  }
  const order = ["--mode database", "--mode manager", "--mode ingest", "uninstall.sh --force"].map((x) => wf.indexOf(x));
  ok(order.every((i, k) => i >= 0 && (k === 0 || i > order[k - 1])), "…database first, then the manager that needs it, then the ingest node that needs both, then back out");
  ok(/10\.77\.0\.99/.test(wf) && /5432/.test(wf), "a machine the database node was NOT told about is shown to be refused on 5432");
  ok(/validate-install\.sh/.test(wf), "the install's own validator is run on the manager, whose database is on another machine");
  ok(/--enrollment-token/.test(wf) && /cluster_nodes/.test(wf), "the ingest node is enrolled and the manager's record of it is read back");
  ok(/systemctl stop exsiem/.test(wf) && /with the manager stopped, all 5 lines/.test(wf), "logs are sent to the ingest node with the manager up AND with it stopped, and counted in the database");
  ok(/nothing is stored a second time/.test(wf), "…and counted again after the manager returns, so a duplicate would show");
  ok(/getenforce/.test(wf) && /firewall-cmd/.test(wf), "SELinux enforcing and firewalld are checked on the nodes");
  const on: any = doc.on ?? doc[true as any];
  ok(JSON.stringify(on?.push?.branches) === '["main"]' && (on?.push?.paths ?? []).includes("install.sh"), "it runs on a push to main that touches the installer — and on no other branch");
  ok("workflow_dispatch" in (on ?? {}), "…and on demand");
  const readme = read("README.md");
  ok(readme.includes(".github/workflows/installer-rhel-cluster.yml"), "README links the cluster lane");
  ok(!/App only \(no database, no Nginx\)/.test(readme), "README no longer says an ingest node has no Nginx (the installer has always given it one)");
}

console.log("\n── scripts/dev/installer_test.sh runs somewhere ──");
{
  // It needs root and runs the real uninstaller, so no CI runner can run it —
  // and it ran nowhere while one of its checks failed. The Ubuntu lane's fresh
  // host runs it before the install.
  const wf = read(".github/workflows/installer-ubuntu.yml");
  const iTest = wf.indexOf("sudo bash scripts/dev/installer_test.sh");
  const iInstall = wf.indexOf("sudo bash install.sh --yes");
  ok(iTest >= 0 && iTest < iInstall, "the Ubuntu lane runs scripts/dev/installer_test.sh on the host BEFORE anything is installed");
  ok(/grep -aq "ALL \[0-9\]\* CHECKS PASSED" vm\/installer-test\.log/.test(wf), "…and the step fails unless every check passed");
}

console.log("\n── the README's one-liner runs, as written, on a fresh host of each family ──");
{
  // Every other lane copies this commit's tree to the host and runs install.sh
  // from it — which proves the installer, not the command a first-time reader
  // pastes. The piped path has no source tree and clones main itself.
  const file = ".github/workflows/installer-one-liner.yml";
  ok(existsSync(join(ROOT, file)), `${file} exists`);
  if (existsSync(join(ROOT, file))) {
    const wf = read(file);
    const doc: any = loadYaml(wf);
    const readme = read("README.md");
    const url = /ONE_LINER_URL: (\S+)/.exec(wf)?.[1] ?? "";
    ok(url !== "" && readme.includes(`curl -fsSL ${url} | sudo bash`), `the lane's URL is the one README offers (${url || "none"})`);
    ok(/grep -m1 -F "curl -fsSL \$\{ONE_LINER_URL\} \| sudo bash" README\.md/.test(wf) && /cmd=\$\(cat one-liner\.cmd\)/.test(wf),
       "…and it runs README's own line, not a copy kept in the workflow");
    ok(!/git archive|scp |rsync /.test(wf), "no source tree is copied to the host — the install can only come from the pipe");
    ok(/No local ExSIEM source tree — cloning/.test(wf) && install.includes("No local ExSIEM source tree — cloning"),
       "the job fails unless install.sh says it took the no-source-tree path (the message it checks for is install.sh's)");
    ok(/<\/dev\/null 2>&1 \| tee vm\/install\.log/.test(wf), "it runs with no terminal: the one-liner must need none");
    ok(/Validator: \[0-9\]\+ check\\\(s\\\) failed/.test(wf) && /Could not clone/.test(wf), "a skipped step, a failed validator or a failed clone fails the job");
    ok(/sudo cat \/opt\/exsiem\/VERSION/.test(wf) && /api\/health/.test(wf) && /8500\/api\/health/.test(wf),
       "the installed server is main's release, answers through the firewall, and its app port is closed from outside");
    const fams = (doc?.jobs?.vm?.strategy?.matrix?.include ?? []).map((m: any) => m.family);
    ok(fams.includes("ubuntu") && fams.includes("rhel"), `a host of each family (${fams.join(", ")})`);
    ok(/EXSIEM_EXPECT_SELINUX=enforcing EXSIEM_EXPECT_FIREWALLD=1/.test(wf) && /sudo EXSIEM_EXPECT_UFW=1 bash host-check\.sh installed/.test(wf),
       "the installed host passes the same host checks as a clone install, firewall required on both families");
    ok(/refs\/heads\/main/.test(wf) && /github\.sha/.test(wf), "it runs only against the installer GitHub serves for this commit");
    const on: any = doc.on ?? doc[true as any];
    ok(readme.includes("(.github/workflows/installer-one-liner.yml)"), "README links the one-liner lane beside the one-liner");
    ok(JSON.stringify(on?.push?.branches) === '["main"]' && (on?.push?.paths ?? []).includes("install.sh") && "workflow_dispatch" in (on ?? {}) && !("pull_request" in (on ?? {})),
       "it runs on a push to main that touches the installer and on demand — never on a pull request, whose installer is not on main");
  }
}

console.log(`\n  Install lanes: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFAILURES:"); for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
console.log("✅ every supported system has a lane that installs, reboots, updates and uninstalls on it, and neither lane can pass idle.");
