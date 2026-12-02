/** ExSIEM — release regression test. */
/**
 * install.sh waits for the dpkg lock instead of failing on it.
 *
 * WHAT HAPPENED. CI's Ubuntu 24.04 VM lane (installer-ubuntu.yml, run on
 * 0a259288) failed at the nginx step with
 *   E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process
 *      19095 (unattended-upgr)
 * install.sh's _wait_for_dpkg_lock runs once, before the system update, but a
 * freshly booted Ubuntu's unattended-upgrades takes the lock again whenever it
 * likes — here between two steps of the same install. The same race is the
 * first thing a customer installing onto a new cloud VM meets.
 *
 * THE FIX. Every apt-get call that writes through dpkg (install, upgrade,
 * remove, purge) passes "${APT_LOCK_WAIT[@]}" = -o DPkg::Lock::Timeout=300, so
 * apt itself waits up to five minutes for the lock — the same bound the
 * existing wait uses.
 *
 * This reads install.sh (the ground truth) and also RUNS the real
 * _apt_install_or_die helper against a stub apt-get, to prove the option
 * reaches apt's argument list rather than merely appearing in the file.
 *
 * Run: npx tsx tests/installer-waits-for-apt-lock.test.ts
 */
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const src = readFileSync(join(ROOT, "install.sh"), "utf8");
const lines = src.split("\n");

console.log("\n── the option is defined once, before any use ──");
const defLine = lines.findIndex((l) => /^APT_LOCK_WAIT=\(-o DPkg::Lock::Timeout=(\d+)\)$/.test(l));
const secs = defLine >= 0 ? Number(/Timeout=(\d+)/.exec(lines[defLine])![1]) : 0;
ok(defLine >= 0, "install.sh defines APT_LOCK_WAIT=(-o DPkg::Lock::Timeout=N) at top level");
ok(secs >= 60 && secs <= 900, `…waiting long enough to outlast unattended-upgrades, but bounded  [${secs}s]`);

console.log("\n── every apt-get call that writes through dpkg carries it ──");
// Code lines only: not comments, and not text an operator is told to type.
const WRITES = /\bapt-get\b[^|;&]*?\b(install|upgrade|dist-upgrade|remove|purge|autoremove)\b/;
const isText = (l: string) => /^\s*#/.test(l) || /\b(print_\w+|echo|warn|die|printf)\b[^"]*"[^"]*apt-get/.test(l);
const calls = lines.map((l, i) => ({ l, n: i + 1 })).filter(({ l }) => !isText(l) && WRITES.test(l));
const missing = calls.filter(({ l }) => {
  // Each apt-get on the line that writes must carry the option.
  return l.split(/(?=\bapt-get\b)/).filter((seg) => /^apt-get\b/.test(seg) && WRITES.test(seg))
    .some((seg) => !seg.startsWith('apt-get "${APT_LOCK_WAIT[@]}"'));
});
ok(calls.length >= 10, `the dpkg-writing apt-get calls are found  [${calls.length}]`);
ok(missing.length === 0, `each one waits for the lock${missing.length ? `\n      ${missing.map(({ n, l }) => `install.sh:${n}: ${l.trim().slice(0, 90)}`).join("\n      ")}` : ""}`);
ok(calls.every(({ n }) => n - 1 > defLine), "…and every one comes after the definition");

console.log("\n── a call inside a generated script defines the option in THAT script ──");
{
  // install.sh writes other programs through quoted heredocs (exsiem-update,
  // exsiem-recovery, …). Its own top-level APT_LOCK_WAIT does not exist inside
  // them: there "${APT_LOCK_WAIT[@]}" expands to nothing and apt fails on the
  // lock again. Each use must have a definition above it in its own scope.
  const regions: Array<{ start: number; end: number; name: string }> = [];
  for (let i = 0; i < lines.length; i++) {
    const m = /<<-?\s*['"]([A-Z_]+)['"]/.exec(lines[i]);
    if (!m) continue;
    const end = lines.findIndex((l, j) => j > i && l.trim() === m[1]);
    if (end > i) { regions.push({ start: i, end, name: m[1] }); i = end; }
  }
  const scopeOf = (n: number) => regions.find((r) => n > r.start && n < r.end) ?? null;
  const unscoped = calls.filter(({ n }) => {
    const r = scopeOf(n - 1);
    const from = r ? r.start : -1;
    return !lines.slice(from + 1, n - 1).some((l, k) => /^\s*APT_LOCK_WAIT=\(-o DPkg::Lock::Timeout=\d+\)$/.test(l) && scopeOf(from + 1 + k) === r);
  });
  ok(unscoped.length === 0, `every call has APT_LOCK_WAIT defined above it in the script it runs in${unscoped.length ? `\n      ${unscoped.map(({ n }) => `install.sh:${n} (inside ${scopeOf(n - 1)?.name ?? "install.sh"})`).join("\n      ")}` : ""}`);
}

console.log("\n── the real install helper hands the option to apt ──");
{
  // Lift the helper out of install.sh verbatim and run it with a stub apt-get.
  const start = lines.findIndex((l) => /^_apt_install_or_die\(\) \{/.test(l));
  const end = lines.findIndex((l, i) => i > start && /^\}/.test(l));
  ok(start >= 0 && end > start, "_apt_install_or_die is found in install.sh");
  const helper = lines.slice(start, end + 1).join("\n");
  const script = [
    lines[defLine],
    `apt-get() { printf '%s\\n' "$@"; }`,
    `print_error() { :; }`,
    helper,
    `_apt_install_or_die nginx`,
  ].join("\n");
  let out: string;
  try { out = execFileSync("bash", ["-c", script], { encoding: "utf8" }); } catch (e: any) { out = String(e?.stdout ?? ""); }
  const args = out.trim().split("\n");
  ok(args[0] === "-o" && args[1] === `DPkg::Lock::Timeout=${secs}`, `apt-get is called with -o DPkg::Lock::Timeout=${secs}  [args: ${args.slice(0, 4).join(" ")}]`);
  ok(args.includes("install") && args.includes("nginx"), "…and still installs what it was asked to");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} installer-waits-for-apt-lock: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of failures) console.log(`  - ${f.split("\n")[0]}`); process.exit(1); }
