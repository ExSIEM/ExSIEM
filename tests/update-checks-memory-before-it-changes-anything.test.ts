/** ExSIEM — release regression test. */
/**
 * exsiem-update asks whether there is memory to build BEFORE it changes
 * anything, and stops — with the install untouched — when there is not.
 *
 * The new release is built while the old one keeps serving, so the host carries
 * both for a few minutes. On 5 GB hosts with no swap the kernel killed that
 * build about one update in four ("Out of memory: Killed process … (node)"),
 * and it did so after the new source tree and node_modules were already on
 * disk: the operator was left with "Build failed" and a rollback to run. One
 * host stopped answering instead. Measured there: 2.7–2.8 GB available before
 * an update, 0.13–0.66 GB at its lowest during one.
 *
 * This runs the updater's own check, cut out of install.sh, against memory
 * figures it is handed:
 *   1. it stops below the floor and continues at or above it, counting free swap;
 *   2. a stop changes nothing and says so, with the commands that fix it;
 *   3. the two overrides do what they say;
 *   4. it comes before the rollback point — the first thing the updater writes;
 *   5. the README states the same floor the code uses.
 *
 * Run: npx tsx tests/update-checks-memory-before-it-changes-anything.test.ts
 */
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync, rmSync, existsSync } from "node:fs";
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
const START = "# ── Is there room to build beside the running service?";
const END = "# ── Step 1: Create rollback point";
const iStart = install.indexOf(START), iEnd = install.indexOf(END);
ok(iStart > 0 && iEnd > iStart, "the memory check is in the generated updater, directly before Step 1");
const block = install.slice(iStart, iEnd);

const tmp = mkdtempSync(join(tmpdir(), "exsiem-updmem-"));
const touched = join(tmp, "touched");
/** Run the check with the given memory figures (MB); what comes after it is a marker file. */
const run = (mem: { total?: number; avail: number; swapFree: number } | null, env: Record<string, string> = {}) => {
  const meminfo = join(tmp, "meminfo");
  if (mem) {
    writeFileSync(meminfo, [
      `MemTotal:       ${(mem.total ?? 5000) * 1024} kB`, `MemFree:          200000 kB`,
      `MemAvailable:   ${mem.avail * 1024} kB`, `SwapTotal:      ${mem.swapFree * 1024} kB`, `SwapFree:       ${mem.swapFree * 1024} kB`, "",
    ].join("\n"));
  } else rmSync(meminfo, { force: true });
  rmSync(touched, { force: true });
  const script = [
    "set -euo pipefail", 'RED=""; GREEN=""; YELLOW=""; NC=""',
    'log()  { echo "[UPDATE] $*"; }', 'warn() { echo "[WARN] $*"; }', 'die()  { echo "[DIE] $*" >&2; exit 1; }',
    block,
    `echo changed > "${touched}"`, 'echo "REACHED STEP 1"',
  ].join("\n");
  let out: string, code = 0;
  try {
    out = execFileSync("bash", ["-c", script], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], env: { PATH: process.env.PATH ?? "", EXSIEM_MEMINFO_FILE: meminfo, ...env } });
  } catch (e: any) { code = e.status ?? 1; out = `${e.stdout ?? ""}${e.stderr ?? ""}`; }
  return { out, code, changed: existsSync(touched) };
};

try {
  console.log("\n── 1. below the floor it stops; at or above it, it goes on ──");
  const floor = Number(/EXSIEM_UPDATE_MIN_FREE_MB:-(\d+)\}/.exec(block)?.[1] ?? NaN);
  ok(floor === 3072, `the floor is 3072 MB — the largest drop measured, 2.57 GB, plus a fifth (found ${floor})`);

  // The two hosts it was measured on, as they were: no swap.
  let r = run({ avail: 2821, swapFree: 0 });
  ok(r.code !== 0 && !r.changed, "2821 MB available and no swap (AlmaLinux 9 as measured): the update stops");
  r = run({ avail: 2703, swapFree: 0 });
  ok(r.code !== 0 && !r.changed, "2703 MB available and no swap (Rocky Linux 10 as measured — it reached 132 MB): the update stops");
  // The same hosts with the swap file the message tells the operator to add.
  r = run({ avail: 2703, swapFree: 4096 });
  ok(r.code === 0 && r.changed && /REACHED STEP 1/.test(r.out), "the same host with 4 GB of free swap: the update goes on");
  ok(/\[UPDATE\] Memory: 2703 MB available \+ 4096 MB free swap \(the update needs 3072 MB\)/.test(r.out), "…and says what it found");
  r = run({ avail: 3072, swapFree: 0 });
  ok(r.code === 0 && r.changed, "exactly 3072 MB is enough");
  r = run({ avail: 3071, swapFree: 0 });
  ok(r.code !== 0 && !r.changed, "3071 MB is not");
  r = run({ avail: 1000, swapFree: 2072 });
  ok(r.code === 0, "memory and free swap are added together (1000 + 2072)");
  r = run({ total: 64000, avail: 48000, swapFree: 0 });
  ok(r.code === 0, "a large host with no swap is not asked for any");

  console.log("\n── 2. a stop changes nothing, and tells the operator what to do ──");
  r = run({ avail: 2703, swapFree: 0 });
  ok(/2703 MB available \+ 0 MB free swap = 2703 MB, and the update needs 3072 MB/.test(r.out), "the message gives the figures it measured and the figure it needs");
  ok(/Nothing has been changed: no rollback point was made, no file was replaced/.test(r.out), "…says nothing was changed");
  ok(/still running the release it was running/.test(r.out), "…and that ExSIEM is still running");
  ok(/dd if=\/dev\/zero of=\/swapfile bs=1M count=4096/.test(r.out) && /mkswap \/swapfile && sudo swapon \/swapfile/.test(r.out) && /\/swapfile none swap defaults 0 0/.test(r.out),
    "…gives the three commands that add a swap file that survives a reboot");
  ok(/sudo env EXSIEM_UPDATE_IGNORE_MEMORY=1 exsiem-update/.test(r.out), "…and the way to go ahead anyway");
  ok(/\[DIE\] Not enough memory to build the update safely/.test(r.out), "…and exits through die(), so the caller sees a failure, not a success");
  ok(!r.out.includes("REACHED STEP 1"), "nothing after the check ran");

  console.log("\n── 3. the overrides ──");
  r = run({ avail: 2703, swapFree: 0 }, { EXSIEM_UPDATE_IGNORE_MEMORY: "1" });
  ok(r.code === 0 && r.changed, "EXSIEM_UPDATE_IGNORE_MEMORY=1 lets a short host go on");
  ok(/\[WARN\] Not enough memory/.test(r.out) && /Continuing because EXSIEM_UPDATE_IGNORE_MEMORY=1/.test(r.out), "…with the shortfall still reported, and what happens if the build is killed");
  r = run({ avail: 2703, swapFree: 0 }, { EXSIEM_UPDATE_IGNORE_MEMORY: "yes" });
  ok(r.code !== 0, "only the value 1 is an override — 'yes' is not");
  r = run({ avail: 2703, swapFree: 0 }, { EXSIEM_UPDATE_MIN_FREE_MB: "2048" });
  ok(r.code === 0 && /the update needs 2048 MB/.test(r.out), "EXSIEM_UPDATE_MIN_FREE_MB lowers the floor");
  r = run({ avail: 6000, swapFree: 0 }, { EXSIEM_UPDATE_MIN_FREE_MB: "8192" });
  ok(r.code !== 0 && /needs 8192 MB/.test(r.out), "…or raises it");
  r = run({ avail: 6000, swapFree: 0 }, { EXSIEM_UPDATE_MIN_FREE_MB: "lots" });
  ok(r.code !== 0 && /must be a whole number of megabytes/.test(r.out) && !r.changed, "a floor that is not a number is refused, not read as zero");
  r = run(null);
  ok(r.code === 0 && r.changed && /Could not read memory figures/.test(r.out), "where memory cannot be read the check is skipped, out loud — it never blocks an update on its own blindness");

  console.log("\n── 4. it is asked before the updater writes anything ──");
  const updater = install.slice(install.indexOf("cat >> \"$_upd\" <<'UPDATEEOF'"), install.indexOf("\nUPDATEEOF\n"));
  const at = updater.indexOf(START);
  ok(at > 0, "the check is inside the generated exsiem-update");
  for (const [what, needle] of [
    ["the rollback point directory is created", 'mkdir -p "$BACKUP_DIR"'],
    ["the release is archived", 'log "Archiving the current release for rollback..."'],
    ["dependencies are installed", 'log "Updating dependencies..."'],
    ["the build", 'log "Building application..."'],
    ["the service is restarted", 'log "Restarting ExSIEM service..."'],
  ] as const) {
    const i = updater.indexOf(needle);
    ok(i > at, `it comes before ${what}`);
  }
  ok(updater.indexOf('cd "$INSTALL_DIR" || die') < at, "…and after the updater has settled where it is working");

  console.log("\n── 5. the README states the floor the code uses ──");
  const readme = readFileSync(join(ROOT, "README.md"), "utf8");
  ok(/exsiem-update[^\n]{0,400}3 GB|3 GB[^\n]{0,400}exsiem-update/.test(readme) || readme.includes("3072 MB"), "README says an update needs 3 GB of available memory and free swap");
  ok(readme.includes("EXSIEM_UPDATE_IGNORE_MEMORY=1") && readme.includes("EXSIEM_UPDATE_MIN_FREE_MB"), "…and names both overrides");
  ok(/Nothing (has been|is) changed|nothing (has been|is) changed|before (it changes|changing) anything/.test(readme.slice(readme.indexOf("### Updating ExSIEM"), readme.indexOf("### Licensing"))),
    "…and that a refused update leaves the install untouched");
} finally {
  rmSync(tmp, { recursive: true, force: true });
}

console.log(`\n  Updater memory check: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFAILURES:"); for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
console.log("✅ exsiem-update stops before it changes anything when there is not the memory to build.");
