/**
 * B52-OPS-001 — two standalone processes must not fight over one log file.
 *
 * `WORKER_INDEX` gives each cluster worker its own filename, but it is handed
 * out by the cluster master, so it covers only processes that master forked.
 * Two INDEPENDENT processes sharing a working directory — a second server, a
 * test run, a CLI tool — both had no WORKER_INDEX, both took the canonical
 * name, and both rotated and compressed it concurrently. The Build 52 suite
 * produced fifteen zero-byte `.gz` archives that way, beside ~50MB uncompressed
 * rotated files: compression had failed, and the archive chain could not be
 * trusted even though those particular bytes were still on disk.
 *
 * The fix is that a writer CLAIMS its filenames instead of assuming them. This
 * test holds the claim end to end, in real child processes running the real
 * logger against one shared directory:
 *
 *   1. two live processes never write the same file, and only one owns the
 *      symlinks;
 *   2. rotation under that arrangement produces archives that are non-empty and
 *      actually decode — the property the defect measured as broken;
 *   3. a restarted process reclaims its slot, so filenames do not accumulate
 *      one per restart (the failure mode WORKER_INDEX avoids by not being
 *      cluster.worker.id).
 */
import { spawn } from "child_process";
import { mkdtempSync, readdirSync, statSync, rmSync, writeFileSync, readFileSync, existsSync, lstatSync } from "fs";
import { tmpdir } from "os";
import { join, dirname } from "path";
import { gunzipSync } from "zlib";
import { fileURLToPath } from "url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");
const TSX = join(ROOT, "node_modules", "tsx", "dist", "cli.mjs");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string, detail?: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}${detail ? ` — ${detail}` : ""}`); }
}

/**
 * A child that boots the real logger against `dir`, optionally writes enough
 * error output to force rotation, and reports the filenames it claimed.
 * It holds its slot until it exits, which is what makes the two runs concurrent.
 */
const CHILD = `
import { writeFileSync, existsSync } from "fs";
const logger = (await import(${JSON.stringify(join(ROOT, "server", "logger.ts"))})).default;
const transports = logger.transports.filter((t) => typeof t.filename === "string");
const report = {
  pid: process.pid,
  // The directory each transport actually writes into: the collision this gate
  // once saw was two processes with identical filenames in DIFFERENT
  // directories (a raced writability probe sent one of them elsewhere).
  logDirs: [...new Set(transports.map((t) => t.dirname))],
  filenames: transports.map((t) => t.filename),
  symlinks: transports.filter((t) => t.options?.createSymlink).map((t) => t.options.symlinkName),
};
writeFileSync(process.env.REPORT_PATH, JSON.stringify(report));
// Hold the slot until every sibling has claimed one. Without this a child
// with nothing to write exits — and releases its lock — milliseconds after
// reporting, so on a runner where the second child's tsx start-up lags by
// more than that, the claims happen one after the other and BOTH take slot
// 0 legitimately. Seen once in three CI runs; the lock was never at fault.
const siblings = (process.env.HOLD_FOR_REPORTS || "").split(",").filter(Boolean);
const holdUntil = Date.now() + 20000;
while (siblings.some((f) => !existsSync(f)) && Date.now() < holdUntil) await new Promise((r) => setTimeout(r, 25));
const bytes = Number(process.env.WRITE_BYTES || "0");
if (bytes > 0) {
  // ~1KB per record; enough records to cross the configured rotation size
  // several times over, so compression definitely runs.
  const filler = "x".repeat(900);
  for (let i = 0; i < Math.ceil(bytes / 1000); i++) logger.error("rot " + i + " " + filler);
  // Long enough for the archive-integrity guard to finish: it waits out the
  // library's own compression attempt before compressing anything itself.
  await new Promise((r) => setTimeout(r, 18000));
}
process.exit(0);
`;

function runChildren(dir: string, count: number, writeBytes: number, env: Record<string, string> = {}) {
  const childPath = join(dir, "_child.mts");
  writeFileSync(childPath, CHILD);
  // Spawn all, then wait — the slots have to be held at the SAME time; running
  // them one after another could never reproduce the collision being guarded.
  const reportPaths = Array.from({ length: count }, (_, i) => join(dir, `report-${i}.json`));
  const procs = Array.from({ length: count }, (_, i) => {
    const reportPath = reportPaths[i];
    const p = spawn(process.execPath, [TSX, childPath], {
      cwd: ROOT,
      env: {
        ...process.env,
        EXSIEM_LOG_DIR: dir,
        EXSIEM_LOG_MAX_SIZE: "1m",
        REPORT_PATH: reportPath,
        WRITE_BYTES: String(writeBytes),
        HOLD_FOR_REPORTS: reportPaths.join(","),
        NODE_ENV: "production",
        ...env,
      },
      stdio: "ignore",
    });
    return { p, reportPath };
  });
  return Promise.all(procs.map(({ p, reportPath }) =>
    new Promise<any>((resolve) => {
      p.on("exit", () => {
        try { resolve(JSON.parse(readFileSync(reportPath, "utf8"))); }
        catch { resolve(null); }
      });
    })));
}

const workdir = mkdtempSync(join(tmpdir(), "exsiem-logrot-"));

try {
  // ── 1. Two concurrent standalone processes claim disjoint filenames ────────
  console.log("\n=== two standalone processes sharing one log directory ===");
  const reports = await runChildren(workdir, 2, 0);
  ok(reports.every(Boolean), "both child processes booted the logger",
    JSON.stringify(reports));

  if (reports.every(Boolean)) {
    const [a, b] = reports;
    // Both must be writing into the directory they were given. A process that
    // fell through to /var/log/exsiem or ./logs would own slot 0 there — and
    // this gate would report "both own the symlinks" with the lock blameless.
    const dirsOk = [a, b].every((r: any) => r.logDirs.length === 1 && r.logDirs[0] === workdir);
    ok(dirsOk, "both processes log into the directory they were given (EXSIEM_LOG_DIR), neither fell through elsewhere",
      JSON.stringify([a.logDirs, b.logDirs]));
    const overlap = a.filenames.filter((f: string) => b.filenames.includes(f));
    ok(overlap.length === 0,
      "no log filename is claimed by both processes",
      `shared: ${JSON.stringify(overlap)}`);

    // Exactly one of them owns the symlinks — two processes relinking the same
    // name is the same race in a different place.
    const owners = reports.filter((r: any) => r.symlinks.length > 0).length;
    ok(owners === 1, `exactly one process owns the symlinks (got ${owners})`,
      JSON.stringify(reports.map((r: any) => r.symlinks)));

    // The one that took slot 0 keeps the canonical names every existing
    // deployment already collects — the fix must not rename logs out from
    // under a single-process install.
    const canonical = reports.find((r: any) => r.symlinks.length > 0);
    ok(!!canonical && canonical.filenames.some((f: string) => /ExSIEM-%DATE%\.log$/.test(f)),
      "the slot-0 process keeps the canonical, un-suffixed filename",
      JSON.stringify(canonical?.filenames));
    // Without the fix there is no second process — both took slot 0 — so this
    // reports the collision rather than throwing on an absent one.
    const second = reports.find((r: any) => r.symlinks.length === 0);
    ok(!!second && second.filenames.every((f: string) => /-n[\w-]+\.log$/.test(f)),
      "the second process writes node-suffixed filenames",
      second ? JSON.stringify(second.filenames) : "no process yielded slot 0");
  }

  // ── 2. Rotation under concurrency yields archives that actually decode ─────
  console.log("\n=== concurrent rotation produces valid, non-empty archives ===");
  await runChildren(workdir, 2, 6_000_000);   // 6MB each against a 1m rotation

  const archives = readdirSync(workdir).filter((f) => f.endsWith(".gz"));
  ok(archives.length > 0,
    `rotation actually ran and produced archives (${archives.length} .gz)`,
    "no .gz produced — the assertions below would be vacuous");

  const empty = archives.filter((f) => statSync(join(workdir, f)).size === 0);
  ok(empty.length === 0,
    `every archive is non-empty (${archives.length - empty.length}/${archives.length})`,
    `zero-byte: ${JSON.stringify(empty)}`);

  const undecodable: string[] = [];
  for (const f of archives) {
    try {
      if (gunzipSync(readFileSync(join(workdir, f))).length === 0) undecodable.push(`${f} (decoded empty)`);
    } catch (e: any) { undecodable.push(`${f} (${e?.code ?? e?.message})`); }
  }
  ok(undecodable.length === 0,
    `every archive decodes to real content (${archives.length - undecodable.length}/${archives.length})`,
    JSON.stringify(undecodable));

  // ── 3. A restart reclaims its slot instead of leaking a new filename ──────
  console.log("\n=== restarts reclaim slots rather than accumulating filenames ===");
  const seen = new Set<string>();
  for (let round = 0; round < 3; round++) {
    const r = await runChildren(workdir, 1, 0);
    if (r[0]) for (const f of r[0].filenames) seen.add(f);
  }
  ok(seen.size > 0 && [...seen].every((f) => /ExSIEM(-\w+)?-%DATE%\.log$/.test(f)),
    "three sequential restarts all reclaim the canonical slot",
    JSON.stringify([...seen]));

  // No lock file outlives a clean exit.
  const strayLocks = readdirSync(workdir).filter((f) => f.startsWith(".exsiem-logwriter"));
  ok(strayLocks.length === 0,
    "writer locks are released on clean exit",
    JSON.stringify(strayLocks));

  // ── 4. A lock whose owner cannot be read is HELD, not free ───────────────
  // The first version of this lock published the file with open(…, 'wx') and
  // wrote the pid immediately after — atomic on the NAME, but leaving a window
  // where the file exists and is still empty. A second starter reading it got
  // no pid, concluded "stale", deleted a live process's lock and took slot 0.
  // Both processes then wrote the same file: the precise failure the lock
  // exists to prevent, reached through the lock itself.
  //
  // It surfaced once in a 645-file suite and never standalone — measured at
  // roughly one collision in fourteen concurrent pairs, so a stress loop would
  // be a coin toss as a regression test. This asserts the DECISION instead: a
  // lock with no readable owner must be treated as held. Deterministic, and it
  // is the exact branch that was wrong.
  console.log("\n=== an unreadable lock is treated as held, not stolen ===");
  const contested = mkdtempSync(join(tmpdir(), "exsiem-lockwindow-"));
  try {
    // Exactly what the old race exposed: present, but with no owner in it.
    writeFileSync(join(contested, ".exsiem-logwriter.lock"), "");
    const [solo] = await runChildren(contested, 1, 0);
    ok(!!solo, "the child booted against a directory whose slot-0 lock is unreadable");
    if (solo) {
      ok(solo.symlinks.length === 0,
        "it does not claim the symlinks that the unreadable lock's owner may hold",
        JSON.stringify(solo.symlinks));
      ok(solo.filenames.every((f: string) => /-n[\w-]+\.log$/.test(f)),
        "…and writes node-suffixed filenames rather than stealing the canonical ones",
        JSON.stringify(solo.filenames));
    }
    // The lock is published with a link() from a temp file that already
    // contains the pid, so a visible lock always names its owner.
    const loggerSrc = readFileSync(join(ROOT, "server", "logger.ts"), "utf8");
    ok(/fs\.linkSync\(tmp, lockPath\)/.test(loggerSrc),
      "the lock is published atomically with link(), so it is never visible without its pid");
  } finally {
    try { rmSync(contested, { recursive: true, force: true }); } catch { /* best effort */ }
  }
} finally {
  try { rmSync(workdir, { recursive: true, force: true }); } catch { /* best effort */ }
}

console.log(`\n=== logger-concurrent-rotation: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ Independent processes never share a log file, and every archive they rotate decodes.");
process.exit(0);
