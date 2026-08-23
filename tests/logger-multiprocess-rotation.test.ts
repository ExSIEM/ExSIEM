// Log rotation must survive N cluster workers writing at once.
//
// THE BUG THIS EXISTS TO PREVENT
// winston-daily-rotate-file tracks the current file size in a PROCESS-LOCAL
// counter (file-stream-rotator: `curSize += Buffer.byteLength(str)`) and rotates
// when THAT counter passes maxSize — not when the file on disk does.
//
// ExSIEM forks N workers and every one of them imports server/logger.ts, so
// before the fix each worker had its own counter pointed at the SAME filename.
// Two things followed, both measured here rather than argued:
//
//   · the file grew to roughly N x maxSize, because no single worker had
//     written enough to trip its own counter
//   · data was LOST outright — workers rename `X.log` → `X.log.1` concurrently
//     and each rename clobbers the previous worker's rotated generation
//
// Measured with 8 writers against a 1MB cap, before the fix:
//     run 1: 7.64MB written, 7.64MB kept, biggest file 4.77MB
//     run 2: 7.64MB written, 2.73MB kept — 64.3% LOST
//     run 3: 7.64MB written, 7.64MB kept, biggest file 7.64MB
// After the fix, all three runs: 0% lost, biggest file 0.95MB.
//
// The same fingerprint was visible in this repository's own /var/log/exsiem —
// a 398MB ExSIEM-error log against `maxSize: '50m'` (7.96x, against a default
// worker cap of 8) and seven zero-byte .gz archives from racing compressions.
// For a SIEM, silently discarding its own logs and filling its own disk are
// both serious, and neither was visible from inside the application.
//
// These tests spawn REAL processes. A concurrency bug between processes cannot
// be demonstrated any other way, so the cost is accepted and the volumes are
// kept small.
//
// Run:  npx tsx tests/logger-multiprocess-rotation.test.ts
//
//Stump Industries, LLC
import fs from "fs";
import os from "os";
import path from "path";
import { execFileSync } from "child_process";
import { fileURLToPath } from "url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

let passed = 0;
const failures: string[] = [];
function check(name: string, cond: boolean, detail?: string) {
  if (cond) { passed++; return; }
  failures.push(`${name}${detail ? ` — ${detail}` : ""}`);
}
function eq(name: string, actual: unknown, expected: unknown) {
  check(name, Object.is(actual, expected), `expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
}

console.log("\n═══ logger multi-process rotation ═══\n");

// Each worker must write MORE than the cap, or it never trips its own counter
// and the overshoot has nothing to come from. 4200 x 500B ~ 2.1MB per worker
// against a 1MB cap, so every worker rotates at least once and the renames
// actually race — which is the condition being demonstrated.
const WORKERS = 6;
const LINES = 4200;
const LINE_BYTES = 500;
const CAP_MB = 1;
const WRITTEN_PER_WORKER = LINES * (LINE_BYTES + 1);
const TOTAL_WRITTEN = WORKERS * WRITTEN_PER_WORKER;

// A single worker process. `sharedName` reproduces the old behaviour (every
// process writing one filename); otherwise each process gets its own file, as
// server/logger.ts now does via WORKER_INDEX.
function writerSource(logDir: string, sharedName: boolean) {
  return `
const winston = require(${JSON.stringify(path.join(ROOT, "node_modules/winston"))});
const DailyRotateFile = require(${JSON.stringify(path.join(ROOT, "node_modules/winston-daily-rotate-file"))});
const idx = process.env.WORKER_INDEX;
const suffix = ${sharedName ? '""' : '(idx !== undefined && idx !== "" ? "-w" + idx : "")'};
const t = new DailyRotateFile({
  filename: ${JSON.stringify(logDir)} + "/app-%DATE%" + suffix + ".log",
  datePattern: "YYYY-MM-DD", maxSize: ${JSON.stringify(CAP_MB + "m")}, maxFiles: "30d",
  zippedArchive: true, createSymlink: suffix === "",
});
const log = winston.createLogger({ transports: [t], format: winston.format.printf(i => i.message) });
const line = "x".repeat(${LINE_BYTES});
for (let i = 0; i < ${LINES}; i++) log.info(line);
setTimeout(() => process.exit(0), 2500);
`;
}

function runWorkers(logDir: string, sharedName: boolean) {
  const script = path.join(logDir, "..", `writer-${sharedName ? "shared" : "perworker"}.cjs`);
  fs.writeFileSync(script, writerSource(logDir, sharedName));
  const cmds = Array.from({ length: WORKERS }, (_, i) => `WORKER_INDEX=${i} node ${JSON.stringify(script)} &`).join(" ");
  try {
    execFileSync("/bin/sh", ["-c", `${cmds} wait`], { timeout: 120_000, stdio: ["ignore", "ignore", "pipe"] });
  } catch { /* a worker exiting non-zero does not invalidate what landed on disk */ }

  const files = fs.readdirSync(logDir)
    .map((n) => ({ name: n, full: path.join(logDir, n) }))
    .map((f) => ({ ...f, st: (() => { try { return fs.statSync(f.full); } catch { return null; } })() }))
    .filter((f) => f.st && f.st.isFile()) as Array<{ name: string; full: string; st: fs.Stats }>;

  const plain = files.filter((f) => !f.name.endsWith(".gz"));
  const gz = files.filter((f) => f.name.endsWith(".gz"));
  return {
    plainBytes: plain.reduce((n, f) => n + f.st.size, 0),
    gzBytes: gz.reduce((n, f) => n + f.st.size, 0),
    biggest: plain.reduce((m, f) => Math.max(m, f.st.size), 0),
    plainCount: plain.length,
    gzCount: gz.length,
    emptyGz: gz.filter((f) => f.st.size === 0).length,
    names: plain.map((f) => f.name).sort(),
  };
}

function tmpdir() {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-rot-"));
  fs.mkdirSync(path.join(d, "logs"));
  return d;
}

// ── 1. The fix: one writer per file ──────────────────────────────────────────
// The behaviour server/logger.ts must deliver. Asserted FIRST, because it is
// the property that matters; section 2 only explains why it is not free.
{
  const dir = tmpdir();
  const logDir = path.join(dir, "logs");
  const r = runWorkers(logDir, false);

  // Nothing may be lost. For a SIEM this is the whole point: its own logs are
  // evidence, and evidence that silently disappears is worse than none.
  const kept = r.plainBytes;
  const lostPct = 100 - (100 * kept) / TOTAL_WRITTEN;
  check("1a no log data is lost with per-worker files",
    lostPct < 1, `wrote ${(TOTAL_WRITTEN / 1048576).toFixed(2)}MB, kept ${(kept / 1048576).toFixed(2)}MB (${lostPct.toFixed(1)}% lost)`);

  // Every file respects the cap. Some slack is allowed because rotation happens
  // after the write that crosses the threshold, not before it.
  const capBytes = CAP_MB * 1048576;
  check("1b no file exceeds maxSize",
    r.biggest <= capBytes * 1.35, `biggest ${(r.biggest / 1048576).toFixed(2)}MB vs ${CAP_MB}MB cap`);

  // One file per worker means the writers never contend.
  check("1c each worker gets its own file",
    r.plainCount >= WORKERS, `${r.plainCount} files for ${WORKERS} workers: ${r.names.join(", ")}`);
  check("1d filenames carry the worker index",
    r.names.filter((n) => /-w\d+\.log/.test(n)).length >= WORKERS, r.names.join(", "));

  // Racing compressions produced zero-byte archives in the field; with a single
  // writer per file there is nothing to race.
  eq("1e no zero-byte archives", r.emptyGz, 0);

  fs.rmSync(dir, { recursive: true, force: true });
}

// ── 2. The bug: many writers, one filename ───────────────────────────────────
// Demonstrates that the fix is load-bearing rather than decorative. If this
// section ever stops failing, the library has been fixed upstream and the
// per-worker suffix could be revisited.
//
// THE ASSERTION HERE WAS WRONG FIRST TIME, and the correction matters more than
// the original. It asserted only the SIZE overshoot, on the stated grounds that
// the overshoot was deterministic while the data loss was a race. Three runs
// supported that. A later run under different load did not:
//
//     biggest file 0.01MB (cap 1MB), 99.8% of writes not on disk
//
// Both symptoms are the same race seen from different sides. When the renames
// interleave one way you get a file many times the cap; when they interleave
// the other way the rotated generations clobber each other and the data is
// simply gone, leaving nothing big behind. Asserting either one alone is flaky.
//
// What IS invariant is that sharing a filename produces a wrong outcome — the
// exact negation of what section 1 proves the fix delivers. So that is what is
// asserted: bounded AND lossless is the fixed behaviour, and the shared case
// must fail at least one of them. Which one is the coin flip, and the report
// below says which it was this run.
{
  const dir = tmpdir();
  const logDir = path.join(dir, "logs");
  const r = runWorkers(logDir, true);

  const capBytes = CAP_MB * 1048576;
  const lostPct = 100 - (100 * r.plainBytes) / TOTAL_WRITTEN;
  const bounded = r.biggest <= capBytes * 1.35;
  const lossless = lostPct < 1;

  // The invariant: the shared-filename case cannot be BOTH bounded and
  // lossless. Section 1 proves the fix is both; this proves the absence of the
  // fix is not. Which of the two fails is the race, and is reported below.
  check("2a sharing one filename is either unbounded or lossy",
    !(bounded && lossless),
    `biggest ${(r.biggest / 1048576).toFixed(2)}MB vs ${CAP_MB}MB cap and ${lostPct.toFixed(1)}% lost — ` +
    `both within tolerance, so file-stream-rotator may have been fixed upstream and server/logger.ts could be revisited`);

  console.log(`  [context] shared filename: biggest file ${(r.biggest / 1048576).toFixed(2)}MB ` +
    `(cap ${CAP_MB}MB${bounded ? ", within" : ", OVER"}), ${lostPct.toFixed(1)}% of writes not on disk` +
    `${lossless ? "" : " (LOSSY)"}, ${r.emptyGz} empty archive(s)`);

  fs.rmSync(dir, { recursive: true, force: true });
}

// ── 3. server/logger.ts actually applies it ──────────────────────────────────
// Sections 1 and 2 prove the mechanism. This proves the shipped logger uses it —
// otherwise the property is demonstrated and not delivered.
{
  const src = fs.readFileSync(path.join(ROOT, "server/logger.ts"), "utf8");

  check("3a the logger keys its filenames on WORKER_INDEX",
    /WORKER_INDEX/.test(src) && /WORKER_SUFFIX/.test(src), "no WORKER_INDEX/WORKER_SUFFIX in server/logger.ts");

  // Every rotating transport must carry the suffix. Missing one reintroduces
  // the bug for that stream only, which is the hardest version to notice.
  const filenameLines = src.split("\n").filter((l) => /filename:\s*path\.join\(LOG_DIR/.test(l));
  check("3b every rotating transport is found", filenameLines.length >= 5, `${filenameLines.length} transports`);
  const missing = filenameLines.filter((l) => !l.includes("WORKER_SUFFIX"));
  eq("3c every rotating transport carries the worker suffix", missing.length, 0);
  if (missing.length) failures.push(`   offending: ${missing.map((l) => l.trim()).join(" | ")}`);

  // N workers racing to create the same symlink is the same class of bug.
  //
  // This used to also require `OWNS_SYMLINK = !IS_WORKER` literally. That rule
  // made EVERY process without a WORKER_INDEX an owner, which is how two
  // independent standalone processes ended up relinking — and rotating — the
  // same files (B52-OPS-001). Ownership is now decided by claiming a writer
  // slot, so the assertion holds the property (one owner, decided by a claim)
  // rather than the expression that could only express half of it.
  check("3d symlink creation is restricted to one owner",
    /createSymlink:\s*OWNS_SYMLINK/.test(src) && /const OWNS_SYMLINK\s*=/.test(src),
    "createSymlink is not gated on OWNS_SYMLINK");
  check("3d' symlink ownership is claimed, not assumed from WORKER_INDEX alone",
    /ownsSymlink/.test(src) && /claimWriterSlot/.test(src),
    "OWNS_SYMLINK is not derived from a writer-slot claim, so two standalone processes can both own it");
  const symlinkAlways = src.split("\n").filter((l) => /createSymlink:\s*true/.test(l));
  eq("3e no transport creates a symlink unconditionally", symlinkAlways.length, 0);

  // A process with no WORKER_INDEX — standalone, or the primary — must keep the
  // original filenames, so single-process deployments are unchanged.
  // …provided it is the FIRST such process. A second one takes a node-suffixed
  // name rather than sharing the file (B52-OPS-001).
  check("3f the first process without WORKER_INDEX keeps the original filenames",
    /slot === 0\)\s*return \{ suffix: NODE_ID \? `-n\$\{NODE_ID\}` : ''/.test(src) || /:\s*''/.test(src),
    "WORKER_SUFFIX does not fall back to an empty string");
  check("3f' a second concurrent standalone process does NOT keep them",
    /-n\$\{slot\}/.test(src) || /-n\$\{NODE_ID\}-\$\{slot\}/.test(src),
    "a second standalone process has no distinct filename to fall back to");

  // WORKER_INDEX, not cluster.worker.id: the latter auto-increments on every
  // respawn, so a crash-looping worker would leak a new log file each time.
  check("3g the reason for WORKER_INDEX over cluster.worker.id is recorded",
    /cluster\.worker\.id/.test(src) && /respawn/i.test(src),
    "the choice of identifier is not explained in server/logger.ts");
}

// ── Result ───────────────────────────────────────────────────────────────────

console.log(`\n${"─".repeat(60)}`);
if (failures.length === 0) {
  console.log(`✓ logger multi-process rotation: ${passed} assertions passed`);
  process.exit(0);
} else {
  console.log(`✗ logger multi-process rotation: ${failures.length} failed, ${passed} passed\n`);
  for (const f of failures) console.log(`  ✗ ${f}`);
  process.exit(1);
}
