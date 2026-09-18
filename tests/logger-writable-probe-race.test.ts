/**
 * The log-directory writability probe survives a sibling starting at the same time.
 *
 * server/logger.ts decides where to log by writing a probe file into the
 * candidate directory and deleting it. The probe was ONE shared name, so two
 * processes booting together — cluster workers, or two nodes told to share a
 * directory — each wrote it and each tried to delete it; the second unlink
 * failed ENOENT, the probe counted as "not usable", and that process silently
 * fell through to /var/log/exsiem or ./logs. There it took writer slot 0,
 * legitimately, with the canonical filenames and the symlinks: two processes
 * writing identical names into different directories, one of them where no
 * collector looks. tests/logger-concurrent-rotation.test.ts caught it about
 * one run in twenty as "both processes own the symlinks".
 *
 * Deterministic here:
 *   1. the probe is named per process;
 *   2. a probe that vanished before the unlink (the race, simulated) still
 *      reports the directory usable — the write is the proof;
 *   3. a directory that cannot be created is still reported unusable;
 *   4. the running logger honours EXSIEM_LOG_DIR;
 *   5. a live soak: eight processes importing the logger against one
 *      directory at once all log into that directory.
 *
 * Run:  npx tsx tests/logger-writable-probe-race.test.ts
 */
import fs from "fs";
import { spawn } from "child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "fs";
import { tmpdir } from "os";
import { basename, dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const TSX = join(ROOT, "node_modules", "tsx", "dist", "cli.mjs");
const workdir = mkdtempSync(join(tmpdir(), "exsiem-probe-"));
process.env.EXSIEM_LOG_DIR = workdir;
process.env.NODE_ENV = "production";

let passed = 0; let failed = 0;
function ok(cond: any, msg: string, detail?: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}${detail ? ` — ${detail}` : ""}`); }
}

// Dynamic, after the env above: the logger resolves its directory at import.
const loggerModule = await import("../server/logger");
const { _probeWritableDir } = loggerModule as any;
const logger = loggerModule.default as any;

try {
  console.log("\n=== 1. the probe is named per process ===");
  {
    const dir = join(workdir, "named");
    const written: string[] = [];
    const realWrite = fs.writeFileSync;
    (fs as any).writeFileSync = (p: any, ...rest: any[]) => { written.push(String(p)); return realWrite.call(fs, p, ...rest); };
    let result: boolean;
    try { result = _probeWritableDir(dir); } finally { (fs as any).writeFileSync = realWrite; }
    ok(result === true, "a writable directory probes true");
    const probe = written.find((p) => basename(p).startsWith(".exsiem-write-test"));
    ok(!!probe && basename(probe) === `.exsiem-write-test.${process.pid}`,
      "the probe file carries this process's pid, so two starters never touch the same one", probe);
    ok(!fs.existsSync(String(probe)), "…and it is removed afterwards");
  }

  console.log("\n=== 2. a probe a sibling already removed still proves the directory usable ===");
  {
    const dir = join(workdir, "raced");
    const realUnlink = fs.unlinkSync;
    let raced = 0;
    (fs as any).unlinkSync = (p: any) => {
      if (basename(String(p)).startsWith(".exsiem-write-test")) {
        raced++;
        realUnlink.call(fs, p);                       // the sibling got there first…
        const e: any = new Error("ENOENT: no such file or directory"); e.code = "ENOENT"; throw e; // …so ours fails
      }
      return realUnlink.call(fs, p);
    };
    let result: boolean;
    try { result = _probeWritableDir(dir); } finally { (fs as any).unlinkSync = realUnlink; }
    ok(raced === 1, "the simulated race fired on the probe's unlink");
    ok(result === true, "the directory is still reported usable — the write succeeded, which is the whole question");
  }

  console.log("\n=== 3. a directory that cannot exist is still unusable ===");
  {
    const file = join(workdir, "a-file");
    writeFileSync(file, "x");
    ok(_probeWritableDir(join(file, "child")) === false, "a path under a regular file cannot be created → false (no fall-through to true)");
  }

  console.log("\n=== 4. the running logger honours EXSIEM_LOG_DIR ===");
  {
    const dirs = [...new Set((logger.transports as any[]).filter((t) => typeof t.filename === "string").map((t) => t.dirname))];
    ok(dirs.length === 1 && dirs[0] === workdir, "every file transport writes into the directory it was given", JSON.stringify(dirs));
  }

  console.log("\n=== 5. eight processes booting the logger against one directory at once all log there ===");
  {
    const soak = join(workdir, "soak");
    fs.mkdirSync(soak);
    const child = join(workdir, "_probe-child.mts");
    writeFileSync(child, `
import { writeFileSync } from "fs";
const logger = (await import(${JSON.stringify(join(ROOT, "server", "logger.ts"))})).default;
const dirs = [...new Set(logger.transports.filter((t) => typeof t.filename === "string").map((t) => t.dirname))];
writeFileSync(process.env.REPORT_PATH, JSON.stringify({ pid: process.pid, dirs }));
process.exit(0);
`);
    const N = 8;
    const reports = Array.from({ length: N }, (_, i) => join(soak, `r${i}.json`));
    await Promise.all(reports.map((rp) => new Promise<void>((resolve) => {
      const p = spawn(process.execPath, [TSX, child], { cwd: ROOT, stdio: "ignore",
        env: { ...process.env, EXSIEM_LOG_DIR: soak, REPORT_PATH: rp, NODE_ENV: "production" } });
      p.on("exit", () => resolve());
    })));
    const rs = reports.map((rp) => { try { return JSON.parse(readFileSync(rp, "utf8")); } catch { return null; } });
    ok(rs.every(Boolean), `all ${N} children booted the logger`);
    const strays = rs.filter((r) => r && !(r.dirs.length === 1 && r.dirs[0] === soak));
    ok(strays.length === 0, "every one of them logs into the shared directory it was given", JSON.stringify(strays.map((r) => r.dirs)));
  }

  console.log("\n=== source: the resolution goes through the per-process probe ===");
  {
    const src = fs.readFileSync(join(ROOT, "server", "logger.ts"), "utf8");
    ok(/\.exsiem-write-test\.\$\{process\.pid\}/.test(src), "the probe name is built from process.pid");
    ok(!/'\.exsiem-write-test'/.test(src), "no shared probe name remains");
    ok(/try \{ fs\.unlinkSync\(probe\); \} catch/.test(src), "the probe's unlink is best-effort");
    ok(/if \(override && _probeWritableDir\(override\)\) return override;/.test(src) && /if \(_probeWritableDir\(VAR_LOG_DIR\)\) return VAR_LOG_DIR;/.test(src),
      "both candidate directories are probed the same way");
  }
} finally {
  try { rmSync(workdir, { recursive: true, force: true }); } catch { /* best effort */ }
}

console.log(`\n=== logger-writable-probe-race: ${passed} passed, ${failed} failed ===`);
if (failed) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ two processes starting together both log where they were told to");
