/** ExSIEM — release regression test. */
/**
 * OPS-21 — archive and backup files are crash-durable before anything relies
 * on them.
 *
 * The cold-tier local fallbacks wrote with a bare writeFile and then deleted
 * the source rows; the verified writer fsynced the file but not the directory
 * holding the rename; backups were a direct writeFile + chmod before being
 * recorded 'completed'. A power loss after any of those could leave a
 * reference to a missing or short file.
 *
 * Run: npx tsx tests/ops-durable-archive-writes.test.ts
 */
import { promises as fsp, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { writeFileDurable } from "../server/lib/durableWrite";

let passed = 0, failed = 0;
const ok = (c: boolean, msg: string) => { if (c) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); } };

const dir = mkdtempSync(join(tmpdir(), "ops-durable-"));
try {
  console.log("\n── the protocol: exclusive tmp, file fsync, rename, directory fsync, verify ──");
  const synced: string[] = [];
  const realOpen = fsp.open;
  (fsp as any).open = async (p: any, flags: any, mode: any) => {
    const fh: any = await realOpen(p, flags, mode);
    const realSync = fh.sync.bind(fh);
    fh.sync = async () => { synced.push(`${String(p)}|${flags}`); return realSync(); };
    return fh;
  };
  try {
    await writeFileDurable(join(dir, "obj.bin"), Buffer.from("payload"), { mode: 0o600, verify: "readback" });
  } finally {
    (fsp as any).open = realOpen;
  }
  ok(synced.some((s) => s.endsWith("|wx")), "the temp file was created exclusively (wx) and fsynced");
  ok(synced.some((s) => s.startsWith(`${dir}|`)), "the directory holding the rename was fsynced");
  ok(readFileSync(join(dir, "obj.bin"), "utf8") === "payload" && (statSync(join(dir, "obj.bin")).mode & 0o777) === 0o600, "the target holds the bytes, mode 0600");
  ok(readdirSync(dir).filter((n) => n.endsWith(".tmp")).length === 0, "no temp file is left behind");

  console.log("\n── source: nothing destructive follows a non-durable write ──");
  const tier = readFileSync(join(process.cwd(), "server", "storageTieringEngine.ts"), "utf8");
  ok(!/fs\.writeFile\(finalPath/.test(tier), "storageTieringEngine has no bare writeFile into a cold object path");
  ok(/writeFileDurable\(fullPath, data, \{ mode: 0o600, verify: "readback" \}\)/.test(tier), "the cold writer uses the durable protocol with read-back");
  const bs = readFileSync(join(process.cwd(), "server", "backupStorage.ts"), "utf8");
  ok(/writeFileDurable\(storagePath, contents/.test(bs) && !/fs\.writeFile\(storagePath/.test(bs), "backup files are written durably before the backup is recorded");

  console.log("\n── a stale temp name is never reused ──");
  writeFileSync(join(dir, ".x.bin.planted.tmp"), "junk");
  await writeFileDurable(join(dir, "x.bin"), "fresh");
  ok(readFileSync(join(dir, "x.bin"), "utf8") === "fresh", "the write succeeds with fresh content alongside an unrelated leftover");
} finally {
  rmSync(dir, { recursive: true, force: true });
}

console.log(`\nOPS durable archive writes: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
