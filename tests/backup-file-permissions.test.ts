/**
 * A backup file must not be readable by other local accounts.
 *
 * A backup is the whole tenant in one file — offenses, alerts, security_logs,
 * detection rules, IOCs, login history, the audit trail. `backupService.ts`
 * redacts a handful of auth fields and `secureBackupService.ts` field-encrypts
 * five credential columns; in BOTH paths everything else is plaintext. The file
 * is therefore as sensitive as the SIEM itself.
 *
 * It was written with `fs.writeFile(path, data, 'utf8')` and the directory with
 * `fs.mkdir(dir, {recursive:true})` — default modes, so 0644 in a 0755
 * directory. `install.sh` pre-creates its runtime backup dir 0750, which blocks
 * world traversal on an installer-managed host, but a Docker / from-source
 * deployment or any custom BACKUP_DIR got the directory created by the app at
 * 0755 with 0644 files: any local account could read a tenant's entire security
 * history.
 *
 * The asymmetry was the tell: the SECURE path chmod'd 0600 with the comment
 * "it still contains encrypted secrets plus unencrypted operational data",
 * while the PLAIN path — the one with only field-level redaction — did nothing.
 *
 * Two properties are checked against the REAL filesystem:
 *
 *  1. The resulting file is 0600 and the directory is not world-accessible.
 *  2. The mode is set AT CREATION. The secure path used to write with the
 *     default mode and chmod afterwards, leaving the file world-readable for
 *     the entire duration of the write — for a large tenant, seconds or
 *     minutes. This is verified by watching the mode of a file being written,
 *     not by reading the source.
 *
 * Usage: npx tsx tests/backup-file-permissions.test.ts
 */
import { statSync, mkdtempSync, rmSync, writeFileSync, mkdirSync, chmodSync, promises as fsp } from "fs";
import { tmpdir } from "os";
import { join } from "path";
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = join(__dirname, "..");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
const modeOf = (p: string) => statSync(p).mode & 0o777;
const oct = (m: number) => "0" + m.toString(8);

const { writeBackupFile, ensureBackupDir, BACKUP_FILE_MODE, BACKUP_DIR_MODE } =
  await import("../server/backupStorage");

const base = mkdtempSync(join(tmpdir(), "exsiem-backup-perms-"));

console.log("\n=== a freshly written backup is owner-only ===");
{
  const dir = join(base, "fresh");
  const file = join(dir, "backup-1.json");
  await writeBackupFile(file, JSON.stringify({ data: "tenant security history" }));

  ok(modeOf(file) === 0o600,
    `the backup file is 0600 (was ${oct(0o644)} by default) — got ${oct(modeOf(file))}`);
  ok((modeOf(file) & 0o077) === 0,
    "…so no group or other account can read a tenant's offenses, logins and audit trail");
  ok(modeOf(dir) === BACKUP_DIR_MODE,
    `a directory ExSIEM creates itself is ${oct(BACKUP_DIR_MODE)} — got ${oct(modeOf(dir))}`);
  ok(BACKUP_FILE_MODE === 0o600 && BACKUP_DIR_MODE === 0o700, "the constants say what they mean");
}

console.log("\n=== the mode is set at CREATION, not chmod'd after the write ===");
{
  // Write a payload big enough that a write-then-chmod would be observable, and
  // sample the mode as soon as the file appears. A file that is ever 0644 is a
  // file an attacker could have opened — an fd survives the later chmod.
  const dir = join(base, "window");
  const file = join(dir, "backup-big.json");
  const big = JSON.stringify({ data: "x".repeat(24 * 1024 * 1024) });

  let sawWorldReadable = false;
  let samples = 0;
  const poll = setInterval(() => {
    try { samples++; if (statSync(file).mode & 0o077) sawWorldReadable = true; } catch { /* not yet */ }
  }, 1);

  await writeBackupFile(file, big);
  clearInterval(poll);

  ok(samples > 0, `the write was actually sampled while in progress (${samples} samples)`);
  ok(!sawWorldReadable,
    "the file was NEVER group/world-readable, not even mid-write (a chmod after the write would have leaked it)");
  ok(modeOf(file) === 0o600, "…and it ends 0600");
}

console.log("\n=== an existing 0644 backup is tightened on overwrite ===");
{
  // `mode` is a creation-time argument, so a file written before this change
  // keeps its 0644 unless the chmod follows.
  const dir = join(base, "legacy");
  mkdirSync(dir, { recursive: true });
  const file = join(dir, "backup-legacy.json");
  writeFileSync(file, "{}", "utf8");
  chmodSync(file, 0o644);
  ok(modeOf(file) === 0o644, "an old backup file starts 0644");

  await writeBackupFile(file, JSON.stringify({ data: "rewritten" }));
  ok(modeOf(file) === 0o600, "…and is 0600 after being rewritten");
}

console.log("\n=== directory handling respects the operator, but never the world ===");
{
  // install.sh pre-creates the runtime backup dir 0750 so a backup-collector
  // group can read. That is a deliberate choice and must survive; only world
  // access is a vulnerability.
  const dir = join(base, "operator-0750");
  mkdirSync(dir, { recursive: true });
  chmodSync(dir, 0o750);
  await ensureBackupDir(dir);
  ok(modeOf(dir) === 0o750,
    "a deliberate 0750 (installer default, group-readable) is left alone — we do not narrow an operator's grant");

  const wide = join(base, "world-0755");
  mkdirSync(wide, { recursive: true });
  chmodSync(wide, 0o755);
  await ensureBackupDir(wide);
  ok((modeOf(wide) & 0o007) === 0,
    `a world-accessible 0755 dir has its world bits stripped — got ${oct(modeOf(wide))}`);
  ok(modeOf(wide) === 0o750,
    "…and ONLY the world bits: the owner and group bits are preserved");

  const wideOpen = join(base, "world-0777");
  mkdirSync(wideOpen, { recursive: true });
  chmodSync(wideOpen, 0o777);
  await ensureBackupDir(wideOpen);
  ok((modeOf(wideOpen) & 0o007) === 0, "a 0777 dir is stripped too");
}

console.log("\n=== both backup paths go through it ===");
{
  const plain = readFileSync(join(root, "server", "backupService.ts"), "utf8");
  const secure = readFileSync(join(root, "server", "secureBackupService.ts"), "utf8");
  for (const [name, src] of [["backupService", plain], ["secureBackupService", secure]] as const) {
    ok(/writeBackupFile\(storagePath, jsonData\)/.test(src),
      `${name}.ts writes its backup through writeBackupFile`);
    ok(!/fs\.writeFile\(storagePath/.test(src),
      `${name}.ts no longer writes the backup with a default-mode fs.writeFile`);
  }
  ok(!/await fs\.chmod\(storagePath, 0o600\)/.test(secure),
    "secureBackupService.ts no longer relies on a chmod that runs only AFTER the whole file is on disk");
}

rmSync(base, { recursive: true, force: true });

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
