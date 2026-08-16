import { promises as fs } from "fs";
import path from "path";

/**
 * On-disk protection for backup files.
 *
 * A backup is the entire tenant in one file — offenses, alerts, security_logs,
 * detection rules, IOCs, login history and the audit trail. The secure path
 * encrypts a handful of AUTHENTICATION fields; everything else is plaintext in
 * BOTH paths (see the header of secureBackupService.ts). So the file is as
 * sensitive as the SIEM itself, and it sits on a box that also runs collectors,
 * agents and whatever else the operator deployed.
 *
 * `fs.writeFile` and `fs.mkdir` apply default modes (0666/0777 before umask —
 * typically 0644/0755). `install.sh` pre-creates its runtime backup dir 0750,
 * which blocks world traversal on an installer-managed host, but:
 *
 *  - a Docker / from-source deployment, or any custom BACKUP_DIR, gets the
 *    directory created here at 0755 with 0644 files — world-readable;
 *  - even under the installer's 0750, every file was group-readable; and
 *  - the plain path had no chmod at all, while the SECURE path did — exactly
 *    backwards, since the plain backup is the one with only field-level
 *    redaction.
 *
 * Two rules, applied to both paths:
 *
 *  - The mode is set AT CREATION rather than chmod'd afterwards. A
 *    write-then-chmod leaves the file readable for the whole duration of the
 *    write, which for a large tenant is a window measured in seconds, not an
 *    instant. (The chmod still follows, because `mode` is ignored when the file
 *    already exists — an overwrite of a file created before this change would
 *    otherwise keep its old 0644.)
 *  - For the DIRECTORY we only ever strip world bits. An operator who set 0750
 *    so a backup-collector group can read is making a deliberate choice; the
 *    vulnerability is world access, so that is what gets removed. A directory we
 *    create ourselves starts at 0700.
 */
export const BACKUP_FILE_MODE = 0o600;
export const BACKUP_DIR_MODE = 0o700;

/**
 * Where backups land when BACKUP_DIR is unset.
 *
 * This used to be /opt/exsiem-backups — root-owned territory on any host the
 * installer didn't prepare, so on a from-source / manual install the very first
 * backup died with a raw EACCES from mkdir. Same failure mode as v13 QA bug #6
 * in storageTieringEngine.ts, and same fix: default under /var/lib/exsiem,
 * which install.sh already creates owned by the service user (it also writes an
 * explicit BACKUP_DIR into .env, so installer deployments keep their existing
 * location — this default only governs source/manual installs).
 */
export const DEFAULT_BACKUP_DIR = "/var/lib/exsiem/backups";

/** The directory backups are written to: BACKUP_DIR if set, else the default. */
export function resolveBackupDir(): string {
  return process.env.BACKUP_DIR || DEFAULT_BACKUP_DIR;
}

/**
 * Preflight for backup creation: create the backup directory and prove it is
 * writable BEFORE any tables are exported. Without this, a permissions problem
 * surfaced as a raw `EACCES: permission denied, mkdir '/opt/exsiem-backups'`
 * only AFTER minutes of export work — with no hint that BACKUP_DIR is the knob.
 * Throws an actionable error naming BACKUP_DIR; the caller's catch records it
 * on the backup row, so the API/history shows the real problem and the fix.
 */
export async function assertBackupDirWritable(dir: string): Promise<void> {
  const source = process.env.BACKUP_DIR
    ? `BACKUP_DIR is set to '${dir}'`
    : `BACKUP_DIR is unset, so backups default to '${dir}'`;
  const fix =
    `Fix: create the directory with ownership for the user ExSIEM runs as ` +
    `(e.g. sudo mkdir -p '${dir}' && sudo chown <exsiem-user> '${dir}'), ` +
    `or set BACKUP_DIR in .env to a directory that user can write.`;
  try {
    await ensureBackupDir(dir);
    // mkdir succeeding is not enough (dir may pre-exist root-owned, or be a
    // read-only mount) — prove a file can actually be created and removed.
    const probe = path.join(dir, `.write-probe-${process.pid}-${Date.now().toString(36)}`);
    await fs.writeFile(probe, "", { mode: BACKUP_FILE_MODE });
    await fs.unlink(probe);
  } catch (e: any) {
    const cause = e?.code ? `${e.code}${e.syscall ? ` on ${e.syscall}` : ""}` : (e?.message ?? String(e));
    throw new Error(
      `Backup directory '${dir}' is not writable by the service user (${cause}). ${source}. ${fix}`,
    );
  }
}

/**
 * Boot-time backup-directory checklist for manual/source deployments (B34
 * audit P2). The per-backup preflight above already fails fast at CREATION
 * time, but on a manual install the operator typically discovers the root-
 * owned default directory only when the FIRST scheduled backup fails — days
 * after go-live. This runs the same checks once at startup and returns
 * human-readable problems for the caller to log LOUDLY: exists (created if
 * possible), writable by the service user (probe file), not world-accessible,
 * and owned by the uid ExSIEM runs as. Non-fatal by design — an install that
 * never takes backups must still boot — and best-effort on platforms without
 * POSIX uids.
 */
export async function backupDirStartupPreflight(): Promise<string[]> {
  const dir = resolveBackupDir();
  const problems: string[] = [];
  try {
    await assertBackupDirWritable(dir); // creates if missing + write-probes
  } catch (e: any) {
    problems.push(e?.message ?? String(e));
    return problems; // unwritable/uncreatable — ownership/mode checks are moot
  }
  try {
    const st = await fs.stat(dir);
    const mode = st.mode & 0o777;
    if (mode & 0o007) {
      problems.push(
        `Backup directory '${dir}' is world-accessible (mode ${mode.toString(8)}). ` +
        `Backups contain the full tenant dataset — run: chmod o-rwx '${dir}'`,
      );
    }
    const uid = typeof process.getuid === "function" ? process.getuid() : null;
    if (uid !== null && uid !== 0 && st.uid !== uid) {
      problems.push(
        `Backup directory '${dir}' is owned by uid ${st.uid} but ExSIEM runs as uid ${uid}. ` +
        `Writes work today via group/world permissions, but a permissions change can silently break backups — ` +
        `run: chown ${uid} '${dir}' (or set BACKUP_DIR to a directory the service user owns).`,
      );
    }
  } catch {
    /* stat on an operator-managed mount may fail — the write probe above already passed */
  }
  return problems;
}

/**
 * Create the directory backups are written into, and make sure it is not
 * world-accessible. Never widens permissions, and never narrows an operator's
 * group grant — only the world bits are stripped.
 */
export async function ensureBackupDir(dir: string): Promise<void> {
  await fs.mkdir(dir, { recursive: true, mode: BACKUP_DIR_MODE });
  try {
    const st = await fs.stat(dir);
    const mode = st.mode & 0o777;
    // A world-listable backup dir leaks backup ids, sizes and timing even when
    // the files themselves are 0600.
    if (mode & 0o007) await fs.chmod(dir, mode & 0o770);
  } catch {
    /* operator-managed mount we may not stat/chmod — the file mode still holds */
  }
}

/**
 * Write a backup to disk readable only by the ExSIEM user.
 * Returns the path written, for the caller to record.
 */
export async function writeBackupFile(storagePath: string, contents: string): Promise<string> {
  await ensureBackupDir(path.dirname(storagePath));
  await fs.writeFile(storagePath, contents, { encoding: "utf8", mode: BACKUP_FILE_MODE });
  // Only matters when the file already existed (mode is a creation-time
  // argument); harmless otherwise.
  await fs.chmod(storagePath, BACKUP_FILE_MODE);
  return storagePath;
}
