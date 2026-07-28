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
