/**
 * deleteSecureBackup must not report success while the file physically persists
 * (server/secureBackupService.ts).
 *
 * A "secure" backup holds PLAINTEXT offenses/alerts/logs/audit/user records (only
 * credential fields are encrypted). deleteSecureBackup used to `try { unlink } catch {}`
 * — swallow any unlink error — then delete the DB row (the only reference) and return
 * true. So on any non-ENOENT unlink failure the plaintext-PII file survived, orphaned
 * and unreachable by history or later cleanup, while the operator was told the backup
 * (e.g. a right-to-erasure request) was erased — a false deletion attestation. The fix
 * erases the bytes first and gates the row delete on the file being gone: ENOENT counts
 * as already-deleted (success), any other error retains the row and returns false.
 *
 * Drives the REAL deleteSecureBackup against the REAL backup_records table. Simulates an
 * unlink failure by pointing storage_path at a DIRECTORY (unlink → EISDIR/EPERM, a
 * non-ENOENT error), and the clean path at a nonexistent file (ENOENT).
 *
 * Requires DATABASE_URL. Run: DATABASE_URL=... npx tsx tests/secure-backup-delete-honesty.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { mkdtempSync, existsSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";
import { db } from "../server/db";
import { deleteSecureBackup, getSecureBackupHistory } from "../server/secureBackupService";
import { ensureBackupTable } from "../server/backupService";
import { sql } from "drizzle-orm";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✅", m); } else { failed++; fails.push(m); console.log("  ❌", m); } };

const T = "secbak-honesty-tenant";

async function rowExists(id: string): Promise<boolean> {
  const r: any = await db.execute(sql`SELECT 1 FROM backup_records WHERE id=${id} AND kind='secure'`);
  return (r.rows ?? r).length > 0;
}
async function insertRow(id: string, storagePath: string): Promise<void> {
  await db.execute(sql`
    INSERT INTO backup_records (id, tenant_id, kind, status, storage_path, created_at)
    VALUES (${id}, ${T}, 'secure', 'completed', ${storagePath}, now())
    ON CONFLICT (id) DO UPDATE SET storage_path = EXCLUDED.storage_path`);
}

async function main() {
  if (!process.env.DATABASE_URL) { console.log("⚠️  DATABASE_URL not set — skipping (runs in the db-simulation CI job)."); process.exit(0); }

  await ensureBackupTable();
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${T}, ${T}, ${T + "@local"}) ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM backup_records WHERE tenant_id=${T}`);

  // ── Failure path: unlink fails (storage_path is a DIRECTORY) ────────────────
  const dirAsFile = mkdtempSync(join(tmpdir(), "secbak-dir-"));  // a real directory
  const idFail = "secbak-fail-1";
  await insertRow(idFail, dirAsFile);

  const okDelete = await deleteSecureBackup(idFail, T);
  ok(okDelete === false, "unlink failure (EISDIR/EPERM) → deleteSecureBackup returns FALSE, not a faked success");
  ok(await rowExists(idFail), "the DB record is RETAINED on unlink failure (file stays reachable for a retry)");
  ok(existsSync(dirAsFile), "the on-disk artifact still exists (not falsely attested as erased)");
  const hist = await getSecureBackupHistory(T);
  ok(hist.some(h => (h as any).id === idFail), "the retained backup is still visible in history (not orphaned)");

  // ── Clean path: file already absent (ENOENT counts as deleted) ──────────────
  const idGone = "secbak-gone-1";
  await insertRow(idGone, join(dirAsFile, "does-not-exist.enc"));
  const okGone = await deleteSecureBackup(idGone, T);
  ok(okGone === true, "already-absent file (ENOENT) → deleteSecureBackup returns TRUE (idempotent success)");
  ok(!(await rowExists(idGone)), "the DB record is removed once the file is confirmed gone");

  // Cleanup.
  await db.execute(sql`DELETE FROM backup_records WHERE tenant_id=${T}`);

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Secure-backup delete honesty: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("\n✅ A backup is only reported deleted once its bytes are actually gone — no faked erasure attestation.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
