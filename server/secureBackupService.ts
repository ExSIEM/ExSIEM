/**
 * ExSIEM Secure Backup Service
 *
 * Creates encrypted backups of the database with special protection for
 * sensitive authentication data (password hashes, MFA secrets, backup codes).
 *
 * Security model:
 *   - Sensitive fields are encrypted with AES-256-GCM BEFORE being written
 *   - Encryption key is derived from a separate "backup passphrase" via PBKDF2
 *     (600,000 iterations, SHA-256, per OWASP 2024 recommendations)
 *   - The passphrase is provided at backup time and is NEVER stored
 *   - Restoring requires the exact passphrase — there is no recovery
 *
 * What's protected (sensitive AUTHENTICATION fields, field-level AES-256-GCM):
 *   - users.passwordHash    → AES-256-GCM encrypted
 *   - users.mfaSecret       → AES-256-GCM encrypted
 *   - users.backupCodes     → AES-256-GCM encrypted (array)
 *   - apiKeys.keyHash       → AES-256-GCM encrypted
 *   - integrationConnectors.config            → AES-256-GCM encrypted (may embed provider secrets)
 *   - integrationConnectors.credentialSecretId → AES-256-GCM encrypted (external secret-store reference)
 *
 * ⚠️  WHAT IS NOT ENCRYPTED — the bulk of the backup is PLAINTEXT:
 *   - Offenses, alerts, security_logs, detection rules, IOCs, login/audit
 *     events, and user records (email, role) are written as-is.
 *   This is a SIEM: that operational data (login history, audit trail, source
 *   IPs, alerts) is itself highly sensitive. Only the five credential fields
 *   above are encrypted — the file as a whole is NOT confidential.
 *
 *   Therefore: a backup file MUST be treated as sensitive and stored in an
 *   access-controlled location. Do NOT ship it to untrusted storage (a public
 *   S3 bucket, a shared drive, a USB stick) assuming the passphrase protects it —
 *   it only protects the credential fields, not the telemetry. The local file is
 *   written chmod 600, but that guarantee does not travel with the file. A full
 *   whole-file envelope-encryption mode is the planned hardening; until then the
 *   operator is responsible for at-rest protection of the backup file.
 *
 * #StumpIndustriesLLC;)
 */

import { db } from './db';
import { randomBytes, pbkdf2, createCipheriv, createDecipheriv, createHash, createHmac, hkdfSync, timingSafeEqual } from "crypto";
import { promisify } from "util";
import { createChildLogger } from "./logger";
const secureLog = createChildLogger("secure-backup");
import {
  users, tenants, offenses, alerts, correlationRules,
  iocEntries, soarPlaybooks, complianceReports, loginEvents, securityAuditEvents,
  apiKeys, ipAccessRules, integrationConnectors, roles,
} from '@shared/schema';
import { eq, sql, getTableColumns } from 'drizzle-orm';
import { ensureBackupTable, type BackupTruncation } from './backupService';
import * as fs from 'fs/promises';
import * as path from 'path';
import { writeBackupFile, resolveBackupDir, assertBackupDirWritable } from './backupStorage';

// Algorithm constants — DO NOT CHANGE without bumping backup format version
const ALGORITHM = "aes-256-gcm";
const KEY_LENGTH = 32;               // 256 bits
const IV_LENGTH = 12;                // 96 bits (GCM standard)
const AUTH_TAG_LENGTH = 16;          // 128 bits
const PBKDF2_ITERATIONS = 600_000;   // OWASP 2024 minimum for SHA-256
const SALT_LENGTH = 32;              // 256 bits
const BACKUP_FORMAT_VERSION = "3.0"; // v2.0 introduced encryption; v3.0 adds the whole-file HMAC + HKDF key schedule

/**
 * Sensitive fields keyed by table name. During backup these are encrypted.
 * During restore these are decrypted. Keep this list in sync with schema.
 */
// Field names MUST match the actual columns. integrationConnectors previously
// listed credentials/apiKey/apiSecret — none of which exist on that table (real
// columns: `config`, `credentialSecretId`), so nothing was ever encrypted. `config`
// is a jsonb blob that can embed provider secrets, and `credentialSecretId` points
// at the external secret store; both are field-encrypted here and decrypted on
// restore, so the connector round-trips through a secure backup.
const SENSITIVE_FIELDS: Record<string, string[]> = {
  users: ["passwordHash", "mfaSecret", "backupCodes"],
  apiKeys: ["keyHash"],
  integrationConnectors: ["config", "credentialSecretId"],
};

export interface SecureBackupMetadata {
  id: string;
  timestamp: string;
  formatVersion: string;
  tables: string[];
  totalRecords: number;
  sensitiveRecords: number;
  sizeBytes: number;
  status: "running" | "completed" | "failed";
  storagePath?: string;
  error?: string;
  createdBy?: string;
  tenantId?: string;
  // Cryptographic material (stored in metadata so restore can verify)
  salt: string;              // hex — PBKDF2 salt
  verificationHash: string;  // passphrase check value (v3: HKDF verifier; v2: SHA-256(key)) — never the AES key
  // Truncation surfacing (additive, item #235) — mirrors backupService.ts:
  // true when any table hit the per-table row cap, with per-table detail.
  truncated?: boolean;
  truncatedTables?: BackupTruncation[];
}

// Secure-backup metadata is persisted in the SHARED backup_records table (kind =
// 'secure'), NOT a per-process array — see backupService.ts for why (clustering:
// a backup made on one worker must be listable/verifiable/deletable from any
// other). The salt + verificationHash live in the row so restore can verify the
// passphrase on any worker.
function rowToSecureMeta(r: any): SecureBackupMetadata {
  const truncatedTables: BackupTruncation[] = Array.isArray(r.truncated_tables) ? r.truncated_tables : [];
  return {
    truncated: truncatedTables.length > 0,
    truncatedTables,
    id: r.id,
    timestamp: r.created_at instanceof Date ? r.created_at.toISOString() : new Date(r.created_at).toISOString(),
    formatVersion: r.format_version ?? BACKUP_FORMAT_VERSION,
    tables: Array.isArray(r.tables) ? r.tables : [],
    totalRecords: Number(r.total_records) || 0,
    sensitiveRecords: Number(r.sensitive_records) || 0,
    sizeBytes: Number(r.size_bytes) || 0,
    status: r.status,
    storagePath: r.storage_path ?? undefined,
    error: r.error ?? undefined,
    createdBy: r.created_by ?? undefined,
    tenantId: r.tenant_id ?? undefined,
    salt: r.salt ?? "",
    verificationHash: r.verification_hash ?? "",
  };
}

// Insert-or-update a secure-backup row (idempotent on id): called at start
// (status=running) and at completion/failure with the final counts + path.
async function persistSecureBackup(m: SecureBackupMetadata): Promise<void> {
  await ensureBackupTable();
  await db.execute(sql`
    INSERT INTO backup_records (id, tenant_id, kind, status, tables, total_records, size_bytes, storage_path, error, created_by, format_version, sensitive_records, salt, verification_hash, truncated_tables, created_at, updated_at)
    VALUES (${m.id}, ${m.tenantId ?? null}, 'secure', ${m.status}, ${JSON.stringify(m.tables)}::jsonb, ${m.totalRecords}, ${m.sizeBytes}, ${m.storagePath ?? null}, ${m.error ?? null}, ${m.createdBy ?? null}, ${m.formatVersion}, ${m.sensitiveRecords}, ${m.salt}, ${m.verificationHash}, ${JSON.stringify(m.truncatedTables ?? [])}::jsonb, ${new Date(m.timestamp)}, now())
    ON CONFLICT (id) DO UPDATE SET
      status = EXCLUDED.status, tables = EXCLUDED.tables, total_records = EXCLUDED.total_records,
      size_bytes = EXCLUDED.size_bytes, storage_path = EXCLUDED.storage_path, error = EXCLUDED.error,
      sensitive_records = EXCLUDED.sensitive_records, truncated_tables = EXCLUDED.truncated_tables, updated_at = now()
  `);
}

// ─────────────────────────────────────────────────────────────────────────────
// KEY DERIVATION
// ─────────────────────────────────────────────────────────────────────────────

// Async pbkdf2: at 600k iterations the sync variant blocked the shared event
// loop for hundreds of ms per backup/verify/restore request; the promisified
// form runs in libuv's threadpool with identical parameters and output.
const pbkdf2Async = promisify(pbkdf2);

async function deriveKey(passphrase: string, salt: Buffer): Promise<Buffer> {
  if (passphrase.length < 12) {
    throw new Error("Backup passphrase must be at least 12 characters");
  }
  return pbkdf2Async(passphrase, salt, PBKDF2_ITERATIONS, KEY_LENGTH, "sha256");
}

/** Legacy (format 2.x) passphrase check: SHA-256 of the AES key itself. */
function verificationHashOf(key: Buffer): string {
  return createHash("sha256").update(key).digest("hex");
}

/**
 * Format 3 key schedule. The PBKDF2 output is a MASTER from which three
 * independent keys are derived with HKDF, so no key does two jobs:
 *   enc      — AES-256-GCM for the flagged fields (as before)
 *   mac      — HMAC-SHA256 over the WHOLE file body
 *   verifier — the stored passphrase check
 *
 * Two defects this closes. (1) Nothing authenticated the file: the passphrase
 * check was SHA-256(enc key) read from the file itself, and every non-encrypted
 * value (users.role, a plaintext passwordHash, ...) restored verbatim — so a
 * backup edited off-box passed /verify and restore applied it. (2) The check
 * value was a key-check of the actual AES key, an offline oracle for the
 * passphrase that needed no ciphertext.
 */
interface BackupKeys { enc: Buffer; mac: Buffer; verifier: string }
function deriveBackupKeys(master: Buffer): BackupKeys {
  const hk = (info: string) => Buffer.from(hkdfSync("sha256", master, "", info, KEY_LENGTH));
  return {
    enc: hk("exsiem-backup-enc-v3"),
    mac: hk("exsiem-backup-mac-v3"),
    verifier: hk("exsiem-backup-verify-v3").toString("hex"),
  };
}
const BACKUP_MAC_VERSION = 3;
/** HMAC over the canonical (compact) JSON of everything except the mac itself. */
function backupMac(macKey: Buffer, body: { metadata: unknown; data: unknown }): string {
  return createHmac("sha256", macKey).update(JSON.stringify({ metadata: body.metadata, data: body.data })).digest("hex");
}
function hexEqual(a: string, b: string): boolean {
  const ab = Buffer.from(String(a ?? "")), bb = Buffer.from(String(b ?? ""));
  return ab.length === bb.length && ab.length > 0 && timingSafeEqual(ab, bb);
}

// ─────────────────────────────────────────────────────────────────────────────
// FIELD-LEVEL ENCRYPTION
// ─────────────────────────────────────────────────────────────────────────────

/** Encrypt a single value to base64(iv || tag || ciphertext) */
function encryptValue(plaintext: any, key: Buffer): string {
  if (plaintext === null || plaintext === undefined) return "";
  const json = JSON.stringify(plaintext);
  const iv = randomBytes(IV_LENGTH);
  const cipher = createCipheriv(ALGORITHM, key, iv);
  const ciphertext = Buffer.concat([cipher.update(json, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, ciphertext]).toString("base64");
}

/** Decrypt a field value; throws on auth failure (wrong passphrase) */
function decryptValue(encrypted: string, key: Buffer): any {
  if (!encrypted) return null;
  const buf = Buffer.from(encrypted, "base64");
  const iv = buf.subarray(0, IV_LENGTH);
  const tag = buf.subarray(IV_LENGTH, IV_LENGTH + AUTH_TAG_LENGTH);
  const ciphertext = buf.subarray(IV_LENGTH + AUTH_TAG_LENGTH);
  const decipher = createDecipheriv(ALGORITHM, key, iv);
  decipher.setAuthTag(tag);
  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
  return JSON.parse(plaintext);
}

/** Walk a record and encrypt flagged fields in place */
function encryptSensitiveFields(tableName: string, record: any, key: Buffer): any {
  const sensitive = SENSITIVE_FIELDS[tableName];
  if (!sensitive) return record;
  const out: any = { ...record };
  let encryptedCount = 0;
  for (const field of sensitive) {
    if (out[field] !== undefined && out[field] !== null) {
      out[field] = `__ENCRYPTED__${encryptValue(out[field], key)}`;
      encryptedCount++;
    }
  }
  return { record: out, encryptedCount };
}

/** Walk a record and decrypt flagged fields in place */
function decryptSensitiveFields(tableName: string, record: any, key: Buffer): any {
  const sensitive = SENSITIVE_FIELDS[tableName];
  if (!sensitive) return record;
  const out: any = { ...record };
  for (const field of sensitive) {
    const val = out[field];
    if (typeof val === "string" && val.startsWith("__ENCRYPTED__")) {
      try {
        out[field] = decryptValue(val.slice("__ENCRYPTED__".length), key);
      } catch (err: any) {
        throw new Error(`Failed to decrypt ${tableName}.${field}: ${err instanceof Error ? err.message : String(err)} (wrong passphrase?)`);
      }
    }
  }
  return out;
}

// ─────────────────────────────────────────────────────────────────────────────
// BACKUP CREATION
// ─────────────────────────────────────────────────────────────────────────────

export async function createSecureBackup(
  passphrase: string,
  createdBy?: string,
  tenantId?: string,
): Promise<SecureBackupMetadata> {
  const backupId = `secure-${Date.now()}-${randomBytes(4).toString("hex")}`;
  const timestamp = new Date().toISOString();

  // Derive encryption key from passphrase
  const salt = randomBytes(SALT_LENGTH);
  const master = await deriveKey(passphrase, salt);
  const keys = deriveBackupKeys(master);
  master.fill(0);
  const key = keys.enc;
  const verificationHash = keys.verifier;

  const metadata: SecureBackupMetadata = {
    id: backupId,
    timestamp,
    formatVersion: BACKUP_FORMAT_VERSION,
    tables: [],
    totalRecords: 0,
    sensitiveRecords: 0,
    sizeBytes: 0,
    status: "running",
    createdBy,
    tenantId,
    salt: salt.toString("hex"),
    verificationHash,
  };

  if (!tenantId) throw new Error("tenantId is required for secure backup");

  await ensureBackupTable();
  // Cluster-wide in-progress guard (shared table); a 'running' row older than an
  // hour is treated as stale so a crashed worker can't block forever.
  const running = await db.execute(sql`
    SELECT 1 FROM backup_records
    WHERE kind='secure' AND tenant_id=${tenantId} AND status='running'
      AND created_at > now() - interval '1 hour' LIMIT 1
  `);
  if ((running.rows as any[]).length > 0) {
    throw new Error("A backup is already in progress for this tenant");
  }

  await persistSecureBackup(metadata);

  try {
    // Prove the backup directory is writable BEFORE exporting anything — a
    // permissions problem fails fast here with an error naming BACKUP_DIR
    // (recorded on the backup row by the catch below) instead of a raw EACCES
    // after minutes of export work.
    const backupDir = resolveBackupDir();
    await assertBackupDirWritable(backupDir);

    const tableExports: Record<string, any[]> = {};
    // Per-table row cap. See notes in backupService.ts — when a table
    // actually hits the cap we record it in metadata so the operator sees
    // the backup is partial instead of trusting a green "completed".
    const BACKUP_ROW_CAP = 100_000;
    const truncatedTables: BackupTruncation[] = [];

    // All tables are scoped to the requesting tenant — never dump cross-tenant data
    const globalTables = new Set<string>();

    const tablesToExport = [
      // Auth & tenancy (CONTAINS SENSITIVE DATA — encrypted)
      { name: "users", table: users },
      { name: "tenants", table: tenants },
      { name: "roles", table: roles },
      { name: "apiKeys", table: apiKeys },
      { name: "integrationConnectors", table: integrationConnectors },
      // Operational data (not sensitive)
      { name: "offenses", table: offenses },
      { name: "alerts", table: alerts },
      { name: "correlationRules", table: correlationRules },
      { name: "iocEntries", table: iocEntries },
      { name: "soarPlaybooks", table: soarPlaybooks },
      { name: "complianceReports", table: complianceReports },
      { name: "loginEvents", table: loginEvents },
      { name: "securityAuditEvents", table: securityAuditEvents },
      { name: "ipAccessRules", table: ipAccessRules },
    ];

    for (const { name, table } of tablesToExport) {
      try {
        const isTenanted = !globalTables.has(name) && (table as any).tenantId !== undefined;
        let records: any[];
        if (name === "tenants") {
          // The `tenants` table is the tenant ENTITY — it has no tenantId column,
          // so the generic isTenanted probe is false and the old fallback ran
          // `SELECT * FROM tenants` with no WHERE, folding EVERY other tenant's
          // name/contact-email/config (in plaintext) into this tenant's backup.
          // Scope to the requesting tenant's own row.
          records = await db.select().from(tenants).where(eq(tenants.id, tenantId)).limit(BACKUP_ROW_CAP);
        } else if (isTenanted) {
          // Fetch CAP+1 so we can distinguish "exactly CAP rows" (complete) from
          // ">CAP" (truncated) — matches backupService.ts. limit(CAP) + >=CAP
          // falsely flagged a table with exactly CAP rows as partial.
          records = await db.select().from(table).where(eq((table as any).tenantId, tenantId)).limit(BACKUP_ROW_CAP + 1);
        } else {
          // Fail CLOSED: never dump an unrecognized non-tenanted table in full
          // (matches backupService.ts). A new global table must be added to an
          // explicit superadmin whitelist before it can be backed up.
          records = [];
        }
        if (records.length > BACKUP_ROW_CAP) {
          secureLog.warn(`Secure-backup table ${name} hit row cap (${BACKUP_ROW_CAP}); backup is partial`);
          records = records.slice(0, BACKUP_ROW_CAP);
          // Best-effort total count so the operator can see how many rows were
          // dropped — mirrors backupService.ts (item #235).
          let rowsTotal: number | null = null;
          try {
            const cnt = await db.select({ n: sql<number>`count(*)::int` }).from(table)
              .where(eq((table as any).tenantId, tenantId));
            const n = Number(cnt[0]?.n);
            if (Number.isFinite(n)) rowsTotal = n;
          } catch { /* count is informational — never fail the backup over it */ }
          truncatedTables.push({
            table: name,
            rowsKept: BACKUP_ROW_CAP,
            rowsTotal,
            rowsDropped: rowsTotal !== null ? Math.max(0, rowsTotal - BACKUP_ROW_CAP) : null,
            reason: `per-table row cap (${BACKUP_ROW_CAP}) reached`,
          });
        }
        const processed: any[] = [];

        for (const record of records) {
          if (SENSITIVE_FIELDS[name]) {
            const { record: encRecord, encryptedCount } = encryptSensitiveFields(name, record, key) as any;
            processed.push(encRecord);
            metadata.sensitiveRecords += encryptedCount;
          } else {
            processed.push(record);
          }
        }

        tableExports[name] = processed;
        metadata.tables.push(name);
        metadata.totalRecords += processed.length;
      } catch (err: any) {
        secureLog.error(`Failed to export ${name}: ${err instanceof Error ? err.message : String(err)}`, { stack: err instanceof Error ? err.stack : undefined });
        metadata.tables.push(`${name} (error: ${err instanceof Error ? err.message : String(err)})`);
      }
    }

    const backupData = {
      metadata: {
        backupId,
        timestamp,
        formatVersion: BACKUP_FORMAT_VERSION,
        platform: "ExSIEM",
        tables: metadata.tables,
        totalRecords: metadata.totalRecords,
        sensitiveRecords: metadata.sensitiveRecords,
        // Historical name-list shape kept; `truncation` carries the detail.
        truncatedTables: truncatedTables.map(t => t.table),
        truncation: truncatedTables,
        encryption: {
          algorithm: ALGORITHM,
          keyDerivation: "PBKDF2-SHA256+HKDF-SHA256",
          version: BACKUP_MAC_VERSION,
          iterations: PBKDF2_ITERATIONS,
          salt: salt.toString("hex"),
          verificationHash,
          protectedFields: SENSITIVE_FIELDS,
          mac: "HMAC-SHA256 over JSON.stringify({metadata,data}); see top-level `mac`",
        },
      },
      data: tableExports,
    };

    const mac = backupMac(keys.mac, backupData);
    const jsonData = JSON.stringify({ ...backupData, mac }, null, 2);
    metadata.sizeBytes = Buffer.byteLength(jsonData, "utf8");

    const storagePath = path.join(backupDir, `${backupId}.json`);
    // Restrictive permissions — this file still contains encrypted secrets plus
    // a large amount of UNENCRYPTED operational data.
    //
    // This used to write with the default mode and chmod 0600 afterwards, which
    // left the file world-readable for the entire duration of the write — for a
    // large tenant that is a window measured in seconds or minutes, not an
    // instant. writeBackupFile sets the mode at CREATION (and still chmods, for
    // the case where the file already existed), and tightens the directory,
    // which was left world-listable and leaked backup ids, sizes and timing.
    await writeBackupFile(storagePath, jsonData);

    // Remind the operator that only credential fields are encrypted — the bulk
    // telemetry in this file is plaintext and the file must be protected at rest.
    secureLog.warn(`Backup ${metadata.id} written to ${storagePath}: only credential fields are encrypted; offenses/alerts/logs/audit/user records are PLAINTEXT. Store this file in access-controlled storage — do NOT ship it to untrusted locations.`);

    metadata.storagePath = storagePath;
    metadata.status = "completed";
    // Surface truncation on the result + persisted history row (item #235) —
    // previously it only existed inside the backup file itself.
    metadata.truncated = truncatedTables.length > 0;
    metadata.truncatedTables = truncatedTables;
    await persistSecureBackup(metadata);

    secureLog.info(
      `Secure backup ${backupId} completed: ${metadata.totalRecords} records ` +
      `(${metadata.sensitiveRecords} sensitive fields encrypted), ` +
      `${metadata.sizeBytes} bytes`
    );

    // Clear keys from memory (best-effort; JS GC will handle it)
    key.fill(0); keys.mac.fill(0);

    return metadata;
  } catch (error: any) {
    metadata.status = "failed";
    metadata.error = error instanceof Error ? error.message : String(error);
    await persistSecureBackup(metadata).catch(() => {});
    secureLog.error(`Secure backup ${backupId} failed: ${error instanceof Error ? error.message : String(error)}`, { stack: error instanceof Error ? error.stack : undefined });
    key.fill(0);
    return metadata;
  }
}

// ─────────────────────────────────────────────────────────────────────────────
// BACKUP VERIFICATION (check passphrase without restoring)
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Shared by verify and restore: derive, check the passphrase, and for format 3
 * files check the HMAC over the whole body. Legacy (2.x) files have no MAC and
 * are accepted with a warning — refusing them would strand every backup taken
 * before this format existed — but nothing they contain is authenticated.
 */
async function checkBackupAuthenticity(
  parsed: any,
  passphrase: string,
): Promise<{ ok: boolean; encKey?: Buffer; error?: string; warning?: string }> {
  const enc = parsed?.metadata?.encryption;
  if (!enc?.salt) return { ok: false, error: "Not an encrypted backup" };
  const salt = Buffer.from(String(enc.salt), "hex");
  const master = await deriveKey(passphrase, salt);
  if (Number(enc.version) >= BACKUP_MAC_VERSION) {
    const keys = deriveBackupKeys(master);
    master.fill(0);
    if (!hexEqual(keys.verifier, String(enc.verificationHash ?? ""))) {
      keys.enc.fill(0); keys.mac.fill(0);
      return { ok: false, error: "Incorrect passphrase" };
    }
    const expected = backupMac(keys.mac, { metadata: parsed.metadata, data: parsed.data });
    keys.mac.fill(0);
    if (!hexEqual(expected, String(parsed.mac ?? ""))) {
      keys.enc.fill(0);
      return { ok: false, error: "Backup integrity check failed: the file was modified after it was written (HMAC mismatch)" };
    }
    return { ok: true, encKey: keys.enc };
  }
  // Legacy format: SHA-256(enc key) is the only check and nothing is authenticated.
  const hash = verificationHashOf(master);
  if (!hexEqual(hash, String(enc.verificationHash ?? ""))) {
    master.fill(0);
    return { ok: false, error: "Incorrect passphrase" };
  }
  return {
    ok: true, encKey: master,
    warning: "legacy backup format (no whole-file MAC): the passphrase is verified but the file contents are NOT authenticated — treat an off-box copy as untrusted",
  };
}

export async function verifyBackupPassphrase(
  backupPath: string,
  passphrase: string,
): Promise<{ valid: boolean; metadata?: any; error?: string; warning?: string }> {
  try {
    const content = await fs.readFile(backupPath, "utf8");
    const parsed = JSON.parse(content);

    if (!parsed.metadata?.encryption?.salt) {
      return { valid: false, error: "Not an encrypted backup (pre-v2.0 format)" };
    }

    const check = await checkBackupAuthenticity(parsed, passphrase);
    if (!check.ok) return { valid: false, error: check.error };

    return {
      valid: true,
      ...(check.warning ? { warning: check.warning } : {}),
      metadata: {
        backupId: parsed.metadata.backupId,
        timestamp: parsed.metadata.timestamp,
        tables: parsed.metadata.tables,
        totalRecords: parsed.metadata.totalRecords,
        sensitiveRecords: parsed.metadata.sensitiveRecords,
      },
    };
  } catch (error: any) {
    return { valid: false, error: error instanceof Error ? error.message : String(error) };
  }
}

// ─────────────────────────────────────────────────────────────────────────────
// BACKUP RESTORATION (decrypt + return records; caller must insert to DB)
// ─────────────────────────────────────────────────────────────────────────────

export async function decryptBackup(
  backupPath: string,
  passphrase: string,
): Promise<{
  metadata: any;
  tables: Record<string, any[]>;
} | null> {
  try {
    const content = await fs.readFile(backupPath, "utf8");
    const parsed = JSON.parse(content);

    if (!parsed.metadata?.encryption?.salt) {
      throw new Error("Not an encrypted backup");
    }

    // Passphrase AND (format 3) whole-file MAC, before any decryption work.
    const check = await checkBackupAuthenticity(parsed, passphrase);
    if (!check.ok || !check.encKey) throw new Error(check.error ?? "backup authentication failed");
    if (check.warning) secureLog.warn(`Backup ${backupPath}: ${check.warning}`);
    const key = check.encKey;

    const decryptedTables: Record<string, any[]> = {};
    for (const [tableName, records] of Object.entries(parsed.data) as any) {
      decryptedTables[tableName] = (records as any[]).map((r) =>
        decryptSensitiveFields(tableName, r, key)
      );
    }

    key.fill(0);

    return {
      metadata: parsed.metadata,
      tables: decryptedTables,
    };
  } catch (error: any) {
    secureLog.error(`Backup decryption failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return null;
  }
}

// ─────────────────────────────────────────────────────────────────────────────
// BACKUP RESTORE (decrypt + insert into the DB)
// ─────────────────────────────────────────────────────────────────────────────

// The exact table set backup writes, keyed by the name stored in the file, so
// restore reads the same objects createSecureBackup wrote. A name absent here is
// refused rather than guessed — restore never inserts into an unmapped table.
const RESTORE_TABLE_MAP: Record<string, any> = {
  users, tenants, roles, apiKeys, integrationConnectors,
  offenses, alerts, correlationRules, iocEntries, soarPlaybooks,
  complianceReports, loginEvents, securityAuditEvents, ipAccessRules,
};

export interface RestoreResult {
  ok: boolean;
  mode: "merge" | "replace";
  restored: Record<string, number>;
  skipped: Record<string, number>;
  errors: string[];
  totalRestored: number;
}

/**
 * Restore an encrypted backup INTO the database.
 *
 * Safety posture (a restore is destructive and cross-tenant-injection-prone, so
 * the defaults are the safe ones):
 *   - Passphrase is verified (decryptBackup throws on mismatch) before any write.
 *   - EVERY restored row is forced into `tenantId` — the caller's tenant — so a
 *     backup file (even a tampered one) can never inject rows into another tenant.
 *     The `tenants` entity row is skipped entirely; restore never recreates the
 *     tenant record itself.
 *   - mode "merge" (default): INSERT … ON CONFLICT (id) DO NOTHING — existing
 *     rows are left untouched, only missing rows are re-created. Non-destructive.
 *   - mode "replace": ON CONFLICT (id) DO UPDATE — overwrites existing rows with
 *     the backup's version. Destructive; the caller must opt in explicitly.
 *
 * Rows are inserted in FK-safe order (tenancy/roles/users before the data that
 * references them). Per-table failures are collected, not fatal, so one bad
 * table doesn't abort the whole restore.
 */
export async function restoreSecureBackup(
  backupPath: string,
  passphrase: string,
  tenantId: string,
  opts: { mode?: "merge" | "replace" } = {},
): Promise<RestoreResult> {
  const mode = opts.mode === "replace" ? "replace" : "merge";
  const result: RestoreResult = { ok: false, mode, restored: {}, skipped: {}, errors: [], totalRestored: 0 };

  const decrypted = await decryptBackup(backupPath, passphrase);
  if (!decrypted) {
    result.errors.push("decryption failed (wrong passphrase or corrupt file)");
    return result;
  }

  // FK-safe order: parents (tenancy, roles, users) before children.
  const order = [
    "roles", "users", "apiKeys", "integrationConnectors",
    "correlationRules", "iocEntries", "soarPlaybooks", "ipAccessRules",
    "offenses", "alerts", "complianceReports", "loginEvents", "securityAuditEvents",
  ];

  for (const name of order) {
    const rows = decrypted.tables[name];
    if (!Array.isArray(rows) || rows.length === 0) continue;
    const table = RESTORE_TABLE_MAP[name];
    if (!table) { result.skipped[name] = rows.length; continue; }

    // Force every row into the caller's tenant. A row without a tenantId column
    // (none here except tenants, which we don't restore) is inserted as-is.
    const hasTenantCol = (table as any).tenantId !== undefined;
    // Revive Date-typed columns. The backup is JSON, so every timestamp column
    // (createdAt, updatedAt, lastTriggered, …) round-trips as an ISO *string*.
    // Drizzle's timestamp mapper calls value.toISOString() on insert, which
    // throws "value.toISOString is not a function" on a string — so WITHOUT this
    // every row of every table failed to insert and restore silently recovered
    // ZERO rows (the encrypted backup could be created but never restored). Coerce
    // each date column's string back to a Date before insert.
    const dateCols = Object.entries(getTableColumns(table))
      .filter(([, col]) => (col as any).dataType === "date")
      .map(([key]) => key);
    const scoped = rows.map((r: any) => {
      const row = hasTenantCol ? { ...r, tenantId } : { ...r };
      for (const dc of dateCols) {
        const v = (row as any)[dc];
        if (typeof v === "string" || typeof v === "number") {
          const d = new Date(v);
          if (!isNaN(d.getTime())) (row as any)[dc] = d;
        }
      }
      return row;
    });

    let restored = 0;
    // Insert one row at a time so a single malformed row can't fail the batch;
    // volume here is bounded by the 100k per-table backup cap.
    for (const row of scoped) {
      try {
        const stmt = db.insert(table).values(row);
        if (mode === "replace" && (table as any).id !== undefined) {
          await stmt.onConflictDoUpdate({ target: (table as any).id, set: row });
        } else {
          await stmt.onConflictDoNothing();
        }
        restored++;
      } catch (e: any) {
        // Collect the first couple of per-row errors per table for diagnosis;
        // don't spam the array with thousands of identical FK failures.
        if ((result.errors.filter(x => x.startsWith(name)).length) < 2) {
          result.errors.push(`${name}: ${e?.message ?? String(e)}`);
        }
      }
    }
    result.restored[name] = restored;
    if (restored < scoped.length) result.skipped[name] = scoped.length - restored;
    result.totalRestored += restored;
  }

  result.ok = result.totalRestored > 0 || Object.keys(decrypted.tables).length === 0;
  return result;
}

// ─────────────────────────────────────────────────────────────────────────────
// HISTORY & UTILITIES
// ─────────────────────────────────────────────────────────────────────────────

export async function getSecureBackupHistory(tenantId?: string): Promise<SecureBackupMetadata[]> {
  // Reads from the shared table so every worker sees every backup. When a tenantId
  // is supplied, scope to that tenant (prevents cross-tenant disclosure); privileged
  // system callers may omit it.
  await ensureBackupTable();
  const res = tenantId
    ? await db.execute(sql`SELECT * FROM backup_records WHERE kind='secure' AND tenant_id=${tenantId} ORDER BY created_at DESC LIMIT 200`)
    : await db.execute(sql`SELECT * FROM backup_records WHERE kind='secure' ORDER BY created_at DESC LIMIT 500`);
  return (res.rows as any[]).map(rowToSecureMeta);
}

export async function deleteSecureBackup(backupId: string, tenantId?: string): Promise<boolean> {
  await ensureBackupTable();
  // Ownership is enforced in SQL — a foreign id won't match, so the delete is a
  // no-op and returns false. Fetch the row first to unlink the on-disk file.
  const res = await db.execute(sql`
    SELECT storage_path FROM backup_records
    WHERE id=${backupId} AND kind='secure'
    ${tenantId ? sql`AND tenant_id=${tenantId}` : sql``}
    LIMIT 1
  `);
  const row = (res.rows as any[])[0];
  if (!row) return false;
  if (row.storage_path) {
    // Erase the bytes BEFORE dropping the DB row, and gate the row delete on the
    // file actually being gone — the same object-then-reference ordering the tiering
    // purge uses so a deletion attestation is never faked. A secure backup holds
    // PLAINTEXT offenses/alerts/logs/audit/user records (only credential fields are
    // encrypted), so a swallowed unlink error that still deletes the row would leave
    // an ORPHANED plaintext-PII file on disk — unreachable by history or any later
    // cleanup — while the operator is told the backup (e.g. a right-to-erasure
    // request) was erased. Treat only ENOENT as already-gone; on any other error keep
    // the row and report failure so the file stays reachable for a retry.
    try {
      await fs.unlink(row.storage_path as string);
    } catch (e: any) {
      if (e?.code !== "ENOENT") {
        secureLog.error(`deleteSecureBackup: failed to erase ${row.storage_path} — record retained (backup NOT deleted): ${e?.message ?? String(e)}`);
        return false;
      }
    }
  }
  await db.execute(sql`
    DELETE FROM backup_records WHERE id=${backupId} AND kind='secure'
    ${tenantId ? sql`AND tenant_id=${tenantId}` : sql``}
  `);
  return true;
}
