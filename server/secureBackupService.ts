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
 *   - integrationConnectors.credentials → AES-256-GCM encrypted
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
 */

import { db } from './db';
import { randomBytes, pbkdf2Sync, createCipheriv, createDecipheriv, createHash, timingSafeEqual } from "crypto";
import { createChildLogger } from "./logger";
const secureLog = createChildLogger("secure-backup");
import {
  users, tenants, offenses, alerts, correlationRules,
  iocEntries, soarPlaybooks, complianceReports, loginEvents, securityAuditEvents,
  apiKeys, ipAccessRules, integrationConnectors, roles,
} from '@shared/schema';
import { eq } from 'drizzle-orm';
import * as fs from 'fs/promises';
import * as path from 'path';

// Algorithm constants — DO NOT CHANGE without bumping backup format version
const ALGORITHM = "aes-256-gcm";
const KEY_LENGTH = 32;               // 256 bits
const IV_LENGTH = 12;                // 96 bits (GCM standard)
const AUTH_TAG_LENGTH = 16;          // 128 bits
const PBKDF2_ITERATIONS = 600_000;   // OWASP 2024 minimum for SHA-256
const SALT_LENGTH = 32;              // 256 bits
const BACKUP_FORMAT_VERSION = "2.0"; // v2.0 introduces encryption

/**
 * Sensitive fields keyed by table name. During backup these are encrypted.
 * During restore these are decrypted. Keep this list in sync with schema.
 */
const SENSITIVE_FIELDS: Record<string, string[]> = {
  users: ["passwordHash", "mfaSecret", "backupCodes"],
  apiKeys: ["keyHash"],
  integrationConnectors: ["credentials", "apiKey", "apiSecret"],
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
  verificationHash: string;  // SHA-256(key) — for checking passphrase without decrypting
}

const secureBackupHistory: SecureBackupMetadata[] = [];
const MAX_SECURE_BACKUP_HISTORY = 50;

// ─────────────────────────────────────────────────────────────────────────────
// KEY DERIVATION
// ─────────────────────────────────────────────────────────────────────────────

function deriveKey(passphrase: string, salt: Buffer): Buffer {
  if (passphrase.length < 12) {
    throw new Error("Backup passphrase must be at least 12 characters");
  }
  return pbkdf2Sync(passphrase, salt, PBKDF2_ITERATIONS, KEY_LENGTH, "sha256");
}

function verificationHashOf(key: Buffer): string {
  return createHash("sha256").update(key).digest("hex");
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
  const key = deriveKey(passphrase, salt);
  const verificationHash = verificationHashOf(key);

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

  if (secureBackupHistory.some(b => b.status === "running" && b.tenantId === tenantId)) {
    throw new Error("A backup is already in progress for this tenant");
  }

  secureBackupHistory.push(metadata);
  // Cap history to prevent unbounded growth
  while (secureBackupHistory.length > MAX_SECURE_BACKUP_HISTORY) {
    const idx = secureBackupHistory.findIndex(b => b.status !== "running");
    if (idx === -1) break;
    secureBackupHistory.splice(idx, 1);
  }

  try {
    const tableExports: Record<string, any[]> = {};
    // Per-table row cap. See notes in backupService.ts — when a table
    // actually hits the cap we record it in metadata so the operator sees
    // the backup is partial instead of trusting a green "completed".
    const BACKUP_ROW_CAP = 100_000;
    const truncatedTables: string[] = [];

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
          truncatedTables.push(name);
          records = records.slice(0, BACKUP_ROW_CAP);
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
        truncatedTables,
        encryption: {
          algorithm: ALGORITHM,
          keyDerivation: "PBKDF2-SHA256",
          iterations: PBKDF2_ITERATIONS,
          salt: salt.toString("hex"),
          verificationHash,
          protectedFields: SENSITIVE_FIELDS,
        },
      },
      data: tableExports,
    };

    const jsonData = JSON.stringify(backupData, null, 2);
    metadata.sizeBytes = Buffer.byteLength(jsonData, "utf8");

    const storagePath = path.join(
      process.env.BACKUP_DIR || "/opt/exsiem-backups",
      `${backupId}.json`,
    );
    await fs.mkdir(path.dirname(storagePath), { recursive: true });
    await fs.writeFile(storagePath, jsonData, "utf8");

    // Set restrictive permissions on the backup file — it still contains
    // encrypted secrets plus unencrypted operational data
    try {
      await fs.chmod(storagePath, 0o600);
    } catch {}

    // Remind the operator that only credential fields are encrypted — the bulk
    // telemetry in this file is plaintext and the file must be protected at rest.
    secureLog.warn(`Backup ${metadata.id} written to ${storagePath}: only credential fields are encrypted; offenses/alerts/logs/audit/user records are PLAINTEXT. Store this file in access-controlled storage — do NOT ship it to untrusted locations.`);

    metadata.storagePath = storagePath;
    metadata.status = "completed";

    secureLog.info(
      `Secure backup ${backupId} completed: ${metadata.totalRecords} records ` +
      `(${metadata.sensitiveRecords} sensitive fields encrypted), ` +
      `${metadata.sizeBytes} bytes`
    );

    // Clear key from memory (best-effort; JS GC will handle it)
    key.fill(0);

    return metadata;
  } catch (error: any) {
    metadata.status = "failed";
    metadata.error = error instanceof Error ? error.message : String(error);
    secureLog.error(`Secure backup ${backupId} failed: ${error instanceof Error ? error.message : String(error)}`, { stack: error instanceof Error ? error.stack : undefined });
    key.fill(0);
    return metadata;
  }
}

// ─────────────────────────────────────────────────────────────────────────────
// BACKUP VERIFICATION (check passphrase without restoring)
// ─────────────────────────────────────────────────────────────────────────────

export async function verifyBackupPassphrase(
  backupPath: string,
  passphrase: string,
): Promise<{ valid: boolean; metadata?: any; error?: string }> {
  try {
    const content = await fs.readFile(backupPath, "utf8");
    const parsed = JSON.parse(content);

    if (!parsed.metadata?.encryption?.salt) {
      return { valid: false, error: "Not an encrypted backup (pre-v2.0 format)" };
    }

    const salt = Buffer.from(parsed.metadata.encryption.salt, "hex");
    const key = deriveKey(passphrase, salt);
    const hash = verificationHashOf(key);
    key.fill(0);

    const stored = parsed.metadata.encryption.verificationHash as string;
    if (!timingSafeEqual(Buffer.from(hash), Buffer.from(stored))) {
      return { valid: false, error: "Incorrect passphrase" };
    }

    return {
      valid: true,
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

    const salt = Buffer.from(parsed.metadata.encryption.salt, "hex");
    const key = deriveKey(passphrase, salt);

    // Verify passphrase before doing work (timing-safe comparison)
    const computedHash = verificationHashOf(key);
    const storedHash = parsed.metadata.encryption.verificationHash as string;
    if (!timingSafeEqual(Buffer.from(computedHash), Buffer.from(storedHash))) {
      key.fill(0);
      throw new Error("Incorrect passphrase");
    }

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
// HISTORY & UTILITIES
// ─────────────────────────────────────────────────────────────────────────────

export async function getSecureBackupHistory(tenantId?: string): Promise<SecureBackupMetadata[]> {
  // When a tenantId is supplied, only return that tenant's backups (prevents
  // cross-tenant disclosure). Callers in privileged/system contexts may omit it.
  const scoped = tenantId
    ? secureBackupHistory.filter((b) => b.tenantId === tenantId)
    : [...secureBackupHistory];
  return scoped.sort(
    (a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime(),
  );
}

export async function deleteSecureBackup(backupId: string, tenantId?: string): Promise<boolean> {
  const idx = secureBackupHistory.findIndex((b) => b.id === backupId);
  if (idx === -1) return false;
  const backup = secureBackupHistory[idx];
  // Enforce tenant ownership when a tenantId is supplied — block cross-tenant deletes
  if (tenantId && backup.tenantId !== tenantId) return false;
  if (backup.storagePath) {
    try {
      await fs.unlink(backup.storagePath);
    } catch {}
  }
  secureBackupHistory.splice(idx, 1);
  return true;
}
