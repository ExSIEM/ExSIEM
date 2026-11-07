import { db } from './db';
import { randomBytes } from "crypto";
import { createChildLogger } from "./logger";
const backupLog = createChildLogger("backup");

// Sensitive columns that must never appear in an UNENCRYPTED backup/export.
// Shared by createDatabaseBackup and exportTableData so the two export paths
// can't drift (exportTableData previously had no redaction and leaked these).
// For full-fidelity export including these, use the encrypted secure-backup path.
// NOTE: the field names must match the ACTUAL Drizzle/SQL columns on each table.
// integration_connectors previously listed credentials/apiKey/apiSecret — columns
// that DO NOT EXIST on that table (its real columns are `config` and
// `credentialSecretId`), so the redaction was a silent no-op. `config` is a jsonb
// blob that provider setups can embed secrets into (webhook URLs with tokens, SMTP
// creds, Twilio auth tokens), and `credentialSecretId` points at the external
// secret store — both are withheld from the UNENCRYPTED export (use the secure
// backup for a full, encrypted round-trip).
const BACKUP_REDACTED_FIELDS: Record<string, string[]> = {
  users: ["passwordHash", "mfaSecret", "backupCodes"],
  api_keys: ["keyHash"],
  integration_connectors: ["config", "credentialSecretId"],
  // tenants.forwarderSecretHash authenticates legacy forwarder ingest for the
  // tenant. It is a sha256 of the issued secret, exactly like api_keys.keyHash
  // above, and is withheld for the same reason: an unencrypted export is not a
  // place to put a credential verifier. (Missed when the column was added —
  // tests/backup-redaction-gate.test.ts had been failing on main since.)
  tenants: ["forwarderSecretHash"],
};
function redactBackupRecords(tableName: string, records: any[]): any[] {
  const redactList = BACKUP_REDACTED_FIELDS[tableName];
  if (!redactList) return records;
  return records.map((r: any) => {
    const copy = { ...r };
    for (const field of redactList) {
      if (copy[field] !== undefined && copy[field] !== null) {
        copy[field] = "[REDACTED — use secure backup for full export]";
      }
    }
    return copy;
  });
}
import { storage } from './storage';
import { 
  users, tenants, uploadedFiles, offenses, alerts, correlationRules, 
  iocEntries, soarPlaybooks, complianceReports, loginEvents, securityAuditEvents,
  apiKeys, ipAccessRules, integrationConnectors
} from '@shared/schema';
import { desc, eq, and, sql } from 'drizzle-orm';
import * as fs from 'fs/promises';
import * as path from 'path';
import { writeBackupFile, resolveBackupDir, assertBackupDirWritable } from './backupStorage';
// Object storage client — uses local filesystem when no cloud storage configured
let _objectStorageAvailable = false;
let _objectStorageClient: any = null;

async function initObjectStorage() {
  if (process.env.OBJECT_STORAGE_ENDPOINT) {
    try {
      const { Storage } = await import('@google-cloud/storage');
      _objectStorageClient = new Storage();
      _objectStorageAvailable = true;
    } catch {
      _objectStorageAvailable = false;
    }
  }
}
initObjectStorage().catch((e: any) => backupLog.warn(`Object storage init failed: ${e?.message ?? String(e)}`, { stack: e?.stack }));

// Per-table truncation detail. When a table hits the per-table row cap the
// backup is PARTIAL — the operator must be able to see which tables were cut,
// how many rows were dropped, and why, from the API/history (not only by
// opening the backup file itself, which is where this info used to live).
export interface BackupTruncation {
  table: string;
  rowsKept: number;
  // Total rows the tenant actually has in this table (null if the count query
  // failed); rowsDropped = rowsTotal - rowsKept when known.
  rowsTotal: number | null;
  rowsDropped: number | null;
  reason: string;
}

export interface BackupMetadata {
  id: string;
  timestamp: string;
  tables: string[];
  totalRecords: number;
  sizeBytes: number;
  status: 'running' | 'completed' | 'failed';
  storagePath?: string;
  error?: string;
  createdBy?: string;
  tenantId?: string;
  // Truncation surfacing (additive — existing consumers keep working):
  // `truncated` is true when ANY table hit its row cap; `truncatedTables`
  // carries the per-table detail. A truncated backup still reports
  // status 'completed' for backward compatibility, but is distinguishable.
  truncated?: boolean;
  truncatedTables?: BackupTruncation[];
  // Tables whose export FAILED (OPS-07). Any entry makes the backup 'failed':
  // no file is written, because a file missing a table is not a recovery point.
  failedTables?: Array<{ table: string; error: string }>;
}

// Backup metadata is persisted in a shared Postgres table (backup_records), NOT
// an in-process array. Under clustering the app forks N workers; a backup created
// on one worker must be listable/downloadable from any other worker (the kernel
// load-balances each request to a different worker). The old per-process array
// made list/download/storage-info return per-worker views — a backup created on
// worker 2 404'd from worker 3. Created lazily via CREATE TABLE IF NOT EXISTS
// (self-contained, no drizzle migration required), matching the aiTokenBudget
// pattern. Rows are shared across `plain` (backupService) and `secure`
// (secureBackupService) backups via the `kind` discriminator.
let _backupTableReady = false;
// Cache the in-flight init so concurrent callers (several browser requests hit
// /api/backups the instant the page mounts, right after boot) await the SAME
// creation instead of each firing DDL — bare `CREATE TABLE/INDEX IF NOT EXISTS`
// run concurrently can still error in Postgres (duplicate pg_type key / tuple
// concurrently updated), and a swallowed failure left the table half-made so the
// follow-up SELECT 500'd. This was the cold-start 500 the UI click-through caught.
let _backupTableInit: Promise<void> | null = null;
export async function ensureBackupTable(): Promise<void> {
  if (_backupTableReady) return;
  if (!_backupTableInit) {
    _backupTableInit = db.transaction(async (tx: typeof db) => {
      // Serialize the DDL across cluster workers too: whoever holds the lock
      // creates it; everyone else runs a genuine no-op after it already exists.
      await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtext('exsiem:backup_records'))`);
      await tx.execute(sql`
        CREATE TABLE IF NOT EXISTS backup_records (
          id TEXT PRIMARY KEY,
          tenant_id TEXT NOT NULL,
          kind TEXT NOT NULL DEFAULT 'plain',
          status TEXT NOT NULL DEFAULT 'running',
          tables JSONB NOT NULL DEFAULT '[]'::jsonb,
          total_records INTEGER NOT NULL DEFAULT 0,
          size_bytes BIGINT NOT NULL DEFAULT 0,
          storage_path TEXT,
          error TEXT,
          created_by TEXT,
          format_version TEXT,
          sensitive_records INTEGER NOT NULL DEFAULT 0,
          salt TEXT,
          verification_hash TEXT,
          truncated_tables JSONB NOT NULL DEFAULT '[]'::jsonb,
          created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
          updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )
      `);
      // Additive migration for deployments whose backup_records predates the
      // truncation column (item #235): a truncated full backup must be
      // distinguishable from a complete one in the persisted history.
      await tx.execute(sql`ALTER TABLE backup_records ADD COLUMN IF NOT EXISTS truncated_tables JSONB NOT NULL DEFAULT '[]'::jsonb`);
      await tx.execute(sql`CREATE INDEX IF NOT EXISTS idx_backup_records_tenant_created ON backup_records (tenant_id, created_at DESC)`);
    }).then(() => { _backupTableReady = true; })
      .catch((e: any) => { _backupTableInit = null; throw e; }); // reset so a transient failure can retry
  }
  await _backupTableInit;
}

function rowToPlainMeta(r: any): BackupMetadata {
  const truncatedTables: BackupTruncation[] = Array.isArray(r.truncated_tables) ? r.truncated_tables : [];
  return {
    id: r.id,
    timestamp: r.created_at instanceof Date ? r.created_at.toISOString() : new Date(r.created_at).toISOString(),
    tables: Array.isArray(r.tables) ? r.tables : [],
    totalRecords: Number(r.total_records) || 0,
    sizeBytes: Number(r.size_bytes) || 0,
    status: r.status,
    storagePath: r.storage_path ?? undefined,
    error: r.error ?? undefined,
    createdBy: r.created_by ?? undefined,
    tenantId: r.tenant_id ?? undefined,
    truncated: truncatedTables.length > 0,
    truncatedTables,
  };
}

// Insert-or-update a plain-backup row (idempotent on id): called at start
// (status=running) and at completion/failure with the final counts + path.
async function persistPlainBackup(m: BackupMetadata): Promise<void> {
  await ensureBackupTable();
  await db.execute(sql`
    INSERT INTO backup_records (id, tenant_id, kind, status, tables, total_records, size_bytes, storage_path, error, created_by, truncated_tables, created_at, updated_at)
    VALUES (${m.id}, ${m.tenantId ?? null}, 'plain', ${m.status}, ${JSON.stringify(m.tables)}::jsonb, ${m.totalRecords}, ${m.sizeBytes}, ${m.storagePath ?? null}, ${m.error ?? null}, ${m.createdBy ?? null}, ${JSON.stringify(m.truncatedTables ?? [])}::jsonb, ${new Date(m.timestamp)}, now())
    ON CONFLICT (id) DO UPDATE SET
      status = EXCLUDED.status, tables = EXCLUDED.tables, total_records = EXCLUDED.total_records,
      size_bytes = EXCLUDED.size_bytes, storage_path = EXCLUDED.storage_path, error = EXCLUDED.error,
      truncated_tables = EXCLUDED.truncated_tables, updated_at = now()
  `);
}

/**
 * How long a 'running' backup may go without progress before it is treated as
 * abandoned (B56-OPS-001).
 *
 * The export heartbeats the row between tables, so this is a bound on SILENCE,
 * not on how long a backup may take: a large tenant keeps its lease alive, and
 * a worker that was killed stops touching it immediately. Ten minutes is long
 * enough that a single slow table cannot trip it and short enough that an
 * operator is not shown a phantom "Running" backup for an hour.
 */
export const BACKUP_LEASE_SECONDS = 600;

const BACKUP_ABANDONED_ERROR =
  "Backup worker was interrupted before completion (no progress for over " +
  `${Math.round(BACKUP_LEASE_SECONDS / 60)} minutes) — the process was killed, crashed, or restarted mid-run. ` +
  "No usable backup file was written; start a new backup.";

/**
 * Move backups whose lease has expired to a terminal state.
 *
 * A backup row is written as 'running' BEFORE the export begins, and the catch
 * that turns a failure into 'failed' cannot run when the worker is killed,
 * crashes, or is restarted mid-run. The row then stayed 'running' forever: the
 * Backup Dashboard rendered it with a permanently animated spinner, the history
 * claimed an operation was in flight that no process was performing, and the
 * only handling anywhere was a concurrency gate that ignored rows older than an
 * hour — it let a NEW backup start, but never told the truth about the old one.
 *
 * Called before every history read, before starting a new backup, and once at
 * boot (the moment after a crash when this is most likely to be needed). The
 * UPDATE is atomic and idempotent, so concurrent workers cannot double-report.
 */
export async function reconcileStaleBackups(tenantId?: string): Promise<number> {
  await ensureBackupTable();
  try {
    const res = await db.execute(sql`
      UPDATE backup_records
         SET status = 'failed',
             error = COALESCE(NULLIF(error, ''), ${BACKUP_ABANDONED_ERROR}),
             updated_at = now()
       WHERE kind = 'plain'
         AND status = 'running'
         AND updated_at < now() - make_interval(secs => ${BACKUP_LEASE_SECONDS})
         ${tenantId ? sql`AND tenant_id = ${tenantId}` : sql``}
      RETURNING id
    `);
    const n = (res.rows as any[]).length;
    if (n > 0) {
      backupLog.warn(`Reconciled ${n} abandoned backup run(s) to failed — a worker did not finish and stopped renewing its lease`);
    }
    return n;
  } catch (e: any) {
    // Never let reconciliation break a history read; the worst case is the
    // previous behaviour.
    backupLog.error(`Backup reconciliation failed: ${e?.message ?? String(e)}`, { stack: e?.stack });
    return 0;
  }
}

/** Renew a running backup's lease. Called between table exports. */
async function touchBackupLease(backupId: string): Promise<void> {
  try {
    await db.execute(sql`UPDATE backup_records SET updated_at = now() WHERE id = ${backupId} AND status = 'running'`);
  } catch {
    /* a missed heartbeat only shortens the lease — the export continues */
  }
}

export async function getBackupHistory(tenantId?: string): Promise<BackupMetadata[]> {
  await ensureBackupTable();
  // Reconcile BEFORE reading: history that reports an abandoned run as active
  // is the specific thing an operator must not be shown during a recovery.
  await reconcileStaleBackups(tenantId);
  const res = tenantId
    ? await db.execute(sql`SELECT * FROM backup_records WHERE kind='plain' AND tenant_id=${tenantId} ORDER BY created_at DESC LIMIT 200`)
    : await db.execute(sql`SELECT * FROM backup_records WHERE kind='plain' ORDER BY created_at DESC LIMIT 500`);
  return (res.rows as any[]).map(rowToPlainMeta);
}

export async function createDatabaseBackup(createdBy?: string, tenantId?: string): Promise<BackupMetadata> {
  if (!tenantId) throw new Error("tenantId is required for backup");

  await ensureBackupTable();
  // In-progress guard is cluster-wide (shared table). Expired leases are
  // reconciled to 'failed' FIRST, so the gate no longer needs a time window of
  // its own: anything still 'running' after that genuinely is. The old window
  // let a new backup start but left the abandoned row claiming to be in flight
  // (B56-OPS-001) — one rule now decides both questions.
  await reconcileStaleBackups(tenantId);
  const running = await db.execute(sql`
    SELECT 1 FROM backup_records
    WHERE kind='plain' AND tenant_id=${tenantId} AND status='running'
    LIMIT 1
  `);
  if ((running.rows as any[]).length > 0) {
    throw new Error("A backup is already in progress for this tenant");
  }

  const backupId = `backup-${Date.now()}-${randomBytes(4).toString("hex")}`;
  const timestamp = new Date().toISOString();

  const metadata: BackupMetadata = {
    id: backupId,
    timestamp,
    tables: [],
    totalRecords: 0,
    sizeBytes: 0,
    status: 'running',
    createdBy,
    tenantId,
  };

  await persistPlainBackup(metadata);

  try {
    // Prove the backup directory is writable BEFORE exporting anything — a
    // permissions problem fails fast here with an error naming BACKUP_DIR
    // (recorded on the backup row by the catch below) instead of a raw EACCES
    // after minutes of export work.
    const backupDir = resolveBackupDir();
    await assertBackupDirWritable(backupDir);

    const tableExports: Record<string, any[]> = {};
    // Per-table row cap. Sized to fit alerts/IOCs of a busy tenant without
    // OOMing the backup JSON. When a table actually hits the cap, we mark
    // the table name as truncated in metadata.tables so the operator can
    // see the backup is incomplete instead of trusting a green "completed".
    const BACKUP_ROW_CAP = 100_000;
    const truncatedTables: BackupTruncation[] = [];
    const failedTables: Array<{ table: string; error: string }> = [];
    const tablesToExport = [
      { name: 'users', table: users },
      { name: 'offenses', table: offenses },
      { name: 'alerts', table: alerts },
      { name: 'correlation_rules', table: correlationRules },
      { name: 'ioc_entries', table: iocEntries },
      { name: 'soar_playbooks', table: soarPlaybooks },
      { name: 'compliance_reports', table: complianceReports },
      { name: 'login_events', table: loginEvents },
      { name: 'security_audit_events', table: securityAuditEvents },
      { name: 'integration_connectors', table: integrationConnectors },
    ];
    
    for (const { name, table } of tablesToExport) {
      try {
        // Always scope by tenantId — including the users table — so a tenant
        // admin backup never contains data belonging to other tenants.
        // Fetch one past the cap so we can DETECT (not just silently apply)
        // truncation. The previous code hardcoded .limit(10000) — 10x below the
        // declared BACKUP_ROW_CAP — and never populated truncatedTables, so a
        // tenant with >10k rows in any table got a partial backup written as a
        // clean "completed" with no truncation indicator (silent data loss on
        // restore).
        const records = (table as any).tenantId !== undefined
          ? await db.select().from(table).where(eq((table as any).tenantId, tenantId)).limit(BACKUP_ROW_CAP + 1)
          : [];
        if (records.length > BACKUP_ROW_CAP) {
          records.length = BACKUP_ROW_CAP; // trim to the cap
          // Flag so the operator knows it's incomplete — with how many rows were
          // actually dropped (best-effort COUNT; null if the count query fails).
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

        // SECURITY: Redact sensitive authentication fields from the legacy
        // unencrypted backup. For full fidelity (including hashes for restore),
        // use createSecureBackup() which encrypts them with a passphrase.
        const sanitized = redactBackupRecords(name, records);

        tableExports[name] = sanitized;
        metadata.tables.push(name);
        metadata.totalRecords += sanitized.length;
        // Renew the lease: a long export must not be mistaken for an abandoned
        // one, and a killed worker stops renewing at exactly the right moment.
        await touchBackupLease(backupId);
      } catch (err) {
        backupLog.error(`Error exporting table ${name}: ${(err as any)?.message ?? String(err)}`, { stack: (err as any)?.stack });
        failedTables.push({ table: name, error: (err as any)?.message ?? String(err) });
      }
    }

    // FAIL CLOSED (OPS-07). A table that could not be exported used to become
    // `[]` plus an "(error)" suffix in the name list, and the backup was then
    // recorded 'completed' and non-truncated — a recovery point that silently
    // lacks a whole table. Nothing is written; the failure names every table.
    if (failedTables.length > 0) {
      metadata.failedTables = failedTables;
      throw new Error(
        `export failed for ${failedTables.length} table(s): ${failedTables.map(f => `${f.table} (${f.error})`).join('; ')} — no backup file was written; this is not a recovery point`,
      );
    }
    
    const backupData = {
      metadata: {
        backupId,
        timestamp,
        version: '1.0',
        platform: 'ExSIEM',
        tables: metadata.tables,
        totalRecords: metadata.totalRecords,
        // Keep the historical name-list shape for any file-level consumer;
        // `truncation` carries the per-table detail (rows kept/dropped, reason).
        truncatedTables: truncatedTables.map(t => t.table),
        truncation: truncatedTables,
        // OPS-20: a tenant application export of the tables above, with
        // authentication secrets redacted — not a whole-deployment recovery
        // point and not restorable as one; exsiem-recovery is (DEPLOYMENT.md).
        recoveryScope: {
          kind: 'tenant-application-export',
          wholeDeploymentRecovery: false,
          includes: tablesToExport.map(t => t.name),
          note: 'Authentication secrets are redacted; audit checkpoints, tenant hierarchy, configuration not listed, raw/cold logs and key material are not included. Whole-deployment recovery: sudo exsiem-recovery (DEPLOYMENT.md, Whole-deployment recovery).',
        },
      },
      data: tableExports,
    };

    const jsonData = JSON.stringify(backupData, null, 2);
    metadata.sizeBytes = Buffer.byteLength(jsonData, 'utf8');

    // 0600 in a 0700 directory. This file is the whole tenant — offenses,
    // alerts, security_logs, IOCs, login history, audit trail — with only
    // field-level auth redaction, so the default 0644 made every local account
    // on the box a reader of the tenant's entire security history.
    const storagePath = path.join(backupDir, `${backupId}.json`);
    await writeBackupFile(storagePath, jsonData);
    metadata.storagePath = storagePath;
    metadata.status = 'completed';
    // Surface truncation on the result object + persisted history row (item
    // #235): before this, truncation only existed inside the backup FILE, so
    // the API response and backup-history listing reported a clean "completed"
    // and an operator had no way to tell the backup was partial.
    metadata.truncated = truncatedTables.length > 0;
    metadata.truncatedTables = truncatedTables;
    await persistPlainBackup(metadata);

    if (metadata.truncated) {
      backupLog.warn(`Backup ${backupId} completed PARTIAL — truncated tables: ${truncatedTables.map(t => `${t.table} (dropped ${t.rowsDropped ?? '?'} rows)`).join(', ')}`);
    }
    backupLog.info(`Backup ${backupId} completed: ${metadata.totalRecords} records, ${metadata.sizeBytes} bytes`);

    return metadata;
  } catch (error: any) {
    metadata.status = 'failed';
    metadata.error = error instanceof Error ? error.message : String(error);
    await persistPlainBackup(metadata).catch(() => {});
    backupLog.error(`Backup ${backupId} failed: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    return metadata;
  }
}

export async function downloadBackup(backupId: string, tenantId?: string): Promise<{ data: string; filename: string } | null> {
  await ensureBackupTable();
  // Scope the lookup to the caller's tenant when provided — the ref is fetched
  // from the shared table, so ownership is enforced in SQL (not a per-worker view).
  const res = await db.execute(sql`
    SELECT * FROM backup_records
    WHERE id=${backupId} AND kind='plain'
    ${tenantId ? sql`AND tenant_id=${tenantId}` : sql``}
    LIMIT 1
  `);
  const row = (res.rows as any[])[0];
  if (!row || !row.storage_path) return null;
  const backup = rowToPlainMeta(row);

  try {
    const data = await fs.readFile(backup.storagePath as string, 'utf8');
    return {
      data,
      filename: `exsiem-backup-${backup.timestamp.replace(/[:.]/g, '-')}.json`,
    };
  } catch (error) {
    backupLog.error(`Error downloading backup ${backupId}: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    return null;
  }
}

const EXPORT_ROW_CAP = 50000;
export async function exportTableData(tableName: string, format: 'json' | 'csv' = 'json', tenantId?: string): Promise<{ data: string; filename: string; truncated: boolean; rowCount: number } | null> {
  // Tables that have a tenant_id column and should be filtered
  const tenantedTableMap: Record<string, any> = {
    offenses, alerts, correlation_rules: correlationRules,
    ioc_entries: iocEntries, soar_playbooks: soarPlaybooks,
    compliance_reports: complianceReports, login_events: loginEvents,
    security_audit_events: securityAuditEvents, integration_connectors: integrationConnectors,
  };
  // Tables accessible only to super-admins (no tenant filter possible)
  const globalTableMap: Record<string, any> = { users, tenants };

  const isTenanted = tableName in tenantedTableMap;
  const isGlobal = tableName in globalTableMap;
  if (!isTenanted && !isGlobal) return null;

  try {
    let records: any[];
    // Fetch one row beyond the cap so we can *detect* truncation rather than
    // silently returning a partial table that looks complete. A caller/operator
    // relying on this export for compliance/DR must be able to tell that rows
    // were withheld — see the X-Export-Truncated header wired in backupRoutes.
    if (isTenanted && tenantId) {
      const table = tenantedTableMap[tableName];
      records = await db.select().from(table).where(eq(table.tenantId, tenantId)).limit(EXPORT_ROW_CAP + 1);
    } else if (isGlobal) {
      const table = globalTableMap[tableName];
      records = await db.select().from(table).limit(EXPORT_ROW_CAP + 1);
    } else {
      return null;
    }

    const truncated = records.length > EXPORT_ROW_CAP;
    if (truncated) {
      records = records.slice(0, EXPORT_ROW_CAP);
      backupLog.warn(`Export of table ${tableName} truncated at ${EXPORT_ROW_CAP} rows`, { tableName, tenantId });
    }

    // Strip auth secrets (passwordHash/mfaSecret/backupCodes for users, keyHash,
    // connector credentials) before serialising — this per-table export is an
    // unencrypted download and previously returned these columns in cleartext,
    // unlike createDatabaseBackup which already redacts them.
    records = redactBackupRecords(tableName, records);

    if (format === 'csv' && records.length > 0) {
      const headers = Object.keys(records[0]);
      const csvRows = [headers.join(',')];
      for (const record of records) {
        const values = headers.map(h => {
          const val = (record as any)[h];
          if (val === null || val === undefined) return '';
          // A Date is typeof 'object', so it used to fall into JSON.stringify,
          // which emits the ISO string WITH surrounding quote characters; the
          // RFC-4180 escaping below then doubled those quotes and wrapped the
          // field, so every timestamp cell in every CSV export rendered as
          // """2026-07-26T07:25:39.537Z""" — literal quotes in Excel, and
          // unparseable as a date. Dates get their bare ISO form.
          const str = val instanceof Date ? val.toISOString()
            : typeof val === 'object' ? JSON.stringify(val) : String(val);
          // Defang CSV formula injection: a cell starting with = + - @ (or a
          // leading tab/CR) is run as a formula by Excel/Sheets. Log/alert
          // fields are attacker-controlled, so prefix a tab before quoting.
          const safe = /^[=+\-@\t\r]/.test(str) ? `\t${str}` : str;
          // RFC 4180: any field containing a comma, quote, LF *or CR* must be
          // quoted. A bare mid-field \r (0x0D not followed by \n) was emitted
          // unquoted, and Excel/many CSV parsers treat a lone \r as a record
          // terminator — so an attacker-controlled log field like "abc\rdef"
          // split one logical row into two, misaligning columns and injecting a
          // forged row into the forensic/compliance export. Quote on \r too.
          return safe.includes(',') || safe.includes('"') || safe.includes('\n') || safe.includes('\r')
            ? `"${safe.replace(/"/g, '""')}"` : safe;
        });
        csvRows.push(values.join(','));
      }
      return { data: csvRows.join('\n'), filename: `exsiem-${tableName}-${Date.now()}.csv`, truncated, rowCount: records.length };
    }

    return {
      data: JSON.stringify(records, null, 2),
      filename: `exsiem-${tableName}-${Date.now()}.json`,
      truncated,
      rowCount: records.length,
    };
  } catch (error) {
    backupLog.error(`Error exporting table ${tableName}: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    return null;
  }
}

export async function getStorageInfo(tenantId?: string): Promise<{
  storageBackend: string;
  backupDir: string;
  backupCount: number;
  totalBackupSize: number;
  lastBackup?: BackupMetadata;
  publicDir: string;
  privateDir: string;
}> {
  // Counts/sizes are tenant-scoped from the shared table (the /api/storage-info
  // route also recomputes per-tenant, but keep this correct for any direct caller).
  let backupCount = 0, totalBackupSize = 0, lastBackup: BackupMetadata | undefined;
  if (tenantId) {
    const mine = (await getBackupHistory(tenantId)).filter(b => b.status === 'completed');
    backupCount = mine.length;
    totalBackupSize = mine.reduce((sum, b) => sum + b.sizeBytes, 0);
    lastBackup = mine[0];
  }
  return {
    storageBackend: process.env.OBJECT_STORAGE_ENDPOINT ? 'cloud' : 'local',
    backupDir: resolveBackupDir(),
    backupCount,
    totalBackupSize,
    lastBackup,
    publicDir: process.env.PUBLIC_OBJECT_SEARCH_PATHS || '',
    privateDir: process.env.PRIVATE_OBJECT_DIR || '',
  };
}
