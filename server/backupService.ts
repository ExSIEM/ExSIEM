import { db } from './db';
import { randomBytes } from "crypto";
import { createChildLogger } from "./logger";
const backupLog = createChildLogger("backup");

// Sensitive columns that must never appear in an UNENCRYPTED backup/export.
// Shared by createDatabaseBackup and exportTableData so the two export paths
// can't drift (exportTableData previously had no redaction and leaked these).
// For full-fidelity export including these, use the encrypted secure-backup path.
const BACKUP_REDACTED_FIELDS: Record<string, string[]> = {
  users: ["passwordHash", "mfaSecret", "backupCodes"],
  api_keys: ["keyHash"],
  integration_connectors: ["credentials", "apiKey", "apiSecret"],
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
import { desc, eq, and } from 'drizzle-orm';
import * as fs from 'fs/promises';
import * as path from 'path';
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
}

const backupHistory: BackupMetadata[] = [];
const MAX_BACKUP_HISTORY = 50;

export async function getBackupHistory(): Promise<BackupMetadata[]> {
  return backupHistory.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());
}

export async function createDatabaseBackup(createdBy?: string, tenantId?: string): Promise<BackupMetadata> {
  if (!tenantId) throw new Error("tenantId is required for backup");

  if (backupHistory.some(b => b.status === 'running' && b.tenantId === tenantId)) {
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

  backupHistory.push(metadata);
  // Cap history to prevent unbounded growth
  while (backupHistory.length > MAX_BACKUP_HISTORY) {
    const idx = backupHistory.findIndex(b => b.status !== 'running');
    if (idx === -1) break;
    backupHistory.splice(idx, 1);
  }
  
  try {
    const tableExports: Record<string, any[]> = {};
    // Per-table row cap. Sized to fit alerts/IOCs of a busy tenant without
    // OOMing the backup JSON. When a table actually hits the cap, we mark
    // the table name as truncated in metadata.tables so the operator can
    // see the backup is incomplete instead of trusting a green "completed".
    const BACKUP_ROW_CAP = 100_000;
    const truncatedTables: string[] = [];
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
          truncatedTables.push(name);      // flag so the operator knows it's incomplete
        }

        // SECURITY: Redact sensitive authentication fields from the legacy
        // unencrypted backup. For full fidelity (including hashes for restore),
        // use createSecureBackup() which encrypts them with a passphrase.
        const sanitized = redactBackupRecords(name, records);

        tableExports[name] = sanitized;
        metadata.tables.push(name);
        metadata.totalRecords += sanitized.length;
      } catch (err) {
        backupLog.error(`Error exporting table ${name}: ${(err as any)?.message ?? String(err)}`, { stack: (err as any)?.stack });
        tableExports[name] = [];
        metadata.tables.push(`${name} (error)`);
      }
    }
    
    const backupData = {
      metadata: {
        backupId,
        timestamp,
        version: '1.0',
        platform: 'ExSIEM',
        tables: metadata.tables,
        totalRecords: metadata.totalRecords,
        truncatedTables,
      },
      data: tableExports,
    };
    
    const jsonData = JSON.stringify(backupData, null, 2);
    metadata.sizeBytes = Buffer.byteLength(jsonData, 'utf8');
    
    const storagePath = path.join(process.env.BACKUP_DIR || '/opt/exsiem-backups', `${backupId}.json`);
    await fs.mkdir(path.dirname(storagePath), { recursive: true });
    await fs.writeFile(storagePath, jsonData, 'utf8');
    metadata.storagePath = storagePath;
    metadata.status = 'completed';
    
    backupLog.info(`Backup ${backupId} completed: ${metadata.totalRecords} records, ${metadata.sizeBytes} bytes`);
    
    return metadata;
  } catch (error: any) {
    metadata.status = 'failed';
    metadata.error = error instanceof Error ? error.message : String(error);
    backupLog.error(`Backup ${backupId} failed: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    return metadata;
  }
}

export async function downloadBackup(backupId: string): Promise<{ data: string; filename: string } | null> {
  const backup = backupHistory.find(b => b.id === backupId);
  if (!backup || !backup.storagePath) return null;
  
  try {
    const data = await fs.readFile(backup.storagePath, 'utf8');
    return {
      data,
      filename: `exsiem-backup-${backup.timestamp.replace(/[:.]/g, '-')}.json`,
    };
  } catch (error) {
    backupLog.error(`Error downloading backup ${backupId}: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    return null;
  }
}

export async function exportTableData(tableName: string, format: 'json' | 'csv' = 'json', tenantId?: string): Promise<{ data: string; filename: string } | null> {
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
    if (isTenanted && tenantId) {
      const table = tenantedTableMap[tableName];
      records = await db.select().from(table).where(eq(table.tenantId, tenantId)).limit(50000);
    } else if (isGlobal) {
      const table = globalTableMap[tableName];
      records = await db.select().from(table).limit(50000);
    } else {
      return null;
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
          const str = typeof val === 'object' ? JSON.stringify(val) : String(val);
          // Defang CSV formula injection: a cell starting with = + - @ (or a
          // leading tab/CR) is run as a formula by Excel/Sheets. Log/alert
          // fields are attacker-controlled, so prefix a tab before quoting.
          const safe = /^[=+\-@\t\r]/.test(str) ? `\t${str}` : str;
          return safe.includes(',') || safe.includes('"') || safe.includes('\n')
            ? `"${safe.replace(/"/g, '""')}"` : safe;
        });
        csvRows.push(values.join(','));
      }
      return { data: csvRows.join('\n'), filename: `exsiem-${tableName}-${Date.now()}.csv` };
    }
    
    return { 
      data: JSON.stringify(records, null, 2), 
      filename: `exsiem-${tableName}-${Date.now()}.json` 
    };
  } catch (error) {
    backupLog.error(`Error exporting table ${tableName}: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    return null;
  }
}

export async function getStorageInfo(): Promise<{
  storageBackend: string;
  backupDir: string;
  backupCount: number;
  totalBackupSize: number;
  lastBackup?: BackupMetadata;
  publicDir: string;
  privateDir: string;
}> {
  const completedBackups = backupHistory.filter(b => b.status === 'completed');
  return {
    storageBackend: process.env.OBJECT_STORAGE_ENDPOINT ? 'cloud' : 'local',
    backupDir: process.env.BACKUP_DIR || '/opt/exsiem-backups',
    backupCount: completedBackups.length,
    totalBackupSize: completedBackups.reduce((sum, b) => sum + b.sizeBytes, 0),
    lastBackup: completedBackups[0],
    publicDir: process.env.PUBLIC_OBJECT_SEARCH_PATHS || '',
    privateDir: process.env.PRIVATE_OBJECT_DIR || '',
  };
}
