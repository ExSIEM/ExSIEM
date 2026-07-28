import { Router } from 'express';
import { createChildLogger } from "./logger";
const backupLog = createChildLogger("backup");
import {
  createDatabaseBackup, getBackupHistory, downloadBackup,
  exportTableData, getStorageInfo
} from './backupService';
import { storage } from './storage';
import { requireAdmin } from './rbac';
import { auditLog, SecurityEvents } from './security';

export function registerBackupRoutes(app: any, isAuthenticated: any, enforceTenantIsolation: any, apiLimiter: any) {
  // All backup endpoints are admin-only. Backups contain a tenant's entire
  // dataset (security logs, alerts, IOCs, user records) and the export
  // endpoint can dump arbitrary tables as CSV. Before this guard, a viewer
  // could exfiltrate ~100KB of alerts/offenses/IOCs in three curl calls.
  app.get('/api/backups', apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId = req.tenantId;
      const filtered = await getBackupHistory(tenantId);
      res.json(filtered);
    } catch (error: any) {
      backupLog.error(`Error fetching backup history: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: 'Failed to fetch backup history' });
    }
  });

  app.post('/api/backups', apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const userId = req.user?.claims?.sub;
      const tenantId = req.tenantId;
      const backup = await createDatabaseBackup(userId, tenantId);
      // Audit: a backup snapshots the tenant's entire dataset (incl. the audit
      // trail itself). Bulk export/snapshot must leave a record — these routes
      // were previously the one privileged data-egress path with no audit event.
      auditLog(SecurityEvents.DATA_EXPORT, { action: "backup_created", backupId: (backup as any)?.id, truncated: (backup as any)?.truncated === true, tenantId }, req);
      // `backup` carries `truncated` + `truncatedTables` (additive, item #235)
      // so the response distinguishes a partial (row-capped) backup from a
      // complete one instead of reporting a clean "completed" either way.
      res.json(backup);
    } catch (error: any) {
      backupLog.error(`Error creating backup: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: 'Failed to create backup' });
    }
  });

  app.get('/api/backups/:id/download', apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId = req.tenantId;
      // Ownership is enforced in SQL: downloadBackup only resolves a row whose
      // tenant_id matches, so a foreign or unknown id returns null → 404.
      const result = await downloadBackup(req.params.id, tenantId);
      if (!result) return res.status(404).json({ error: 'Backup not found' });
      // Audit: full-dataset download is a bulk exfiltration point — record it.
      auditLog(SecurityEvents.DATA_EXPORT, { action: "backup_downloaded", backupId: req.params.id, filename: result.filename, tenantId }, req);

      // Sanitize filename to prevent header injection via Content-Disposition
      const safeFilename = (result.filename || 'backup.json').replace(/[\r\n"\\]/g, '_');
      res.setHeader('Content-Type', 'application/json');
      res.setHeader('Content-Disposition', `attachment; filename="${safeFilename}"`);
      res.send(result.data);
    } catch (error: any) {
      backupLog.error(`Error downloading backup: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: 'Failed to download backup' });
    }
  });

  app.get('/api/exports/:tableName', apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId = req.tenantId;
      const userId = req.user?.claims?.sub;
      // Global tables (users, tenants) require superadmin specifically —
      // tenant admins shouldn't see other tenants' users/tenant rows.
      const globalTables = ['users', 'tenants'];
      if (globalTables.includes(req.params.tableName)) {
        const currentUser = await storage.getUser(userId);
        if (currentUser?.role !== 'superadmin') {
          return res.status(403).json({ error: 'Superadmin access required for global tables' });
        }
      }
      const format = (req.query.format || 'json') as 'json' | 'csv';
      const result = await exportTableData(req.params.tableName, format, tenantId);
      if (!result) return res.status(404).json({ error: 'Table not found' });
      // Audit: a per-table dump (which can include the security_audit_events
      // table itself) is a bulk exfiltration point — record what/how-much left.
      auditLog(SecurityEvents.DATA_EXPORT, { action: "table_exported", table: req.params.tableName, format, rowCount: result.rowCount, truncated: result.truncated, tenantId }, req);

      const safeFilename = (result.filename || 'export').replace(/[\r\n"\\]/g, '_');
      const contentType = format === 'csv' ? 'text/csv' : 'application/json';
      res.setHeader('Content-Type', contentType);
      res.setHeader('Content-Disposition', `attachment; filename="${safeFilename}"`);
      // Surface truncation so a caller can't mistake a capped export for a
      // complete table. truncated=true means rows were withheld at the row cap.
      res.setHeader('X-Export-Truncated', String(result.truncated));
      res.setHeader('X-Export-Row-Count', String(result.rowCount));
      res.send(result.data);
    } catch (error: any) {
      backupLog.error(`Error exporting table: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: 'Failed to export data' });
    }
  });

  app.get('/api/storage-info', apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId = req.tenantId;
      // storageBackend is env-derived (tenant-independent). backupCount /
      // totalBackupSize / lastBackup must be scoped to THIS tenant: the previous
      // getStorageInfo() aggregate spanned the global backupHistory, leaking
      // another tenant's backup count, sizes, and last-backup metadata (id,
      // timestamp, record count, byte size). Scope like the sibling routes.
      const info = await getStorageInfo();
      const history = await getBackupHistory(tenantId); // newest-first, tenant-scoped
      const mine = history.filter((b: any) => b.status === 'completed');
      const last = mine[0];
      const safeInfo = {
        storageBackend: info.storageBackend,
        backupDir: (info as any).backupDir, // the dashboard's "Backup Storage" card reads this
        backupCount: mine.length,
        totalBackupSize: mine.reduce((s: number, b: any) => s + (b.sizeBytes || 0), 0),
        lastBackup: last ? {
          id: last.id,
          timestamp: last.timestamp,
          status: last.status,
          totalRecords: last.totalRecords,
          sizeBytes: last.sizeBytes,
          truncated: (last as any).truncated === true, // additive (item #235)
        } : null,
      };
      res.json(safeInfo);
    } catch (error: any) {
      backupLog.error(`Error fetching storage info: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: 'Failed to fetch storage info' });
    }
  });
}
