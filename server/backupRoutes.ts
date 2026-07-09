import { Router } from 'express';
import { createChildLogger } from "./logger";
const backupLog = createChildLogger("backup");
import {
  createDatabaseBackup, getBackupHistory, downloadBackup,
  exportTableData, getStorageInfo
} from './backupService';
import { storage } from './storage';
import { requireAdmin } from './rbac';

export function registerBackupRoutes(app: any, isAuthenticated: any, enforceTenantIsolation: any, apiLimiter: any) {
  // All backup endpoints are admin-only. Backups contain a tenant's entire
  // dataset (security logs, alerts, IOCs, user records) and the export
  // endpoint can dump arbitrary tables as CSV. Before this guard, a viewer
  // could exfiltrate ~100KB of alerts/offenses/IOCs in three curl calls.
  app.get('/api/backups', apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId = req.tenantId;
      const history = await getBackupHistory();
      const filtered = history.filter((b: any) => b.tenantId === tenantId);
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
      res.json(backup);
    } catch (error: any) {
      backupLog.error(`Error creating backup: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: 'Failed to create backup' });
    }
  });

  app.get('/api/backups/:id/download', apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId = req.tenantId;
      // Verify backup belongs to this tenant before serving the file
      const history = await getBackupHistory();
      const backup = history.find((b: any) => b.id === req.params.id);
      if (!backup || backup.tenantId !== tenantId) {
        return res.status(404).json({ error: 'Backup not found' });
      }
      const result = await downloadBackup(req.params.id);
      if (!result) return res.status(404).json({ error: 'Backup not found' });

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

      const safeFilename = (result.filename || 'export').replace(/[\r\n"\\]/g, '_');
      const contentType = format === 'csv' ? 'text/csv' : 'application/json';
      res.setHeader('Content-Type', contentType);
      res.setHeader('Content-Disposition', `attachment; filename="${safeFilename}"`);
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
      const history = await getBackupHistory(); // newest-first
      const mine = history.filter((b: any) => b.tenantId === tenantId && b.status === 'completed');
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
        } : null,
      };
      res.json(safeInfo);
    } catch (error: any) {
      backupLog.error(`Error fetching storage info: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: 'Failed to fetch storage info' });
    }
  });
}
