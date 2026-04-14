import { Router } from 'express';
import { 
  createDatabaseBackup, getBackupHistory, downloadBackup, 
  exportTableData, getStorageInfo 
} from './backupService';

export function registerBackupRoutes(app: any, isAuthenticated: any, enforceTenantIsolation: any, apiLimiter: any) {
  app.get('/api/backups', apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId = req.tenantId;
      const history = await getBackupHistory();
      const filtered = history.filter((b: any) => b.tenantId === tenantId);
      res.json(filtered);
    } catch (error: any) {
      res.status(500).json({ error: error.message });
    }
  });

  app.post('/api/backups', apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const userId = req.user?.claims?.sub;
      const tenantId = req.tenantId;
      const backup = await createDatabaseBackup(userId, tenantId);
      res.json(backup);
    } catch (error: any) {
      res.status(500).json({ error: error.message });
    }
  });

  app.get('/api/backups/:id/download', apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const result = await downloadBackup(req.params.id);
      if (!result) return res.status(404).json({ error: 'Backup not found' });
      
      res.setHeader('Content-Type', 'application/json');
      res.setHeader('Content-Disposition', `attachment; filename="${result.filename}"`);
      res.send(result.data);
    } catch (error: any) {
      res.status(500).json({ error: error.message });
    }
  });

  app.get('/api/exports/:tableName', apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const format = (req.query.format || 'json') as 'json' | 'csv';
      const result = await exportTableData(req.params.tableName, format);
      if (!result) return res.status(404).json({ error: 'Table not found' });
      
      const contentType = format === 'csv' ? 'text/csv' : 'application/json';
      res.setHeader('Content-Type', contentType);
      res.setHeader('Content-Disposition', `attachment; filename="${result.filename}"`);
      res.send(result.data);
    } catch (error: any) {
      res.status(500).json({ error: error.message });
    }
  });

  app.get('/api/storage-info', apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const info = await getStorageInfo();
      res.json(info);
    } catch (error: any) {
      res.status(500).json({ error: error.message });
    }
  });
}
