import fs from 'fs/promises';
import { constants as fsConstants } from 'fs';
import path from 'path';
import { promisify } from 'util';
import { execFile } from 'child_process';
import { logger, performanceLogger } from '../logger';

const execFileAsync = promisify(execFile);

interface LogConfig {
  application: string;
  error: string;
  audit: string;
  security: string;
  performance: string;
}

interface LogStatistics {
  totalSize: number;
  fileCount: number;
  oldestFile: Date;
  newestFile: Date;
  avgFileSize: number;
}

interface DiskUsage {
  total: number | null;
  used: number | null;
  available: number | null;
  percentage: number | null;
  measured: boolean;
}

// Environment-specific retention policies
const retentionPolicies = {
  development: {
    application: '7d',
    error: '14d',
    audit: '30d',
    security: '30d',
    performance: '7d'
  } as LogConfig,
  production: {
    application: process.env.LOG_RETENTION_APPLICATION || '30d',
    error: process.env.LOG_RETENTION_ERROR || '60d',
    audit: process.env.LOG_RETENTION_AUDIT || '365d',
    security: process.env.LOG_RETENTION_SECURITY || '365d',
    performance: process.env.LOG_RETENTION_PERFORMANCE || '90d'
  } as LogConfig,
  enterprise: {
    application: '90d',
    error: '180d',
    audit: '2190d', // 6 years
    security: '2190d', // 6 years
    performance: '365d'
  } as LogConfig
};

/** The log types this manager knows; a request may name only these. */
export const LOG_TYPES = ['application', 'error', 'audit', 'security', 'performance'] as const;
function assertKnownLogType(logType: unknown): void {
  if (typeof logType !== 'string' || !(LOG_TYPES as readonly string[]).includes(logType)) {
    throw new Error(`Unknown log type: ${String(logType).slice(0, 40)} (expected one of ${LOG_TYPES.join(', ')})`);
  }
}

export class LogManager {
  private logsDir: string;
  private config: LogConfig;
  private environment: string;

  constructor() {
    // Match the directory chosen by server/logger.ts: /var/log/exsiem when writable, else ./logs
    const VAR_LOG = '/var/log/exsiem';
    const LOCAL_LOG = path.join(process.cwd(), 'logs');
    try {
      const testFile = path.join(VAR_LOG, '.lm-write-test');
      require('fs').writeFileSync(testFile, '');
      require('fs').unlinkSync(testFile);
      this.logsDir = VAR_LOG;
    } catch {
      this.logsDir = LOCAL_LOG;
    }
    this.environment = process.env.NODE_ENV || 'development';
    this.config = this.getRetentionConfig();
  }

  private getRetentionConfig(): LogConfig {
    const profile = process.env.LOG_RETENTION_PROFILE || this.environment;
    return retentionPolicies[profile as keyof typeof retentionPolicies] || retentionPolicies.development;
  }

  // Get comprehensive log statistics
  async getLogStatistics(): Promise<Record<string, LogStatistics>> {
    const stats: Record<string, LogStatistics> = {};
    const logTypes = ['application', 'error', 'audit', 'security', 'performance'];

    for (const logType of logTypes) {
      try {
        const pattern = `${this.logTypeToPrefix(logType)}*.log*`;
        const files = await this.getLogFiles(pattern);
        
        if (files.length === 0) {
          stats[logType] = {
            totalSize: 0,
            fileCount: 0,
            oldestFile: new Date(),
            newestFile: new Date(),
            avgFileSize: 0
          };
          continue;
        }

        const fileSizes = await Promise.all(
          files.map(async (file) => {
            const fileStat = await fs.stat(path.join(this.logsDir, file));
            return { name: file, size: fileStat.size, mtime: fileStat.mtime };
          })
        );

        const totalSize = fileSizes.reduce((sum, file) => sum + file.size, 0);
        const dates = fileSizes.map(f => f.mtime);
        const oldestFile = new Date(Math.min(...dates.map(d => d.getTime())));
        const newestFile = new Date(Math.max(...dates.map(d => d.getTime())));

        stats[logType] = {
          totalSize,
          fileCount: files.length,
          oldestFile,
          newestFile,
          avgFileSize: Math.round(totalSize / files.length)
        };
      } catch (error) {
        logger.warn(`Failed to get statistics for ${logType} logs: ${error instanceof Error ? error.message : String(error)}`);
        stats[logType] = {
          totalSize: 0,
          fileCount: 0,
          oldestFile: new Date(),
          newestFile: new Date(),
          avgFileSize: 0
        };
      }
    }

    return stats;
  }

  // Get disk usage for logs directory
  async getDiskUsage(): Promise<DiskUsage> {
    try {
      // execFile with an argument VECTOR, not a shell string: logsDir defaults
      // to /var/log/exsiem but can fall back to process.cwd()/logs, and a
      // working directory containing spaces or shell metacharacters would be
      // word-split / interpreted by the shell under exec() (independent build
      // audit F-03). No shell means the path is a single argv entry, verbatim.
      const { stdout } = await execFileAsync("du", ["-sb", this.logsDir]);
      const usedBytes = parseInt(stdout.split('\t')[0]);

      const { stdout: dfOutput } = await execFileAsync("df", ["-B1", this.logsDir]);
      const lines = dfOutput.trim().split('\n');
      // df -B1 columns: Filesystem, 1B-blocks, Used, Available, Use%, Mounted
      const [, totalStr, , availableStr] = lines[1].split(/\s+/);

      const total = parseInt(totalStr);
      const available = parseInt(availableStr);
      // Non-GNU df / wrapped output can defeat the positional parse above —
      // treat non-numeric fields as a failed measurement, not as zeros.
      if (!Number.isFinite(usedBytes) || !Number.isFinite(total) || total <= 0) {
        throw new Error(`unparseable du/df output (used=${usedBytes}, total=${total})`);
      }
      const percentage = Math.round((usedBytes / total) * 100);

      return {
        total,
        used: usedBytes,
        available: Number.isFinite(available) ? available : null,
        percentage,
        measured: true,
      };
    } catch (error) {
      logger.warn(`Failed to get disk usage: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
      // Nulls, not zeros: "0% used of 0 bytes" reads as a confident (and wrong)
      // measurement. Null + measured:false says the probe failed — the same
      // convention the sibling stats endpoints use (/api/storage/stats,
      // /api/siem/system-health).
      return { total: null, used: null, available: null, percentage: null, measured: false };
    }
  }

  // Manual cleanup of old logs
  async cleanupOldLogs(logType?: string): Promise<{ deletedFiles: string[], freedSpace: number }> {
    const deletedFiles: string[] = [];
    let freedSpace = 0;

    if (logType) assertKnownLogType(logType);
    const logTypes = logType ? [logType] : ['application', 'error', 'audit', 'security', 'performance'];

    for (const type of logTypes) {
      const retention = this.config[type as keyof LogConfig];
      const retentionDays = this.parseRetentionToMs(retention);
      const cutoffDate = new Date(Date.now() - retentionDays);

      try {
        const pattern = `${this.logTypeToPrefix(type)}*.log*`;
        const files = await this.getLogFiles(pattern);

        for (const file of files) {
          const filePath = path.join(this.logsDir, file);
          const stat = await fs.stat(filePath);

          if (stat.mtime < cutoffDate) {
            freedSpace += stat.size;
            await fs.unlink(filePath);
            deletedFiles.push(file);
            
            logger.info('Deleted old log file', {
              file,
              size: stat.size,
              age: Math.round((Date.now() - stat.mtime.getTime()) / (1000 * 60 * 60 * 24))
            });
          }
        }
      } catch (error) {
        logger.error(`Failed to cleanup ${type} logs: ${error instanceof Error ? error.message : String(error)}`, { stack: error instanceof Error ? error.stack : undefined });
      }
    }

    performanceLogger.info('Log cleanup completed', {
      deletedFiles: deletedFiles.length,
      freedSpace: freedSpace,
      logTypes
    });

    return { deletedFiles, freedSpace };
  }

  // Archive old logs to backup location
  async archiveLogs(archivePath: string, olderThanDays: number): Promise<string[]> {
    const archivedFiles: string[] = [];
    const cutoffDate = new Date(Date.now() - (olderThanDays * 24 * 60 * 60 * 1000));

    try {
      // Ensure archive directory exists — owner-only. These are the process-wide
      // audit/security logs; a default-mode directory made every tenant's audit
      // history readable by every local account.
      await fs.mkdir(archivePath, { recursive: true, mode: 0o700 });
      const real = await fs.realpath(archivePath);
      const lst = await fs.lstat(archivePath);
      if (lst.isSymbolicLink() || path.resolve(archivePath) !== real) {
        throw new Error(`archive path ${archivePath} resolves elsewhere (${real}); refusing to follow a symlink`);
      }
      await fs.chmod(archivePath, 0o700).catch(() => {});

      // Archive audit and security logs (compliance requirement)
      const criticalLogTypes = ['audit', 'security'];
      
      for (const logType of criticalLogTypes) {
        const pattern = `${this.logTypeToPrefix(logType)}*.log.gz`;
        const files = await this.getLogFiles(pattern);

        for (const file of files) {
          const filePath = path.join(this.logsDir, file);
          const stat = await fs.stat(filePath);

          if (stat.mtime < cutoffDate) {
            const archiveFilePath = path.join(archivePath, file);
            // COPYFILE_EXCL: never write through a pre-planted file or symlink.
            await fs.copyFile(filePath, archiveFilePath, fsConstants.COPYFILE_EXCL);
            await fs.chmod(archiveFilePath, 0o600);
            archivedFiles.push(file);
            
            logger.info('Archived log file', {
              file,
              archivePath: archiveFilePath,
              originalSize: stat.size
            });
          }
        }
      }

      // Create archive manifest
      const manifest = {
        timestamp: new Date().toISOString(),
        archivedFiles,
        totalFiles: archivedFiles.length,
        cutoffDate: cutoffDate.toISOString(),
        environment: this.environment
      };

      await fs.writeFile(
        path.join(archivePath, `archive-manifest-${new Date().toISOString().split('T')[0]}.json`),
        JSON.stringify(manifest, null, 2),
        { mode: 0o600 }
      );

    } catch (error) {
      logger.error(`Failed to archive logs: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
      throw error;
    }

    return archivedFiles;
  }

  // Verify log integrity (for compliance)
  async verifyLogIntegrity(logType?: string): Promise<{ valid: number, corrupted: string[] }> {
    const corrupted: string[] = [];
    let valid = 0;

    if (logType) assertKnownLogType(logType);
    const logTypes = logType ? [logType] : ['audit', 'security']; // Focus on critical logs

    for (const type of logTypes) {
      try {
        const pattern = `${this.logTypeToPrefix(type)}*.log*`;
        const files = await this.getLogFiles(pattern);

        for (const file of files) {
          const filePath = path.join(this.logsDir, file);
          
          // Basic integrity checks
          try {
            const content = await fs.readFile(filePath, 'utf8');
            
            // Check if file contains valid JSON logs
            const lines = content.trim().split('\n');
            for (const line of lines) {
              if (line.trim() && !line.startsWith('{')) {
                throw new Error('Invalid JSON format');
              }
            }
            
            valid++;
          } catch (error) {
            corrupted.push(file);
            logger.error('Log integrity check failed', {
              file,
              error: error instanceof Error ? error.message : String(error)
            });
          }
        }
      } catch (error) {
        logger.error(`Failed to verify ${type} log integrity: ${error instanceof Error ? error.message : String(error)}`, { stack: error instanceof Error ? error.stack : undefined });
      }
    }

    return { valid, corrupted };
  }

  // Health check for logging system
  async healthCheck(): Promise<{
    healthy: boolean;
    issues: string[];
    stats: Record<string, LogStatistics>;
    diskUsage: DiskUsage;
  }> {
    const issues: string[] = [];
    
    try {
      // Check if logs directory exists and is writable
      await fs.access(this.logsDir, fs.constants.W_OK);
    } catch {
      issues.push('Logs directory is not writable');
    }

    // Get statistics
    const stats = await this.getLogStatistics();
    const diskUsage = await this.getDiskUsage();

    // Check disk usage (skip thresholds when the probe failed — null, not 0)
    if (diskUsage.percentage != null) {
      if (diskUsage.percentage > 90) {
        issues.push(`Critical disk usage: ${diskUsage.percentage}%`);
      } else if (diskUsage.percentage > 80) {
        issues.push(`High disk usage: ${diskUsage.percentage}%`);
      }
    } else {
      issues.push('Disk usage could not be measured');
    }

    // Check for very old unrotated logs
    const now = Date.now();
    Object.entries(stats).forEach(([logType, stat]) => {
      if (stat.fileCount > 0) {
        const daysSinceNewest = (now - stat.newestFile.getTime()) / (1000 * 60 * 60 * 24);
        if (daysSinceNewest > 2) {
          issues.push(`${logType} logs haven't been updated in ${Math.round(daysSinceNewest)} days`);
        }
      }
    });

    // Verify log integrity for critical logs
    const integrity = await this.verifyLogIntegrity();
    if (integrity.corrupted.length > 0) {
      issues.push(`${integrity.corrupted.length} corrupted log files detected`);
    }

    return {
      healthy: issues.length === 0,
      issues,
      stats,
      diskUsage
    };
  }

  // Get list of log files matching pattern
  // Map logical log-type names to the actual filename prefix used by winston
  private logTypeToPrefix(logType: string): string {
    const map: Record<string, string> = {
      application: 'ExSIEM-',
      error:       'ExSIEM-error-',
      audit:       'ExSIEM-audit-',
      security:    'ExSIEM-security-',
      performance: 'ExSIEM-performance-',
    };
    return map[logType] ?? `${logType}-`;
  }

  private async getLogFiles(pattern: string): Promise<string[]> {
    try {
      const files = await fs.readdir(this.logsDir);
      // pattern is e.g. "ExSIEM-*.log*" — convert glob wildcards to regex.
      // Every other regex metacharacter is escaped: the prefix can carry a
      // caller-supplied log type, and it used to reach new RegExp() with only
      // `.` escaped — so `(.*)*(.*)*…` from a request body was compiled and run
      // against every file name in the log directory (Semgrep
      // detect-non-literal-regexp; docs/SEMGREP_TRIAGE.md).
      const regexStr = pattern.split('*').map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('.*');
      const regex = new RegExp(`^${regexStr}$`);
      return files.filter(file => regex.test(file)).sort();
    } catch (error) {
      logger.warn(`Failed to read log directory for pattern ${pattern}: ${error instanceof Error ? error.message : String(error)}`);
      return [];
    }
  }

  // Parse retention string (e.g., "30d", "1y") to milliseconds
  private parseRetentionToMs(retention: string): number {
    const unit = retention.slice(-1);
    const value = parseInt(retention.slice(0, -1));

    switch (unit) {
      case 'd': return value * 24 * 60 * 60 * 1000;
      case 'w': return value * 7 * 24 * 60 * 60 * 1000;
      case 'm': return value * 30 * 24 * 60 * 60 * 1000;
      case 'y': return value * 365 * 24 * 60 * 60 * 1000;
      default: return 30 * 24 * 60 * 60 * 1000; // Default to 30 days
    }
  }
}

// Global log manager instance
export const logManager = new LogManager();

// Scheduled cleanup function (can be called by cron job)
export async function scheduledLogMaintenance(): Promise<void> {
  try {
    logger.info('Starting scheduled log maintenance');

    // Run health check
    const health = await logManager.healthCheck();
    if (!health.healthy) {
      logger.warn('Log system health check failed', { issues: health.issues });
    }

    // Clean up old logs
    const cleanup = await logManager.cleanupOldLogs();
    logger.info('Scheduled log cleanup completed', {
      deletedFiles: cleanup.deletedFiles.length,
      freedSpace: Math.round(cleanup.freedSpace / (1024 * 1024)) // MB
    });

    // Archive critical logs if needed (for compliance)
    if (process.env.LOG_ARCHIVE_PATH && (health.diskUsage.percentage ?? 0) > 70) {
      const archived = await logManager.archiveLogs(
        process.env.LOG_ARCHIVE_PATH,
        180 // Archive logs older than 6 months
      );
      logger.info('Log archival completed', { archivedFiles: archived.length });
    }

  } catch (error) {
    logger.error(`Scheduled log maintenance failed: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
  }
}

// Emergency cleanup function (for disk space emergencies)
export async function emergencyLogCleanup(): Promise<void> {
  try {
    logger.warn('Starting emergency log cleanup');

    // More aggressive cleanup - reduce retention by 50%
    const aggressiveConfig = {
      application: '15d',
      error: '15d',
      audit: '180d', // Keep audit logs longer for compliance
      security: '180d', // Keep security logs longer
      performance: '15d'
    } as LogConfig;

    const originalConfig = logManager['config'];
    logManager['config'] = aggressiveConfig;

    const cleanup = await logManager.cleanupOldLogs();
    
    // Restore original config
    logManager['config'] = originalConfig;

    logger.warn('Emergency log cleanup completed', {
      deletedFiles: cleanup.deletedFiles.length,
      freedSpace: Math.round(cleanup.freedSpace / (1024 * 1024)) // MB
    });

  } catch (error) {
    logger.error(`Emergency log cleanup failed: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    throw error;
  }
}