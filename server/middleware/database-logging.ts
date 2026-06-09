import { dbLog, errorLog, performanceLog, auditLog } from '../logger';

export interface DatabaseOperationContext {
  userId?: string;
  tenantId?: string;
  operation: string;
  table: string;
  recordId?: string | string[];
  data?: any;
  conditions?: any;
}

/**
 * Database operation logging wrapper
 * Wraps database operations to provide comprehensive logging
 */
export class DatabaseLogger {
  /**
   * Log a database operation with performance metrics
   */
  static async logOperation<T>(
    context: DatabaseOperationContext,
    operation: () => Promise<T>,
    user?: any
  ): Promise<T> {
    const startTime = process.hrtime();
    const { userId, tenantId, operation: op, table, recordId, data, conditions } = context;

    try {
      const result = await operation();
      
      // Calculate operation duration
      const [seconds, nanoseconds] = process.hrtime(startTime);
      const duration = seconds * 1000 + nanoseconds / 1000000;

      // Log the database operation
      dbLog(op, table, {
        recordId,
        conditions,
        dataChanged: this.sanitizeData(data),
        resultCount: Array.isArray(result) ? result.length : (result ? 1 : 0),
        tenantId
      }, user, duration);

      // Log performance metrics for slow operations
      if (duration > 500) { // Log operations taking more than 500ms
        performanceLog(`db_slow_${op}_${table}`, duration, {
          recordId,
          tenantId,
          userId: userId || user?.id
        }, user);
      }

      // Log audit trail for data-changing operations
      if (['create', 'update', 'delete', 'upsert'].includes(op.toLowerCase())) {
        auditLog(
          `database_${op.toLowerCase()}`,
          {
            table,
            recordId,
            operation: op,
            dataChanged: this.sanitizeData(data),
            conditions: this.sanitizeData(conditions),
            tenantId,
            timestamp: new Date().toISOString()
          },
          user
        );
      }

      return result;
    } catch (error) {
      // Calculate operation duration for failed operations
      const [seconds, nanoseconds] = process.hrtime(startTime);
      const duration = seconds * 1000 + nanoseconds / 1000000;

      // Log the error
      errorLog(error as Error, {
        operation: op,
        table,
        recordId,
        conditions: this.sanitizeData(conditions),
        data: this.sanitizeData(data),
        tenantId,
        duration
      }, user);

      // Log failed database operation
      dbLog(`${op}_failed`, table, {
        recordId,
        conditions,
        error: error instanceof Error ? error.message : String(error),
        tenantId
      }, user, duration);

      throw error;
    }
  }

  /**
   * Sanitize data for logging (remove sensitive fields)
   */
  private static sanitizeData(data: any): any {
    if (!data) return data;
    
    const sanitized = Array.isArray(data) ? [...data] : { ...data };
    
    // Lowercased once at scope entry — the previous implementation
    // re-lowercased each sensitive-field constant on every key check inside
    // the recursive sanitiseObject (N keys × M fields per object).
    const sensitiveFieldsLc = [
      'password', 'currentpassword', 'newpassword',
      'apikey', 'accesstoken', 'refreshtoken', 'secret',
      'mfasecret', 'backupcodes', 'emergencyunlockcode'
    ];

    const sanitizeObject = (obj: any): any => {
      if (!obj || typeof obj !== 'object') return obj;

      const result = Array.isArray(obj) ? [...obj] : { ...obj };

      Object.keys(result).forEach(key => {
        const keyLc = key.toLowerCase();
        if (sensitiveFieldsLc.some(field => keyLc.includes(field))) {
          result[key] = '[REDACTED]';
        } else if (typeof result[key] === 'object') {
          result[key] = sanitizeObject(result[key]);
        }
      });

      return result;
    };

    return sanitizeObject(sanitized);
  }

  /**
   * Create a database operation wrapper for a specific table
   */
  static createTableLogger(tableName: string) {
    return {
      logCreate: async <T>(operation: () => Promise<T>, data: any, user?: any, tenantId?: string): Promise<T> => {
        return DatabaseLogger.logOperation({
          operation: 'CREATE',
          table: tableName,
          data,
          userId: user?.id,
          tenantId
        }, operation, user);
      },

      logRead: async <T>(operation: () => Promise<T>, conditions?: any, user?: any, tenantId?: string): Promise<T> => {
        return DatabaseLogger.logOperation({
          operation: 'READ',
          table: tableName,
          conditions,
          userId: user?.id,
          tenantId
        }, operation, user);
      },

      logUpdate: async <T>(operation: () => Promise<T>, recordId: string | string[], data: any, user?: any, tenantId?: string): Promise<T> => {
        return DatabaseLogger.logOperation({
          operation: 'UPDATE',
          table: tableName,
          recordId,
          data,
          userId: user?.id,
          tenantId
        }, operation, user);
      },

      logDelete: async <T>(operation: () => Promise<T>, recordId: string | string[], user?: any, tenantId?: string): Promise<T> => {
        return DatabaseLogger.logOperation({
          operation: 'DELETE',
          table: tableName,
          recordId,
          userId: user?.id,
          tenantId
        }, operation, user);
      },

      logUpsert: async <T>(operation: () => Promise<T>, data: any, user?: any, tenantId?: string): Promise<T> => {
        return DatabaseLogger.logOperation({
          operation: 'UPSERT',
          table: tableName,
          data,
          userId: user?.id,
          tenantId
        }, operation, user);
      }
    };
  }
}

// Pre-configured table loggers for common tables
export const UserLogger = DatabaseLogger.createTableLogger('users');
export const TenantLogger = DatabaseLogger.createTableLogger('tenants');
export const OffenseLogger = DatabaseLogger.createTableLogger('offenses');
export const AIModelLogger = DatabaseLogger.createTableLogger('ai_models');
export const SecurityLogLogger = DatabaseLogger.createTableLogger('security_logs');
export const NetworkAssetLogger = DatabaseLogger.createTableLogger('network_assets');
export const CustomDashboardLogger = DatabaseLogger.createTableLogger('custom_dashboards');
export const UploadedFileLogger = DatabaseLogger.createTableLogger('uploaded_files');
export const AIInsightLogger = DatabaseLogger.createTableLogger('ai_insights');

export default DatabaseLogger;