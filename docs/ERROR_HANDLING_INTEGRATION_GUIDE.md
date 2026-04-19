# Error Handling and Exception Logging Integration Guide

This guide demonstrates how to integrate the enhanced error handling and exception logging system throughout the ExSIEM application for comprehensive error tracking, categorization, and recovery.

## Overview

The enhanced error handling system provides:

- **Error Categorization** - Automatic classification of errors by type and severity
- **Correlation Tracking** - Unique correlation IDs for error tracking across systems
- **Recovery Mechanisms** - Configurable retry strategies and fallback actions
- **Context Enhancement** - Rich error context with user, tenant, and request information
- **Analytics Support** - Error metrics and trending for system health monitoring
- **Security Integration** - Specialized logging for security-related errors

## Core Components

### 1. Enhanced Global Error Middleware

**Replace existing error handler in server/index.ts:**

```typescript
// BEFORE (existing basic error handler)
app.use((err: any, req: Request, res: Response, _next: NextFunction) => {
  const status = err.status || err.statusCode || 500;
  const message = err.message || "Internal Server Error";
  errorLog(err, { path: req.path, method: req.method, statusCode: status }, req.user, req);
  res.status(status).json({ message });
});

// AFTER (enhanced error handling with correlation tracking)
import { ErrorHandler } from './middleware/error-logging';

app.use(ErrorHandler.globalErrorHandler());
```

### 2. Route-Level Error Handling Integration

**Enhanced API Routes with Error Recovery:**

```typescript
// BEFORE (basic try-catch)
app.get("/api/offenses", isAuthenticated, async (req: any, res) => {
  try {
    const offenses = await storage.getOffenses(req.tenantId);
    res.json(offenses);
  } catch (error) {
    console.error("Error fetching offenses:", error);
    res.status(500).json({ message: "Failed to fetch offenses" });
  }
});

// AFTER (enhanced error handling with recovery)
import { ErrorHandler, ErrorCategory, RecoveryStrategies } from './middleware/error-logging';

app.get("/api/offenses", isAuthenticated, ErrorHandler.asyncHandler(async (req: any, res) => {
  const offenses = await ErrorHandler.attemptRecovery(
    () => storage.getOffenses(req.tenantId),
    RecoveryStrategies.database,
    {
      category: ErrorCategory.DATABASE_ERROR,
      operation: 'fetch_offenses',
      component: 'offense_api',
      tenantId: req.tenantId,
      userId: req.user?.id
    }
  );
  
  res.json(offenses);
}));
```

**AI Service Integration with Error Recovery:**

```typescript
// BEFORE (basic AI service call)
app.post("/api/logs/ai-search", isAuthenticated, async (req: any, res) => {
  try {
    const result = await openai.chat.completions.create({
      model: "gpt-3.5-turbo",
      messages: [{ role: "user", content: req.body.query }]
    });
    res.json(result);
  } catch (error) {
    res.status(500).json({ message: "AI analysis failed" });
  }
});

// AFTER (enhanced with recovery and fallback)
import { AIServiceError, ErrorHandler, RecoveryStrategies } from './middleware/error-logging';

app.post("/api/logs/ai-search", isAuthenticated, ErrorHandler.asyncHandler(async (req: any, res) => {
  const aiStrategy = {
    ...RecoveryStrategies.ai_service,
    fallbackAction: async () => {
      // Try cached response as fallback
      const cached = await aiCacheService.getCachedResponse(
        req.body.query, 
        'log_analysis', 
        req.tenantId
      );
      if (cached) return cached.response;
      throw new Error('No fallback available');
    }
  };

  const result = await ErrorHandler.attemptRecovery(
    async () => {
      try {
        return await openai.chat.completions.create({
          model: "gpt-3.5-turbo", 
          messages: [{ role: "user", content: req.body.query }]
        });
      } catch (error: any) {
        throw new AIServiceError(
          `OpenAI API error: ${error.message}`,
          'gpt-3.5-turbo',
          error.code
        );
      }
    },
    aiStrategy,
    {
      category: ErrorCategory.AI_SERVICE_ERROR,
      operation: 'ai_log_search',
      component: 'ai_search_api',
      tenantId: req.tenantId,
      userId: req.user?.id,
      metadata: {
        query: req.body.query.substring(0, 100), // Truncate for logging
        model: 'gpt-3.5-turbo'
      }
    }
  );

  res.json(result);
}));
```

### 3. Database Operation Error Handling

**Enhanced Storage Layer with Error Recovery:**

```typescript
// BEFORE (basic database operations)
export class DatabaseStorage implements IStorage {
  async createOffense(offense: InsertOffense): Promise<Offense> {
    try {
      const [result] = await db.insert(offenses).values(offense).returning();
      return result;
    } catch (error) {
      console.error("Database error:", error);
      throw error;
    }
  }
}

// AFTER (enhanced with error handling and recovery)
import { 
  ErrorHandler, 
  ErrorCategory, 
  RecoveryStrategies, 
  ValidationError 
} from './middleware/error-logging';

export class DatabaseStorage implements IStorage {
  async createOffense(offense: InsertOffense): Promise<Offense> {
    return ErrorHandler.attemptRecovery(
      async () => {
        try {
          const [result] = await db.insert(offenses).values(offense).returning();
          return result;
        } catch (error: any) {
          // Enhance error with additional context
          if (error.code === '23505') { // Unique constraint violation
            throw new ValidationError(
              `Offense with this identifier already exists`,
              'title',
              offense.title
            );
          }
          throw error;
        }
      },
      RecoveryStrategies.database,
      {
        category: ErrorCategory.DATABASE_ERROR,
        operation: 'create_offense',
        component: 'database_storage',
        tenantId: offense.tenantId,
        metadata: {
          table: 'offenses',
          operation_type: 'INSERT',
          conflict_field: offense.title
        }
      }
    );
  }

  async getOffenses(tenantId: string): Promise<Offense[]> {
    return ErrorHandler.attemptRecovery(
      () => db.select().from(offenses).where(eq(offenses.tenantId, tenantId)),
      RecoveryStrategies.database,
      {
        category: ErrorCategory.DATABASE_ERROR,
        operation: 'fetch_offenses',
        component: 'database_storage',
        tenantId,
        metadata: {
          table: 'offenses',
          operation_type: 'SELECT'
        }
      }
    );
  }
}
```

### 4. File Processing Error Handling

**Enhanced File Upload with Comprehensive Error Handling:**

```typescript
// BEFORE (basic file upload)
app.post("/api/files/upload", upload.single('file'), async (req: any, res) => {
  try {
    const file = req.file;
    if (!file) {
      return res.status(400).json({ message: "No file uploaded" });
    }
    
    const uploadedFile = await storage.createUploadedFile({
      filename: file.originalname,
      fileType: file.mimetype,
      fileSize: file.size,
      tenantId: req.tenantId,
      userId: req.user.id,
      status: "uploaded"
    });
    
    res.json(uploadedFile);
  } catch (error) {
    res.status(500).json({ message: "File upload failed" });
  }
});

// AFTER (enhanced with security and validation)
import { 
  ErrorHandler, 
  ErrorCategory, 
  ValidationError,
  SecurityEventLogger 
} from './middleware/error-logging';

app.post("/api/files/upload", upload.single('file'), ErrorHandler.asyncHandler(async (req: any, res) => {
  const file = req.file;
  
  // Input validation with enhanced error handling
  if (!file) {
    const correlationId = ErrorHandler.logError(
      new ValidationError('No file provided in upload request', 'file'),
      {
        category: ErrorCategory.VALIDATION_ERROR,
        operation: 'file_upload',
        component: 'upload_api',
        tenantId: req.tenantId,
        userId: req.user?.id
      },
      req.user,
      req
    );
    
    return res.status(400).json({ 
      message: "No file uploaded",
      correlationId
    });
  }

  // File security validation
  const allowedTypes = ['text/csv', 'application/json', 'text/plain'];
  if (!allowedTypes.includes(file.mimetype)) {
    SecurityEventLogger.logSecurityEvent({
      eventType: SecurityEventType.SUSPICIOUS_FILE_UPLOAD,
      severity: SecuritySeverity.MEDIUM,
      source: SecuritySource.FILE_SCANNER,
      tenantId: req.tenantId,
      userId: req.user?.id,
      metadata: {
        fileName: file.originalname,
        mimeType: file.mimetype,
        fileSize: file.size,
        rejectionReason: 'unsupported_file_type'
      }
    }, `Unsupported file type upload attempt: ${file.mimetype}`, req.user, req);
    
    throw new ValidationError(
      'File type not supported. Only CSV, JSON, and text files are allowed.',
      'fileType',
      file.mimetype
    );
  }

  // File size validation
  const maxSize = 10 * 1024 * 1024; // 10MB
  if (file.size > maxSize) {
    throw new ValidationError(
      `File size exceeds maximum limit of ${maxSize / 1024 / 1024}MB`,
      'fileSize',
      file.size
    );
  }

  // Process file with recovery strategy
  const uploadedFile = await ErrorHandler.attemptRecovery(
    () => storage.createUploadedFile({
      filename: file.originalname,
      fileType: file.mimetype,
      fileSize: file.size,
      tenantId: req.tenantId,
      userId: req.user.id,
      status: "uploaded"
    }),
    RecoveryStrategies.database,
    {
      category: ErrorCategory.FILE_SYSTEM_ERROR,
      operation: 'store_uploaded_file',
      component: 'file_upload_api',
      tenantId: req.tenantId,
      userId: req.user?.id,
      metadata: {
        filename: file.originalname,
        mimetype: file.mimetype,
        size: file.size
      }
    }
  );

  res.json(uploadedFile);
}));
```

### 5. Authentication Error Handling

**Enhanced Authentication with Detailed Error Logging:**

```typescript
// BEFORE (basic auth middleware)
export const isAuthenticated = (req: any, res: any, next: any) => {
  if (!req.isAuthenticated || !req.isAuthenticated()) {
    return res.status(401).json({ message: "Authentication required" });
  }
  next();
};

// AFTER (enhanced with error correlation and security logging)
import { 
  ErrorHandler, 
  AuthenticationError, 
  ErrorCategory,
  SecurityEventLogger 
} from './middleware/error-logging';

export const isAuthenticated = (req: any, res: any, next: any) => {
  try {
    if (!req.isAuthenticated || !req.isAuthenticated()) {
      const correlationId = ErrorHandler.logError(
        new AuthenticationError('Authentication required for protected resource'),
        {
          category: ErrorCategory.AUTHENTICATION_ERROR,
          operation: `${req.method} ${req.path}`,
          component: 'auth_middleware',
          metadata: {
            path: req.path,
            method: req.method,
            userAgent: req.get('User-Agent'),
            origin: req.get('Origin')
          }
        },
        null,
        req
      );
      
      // Log security event for unauthorized access attempt
      SecurityEventLogger.logSecurityEvent({
        eventType: SecurityEventType.UNAUTHORIZED_ACCESS_ATTEMPT,
        severity: SecuritySeverity.MEDIUM,
        source: SecuritySource.SYSTEM_MONITOR,
        sourceIp: req.ip,
        metadata: {
          path: req.path,
          method: req.method,
          correlationId
        }
      }, `Unauthorized access attempt to ${req.path}`, null, req);
      
      return res.status(401).json({ 
        message: "Authentication required",
        correlationId
      });
    }
    
    next();
  } catch (error) {
    const correlationId = ErrorHandler.logError(error, {
      category: ErrorCategory.SYSTEM_ERROR,
      operation: 'authentication_check',
      component: 'auth_middleware'
    }, req.user, req);
    
    res.status(500).json({ 
      message: "Authentication system error",
      correlationId
    });
  }
};
```

### 6. External Service Integration Error Handling

**MISP Integration with Enhanced Error Handling:**

```typescript
// BEFORE (basic MISP integration)
async function syncFromMisp(config: any, tenantId: string, userId: string) {
  try {
    const response = await fetch(`${config.url}/attributes/restSearch.json`, {
      method: 'POST',
      headers: { 'Authorization': config.apiKey },
      body: JSON.stringify({ limit: 100 })
    });
    
    const data = await response.json();
    return data;
  } catch (error) {
    console.error('MISP sync error:', error);
    throw error;
  }
}

// AFTER (enhanced with recovery and fallback)
import { 
  ErrorHandler, 
  ErrorCategory, 
  RecoveryStrategies 
} from './middleware/error-logging';

async function syncFromMisp(config: any, tenantId: string, userId: string) {
  const mispStrategy = {
    canRecover: true,
    maxRetries: 3,
    retryDelayMs: 2000,
    recoveryDescription: 'MISP API retry with exponential backoff',
    fallbackAction: async () => {
      // Use cached IOCs as fallback
      const cachedIocs = await storage.getCachedMispData(tenantId);
      if (cachedIocs && cachedIocs.length > 0) {
        return { 
          success: true, 
          data: cachedIocs, 
          fromCache: true 
        };
      }
      throw new Error('No cached MISP data available');
    }
  };

  return ErrorHandler.attemptRecovery(
    async () => {
      const response = await fetch(`${config.url}/attributes/restSearch.json`, {
        method: 'POST',
        headers: { 
          'Authorization': config.apiKey,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ limit: 100 }),
        timeout: 30000 // 30 second timeout
      });
      
      if (!response.ok) {
        throw new Error(`MISP API error: ${response.status} ${response.statusText}`);
      }
      
      const data = await response.json();
      
      // Cache successful response
      await storage.cacheMispData(tenantId, data.response?.Attribute || []);
      
      return data;
    },
    mispStrategy,
    {
      category: ErrorCategory.THIRD_PARTY_ERROR,
      operation: 'misp_sync',
      component: 'misp_service',
      tenantId,
      userId,
      metadata: {
        mispUrl: config.url,
        timeout: 30000
      }
    }
  );
}
```

### 7. Custom Error Classes Integration

**Using Specialized Error Classes:**

```typescript
import { 
  ValidationError, 
  AuthenticationError, 
  AuthorizationError, 
  TenantIsolationError,
  AIServiceError 
} from './middleware/error-logging';

// Validation errors
export function validateOffenseData(data: any): void {
  if (!data.title) {
    throw new ValidationError('Title is required', 'title', data.title);
  }
  
  if (!data.severity || !['low', 'medium', 'high', 'critical'].includes(data.severity)) {
    throw new ValidationError(
      'Severity must be one of: low, medium, high, critical',
      'severity',
      data.severity
    );
  }
}

// Tenant isolation enforcement
export function enforceTenantIsolation(req: any, res: any, next: any) {
  try {
    const requestedTenantId = req.params.tenantId || req.body.tenantId;
    const userTenantId = req.user?.tenantId;
    
    if (requestedTenantId && requestedTenantId !== userTenantId) {
      throw new TenantIsolationError(
        `User cannot access resources for tenant ${requestedTenantId}`
      );
    }
    
    // Set tenant ID for the request
    req.tenantId = userTenantId;
    next();
  } catch (error) {
    next(error); // Pass to global error handler
  }
}

// AI service error handling
export async function callAIService(prompt: string, model: string): Promise<any> {
  try {
    const response = await openai.chat.completions.create({
      model,
      messages: [{ role: 'user', content: prompt }]
    });
    return response;
  } catch (error: any) {
    if (error.code === 'rate_limit_exceeded') {
      throw new AIServiceError(
        'AI service rate limit exceeded. Please try again later.',
        model,
        'RATE_LIMIT'
      );
    } else if (error.code === 'insufficient_quota') {
      throw new AIServiceError(
        'AI service quota exceeded. Please contact support.',
        model,
        'QUOTA_EXCEEDED'
      );
    }
    throw new AIServiceError(`AI service error: ${error.message}`, model, error.code);
  }
}
```

## Error Analytics and Monitoring

### Error Analytics Dashboard Data

```typescript
// Add to your dashboard API endpoints
app.get("/api/analytics/errors", isAuthenticated, ErrorHandler.asyncHandler(async (req: any, res) => {
  const analytics = ErrorHandler.getErrorAnalytics(req.tenantId);
  res.json(analytics);
}));

// Error rate monitoring
app.get("/api/health/error-rates", isAuthenticated, ErrorHandler.asyncHandler(async (req: any, res) => {
  const errorRates = {
    last24h: await getErrorCount(req.tenantId, '24h'),
    last7d: await getErrorCount(req.tenantId, '7d'),
    byCategory: await getErrorsByCategory(req.tenantId),
    bySeverity: await getErrorsBySeverity(req.tenantId),
    trends: await getErrorTrends(req.tenantId)
  };
  
  res.json(errorRates);
}));
```

## Log Output Examples

### Enhanced Error Log with Correlation
```json
{
  "timestamp": "2025-09-26T09:15:30.456Z",
  "level": "error",
  "message": "Application Error",
  "correlationId": "err_1kx3a4b_0001",
  "category": "database_error",
  "severity": "high",
  "name": "DatabaseError",
  "context": {
    "operation": "GET /api/offenses",
    "component": "offense_api",
    "tenantId": "tenant-uuid-123",
    "userId": "user-uuid-456",
    "requestId": "req-uuid-789",
    "metadata": {
      "table": "offenses",
      "errorCode": "ECONNREFUSED",
      "userAgent": "Mozilla/5.0...",
      "retryAttempt": 2
    }
  },
  "user": {
    "id": "user-uuid-456",
    "tenantId": "tenant-uuid-123"
  }
}
```

### Recovery Success Log
```json
{
  "timestamp": "2025-09-26T09:15:32.123Z",
  "level": "info",
  "message": "Performance Metric",
  "operation": "error_recovery_success",
  "duration": 2100,
  "details": {
    "attempts": 3,
    "correlationId": "err_1kx3a4b_0001",
    "category": "database_error"
  }
}
```

### Security Error Log
```json
{
  "timestamp": "2025-09-26T09:15:35.789Z",
  "level": "info",
  "message": "Security Event",
  "event": "security_error",
  "details": {
    "correlationId": "err_1kx3a4c_0002",
    "category": "tenant_isolation_error",
    "severity": "critical",
    "message": "User attempted to access resources outside their tenant",
    "context": {
      "operation": "GET /api/offenses/other-tenant-id",
      "component": "tenant_isolation_middleware",
      "attemptedTenantId": "other-tenant-id",
      "userTenantId": "tenant-uuid-123"
    }
  },
  "severity": "critical",
  "user": {
    "id": "user-uuid-456",
    "tenantId": "tenant-uuid-123"
  }
}
```

## Integration Best Practices

1. **Always use specialized error classes** for better categorization
2. **Implement recovery strategies** for transient failures
3. **Include rich context** in error logs for debugging
4. **Use correlation IDs** to track errors across systems
5. **Log security events** for authentication and authorization failures
6. **Implement fallback mechanisms** for critical operations
7. **Monitor error rates and trends** for system health

## Migration Checklist

- [ ] Replace global error middleware with enhanced version
- [ ] Wrap database operations with error recovery strategies
- [ ] Add specialized error classes throughout the application
- [ ] Implement recovery strategies for external service calls
- [ ] Add error analytics endpoints for monitoring
- [ ] Update authentication middleware with enhanced error logging
- [ ] Add tenant isolation error handling
- [ ] Configure error correlation tracking
- [ ] Set up error rate monitoring and alerting
- [ ] Test error recovery mechanisms under various failure scenarios

This enhanced error handling system provides enterprise-grade error management with comprehensive logging, recovery mechanisms, and security integration for a production-ready SIEM application.