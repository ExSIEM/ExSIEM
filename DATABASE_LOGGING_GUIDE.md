# Database Logging Integration Guide

This guide shows how to integrate comprehensive database logging throughout the ExSIEM application using the DatabaseLogger middleware.

## Overview

The DatabaseLogger provides enterprise-grade logging for all database operations including:

- **Performance Monitoring** - Tracks operation duration and identifies slow queries
- **Audit Trails** - Records all data-changing operations for compliance
- **Error Tracking** - Captures failed database operations with full context
- **Data Sanitization** - Automatically removes sensitive fields from logs
- **Tenant Isolation** - Logs include tenant context for multi-tenant security

## Basic Usage

### 1. Import the Database Logger

```typescript
import { DatabaseLogger, UserLogger, TenantLogger } from './middleware/database-logging';
```

### 2. Wrap Database Operations

#### Creating Records
```typescript
// Before (without logging)
const user = await storage.createUser(userData);

// After (with comprehensive logging)
const user = await UserLogger.logCreate(
  () => storage.createUser(userData),
  userData,
  req.user,
  req.tenantId
);
```

#### Reading Records
```typescript
// Before (without logging)
const users = await storage.getAllUsers(tenantId);

// After (with comprehensive logging)
const users = await UserLogger.logRead(
  () => storage.getAllUsers(tenantId),
  { tenantId },
  req.user,
  tenantId
);
```

#### Updating Records
```typescript
// Before (without logging)
const updatedUser = await storage.updateUser(userId, updateData);

// After (with comprehensive logging)
const updatedUser = await UserLogger.logUpdate(
  () => storage.updateUser(userId, updateData),
  userId,
  updateData,
  req.user,
  req.tenantId
);
```

#### Deleting Records
```typescript
// Before (without logging)
await storage.deleteUser(userId);

// After (with comprehensive logging)
await UserLogger.logDelete(
  () => storage.deleteUser(userId),
  userId,
  req.user,
  req.tenantId
);
```

## Advanced Usage

### Custom Table Logger
For tables not covered by pre-configured loggers:

```typescript
const IocsLogger = DatabaseLogger.createTableLogger('ioc_entries');

const ioc = await IocsLogger.logCreate(
  () => storage.createIocEntry(iocData),
  iocData,
  req.user,
  req.tenantId
);
```

### Complex Operations with Custom Context
```typescript
const result = await DatabaseLogger.logOperation(
  {
    operation: 'BULK_IMPORT',
    table: 'network_assets',
    recordId: ['asset-1', 'asset-2', 'asset-3'],
    data: { importSource: 'csv', recordCount: 3 },
    userId: req.user?.id,
    tenantId: req.tenantId
  },
  async () => {
    // Complex multi-step database operation
    const results = [];
    for (const asset of assetsData) {
      const created = await storage.createNetworkAsset(asset);
      results.push(created);
    }
    return results;
  },
  req.user
);
```

## Pre-configured Table Loggers

The following table loggers are available out of the box:

- `UserLogger` - User management operations
- `TenantLogger` - Tenant operations
- `OffenseLogger` - Security offense tracking
- `AIModelLogger` - AI model management
- `SecurityLogLogger` - Security event logging
- `NetworkAssetLogger` - Network asset management
- `CustomDashboardLogger` - Dashboard operations
- `UploadedFileLogger` - File upload operations
- `AIInsightLogger` - AI analysis results

## Integration in Routes

### Example: User Management Route
```typescript
app.post("/api/users", isAuthenticated, enforceTenantIsolation, async (req, res) => {
  try {
    const userData = insertUserSchema.parse({
      ...req.body,
      tenantId: req.tenantId
    });

    // Database operation with comprehensive logging
    const user = await UserLogger.logCreate(
      () => storage.createUser(userData),
      userData,
      req.user,
      req.tenantId
    );

    res.json(user);
  } catch (error) {
    res.status(500).json({ message: "Failed to create user" });
  }
});
```

### Example: Offense Investigation Route
```typescript
app.patch("/api/offenses/:id", isAuthenticated, enforceTenantIsolation, async (req, res) => {
  try {
    const { id } = req.params;
    const updateData = req.body;

    // Log the investigation update with full context
    const offense = await OffenseLogger.logUpdate(
      () => storage.updateOffense(id, updateData),
      id,
      updateData,
      req.user,
      req.tenantId
    );

    res.json(offense);
  } catch (error) {
    res.status(500).json({ message: "Failed to update offense" });
  }
});
```

## Log Output Examples

### Successful Operation Log
```json
{
  "timestamp": "2025-09-26T07:20:45.123Z",
  "level": "info",
  "message": "Database Operation",
  "operation": "CREATE",
  "table": "users",
  "duration": 45,
  "details": {
    "recordId": "user-uuid-123",
    "dataChanged": {
      "email": "analyst@company.com",
      "firstName": "Jane",
      "lastName": "Smith",
      "role": "analyst"
    },
    "resultCount": 1,
    "tenantId": "tenant-uuid-456"
  },
  "user": {
    "id": "admin-uuid-789",
    "tenantId": "tenant-uuid-456"
  }
}
```

### Performance Warning Log
```json
{
  "timestamp": "2025-09-26T07:20:45.678Z",
  "level": "info", 
  "message": "Performance Metric",
  "operation": "db_slow_READ_offenses",
  "duration": 1250,
  "details": {
    "recordId": "offense-uuid-123",
    "tenantId": "tenant-uuid-456",
    "userId": "analyst-uuid-789"
  }
}
```

### Error Log
```json
{
  "timestamp": "2025-09-26T07:20:45.999Z",
  "level": "error",
  "message": "Application Error",
  "operation": "CREATE",
  "table": "users",
  "error": "Duplicate email address",
  "duration": 23,
  "context": {
    "recordId": "user-uuid-fail",
    "data": {
      "email": "[REDACTED]",
      "firstName": "John",
      "lastName": "Doe"
    },
    "tenantId": "tenant-uuid-456"
  }
}
```

## Security Features

### Data Sanitization
Sensitive fields are automatically redacted from logs:
- Passwords and authentication tokens
- API keys and secrets
- MFA secrets and backup codes
- Emergency unlock codes

### Tenant Isolation
All logs include tenant context to maintain data isolation in multi-tenant environments.

### Audit Compliance
Data-changing operations (CREATE, UPDATE, DELETE, UPSERT) are automatically logged to the audit trail with:
- Complete operation context
- User identification
- Timestamp and duration
- Before/after data states (sanitized)

## Performance Monitoring

### Slow Query Detection
Operations taking longer than 500ms are automatically flagged and logged with performance warnings.

### Operation Metrics
All database operations include:
- Execution time in milliseconds
- Record count affected
- Success/failure status
- Resource utilization context

## Next Steps

1. **Route Integration** - Add database logging to all API routes that perform database operations
2. **Custom Loggers** - Create table-specific loggers for specialized operations
3. **Monitoring Setup** - Configure log aggregation and alerting for database performance issues
4. **Compliance Reporting** - Use audit logs for regulatory compliance reporting

## Best Practices

- Always wrap database operations with appropriate logging
- Use pre-configured table loggers when available
- Include user and tenant context in all operations
- Monitor performance logs for optimization opportunities
- Review audit logs regularly for security compliance