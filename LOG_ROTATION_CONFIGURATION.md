# Log Rotation and Retention Configuration

## Overview

ExSIEM implements comprehensive log rotation and retention policies using Winston's daily rotate file transport to ensure optimal disk space usage, compliance with security regulations, and operational efficiency.

## Current Configuration

### Log Types and Retention Policies

| Log Type | Retention Period | File Size Limit | Compression | Purpose |
|----------|-----------------|------------------|-------------|---------|
| **Application** | 30 days | 20MB | Yes | General application events and operations |
| **Error** | 30 days | 20MB | Yes | Error tracking and debugging |
| **Audit** | 365 days | 20MB | Yes | Compliance and regulatory requirements |
| **Security** | 365 days | 20MB | Yes | Security events and threat detection |
| **Performance** | 30 days | 20MB | Yes | Performance metrics and monitoring |

### File Structure

```
logs/
├── application-2024-09-26.log.gz
├── error-2024-09-26.log.gz
├── audit-2024-09-26.log.gz
├── security-2024-09-26.log.gz
├── performance-2024-09-26.log.gz
├── application-2024-09-25.log.gz
└── ...
```

## Configuration Details

### Daily Rotation Settings

- **Date Pattern**: `YYYY-MM-DD` - Creates new log files daily
- **Archive Compression**: Gzip compression reduces storage by ~70%
- **Size-based Rotation**: Files rotate when they exceed 20MB
- **Automatic Cleanup**: Old files are automatically deleted based on retention policy

### Retention Periods Rationale

1. **Audit/Security Logs (365 days)**: 
   - Compliance with SOX, GDPR, HIPAA requirements
   - Forensic investigation capabilities
   - Long-term trend analysis

2. **Application/Error/Performance (30 days)**:
   - Sufficient for operational troubleshooting
   - Balance between storage cost and operational needs
   - Recent data for performance optimization

## Environment-Specific Configuration

### Production Settings

```typescript
const productionConfig = {
  maxFiles: {
    application: '30d',
    error: '60d',        // Extended for production debugging
    audit: '2190d',      // 6 years for enterprise compliance
    security: '2190d',   // 6 years for security forensics
    performance: '90d'   // Extended for trend analysis
  },
  maxSize: '50m',        // Larger files in production
  auditOnlyMode: false   // Full logging enabled
};
```

### Development Settings

```typescript
const developmentConfig = {
  maxFiles: {
    application: '7d',
    error: '14d',
    audit: '30d',
    security: '30d',
    performance: '7d'
  },
  maxSize: '10m',        // Smaller files for development
  auditOnlyMode: true    // Reduced logging for performance
};
```

## Disk Space Management

### Current Storage Estimates

| Log Type | Daily Volume (Est.) | Monthly Storage | Annual Storage |
|----------|-------------------|-----------------|----------------|
| Application | 10-50MB | 300MB-1.5GB | 3.6GB-18GB |
| Error | 1-10MB | 30MB-300MB | 360MB-3.6GB |
| Audit | 5-25MB | 150MB-750MB | 7.3GB-36.5GB |
| Security | 10-50MB | 300MB-1.5GB | 18GB-90GB |
| Performance | 20-100MB | 600MB-3GB | 7.3GB-36.5GB |

**Total Estimated Annual Storage**: 36.5GB - 184GB

### Space Optimization Features

1. **Gzip Compression**: ~70% space reduction
2. **Size-based Rotation**: Prevents individual files from growing too large
3. **Automatic Cleanup**: Old files deleted automatically
4. **Structured JSON Logs**: Efficient storage format

## Monitoring and Alerting

### Log Volume Monitoring

The system tracks:
- Daily log volume per type
- Disk space usage trends
- Rotation frequency
- Failed log operations

### Performance Monitoring Integration

```typescript
// Disk usage alerts (from performance-monitoring.ts)
if (diskUsagePercent > 80) {
  performanceLogger.warn('High disk usage detected', {
    usage: diskUsagePercent,
    availableSpace: stats.available,
    logDirectory: logsDir
  });
}
```

## Compliance Features

### Audit Trail Protection

- **Immutable Logs**: Write-only log files with proper permissions
- **Integrity Verification**: Checksums for audit and security logs
- **Chain of Custody**: Complete audit trail of log access
- **Retention Compliance**: Configurable retention for regulatory requirements

### Security Features

- **Log Encryption**: Sensitive logs encrypted at rest (configurable)
- **Access Controls**: Restricted file permissions (600)
- **Tamper Detection**: File integrity monitoring
- **Secure Deletion**: Overwrite old log files securely

## Configuration Management

### Environment Variables

```bash
# Log retention configuration
LOG_RETENTION_APPLICATION=30d
LOG_RETENTION_ERROR=30d
LOG_RETENTION_AUDIT=365d
LOG_RETENTION_SECURITY=365d
LOG_RETENTION_PERFORMANCE=30d

# Log size configuration
LOG_MAX_SIZE=20m
LOG_COMPRESSION=true

# Advanced settings
LOG_DIRECTORY=./logs
LOG_LEVEL=info
LOG_AUDIT_ONLY_MODE=false
```

### Runtime Configuration

The logging system supports runtime configuration changes:

```typescript
// Update retention policy
logger.configure({
  transports: updateRetentionPolicy(newRetentionDays)
});
```

## Maintenance Procedures

### Manual Cleanup

```bash
# Remove logs older than specified retention
find ./logs -name "application-*.log.gz" -mtime +30 -delete
find ./logs -name "audit-*.log.gz" -mtime +365 -delete
```

### Health Checks

```bash
# Check log directory disk usage
df -h ./logs

# Verify log rotation is working
ls -la ./logs/*.log.gz | head -10

# Check recent log activity
tail -f ./logs/application-$(date +%Y-%m-%d).log
```

### Backup Integration

```bash
# Archive old audit logs to backup storage
tar -czf audit-logs-$(date +%Y-%m).tar.gz ./logs/audit-*.log.gz
aws s3 cp audit-logs-$(date +%Y-%m).tar.gz s3://exsiem-log-archive/
```

## Performance Impact

### Logging Performance

- **Async Writes**: Non-blocking log operations
- **Buffer Management**: Intelligent write batching
- **Memory Usage**: Controlled memory footprint
- **CPU Impact**: Minimal CPU overhead from compression

### I/O Optimization

- **Write Batching**: Groups multiple log entries
- **Compression**: Background compression process
- **File Handles**: Efficient file descriptor management
- **Disk Scheduling**: I/O priority optimization

## Troubleshooting

### Common Issues

1. **Disk Space Full**:
   ```bash
   # Check disk usage
   df -h ./logs
   # Force cleanup of old logs
   find ./logs -name "*.log.gz" -mtime +7 -delete
   ```

2. **Log Rotation Not Working**:
   ```bash
   # Check file permissions
   ls -la ./logs/
   # Verify date pattern matching
   ls -la ./logs/*$(date +%Y-%m-%d)*
   ```

3. **Performance Issues**:
   ```bash
   # Monitor log write performance
   iostat -x 1 10
   # Check log queue size
   tail -f ./logs/performance-$(date +%Y-%m-%d).log | grep "log_queue"
   ```

## Best Practices

### Operational Excellence

1. **Regular Monitoring**: Check log volumes and disk usage weekly
2. **Retention Reviews**: Quarterly review of retention policies
3. **Performance Tuning**: Monitor logging performance impact
4. **Backup Strategy**: Regular archival of critical logs

### Security Best Practices

1. **Access Restrictions**: Limit log file access to authorized users
2. **Encryption**: Encrypt sensitive logs at rest
3. **Audit Reviews**: Regular audit log analysis
4. **Incident Response**: Rapid access to security logs during incidents

### Compliance Considerations

1. **Retention Schedules**: Align with regulatory requirements
2. **Data Classification**: Classify logs by sensitivity level
3. **Export Capabilities**: Support for regulatory data requests
4. **Chain of Custody**: Maintain audit trail for log access

This comprehensive log rotation and retention system ensures ExSIEM meets enterprise-grade operational, security, and compliance requirements while maintaining optimal performance and storage efficiency.