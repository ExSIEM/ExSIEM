# Performance Monitoring and Metrics Integration Guide

This guide demonstrates how to integrate and utilize the comprehensive performance monitoring and metrics system implemented in ExSIEM for enterprise-grade system monitoring and optimization.

## Overview

The enhanced performance monitoring system provides:

- **Real-time System Metrics** - CPU, memory, and process monitoring
- **API Performance Analytics** - Request timing, throughput, and error rates
- **Performance Alerts** - Automated detection of performance issues
- **Regression Detection** - Identification of performance degradation over time
- **Custom Operation Tracking** - Business logic performance monitoring
- **Dashboard Integration** - Real-time performance visualization

## Core Components

### 1. Performance Monitoring API Endpoints

The system exposes several API endpoints for accessing performance data:

```typescript
// Comprehensive dashboard metrics
GET /api/performance/dashboard
{
  "system": {
    "cpu": { "usage": 0.15, "cores": 8, "loadAverage": [1.2, 1.1, 1.0] },
    "memory": { "used": 512, "available": 3584, "total": 4096, "usagePercentage": 0.125 },
    "process": { "heapUsed": 128, "heapTotal": 256, "uptime": 86400 }
  },
  "api": {
    "totalEndpoints": 45,
    "averageResponseTime": 125.5,
    "requestsPerMinute": 340,
    "errorRate": 0.02,
    "slowestEndpoints": [...]
  },
  "alerts": {
    "total": 3,
    "critical": 0,
    "high": 1,
    "recent": [...]
  },
  "trends": {
    "systemMetrics": [...],
    "responseTimeHistory": [...]
  }
}

// API performance analytics
GET /api/performance/api
[
  {
    "endpoint": "GET /api/offenses",
    "method": "GET",
    "averageResponseTime": 150.2,
    "minResponseTime": 45,
    "maxResponseTime": 890,
    "requestCount": 1240,
    "errorCount": 3,
    "errorRate": 0.0024,
    "p50": 120,
    "p90": 245,
    "p95": 340,
    "p99": 650,
    "throughputPerMinute": 52
  }
]

// System metrics with detailed information
GET /api/performance/system
{
  "cpu": { "usage": 0.23, "cores": 8, "loadAverage": [1.5, 1.2, 1.1] },
  "memory": { "used": 1024, "available": 3072, "total": 4096, "usagePercentage": 0.25 },
  "process": { "heapUsed": 256, "heapTotal": 512, "rss": 300, "uptime": 86400 },
  "network": { "activeConnections": 25 },
  "timestamp": "2025-09-26T12:00:00.000Z"
}

// Performance alerts
GET /api/performance/alerts?timeWindow=60
{
  "alerts": [
    {
      "type": "slow_response",
      "severity": "high",
      "message": "Slow API response: GET /api/ai-search",
      "currentValue": 3500,
      "threshold": 2000,
      "timestamp": "2025-09-26T12:00:00.000Z",
      "component": "api_monitor"
    }
  ],
  "summary": { "total": 5, "critical": 1, "high": 2 }
}

// Performance regression detection
GET /api/performance/regressions
{
  "regressions": [
    {
      "type": "performance_regression",
      "severity": "high",
      "message": "Performance regression detected for GET /api/logs/search",
      "currentValue": 2200,
      "threshold": 2000,
      "component": "api_regression_detector"
    }
  ],
  "count": 1
}
```

### 2. Enhanced Database Operation Tracking

**Before (Basic Database Operations):**
```typescript
async getOffenses(tenantId: string): Promise<Offense[]> {
  return await db.select().from(offenses).where(eq(offenses.tenantId, tenantId));
}
```

**After (Performance-Monitored Database Operations):**
```typescript
import { PerformanceMonitor } from './middleware/performance-monitoring';

async getOffenses(tenantId: string): Promise<Offense[]> {
  return PerformanceMonitor.trackDatabaseOperation(
    'select',
    'offenses',
    () => db.select().from(offenses).where(eq(offenses.tenantId, tenantId)),
    {
      tenantId,
      metadata: { filterType: 'tenant_isolation' }
    }
  );
}

async createOffense(offense: InsertOffense): Promise<Offense> {
  return PerformanceMonitor.trackDatabaseOperation(
    'insert',
    'offenses',
    async () => {
      const [result] = await db.insert(offenses).values(offense).returning();
      return result;
    },
    {
      tenantId: offense.tenantId,
      metadata: { 
        severity: offense.severity,
        category: offense.category 
      }
    }
  );
}
```

### 3. AI Service Performance Monitoring

**Enhanced AI Operations with Performance Tracking:**
```typescript
import { PerformanceMonitor } from './middleware/performance-monitoring';

// AI log search with performance monitoring
app.post("/api/logs/ai-search", isAuthenticated, async (req: any, res) => {
  const result = await PerformanceMonitor.trackAIOperation(
    'log_search',
    'gpt-3.5-turbo',
    async () => {
      const response = await openai.chat.completions.create({
        model: "gpt-3.5-turbo",
        messages: [{ role: "user", content: req.body.query }]
      });
      return response;
    },
    {
      tenantId: req.tenantId,
      userId: req.user?.id,
      metadata: {
        queryLength: req.body.query.length,
        searchType: 'semantic_search'
      }
    }
  );

  res.json(result);
});

// AI threat analysis with fallback and monitoring
async function analyzeThreats(logs: string[], tenantId: string, userId: string) {
  return PerformanceMonitor.trackAIOperation(
    'threat_analysis',
    'gpt-4',
    async () => {
      const analysis = await openai.chat.completions.create({
        model: "gpt-4",
        messages: [{
          role: "system",
          content: "Analyze the following security logs for threats and IOCs:"
        }, {
          role: "user",
          content: logs.join('\n')
        }]
      });
      return analysis;
    },
    {
      tenantId,
      userId,
      metadata: {
        logCount: logs.length,
        totalLogSize: logs.join('').length,
        analysisType: 'threat_detection'
      }
    }
  );
}
```

### 4. Custom Business Logic Performance Tracking

**MISP Integration with Performance Monitoring:**
```typescript
async function syncFromMisp(config: any, tenantId: string, userId: string) {
  return PerformanceMonitor.trackCustomOperation(
    'misp_sync',
    async () => {
      const response = await fetch(`${config.url}/attributes/restSearch.json`, {
        method: 'POST',
        headers: { 'Authorization': config.apiKey },
        body: JSON.stringify({ limit: 1000 })
      });
      
      const data = await response.json();
      
      // Process and store IOCs
      const processedIocs = await processIocData(data.response?.Attribute || []);
      await storage.bulkCreateIocs(processedIocs, tenantId);
      
      return {
        success: true,
        iocsProcessed: processedIocs.length,
        syncTimestamp: new Date().toISOString()
      };
    },
    {
      tenantId,
      userId,
      component: 'misp_integration',
      alertThreshold: 10000, // 10 second alert threshold
      metadata: {
        mispUrl: config.url,
        requestLimit: 1000
      }
    }
  );
}

// File processing with performance tracking
async function processSecurityLogs(file: UploadedFile, tenantId: string, userId: string) {
  return PerformanceMonitor.trackCustomOperation(
    'security_log_processing',
    async () => {
      // Parse log file
      const logContent = await readFileContent(file.id);
      const logEntries = parseLogEntries(logContent, file.fileType);
      
      // Process with AI analysis
      const aiInsights = await analyzeSecurityLogs(logEntries);
      
      // Store results
      await storage.createAiInsight({
        offenseId: null,
        insights: aiInsights,
        confidence: 0.85,
        threatScore: calculateThreatScore(aiInsights),
        tenantId,
        userId
      });
      
      return {
        processedEntries: logEntries.length,
        insights: aiInsights.length,
        threatScore: calculateThreatScore(aiInsights)
      };
    },
    {
      tenantId,
      userId,
      component: 'log_processor',
      alertThreshold: 30000, // 30 second threshold for large files
      metadata: {
        fileName: file.filename,
        fileSize: file.fileSize,
        fileType: file.fileType
      }
    }
  );
}
```

### 5. Frontend Integration for Performance Dashboards

**React Component for Performance Dashboard:**
```typescript
// Performance Dashboard Component
import { useQuery } from '@tanstack/react-query';

export function PerformanceDashboard() {
  const { data: dashboardMetrics, isLoading } = useQuery({
    queryKey: ['/api/performance/dashboard'],
    refetchInterval: 30000 // Refresh every 30 seconds
  });

  const { data: alerts } = useQuery({
    queryKey: ['/api/performance/alerts'],
    refetchInterval: 15000 // Check alerts every 15 seconds
  });

  const { data: apiAnalytics } = useQuery({
    queryKey: ['/api/performance/api'],
    refetchInterval: 60000 // Update API analytics every minute
  });

  if (isLoading) return <div>Loading performance data...</div>;

  return (
    <div className="performance-dashboard">
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
        {/* System Health Cards */}
        <MetricCard
          title="CPU Usage"
          value={`${(dashboardMetrics.system.cpu.usage * 100).toFixed(1)}%`}
          trend={getCpuTrend(dashboardMetrics.trends.systemMetrics)}
          alert={dashboardMetrics.system.cpu.usage > 0.8}
        />
        
        <MetricCard
          title="Memory Usage"
          value={`${(dashboardMetrics.system.memory.usagePercentage * 100).toFixed(1)}%`}
          trend={getMemoryTrend(dashboardMetrics.trends.systemMetrics)}
          alert={dashboardMetrics.system.memory.usagePercentage > 0.85}
        />
        
        <MetricCard
          title="Avg Response Time"
          value={`${dashboardMetrics.api.averageResponseTime.toFixed(0)}ms`}
          trend={getResponseTimeTrend(dashboardMetrics.trends.responseTimeHistory)}
          alert={dashboardMetrics.api.averageResponseTime > 1000}
        />
        
        <MetricCard
          title="Error Rate"
          value={`${(dashboardMetrics.api.errorRate * 100).toFixed(2)}%`}
          trend={getErrorRateTrend(apiAnalytics)}
          alert={dashboardMetrics.api.errorRate > 0.05}
        />
      </div>

      {/* Performance Alerts Section */}
      {alerts?.alerts?.length > 0 && (
        <div className="mt-8">
          <h3 className="text-lg font-semibold mb-4">Performance Alerts</h3>
          <div className="space-y-2">
            {alerts.alerts.map((alert, index) => (
              <AlertCard key={index} alert={alert} />
            ))}
          </div>
        </div>
      )}

      {/* API Performance Table */}
      <div className="mt-8">
        <h3 className="text-lg font-semibold mb-4">API Endpoint Performance</h3>
        <ApiPerformanceTable endpoints={dashboardMetrics.api.slowestEndpoints} />
      </div>

      {/* Real-time Charts */}
      <div className="mt-8 grid grid-cols-1 lg:grid-cols-2 gap-6">
        <SystemMetricsChart data={dashboardMetrics.trends.systemMetrics} />
        <ResponseTimeChart data={dashboardMetrics.trends.responseTimeHistory} />
      </div>
    </div>
  );
}

// Real-time performance alerts component
export function PerformanceAlerts() {
  const { data: alerts } = useQuery({
    queryKey: ['/api/performance/alerts', '60'], // Last 60 minutes
    refetchInterval: 10000 // Check every 10 seconds
  });

  return (
    <div className="performance-alerts">
      {alerts?.summary?.critical > 0 && (
        <div className="bg-red-100 border border-red-400 text-red-700 px-4 py-3 rounded mb-4">
          <strong>Critical Performance Issues Detected!</strong>
          <p>{alerts.summary.critical} critical alerts require immediate attention.</p>
        </div>
      )}
      
      <div className="space-y-2">
        {alerts?.alerts?.map((alert, index) => (
          <div
            key={index}
            className={`p-3 rounded border-l-4 ${
              alert.severity === 'critical' 
                ? 'border-red-500 bg-red-50' 
                : alert.severity === 'high'
                ? 'border-orange-500 bg-orange-50'
                : 'border-yellow-500 bg-yellow-50'
            }`}
          >
            <div className="flex justify-between items-start">
              <div>
                <p className="font-semibold">{alert.message}</p>
                <p className="text-sm text-gray-600">
                  Current: {alert.currentValue}ms | Threshold: {alert.threshold}ms
                </p>
                <p className="text-xs text-gray-500">
                  {new Date(alert.timestamp).toLocaleString()} - {alert.component}
                </p>
              </div>
              <span className={`px-2 py-1 text-xs font-semibold rounded ${
                alert.severity === 'critical' 
                  ? 'bg-red-200 text-red-800'
                  : alert.severity === 'high'
                  ? 'bg-orange-200 text-orange-800'
                  : 'bg-yellow-200 text-yellow-800'
              }`}>
                {alert.severity.toUpperCase()}
              </span>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
```

### 6. Performance Optimization Integration

**Automatic Performance Optimization Triggers:**
```typescript
// Set up performance alert handlers for automatic optimization
PerformanceMonitor.onAlert(async (alert) => {
  switch (alert.type) {
    case PerformanceAlertType.HIGH_ERROR_RATE:
      // Automatically enable debug logging for high error rate endpoints
      await enableDebugLogging(alert.component);
      await notifyDevOps(`High error rate detected: ${alert.message}`);
      break;
      
    case PerformanceAlertType.MEMORY_USAGE_HIGH:
      // Trigger garbage collection and clear caches
      if (global.gc) {
        global.gc();
      }
      await clearNonEssentialCaches();
      await notifyDevOps(`High memory usage: ${(alert.currentValue * 100).toFixed(1)}%`);
      break;
      
    case PerformanceAlertType.DATABASE_SLOW:
      // Log slow queries for analysis
      await logSlowQuery(alert.metrics);
      await checkDatabaseConnections();
      break;
      
    case PerformanceAlertType.AI_SERVICE_SLOW:
      // Switch to cached responses if available
      await enableAiCacheFallback(alert.tenantId);
      await notifyDevOps(`AI service slowdown: ${alert.message}`);
      break;
  }
});

// Performance-based auto-scaling triggers
async function checkAutoScalingTriggers() {
  const dashboardMetrics = PerformanceMonitor.getDashboardMetrics();
  
  // CPU-based scaling
  if (dashboardMetrics.system.cpu.usage > 0.8) {
    await triggerAutoScaling('cpu_high', {
      currentUsage: dashboardMetrics.system.cpu.usage,
      loadAverage: dashboardMetrics.system.cpu.loadAverage[0]
    });
  }
  
  // Memory-based scaling
  if (dashboardMetrics.system.memory.usagePercentage > 0.85) {
    await triggerAutoScaling('memory_high', {
      currentUsage: dashboardMetrics.system.memory.usagePercentage,
      availableMemory: dashboardMetrics.system.memory.available
    });
  }
  
  // Request throughput scaling
  if (dashboardMetrics.api.requestsPerMinute > 1000) {
    await triggerAutoScaling('throughput_high', {
      requestsPerMinute: dashboardMetrics.api.requestsPerMinute,
      averageResponseTime: dashboardMetrics.api.averageResponseTime
    });
  }
}
```

## Performance Monitoring Configuration

### 1. Environment Variables

```bash
# Performance monitoring configuration
PERFORMANCE_MONITORING_ENABLED=true
PERFORMANCE_ALERT_WEBHOOK_URL=https://hooks.slack.com/services/YOUR/WEBHOOK/URL
PERFORMANCE_METRICS_RETENTION_DAYS=30
PERFORMANCE_ALERT_COOLDOWN_MINUTES=15

# Performance thresholds
PERF_SLOW_RESPONSE_THRESHOLD=2000
PERF_VERY_SLOW_RESPONSE_THRESHOLD=5000
PERF_HIGH_MEMORY_THRESHOLD=0.85
PERF_HIGH_CPU_THRESHOLD=0.80
PERF_HIGH_ERROR_RATE_THRESHOLD=0.05
```

### 2. Custom Threshold Configuration

```typescript
// Configure custom performance thresholds per tenant
await storage.updateTenantSettings(tenantId, {
  performanceThresholds: {
    apiResponseTime: 1500, // 1.5 seconds for this tenant
    databaseQueryTime: 800,
    aiServiceTime: 4000,
    errorRateThreshold: 0.03 // 3% for this tenant
  }
});
```

## Log Output Examples

### Enhanced Performance Logs

```json
{
  "timestamp": "2025-09-26T12:00:00.000Z",
  "level": "info",
  "message": "Performance Metric",
  "operation": "api_GET_/api/offenses",
  "duration": 245.5,
  "details": {
    "requestId": "req-uuid-123",
    "endpoint": "GET /api/offenses",
    "method": "GET",
    "path": "/api/offenses",
    "statusCode": 200,
    "memoryDelta": {
      "heapUsed": 1024,
      "heapTotal": 0,
      "external": 512
    },
    "requestSize": 0,
    "responseSize": 15420,
    "tenantId": "tenant-uuid-456",
    "userId": "user-uuid-789"
  }
}
```

### Database Performance Logs

```json
{
  "timestamp": "2025-09-26T12:00:00.000Z",
  "level": "info",
  "message": "Performance Metric",
  "operation": "db_select_offenses",
  "duration": 125.3,
  "details": {
    "operation": "select",
    "table": "offenses",
    "tenantId": "tenant-uuid-456",
    "metadata": {
      "filterType": "tenant_isolation",
      "recordCount": 150
    }
  }
}
```

### AI Operation Performance Logs

```json
{
  "timestamp": "2025-09-26T12:00:00.000Z",
  "level": "info",
  "message": "Performance Metric",
  "operation": "ai_threat_analysis_gpt-4",
  "duration": 3240.8,
  "details": {
    "operation": "threat_analysis",
    "model": "gpt-4",
    "tenantId": "tenant-uuid-456",
    "userId": "user-uuid-789",
    "metadata": {
      "logCount": 500,
      "totalLogSize": 25600,
      "analysisType": "threat_detection",
      "tokenUsage": 1250,
      "estimatedCost": 0.025
    }
  }
}
```

### Performance Alert Logs

```json
{
  "timestamp": "2025-09-26T12:00:00.000Z",
  "level": "info",
  "message": "Performance Metric",
  "operation": "performance_alert",
  "duration": 0,
  "details": {
    "type": "slow_response",
    "severity": "high",
    "message": "Slow API response: GET /api/ai-search",
    "metrics": {
      "endpoint": "GET /api/ai-search",
      "duration": 3500,
      "statusCode": 200
    },
    "threshold": 2000,
    "currentValue": 3500,
    "tenantId": "tenant-uuid-456",
    "component": "api_monitor"
  }
}
```

## Best Practices and Usage

1. **Monitor Critical Operations**: Always wrap database operations, AI service calls, and file processing with performance tracking
2. **Set Appropriate Thresholds**: Configure alert thresholds based on your application's requirements and SLA
3. **Use Tenant-Specific Monitoring**: Leverage tenant isolation for performance monitoring to provide per-client insights
4. **Implement Gradual Alerting**: Set up different alert levels (warning, high, critical) to avoid alert fatigue
5. **Correlate Performance with Business Metrics**: Track performance alongside business KPIs like threat detection rate and user satisfaction
6. **Regular Performance Review**: Schedule weekly performance reviews using the analytics endpoints
7. **Automated Response**: Implement automated responses to common performance issues where possible

## Integration Checklist

- [ ] Enhanced performance monitoring middleware integrated
- [ ] Database operation tracking implemented across all storage methods
- [ ] AI service performance monitoring enabled for all AI operations
- [ ] Custom business logic tracking added for critical operations
- [ ] Performance alert endpoints configured and tested
- [ ] Frontend dashboard components implemented
- [ ] Performance thresholds configured per environment
- [ ] Automated alert handling and notifications set up
- [ ] Performance optimization triggers implemented
- [ ] Monitoring data retention and cleanup configured
- [ ] Performance regression detection enabled
- [ ] Load testing with performance monitoring validation completed

This comprehensive performance monitoring system provides enterprise-grade visibility into all aspects of the ExSIEM platform's performance, enabling proactive optimization and ensuring optimal user experience in production environments.