import { performanceLog } from '../logger';
import { createChildLogger } from "../logger";
const perfLog = createChildLogger("perf");
import { Request, Response, NextFunction } from 'express';
import * as os from 'os';

/**
 * Enhanced Performance Monitoring System
 * Provides comprehensive application performance tracking, system metrics,
 * and automated performance analytics for the ExSIEM platform
 */

export interface PerformanceMetric {
  operation: string;
  duration: number;
  timestamp: string;
  component: string;
  tenantId?: string;
  userId?: string;
  metadata?: any;
}

export interface SystemMetrics {
  cpu: {
    usage: number;
    cores: number;
    loadAverage: number[];
  };
  memory: {
    used: number;
    available: number;
    total: number;
    usagePercentage: number;
  };
  process: {
    heapUsed: number;
    heapTotal: number;
    external: number;
    rss: number;
    uptime: number;
  };
  network: {
    activeConnections: number;
  };
  timestamp: string;
}

export interface APIPerformanceMetrics {
  endpoint: string;
  method: string;
  averageResponseTime: number;
  minResponseTime: number;
  maxResponseTime: number;
  requestCount: number;
  errorCount: number;
  errorRate: number;
  p50: number;
  p90: number;
  p95: number;
  p99: number;
  throughputPerMinute: number;
  lastAccessed: string;
}

export enum PerformanceAlertType {
  SLOW_RESPONSE = 'slow_response',
  HIGH_ERROR_RATE = 'high_error_rate',
  MEMORY_USAGE_HIGH = 'memory_usage_high',
  CPU_USAGE_HIGH = 'cpu_usage_high',
  DATABASE_SLOW = 'database_slow',
  AI_SERVICE_SLOW = 'ai_service_slow',
  THROUGHPUT_DROP = 'throughput_drop',
  PERFORMANCE_REGRESSION = 'performance_regression'
}

export interface PerformanceAlert {
  type: PerformanceAlertType;
  severity: 'low' | 'medium' | 'high' | 'critical';
  message: string;
  metrics: any;
  threshold: number;
  currentValue: number;
  timestamp: string;
  tenantId?: string;
  component: string;
}

/**
 * Performance Monitoring and Analytics System
 */
export class PerformanceMonitor {
  private static apiMetrics = new Map<string, number[]>(); // Store response times
  // Hard cap on the number of distinct endpoint keys apiMetrics may hold. Real
  // Express route patterns number in the low hundreds; this cap only ever bites
  // on an unmatched-route flood, and evicts the least-recently-recorded key so
  // the Map can never be the source of a slow multi-hour heap leak.
  private static readonly MAX_TRACKED_ENDPOINTS = 2000;
  private static systemMetricsHistory: SystemMetrics[] = [];
  private static performanceAlerts: PerformanceAlert[] = [];
  private static alertCallbacks: ((alert: PerformanceAlert) => void)[] = [];
  // Debounce map: don't re-fire the same alert type more than once per 5 minutes
  private static alertLastFired = new Map<string, number>();
  private static readonly ALERT_DEBOUNCE_MS = 5 * 60 * 1000;
  
  // Performance thresholds (configurable)
  private static thresholds = {
    slowResponseTime: 2000, // 2 seconds
    verySlowResponseTime: 5000, // 5 seconds
    highMemoryUsage: 0.85, // 85%
    highCpuUsage: 0.80, // 80%
    highErrorRate: 0.05, // 5%
    databaseSlowQuery: 1000, // 1 second
    aiServiceSlow: 3000, // 3 seconds
    throughputDropPercentage: 0.30 // 30% drop
  };

  /**
   * Enhanced API performance monitoring middleware
   */
  static apiPerformanceMiddleware() {
    return (req: Request, res: Response, next: NextFunction) => {
      const startTime = process.hrtime.bigint();

      // Generate unique request tracking ID
      const requestId = req.id || 'unknown';

      res.on('finish', () => {
        const endTime = process.hrtime.bigint();
        const duration = Number(endTime - startTime) / 1000000; // Convert to milliseconds

        // Key the metric by the MATCHED Express route pattern (already low-
        // cardinality: `/api/offenses/:id`). When no route matched (404s, vuln
        // scanners, path-probing, malformed agent/webhook URLs), `req.route` is
        // undefined and `req.path` is attacker-controlled high-cardinality text
        // that normalizeRoute cannot fully collapse — bucketing those into a
        // single `<unmatched>` key is what stops apiMetrics from growing without
        // bound over hours and OOMing a worker (the recordAPIMetrics LRU cap is
        // the second line of defense).
        const matchedRoute = (req as any).route?.path;
        const endpoint = matchedRoute
          ? `${req.method} ${this.normalizeRoute(matchedRoute)}`
          : `${req.method} <unmatched>`;
        const user = (req as any).user;
        const tenantId = (req as any).tenantId;

        // Store performance metrics (in-memory, cheap — always on; this is what
        // feeds the analytics dashboard and regression detector)
        this.recordAPIMetrics(endpoint, duration, res.statusCode);

        // File-transport logging is reserved for requests worth investigating:
        // slow ones and server errors. This middleware used to capture full V8
        // heap statistics twice per request (process.memoryUsage() at start and
        // finish — the "delta" was meaningless anyway with concurrent requests
        // and GC interleaved) and then write 1-3 winston JSON lines for EVERY
        // API call, adding measurable per-request overhead on exactly the hot
        // paths the monitor exists to protect.
        const isSlow = duration > this.thresholds.slowResponseTime;
        const isError = res.statusCode >= 500;
        if (isSlow || isError) {
          const performanceData = {
            requestId,
            endpoint,
            method: req.method,
            path: req.path,
            duration,
            statusCode: res.statusCode,
            requestSize: req.get('content-length') || 0,
            responseSize: res.get('content-length') || 0,
            userAgent: req.get('User-Agent'),
            tenantId,
            userId: user?.id,
            query: this.sanitizeQuery(req.query),
            operationType: this.isAIOperation(req.path) ? 'ai'
              : this.isDatabaseOperation(req.path) ? 'database' : 'api',
            timestamp: new Date().toISOString()
          };

          performanceLog(
            isSlow ? 'slow_api_request' : `api_${req.method}_${this.normalizeRoute(req.path)}`,
            duration,
            isSlow
              ? { ...performanceData, alertLevel: duration > this.thresholds.verySlowResponseTime ? 'critical' : 'warning' }
              : performanceData,
            user
          );

          // Check for performance issues (only slow/error requests can trigger
          // the slow-response alert anyway — the threshold is above `isSlow`)
          this.checkPerformanceAlerts(performanceData, tenantId);
        }
      });

      next();
    };
  }

  /**
   * Database operation performance tracking
   */
  static trackDatabaseOperation<T>(
    operation: string,
    table: string,
    queryFn: () => Promise<T>,
    context?: { tenantId?: string; userId?: string; metadata?: any }
  ): Promise<T> {
    const startTime = process.hrtime.bigint();
    
    return queryFn().then(result => {
      const endTime = process.hrtime.bigint();
      const duration = Number(endTime - startTime) / 1000000;
      
      const performanceData = {
        operation,
        table,
        duration,
        timestamp: new Date().toISOString(),
        ...context
      };
      
      performanceLog(`db_${operation}_${table}`, duration, performanceData);
      
      // Alert on slow database operations
      if (duration > this.thresholds.databaseSlowQuery) {
        this.triggerAlert({
          type: PerformanceAlertType.DATABASE_SLOW,
          severity: duration > this.thresholds.databaseSlowQuery * 3 ? 'critical' : 'high',
          message: `Slow database query detected: ${operation} on ${table}`,
          metrics: performanceData,
          threshold: this.thresholds.databaseSlowQuery,
          currentValue: duration,
          timestamp: new Date().toISOString(),
          tenantId: context?.tenantId,
          component: 'database'
        });
      }
      
      return result;
    }).catch(error => {
      const endTime = process.hrtime.bigint();
      const duration = Number(endTime - startTime) / 1000000;
      
      performanceLog(`db_error_${operation}_${table}`, duration, {
        operation,
        table,
        error: error instanceof Error ? error.message : String(error),
        duration,
        timestamp: new Date().toISOString(),
        ...context
      });
      
      throw error;
    });
  }

  /**
   * AI service operation performance tracking
   */
  static trackAIOperation<T>(
    operation: string,
    model: string,
    aiServiceFn: () => Promise<T>,
    context?: { tenantId?: string; userId?: string; metadata?: any }
  ): Promise<T> {
    const startTime = process.hrtime.bigint();
    
    return aiServiceFn().then(result => {
      const endTime = process.hrtime.bigint();
      const duration = Number(endTime - startTime) / 1000000;
      
      const performanceData = {
        operation,
        model,
        duration,
        timestamp: new Date().toISOString(),
        ...context
      };
      
      performanceLog(`ai_${operation}_${model}`, duration, performanceData);
      
      // Alert on slow AI operations
      if (duration > this.thresholds.aiServiceSlow) {
        this.triggerAlert({
          type: PerformanceAlertType.AI_SERVICE_SLOW,
          severity: duration > this.thresholds.aiServiceSlow * 2 ? 'critical' : 'high',
          message: `Slow AI service response: ${operation} using ${model}`,
          metrics: performanceData,
          threshold: this.thresholds.aiServiceSlow,
          currentValue: duration,
          timestamp: new Date().toISOString(),
          tenantId: context?.tenantId,
          component: 'ai_service'
        });
      }
      
      return result;
    }).catch(error => {
      const endTime = process.hrtime.bigint();
      const duration = Number(endTime - startTime) / 1000000;
      
      performanceLog(`ai_error_${operation}_${model}`, duration, {
        operation,
        model,
        error: error instanceof Error ? error.message : String(error),
        duration,
        timestamp: new Date().toISOString(),
        ...context
      });
      
      throw error;
    });
  }

  /**
   * System metrics collection and monitoring
   */
  static collectSystemMetrics(): SystemMetrics {
    const memoryUsage = process.memoryUsage();
    const totalMemory = os.totalmem();
    const freeMemory = os.freemem();
    const usedMemory = totalMemory - freeMemory;
    
    const metrics: SystemMetrics = {
      cpu: {
        usage: this.getCPUUsage(),
        cores: os.cpus().length,
        loadAverage: os.loadavg()
      },
      memory: {
        used: Math.round(usedMemory / 1024 / 1024), // MB
        available: Math.round(freeMemory / 1024 / 1024), // MB
        total: Math.round(totalMemory / 1024 / 1024), // MB
        usagePercentage: usedMemory / totalMemory
      },
      process: {
        heapUsed: Math.round(memoryUsage.heapUsed / 1024 / 1024), // MB
        heapTotal: Math.round(memoryUsage.heapTotal / 1024 / 1024), // MB
        external: Math.round(memoryUsage.external / 1024 / 1024), // MB
        rss: Math.round(memoryUsage.rss / 1024 / 1024), // MB
        uptime: Math.floor(process.uptime())
      },
      network: {
        activeConnections: 0 // This would require additional monitoring
      },
      timestamp: new Date().toISOString()
    };
    
    // Store metrics history (keep last 100 entries)
    this.systemMetricsHistory.push(metrics);
    if (this.systemMetricsHistory.length > 100) {
      this.systemMetricsHistory.shift();
    }
    
    // Log system metrics (duration=0: this is a snapshot, not an elapsed-time operation)
    performanceLog('system_metrics', 0, metrics);
    
    // Check for system performance alerts
    this.checkSystemAlerts(metrics);
    
    return metrics;
  }

  /**
   * Get comprehensive API performance analytics
   */
  static getAPIPerformanceAnalytics(): Map<string, APIPerformanceMetrics> {
    const analytics = new Map<string, APIPerformanceMetrics>();
    
    this.apiMetrics.forEach((responseTimes, endpoint) => {
      if (responseTimes.length === 0) return;
      
      const sorted = [...responseTimes].sort((a, b) => a - b);
      const sum = responseTimes.reduce((a, b) => a + b, 0);
      const errorCount = 0; // This would be tracked separately

      analytics.set(endpoint, {
        endpoint,
        method: endpoint.split(' ')[0],
        averageResponseTime: sum / responseTimes.length,
        // `sorted` is the same array as responseTimes, just ordered — its
        // first / last entries are the min / max. The prior `Math.min/max
        // (...responseTimes)` spread would have stack-overflowed once
        // responseTimes hit ~100 k entries on a busy endpoint.
        minResponseTime: sorted[0],
        maxResponseTime: sorted[sorted.length - 1],
        requestCount: responseTimes.length,
        errorCount,
        errorRate: errorCount / responseTimes.length,
        p50: this.getPercentile(sorted, 0.5),
        p90: this.getPercentile(sorted, 0.9),
        p95: this.getPercentile(sorted, 0.95),
        p99: this.getPercentile(sorted, 0.99),
        throughputPerMinute: responseTimes.length, // This would be calculated over time windows
        lastAccessed: new Date().toISOString()
      });
    });
    
    return analytics;
  }

  /**
   * Performance regression detection
   */
  static detectPerformanceRegressions(tenantId?: string): PerformanceAlert[] {
    const regressions: PerformanceAlert[] = [];
    
    // Compare current performance with historical baselines
    const currentMetrics = this.getAPIPerformanceAnalytics();
    
    currentMetrics.forEach((metrics, endpoint) => {
      // Simple regression detection - in production this would use more sophisticated algorithms
      if (metrics.averageResponseTime > this.thresholds.slowResponseTime * 1.5) {
        regressions.push({
          type: PerformanceAlertType.PERFORMANCE_REGRESSION,
          severity: 'high',
          message: `Performance regression detected for ${endpoint}`,
          metrics: metrics,
          threshold: this.thresholds.slowResponseTime,
          currentValue: metrics.averageResponseTime,
          timestamp: new Date().toISOString(),
          tenantId,
          component: 'api_regression_detector'
        });
      }
    });
    
    return regressions;
  }

  /**
   * Real-time performance dashboard data
   */
  static getDashboardMetrics(tenantId?: string) {
    const currentSystemMetrics = this.collectSystemMetrics();
    const apiAnalytics = this.getAPIPerformanceAnalytics();
    const recentAlerts = this.getRecentAlerts(24 * 60 * 60 * 1000); // Last 24 hours
    
    return {
      system: currentSystemMetrics,
      api: {
        totalEndpoints: apiAnalytics.size,
        averageResponseTime: this.calculateOverallAverageResponseTime(apiAnalytics),
        requestsPerMinute: this.calculateRequestsPerMinute(apiAnalytics),
        errorRate: this.calculateOverallErrorRate(apiAnalytics),
        slowestEndpoints: this.getSlowestEndpoints(apiAnalytics, 5)
      },
      alerts: {
        total: recentAlerts.length,
        critical: recentAlerts.filter(a => a.severity === 'critical').length,
        high: recentAlerts.filter(a => a.severity === 'high').length,
        recent: recentAlerts.slice(0, 10)
      },
      trends: {
        systemMetrics: this.systemMetricsHistory.slice(-24), // Last 24 data points
        responseTimeHistory: this.getResponseTimeHistory()
      },
      timestamp: new Date().toISOString()
    };
  }

  /**
   * Performance alert management
   */
  static onAlert(callback: (alert: PerformanceAlert) => void): void {
    this.alertCallbacks.push(callback);
  }

  static triggerAlert(alert: PerformanceAlert): void {
    this.performanceAlerts.push(alert);
    
    // Keep only last 1000 alerts
    if (this.performanceAlerts.length > 1000) {
      this.performanceAlerts.shift();
    }
    
    // Log the alert
    performanceLog('performance_alert', 0, alert);
    
    // Trigger callbacks
    this.alertCallbacks.forEach(callback => {
      try {
        callback(alert);
      } catch (error) {
        perfLog.error(`Error in performance alert callback: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
      }
    });
  }

  /**
   * Custom business logic performance tracking
   */
  static trackCustomOperation<T>(
    operationName: string,
    operationFn: () => Promise<T>,
    context?: {
      tenantId?: string;
      userId?: string;
      metadata?: any;
      component?: string;
      alertThreshold?: number;
    }
  ): Promise<T> {
    const startTime = process.hrtime.bigint();
    
    return operationFn().then(result => {
      const endTime = process.hrtime.bigint();
      const duration = Number(endTime - startTime) / 1000000;
      
      const performanceData = {
        operation: operationName,
        duration,
        timestamp: new Date().toISOString(),
        component: context?.component || 'custom',
        ...context
      };
      
      performanceLog(`custom_${operationName}`, duration, performanceData);
      
      // Check custom alert threshold
      if (context?.alertThreshold && duration > context.alertThreshold) {
        this.triggerAlert({
          type: PerformanceAlertType.SLOW_RESPONSE,
          severity: duration > context.alertThreshold * 2 ? 'high' : 'medium',
          message: `Custom operation ${operationName} exceeded performance threshold`,
          metrics: performanceData,
          threshold: context.alertThreshold,
          currentValue: duration,
          timestamp: new Date().toISOString(),
          tenantId: context?.tenantId,
          component: context?.component || 'custom'
        });
      }
      
      return result;
    }).catch(error => {
      const endTime = process.hrtime.bigint();
      const duration = Number(endTime - startTime) / 1000000;
      
      performanceLog(`custom_error_${operationName}`, duration, {
        operation: operationName,
        error: error instanceof Error ? error.message : String(error),
        duration,
        timestamp: new Date().toISOString(),
        component: context?.component || 'custom',
        ...context
      });
      
      throw error;
    });
  }

  /**
   * Private helper methods
   */
  private static recordAPIMetrics(endpoint: string, duration: number, statusCode: number): void {
    let metrics = this.apiMetrics.get(endpoint);
    if (metrics === undefined) {
      // New endpoint key. Bound the key-space before inserting: if we're at the
      // cap, evict the least-recently-used endpoint (Map preserves insertion
      // order, and we re-insert on every record below, so the first key is the
      // stalest). This makes an unmatched-route flood impossible to leak.
      if (this.apiMetrics.size >= this.MAX_TRACKED_ENDPOINTS) {
        const oldest = this.apiMetrics.keys().next().value;
        if (oldest !== undefined) this.apiMetrics.delete(oldest);
      }
      metrics = [];
      this.apiMetrics.set(endpoint, metrics);
    } else {
      // Refresh LRU recency: delete + re-set moves this key to the newest slot.
      this.apiMetrics.delete(endpoint);
      this.apiMetrics.set(endpoint, metrics);
    }

    metrics.push(duration);

    // Keep only last 1000 measurements per endpoint
    if (metrics.length > 1000) {
      metrics.shift();
    }
  }

  private static normalizeRoute(path: unknown): string {
    // req.route?.path can be a string, RegExp, or array of either in Express 5,
    // and falls back to req.path (string) when route is undefined. Coerce
    // anything non-string to string before the regex replacements run.
    const p = typeof path === 'string'
      ? path
      : Array.isArray(path)
        ? path.map(String).join(',')
        : path == null
          ? ''
          : String(path);
    return p
      .replace(/\/\d+/g, '/:id')
      .replace(/\/[a-f0-9-]{36}/g, '/:uuid')
      .replace(/\/[a-f0-9-]{32}/g, '/:hash');
  }

  private static sanitizeQuery(query: any): any {
    const sanitized = { ...query };
    const sensitiveParams = ['password', 'token', 'api_key', 'secret'];
    
    Object.keys(sanitized).forEach(key => {
      if (sensitiveParams.some(param => key.toLowerCase().includes(param))) {
        sanitized[key] = '[REDACTED]';
      }
    });
    
    return sanitized;
  }

  private static isDatabaseOperation(path: string): boolean {
    return path.includes('/api/') && (
      path.includes('/offenses') ||
      path.includes('/iocs') ||
      path.includes('/users') ||
      path.includes('/tenants') ||
      path.includes('/logs') ||
      path.includes('/files')
    );
  }

  private static isAIOperation(path: string): boolean {
    return path.includes('/ai') || 
           path.includes('/search') || 
           path.includes('/analysis') ||
           path.includes('/models');
  }

  private static getCPUUsage(): number {
    // Simple CPU usage calculation - in production this would be more sophisticated
    const loadAvg = os.loadavg()[0];
    const numCPUs = os.cpus().length;
    return Math.min(loadAvg / numCPUs, 1.0);
  }

  /** When each endpoint last answered very slowly, newest last. Bounded: old endpoints are dropped. */
  private static verySlowSeen = new Map<string, number[]>();
  /** How many very slow answers from one endpoint inside the debounce window count as a pattern. */
  static readonly VERY_SLOW_REPEATS = 3;

  /**
   * How serious one very slow answer is, given the ones before it.
   *
   * ONE SLOW PAGE IS NOT AN INCIDENT. Every answer over five seconds used to be
   * raised as `critical`, and a critical alert is persisted and opens an
   * offense — so the first load of Log Management after a restart, with cold
   * caches, put "System Performance: Very slow API response" at the top of the
   * analysts' queue beside the brute-force attempts. A single one is now
   * `medium` (recorded, not queued). The third from the same endpoint inside
   * five minutes is `high`: that is a server in trouble, said once per window.
   * Returns null when a pattern was already reported and nothing new is owed.
   */
  static verySlowSeverity(endpoint: string, now: number = Date.now()): 'medium' | 'high' | null {
    const windowMs = this.ALERT_DEBOUNCE_MS;
    const seen = (this.verySlowSeen.get(endpoint) ?? []).filter((t) => now - t < windowMs);
    seen.push(now);
    if (this.verySlowSeen.size > 500 && !this.verySlowSeen.has(endpoint)) {
      const oldest = this.verySlowSeen.keys().next().value;
      if (oldest !== undefined) this.verySlowSeen.delete(oldest);
    }
    this.verySlowSeen.set(endpoint, seen);
    if (seen.length < this.VERY_SLOW_REPEATS) return 'medium';
    const key = `${PerformanceAlertType.SLOW_RESPONSE}:${endpoint}`;
    const last = this.alertLastFired.get(key);
    if (last !== undefined && now - last < windowMs) return null;
    this.alertLastFired.set(key, now);
    return 'high';
  }

  /**
   * How long an answer from this endpoint may take before it is "very slow".
   *
   * A SEARCH THE ANALYST ASKED FOR IS WORK, NOT A FAULT. An exact grouping over
   * 436,430 rows by a field a `rex` extracts takes about eight seconds
   * (exqlSlicedAggregate.ts, bounded at sixty), and every one of them raised
   * "System Performance: Very slow API response: POST /exql/execute" — an
   * alert about the server, for doing what it was asked. The search endpoints
   * get the search's own bound plus a margin; everything else keeps five seconds.
   */
  static verySlowThresholdFor(endpoint: string): number {
    return /\/(?:exql\/(?:execute|export)|logs\/ai-search|logs\/search|hunt\/run)\b/.test(endpoint) ? 75_000 : this.thresholds.verySlowResponseTime;
  }

  private static checkPerformanceAlerts(performanceData: any, tenantId?: string): void {
    // Check for slow response
    if (performanceData.duration > this.verySlowThresholdFor(String(performanceData.endpoint))) {
      const severity = this.verySlowSeverity(String(performanceData.endpoint));
      if (!severity) return;
      this.triggerAlert({
        type: PerformanceAlertType.SLOW_RESPONSE,
        severity,
        message: `Very slow API response: ${performanceData.endpoint}`,
        metrics: performanceData,
        threshold: this.thresholds.verySlowResponseTime,
        currentValue: performanceData.duration,
        timestamp: new Date().toISOString(),
        tenantId,
        component: 'api_monitor'
      });
    }
  }

  private static checkSystemAlerts(metrics: SystemMetrics): void {
    const now = Date.now();

    // Memory usage alert (debounced: max once per ALERT_DEBOUNCE_MS)
    if (metrics.memory.usagePercentage > this.thresholds.highMemoryUsage) {
      const key = PerformanceAlertType.MEMORY_USAGE_HIGH;
      if (!this.alertLastFired.has(key) || now - this.alertLastFired.get(key)! > this.ALERT_DEBOUNCE_MS) {
        this.alertLastFired.set(key, now);
        this.triggerAlert({
          type: key,
          severity: metrics.memory.usagePercentage > 0.95 ? 'critical' : 'high',
          message: `High memory usage detected: ${(metrics.memory.usagePercentage * 100).toFixed(1)}%`,
          metrics,
          threshold: this.thresholds.highMemoryUsage,
          currentValue: metrics.memory.usagePercentage,
          timestamp: new Date().toISOString(),
          component: 'system_monitor'
        });
      }
    }

    // CPU usage alert (debounced: max once per ALERT_DEBOUNCE_MS)
    if (metrics.cpu.usage > this.thresholds.highCpuUsage) {
      const key = PerformanceAlertType.CPU_USAGE_HIGH;
      if (!this.alertLastFired.has(key) || now - this.alertLastFired.get(key)! > this.ALERT_DEBOUNCE_MS) {
        this.alertLastFired.set(key, now);
        this.triggerAlert({
          type: key,
          severity: metrics.cpu.usage > 0.95 ? 'critical' : 'high',
          message: `High CPU usage detected: ${(metrics.cpu.usage * 100).toFixed(1)}%`,
          metrics,
          threshold: this.thresholds.highCpuUsage,
          currentValue: metrics.cpu.usage,
          timestamp: new Date().toISOString(),
          component: 'system_monitor'
        });
      }
    }
  }

  private static getPercentile(sortedArray: number[], percentile: number): number {
    if (sortedArray.length === 0) return 0;
    // Nearest-rank (PERCENTILE_DISC) percentile: the smallest observed value at
    // or above which `percentile` of the samples fall — 0-based index
    // ceil(p*n) - 1, clamped to [0, n-1]. The old `Math.floor(n * p)` overshot
    // by one rank: for p90 over 10 samples it returned index 9 (the MAXIMUM)
    // instead of index 8 (the 90th-percentile value), and p50 returned the 6th
    // of 10 rather than the 5th — systematically INFLATING every latency
    // percentile (p50/p90/p95/p99) reported on the API performance dashboard.
    const index = Math.min(
      sortedArray.length - 1,
      Math.max(0, Math.ceil(sortedArray.length * percentile) - 1),
    );
    return sortedArray[index] ?? 0;
  }

  private static getRecentAlerts(timeWindowMs: number): PerformanceAlert[] {
    const cutoff = Date.now() - timeWindowMs;
    return this.performanceAlerts.filter(alert => 
      new Date(alert.timestamp).getTime() > cutoff
    );
  }

  private static calculateOverallAverageResponseTime(analytics: Map<string, APIPerformanceMetrics>): number {
    let totalTime = 0;
    let totalRequests = 0;
    
    analytics.forEach(metrics => {
      totalTime += metrics.averageResponseTime * metrics.requestCount;
      totalRequests += metrics.requestCount;
    });
    
    return totalRequests > 0 ? totalTime / totalRequests : 0;
  }

  private static calculateRequestsPerMinute(analytics: Map<string, APIPerformanceMetrics>): number {
    let totalRequests = 0;
    analytics.forEach(metrics => {
      totalRequests += metrics.throughputPerMinute;
    });
    return totalRequests;
  }

  private static calculateOverallErrorRate(analytics: Map<string, APIPerformanceMetrics>): number {
    let totalErrors = 0;
    let totalRequests = 0;
    
    analytics.forEach(metrics => {
      totalErrors += metrics.errorCount;
      totalRequests += metrics.requestCount;
    });
    
    return totalRequests > 0 ? totalErrors / totalRequests : 0;
  }

  private static getSlowestEndpoints(analytics: Map<string, APIPerformanceMetrics>, limit: number): APIPerformanceMetrics[] {
    return Array.from(analytics.values())
      .sort((a, b) => b.averageResponseTime - a.averageResponseTime)
      .slice(0, limit);
  }

  private static getResponseTimeHistory(): { endpoint: string; history: number[] }[] {
    const history: { endpoint: string; history: number[] }[] = [];
    
    this.apiMetrics.forEach((responseTimes, endpoint) => {
      history.push({
        endpoint,
        history: responseTimes.slice(-24) // Last 24 measurements
      });
    });
    
    return history;
  }
}

// Performance monitoring initialization
export function initializePerformanceMonitoring(workerId?: number) {
  // Collect in-memory metrics every minute (all workers)
  setInterval(() => {
    PerformanceMonitor.collectSystemMetrics();
  }, 60000).unref();

  // No periodic regression sweep: detectPerformanceRegressions() only BUILDS a
  // list — it never alerted or persisted anything — so the 5-minute interval
  // copied and sorted up to 2000 endpoints x 1000 samples on every worker for
  // nothing. GET /api/performance/regressions computes it on demand.

  // Alert handler — log warning (DB persistence is handled by initSystemMetricsPersistence in index.ts)
  PerformanceMonitor.onAlert((alert) => {
    perfLog.warn(`Performance Alert [${alert.severity}]: ${alert.message}`);
  });
}

/**
 * Called from index.ts on leader worker only (worker 1 or non-cluster).
 * Persists system metrics aggregates and performance alerts to the DB.
 * Receives db/storage/schema as arguments to avoid dynamic-import issues in the bundle.
 */
// System-metrics persistence is a cluster-wide singleton started via onBecomeLeader.
// persistSystemMetrics APPENDS non-idempotent per-tenant rows, so on leader demotion/
// failover the ex-leader MUST stop — otherwise it and the new leader both append
// (split-brain double-write) and a leader→follower→leader flap stacks intervals.
let _smpTimeout: ReturnType<typeof setTimeout> | null = null;
let _smpInterval: ReturnType<typeof setInterval> | null = null;
let _smpPruneInterval: ReturnType<typeof setInterval> | null = null;
/** Days of system_metrics / system_health_metrics history kept (pruned hourly). */
const SYSTEM_METRICS_RETENTION_DAYS = 30;
let _smpActive = false;
let _smpHandlerRegistered = false;

/** Stop the singleton system-metrics persistence (called on losing leadership). */
export function stopSystemMetricsPersistence(): void {
  _smpActive = false;
  if (_smpTimeout) { clearTimeout(_smpTimeout); _smpTimeout = null; }
  if (_smpInterval) { clearInterval(_smpInterval); _smpInterval = null; }
  if (_smpPruneInterval) { clearInterval(_smpPruneInterval); _smpPruneInterval = null; }
}

export function initSystemMetricsPersistence(deps: {
  db: any;
  storage: any;
  schema: any;
  sql: any;
}) {
  const { db, storage, schema, sql } = deps;

  async function persistSystemMetrics() {
    try {
      const allTenants = await db.select({ id: schema.tenants.id }).from(schema.tenants);
      if (allTenants.length === 0) return;

      // Single grouped query instead of N per-tenant queries.
      // Bind as a PG array literal explicitly. Earlier attempts to pass the
      // JS string[] through drizzle's sql template were serialized as a
      // scalar (PG saw `tenant_id = ANY('uuid-1')`) which still threw a
      // type mismatch error every 5 minutes. Building the array literal
      // ourselves and casting it to text[] is the reliable shape.
      const tenantIds = allTenants.map((t: { id: string }) => t.id);
      // Tenant IDs are UUIDs but defensively quote+escape in case schema changes.
      const arrayLit = '{' + tenantIds.map((t: string) => `"${t.replace(/"/g, '\\"')}"`).join(',') + '}';
      const alertCounts = await db.execute(sql`
        SELECT
          tenant_id,
          COUNT(*) FILTER (WHERE status NOT IN ('resolved','closed')) AS open_alerts,
          COUNT(*) FILTER (WHERE severity = 'critical' AND status NOT IN ('resolved','closed')) AS critical_alerts
        FROM alerts
        WHERE tenant_id = ANY(${arrayLit}::text[])
        GROUP BY tenant_id
      `);
      const countsByTenant = new Map<string, any>();
      for (const r of ((alertCounts?.rows ?? alertCounts) as any[])) {
        countsByTenant.set(r.tenant_id, r);
      }

      // logs_processed must count LOGS, not alerts. The old query aliased an
      // alerts-created-in-24h count as `logs_24h` and wrote it into
      // system_metrics.logs_processed, so a tenant ingesting 5M logs/day that
      // raised 40 alerts reported "40" logs processed — off by ~5 orders of
      // magnitude. Sum the hourly rollup (indexed by tenant+bucket, continuously
      // maintained by rollupRefresher) instead of a full COUNT(*) over
      // security_logs every 5 minutes.
      const logCounts = await db.execute(sql`
        SELECT tenant_id, COALESCE(SUM(count), 0)::bigint AS logs_24h
        FROM log_rollup_hourly
        WHERE tenant_id = ANY(${arrayLit}::text[])
          AND hour_bucket > NOW() - INTERVAL '24 hours'
        GROUP BY tenant_id
      `);
      const logsByTenant = new Map<string, number>();
      for (const r of ((logCounts?.rows ?? logCounts) as any[])) {
        logsByTenant.set(r.tenant_id, Number(r.logs_24h ?? 0));
      }

      // Batch insert all tenant metrics in one statement
      const metricsRows = allTenants.map((tenant: { id: string }) => {
        const r = countsByTenant.get(tenant.id) ?? {};
        return {
          tenantId: tenant.id,
          threatsDetected: Number(r.open_alerts ?? 0),
          logsProcessed: logsByTenant.get(tenant.id) ?? 0,
          securityInsights: 0,
          criticalAlerts: Number(r.critical_alerts ?? 0),
          averageThreatScore: '0',
        };
      });
      await db.insert(schema.systemMetrics).values(metricsRows);

      // System health snapshots (global)
      const sys = PerformanceMonitor.collectSystemMetrics();
      const components = [
        {
          component: 'api_server' as const,
          cpuPercent: sys.cpu.usage * 100,
          memoryPercent: sys.memory.usagePercentage * 100,
          status: (sys.cpu.usage > 0.9 || sys.memory.usagePercentage > 0.9 ? 'degraded' : 'healthy') as 'healthy' | 'degraded',
          statusMessage: `CPU ${(sys.cpu.usage * 100).toFixed(1)}% | Mem ${(sys.memory.usagePercentage * 100).toFixed(1)}%`,
        },
        {
          component: 'database' as const,
          cpuPercent: 0,
          memoryPercent: 0,
          status: 'healthy' as const,
          statusMessage: 'Connected',
        },
      ];
      for (const comp of components) {
        await db.insert(schema.systemHealthMetrics).values(comp);
      }
    } catch (err: any) {
      perfLog.warn(`System metrics persistence failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
    }
  }

  async function pruneSystemMetrics() {
    try {
      const cutoff = new Date(Date.now() - SYSTEM_METRICS_RETENTION_DAYS * 86_400_000);
      // Batched so a first prune on a years-old table is not one giant DELETE
      // holding locks; the hourly cadence catches up over a few runs.
      const m: any = await db.execute(sql`
        DELETE FROM system_metrics WHERE id IN (
          SELECT id FROM system_metrics WHERE recorded_at < ${cutoff} LIMIT 50000
        )`);
      const h: any = await db.execute(sql`
        DELETE FROM system_health_metrics WHERE id IN (
          SELECT id FROM system_health_metrics WHERE recorded_at < ${cutoff} LIMIT 50000
        )`);
      const removed = Number(m?.rowCount ?? 0) + Number(h?.rowCount ?? 0);
      if (removed > 0) perfLog.info(`Pruned ${removed} system metric row(s) older than ${SYSTEM_METRICS_RETENTION_DAYS} days`);
    } catch (err: any) {
      perfLog.warn(`System metrics prune failed: ${err?.message ?? String(err)}`);
    }
  }

  async function persistAiModelHealth() {
    try {
      const { aiLoadBalancer } = await import('../aiLoadBalancer');
      const modelHealth = aiLoadBalancer.getModelHealth();
      if (!modelHealth || modelHealth.length === 0) return;

      for (const health of modelHealth) {
        const modelId = (health as any).modelId;
        if (!modelId) continue;
        const successCount = (health as any).successCount ?? 0;
        const errorCount = (health as any).errorCount ?? 0;
        const total = successCount + errorCount;
        const uptime = total > 0 ? (successCount / total) * 100 : 100;

        const row = {
          modelId,
          status: (health as any).isHealthy && !(health as any).circuitOpen
            ? 'active'
            : (health as any).circuitOpen ? 'error' : 'inactive',
          lastHealthCheck: new Date(),
          responseTime: Math.round((health as any).avgLatency ?? 0),
          errorCount,
          successCount,
          lastError: (health as any).lastError ?? null,
          uptime: Number(uptime.toFixed(2)),
          processingRate: (health as any).requestCount ?? 0,
        };

        // Upsert using the unique index on model_id
        await db.insert(schema.aiModelStatus)
          .values(row as any)
          .onConflictDoUpdate({
            target: schema.aiModelStatus.modelId,
            set: { ...row, updatedAt: new Date() } as any,
          });
      }
    } catch (err: any) {
      perfLog.warn(`AI model health persistence failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
    }
  }

  // Persist critical/high performance alerts to the SIEM alerts table. PerformanceMonitor
  // has no off(), so register this exactly once and gate it on _smpActive — a demoted
  // leader then stops persisting alerts without leaving a dangling listener (and re-init
  // never stacks duplicate handlers).
  if (!_smpHandlerRegistered) {
    _smpHandlerRegistered = true;
    PerformanceMonitor.onAlert(async (alert) => {
      if (!_smpActive) return;
      if (alert.severity !== 'critical' && alert.severity !== 'high') return;
      if (!alert.tenantId) return;
      try {
        await db.insert(schema.alerts).values({
          // alerts.tenantId is NOT NULL; omitting it (despite the guard above proving
          // it's present) made every performance-alert INSERT throw a NOT-NULL violation
          // that the catch swallowed — so this whole persist-to-SIEM feature was dead.
          tenantId: alert.tenantId,
          title: `System Performance: ${alert.message}`,
          description: `Component: ${alert.component ?? 'system'}. Threshold: ${alert.threshold}, Current: ${alert.currentValue?.toFixed?.(2) ?? alert.currentValue}. Detected at ${alert.timestamp}.`,
          severity: alert.severity,
          category: 'other',
          status: 'new',
          sourceLogIds: [],
        });
      } catch (err: any) {
        perfLog.warn(`Failed to persist performance alert to DB: ${err?.message ?? String(err)}`, { stack: err?.stack });
      }
    });
  }

  // (Re)start the periodic persistence. Clear any prior timers first so a
  // leader→follower→leader flap can't stack two intervals on this process.
  stopSystemMetricsPersistence();
  _smpActive = true;
  _smpTimeout = setTimeout(() => { void persistSystemMetrics().catch((e: any) => perfLog.warn(`system metrics persist failed: ${e?.message ?? String(e)}`)); void persistAiModelHealth().catch((e: any) => perfLog.warn(`AI model health persist failed: ${e?.message ?? String(e)}`)); }, 15_000);
  _smpTimeout.unref?.();
  _smpInterval = setInterval(() => { void persistSystemMetrics().catch((e: any) => perfLog.warn(`system metrics persist failed: ${e?.message ?? String(e)}`)); void persistAiModelHealth().catch((e: any) => perfLog.warn(`AI model health persist failed: ${e?.message ?? String(e)}`)); }, 5 * 60 * 1000);
  // system_metrics / system_health_metrics had NO retention: one row per tenant
  // plus two health rows every 5 minutes, forever (a thousand tenants is ~100M
  // rows a year). Prune hourly; the dashboards read the last few hours.
  _smpPruneInterval = setInterval(() => { void pruneSystemMetrics().catch((e: any) => perfLog.warn(`system metrics prune failed: ${e?.message ?? String(e)}`)); }, 60 * 60 * 1000);
  _smpPruneInterval.unref();
  _smpInterval.unref?.();
}

export default PerformanceMonitor;