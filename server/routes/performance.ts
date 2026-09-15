/**
 * Performance — query and ingest timing the console graphs. *
 * Lifted verbatim out of server/routes.ts as part of splitting that file, and
 * registered at exactly the position the block occupied so Express matching
 * order is unchanged. tests/route-inventory-stable.test.ts proves it: a
 * behaviour-preserving extraction produces NO diff in the recorded table.
 */
import type { Express } from "express";
import { isAuthenticated } from "../auth";
import { PerformanceMonitor } from "../middleware/performance-monitoring";
import { requireAdmin, requireSuperAdmin } from "../rbac";
import { apiLimiter, enforceTenantIsolation } from "../security";
import { createChildLogger } from "../logger";

const routeLog = createChildLogger("routes:performance");

export function registerPerformanceRoutes(app: Express): void {

// Get comprehensive performance dashboard metrics
// PLATFORM scope. getDashboardMetrics() accepts a tenantId and does not use
// it: the payload is collectSystemMetrics() (host CPU, load average, memory),
// getAPIPerformanceAnalytics() (every endpoint on the node, every tenant's
// traffic) and getRecentAlerts() (global). Passing the tenant made it read as
// scoped when nothing scoped it, so the argument is gone too (v82-auth-001).
app.get("/api/performance/dashboard", isAuthenticated, apiLimiter, requireAdmin, enforceTenantIsolation, async (req, res) => {
  try {
    const dashboardMetrics = PerformanceMonitor.getDashboardMetrics();
    res.json(dashboardMetrics);
  } catch (error: any) {
    routeLog.error(`GET /api/performance/dashboard failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch dashboard metrics" });
  }
});

// Get API performance analytics — PLATFORM scope: per-endpoint timing for the
// whole node, across every tenant's traffic, with no tenant partition
// available (v82-auth-001).
app.get("/api/performance/api", isAuthenticated, apiLimiter, requireAdmin, enforceTenantIsolation, async (req, res) => {
  try {
    const apiAnalytics = PerformanceMonitor.getAPIPerformanceAnalytics();
    const analyticsArray = Array.from(apiAnalytics.entries()).map(([endpointKey, metrics]) => ({
      endpointKey,
      ...metrics
    }));
    res.json(analyticsArray);
  } catch (error: any) {
    routeLog.error(`GET /api/performance/api failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch API performance analytics" });
  }
});

// Get system metrics with detailed performance information — superadmin only
// (leaks infra details). The inline role comparison this used to carry was
// correct, but a duplicated check is invisible to an audit of middleware
// chains; requireSuperAdmin reads the same DB-backed session role.
app.get("/api/performance/system", isAuthenticated, apiLimiter, requireSuperAdmin, async (req: any, res) => {
  try {
    const systemMetrics = PerformanceMonitor.collectSystemMetrics();
    res.json(systemMetrics);
  } catch (error: any) {
    routeLog.error(`GET /api/performance/system failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to collect system metrics" });
  }
});

// Get performance alerts
// PLATFORM scope: `alerts` here is getRecentAlerts(), the node's global alert
// buffer. getDashboardMetrics ignores the tenant argument, so this was never
// tenant-filtered despite reading req.tenantId (v82-auth-001).
app.get("/api/performance/alerts", isAuthenticated, apiLimiter, requireAdmin, enforceTenantIsolation, async (req, res) => {
  try {
    const { timeWindow } = req.query;
    const rawTimeWindow = timeWindow ? parseInt(timeWindow as string) : NaN;
    // Clamp timeWindow to 1–10080 minutes (1 minute to 7 days); default 1440 minutes (24h)
    const timeWindowMin = (!isNaN(rawTimeWindow) && rawTimeWindow > 0) ? Math.min(rawTimeWindow, 10080) : 1440;
    const timeWindowMs = timeWindowMin * 60 * 1000;
    
    const dashboardMetrics = PerformanceMonitor.getDashboardMetrics();
    const alerts = dashboardMetrics.alerts;
    
    res.json({
      alerts: alerts.recent,
      summary: {
        total: alerts.total,
        critical: alerts.critical,
        high: alerts.high,
        timeWindow: `${timeWindowMs / (60 * 1000)} minutes`
      }
    });
  } catch (error: any) {
    routeLog.error(`GET /api/performance/alerts failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch performance alerts" });
  }
});

// Detect performance regressions — PLATFORM scope. detectPerformanceRegressions
// walks getAPIPerformanceAnalytics(), the node-wide map, and STAMPS the
// caller's tenantId onto each result. Nothing filters by it, so the output was
// every tenant's slow endpoints labelled as this tenant's — worse than
// unfiltered, because it presented platform data as tenant data
// (v82-auth-001). Admin-only, and the tenant stamp is gone.
app.get("/api/performance/regressions", isAuthenticated, apiLimiter, requireAdmin, enforceTenantIsolation, async (req, res) => {
  try {
    const regressions = PerformanceMonitor.detectPerformanceRegressions();
    res.json({
      regressions,
      count: regressions.length,
      timestamp: new Date().toISOString()
    });
  } catch (error: any) {
    routeLog.error(`GET /api/performance/regressions failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to detect performance regressions" });
  }
});
}
