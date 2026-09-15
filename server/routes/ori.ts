/**
 * ORI — the operational readiness index surface. *
 * Lifted verbatim out of server/routes.ts as part of splitting that file, and
 * registered at exactly the position the block occupied so Express matching
 * order is unchanged. tests/route-inventory-stable.test.ts proves it: a
 * behaviour-preserving extraction produces NO diff in the recorded table.
 */
import type { Express } from "express";
import { isAuthenticated } from "../auth";
import { OriService } from "../oriService";
import { requireAdmin, requireAnalyst } from "../rbac";
import { SecurityEvents, apiLimiter, auditLog, enforceTenantIsolation } from "../security";
import { storage } from "../storage";
import { createChildLogger } from "../logger";

const routeLog = createChildLogger("routes:ori");

export function registerOriRoutes(app: Express): void {
const oriService = new OriService(storage);

// Configure Ori.co API access for tenant
app.post("/api/ori/configure", isAuthenticated, apiLimiter, requireAdmin, enforceTenantIsolation, async (req, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const { apiToken, projectId } = req.body;
    
    if (!apiToken) {
      return res.status(400).json({ message: "API token is required" });
    }

    await oriService.configureOriAccess(tenantId, apiToken, projectId);
    
    // Security audit log
    auditLog(SecurityEvents.CONFIGURATION_CHANGE, { 
      action: "ori_configuration",
      tenantId 
    }, req);

    res.json({ message: "Ori.co access configured successfully" });
  } catch (error: any) {
    routeLog.error(`Ori operation failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(400).json({ message: "Operation failed" });
  }
});

// Get available GPU instance types
app.get("/api/ori/instance-types", isAuthenticated, apiLimiter, enforceTenantIsolation, async (req, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const region = req.query.region as string || "us-east-1";
    
    const instanceTypes = await oriService.getAvailableInstanceTypes(tenantId, region);
    res.json(instanceTypes);
  } catch (error: any) {
    routeLog.error(`GET /api/ori/instance-types failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch instance types" });
  }
});

// Deploy GPU instance for AI model testing
app.post("/api/ori/deploy", isAuthenticated, apiLimiter, requireAdmin, enforceTenantIsolation, async (req, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const { modelId, instanceType, gpuCount, region, modelConfig } = req.body;

    if (!modelId || !instanceType) {
      return res.status(400).json({ message: "Model ID and instance type are required" });
    }

    const instanceId = await oriService.deployInstance(tenantId, modelId, {
      instanceType,
      gpuCount: gpuCount || 1,
      region: region || "us-east-1",
      modelConfig,
    });

    // Security audit log
    auditLog(SecurityEvents.DEPLOYMENT_ACTION, { 
      action: "ori_gpu_deploy",
      instanceType,
      modelId,
      tenantId 
    }, req);

    res.status(201).json({ instanceId, message: "GPU instance deployment started" });
  } catch (error: any) {
    routeLog.error(`Ori operation failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(400).json({ message: "Operation failed" });
  }
});

// Get instance status
app.get("/api/ori/instances/:instanceId", isAuthenticated, apiLimiter, enforceTenantIsolation, async (req, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const { instanceId } = req.params;

    const status = await oriService.getInstanceStatus(tenantId, instanceId);
    if (!status) {
      return res.status(404).json({ message: "Instance not found" });
    }

    res.json(status);
  } catch (error: any) {
    routeLog.error(`GET /api/ori/instances/:instanceId failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to get instance status" });
  }
});

// Pause instance
app.post("/api/ori/instances/:instanceId/pause", isAuthenticated, apiLimiter, requireAnalyst, enforceTenantIsolation, async (req, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const { instanceId } = req.params;

    await oriService.pauseInstance(tenantId, instanceId);
    
    // Security audit log
    auditLog(SecurityEvents.DEPLOYMENT_ACTION, { 
      action: "ori_gpu_pause",
      instanceId,
      tenantId 
    }, req);

    res.json({ message: "Instance paused successfully" });
  } catch (error: any) {
    routeLog.error(`Ori operation failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(400).json({ message: "Operation failed" });
  }
});

// Resume instance
app.post("/api/ori/instances/:instanceId/resume", isAuthenticated, apiLimiter, requireAnalyst, enforceTenantIsolation, async (req, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const { instanceId } = req.params;

    await oriService.resumeInstance(tenantId, instanceId);
    
    // Security audit log
    auditLog(SecurityEvents.DEPLOYMENT_ACTION, { 
      action: "ori_gpu_resume",
      instanceId,
      tenantId 
    }, req);

    res.json({ message: "Instance resumed successfully" });
  } catch (error: any) {
    routeLog.error(`Ori operation failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(400).json({ message: "Operation failed" });
  }
});

// Terminate instance
app.delete("/api/ori/instances/:instanceId", isAuthenticated, apiLimiter, requireAnalyst, enforceTenantIsolation, async (req, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const { instanceId } = req.params;

    await oriService.terminateInstance(tenantId, instanceId);
    
    // Security audit log
    auditLog(SecurityEvents.DEPLOYMENT_ACTION, { 
      action: "ori_gpu_terminate",
      instanceId,
      tenantId 
    }, req);

    res.json({ message: "Instance terminated successfully" });
  } catch (error: any) {
    routeLog.error(`Ori operation failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(400).json({ message: "Operation failed" });
  }
});


// Get cost summary
app.get("/api/ori/cost-summary", isAuthenticated, apiLimiter, enforceTenantIsolation, async (req, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const costSummary = await oriService.getCostSummary(tenantId);
    res.json(costSummary);
  } catch (error: any) {
    routeLog.error(`GET /api/ori/cost-summary failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to get cost summary" });
  }
});
}
