/**
 * SOAR playbooks — the response automations a rule or an analyst can trigger. *
 * Lifted verbatim out of server/routes.ts as part of splitting that file, and
 * registered at exactly the position the block occupied so Express matching
 * order is unchanged. tests/route-inventory-stable.test.ts proves it: a
 * behaviour-preserving extraction produces NO diff in the recorded table.
 */
import type { Express } from "express";
import { isAuthenticated } from "../auth";
import { requireContentDev, requirePermission } from "../rbac";
import { apiLimiter, assertTenantAccess, enforceTenantIsolation } from "../security";
import { storage } from "../storage";
import { insertAutomationPlaybookSchema } from "@shared/schema";
import { createChildLogger } from "../logger";

const routeLog = createChildLogger("routes:playbooks");

export function registerPlaybookRoutes(app: Express): void {

// Automation Playbooks Routes
app.get("/api/playbooks", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const playbooks = await (storage as any).getAutomationPlaybooks(tenantId);
    res.json(playbooks);
  } catch (error: any) {
    routeLog.error(`Error fetching playbooks: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch playbooks" });
  }
});

app.post("/api/playbooks", apiLimiter, isAuthenticated, enforceTenantIsolation, requirePermission("playbooks:create"), async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const userId = req.user?.claims?.sub || req.user?.id;
    const _playbookDataParsed = insertAutomationPlaybookSchema.safeParse({ ...req.body, tenantId, createdBy: userId });
    if (!_playbookDataParsed.success) return res.status(400).json({ message: "Validation failed", details: _playbookDataParsed.error.issues });
    const playbookData = _playbookDataParsed.data;
    const playbook = await (storage as any).createAutomationPlaybook(playbookData);
    res.json(playbook);
  } catch (error: any) {
    routeLog.error(`Error creating playbook: ${error?.message ?? String(error)}`, { stack: error?.stack });
    if (error?.name === "ZodError" && error?.errors) {
      const fieldErrors = error.errors.map((e: any) => `${e.path.join(".")}: ${e.message}`).join("; ");
      return res.status(400).json({ message: `Validation failed: ${fieldErrors}` });
    }
    res.status(400).json({ message: "Failed to create playbook" });
  }
});

app.post("/api/playbooks/:id/execute", apiLimiter, isAuthenticated, enforceTenantIsolation, requirePermission("playbooks:execute"), async (req: any, res) => {
  try {
    const playbook = await (storage as any).getAutomationPlaybook(req.params.id);
    if (!playbook) return res.status(404).json({ message: "Playbook not found" });
    if (!assertTenantAccess(req, res, (playbook as any).tenantId, "Playbook")) return;
    const userId = req.user?.claims?.sub || req.user?.id;
    const execution = await (storage as any).executePlaybook(req.params.id, userId, req.body.triggerEvent);
    res.json(execution);
  } catch (error: any) {
    routeLog.error(`Error executing playbook: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to execute playbook" });
  }
});

app.get("/api/playbooks/:id/executions", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const playbook = await (storage as any).getAutomationPlaybook(req.params.id);
    if (!playbook) return res.status(404).json({ message: "Playbook not found" });
    if (!assertTenantAccess(req, res, (playbook as any).tenantId, "Playbook")) return;
    const execLimit = Math.min(Math.max(parseInt(req.query.limit as string, 10) || 500, 1), 2000);
    const executions = await (storage as any).getPlaybookExecutions(req.params.id, execLimit);
    res.json(executions);
  } catch (error: any) {
    routeLog.error(`Error fetching playbook executions: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch playbook executions" });
  }
});

// Single-item GET (API_GAPS backlog closure). Same tenant gate as the PATCH.
app.get("/api/playbooks/:id", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const playbook = await (storage as any).getAutomationPlaybook(req.params.id);
    if (!playbook) return res.status(404).json({ message: "Playbook not found" });
    if (!assertTenantAccess(req, res, (playbook as any).tenantId, "Playbook")) return;
    res.json(playbook);
  } catch (error: any) {
    routeLog.error(`Error fetching playbook: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch playbook" });
  }
});

app.patch("/api/playbooks/:id", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const playbook = await (storage as any).getAutomationPlaybook(req.params.id);

    if (!playbook) return res.status(404).json({ message: "Playbook not found" });
    if (!assertTenantAccess(req, res, (playbook as any).tenantId, "Playbook")) return;
    
    const { tenantId: _, createdBy: __, ...updateData } = req.body;
    const updated = await (storage as any).updateAutomationPlaybook(req.params.id, updateData);
    res.json(updated);
  } catch (error: any) {
    routeLog.error(`Error updating playbook: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to update playbook" });
  }
});


app.delete("/api/playbooks/:id", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const playbook = await (storage as any).getAutomationPlaybook(req.params.id);
    
    if (!playbook) return res.status(404).json({ message: "Playbook not found" });
    if (!assertTenantAccess(req, res, (playbook as any).tenantId, "Playbook")) return;
    
    await (storage as any).deleteAutomationPlaybook(req.params.id);
    res.json({ success: true });
  } catch (error: any) {
    routeLog.error(`Error deleting playbook: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to delete playbook" });
  }
});
}
