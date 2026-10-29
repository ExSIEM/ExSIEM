/**
 * Report templates — the saved shapes a report renders from. *
 * Lifted verbatim out of server/routes.ts as part of splitting that file, and
 * registered at exactly the position the block occupied so Express matching
 * order is unchanged. tests/route-inventory-stable.test.ts proves it: a
 * behaviour-preserving extraction produces NO diff in the recorded table.
 */
import type { Express } from "express";
import { isAuthenticated } from "../auth";
import { requireAnalyst } from "../rbac";
import { apiLimiter, assertTenantAccess, enforceTenantIsolation } from "../security";
import { storage } from "../storage";
import { insertReportTemplateSchema, partialForPatch } from "@shared/schema";
import { createChildLogger } from "../logger";

const routeLog = createChildLogger("routes:report-templates");

export function registerReportTemplateRoutes(app: Express): void {
// Report Templates Routes
app.get("/api/report-templates", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const templates = await storage.getReportTemplates(tenantId);
    res.json(templates);
  } catch (error: any) {
    routeLog.error(`Error fetching report templates: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch report templates" });
  }
});

app.post("/api/report-templates", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const userId = req.user?.claims?.sub || req.user?.id;
    const _templateDataParsed = insertReportTemplateSchema.safeParse({ ...req.body, tenantId, createdBy: userId });
    if (!_templateDataParsed.success) return res.status(400).json({ message: "Validation failed", details: _templateDataParsed.error.issues });
    const templateData = _templateDataParsed.data;
    const template = await storage.createReportTemplate(templateData);
    res.json(template);
  } catch (error: any) {
    routeLog.error(`Error creating report template: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(400).json({ message: "Failed to create report template" });
  }
});

// Single-item GET (closes an API_GAPS backlog entry). Same tenant gate as the
// PATCH/DELETE — assertTenantAccess allows platform-wide (null tenant) templates.
app.get("/api/report-templates/:id", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const template = await storage.getReportTemplate(req.params.id);
    if (!template) return res.status(404).json({ message: "Report template not found" });
    if (!assertTenantAccess(req, res, (template as any).tenantId, "Template")) return;
    res.json(template);
  } catch (error: any) {
    routeLog.error(`Error fetching report template: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch report template" });
  }
});

app.patch("/api/report-templates/:id", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const template = await storage.getReportTemplate(req.params.id);

    if (!template) return res.status(404).json({ message: "Report template not found" });
    if (!assertTenantAccess(req, res, (template as any).tenantId, "Template")) return;

    // Allow-list the update via the same schema the create path uses, instead of
    // a blacklist that only stripped tenantId/createdBy and spread everything else
    // straight into the DB .set(). The blacklist let a caller mass-assign the
    // server-managed columns insertReportTemplateSchema deliberately omits —
    // reassigning the primary key `id` (row collision / orphaned refs), forging the
    // `generationCount`/`lastGenerated` usage counters, and flipping `isShared` —
    // none of which the create path permits. .partial() keeps PATCH semantics;
    // Zod strips id/generationCount/lastGenerated/createdAt/updatedAt (omitted) plus
    // any unknown key, and .omit() also blocks tenantId/createdBy reassignment.
    const _parsed = partialForPatch(insertReportTemplateSchema.omit({ tenantId: true, createdBy: true })).safeParse(req.body);
    if (!_parsed.success) return res.status(400).json({ message: "Validation failed", details: _parsed.error.issues });
    const updated = await storage.updateReportTemplate(req.params.id, _parsed.data);
    res.json(updated);
  } catch (error: any) {
    routeLog.error(`Error updating report template: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to update report template" });
  }
});

app.delete("/api/report-templates/:id", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const template = await storage.getReportTemplate(req.params.id);
    
    if (!template) return res.status(404).json({ message: "Report template not found" });
    if (!assertTenantAccess(req, res, (template as any).tenantId, "Template")) return;
    
    await storage.deleteReportTemplate(req.params.id);
    res.json({ success: true });
  } catch (error: any) {
    routeLog.error(`Error deleting report template: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to delete report template" });
  }
});
}
