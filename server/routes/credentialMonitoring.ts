/**
 * Credential monitoring — leaked-credential exposure for the tenant's domains. *
 * Lifted verbatim out of server/routes.ts as part of splitting that file, and
 * registered at exactly the position the block occupied so Express matching
 * order is unchanged. tests/route-inventory-stable.test.ts proves it: a
 * behaviour-preserving extraction produces NO diff in the recorded table.
 */
import type { Express } from "express";
import { isAuthenticated } from "../auth";
import { db } from "../db";
import { requireAdmin } from "../rbac";
import { apiLimiter, assertTenantAccess, enforceTenantIsolation } from "../security";
import { storage } from "../storage";
import { credentialMonitoringDomains, insertCredentialMonitoringDomainSchema, partialForPatch } from "@shared/schema";
import { randomBytes } from "crypto";
import { eq } from "drizzle-orm";
import { createChildLogger } from "../logger";

const routeLog = createChildLogger("routes:credential-monitoring");

export function registerCredentialMonitoringRoutes(app: Express): void {
app.get("/api/credential-monitoring/domains", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const domains = await storage.getCredentialMonitoringDomains(tenantId);
    res.json(domains);
  } catch (error: any) {
    routeLog.error(`Error fetching monitored domains: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch monitored domains" });
  }
});

app.post("/api/credential-monitoring/domains", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const userId = req.user?.claims?.sub;
    const _domainDataParsed = insertCredentialMonitoringDomainSchema.safeParse({
      ...req.body,
      tenantId,
      createdBy: userId,
      verificationCode: randomBytes(8).toString('hex'),
    });
    if (!_domainDataParsed.success) return res.status(400).json({ message: "Validation failed", details: _domainDataParsed.error.issues });
    const domainData = _domainDataParsed.data;
    const domain = await storage.createCredentialMonitoringDomain(domainData);
    res.status(201).json(domain);
  } catch (error: any) {
    routeLog.error(`Error creating monitored domain: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(400).json({ message: "Failed to create monitored domain" });
  }
});

// Single-item GET (API_GAPS backlog closure). Tenant-scoped via the same
// list-scan the PATCH uses; returns the record exactly as the list route does
// (the verificationCode is a DNS-TXT token the admin must see to verify).
app.get("/api/credential-monitoring/domains/:id", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const domains = await storage.getCredentialMonitoringDomains(tenantId);
    const domain = domains.find((d: any) => d.id === req.params.id);
    if (!domain) return res.status(404).json({ message: "Domain not found" });
    res.json(domain);
  } catch (error: any) {
    routeLog.error(`Error fetching monitored domain: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch monitored domain" });
  }
});

app.patch("/api/credential-monitoring/domains/:id", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    // Verify the domain belongs to this tenant before allowing update
    const domains = await storage.getCredentialMonitoringDomains(tenantId);
    if (!domains.find((d: any) => d.id === req.params.id)) {
      return res.status(404).json({ message: "Domain not found" });
    }
    const updateData = partialForPatch(insertCredentialMonitoringDomainSchema).omit({ tenantId: true, createdBy: true, verificationCode: true }).parse(req.body);
    const domain = await storage.updateCredentialMonitoringDomain(req.params.id, updateData);
    res.json(domain);
  } catch (error: any) {
    routeLog.error(`Error updating monitored domain: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to update monitored domain" });
  }
});

app.delete("/api/credential-monitoring/domains/:id", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const [existing] = await db.select({ tenantId: credentialMonitoringDomains.tenantId })
      .from(credentialMonitoringDomains).where(eq(credentialMonitoringDomains.id, req.params.id)).limit(1);
    if (!existing) return res.status(404).json({ message: "Domain not found" });
    if (!assertTenantAccess(req, res, (existing as any).tenantId, "Domain")) return;
    await storage.deleteCredentialMonitoringDomain(req.params.id, (req as any).tenantId);
    res.json({ success: true });
  } catch (error: any) {
    routeLog.error(`Error deleting monitored domain: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to delete monitored domain" });
  }
});
}
