import { Router } from "express";
import { createChildLogger } from "./logger";
const apiKeyLog = createChildLogger("apiKey");
import { storage } from "./storage";
import { createHash, randomBytes } from "crypto";
import { requireAdmin } from "./rbac";

export function registerApiKeyRoutes(app: any, isAuthenticated: any, enforceTenantIsolation: any, apiLimiter: any) {
  // API Key Management
  app.get("/api/api-keys", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId = req.tenantId;
      const keys = await storage.getApiKeys(tenantId);
      const safeKeys = keys.map(k => { const { keyHash: _omit, ...safe } = k as any; return safe; });
      res.json(safeKeys);
    } catch (error: any) {
      apiKeyLog.error(`Error fetching API keys: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to fetch API keys" });
    }
  });

  app.post("/api/api-keys", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const userId = req.user?.claims?.sub;
      const tenantId = req.tenantId;
      const { name, scopes, expiresAt } = req.body;
      if (!name) return res.status(400).json({ error: "Name is required" });

      const VALID_SCOPES = ['read:logs', 'write:logs', 'read:alerts', 'write:alerts', 'read:ioc', 'write:ioc', 'manage:rules', 'manage:users', 'admin'] as const;
      type ValidScope = typeof VALID_SCOPES[number];
      const validatedScopes: ValidScope[] = Array.isArray(scopes)
        ? (scopes as unknown[]).filter((s): s is ValidScope => typeof s === 'string' && (VALID_SCOPES as readonly string[]).includes(s))
        : [];

      const rawKey = `exsiem_${randomBytes(32).toString('hex')}`;
      const keyHash = createHash('sha256').update(rawKey).digest('hex');
      const keyPrefix = rawKey.substring(0, 12) + '...';

      const apiKey = await storage.createApiKey({
        tenantId,
        userId,
        name,
        keyHash,
        keyPrefix,
        scopes: validatedScopes,
        expiresAt: expiresAt ? new Date(expiresAt) : null,
        isActive: true,
        lastUsedAt: null,
        revokedAt: null,
        revokedBy: null,
      });

      const { keyHash: _omit, ...safeApiKey } = apiKey as any;
      res.json({ ...safeApiKey, rawKey });
    } catch (error: any) {
      apiKeyLog.error(`Error creating API key: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to create API key" });
    }
  });

  app.delete("/api/api-keys/:id", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const userId = req.user?.claims?.sub;
      const tenantId = req.tenantId;
      const keys = await storage.getApiKeys(tenantId);
      if (!keys.some(k => k.id === req.params.id)) {
        return res.status(404).json({ error: "API key not found" });
      }
      await storage.revokeApiKey(req.params.id, userId);
      res.json({ message: "API key revoked" });
    } catch (error: any) {
      apiKeyLog.error(`Error revoking API key: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to revoke API key" });
    }
  });

  // IP Access Rules
  app.get("/api/ip-access-rules", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId = req.tenantId;
      const rules = await storage.getIpAccessRules(tenantId);
      // Map isActive boolean to status string expected by the client
      res.json(rules.map((r: any) => ({ ...r, status: r.isActive ? 'active' : 'inactive' })));
    } catch (error: any) {
      apiKeyLog.error(`Error fetching IP access rules: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to fetch IP access rules" });
    }
  });

  app.post("/api/ip-access-rules", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId = req.tenantId;
      const userId = req.user?.claims?.sub;
      const { ruleType, ipAddress, cidrRange, description, expiresAt } = req.body;
      if (!ruleType || !ipAddress) return res.status(400).json({ error: "Rule type and IP address are required" });

      const rule = await storage.createIpAccessRule({
        tenantId,
        ruleType,
        ipAddress,
        cidrRange: cidrRange || null,
        description: description || null,
        isActive: true,
        createdBy: userId,
        expiresAt: expiresAt ? new Date(expiresAt) : null,
      });
      res.json({ ...rule, status: 'active' });
    } catch (error: any) {
      apiKeyLog.error(`Error creating IP access rule: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to create IP access rule" });
    }
  });

  app.patch("/api/ip-access-rules/:id", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId = req.tenantId;
      const existing = await storage.getIpAccessRules(tenantId);
      if (!existing.some(r => r.id === req.params.id)) {
        return res.status(404).json({ error: "Rule not found" });
      }
      // Whitelist allowed fields to prevent arbitrary field injection into DB rows
      const { ruleType, ipAddress, cidrRange, description, isActive, status, expiresAt } = req.body;
      // Accept both isActive (boolean) and status ('active'/'inactive') from the client
      const resolvedIsActive = isActive !== undefined ? isActive
        : status !== undefined ? status === 'active'
        : undefined;
      const rule = await storage.updateIpAccessRule(req.params.id, {
        ...(ruleType !== undefined && { ruleType }),
        ...(ipAddress !== undefined && { ipAddress }),
        ...(cidrRange !== undefined && { cidrRange }),
        ...(description !== undefined && { description }),
        ...(resolvedIsActive !== undefined && { isActive: resolvedIsActive }),
        ...(expiresAt !== undefined && { expiresAt: expiresAt ? new Date(expiresAt) : null }),
      });
      if (!rule) return res.status(404).json({ error: "Rule not found" });
      res.json({ ...rule, status: rule.isActive ? 'active' : 'inactive' });
    } catch (error: any) {
      apiKeyLog.error(`Error updating IP access rule: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to update IP access rule" });
    }
  });

  app.delete("/api/ip-access-rules/:id", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId = req.tenantId;
      const existing = await storage.getIpAccessRules(tenantId);
      if (!existing.some(r => r.id === req.params.id)) {
        return res.status(404).json({ error: "Rule not found" });
      }
      await storage.deleteIpAccessRule(req.params.id);
      res.json({ message: "Rule deleted" });
    } catch (error: any) {
      apiKeyLog.error(`Error deleting IP access rule: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to delete IP access rule" });
    }
  });

  // Compliance Framework and Report routes
  app.get("/api/compliance/frameworks", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId = req.tenantId;
      const frameworks = await storage.getComplianceFrameworks(tenantId);
      res.json(frameworks);
    } catch (error: any) {
      apiKeyLog.error(`Error fetching compliance frameworks: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to fetch compliance frameworks" });
    }
  });

  app.get("/api/compliance/frameworks/:id", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId = req.tenantId;
      const frameworks = await storage.getComplianceFrameworks(tenantId);
      const framework = frameworks.find((f: any) => f.id === req.params.id);
      if (!framework) return res.status(404).json({ error: "Compliance framework not found" });
      res.json(framework);
    } catch (error: any) {
      apiKeyLog.error(`Error fetching compliance framework: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to fetch compliance framework" });
    }
  });

  app.post("/api/compliance/frameworks", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId = req.tenantId;
      // Whitelist fields to prevent tenantId/id injection from req.body
      const { name, description, version, controls } = req.body;
      if (!name) return res.status(400).json({ error: "Framework name is required" });
      const framework = await storage.createComplianceFramework({ name, description, version, controls, tenantId });
      res.json(framework);
    } catch (error: any) {
      apiKeyLog.error(`Error creating compliance framework: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to create compliance framework" });
    }
  });

  app.get("/api/compliance/reports", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId = req.tenantId;
      const reports = await storage.getComplianceReports(tenantId);
      res.json(reports);
    } catch (error: any) {
      apiKeyLog.error(`Error fetching compliance reports: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to fetch compliance reports" });
    }
  });

  app.post("/api/compliance/reports/generate", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res: any) => {
    try {
      const tenantId = req.tenantId;
      const userId = req.user?.claims?.sub;
      const { frameworkId, frameworkName } = req.body;
      if (!frameworkName) return res.status(400).json({ error: "Framework name is required" });

      const validFrameworks = ["pci_dss", "hipaa", "soc2", "iso27001", "nist_csf", "gdpr", "cis_controls", "custom"] as const;
      const framework = validFrameworks.includes(frameworkId as any) ? frameworkId as typeof validFrameworks[number] : "custom";

      const report = await storage.createComplianceReport({
        tenantId,
        name: frameworkName,
        framework,
        sections: [],
        createdBy: userId || null,
      } as any);

      setTimeout(async () => {
        try {
          await storage.updateComplianceReport(report.id, { updatedAt: new Date() } as any);
          apiKeyLog.info(`Compliance report ${report.id} queued for processing`);
        } catch (e) {
          apiKeyLog.error(`Error completing compliance report: ${(e as any)?.message ?? String((e as any))}`, { stack: (e as any)?.stack });
        }
      }, 3000).unref();

      res.json(report);
    } catch (error: any) {
      apiKeyLog.error(`Error generating compliance report: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ error: "Failed to generate compliance report" });
    }
  });
}
