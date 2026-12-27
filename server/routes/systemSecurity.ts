/**
 * System security — lockdown state and the platform hardening surface. *
 * Lifted verbatim out of server/routes.ts as part of splitting that file, and
 * registered at exactly the position the block occupied so Express matching
 * order is unchanged. tests/route-inventory-stable.test.ts proves it: a
 * behaviour-preserving extraction produces NO diff in the recorded table.
 */
import type { Express } from "express";
import { isAuthenticated } from "../auth";
import { effectiveRoleFor, requireAdmin, roleAtLeast } from "../rbac";
import { SecurityEvents, apiLimiter, auditLog, enforceTenantIsolation } from "../security";
import { storage } from "../storage";
import { createChildLogger } from "../logger";

const routeLog = createChildLogger("routes:system-security");

export function registerSystemSecurityRoutes(app: Express): void {
// System security and lockdown management endpoints
app.get("/api/system-security", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const currentUser = await storage.getUser(req.user?.claims?.sub || req.user?.id);
    if (!roleAtLeast(effectiveRoleFor(req), "admin")) {
      return res.status(403).json({ message: "Admin access required" });
    }

    const tenantId = req.tenantId;
    let systemSec = await storage.getSystemSecurity(tenantId);

    // Auto-create a default record if none exists yet
    if (!systemSec) {
      systemSec = await storage.createSystemSecurity({
        tenantId,
        isLocked: false,
        allowSelfDeletion: false,
        maintenanceMode: false,
        maintenanceMessage: null,
        allowedOperations: ["health_check", "login"],
      } as any);
    }

    // Don't expose sensitive fields like emergency codes
    const { emergencyUnlockCode, ...securityInfo } = systemSec;
    res.json(securityInfo);
  } catch (error: any) {
    routeLog.error(`Error fetching system security: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch system security configuration" });
  }
});

app.post("/api/system-security/lockdown", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const currentUser = await storage.getUser(req.user?.claims?.sub || req.user?.id);
    if (!roleAtLeast(effectiveRoleFor(req), "admin")) {
      return res.status(403).json({ message: "Admin access required" });
    }

    const { allowSelfDeletion = false, maintenanceMessage } = req.body;
    const tenantId = req.tenantId;
    const userId = req.user?.claims?.sub || req.user?.id;

    const systemSec = await storage.enableSystemLockdown(tenantId, userId, allowSelfDeletion);

    // Update maintenance message if provided
    if (maintenanceMessage) {
      await storage.updateSystemSecurity(systemSec.id, { maintenanceMessage });
    }

    auditLog(SecurityEvents.SYSTEM_LOCKDOWN, {
      action: "lockdown_enabled",
      allowSelfDeletion,
      maintenanceMessage: !!maintenanceMessage
    }, req);

    // Strip the stored HASH from the response; surface the PLAINTEXT emergency unlock
    // code exactly once. It is required to unlock (a break-glass second factor beyond
    // admin auth) and is never retrievable again — the operator must save it now.
    const { emergencyUnlockCode, emergencyUnlockCodePlaintext, ...securityInfo } = systemSec;
    res.json({
      message: "System lockdown enabled successfully",
      emergencyUnlockCode: emergencyUnlockCodePlaintext,
      warning: "Save this emergency unlock code now — it is shown only once and is required to disable lockdown. A superadmin can force-unlock if it is lost.",
      security: securityInfo
    });
  } catch (error: any) {
    routeLog.error(`Error enabling system lockdown: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to enable system lockdown" });
  }
});

app.post("/api/system-security/unlock", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const currentUser = await storage.getUser(req.user?.claims?.sub || req.user?.id);
    if (!roleAtLeast(effectiveRoleFor(req), "admin")) {
      return res.status(403).json({ message: "Admin access required" });
    }

    const { emergencyCode } = req.body;
    const tenantId = req.tenantId;
    // Superadmin is the recovery authority: it may force-unlock without the code so a
    // lost code can never permanently brick a tenant. A tenant admin MUST supply the
    // correct break-glass code (verified constant-time, with a failed-attempt cooldown).
    // The no-code recovery is the platform operator's, signed in: a superadmin's
    // API key supplies the code like anyone else (requirePlatformSession's rule).
    const bypass = currentUser?.role === 'superadmin' && req.authMethod !== 'api_key';

    let systemSec;
    try {
      systemSec = await storage.disableSystemLockdown(tenantId, { emergencyCode, bypass });
    } catch (e: any) {
      const msg = String(e?.message ?? e);
      if (msg.startsWith("LOCKDOWN_COOLDOWN:")) {
        const secs = Number(msg.split(":")[1]) || 900;
        auditLog(SecurityEvents.SYSTEM_LOCKDOWN, { action: "lockdown_unlock_cooldown" }, req);
        return res.status(429).json({ message: `Too many failed unlock attempts. Try again in ${secs} seconds.`, retryAfterSeconds: secs });
      }
      if (msg === "LOCKDOWN_MAX_ATTEMPTS") {
        auditLog(SecurityEvents.SYSTEM_LOCKDOWN, { action: "lockdown_unlock_max_attempts" }, req);
        return res.status(429).json({ message: "Too many failed unlock attempts — unlock is temporarily cooled down." });
      }
      if (msg === "LOCKDOWN_BAD_CODE") {
        auditLog(SecurityEvents.SYSTEM_LOCKDOWN, { action: "lockdown_unlock_bad_code" }, req);
        return res.status(401).json({ message: "Invalid emergency unlock code." });
      }
      throw e;
    }

    auditLog(SecurityEvents.SYSTEM_LOCKDOWN, {
      action: "lockdown_disabled",
      usedEmergencyCode: !!emergencyCode,
      forcedBySuperadmin: bypass,
    }, req);

    const { emergencyUnlockCode, ...securityInfo } = systemSec;
    res.json({
      message: "System lockdown disabled successfully",
      security: securityInfo
    });
  } catch (error: any) {
    routeLog.error(`Error disabling system lockdown: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to disable system lockdown" });
  }
});

// Single-item GET (API_GAPS backlog closure). system_security is one row per
// tenant, so this returns the caller's tenant record when :id matches it —
// mirroring the PATCH's non-superadmin cross-tenant guard (updateSystemSecurity
// filters by id alone, so the route must verify tenant ownership).
app.get("/api/system-security/:id", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res) => {
  try {
    const own = await storage.getSystemSecurity((req as any).tenantId);
    if (!own || own.id !== req.params.id) {
      return res.status(404).json({ message: "System security record not found" });
    }
    res.json(own);
  } catch (error: any) {
    routeLog.error(`Error fetching system security record: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch system security record" });
  }
});

app.patch("/api/system-security/:id", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, async (req: any, res) => {
  try {
    const currentUser = await storage.getUser(req.user?.claims?.sub || req.user?.id);
    if (!roleAtLeast(effectiveRoleFor(req), "admin")) {
      return res.status(403).json({ message: "Admin access required" });
    }

    const { id } = req.params;
    const updateData = req.body;

    // Cross-tenant guard: updateSystemSecurity filters by id alone, so a tenant
    // admin could otherwise patch another tenant's record by enumerating the id.
    // Verify the row belongs to the caller's tenant (superadmin exempt).
    if (!(req as any).isSuperAdmin) {
      const own = await storage.getSystemSecurity((req as any).tenantId);
      if (!own || own.id !== id) {
        return res.status(404).json({ message: "System security record not found" });
      }
    }

    // Prevent modification of certain sensitive fields via this endpoint
    const allowedFields = ['maintenanceMode', 'maintenanceMessage', 'allowedOperations'];
    const filteredData = Object.keys(updateData)
      .filter((key: any) => allowedFields.includes(key))
      .reduce((obj, key) => {
        obj[key] = updateData[key];
        return obj;
      }, {} as any);

    const systemSec = await storage.updateSystemSecurity(id, filteredData);
    // No such record (a superadmin is not held to their own tenant's id above):
    // the destructuring below threw a TypeError and the answer was a 500.
    if (!systemSec) return res.status(404).json({ message: "System security record not found" });

    auditLog(SecurityEvents.SYSTEM_CONFIG_UPDATED, { 
      securityId: id,
      changes: Object.keys(filteredData)
    }, req);

    const { emergencyUnlockCode, ...securityInfo } = systemSec;
    res.json(securityInfo);
  } catch (error: any) {
    routeLog.error(`Error updating system security: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to update system security" });
  }
});
}
