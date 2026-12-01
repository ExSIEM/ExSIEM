/**
 * On-premises directory (LDAP / Active Directory): test a connection, sync its
 * people into a tenant, and read, save or forget the deployment's one saved
 * connection (server/directorySettings.ts).
 *
 * Moved out of server/routes.ts when the connection moved from LDAP_* in .env
 * to the Single sign-on page, and registered at exactly the position the block
 * occupied so Express matching order is unchanged
 * (tests/route-inventory-stable.test.ts).
 */
import type { Express } from "express";
import { isAuthenticated } from "../auth";
import { requireAdmin, requireSuperAdmin, roleAtLeast, effectiveRoleFor } from "../rbac";
import { SecurityEvents, apiLimiter, auditLog, enforceTenantIsolation } from "../security";
import { testLdapConnection, syncLdapUsers } from "../ldapSync";
import { describeLdap, ldapConfigInForce, saveLdapSettings, clearLdapSettings } from "../directorySettings";
import { asyncHandler } from "../lib/asyncHandler";
import { createChildLogger } from "../logger";

const routeLog = createChildLogger("routes:ldap");

export function registerLdapRoutes(app: Express): void {
  // ── LDAP / Active Directory Routes ─────────────────────────────────────────

  // POST /api/ldap/test — test LDAP connection
  app.post("/api/ldap/test", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation, asyncHandler(async (req: any, res) => {
    try {
      const config = {
        ...req.body,
        tenantId: (req as any).tenantId,
        port: req.body.port || 389,
        userFilter: req.body.userFilter || "(objectClass=user)",
        emailAttr: req.body.emailAttr || "mail",
        firstNameAttr: req.body.firstNameAttr || "givenName",
        lastNameAttr: req.body.lastNameAttr || "sn",
        groupAttr: req.body.groupAttr || "memberOf",
        adminGroupDn: req.body.adminGroupDn || "",
        analystGroupDn: req.body.analystGroupDn || "",
        useSsl: req.body.useSsl === true,
      };
      if (!config.host || !config.baseDn || !config.bindDn) {
        return res.status(400).json({ message: "host, baseDn, and bindDn are required" });
      }
      // The Single sign-on form tests with the password field left blank to
      // mean "the saved one". That password is only ever sent to the host,
      // port and bind DN it was saved for, and only a superadmin may use it:
      // the connection is deployment-wide (server/directorySettings.ts).
      if (!config.bindPassword) {
        const inForce = roleAtLeast(effectiveRoleFor(req), "superadmin") ? await ldapConfigInForce((req as any).tenantId) : null;
        const sameTarget = !!inForce && inForce.host === config.host && inForce.port === Number(config.port) && inForce.bindDn === config.bindDn && inForce.useSsl === config.useSsl;
        if (!sameTarget || !inForce?.bindPassword) {
          return res.status(400).json({ success: false, message: "Enter the bind password to test this server." });
        }
        config.bindPassword = inForce.bindPassword;
      }
      const result = await testLdapConnection(config);
      res.json(result);
    } catch (error: any) {
      routeLog.error(`LDAP test error: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ success: false, message: "LDAP test failed" });
    }
  }));

  // POST /api/ldap/sync — trigger user sync
  app.post("/api/ldap/sync", apiLimiter, isAuthenticated, requireSuperAdmin, enforceTenantIsolation, asyncHandler(async (req: any, res) => {
    try {
      // A request that names no target syncs from the connection in force:
      // the one saved on the Single sign-on page, else the LDAP_* environment
      // (server/directorySettings.ts), with the password from that same
      // source. The page sends an empty body. (It used to send port 389, which
      // counted as naming a target and 400'd every click for want of a
      // password.)
      // A saved or environment password only ever binds to its own host.
      // Merging a caller-supplied host/port/bindDn over it would bind — a simple
      // bind, password on the wire — to any host the caller named, handing them
      // the directory service account. A caller who chooses the server supplies
      // the credential.
      const targetFromRequest = !!req.body.host || !!req.body.port || !!req.body.bindDn || req.body.useSsl !== undefined;
      let config;
      if (!targetFromRequest) {
        config = await ldapConfigInForce((req as any).tenantId);
        if (!config) {
          return res.status(400).json({ message: "No directory is connected. Enter its details under Sign-in & Access → Single sign-on → On-premises Active Directory / LDAP." });
        }
      } else {
        if (!req.body.bindPassword) {
          return res.status(400).json({ message: "bindPassword is required when host, port, bindDn or useSsl are supplied in the request (a saved or LDAP_BIND_PASSWORD password is only used against its own server)" });
        }
        config = {
          ...req.body,
          tenantId: (req as any).tenantId,
          host: req.body.host || "",
          baseDn: req.body.baseDn || "",
          bindDn: req.body.bindDn || "",
          bindPassword: req.body.bindPassword,
          port: req.body.port || 389,
          userFilter: req.body.userFilter || "(objectClass=user)",
          emailAttr: req.body.emailAttr || "mail",
          firstNameAttr: req.body.firstNameAttr || "givenName",
          lastNameAttr: req.body.lastNameAttr || "sn",
          groupAttr: req.body.groupAttr || "memberOf",
          adminGroupDn: req.body.adminGroupDn || "",
          analystGroupDn: req.body.analystGroupDn || "",
          useSsl: req.body.useSsl === true,
        };
      }
      if (!config.host || !config.baseDn || !config.bindDn) {
        return res.status(400).json({ message: "host, baseDn, and bindDn are required" });
      }
      const result = await syncLdapUsers(config);
      auditLog(SecurityEvents.SYSTEM_CONFIG_UPDATED, { operation: "ldap_sync", ...result }, req);
      res.json(result);
    } catch (error: any) {
      routeLog.error(`LDAP sync error: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ synced: 0, created: 0, updated: 0, errors: ["LDAP sync failed"] });
    }
  }));

  // GET /api/ldap/config — the LDAP connection in force, redacted: saved on
  // the Single sign-on page ("database"), from LDAP_* ("env"), or "none".
  app.get("/api/ldap/config", apiLimiter, isAuthenticated, requireAdmin, asyncHandler(async (req, res) => {
    try {
      const d = await describeLdap();
      res.json({ source: d.source, ...(d.settings ?? {}), bindPasswordSet: d.bindPasswordSet, problem: d.problem ?? null });
    } catch (error: any) {
      routeLog.error(`LDAP config read error: ${error?.message ?? String(error)}`);
      res.status(500).json({ message: "Could not read the LDAP settings" });
    }
  }));

  // PUT /api/ldap/config — save the LDAP connection. Deployment-wide, so
  // superadmin only. Takes effect at once; no restart.
  app.put("/api/ldap/config", apiLimiter, isAuthenticated, requireSuperAdmin, asyncHandler(async (req: any, res) => {
    try {
      const actor = req.user?.claims?.sub || req.user?.id || "unknown";
      const r = await saveLdapSettings(req.body ?? {}, actor);
      if (!r.ok) return res.status(400).json({ message: r.errors[0], errors: r.errors });
      auditLog(SecurityEvents.SYSTEM_CONFIG_UPDATED, { description: `LDAP connection saved (${r.settings.host}:${r.settings.port})`, operation: "ldap_config_saved", host: r.settings.host, port: r.settings.port, useSsl: r.settings.useSsl }, req);
      const d = await describeLdap();
      res.json({ source: d.source, ...(d.settings ?? {}), bindPasswordSet: d.bindPasswordSet, problem: d.problem ?? null });
    } catch (error: any) {
      routeLog.error(`LDAP config save error: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ message: "Could not save the LDAP settings" });
    }
  }));

  // DELETE /api/ldap/config — forget the saved connection. LDAP_* in the
  // environment, if set, applies again.
  app.delete("/api/ldap/config", apiLimiter, isAuthenticated, requireSuperAdmin, asyncHandler(async (req: any, res) => {
    try {
      await clearLdapSettings();
      auditLog(SecurityEvents.SYSTEM_CONFIG_UPDATED, { description: "Saved LDAP connection removed", operation: "ldap_config_cleared" }, req);
      const d = await describeLdap();
      res.json({ source: d.source, ...(d.settings ?? {}), bindPasswordSet: d.bindPasswordSet, problem: d.problem ?? null });
    } catch (error: any) {
      routeLog.error(`LDAP config clear error: ${error?.message ?? String(error)}`);
      res.status(500).json({ message: "Could not remove the LDAP settings" });
    }
  }));
}
