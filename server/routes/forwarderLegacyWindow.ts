/**
 * Forwarder legacy windows — the dated exception to "a forwarder secret is
 * required" (2.1313.0 audit, H-02), and the superadmin inventory of who still
 * holds one. The authenticator itself is server/forwarderAuth.ts; this is the
 * admin surface that grants, closes and lists the windows.
 *
 * Lifted verbatim out of server/routes.ts — the first move under the M-15
 * size ratchet (tests/module-size-ratchet.test.ts) — and registered at exactly
 * the position the block occupied, so Express matching order is unchanged.
 * tests/route-inventory-stable.test.ts proves a behaviour-preserving
 * extraction produces no diff in the recorded table, and
 * tests/forwarder-credential.test.ts reads the whole route corpus, so its
 * pins follow the handlers here.
 */
import type { Express } from "express";
import { eq } from "drizzle-orm";
import { tenants as tenantsTable } from "@shared/schema";
import { isAuthenticated } from "../auth";
import { CacheService } from "../cacheService";
import { db } from "../db";
import { forwarderAuthMode, forwarderSecretRequired, legacyWindowEndsAt, MAX_LEGACY_WINDOW_DAYS, LEGACY_WINDOW_EXPIRY_NOTICE_DAYS } from "../forwarderAuth";
import { createChildLogger } from "../logger";
import { requireAdmin, requireSuperAdmin } from "../rbac";
import { SecurityEvents, apiLimiter, auditLog, enforceTenantIsolation } from "../security";
import { storage } from "../storage";

const routeLog = createChildLogger("routes:forwarder-legacy-window");

export function registerForwarderLegacyWindowRoutes(app: Express): void {
  // The three handlers hand off with `void (async () => …)()`: each answers
  // on every path, and a file outside the lint baseline is held to zero
  // findings, so `async (req, res) =>` (no-misused-promises) is not an option here.
  // A dated exception to "a forwarder secret is required" (2.1313.0 audit,
  // H-02), for the one case that justifies it: a collector that exists, is
  // ingesting, and cannot be reconfigured today. It is tenant-scoped, capped
  // at MAX_LEGACY_WINDOW_DAYS, audited, listed in the superadmin inventory
  // below, and refused outright once a secret exists — a window that could
  // reopen identifier-only ingest for a tenant that already has a credential
  // would be a downgrade path, and the whole point of a secret is that there
  // is no path back. Granting again REPLACES the end date rather than adding
  // to it, so nobody can accumulate a year of exceptions ninety days at a time
  // without each grant being a deliberate, logged act.
  app.post("/api/tenants/:id/forwarder-legacy-window", isAuthenticated, apiLimiter, requireAdmin, enforceTenantIsolation, (req: any, res) => { void (async () => {
    try {
      // Resolved by enforceTenantIsolation — false for an API key, whatever its
      // owner's stored role, so a superadmin-owned key stays in its own tenant.
      const isSuper = (req as any).isSuperAdmin === true;
      const id = req.params.id === "current" ? (req as any).tenantId : req.params.id;
      if (!id) return res.status(400).json({ message: "Tenant context required" });
      if (!isSuper && id !== (req as any).tenantId) return res.status(403).json({ message: "Access denied" });
      const tenant = await storage.getTenantById(id);
      if (!tenant) return res.status(404).json({ message: "Tenant not found" });
      if ((tenant as any).forwarderSecretHash) {
        return res.status(409).json({ message: "This tenant already has a forwarder secret; a legacy window cannot reopen identifier-only ingest. Configure the collector with the secret instead." });
      }
      const days = Number(req.body?.days);
      if (!Number.isInteger(days) || days < 1 || days > MAX_LEGACY_WINDOW_DAYS) {
        return res.status(400).json({ message: `days must be an integer from 1 to ${MAX_LEGACY_WINDOW_DAYS}` });
      }
      const until = new Date(Date.now() + days * 86_400_000);
      await db.update(tenantsTable)
        .set({ forwarderLegacyUntil: until } as any)
        .where(eq(tenantsTable.id, id));
      try {
        const c = CacheService.getInstance();
        c.delete("query", "tenants:all");
        c.delete("query", `tenant:${id}`);
      } catch { /* cache delete is best-effort */ }

      auditLog(SecurityEvents.CONFIG_CHANGED, {
        action: "forwarder_legacy_window_granted",
        resourceType: "tenant",
        resourceId: id,
        tenantId: id,
        days,
        until: until.toISOString(),
        previousUntil: legacyWindowEndsAt(tenant as any)?.toISOString() ?? null,
      }, req);

      res.json({
        until: until.toISOString(),
        days,
        warning: "Identifier-only ingest is accepted for this tenant until the date above and REFUSED after it. " +
                 "Generate a forwarder secret (POST /api/tenants/:id/forwarder-secret) and configure the collector before then.",
      });
    } catch (error: any) {
      routeLog.error(`POST /api/tenants/:id/forwarder-legacy-window failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ message: "Failed to grant forwarder legacy window" });
    }
  })(); });

  // Close a window early. Same boundary as granting one.
  app.delete("/api/tenants/:id/forwarder-legacy-window", isAuthenticated, apiLimiter, requireAdmin, enforceTenantIsolation, (req: any, res) => { void (async () => {
    try {
      // Resolved by enforceTenantIsolation — false for an API key, whatever its
      // owner's stored role, so a superadmin-owned key stays in its own tenant.
      const isSuper = (req as any).isSuperAdmin === true;
      const id = req.params.id === "current" ? (req as any).tenantId : req.params.id;
      if (!id) return res.status(400).json({ message: "Tenant context required" });
      if (!isSuper && id !== (req as any).tenantId) return res.status(403).json({ message: "Access denied" });
      const tenant = await storage.getTenantById(id);
      if (!tenant) return res.status(404).json({ message: "Tenant not found" });
      await db.update(tenantsTable)
        .set({ forwarderLegacyUntil: null } as any)
        .where(eq(tenantsTable.id, id));
      try {
        const c = CacheService.getInstance();
        c.delete("query", "tenants:all");
        c.delete("query", `tenant:${id}`);
      } catch { /* cache delete is best-effort */ }
      auditLog(SecurityEvents.CONFIG_CHANGED, {
        action: "forwarder_legacy_window_closed",
        resourceType: "tenant",
        resourceId: id,
        tenantId: id,
        previousUntil: legacyWindowEndsAt(tenant as any)?.toISOString() ?? null,
      }, req);
      res.json({ closed: true });
    } catch (error: any) {
      routeLog.error(`DELETE /api/tenants/:id/forwarder-legacy-window failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ message: "Failed to close forwarder legacy window" });
    }
  })(); });

  // The inventory the audit asked for alongside the exception: which tenants
  // still authenticate their forwarders on an identifier, and until when.
  // Platform-wide by construction, so superadmin only. Nothing here can hand
  // back a secret — the row is reduced to a mode and two dates.
  app.get("/api/admin/forwarder-auth-inventory", isAuthenticated, apiLimiter, requireSuperAdmin, enforceTenantIsolation, (_req: any, res) => { void (async () => {
    try {
      const now = Date.now();
      const tenantsList = await storage.getTenants();
      const rows = tenantsList.map((t: any) => {
        const mode = forwarderAuthMode(t, now);
        const ends = legacyWindowEndsAt(t);
        const daysLeft = ends ? Math.max(0, (ends.getTime() - now) / 86_400_000) : null;
        return {
          id: t.id,
          name: t.name,
          mode,
          secretSetAt: t.forwarderSecretSetAt ? new Date(t.forwarderSecretSetAt).toISOString() : null,
          legacyWindowEndsAt: ends ? ends.toISOString() : null,
          legacyWindowDaysLeft: mode === "legacy-window" && daysLeft !== null ? Number(daysLeft.toFixed(1)) : null,
          expiringSoon: mode === "legacy-window" && daysLeft !== null && daysLeft <= LEGACY_WINDOW_EXPIRY_NOTICE_DAYS,
        };
      });
      const summary = { secret: 0, legacyWindow: 0, refusing: 0, expiringSoon: 0 };
      for (const r of rows) {
        if (r.mode === "secret") summary.secret++;
        else if (r.mode === "legacy-window") summary.legacyWindow++;
        else summary.refusing++;
        if (r.expiringSoon) summary.expiringSoon++;
      }
      res.json({ generatedAt: new Date(now).toISOString(), fleetCutoff: forwarderSecretRequired(), summary, tenants: rows });
    } catch (error: any) {
      routeLog.error(`GET /api/admin/forwarder-auth-inventory failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ message: "Failed to build forwarder auth inventory" });
    }
  })(); });
}
