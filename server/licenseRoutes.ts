import { Express, Request, Response } from "express";
import { createChildLogger } from "./logger";
import { isAuthenticated } from "./auth";
import { requireAdmin, requireRole } from "./rbac";
import { apiLimiter, auditLog, SecurityEvents } from "./security";
import { getActiveLicense, activateLicense, deactivateLicense } from "./licenseService";
import { storage } from "./storage";

const log = createChildLogger("license-routes");

export function registerLicenseRoutes(app: Express): void {
  // Returns current license status — always accessible (exempt from licenseGate)
  app.get("/api/license/status", isAuthenticated, async (req: Request, res: Response) => {
    try {
      const status: any = await getActiveLicense();
      const active = status?.active ?? status?.valid;
      const tier = status?.tier ?? status?.type;
      // ExSIEM is GPLv2 and always fully functional with no key: `edition` is
      // therefore always "community", and `active` means only that an OPTIONAL,
      // time-boxed SUPPORT ACCESS grant is currently live. It gates nothing.
      //
      // `company` is the free-text label on that grant (e.g. a support-call
      // reference), so it stays admin-only. Non-admins get just the banner fields.
      const role = (req as any).user?.role;
      const isAdmin = role === "admin" || role === "superadmin";
      if (!isAdmin) {
        return res.json({ edition: "community", active, tier, valid: active, type: tier, expiresAt: status?.expiresAt ?? null });
      }
      // Backward-compatible field aliasing — historically returned `valid`
      // and `type`, but the frontend and external docs reference `active`
      // and `tier`. Surface both so old AND new consumers see what they
      // expect.
      res.json({ ...status, edition: "community", active, tier });
    } catch (err) {
      log.error("Failed to get license status", {
        error: err instanceof Error ? err.message : String(err),
      });
      res.status(500).json({ message: "Failed to get license status" });
    }
  });

  // Accepts an OPTIONAL support-access key, validates it, and persists it.
  // Nothing in ExSIEM requires this: the product is fully functional without a
  // key, forever. A key is a consent record for support access — signed, always
  // expiring, and audit-logged.
  // Superadmin-only: activateLicense() replaces the INSTALL-WIDE license (not
  // tenant scoped), so a per-tenant admin must not be able to downgrade or swap
  // the deployment's license for every other tenant. Matches the superadmin gate
  // on the analogous process-global toggles (enterpriseRoutes).
  app.post("/api/license/activate", apiLimiter, isAuthenticated, requireRole("superadmin"), async (req: Request, res: Response) => {
    try {
      const { key } = req.body as { key?: unknown };
      if (!key || typeof key !== "string") {
        return res.status(400).json({ message: "key is required" });
      }
      const status = await activateLicense(key.trim());
      if (!status.valid) {
        // A rejected key is worth recording too: repeated attempts against the
        // superadmin-only activation endpoint are exactly what a probe looks like.
        auditLog(SecurityEvents.SUPPORT_ACCESS_REJECTED, {
          action: "support_access_rejected",
          description: "A support access key was submitted and refused",
          success: false,
          keyPrefix: key.trim().slice(0, 5),
        }, req);
        // Return 200 with valid:false (not 422) for a well-formed-but-rejected key: the
        // client renders this via data.valid===false, but apiRequest throws on any non-2xx,
        // so a 422 made that branch dead code and surfaced a generic "422:" error toast
        // instead of the intended "Invalid key" message. (A malformed request is still 400.)
        return res.json({ message: "Invalid or expired support key", ...status });
      }
      // THE point of the key. It unlocks nothing, so the durable record that
      // someone was granted the operator's consent to look at this deployment —
      // by whom, for whom, until when — is the entire reason it exists. The key
      // itself is never logged.
      auditLog(SecurityEvents.SUPPORT_ACCESS_GRANTED, {
        action: "support_access_granted",
        description: `Support access granted${status.company ? ` (${status.company})` : ""}`,
        company: status.company ?? null,
        expiresAt: status.expiresAt ? status.expiresAt.toISOString() : null,
      }, req);
      res.json({ message: "Support access activated", ...status });
    } catch (err) {
      log.error("Failed to activate license", {
        error: err instanceof Error ? err.message : String(err),
      });
      res.status(500).json({ message: "Failed to activate license" });
    }
  });

  // Ends an active support grant BEFORE it expires. Withdrawing consent is the
  // other half of granting it — without this the only ways to cut support access
  // short were editing system_settings by hand or waiting out up to 7 days.
  // Superadmin-only for the same reason activation is: the grant is install-wide.
  app.delete("/api/license/activate", apiLimiter, isAuthenticated, requireRole("superadmin"), async (req: Request, res: Response) => {
    try {
      const before = await getActiveLicense();
      const { removed } = await deactivateLicense();

      auditLog(SecurityEvents.SUPPORT_ACCESS_REVOKED, {
        action: "support_access_revoked",
        description: removed
          ? `Support access revoked${before.company ? ` (${before.company})` : ""}`
          : "Support access revocation requested, but no stored key was present",
        company: before.company ?? null,
        wasActive: before.valid,
        // An env-supplied key cannot be cleared from here; say so in the record
        // rather than leaving a revocation that looks complete but is not.
        envKeyStillSet: Boolean(process.env.EXSIEM_LICENSE_KEY?.trim()),
        removed,
      }, req);

      res.json({
        message: removed ? "Support access ended" : "No stored support key to remove",
        removed,
        envKeyStillSet: Boolean(process.env.EXSIEM_LICENSE_KEY?.trim()),
      });
    } catch (err) {
      log.error("Failed to revoke support access", {
        error: err instanceof Error ? err.message : String(err),
      });
      res.status(500).json({ message: "Failed to revoke support access" });
    }
  });
}
