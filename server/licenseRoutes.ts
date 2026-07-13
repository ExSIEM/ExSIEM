import { Express, Request, Response } from "express";
import { createChildLogger } from "./logger";
import { isAuthenticated } from "./auth";
import { requireAdmin, requireRole } from "./rbac";
import { apiLimiter } from "./security";
import { getActiveLicense, activateLicense } from "./licenseService";
import { storage } from "./storage";

const log = createChildLogger("license-routes");

export function registerLicenseRoutes(app: Express): void {
  // Returns current license status — always accessible (exempt from licenseGate)
  app.get("/api/license/status", isAuthenticated, async (_req: Request, res: Response) => {
    try {
      const status: any = await getActiveLicense();
      // Backward-compatible field aliasing — historically returned `valid`
      // and `type`, but the frontend and external docs reference `active`
      // and `tier`. Surface both so old AND new consumers see what they
      // expect.
      res.json({
        ...status,
        active: status?.active ?? status?.valid,
        tier:   status?.tier   ?? status?.type,
      });
    } catch (err) {
      log.error("Failed to get license status", {
        error: err instanceof Error ? err.message : String(err),
      });
      res.status(500).json({ message: "Failed to get license status" });
    }
  });

  // Accepts a license key, validates it, and persists it to DB.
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
        // Return 200 with valid:false (not 422) for a well-formed-but-rejected key: the
        // client renders this via data.valid===false, but apiRequest throws on any non-2xx,
        // so a 422 made that branch dead code and surfaced a generic "422:" error toast
        // instead of the intended "Invalid key" message. (A malformed request is still 400.)
        return res.json({ message: "Invalid or expired license key", ...status });
      }
      res.json({ message: "License activated successfully", ...status });
    } catch (err) {
      log.error("Failed to activate license", {
        error: err instanceof Error ? err.message : String(err),
      });
      res.status(500).json({ message: "Failed to activate license" });
    }
  });
}
