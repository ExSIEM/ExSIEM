import { Express, Request, Response } from "express";
import { createChildLogger } from "./logger";
import { isAuthenticated } from "./auth";
import { requireAdmin } from "./rbac";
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
  // Admin-only: activateLicense() replaces the INSTALL-WIDE license (not tenant
  // scoped), so a low-privilege user in any tenant must not be able to downgrade
  // or swap the deployment's license.
  app.post("/api/license/activate", apiLimiter, isAuthenticated, requireAdmin, async (req: Request, res: Response) => {
    try {
      const { key } = req.body as { key?: unknown };
      if (!key || typeof key !== "string") {
        return res.status(400).json({ message: "key is required" });
      }
      const status = await activateLicense(key.trim());
      if (!status.valid) {
        return res.status(422).json({ message: "Invalid or expired license key", ...status });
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
