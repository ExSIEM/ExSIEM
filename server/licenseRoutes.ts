import { Express, Request, Response } from "express";
import { createChildLogger } from "./logger";
import { isAuthenticated } from "./auth";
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
  // Authentication is conditional: on a fresh install (no users yet) we
  // allow unauthenticated activation so the unlock page works before the
  // first admin can register. Otherwise we require an authenticated admin.
  // This resolves the v8 chicken-and-egg where the activate endpoint
  // required a session but registration would itself need a valid license
  // in some deployment configurations.
  app.post("/api/license/activate", apiLimiter, async (req: Request, res: Response, next) => {
    try {
      const users = await storage.getAllUsers?.();
      const isFirstInstall = !users || users.length === 0;
      if (isFirstInstall) return next();
      return isAuthenticated(req, res, next);
    } catch {
      // If we can't determine install state (DB down), require auth — the
      // safer default. The licenseGate middleware is unaffected: /api/license/
      // is in EXEMPT_PREFIXES so a missing license never blocks this route.
      return isAuthenticated(req, res, next);
    }
  }, async (req: Request, res: Response) => {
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
