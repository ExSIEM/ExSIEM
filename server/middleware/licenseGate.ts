import { Request, Response, NextFunction } from "express";
import { getActiveLicense } from "../licenseService";

// These prefixes are always accessible regardless of license state
const EXEMPT_PREFIXES = [
  "/api/auth/",
  "/api/license/",
  "/api/health",
  "/api/cluster/",
  "/api/push/vapid-public-key",
  "/api/onboarding/", // first-time setup wizard (runs before license is entered)
  "/api/demo/",       // demo data seeding used by onboarding
];

export async function licenseGate(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  const { path } = req;

  // Only gate API routes
  if (!path.startsWith("/api/")) {
    next();
    return;
  }

  for (const prefix of EXEMPT_PREFIXES) {
    if (path === prefix.replace(/\/$/, "") || path.startsWith(prefix)) {
      next();
      return;
    }
  }

  try {
    const { valid } = await getActiveLicense();
    if (valid) {
      next();
      return;
    }
  } catch {
    // Fail open on unexpected errors to avoid bricking the installation
    next();
    return;
  }

  res.status(402).json({
    error: "no_license",
    message: "A valid ExSIEM license key is required. Visit /license to activate.",
  });
}
