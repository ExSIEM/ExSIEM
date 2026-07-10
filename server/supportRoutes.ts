import { Express, Request, Response } from "express";
import { createChildLogger } from "./logger";
import { db } from "./db";
import { installationRegistrations, users } from "../shared/schema";
import { eq, desc } from "drizzle-orm";
import { requireAdmin } from "./rbac";
import { isAuthenticated } from "./auth";
import { scheduleRegistrationPing, isPhoneHomeEnabled } from "./registrationPing";
import { storage } from "./storage";

const log = createChildLogger("support-routes");

export function registerSupportRoutes(app: Express): void {
  // GET /api/support/status — returns registration state for the support page
  app.get("/api/support/status", isAuthenticated, async (req: Request, res: Response) => {
    try {
      const installId = process.env.EXSIEM_INSTALL_ID || null;
      const offline = process.env.EXSIEM_OFFLINE === "true";

      // Find the most recent sent registration for this install
      const [latest] = await db
        .select()
        .from(installationRegistrations)
        .where(eq(installationRegistrations.status, "sent"))
        .orderBy(desc(installationRegistrations.sentAt))
        .limit(1);

      const registered = !!latest;
      const tier = registered ? "registered" : "community";

      res.json({
        registered,
        installId,
        tier,
        registeredAt: latest?.sentAt ?? null,
        offline,
        phoneHomeEnabled: isPhoneHomeEnabled(),
      });
    } catch (err: any) {
      log.error(`Failed to fetch support status: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Failed to fetch support status" });
    }
  });

  // POST /api/support/register — manually trigger registration (for offline installs
  // that later get internet, or users who want to register after skipping onboarding)
  app.post("/api/support/register", isAuthenticated, requireAdmin, async (req: Request, res: Response) => {
    try {
      const userId = (req.session as any).nativeUserId ||
                     (req.user as any)?.id;
      if (!userId) {
        return res.status(401).json({ message: "Not authenticated" });
      }

      // Fail closed on the server-stamped role only — never the untrusted IdP
      // id_token claim (a user-influenceable attribute could set claims.role).
      const userRole = (req.user as any)?.role;
      if (!["admin", "superadmin"].includes(userRole)) {
        return res.status(403).json({ message: "Admin role required" });
      }

      const { companyName } = req.body;

      // Save companyName on the user record if provided
      if (companyName) {
        await storage.updateUser(userId, { companyName } as any);
      }

      // Fetch fresh user data for the ping
      const [user] = await db
        .select()
        .from(users)
        .where(eq(users.id, userId))
        .limit(1);

      if (!user?.email) {
        return res.status(400).json({ message: "User has no email address" });
      }

      if (process.env.EXSIEM_OFFLINE === "true") {
        return res.json({
          success: false,
          message: "This installation is running in offline mode. Set EXSIEM_REGISTRATION_URL in .env to enable registration.",
        });
      }

      if (!process.env.EXSIEM_REGISTRATION_URL?.trim()) {
        return res.json({
          success: false,
          message: "EXSIEM_REGISTRATION_URL is not configured. Ask your administrator to set it in .env.",
        });
      }

      await scheduleRegistrationPing({
        email: user.email,
        firstName: user.firstName,
        lastName: user.lastName,
        companyName: companyName || (user as any).companyName,
      });

      res.json({ success: true, message: "Registration ping sent." });
    } catch (err: any) {
      log.error(`Manual registration error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Registration failed" });
    }
  });
}
