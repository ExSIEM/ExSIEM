import { Request, Response } from "express";
import { createChildLogger } from "../logger";
const onboardLog = createChildLogger("onboarding");
import { storage } from "../storage";
import { isAuthenticated } from "../auth";
import { apiLimiter } from "../security";
import { requireAdmin } from "../rbac";
import type { Router } from "express";
import { z } from "zod";
import { db } from "../db";
import { onboardingProgress } from "@shared/schema";
import { eq, count, sql, isNotNull } from "drizzle-orm";

const onboardingProgressUpdateSchema = z.object({
  currentStep: z.number().int().min(1).max(20).optional(),
  completedSteps: z.array(z.number().int()).optional(),
  stepData: z.record(z.unknown()).optional(),
  isCompleted: z.boolean().optional(),
});

export function registerOnboardingRoutes(router: Router) {
  // Get onboarding progress for current user
  router.get("/api/onboarding/progress", isAuthenticated, apiLimiter, async (req: any, res: Response) => {
    try {
      const userId = req.user?.claims?.sub;
      if (!userId) {
        return res.status(401).json({ message: "User not authenticated" });
      }

      let progress = await storage.getOnboardingProgress(userId);
      
      // Create initial progress if none exists
      if (!progress) {
        progress = await storage.createOnboardingProgress({
          userId,
          tenantId: req.user?.claims?.tenantId || null,
          currentStep: 1,
          totalSteps: 8,
          completedSteps: [],
          stepData: {},
          lastActivityAt: new Date(),
        });
      }

      res.json(progress);
    } catch (error) {
      onboardLog.error(`Error fetching onboarding progress:: ${(error as any)?.message ?? String((error as any))}`, { stack: (error as any)?.stack });
      res.status(500).json({ message: "Failed to fetch onboarding progress" });
    }
  });

  // Complete a specific onboarding step
  router.post("/api/onboarding/complete-step", isAuthenticated, apiLimiter, async (req: any, res: Response) => {
    try {
      const userId = req.user?.claims?.sub;
      if (!userId) {
        return res.status(401).json({ message: "User not authenticated" });
      }

      const { stepNumber, stepData } = req.body;

      if (!stepNumber || typeof stepNumber !== 'number') {
        return res.status(400).json({ message: "Valid step number is required" });
      }

      if (stepNumber < 1 || stepNumber > 8) {
        return res.status(400).json({ message: "Step number must be between 1 and 8" });
      }

      const progress = await storage.completeOnboardingStep(userId, stepNumber, stepData);
      res.json(progress);
    } catch (error) {
      onboardLog.error(`Error completing onboarding step:: ${(error as any)?.message ?? String((error as any))}`, { stack: (error as any)?.stack });
      res.status(500).json({ message: "Failed to complete onboarding step" });
    }
  });

  // Update onboarding progress
  router.patch("/api/onboarding/progress", isAuthenticated, apiLimiter, async (req: any, res: Response) => {
    try {
      const userId = req.user?.claims?.sub;
      if (!userId) {
        return res.status(401).json({ message: "User not authenticated" });
      }

      const updates = onboardingProgressUpdateSchema.parse(req.body);
      const progress = await storage.updateOnboardingProgress(userId, updates);
      res.json(progress);
    } catch (error) {
      onboardLog.error(`Error updating onboarding progress:: ${(error as any)?.message ?? String((error as any))}`, { stack: (error as any)?.stack });
      res.status(500).json({ message: "Failed to update onboarding progress" });
    }
  });

  // Reset onboarding progress
  router.post("/api/onboarding/reset", isAuthenticated, apiLimiter, async (req: any, res: Response) => {
    try {
      const userId = req.user?.claims?.sub;
      if (!userId) {
        return res.status(401).json({ message: "User not authenticated" });
      }

      const progress = await storage.resetOnboardingProgress(userId);
      res.json(progress);
    } catch (error) {
      onboardLog.error(`Error resetting onboarding progress:: ${(error as any)?.message ?? String((error as any))}`, { stack: (error as any)?.stack });
      res.status(500).json({ message: "Failed to reset onboarding progress" });
    }
  });

  // Skip onboarding (mark as completed)
  router.post("/api/onboarding/skip", isAuthenticated, async (req: any, res: Response) => {
    try {
      const userId = req.user?.claims?.sub;
      if (!userId) {
        return res.status(401).json({ message: "User not authenticated" });
      }

      const progress = await storage.updateOnboardingProgress(userId, {
        isCompleted: true,
        completedAt: new Date(),
        currentStep: 8,
        completedSteps: [1, 2, 3, 4, 5, 6, 7, 8],
      });

      res.json(progress);
    } catch (error) {
      onboardLog.error(`Error skipping onboarding:: ${(error as any)?.message ?? String((error as any))}`, { stack: (error as any)?.stack });
      res.status(500).json({ message: "Failed to skip onboarding" });
    }
  });

  // Get onboarding statistics (for admin dashboard)
  router.get("/api/onboarding/stats", isAuthenticated, requireAdmin, async (req: any, res: Response) => {
    try {
      const [totals] = await db
        .select({
          total: count(),
          completed: sql<number>`count(*) filter (where is_completed = true)`,
          avgMs: sql<number>`avg(extract(epoch from (completed_at - started_at)) * 1000) filter (where completed_at is not null and started_at is not null)`,
        })
        .from(onboardingProgress);

      // Build step dropoff counts from completedSteps JSONB arrays
      const rows = await db.select({ completedSteps: onboardingProgress.completedSteps })
        .from(onboardingProgress);

      const dropoffByStep: Record<number, number> = {};
      for (const row of rows) {
        const steps = Array.isArray(row.completedSteps) ? (row.completedSteps as number[]) : [];
        for (const step of steps) {
          dropoffByStep[step] = (dropoffByStep[step] || 0) + 1;
        }
      }

      res.json({
        totalUsers: Number(totals?.total ?? 0),
        completedOnboarding: Number(totals?.completed ?? 0),
        averageCompletionTime: Math.round(Number(totals?.avgMs ?? 0)),
        dropoffByStep,
      });
    } catch (error) {
      onboardLog.error(`Error fetching onboarding stats:: ${(error as any)?.message ?? String((error as any))}`, { stack: (error as any)?.stack });
      res.status(500).json({ message: "Failed to fetch onboarding statistics" });
    }
  });
}