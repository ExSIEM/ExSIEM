import { Request, Response } from "express";
import { createChildLogger } from "../logger";
const onboardLog = createChildLogger("onboarding");
import { storage } from "../storage";
import { isAuthenticated } from "../auth";
import { apiLimiter } from "../security";
import type { Router } from "express";
import { z } from "zod";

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
      onboardLog.error("Error fetching onboarding progress:", { error: (error as any)?.message });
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
      onboardLog.error("Error completing onboarding step:", { error: (error as any)?.message });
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
      onboardLog.error("Error updating onboarding progress:", { error: (error as any)?.message });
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
      onboardLog.error("Error resetting onboarding progress:", { error: (error as any)?.message });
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
      onboardLog.error("Error skipping onboarding:", { error: (error as any)?.message });
      res.status(500).json({ message: "Failed to skip onboarding" });
    }
  });

  // Get onboarding statistics (for admin dashboard)
  router.get("/api/onboarding/stats", isAuthenticated, async (req: any, res: Response) => {
    try {
      // This would require additional database queries to get aggregated stats
      // For now, return basic placeholder data
      const stats = {
        totalUsers: 0,
        completedOnboarding: 0,
        averageCompletionTime: 0,
        dropoffByStep: {},
      };

      res.json(stats);
    } catch (error) {
      onboardLog.error("Error fetching onboarding stats:", { error: (error as any)?.message });
      res.status(500).json({ message: "Failed to fetch onboarding statistics" });
    }
  });
}