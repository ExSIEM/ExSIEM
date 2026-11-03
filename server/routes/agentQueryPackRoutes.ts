/**
 * Agent query packs — the admin API.
 *
 *   GET    /api/agent-query-packs            the tenant's packs
 *   POST   /api/agent-query-packs            create (name, queryType, params, targetSpec, intervalSecs, …)
 *   PATCH  /api/agent-query-packs/:id        change any field; a disabled pack keeps its snapshots
 *   DELETE /api/agent-query-packs/:id        remove it and its snapshots
 *   POST   /api/agent-query-packs/:id/run    fan it out now (a manual run also moves the schedule)
 *   GET    /api/agent-query-packs/:id/runs   the batches this pack produced, newest first
 *
 * Admin-only, tenant-isolated, the same guards as the live-query broadcast.
 * Behaviour lives in server/agentQueryPacks.ts.
 *
 * #StumpIndustriesLLC;)
 */
import type { Express, Request, Response } from "express";
import { and, desc, eq } from "drizzle-orm";
import { agentQueryPacks, agentQueryPackSnapshots, agentQueryBatches } from "@shared/schema";
import { db } from "../db";
import { isAuthenticated } from "../auth";
import { apiLimiter, enforceTenantIsolation } from "../security";
import { requireAdmin } from "../rbac";
import { createChildLogger } from "../logger";
import { asyncHandler } from "../lib/asyncHandler";
import { runAgentQueryPack, validatePackInput } from "../agentQueryPacks";

const plog = createChildLogger("agent-query-pack-routes");

export function registerAgentQueryPackRoutes(app: Express): void {
  const chain = [isAuthenticated, apiLimiter, requireAdmin, enforceTenantIsolation];
  const tenantOf = (req: Request): string => String((req as any).tenantId ?? "");

  app.get("/api/agent-query-packs", ...chain, asyncHandler(async (req: Request, res: Response) => {
    const tenantId = tenantOf(req);
    if (!tenantId) return res.status(400).json({ message: "No tenant context" });
    const rows = await db.select().from(agentQueryPacks).where(eq(agentQueryPacks.tenantId, tenantId)).orderBy(desc(agentQueryPacks.createdAt));
    res.json(rows);
  }));

  app.post("/api/agent-query-packs", ...chain, asyncHandler(async (req: Request, res: Response) => {
    const tenantId = tenantOf(req);
    if (!tenantId) return res.status(400).json({ message: "No tenant context" });
    const v = validatePackInput(req.body ?? {});
    if (!v.ok) return res.status(400).json({ message: v.message });
    const [created] = await db.insert(agentQueryPacks).values({
      tenantId, createdBy: (req as any).user?.id ?? null, ...v.value,
    } as any).returning();
    plog.info(`pack "${created.name}" created (${created.queryType} every ${created.intervalSecs}s)`, { tenantId, packId: created.id });
    res.status(201).json(created);
  }));

  app.patch("/api/agent-query-packs/:id", ...chain, asyncHandler(async (req: Request, res: Response) => {
    const tenantId = tenantOf(req);
    const [existing] = await db.select().from(agentQueryPacks).where(and(eq(agentQueryPacks.id, req.params.id), eq(agentQueryPacks.tenantId, tenantId))).limit(1);
    if (!existing) return res.status(404).json({ message: "Pack not found" });
    const v = validatePackInput(req.body ?? {}, true);
    if (!v.ok) return res.status(400).json({ message: v.message });
    if (Object.keys(v.value).length === 0) return res.status(400).json({ message: "Nothing to change" });
    const [updated] = await db.update(agentQueryPacks).set({ ...v.value, updatedAt: new Date() } as any)
      .where(eq(agentQueryPacks.id, existing.id)).returning();
    res.json(updated);
  }));

  app.delete("/api/agent-query-packs/:id", ...chain, asyncHandler(async (req: Request, res: Response) => {
    const tenantId = tenantOf(req);
    const deleted = await db.delete(agentQueryPacks).where(and(eq(agentQueryPacks.id, req.params.id), eq(agentQueryPacks.tenantId, tenantId))).returning({ id: agentQueryPacks.id });
    if (deleted.length === 0) return res.status(404).json({ message: "Pack not found" });
    await db.delete(agentQueryPackSnapshots).where(eq(agentQueryPackSnapshots.packId, req.params.id));
    res.json({ deleted: true, id: req.params.id });
  }));

  app.post("/api/agent-query-packs/:id/run", ...chain, asyncHandler(async (req: Request, res: Response) => {
    const tenantId = tenantOf(req);
    const [pack] = await db.select().from(agentQueryPacks).where(and(eq(agentQueryPacks.id, req.params.id), eq(agentQueryPacks.tenantId, tenantId))).limit(1);
    if (!pack) return res.status(404).json({ message: "Pack not found" });
    const r = await runAgentQueryPack(pack, "manual", (req as any).user?.id ?? null);
    if (!r.ok) return res.status(r.status).json({ message: r.message });
    res.status(201).json({ batchId: r.batchId, totalTargets: r.totalTargets });
  }));

  app.get("/api/agent-query-packs/:id/runs", ...chain, asyncHandler(async (req: Request, res: Response) => {
    const tenantId = tenantOf(req);
    const [pack] = await db.select({ id: agentQueryPacks.id }).from(agentQueryPacks).where(and(eq(agentQueryPacks.id, req.params.id), eq(agentQueryPacks.tenantId, tenantId))).limit(1);
    if (!pack) return res.status(404).json({ message: "Pack not found" });
    const limit = Math.min(Math.max(parseInt(String(req.query.limit ?? "50"), 10) || 50, 1), 500);
    const batches = await db.select().from(agentQueryBatches)
      .where(eq(agentQueryBatches.tenantId, tenantId)).orderBy(desc(agentQueryBatches.createdAt)).limit(2000);
    res.json(batches.filter((b: any) => b.targetSpec?.packId === pack.id).slice(0, limit));
  }));
}
