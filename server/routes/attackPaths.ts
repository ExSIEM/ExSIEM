/**
 * Attack paths — reachability between assets an attacker could traverse. *
 * Lifted verbatim out of server/routes.ts as part of splitting that file, and
 * registered at exactly the position the block occupied so Express matching
 * order is unchanged. tests/route-inventory-stable.test.ts proves it: a
 * behaviour-preserving extraction produces NO diff in the recorded table.
 */
import type { Express } from "express";
import { isAuthenticated } from "../auth";
import { requireAnalyst } from "../rbac";
import { apiLimiter, assertTenantAccess, enforceTenantIsolation } from "../security";
import { storage } from "../storage";
import { createChildLogger } from "../logger";

const routeLog = createChildLogger("routes:attack-paths");

export function registerAttackPathRoutes(app: Express): void {
// ATTACK PATH VISUALIZATION API
// ==========================================

app.get("/api/attack-paths", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const offenseId = req.query.offenseId as string | undefined;
    const paths = await storage.getAttackPaths(offenseId, tenantId);
    res.json(paths);
  } catch (error: any) {
    routeLog.error(`Error fetching attack paths: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch attack paths" });
  }
});

// Registered BEFORE /:id — Express matches in order, so a "/stats" route
// declared after it would be captured as an attack-path id and 404.
//
// The page's four headline cards used to be folded in the browser over the
// list response, which getAttackPaths() caps at 500. They therefore reported
// the loaded page, not the estate: "500 Attack Paths" for any tenant above
// 500, and "Affected Nodes" summed over an arbitrary created_at DESC slice.
// Counted in SQL here so the labels are true.
app.get("/api/attack-paths/stats", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const offenseId = req.query.offenseId as string | undefined;
    res.json(await storage.getAttackPathStats(offenseId, tenantId));
  } catch (error: any) {
    routeLog.error(`Error fetching attack path stats: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch attack path stats" });
  }
});

app.get("/api/attack-paths/:id", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const path = await storage.getAttackPath(req.params.id);
    if (!path) return res.status(404).json({ message: "Attack path not found" });
    if (!assertTenantAccess(req, res, (path as any).tenantId, "Attack path")) return;
    const nodes = await storage.getAttackPathNodes(req.params.id);
    const edges = await storage.getAttackPathEdges(req.params.id);
    res.json({ ...path, nodes, edges });
  } catch (error: any) {
    routeLog.error(`Error fetching attack path: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch attack path" });
  }
});

app.post("/api/attack-paths", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const { nodes, edges, ...pathData } = req.body;
    
    const path = await storage.createAttackPath({
      ...pathData,
      tenantId,
      totalNodes: nodes?.length || 0,
      totalEdges: edges?.length || 0
    });

    const createdNodes: Record<string, string> = {};
    if (nodes && Array.isArray(nodes)) {
      const nodeResults = await Promise.all(nodes.map((node: any) =>
        storage.createAttackPathNode({ ...node, attackPathId: path.id })
      ));
      nodeResults.forEach((createdNode: any, idx: number) => {
        const node = nodes[idx];
        createdNodes[node.tempId || node.nodeLabel] = createdNode.id;
      });
    }

    if (edges && Array.isArray(edges)) {
      await Promise.all(edges.map((edge: any) =>
        storage.createAttackPathEdge({
          ...edge,
          attackPathId: path.id,
          sourceNodeId: createdNodes[edge.sourceNodeTempId] || edge.sourceNodeId,
          targetNodeId: createdNodes[edge.targetNodeTempId] || edge.targetNodeId
        })
      ));
    }

    res.status(201).json(path);
  } catch (error: any) {
    routeLog.error(`Error creating attack path: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to create attack path" });
  }
});

app.patch("/api/attack-paths/:id", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const existing = await storage.getAttackPath(req.params.id);
    if (!existing) return res.status(404).json({ message: "Attack path not found" });
    if (!assertTenantAccess(req, res, (existing as any).tenantId, "Attack path")) return;
    const { tenantId: _, ...updateData } = req.body;
    const path = await storage.updateAttackPath(req.params.id, updateData);
    res.json(path);
  } catch (error: any) {
    routeLog.error(`Error updating attack path: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to update attack path" });
  }
});

app.delete("/api/attack-paths/:id", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const existing = await storage.getAttackPath(req.params.id);
    if (!existing) return res.status(404).json({ message: "Attack path not found" });
    if (!assertTenantAccess(req, res, (existing as any).tenantId, "Attack path")) return;
    await storage.deleteAttackPath(req.params.id, (req as any).tenantId);
    res.json({ success: true });
  } catch (error: any) {
    routeLog.error(`Error deleting attack path: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to delete attack path" });
  }
});
}
