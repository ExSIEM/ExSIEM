/**
 * Investigation notebooks over HTTP (server/notebooks.ts holds the model).
 *
 *   GET    /api/notebooks                 list (optional ?caseId=)
 *   POST   /api/notebooks                 create
 *   GET    /api/notebooks/:id             read
 *   PUT    /api/notebooks/:id             save title, case link and cells
 *   POST   /api/notebooks/:id/cells       append one cell (Log Search's "Add to notebook")
 *   DELETE /api/notebooks/:id             delete
 *   POST   /api/notebooks/:id/cells/:cellId/run   run one query cell, store its snapshot
 *   GET    /api/notebooks/:id/export.md   the notebook as Markdown
 *
 * Analysts and up, scoped to the caller's tenant. The run route carries the same
 * limiter and in-flight cap as /api/exql/execute, so a notebook is not a way
 * around search's limits.
 */
import type { Express } from "express";
import { isAuthenticated } from "../auth";
import { requireAnalyst } from "../rbac";
import { apiLimiter, enforceTenantIsolation, exqlSearchLimiter } from "../security";
import { exqlInFlightCap } from "../exqlInFlight";
import { asyncHandler } from "../lib/asyncHandler";
import { enrichExQLQuery } from "./featureRoutes";
import {
  appendCell, appendCellSchema, caseBelongsToTenant, cellsAreValid, createNotebook, deleteNotebook, getNotebook, listNotebooks,
  notebookInputSchema, notebookToMarkdown, runQueryCell, updateNotebook,
} from "../notebooks";

const tenantOf = (req: any): string | null => (typeof req.tenantId === "string" && req.tenantId ? req.tenantId : null);
const userOf = (req: any): string | null => req.user?.id ?? req.user?.claims?.sub ?? null;

export function registerNotebookRoutes(app: Express): void {
  // `enforceTenantIsolation` is an async middleware that answers or calls next()
  // itself; the lint rule cannot see that (same note as ruleEvaluationRoutes.ts).
  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  app.get("/api/notebooks", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, asyncHandler(async (req: any, res) => {
    const tenantId = tenantOf(req);
    if (!tenantId) return res.status(400).json({ message: "Tenant context required" });
    const caseId = typeof req.query.caseId === "string" && req.query.caseId ? req.query.caseId : null;
    res.json(await listNotebooks(tenantId, caseId));
  }));

  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  app.post("/api/notebooks", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, asyncHandler(async (req: any, res) => {
    const tenantId = tenantOf(req);
    if (!tenantId) return res.status(400).json({ message: "Tenant context required" });
    const parsed = notebookInputSchema.safeParse(req.body ?? {});
    if (!parsed.success) return res.status(400).json({ message: "Invalid notebook", errors: parsed.error.issues.slice(0, 10) });
    const bad = cellsAreValid(parsed.data.cells ?? []);
    if (bad) return res.status(400).json({ message: bad });
    // A new notebook's query cells start without results: only a run writes one.
    const cells = (parsed.data.cells ?? []).map((c) => ({ ...c, result: null }));
    if (parsed.data.caseId && !(await caseBelongsToTenant(parsed.data.caseId, tenantId))) return res.status(400).json({ message: "No such case in this tenant" });
    res.status(201).json(await createNotebook(tenantId, userOf(req), { ...parsed.data, cells }));
  }));

  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  app.get("/api/notebooks/:id/export.md", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, asyncHandler(async (req: any, res) => {
    const tenantId = tenantOf(req);
    if (!tenantId) return res.status(400).json({ message: "Tenant context required" });
    const n = await getNotebook(String(req.params.id), tenantId);
    if (!n) return res.status(404).json({ message: "Notebook not found" });
    const name = n.title.replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 80) || "notebook";
    res.setHeader("Content-Type", "text/markdown; charset=utf-8");
    res.setHeader("Content-Disposition", `attachment; filename="${name}.md"`);
    res.setHeader("X-Content-Type-Options", "nosniff"); // also global (helmet); stated here so the export never renders as HTML
    res.send(notebookToMarkdown(n));
  }));

  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  app.get("/api/notebooks/:id", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, asyncHandler(async (req: any, res) => {
    const tenantId = tenantOf(req);
    if (!tenantId) return res.status(400).json({ message: "Tenant context required" });
    const n = await getNotebook(String(req.params.id), tenantId);
    if (!n) return res.status(404).json({ message: "Notebook not found" });
    res.json(n);
  }));

  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  app.put("/api/notebooks/:id", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, asyncHandler(async (req: any, res) => {
    const tenantId = tenantOf(req);
    if (!tenantId) return res.status(400).json({ message: "Tenant context required" });
    const previous = await getNotebook(String(req.params.id), tenantId);
    if (!previous) return res.status(404).json({ message: "Notebook not found" });
    const parsed = notebookInputSchema.safeParse(req.body ?? {});
    if (!parsed.success) return res.status(400).json({ message: "Invalid notebook", errors: parsed.error.issues.slice(0, 10) });
    if (parsed.data.cells) {
      const bad = cellsAreValid(parsed.data.cells);
      if (bad) return res.status(400).json({ message: bad });
    }
    if (parsed.data.caseId && parsed.data.caseId !== previous.caseId && !(await caseBelongsToTenant(parsed.data.caseId, tenantId))) {
      return res.status(400).json({ message: "No such case in this tenant" });
    }
    const saved = await updateNotebook(previous.id, tenantId, userOf(req), parsed.data, previous);
    if (!saved) return res.status(409).json({ message: "This notebook changed since you opened it (another save, or a query added from Log Search). Reload it, then make your change again." });
    res.json(saved);
  }));

  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  app.post("/api/notebooks/:id/cells", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, asyncHandler(async (req: any, res) => {
    const tenantId = tenantOf(req);
    if (!tenantId) return res.status(400).json({ message: "Tenant context required" });
    const parsed = appendCellSchema.safeParse(req.body ?? {});
    if (!parsed.success) return res.status(400).json({ message: "Invalid cell", errors: parsed.error.issues.slice(0, 10) });
    const r = await appendCell(String(req.params.id), tenantId, userOf(req), parsed.data);
    if (r.status !== 201) return res.status(r.status).json({ message: r.error });
    res.status(201).json(r.cell);
  }));

  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  app.delete("/api/notebooks/:id", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, asyncHandler(async (req: any, res) => {
    const tenantId = tenantOf(req);
    if (!tenantId) return res.status(400).json({ message: "Tenant context required" });
    if (!(await deleteNotebook(String(req.params.id), tenantId))) return res.status(404).json({ message: "Notebook not found" });
    res.status(204).end();
  }));

  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  app.post("/api/notebooks/:id/cells/:cellId/run", exqlSearchLimiter, isAuthenticated, requireAnalyst, exqlInFlightCap, enforceTenantIsolation, asyncHandler(async (req: any, res) => {
    const tenantId = tenantOf(req);
    if (!tenantId) return res.status(400).json({ message: "Tenant context required" });
    const n = await getNotebook(String(req.params.id), tenantId);
    if (!n) return res.status(404).json({ message: "Notebook not found" });
    const r = await runQueryCell(n, String(req.params.cellId), tenantId, userOf(req), (q, tr) => enrichExQLQuery(q, tr));
    if (r.status !== 200) return res.status(r.status).json({ message: r.error });
    res.json(r.cell);
  }));
}
