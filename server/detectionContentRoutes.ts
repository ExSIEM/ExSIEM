import type { Express, Request, Response } from "express";
import { z } from "zod";
import { isAuthenticated } from "./auth";
import { requireContentDev } from "./rbac";
import { apiLimiter, enforceTenantIsolation } from "./security";
import { createChildLogger } from "./logger";
import {
  getCatalog,
  setCatalogEnabled,
  getSources,
  addSource,
  removeSource,
  setSourceEnabled,
  pollSource,
  toSafeSource,
  ensureDetectionContentTable,
} from "./detectionContentHub";

const log = createChildLogger("detection-content-routes");

const sourceSchema = z.object({
  name: z.string().min(1).max(200),
  // Bounded, and revalidated as a public URL by addSource (isAllowedFetchUrl) —
  // the server fetches this, so it is an SSRF surface, not a display string.
  url: z.string().url().max(2048),
  format: z.enum(["sigma", "sigma_github_dir"]).default("sigma"),
  licence: z.string().max(200).optional().nullable(),
  // Deliberately defaults to false. See detectionContentHub: rules pulled on a
  // timer are executable content and must be reviewed before they can fire.
  autoEnableRules: z.boolean().default(false),
  pollIntervalMinutes: z.number().int().min(15).max(60 * 24 * 30).optional(),
  apiKey: z.string().max(4096).optional().nullable(),
});

export function registerDetectionContentRoutes(app: Express): void {
  // The curated catalogue: sources an operator can turn on with a toggle rather
  // than having to know a URL. Listed for every tenant, configured for none —
  // nothing is polled until someone enables it, so a fresh install makes no
  // outbound request it was not asked to make.
  app.get("/api/detection-content/catalog", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation,
    async (req: Request, res: Response) => {
      try {
        const tenantId = (req as any).tenantId as string;
        res.json(await getCatalog(tenantId));
      } catch (err: any) {
        log.error(`GET /detection-content/catalog failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
        res.status(500).json({ message: "Failed to load the detection content catalogue" });
      }
    });

  app.put("/api/detection-content/catalog/:catalogId", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation,
    async (req: Request, res: Response) => {
      try {
        const tenantId = (req as any).tenantId as string;
        const { isEnabled } = z.object({ isEnabled: z.boolean() }).parse(req.body);
        const result = await setCatalogEnabled(tenantId, req.params.catalogId, isEnabled);
        if (!result.ok) return res.status(404).json({ message: "Unknown catalogue entry" });
        res.json({
          catalogId: req.params.catalogId,
          isEnabled,
          sourceId: result.sourceId ?? null,
          // Say the safety property out loud at the moment it matters.
          message: isEnabled
            ? "Source enabled. Rules will import DISABLED — review and enable them on the Detection Rules page."
            : "Source disabled. Already-imported rules are left alone.",
        });
      } catch (err: any) {
        if (err instanceof z.ZodError) {
          return res.status(400).json({ message: "Validation error", errors: err.issues });
        }
        log.error(`PUT /detection-content/catalog/:id failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
        res.status(500).json({ message: "Failed to update the catalogue entry" });
      }
    });

  // List sources. Credentials are stripped by toSafeSource — a source row holds
  // an operator's API key for a paid content feed.
  app.get("/api/detection-content/sources", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation,
    async (req: Request, res: Response) => {
      try {
        const tenantId = (req as any).tenantId as string;
        const sources = await getSources(tenantId);
        res.json(sources.map(toSafeSource));
      } catch (err: any) {
        log.error(`GET /detection-content/sources failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
        res.status(500).json({ message: "Failed to list detection content sources" });
      }
    });

  app.post("/api/detection-content/sources", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation,
    async (req: Request, res: Response) => {
      try {
        const tenantId = (req as any).tenantId as string;
        const body = sourceSchema.parse(req.body);
        const created = await addSource(tenantId, body);
        res.status(201).json(toSafeSource(created));
      } catch (err: any) {
        if (err instanceof z.ZodError) {
          return res.status(400).json({ message: "Validation error", errors: err.issues });
        }
        if (err?.code === "URL_NOT_ALLOWED") return res.status(400).json({ message: err.message });
        log.error(`POST /detection-content/sources failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
        res.status(500).json({ message: "Failed to add detection content source" });
      }
    });

  app.patch("/api/detection-content/sources/:id", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation,
    async (req: Request, res: Response) => {
      try {
        const tenantId = (req as any).tenantId as string;
        const isEnabled = z.object({ isEnabled: z.boolean() }).parse(req.body).isEnabled;
        const okUpdate = await setSourceEnabled(tenantId, req.params.id, isEnabled);
        if (!okUpdate) return res.status(404).json({ message: "Source not found" });
        res.json({ id: req.params.id, isEnabled });
      } catch (err: any) {
        if (err instanceof z.ZodError) {
          return res.status(400).json({ message: "Validation error", errors: err.issues });
        }
        log.error(`PATCH /detection-content/sources/:id failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
        res.status(500).json({ message: "Failed to update source" });
      }
    });

  app.delete("/api/detection-content/sources/:id", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation,
    async (req: Request, res: Response) => {
      try {
        const tenantId = (req as any).tenantId as string;
        const removed = await removeSource(tenantId, req.params.id);
        if (!removed) return res.status(404).json({ message: "Source not found" });
        res.json({ removed: true });
      } catch (err: any) {
        log.error(`DELETE /detection-content/sources/:id failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
        res.status(500).json({ message: "Failed to remove source" });
      }
    });

  // Poll one source now, ignoring its schedule. Tenant-scoped: the source is
  // re-read for THIS tenant, so another tenant's id is a 404 rather than a poll.
  app.post("/api/detection-content/sources/:id/poll", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation,
    async (req: Request, res: Response) => {
      try {
        const tenantId = (req as any).tenantId as string;
        await ensureDetectionContentTable();
        const source = (await getSources(tenantId)).find((s) => s.id === req.params.id);
        if (!source) return res.status(404).json({ message: "Source not found" });
        const result = await pollSource(source);
        res.json({
          ...result,
          // Say plainly what happened to the imported rules, so an operator is
          // never left assuming new detections are live when they are not.
          rulesEnabled: source.autoEnableRules === true,
          message: source.autoEnableRules
            ? `Imported ${result.imported} rule(s), enabled.`
            : `Imported ${result.imported} rule(s) — DISABLED pending review. Enable them from the detection rules page.`,
        });
      } catch (err: any) {
        log.error(`POST /detection-content/sources/:id/poll failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
        res.status(500).json({ message: "Failed to poll source" });
      }
    });
}
