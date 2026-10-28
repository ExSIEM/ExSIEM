/**
 * Saved searches — an analyst's stored ExQL queries. *
 * Lifted verbatim out of server/routes.ts as part of splitting that file, and
 * registered at exactly the position the block occupied so Express matching
 * order is unchanged. tests/route-inventory-stable.test.ts proves it: a
 * behaviour-preserving extraction produces NO diff in the recorded table.
 */
import type { Express } from "express";
import { isAuthenticated } from "../auth";
import { requireAnalyst } from "../rbac";
import { coerceAlertMinResults, createSavedSearch, deleteSavedSearch, getSavedSearch, runSavedSearch, updateSavedSearch } from "../savedSearches";
import {
  answerSavedSearchNotOwned, inheritedSavedSearchFor, presentInheritedSavedSearch, runInheritedSavedSearch, savedSearchListFor,
} from "../inheritedSavedSearches";
import { SAVED_SEARCH_CONTENT, clearOptOutsOfContent } from "../inheritedContent";
import { optOutHandlersFor } from "../inheritedOptOut";
import { apiLimiter, enforceTenantIsolation } from "../security";
import { asyncHandler } from "../lib/asyncHandler";
import { createChildLogger } from "../logger";

const routeLog = createChildLogger("routes:saved-searches");

// A child's opt-out of an inherited saved search, and the owner's view of who
// opted out (server/inheritedOptOut.ts, the contract every content type shares).
const optOut = optOutHandlersFor({
  contentType: SAVED_SEARCH_CONTENT,
  idKey: "searchId",
  appliesFrom: "the next list read",
  ownRow: async (tenantId, id) => { const s = await getSavedSearch(id); return s && s.tenantId === tenantId ? s : null; },
  inheritedFor: inheritedSavedSearchFor,
});

export function registerSavedSearchRoutes(app: Express): void {
// ── Saved searches ───────────────────────────────────────────────────────
// Frontend at client/src/pages/saved-searches.tsx uses these endpoints.
// Underlying CRUD already exists in server/savedSearches.ts; this just
// exposes it over HTTP with tenant scoping.

// The tenant's own searches, then the ones it inherits and may see (phase 2b: read-only, marked with the owner's name).
app.get("/api/saved-searches", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    res.json(await savedSearchListFor(tenantId));
  } catch (error: any) {
    routeLog.error(`Error listing saved searches: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to list saved searches" });
  }
});

app.post("/api/saved-searches", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const { name, query, description, schedule, isEnabled, alertOnResults, alertSeverity, alertMinResults, tags, appliesToChildren, childMayDisable } = req.body ?? {};
    if (!name || !query) return res.status(400).json({ message: "name and query are required" });
    const ALLOWED_SEVERITY = new Set(["critical", "high", "medium", "low"]);
    const sev = ALLOWED_SEVERITY.has(alertSeverity) ? alertSeverity : "medium";
    const search = await createSavedSearch({
      tenantId,
      name: String(name).slice(0, 200),
      // Cap query length like every sibling field. Uncapped, a ~1 MB ExQL query
      // (bounded only by the global body limit) would persist and, if scheduled,
      // be re-parsed/executed every scheduler cycle.
      query: String(query).slice(0, 10000),
      description: description ? String(description).slice(0, 2000) : undefined,
      schedule: schedule ? String(schedule).slice(0, 200) : undefined,
      isEnabled: isEnabled !== false,
      alertOnResults: !!alertOnResults,
      alertSeverity: sev,
      alertMinResults: alertMinResults === undefined ? 1 : coerceAlertMinResults(alertMinResults),
      tags: Array.isArray(tags) ? tags.slice(0, 50).map((t: any) => String(t).slice(0, 100)) : [],
      createdBy: (req as any).user?.claims?.sub,
      // Policy propagation (phase 2b): in force for the tenants below this one, and whether they may opt out.
      appliesToChildren: appliesToChildren === true,
      childMayDisable: childMayDisable === true,
    });
    res.status(201).json(search);
  } catch (error: any) {
    routeLog.error(`Error creating saved search: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to create saved search" });
  }
});

// Single-item GET (closes an API_GAPS backlog entry): the editing UI previously
// fetched the whole list and filtered client-side. Tenant-scoped read.
app.get("/api/saved-searches/:id", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const existing = await getSavedSearch(String(req.params.id));
    if (!existing || existing.tenantId !== tenantId) {
      // An inherited search this workspace may see (phase 2b): the owner's row, read-only, under the viewer's tenant.
      const hit = tenantId ? await inheritedSavedSearchFor(tenantId, String(req.params.id)) : null;
      if (!hit) return res.status(404).json({ message: "Saved search not found" });
      return res.json(presentInheritedSavedSearch(hit.item, tenantId, hit.ownerName));
    }
    res.json(existing);
  } catch (error: any) {
    routeLog.error(`Error fetching saved search: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch saved search" });
  }
});

app.patch("/api/saved-searches/:id", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    // Verify the search exists and belongs to this tenant before patching. An
    // inherited search the tenant may see is a 403 that says where to change it.
    const existing = await getSavedSearch(String(req.params.id));
    if (!existing || existing.tenantId !== tenantId) return answerSavedSearchNotOwned(res, tenantId, String(req.params.id));
    const patch: any = {};
    const { name, query, description, schedule, isEnabled, alertOnResults, alertSeverity, alertMinResults, tags, appliesToChildren, childMayDisable } = req.body ?? {};
    if (appliesToChildren !== undefined) patch.appliesToChildren = appliesToChildren === true;
    if (childMayDisable !== undefined)   patch.childMayDisable = childMayDisable === true;
    if (name !== undefined)            patch.name = String(name).slice(0, 200);
    if (query !== undefined)           patch.query = String(query).slice(0, 10000);
    if (description !== undefined)     patch.description = description === null ? null : String(description).slice(0, 2000);
    if (schedule !== undefined)        patch.schedule = schedule === null ? null : String(schedule).slice(0, 200);
    if (isEnabled !== undefined)       patch.isEnabled = !!isEnabled;
    if (alertOnResults !== undefined)  patch.alertOnResults = !!alertOnResults;
    if (alertSeverity !== undefined && ["critical","high","medium","low"].includes(alertSeverity)) patch.alertSeverity = alertSeverity;
    if (alertMinResults !== undefined)   patch.alertMinResults = coerceAlertMinResults(alertMinResults);
    if (Array.isArray(tags))           patch.tags = tags.slice(0, 50).map((t: any) => String(t).slice(0, 100));
    const updated = await updateSavedSearch(String(req.params.id), patch, tenantId);
    if (!updated) return res.status(404).json({ message: "Saved search not found" });
    res.json(updated);
  } catch (error: any) {
    routeLog.error(`Error updating saved search: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to update saved search" });
  }
});

app.delete("/api/saved-searches/:id", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const ok = await deleteSavedSearch(String(req.params.id), tenantId);
    if (!ok) return answerSavedSearchNotOwned(res, tenantId, String(req.params.id));
    await clearOptOutsOfContent(SAVED_SEARCH_CONTENT, String(req.params.id)).catch(() => undefined); // the children's opt-outs go with it
    res.json({ message: "Saved search deleted" });
  } catch (error: any) {
    routeLog.error(`Error deleting saved search: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to delete saved search" });
  }
});

app.post("/api/saved-searches/:id/run", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const search = await getSavedSearch(String(req.params.id), tenantId);
    // Inherited (phase 2b): runs here, writes nothing.
    if (!search) { const ran = await runInheritedSavedSearch(tenantId, String(req.params.id)); if (ran) return res.json(ran); }
    if (!search || search.tenantId !== tenantId) return res.status(404).json({ message: "Saved search not found" });
    // Pass tenantId so runSavedSearch is tenant-safe BY CONSTRUCTION (its internal
    // getSavedSearch is tenant-scoped), not only via the pre-check above — a future
    // caller that forgets the pre-check still can't run another tenant's query.
    const result = await runSavedSearch(String(req.params.id), tenantId);
    if (!result) return res.status(404).json({ message: "Saved search not found" });
    res.json(result);
  } catch (error: any) {
    routeLog.error(`Error running saved search: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to run saved search" });
  }
});

// Read the cached materialised result of a saved search — no ExQL
// re-execution. Used by dashboards / sidebars that pin saved searches:
// sub-10ms response for queries that would take 50–500ms to run live.
// If no run has happened yet, returns { cached: false } so the UI can
// show a "not yet computed" affordance.
app.get("/api/saved-searches/:id/cached", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const { getSavedSearchCachedResult } = await import("../savedSearches");
    const cached = await getSavedSearchCachedResult(String(req.params.id), tenantId);
    if (!cached) {
      // The cache holds the OWNER's rows: an inherited search this workspace may
      // see answers "not computed", never the parent's data.
      const hit = tenantId ? await inheritedSavedSearchFor(tenantId, String(req.params.id)) : null;
      if (!hit) return res.status(404).json({ message: "Saved search not found" });
      return res.json({ searchId: hit.item.row.id, searchName: hit.item.row.name, query: hit.item.row.query, cached: false, cachedAt: null, rows: [], totalCount: null, complete: false, inherited: true });
    }
    res.json(cached);
  } catch (error: any) {
    routeLog.error(`Error reading cached saved search: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to read cached saved search" });
  }
});

// A child tenant's opt-out of an inherited saved search (where the owner allows
// it), and the owner's view of which children opted out.
// `enforceTenantIsolation` is an async middleware that answers or calls next()
// itself; the lint rule cannot see that (same note as server/tuningRoutes.ts).
// eslint-disable-next-line @typescript-eslint/no-misused-promises
app.post("/api/saved-searches/:id/opt-out", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, asyncHandler(async (req: any, res: any) => optOut.optOut(req, res)));
// eslint-disable-next-line @typescript-eslint/no-misused-promises
app.delete("/api/saved-searches/:id/opt-out", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation, asyncHandler(async (req: any, res: any) => optOut.optIn(req, res)));
// eslint-disable-next-line @typescript-eslint/no-misused-promises
app.get("/api/saved-searches/:id/opt-outs", apiLimiter, isAuthenticated, enforceTenantIsolation, asyncHandler(async (req: any, res: any) => optOut.optOuts(req, res)));
}
