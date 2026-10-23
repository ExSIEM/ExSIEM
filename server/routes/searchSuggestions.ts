/**
 * Search suggestions: the host and user names this tenant has seen.
 *
 * GET /api/logs/suggest?kind=host|user&q=<typed so far>&limit=<1-50>
 *
 * What Log Search's dropdowns offer as you type — after `host:` or `user:` in
 * the search bar, under a bare word, and in the Host and User quick filters.
 * Names come from the tenant's own logs as they are stored, its registered
 * agents and its network assets (server/observedValues.ts); names that START
 * with what was typed come first, then the most recently seen. Analyst and up,
 * tenant-isolated, like the search the suggestion feeds. Registered from
 * server/index.ts so the route layer's largest module does not grow for it,
 * and replayed by tools/route-inventory.ts in that position.
 */
import type { Express, Request, Response } from "express";
import { isAuthenticated } from "../auth";
import { apiLimiter, enforceTenantIsolation } from "../security";
import { requireAnalyst } from "../rbac";
import { asyncHandler } from "../lib/asyncHandler";
import { suggestObservedValues, MAX_OBSERVED_VALUE_LENGTH, type ObservedKind } from "../observedValues";

const KINDS: readonly ObservedKind[] = ["host", "user"];

export function registerSearchSuggestionRoutes(app: Express): void {
  // Both async: wrapped so a rejection reaches the error middleware instead of
  // leaving the request open (server/lib/asyncHandler.ts).
  const tenantIsolation = asyncHandler(enforceTenantIsolation);
  app.get("/api/logs/suggest", isAuthenticated, apiLimiter, requireAnalyst, tenantIsolation, asyncHandler(async (req: Request, res: Response) => {
    const kind = String(req.query.kind ?? "") as ObservedKind;
    if (!KINDS.includes(kind)) {
      return res.status(400).json({ error: `kind must be one of: ${KINDS.join(", ")}` });
    }
    const q = typeof req.query.q === "string" ? req.query.q : "";
    if (q.length > MAX_OBSERVED_VALUE_LENGTH) {
      return res.status(400).json({ error: `q is longer than ${MAX_OBSERVED_VALUE_LENGTH} characters` });
    }
    const limitRaw = Number(req.query.limit ?? 10);
    const limit = Number.isFinite(limitRaw) ? limitRaw : 10;
    const tenantId: string | null = (req as any).tenantId ?? null;
    // The all-tenants aggregate view has no one tenant whose names to offer;
    // suggestions are per tenant, like the lists they are drawn from.
    if (!tenantId) return res.json({ kind, q, suggestions: [] });
    try {
      const suggestions = await suggestObservedValues(tenantId, kind, q, limit);
      res.set("Cache-Control", "private, max-age=15");
      return res.json({ kind, q, suggestions });
    } catch {
      return res.status(500).json({ error: "Suggestions are unavailable" });
    }
  }));
}
