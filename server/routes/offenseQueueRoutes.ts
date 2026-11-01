/**
 * The offense queue over HTTP — the list and its counts — moved out of
 * server/routes.ts when they learned the aggregated tenant view.
 *
 *   GET /api/offenses          the page (filters, paging, X-Total-Count)
 *   GET /api/offenses/counts   the grouped counts the sidebar badge, the KPI
 *                              tiles and the stat cards read
 *
 * ONE tenant or the SET (tenant hierarchy, phase 3, server/tenantScope.ts): a
 * parent tenant's user reading with X-Tenant-Scope: aggregated gets their own
 * offenses plus those of every tenant aggregating to them, every row naming
 * its tenant (tenantId + tenantName); `?scopeTenant=<id>` narrows to one
 * tenant of the set. In the single-tenant view the queries, the cache keys and
 * the payload are the ones these routes always had.
 *
 * Caching: the single-tenant default page and counts are cached as before
 * (and dropped by the offense writes, which know the row's tenant). The
 * aggregated view is computed live — one indexed query over the set — rather
 * than cached under a key no write would know to drop.
 */
import type { Express } from "express";
import { and, desc, eq, ilike, inArray, or, sql } from "drizzle-orm";
import { offenses as offensesTable } from "@shared/schema";
import { isAuthenticated } from "../auth";
import { db } from "../db";
import { storage } from "../storage";
import { CacheService } from "../cacheService";
import { createChildLogger } from "../logger";
import { withOffenseSlaDeadlines } from "../offenseSla";
import { apiLimiter, enforceTenantIsolation } from "../security";
import { requireScope } from "../apiKeyService";
import { asyncHandler } from "../lib/asyncHandler";
import { isAggregated, narrowScopeToParam, tenantScopeSql, tenantScopeWhere, withTenantNames } from "../tenantScope";

const routeLog = createChildLogger("routes:offense-queue");

// enforceTenantIsolation is async; asyncHandler hands a rejection to next().
// It keeps the guard's NAME so the route inventory and the scope ratchet record
// these routes as tenant-isolated (as server/routes/tenantHierarchy.ts does).
const tenantIsolation = asyncHandler(enforceTenantIsolation);
Object.defineProperty(tenantIsolation, "name", { value: "enforceTenantIsolation" });

const OFFENSE_STATUSES = ["open", "investigating", "resolved", "closed", "false_positive"];

export function registerOffenseQueueRoutes(app: Express): void {
  app.get("/api/offenses", apiLimiter, isAuthenticated, requireScope("read:offenses"), tenantIsolation, asyncHandler(async (req: any, res) => {
    try {
      const tenantId = (req as any).tenantId;
      if (!narrowScopeToParam(req, res)) return;
      const aggregated = isAggregated(req);
      // The tenant predicate: one tenant, every tenant (superadmin "all"), or the set.
      const tenantWhere = tenantScopeWhere(req, offensesTable.tenantId);
      // Pagination: ?limit (1..500, default 500) + ?offset (>=0). Previously both were
      // ignored, so a client could never page past the first slice X-Total-Count advertised.
      const limit = Math.min(Math.max(parseInt(req.query.limit as string, 10) || 500, 1), 500);
      const offset = Math.max(parseInt(req.query.offset as string, 10) || 0, 0);

      // Optional SERVER-SIDE filters so the offenses page can paginate through
      // thousands of rows without loading them all: status (a single value, or
      // "active" = open+investigating), severity, and a text search over
      // title/description/category. When any filter is present the query is
      // computed live (cache bypassed) and X-Total-Count reflects the FILTERED
      // total, so the client's page controls are correct.
      const statusParam = typeof req.query.status === "string" ? req.query.status.trim() : "";
      const severityParam = typeof req.query.severity === "string" ? req.query.severity.trim() : "";
      const searchParam = typeof req.query.search === "string" ? req.query.search.trim() : "";
      const hasFilters = (!!statusParam && statusParam !== "all") || (!!severityParam && severityParam !== "all") || !!searchParam;

      if (hasFilters || aggregated) {
        const conds: any[] = [];
        if (tenantWhere) conds.push(tenantWhere);
        if (statusParam === "active") conds.push(inArray(offensesTable.status, ["open", "investigating"]));
        else if (statusParam.includes(",")) {
          // Comma-separated status list (e.g. resolved,closed,false_positive for the
          // artifacts page's closed tab), validated against the real vocabulary so a
          // junk value can't silently widen the filter to nothing.
          const statuses = statusParam.split(",").map((v: string) => v.trim()).filter((v: string) => OFFENSE_STATUSES.includes(v));
          if (statuses.length) conds.push(inArray(offensesTable.status, statuses));
        }
        else if (statusParam && statusParam !== "all") conds.push(eq(offensesTable.status, statusParam));
        if (severityParam && severityParam !== "all") conds.push(eq(offensesTable.severity, severityParam));
        if (searchParam) {
          const esc = (v: string) => v.replace(/[%_]/g, (m: string) => "\\" + m);
          const like = `%${esc(searchParam)}%`;
          // Also match the offense ID. The UI shows a short `#xxxxxxxx` prefix, so
          // accept a pasted full UUID, a bare prefix, or one with a leading `#`.
          const idLike = `%${esc(searchParam.replace(/^#/, ""))}%`;
          conds.push(or(
            ilike(offensesTable.title, like),
            ilike(offensesTable.description, like),
            ilike(offensesTable.category, like),
            sql`${offensesTable.id}::text ILIKE ${idLike}`,
          ));
        }
        const whereExpr = conds.length ? and(...conds) : undefined;
        // sort=risk|severity ranks the whole predicate (the priority lists); default is recency.
        const rank = req.query.sort === "risk" ? [desc(offensesTable.riskScore)] : req.query.sort === "severity" ? [sql`CASE ${offensesTable.severity} WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END`] : [];
        const [items, totalRows] = await Promise.all([
          db.select().from(offensesTable).where(whereExpr)
            .orderBy(...rank, desc(offensesTable.lastUpdated), desc(offensesTable.id)).limit(limit).offset(offset),
          db.select({ n: sql<number>`count(*)::int` }).from(offensesTable).where(whereExpr),
        ]);
        const total = Number((totalRows as any)[0]?.n ?? items.length);
        // no-store, not max-age: the page refetches this URL right after creating an
        // offense, and a browser-cached copy hid the new offense until a reload
        // (B48-UI-P2-02). Load protection is the in-process CacheService, which POST invalidates.
        res.set("Cache-Control", "private, no-store");
        res.setHeader("X-Total-Count", String(total));
        // slaDeadline from EACH ROW's tenant policy in the aggregated view (null tenant → the row's own; server/offenseSla.ts)
        return res.json(await withTenantNames(req, await withOffenseSlaDeadlines(aggregated ? null : tenantId, items)));
      }

      // Only the default full page is cached (its invalidation key is
      // `offenses:${tenantId}`, deleted on create/update). Explicit paginated
      // requests bypass the cache so they never serve a stale or wrong slice.
      const isDefaultPage = limit === 500 && offset === 0;
      const cache = CacheService.getInstance();
      const cacheKey = `offenses:${tenantId}`;
      if (isDefaultPage) {
        const cached = cache.get<any[]>('query', cacheKey);
        if (cached) {
          // Cached body already includes the count value from the original
          // computation; we still need to set X-Total-Count on every response.
          const total = (cached as any)._total ?? cached.length;
          res.set("Cache-Control", "private, no-store"); // B48-UI-P2-02: browser cache hid the just-created offense
          res.setHeader("X-Total-Count", String(total));
          return res.json(await withOffenseSlaDeadlines(tenantId, (cached as any)._items ?? cached));
        }
      }
      // Run page + total count concurrently. The count uses the same tenant
      // predicate so the UI knows the full size regardless of the page slice.
      const [items, totalRows] = await Promise.all([
        storage.getOffenses(tenantId, limit, offset),
        db.select({ n: sql<number>`count(*)::int` }).from(offensesTable).where(eq(offensesTable.tenantId, tenantId)),
      ]);
      const total = Number((totalRows as any)[0]?.n ?? items.length);
      if (isDefaultPage) cache.set('query', cacheKey, { _items: items, _total: total } as any);
      res.set("Cache-Control", "private, no-store"); // B48-UI-P2-02: browser cache hid the just-created offense
      res.setHeader("X-Total-Count", String(total));
      res.json(await withOffenseSlaDeadlines(tenantId, items));
    } catch (error: any) {
      routeLog.error(`Error fetching offenses: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ message: "Failed to fetch offenses" });
    }
  }));

  // Lightweight offense COUNTS — computed entirely in SQL so callers that only
  // need aggregates (the sidebar critical badge on EVERY page, dashboard KPIs,
  // the offenses stat cards) don't fetch up to 500 offense rows just to reduce
  // them client-side. That pattern was both wasteful (a large payload app-wide)
  // AND wrong: the client tally was over the capped 500-row page, so on a busy
  // tenant the counts silently under-reported. Single grouped query, tenant
  // scoped, short-cached with explicit invalidation on offense create/update.
  // Registered BEFORE `/api/offenses/:id` so "counts" isn't captured as an id.
  app.get("/api/offenses/counts", apiLimiter, isAuthenticated, requireScope("read:offenses"), tenantIsolation, asyncHandler(async (req: any, res) => {
    try {
      const tenantId = (req as any).tenantId;
      if (!narrowScopeToParam(req, res)) return;
      const aggregated = isAggregated(req);
      const cache = CacheService.getInstance();
      const cacheKey = `offenses:counts:${tenantId}`;
      const cached = aggregated ? null : cache.get<any>('query', cacheKey);
      if (cached) {
        res.set("Cache-Control", "private, no-store"); // B48-UI-P2-02: browser cache hid the just-created offense
        return res.json(cached);
      }
      // Superadmin (tenantId null) aggregates across all tenants — drop the
      // predicate rather than `tenant_id = NULL` (which matches nothing). The
      // aggregated view (phase 3) is the set, and per-tenant counts come with it.
      const tFilter = tenantScopeSql(req);
      const rows: any = await db.execute(sql`
        SELECT COALESCE(severity,'low') AS severity, COALESCE(status,'open') AS status, tenant_id,
               COUNT(*)::int AS n, SUM(COALESCE(artifact_count,0))::int AS artifacts
        FROM offenses WHERE ${tFilter}
        GROUP BY 1, 2, 3
      `);
      const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
      // Active = still in the queue (open/investigating), split by severity so the
      // dashboard's critical/high tiles are accurate without loading the list.
      const activeBySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
      const byStatus = { open: 0, investigating: 0, resolved: 0, closed: 0, false_positive: 0 };
      const DISPOSITIONED = new Set(["resolved", "closed", "false_positive"]);
      // The aggregated view's per-tenant open counts (the tenant facet's numbers).
      const byTenant: Record<string, { total: number; open: number }> = {};
      let total = 0, open = 0, resolved = 0, activeCritical = 0, totalArtifacts = 0;
      for (const r of ((rows as any).rows ?? [])) {
        const n = Number(r.n) || 0;
        const sev = String(r.severity);
        const st = String(r.status);
        total += n;
        totalArtifacts += Number(r.artifacts) || 0;
        if (sev in bySeverity) (bySeverity as any)[sev] += n;
        if (st in byStatus) (byStatus as any)[st] += n;
        if (st === "open" || st === "investigating") open += n;
        else if (DISPOSITIONED.has(st)) resolved += n;
        if (!DISPOSITIONED.has(st) && sev in activeBySeverity) (activeBySeverity as any)[sev] += n;
        // Sidebar badge semantics: high-severity offenses still in the active
        // queue (not dispositioned).
        if ((sev === "critical" || sev === "high") && !DISPOSITIONED.has(st)) activeCritical += n;
        if (aggregated && r.tenant_id) {
          const t = (byTenant[String(r.tenant_id)] ??= { total: 0, open: 0 });
          t.total += n;
          if (st === "open" || st === "investigating") t.open += n;
        }
      }
      const payload: Record<string, unknown> = { total, open, resolved, activeCritical, totalArtifacts, bySeverity, activeBySeverity, byStatus };
      if (aggregated) {
        const names = await withTenantNames(req, Object.keys(byTenant).map((id) => ({ tenantId: id })));
        payload.byTenant = names.map((n) => ({ tenantId: n.tenantId, tenantName: n.tenantName ?? n.tenantId, ...byTenant[n.tenantId!] }))
          .sort((a, b) => b.open - a.open || String(a.tenantName).localeCompare(String(b.tenantName)));
      } else {
        cache.set('query', cacheKey, payload, 15_000);
      }
      res.set("Cache-Control", "private, no-store"); // B48-UI-P2-02: browser cache hid the just-created offense
      res.json(payload);
    } catch (error: any) {
      routeLog.error(`Error fetching offense counts: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ message: "Failed to fetch offense counts" });
    }
  }));
}
