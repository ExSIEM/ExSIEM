/**
 * Indicators of compromise — the tenant's own IOC store. *
 * Lifted verbatim out of server/routes.ts as part of splitting that file, and
 * registered at exactly the position the block occupied so Express matching
 * order is unchanged. tests/route-inventory-stable.test.ts proves it: a
 * behaviour-preserving extraction produces NO diff in the recorded table.
 *
 * handleGetIocs and normalizeIocType come WITH the routes: /api/iocs and
 * /api/ioc-entries share one handler, and the type canonicaliser is what makes
 * ?type=ip match the stored canonical "IP".
 */
import type { Express } from "express";
import { requireScope } from "../apiKeyService";
import { isAuthenticated } from "../auth";
import { CacheService } from "../cacheService";
import { db } from "../db";
import { safeDate } from "../lib/dates";
import { requireContentDev } from "../rbac";
import { refreshIocCache } from "../realtimePipeline";
import { SecurityEvents, apiLimiter, assertTenantAccess, auditLog, enforceTenantIsolation } from "../security";
import { storage } from "../storage";
import { insertIocEntrySchema, iocEntries as iocEntriesTable } from "@shared/schema";
import { and, eq, sql } from "drizzle-orm";
import { createChildLogger } from "../logger";

const routeLog = createChildLogger("routes:iocs");

export function registerIocRoutes(app: Express): void {
// IOC list handler used by both /api/iocs and /api/ioc-entries
async function handleGetIocs(req: any, res: any) {
  try {
    const tenantId = req.tenantId;
    const { search } = req.query;
    // Server-side type/threatLevel filters — the client sends these and re-filters
    // locally, but its re-filter can only narrow the (capped) rows it received, so
    // matches beyond the cap were silently missing from the table and CSV export.
    // Normalize the type filter through the SAME canonicalizer create uses
    // (ip -> IP, domain -> Domain). Without this, ?type=ip — the documented
    // lowercase value — never string-equals the stored canonical "IP", so the
    // filter returned zero rows.
    const type = typeof req.query.type === "string" && req.query.type !== "all" ? normalizeIocType(req.query.type) : undefined;
    // `severity` is the documented filter alias for the threatLevel column
    // (create and PATCH already alias the two; the schema only has threatLevel).
    // Accept it so ?severity=critical actually filters instead of being silently
    // ignored while the handler read only ?threatLevel=.
    const threatLevel =
      (typeof req.query.threatLevel === "string" && req.query.threatLevel !== "all") ? req.query.threatLevel :
      (typeof req.query.severity === "string" && req.query.severity !== "all") ? req.query.severity :
      undefined;
    const iocFilters = (type || threatLevel) ? { type, threatLevel } : undefined;
    const cache = CacheService.getInstance();
    if (!search) {
      // Pagination: ?limit (1..10000, default 5000) + ?offset (>=0). Without
      // this both params were ignored, so a client could never page past the
      // first slice even though X-Total-Count advertised more rows.
      const limit = Math.min(Math.max(parseInt(req.query.limit as string, 10) || 5000, 1), 10000);
      const offset = Math.max(parseInt(req.query.offset as string, 10) || 0, 0);
      // Only the default full page is cached (key `ioc:list:${tenantId}`,
      // invalidated on create/update); paginated AND filtered requests bypass the
      // cache (else a filtered request would be served the unfiltered cached page).
      const isDefaultPage = limit === 5000 && offset === 0 && !iocFilters;
      const cacheKey = `ioc:list:${tenantId}`;
      if (isDefaultPage) {
        const cached = cache.get<{ items: any[]; total: number }>('ioc', cacheKey);
        if (cached) {
          res.setHeader("X-Total-Count", String(cached.total));
          return res.json(cached.items);
        }
      }
      // Page + total in parallel — the count lets the UI surface "showing N of M".
      // Count applies the SAME filters so "showing N of M" reflects the filtered set.
      const countConds: any[] = [];
      if (tenantId) countConds.push(eq(iocEntriesTable.tenantId, tenantId));
      if (type) countConds.push(eq(iocEntriesTable.type as any, type));
      if (threatLevel) countConds.push(eq(iocEntriesTable.threatLevel as any, threatLevel));
      const [items, totalRows] = await Promise.all([
        storage.getIocEntries(tenantId, limit, offset, iocFilters),
        // Superadmin (tenantId null) counts across all tenants — matches
        // getIocEntries(null) returning all rows rather than `= NULL` → 0.
        db.select({ n: sql<number>`count(*)::int` }).from(iocEntriesTable)
          .where(countConds.length ? and(...countConds) : undefined),
      ]);
      const total = Number((totalRows as any)[0]?.n ?? items.length);
      if (isDefaultPage) cache.set('ioc', cacheKey, { items, total });
      res.setHeader("X-Total-Count", String(total));
      return res.json(items);
    }
    const iocs = await storage.searchIocEntries(search as string, tenantId, iocFilters);
    res.setHeader("X-Total-Count", String(iocs.length));
    res.json(iocs);
  } catch (error: any) {
    routeLog.error(`Error fetching IOCs: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch IOCs" });
  }
}

app.get("/api/iocs", apiLimiter, isAuthenticated, requireScope("read:ioc"), enforceTenantIsolation, handleGetIocs);
// Alias for backwards-compat
app.get("/api/ioc-entries", apiLimiter, isAuthenticated, enforceTenantIsolation, handleGetIocs);

// Lightweight IOC total — for callers that only need the count (e.g. the
// Threat-Intel "Total IOCs" tile), so they don't fetch the whole IOC list (up
// to 5,000 rows) just to read `.length`, which also under-reported past the cap.
// Registered BEFORE `/api/iocs/:id` so "count" isn't captured as an id.
app.get("/api/iocs/count", apiLimiter, isAuthenticated, requireScope("read:ioc"), enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const [row] = await db.select({ n: sql<number>`count(*)::int` })
      .from(iocEntriesTable)
      .where(tenantId ? eq(iocEntriesTable.tenantId, tenantId) : undefined);
    res.set("Cache-Control", "no-store, private"); // mutation-backed read (B56-CONFIG-001/B56-AGENT-001): the client invalidates this key after a mutation, and a browser-cached response answers that refetch with the pre-mutation state
    res.json({ total: Number((row as any)?.n ?? 0) });
  } catch (error: any) {
    routeLog.error(`Error fetching IOC count: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch IOC count" });
  }
});

// GET /api/iocs/:id — fetch a single IOC for detail view. The detail page
// previously fell back to filtering the full list, which doesn't scale
// past tens of thousands of IOCs.
app.get("/api/iocs/:id", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res, next) => {
  try {
    // Don't let the :id param swallow the literal /api/iocs/export route
    // (registered later in a mounted router) — fall through to it.
    if (req.params.id === "export") return next();
    const ioc = await storage.getIocEntry(req.params.id);
    if (!ioc) return res.status(404).json({ message: "IOC not found" });
    if (!assertTenantAccess(req, res, (ioc as any).tenantId, "IOC")) return;
    res.json(ioc);
  } catch (error: any) {
    routeLog.error(`GET /api/iocs/:id failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch IOC" });
  }
});

// The IOC `type` field is a Zod enum (`IP` / `Domain` / `URL` / `Hash` /
// `Email` / `Registry` / `File`) — a naive `.toLowerCase()` would silently fail
// validation, so tolerate UI-sent variants by case-folding to the canonical
// enum form. Shared by POST and PATCH so the two normalize identically (a PATCH
// that stored a lowercase "domain" would silently stop matching, since the live
// matcher keys on the canonical "Domain" group).
const IOC_CANONICAL_TYPES: Record<string, string> = {
  ip: "IP", domain: "Domain", url: "URL", hash: "Hash",
  email: "Email", registry: "Registry", file: "File",
};
const normalizeIocType = (t: any): any => {
  const raw = typeof t === "string" ? t.trim() : t;
  return typeof raw === "string" ? (IOC_CANONICAL_TYPES[raw.toLowerCase()] ?? raw) : raw;
};
// A Domain value copy-pasted from a threat report may carry a leading "*."
// (whole-zone wildcard) or a trailing "." (FQDN root); stored verbatim it never
// string-equals a log host, so the indicator silently never fires. Strip them —
// Domain only (a URL is matched differently, a hash is character-significant).
const normalizeIocValue = (type: any, v: any): any =>
  typeof v === "string"
    ? (type === "Domain" ? v.trim().replace(/^\*\./, "").replace(/\.$/, "") : v.trim())
    : v;
// A confidence is valid when omitted (defaults to 50) or a finite number in
// [0, 100]. Shared by POST and PATCH so the two enforce the same bound.
const isValidIocConfidence = (c: any): boolean => {
  if (c === undefined || c === null) return true;
  const n = Number(c);
  return Number.isFinite(n) && n >= 0 && n <= 100;
};

app.post("/api/iocs", apiLimiter, isAuthenticated, requireScope("write:ioc"), requireContentDev, enforceTenantIsolation, async (req: any, res) => {
  try {
    // `confidence` is a 0–100 score. The Drizzle column is a bare integer with
    // no CHECK constraint (the enum-style bound is TS-only), so an out-of-range
    // value (9999, -42) persisted and then polluted the entity-profile
    // confidence — entityProfilingRoutes does `Math.max(entry.confidence,
    // ioc.confidence)`, so one bad IOC pins an entity's confidence at 9999 —
    // and skewed the EXQL `confidence >`/`<` filters. Guard it on create AND
    // update, mirroring the case priority/severity guards.
    if (!isValidIocConfidence(req.body.confidence)) {
      return res.status(400).json({ message: "confidence must be a number between 0 and 100" });
    }
    const normalizedType = normalizeIocType(req.body.type);
    // `severity` is the documented request alias for the `threatLevel` column
    // (the schema only has `threatLevel`). PATCH already honors this alias; the
    // create path silently dropped it — a POST with severity:"critical" was
    // stored as the "medium" default, so the indicator was under-triaged. Map
    // it here so create and update behave identically.
    const aliasedThreatLevel = req.body.threatLevel ?? req.body.severity;
    const iocData = {
      // `source` is a NOT NULL column but the README didn't document it as
      // required. Default to "manual" when the caller (curl / quick-add UI)
      // doesn't supply one. Frontends and integrations can still set
      // their own source (misp, threat_intel, etc.); we set the default
      // below so callers that omit it still pass NOT NULL validation.
      ...req.body,
      type: normalizedType,
      // Normalize a Domain value so it can actually match (strip "*." / trailing
      // "."), via the shared helper — see normalizeIocValue above.
      value: normalizeIocValue(normalizedType, req.body.value),
      // Fold the `severity` alias into `threatLevel` (see aliasedThreatLevel).
      ...(aliasedThreatLevel !== undefined ? { threatLevel: aliasedThreatLevel } : {}),
      // `source` is a NOT NULL column; default it when the caller omits it
      // (e.g. manually-added IOCs) so creation doesn't 400 on validation.
      source: req.body.source || "manual",
      tenantId: (req as any).tenantId,
      createdBy: (req as any).user?.claims?.sub || (req as any).user?.id
    };

    const result = insertIocEntrySchema.safeParse(iocData);
    if (!result.success) {
      return res.status(400).json({ message: "Invalid IOC data", errors: result.error });
    }

    try {
      const ioc = await storage.createIocEntry(result.data);
      // IOC-001. The realtime matcher keeps an in-memory index for
      // high-throughput lookups, rebuilt on a five-minute timer. Wait for its
      // atomic refresh before returning so an operator can add an indicator
      // and reliably detect the very NEXT matching event, rather than
      // whichever one happens to arrive after the timer.
      await refreshIocCache();
      CacheService.getInstance().delete('ioc', `ioc:list:${(req as any).tenantId}`);
      auditLog(SecurityEvents.IOC_CREATED, { iocId: ioc.id, type: ioc.type, value: ioc.value }, req);
      return res.status(201).json(ioc);
    } catch (createErr: any) {
      // Unique-constraint violation on (tenant_id, type, value) — same IOC
      // already exists. Treat as idempotent: bump lastSeen + return the
      // existing row with 200. Previously a duplicate POST created a new
      // row per request (e.g. analyst clicks "Add" twice, threat-intel
      // feed polls same value, MISP sync re-runs).
      // Drizzle wraps PG errors, so 23505 lives at err.cause.code (or
      // sometimes err.cause.cause.code under node-postgres connection
      // pooling). Check all the obvious shapes plus a string fallback.
      const pgCode = createErr?.code
        ?? createErr?.cause?.code
        ?? createErr?.cause?.cause?.code;
      const errStr = String(createErr?.message ?? "") + " " + String(createErr?.cause?.message ?? "");
      if (pgCode === '23505' || /duplicate key|unique constraint|23505/i.test(errStr)) {
        const existingRows = await db.execute(sql`
          SELECT * FROM ioc_entries
          WHERE tenant_id = ${(req as any).tenantId}
            AND type      = ${iocData.type}
            AND value     = ${iocData.value}
          LIMIT 1
        `);
        const existing = (existingRows as any).rows?.[0] ?? (Array.isArray(existingRows) ? existingRows[0] : null);
        if (existing) {
          try {
            await db.execute(sql`UPDATE ioc_entries SET last_seen = NOW() WHERE id = ${existing.id}`);
          } catch { /* lastSeen bump is best-effort */ }
          return res.status(200).json(existing);
        }
      }
      throw createErr;
    }
  } catch (error: any) {
    routeLog.error(`Error creating IOC: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(400).json({ message: "Failed to create IOC" });
  }
});

app.patch("/api/iocs/:id", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: any, res) => {
  try {
    const { id } = req.params;
    // Verify ownership before updating
    const existingIoc = await storage.getIocEntry(id);
    if (!existingIoc) return res.status(404).json({ message: "IOC not found" });
    if (!assertTenantAccess(req, res, (existingIoc as any).tenantId, "IOC")) return;
    // Whitelist mutable fields — prevent tenantId/id injection.
    // `severity` and `threatLevel` are aliases (schema only has threatLevel).
    const { type, value, description, severity, threatLevel, confidence, tags, tlp, expiresAt, isActive, source } = req.body;
    // Bound confidence to [0, 100] on update as well as create — see
    // isValidIocConfidence. Without this, PATCH {confidence: 250} stored 250
    // and polluted the entity-profile confidence + EXQL confidence filters.
    if (!isValidIocConfidence(confidence)) {
      return res.status(400).json({ message: "confidence must be a number between 0 and 100" });
    }
    const updateData: Record<string, any> = {};
    // Normalize `type` to the canonical enum form, exactly as POST does — a
    // lowercase "domain" persisted here would key on the wrong matcher group and
    // silently stop firing.
    if (type        !== undefined) updateData.type        = normalizeIocType(type);
    // Normalize a Domain value against the (possibly updated) type so a "*."/
    // trailing-"." zone still matches; fall back to the existing type when the
    // PATCH doesn't change it.
    if (value       !== undefined) updateData.value       = normalizeIocValue(updateData.type ?? (existingIoc as any).type, value);
    if (description !== undefined) updateData.description = description;
    if (threatLevel !== undefined) updateData.threatLevel = threatLevel;
    else if (severity !== undefined) updateData.threatLevel = severity;
    if (confidence  !== undefined) updateData.confidence  = confidence;
    if (tags        !== undefined) updateData.tags        = tags;
    if (tlp         !== undefined) updateData.tlp         = tlp;
    if (isActive    !== undefined) updateData.isActive    = isActive;
    // `source` is an editable field in the UI and is honored on create (POST spreads
    // the body), but was missing from the PATCH whitelist — so editing an IOC's
    // Source silently dropped it while still showing a success toast. Persist it.
    if (source      !== undefined) updateData.source      = source;
    if (expiresAt   !== undefined) updateData.expiresAt   = safeDate(expiresAt);

    // Validate the enum columns (type/threatLevel/tlp) against the SAME schema
    // POST enforces — they are text({enum}) in Postgres (TS-only), and
    // storage.updateIocEntry does a bare .set(...). Without this a PATCH persists
    // e.g. threatLevel:"info" or tlp:"purple" that no threat filter matches.
    // .partial() because a PATCH sets any subset; validate only what we're writing.
    const iocParsed = insertIocEntrySchema.partial().safeParse(updateData);
    if (!iocParsed.success) {
      return res.status(400).json({ message: "Invalid IOC data", errors: iocParsed.error.errors });
    }

    const ioc = await storage.updateIocEntry(id, iocParsed.data);
    // Same index, and this is the direction that fails OPEN. A PATCH setting
    // isActive=false is how an analyst retires a FALSE POSITIVE, and
    // refreshIocCache()'s own comment records that a deactivated indicator
    // once "kept firing alerts forever" — that was fixed by filtering the
    // rebuild on isActive, but the rebuild still only ran on the timer, so
    // the retired indicator went on alerting for up to five more minutes.
    // Editing an indicator's value or threat level has the same lag.
    await refreshIocCache();
    CacheService.getInstance().delete('ioc', `ioc:list:${(req as any).tenantId}`);
    auditLog(SecurityEvents.IOC_UPDATED, { iocId: id, changes: Object.keys(updateData) }, req);
    res.json(ioc);
  } catch (error: any) {
    routeLog.error(`Error updating IOC: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(400).json({ message: "Failed to update IOC" });
  }
});

app.delete("/api/iocs/:id", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: any, res) => {
  try {
    const { id } = req.params;
    
    // Check if IOC exists and belongs to tenant
    const existingIoc = await storage.getIocEntry(id);
    if (!existingIoc) return res.status(404).json({ message: "IOC not found" });
    if (!assertTenantAccess(req, res, (existingIoc as any).tenantId, "IOC")) return;
    
    await storage.deleteIocEntry(id, (req as any).tenantId);
    // A deleted indicator must stop matching now, not at the next timer tick.
    // Alerts naming an IOC that no longer exists are unactionable: the analyst
    // follows the link and finds nothing.
    await refreshIocCache();
    CacheService.getInstance().delete('ioc', `ioc:list:${(req as any).tenantId}`);
    auditLog(SecurityEvents.IOC_DELETED, { iocId: id }, req);
    res.json({ message: "IOC deleted successfully" });
  } catch (error: any) {
    routeLog.error(`Error deleting IOC: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to delete IOC" });
  }
});
}
