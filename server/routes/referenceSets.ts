/**
 * Reference sets — the named lists a correlation rule or an ExQL query tests against. *
 * Lifted verbatim out of server/routes.ts as part of splitting that file, and
 * registered at exactly the position the block occupied so Express matching
 * order is unchanged. tests/route-inventory-stable.test.ts proves it: a
 * behaviour-preserving extraction produces NO diff in the recorded table.
 */
import type { Express } from "express";
import { isAuthenticated } from "../auth";
import { requireContentDev } from "../rbac";
import { SecurityEvents, apiLimiter, assertTenantAccess, auditLog, enforceTenantIsolation } from "../security";
import { storage } from "../storage";
import { REFERENCE_SET_LIMITS } from "@shared/referenceSets";
import { insertReferenceSetSchema } from "@shared/schema";
import { createChildLogger } from "../logger";

const routeLog = createChildLogger("routes:reference-sets");

export function registerReferenceSetRoutes(app: Express): void {
// rather than a metadata card: how many values each set holds and how many
// correlation rules name it (`usedByRules`) — the second is what tells an
// analyst that emptying or deleting a set changes a detection. Both come from
// one query each over the tenant, not one per set.
app.get("/api/reference-sets", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const referenceSets = await storage.getReferenceSets(tenantId);
    const [counts, usage] = tenantId
      ? await Promise.all([storage.getReferenceSetEntryCounts(tenantId), storage.getReferenceSetRuleUsage(tenantId)])
      : [new Map<string, number>(), new Map<string, Array<{ id: string; name: string; isEnabled: boolean }>>()];
    res.json(referenceSets.map((s: any) => ({
      ...s,
      entryCount: counts.get(String(s.id)) ?? 0,
      usedByRules: usage.get(String(s.name ?? "").toLowerCase().trim())?.length ?? 0,
    })));
  } catch (error: any) {
    routeLog.error(`Error fetching reference sets: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch reference sets" });
  }
});

app.post("/api/reference-sets", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: any, res) => {
  try {
    const userId = (req as any).user?.claims?.sub || (req as any).user?.id;
    const refSetData: Record<string, any> = {
      ...req.body,
      // category required by schema; default to 'custom' so minimal payloads
      // ({name, values}) work without forcing every caller to pick one.
      category: req.body.category || "custom",
      // owner is the creator — do NOT accept an arbitrary body value.
      owner: userId,
      tenantId: (req as any).tenantId,
      createdBy: userId
    };
    // isPublic has no defined cross-tenant read semantics today (no read path
    // honors it) — drop the client value so it can't be set as a latent footgun
    // that a future cross-tenant read would silently trust.
    delete refSetData.isPublic;

    const result = insertReferenceSetSchema.safeParse(refSetData);
    if (!result.success) {
      return res.status(400).json({ message: "Invalid reference set data", errors: result.error });
    }
    // Rules and ExQL name a set, case-insensitively; two sets with one name
    // would be tested as one list by the engine and shown as two here.
    if (!String(result.data.name ?? "").trim()) return res.status(400).json({ message: "name required" });
    const clash = (req as any).tenantId ? await storage.findReferenceSetByName((req as any).tenantId, result.data.name) : undefined;
    if (clash) return res.status(409).json({ message: `A reference set named "${clash.name}" already exists`, referenceSetId: clash.id });

    const refSet = await storage.createReferenceSet(result.data);
    auditLog(SecurityEvents.CONFIG_CHANGED, { referenceSetId: refSet.id, name: refSet.name }, req);
    res.status(201).json(refSet);
  } catch (error: any) {
    routeLog.error(`Error creating reference set: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(400).json({ message: "Failed to create reference set" });
  }
});

app.patch("/api/reference-sets/:id", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: any, res) => {
  try {
    const { id } = req.params;
    // Verify ownership before updating — no update route existed, so the UI's
    // "Update Reference Set" POSTed a duplicate instead of editing.
    const existing = await storage.getReferenceSet(id);
    if (!existing) return res.status(404).json({ message: "Reference set not found" });
    if (!assertTenantAccess(req, res, (existing as any).tenantId, "reference set")) return;
    // Whitelist mutable fields — prevent tenantId/id/owner injection. isPublic is
    // deliberately NOT accepted: it has no defined cross-tenant read semantics
    // today, so allowing it to be toggled is a latent footgun.
    const { name, description, category, tags } = req.body;
    const updateData: Record<string, any> = {};
    if (name !== undefined) {
      if (!String(name).trim()) return res.status(400).json({ message: "name cannot be empty" });
      const clash = (req as any).tenantId ? await storage.findReferenceSetByName((req as any).tenantId, String(name)) : undefined;
      if (clash && clash.id !== id) return res.status(409).json({ message: `A reference set named "${clash.name}" already exists`, referenceSetId: clash.id });
    }
    if (name        !== undefined) updateData.name        = name;
    if (description !== undefined) updateData.description = description;
    if (category    !== undefined) updateData.category    = category;
    if (tags        !== undefined) updateData.tags        = tags;

    const refSet = await storage.updateReferenceSet(id, updateData);
    auditLog(SecurityEvents.CONFIG_CHANGED, { referenceSetId: id, changes: Object.keys(updateData) }, req);
    res.json(refSet);
  } catch (error: any) {
    routeLog.error(`Error updating reference set: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(400).json({ message: "Failed to update reference set" });
  }
});

// Delete a set (its entries and IOC mappings cascade). A rule that names the
// set keeps compiling — `in_referenceset` against a missing set simply never
// matches, and `not_in_referenceset` matches everything — so the response
// reports which rules were pointing at it rather than pretending the delete
// was free. The page asks for confirmation with that same count beforehand.
app.delete("/api/reference-sets/:id", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: any, res) => {
  try {
    const { id } = req.params;
    const existing = await storage.getReferenceSet(id);
    if (!existing) return res.status(404).json({ message: "Reference set not found" });
    if (!assertTenantAccess(req, res, (existing as any).tenantId, "reference set")) return;
    const tenantId = (req as any).tenantId;
    const usage = tenantId ? await storage.getReferenceSetRuleUsage(tenantId) : new Map();
    const rules = usage.get(String((existing as any).name ?? "").toLowerCase().trim()) ?? [];
    await storage.deleteReferenceSet(id, tenantId);
    auditLog(SecurityEvents.CONFIG_CHANGED, { referenceSetId: id, name: (existing as any).name, deleted: true, rulesReferencing: rules.length }, req);
    res.json({ deleted: true, rulesReferencing: rules });
  } catch (error: any) {
    routeLog.error(`Error deleting reference set: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(400).json({ message: "Failed to delete reference set" });
  }
});

// ── Reference-set entries (the membership VALUES). A rule's in_referenceset
// operator tests a log field against these; empty until populated here. All
// tenant-scoped via the parent set, mirroring the reference-set PATCH gate.
const refSetGuard = async (req: any, res: any): Promise<boolean> => {
  const existing = await storage.getReferenceSet(req.params.id);
  if (!existing) { res.status(404).json({ message: "Reference set not found" }); return false; }
  if (!assertTenantAccess(req, res, (existing as any).tenantId, "reference set")) return false;
  return true;
};

// Which correlation rules test this set — the "used by N rules" detail.
app.get("/api/reference-sets/:id/usage", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const existing = await storage.getReferenceSet(req.params.id);
    if (!existing) return res.status(404).json({ message: "Reference set not found" });
    if (!assertTenantAccess(req, res, (existing as any).tenantId, "reference set")) return;
    const tenantId = (req as any).tenantId;
    const usage = tenantId ? await storage.getReferenceSetRuleUsage(tenantId) : new Map();
    const rules = usage.get(String((existing as any).name ?? "").toLowerCase().trim()) ?? [];
    res.json({ referenceSetId: req.params.id, name: (existing as any).name, rules });
  } catch (error: any) {
    routeLog.error(`Error reading reference-set usage: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to read reference-set usage" });
  }
});

// Entries, paged and searchable (`?q=` substring, case-insensitive; `?limit=`
// ≤ 10,000; `?offset=`). The body stays the plain array earlier callers read;
// the page reads the matching total from X-Total-Count (the cases list's
// convention) so it can show "12 of 4,310" without a second request.
app.get("/api/reference-sets/:id/entries", apiLimiter, isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    if (!(await refSetGuard(req, res))) return;
    const tenantId = (req as any).tenantId;
    const q = typeof req.query?.q === "string" ? req.query.q.slice(0, REFERENCE_SET_LIMITS.valueLength) : undefined;
    const limitRaw = Number(req.query?.limit);
    const offsetRaw = Number(req.query?.offset);
    const limit = Number.isFinite(limitRaw) ? limitRaw : undefined;
    const offset = Number.isFinite(offsetRaw) ? offsetRaw : undefined;
    const [entries, total] = await Promise.all([
      storage.listReferenceSetEntries(req.params.id, tenantId, { q, limit, offset }),
      storage.countReferenceSetEntries(req.params.id, tenantId, q),
    ]);
    res.set("X-Total-Count", String(total));
    res.json(entries);
  } catch (error: any) {
    routeLog.error(`Error listing reference-set entries: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to list reference-set entries" });
  }
});

app.post("/api/reference-sets/:id/entries", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: any, res) => {
  try {
    if (!(await refSetGuard(req, res))) return;
    // Accept a single {value} or a bulk {values:[...]}.
    const raw = req.body?.values ?? (req.body?.value !== undefined ? [req.body.value] : []);
    const values = Array.isArray(raw) ? raw.map((v: any) => String(v)) : [];
    if (values.length === 0) return res.status(400).json({ message: "value or values[] required" });
    // Two bounds, both from shared/referenceSets.ts so the page chunks to the
    // same numbers: one call carries at most `entriesPerRequest` values (the
    // storage layer would otherwise accept 100,000 in one INSERT), and a set
    // may not grow past `entriesPerSet` — every member is held in memory on
    // every engine node. The cap check is count-then-insert, so two concurrent
    // callers can overshoot by at most one request; it is a ceiling, not a
    // ledger.
    if (values.length > REFERENCE_SET_LIMITS.entriesPerRequest) {
      return res.status(413).json({
        message: `At most ${REFERENCE_SET_LIMITS.entriesPerRequest} values per request (got ${values.length}) — send them in batches`,
        limit: REFERENCE_SET_LIMITS.entriesPerRequest,
      });
    }
    const tenantId = (req as any).tenantId;
    const existingCount = await storage.countReferenceSetEntries(req.params.id, tenantId);
    const distinct = new Set(values.map((v: string) => v.trim()).filter(Boolean)).size;
    if (existingCount + distinct > REFERENCE_SET_LIMITS.entriesPerSet) {
      return res.status(413).json({
        message: `A reference set holds at most ${REFERENCE_SET_LIMITS.entriesPerSet} values; this one has ${existingCount} and the request adds up to ${distinct}`,
        entryCount: existingCount,
        cap: REFERENCE_SET_LIMITS.entriesPerSet,
      });
    }
    const userId = (req as any).user?.claims?.sub || (req as any).user?.id;
    const added = await storage.addReferenceSetEntries(req.params.id, tenantId, values, userId);
    auditLog(SecurityEvents.CONFIG_CHANGED, { referenceSetId: req.params.id, entriesAdded: added }, req);
    res.status(201).json({ added, entryCount: existingCount + added, cacheRefreshMs: REFERENCE_SET_LIMITS.cacheRefreshMs });
  } catch (error: any) {
    routeLog.error(`Error adding reference-set entries: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(400).json({ message: "Failed to add reference-set entries" });
  }
});

app.delete("/api/reference-sets/:id/entries", apiLimiter, isAuthenticated, requireContentDev, enforceTenantIsolation, async (req: any, res) => {
  try {
    if (!(await refSetGuard(req, res))) return;
    const value = req.body?.value ?? req.query?.value;
    if (value === undefined) return res.status(400).json({ message: "value required" });
    const removed = await storage.removeReferenceSetEntry(req.params.id, (req as any).tenantId, String(value));
    if (!removed) return res.status(404).json({ message: "Value not found in set" });
    auditLog(SecurityEvents.CONFIG_CHANGED, { referenceSetId: req.params.id, entryRemoved: String(value) }, req);
    res.json({ removed: true, cacheRefreshMs: REFERENCE_SET_LIMITS.cacheRefreshMs });
  } catch (error: any) {
    routeLog.error(`Error removing reference-set entry: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(400).json({ message: "Failed to remove reference-set entry" });
  }
});
}
