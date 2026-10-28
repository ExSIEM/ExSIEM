/**
 * Saved searches across the tenant hierarchy (phase 2b, policy propagation):
 * what a child's API lists, answers by id and RUNS for a search it inherits,
 * on the model server/inheritedContent.ts sets for detection rules.
 *
 * WHAT PROPAGATES: the search DEFINITION — name, query, description, tags.
 * An inherited search is listed in the child (read-only, where every link on
 * the path has parent_visible_to_child on) and can be run there on demand,
 * over the child's own events, through the same executor the owner's run
 * uses — with nothing written back: the owner's row keeps its own run
 * stats and its result cache (which holds the OWNER's rows and never
 * reaches a child). The schedule and the alerting stay with the owner's
 * tenant: a scheduled, alerting search does not fire alerts in its children.
 * That is a deliberate limit, not an omission — a per-child schedule needs
 * per-child run state the table does not hold.
 */
import { and, eq, inArray } from "drizzle-orm";
import { db } from "./db";
import { savedSearches } from "@shared/schema";
import { executeExQL } from "./exqlEngine";
import {
  SAVED_SEARCH_CONTENT, answerInheritedReadOnly, inheritedRowFor, inheritedRowsFor, optOutCountsFor, presentInherited,
  propagationFactsFor, tenantNames, type InheritedRow,
} from "./inheritedContent";
import { listSavedSearches, rowToSearch, type SavedSearch } from "./savedSearches";

const loadPropagated = async (owners: string[]): Promise<SavedSearch[]> =>
  (await db.select().from(savedSearches)
    .where(and(inArray(savedSearches.tenantId, owners), eq(savedSearches.appliesToChildren, true), eq(savedSearches.isEnabled, true)))
    .limit(500)).map(rowToSearch);

/** The inherited search a child may SEE, by id — null while hidden, not reaching, or unknown. */
export async function inheritedSavedSearchFor(viewer: string, id: string): Promise<{ item: InheritedRow<SavedSearch>; ownerName: string | null } | null> {
  return inheritedRowFor<SavedSearch>(viewer, SAVED_SEARCH_CONTENT, async (visibleOwners) => {
    const [row] = await db.select().from(savedSearches)
      .where(and(eq(savedSearches.id, id), inArray(savedSearches.tenantId, visibleOwners), eq(savedSearches.appliesToChildren, true)))
      .limit(1);
    return row ? rowToSearch(row) : null;
  });
}

/**
 * The shape an inherited search takes in a CHILD's response: the definition
 * under the viewer's tenant with the owner's name; no author, no schedule
 * (nothing is scheduled for the child), no alerting, and none of the
 * owner's run statistics.
 */
export function presentInheritedSavedSearch(item: InheritedRow<SavedSearch>, viewer: string, ownerName: string | null): Record<string, unknown> {
  const base = presentInherited(item, viewer, ownerName, ["createdBy"]);
  return {
    ...base,
    schedule: null, alertOnResults: false,
    runCount: 0, lastRunAt: null, lastRunResults: null, lastRunMs: null,
  };
}

/** The list a tenant reads: its own searches (with how many tenants each reaches), then the inherited ones it may see. */
export async function savedSearchListFor(tenantId: string): Promise<Record<string, unknown>[]> {
  const own = await listSavedSearches(tenantId);
  const { scope, targets } = await propagationFactsFor(tenantId);
  const optOutCounts = targets.length ? await optOutCountsFor(own.filter((s) => s.appliesToChildren).map((s) => s.id), SAVED_SEARCH_CONTENT) : new Map<string, number>();
  const out: Record<string, unknown>[] = own.map((s) => ({
    ...s,
    inherited: false,
    inheritedBy: s.appliesToChildren ? targets.length : 0,
    optOutCount: s.appliesToChildren ? (optOutCounts.get(s.id) ?? 0) : 0,
  }));
  if (scope.visibleOwners.length === 0) return out;
  const inherited = await inheritedRowsFor<SavedSearch>(tenantId, SAVED_SEARCH_CONTENT, loadPropagated, { visibleOnly: true, scope });
  const names = await tenantNames(inherited.map((r) => r.ownerTenantId));
  for (const item of inherited) out.push(presentInheritedSavedSearch(item, tenantId, names.get(item.ownerTenantId) ?? null));
  return out;
}

/**
 * Run an inherited search the viewer may see, over the VIEWER's events, as
 * POST /:id/run does for an own search — minus every write: no run stats, no
 * cache, no alert. Null when the id is not an inherited search the viewer may
 * see (the caller then answers 404 as before). An opted-out search still runs
 * on demand: the opt-out is about what the parent pushes, not what an
 * analyst may ask for by name.
 */
export async function runInheritedSavedSearch(viewer: string, id: string): Promise<Record<string, unknown> | null> {
  const hit = await inheritedSavedSearchFor(viewer, id);
  if (!hit) return null;
  const search = hit.item.row;
  const result = await executeExQL(search.query, viewer);
  return { searchId: search.id, searchName: search.name, query: search.query, result, alertCreated: false, runAt: new Date(), inherited: true, inheritedFrom: hit.ownerName };
}

/**
 * The answer for a write to a search the tenant does not own: 403 for an
 * inherited search it may see (saying where to change it), the 404 it
 * always was for anything else — a hidden inherited search included.
 */
export async function answerSavedSearchNotOwned(res: any, tenantId: string | null | undefined, id: string): Promise<void> {
  const hit = tenantId ? await inheritedSavedSearchFor(tenantId, id).catch(() => null) : null;
  if (hit) return answerInheritedReadOnly(res, SAVED_SEARCH_CONTENT, hit);
  res.status(404).json({ message: "Saved search not found" });
}
