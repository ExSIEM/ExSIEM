/**
 * The tenant hierarchy over HTTP — the estate an MSSP runs: a parent tenant
 * over child tenants, at any depth, and the switches on each child's link.
 *
 *   GET    /api/tenant-hierarchy                 the caller's estate, flat (tree order) + counts
 *   GET    /api/tenant-hierarchy/tree            the same, nested
 *   GET    /api/tenant-hierarchy/switchable      what the top-bar switcher offers: home + every descendant
 *   PUT    /api/tenant-hierarchy/:id/parent      put a tenant under a parent      (superadmin)
 *   DELETE /api/tenant-hierarchy/:id/parent      make a tenant top-level again    (superadmin)
 *   PATCH  /api/tenant-hierarchy/:id/link        flip the link's switches         (superadmin, or an admin who manages that tenant)
 *
 * WHO SEES WHAT. A superadmin sees every tenant. Anyone else sees their HOME
 * tenant and everything below it, and nothing else: never their home tenant's
 * parent, never its link (which describes what the parent may do to them),
 * never a sibling. Reads are for superadmins and administrators; the switcher
 * list is for every user, since a parent tenant's analysts work in its
 * children too.
 *
 * WHO CHANGES WHAT. Setting or clearing a parent is superadmin-only — moving a
 * tenant between MSSPs is an estate decision. A link's switches may be changed
 * by a superadmin, or by an admin whose home tenant is above that tenant and
 * who MANAGES it (every link on the path down is 'manage', the link itself
 * included). So nobody below a 'triage' link can loosen it, the child itself
 * can never touch its own link, and setting a link to triage hands it back to
 * the superadmin.
 *
 * Evaluated against the caller's HOME tenant and HOME role — the estate below
 * them — whichever tenant the request happens to be switched into. Session
 * only: API keys are confined to their own tenant and get no part of this.
 * Every change is durably audited with its before and after, and invalidates
 * the hierarchy on every cluster worker (server/tenantHierarchy.ts).
 */
import type { Express } from "express";
import { inArray, sql } from "drizzle-orm";
import { DEFAULT_TENANT_ID, tenants as tenantsTable } from "@shared/schema";
import {
  descendantsOf, hierarchyCounts, resolveHierarchyAccess,
  type HierarchyNodeView,
} from "@shared/tenantHierarchy";
import { isAuthenticated } from "../auth";
import { db } from "../db";
import { createChildLogger } from "../logger";
import { roleAtLeast } from "../lib/roleRank";
import { SecurityEvents, apiLimiter, auditLog, enforceTenantIsolation } from "../security";
import { asyncHandler } from "../lib/asyncHandler";
import { emptyPropagationCounts, propagationCountsFor, propagationScopeFor } from "../inheritedContent";
import {
  HierarchyError, aggregationScopeOf, clearTenantParent, getHierarchy, parseLinkSettings, setTenantParent, updateTenantLink,
  type HierarchyChange, type HierarchySnapshot,
} from "../tenantHierarchy";
import { isAggregated } from "../tenantScope";

const routeLog = createChildLogger("routes:tenant-hierarchy");

const TENANT_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;

interface Caller {
  userId: string | null;
  isSuperAdmin: boolean;
  homeTenantId: string;
  homeRole: string;
}

function callerOf(req: any): Caller {
  const user = req.user ?? {};
  return {
    userId: user.id ?? user.claims?.sub ?? null,
    // false for an API key even when its owner is a superadmin (security.ts).
    isSuperAdmin: req.isSuperAdmin === true,
    homeTenantId: req.homeTenantId ?? user.tenantId ?? DEFAULT_TENANT_ID,
    homeRole: req.homeRole ?? user.role ?? "viewer",
  };
}

function denyApiKey(req: any, res: any, next: any) {
  if (req.authMethod === "api_key") {
    return res.status(403).json({
      error: "tenant_hierarchy_requires_session",
      message: "The tenant hierarchy is not available to API keys: a key is confined to its own tenant.",
    });
  }
  next();
}

function fail(res: any, err: any, what: string) {
  if (err instanceof HierarchyError) return res.status(err.status).json({ error: err.code, message: err.message });
  routeLog.error(`${what} failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
  return res.status(500).json({ error: "internal_error", message: `${what} failed` });
}

async function loadHierarchyOr503(res: any): Promise<HierarchySnapshot | null> {
  try {
    return await getHierarchy();
  } catch (err: any) {
    routeLog.error(`tenant hierarchy unreadable: ${err?.message ?? String(err)}`);
    res.status(503).json({
      error: "tenant_hierarchy_unavailable",
      message: "The tenant hierarchy could not be read. Has the database been migrated (npm run db:migrate)?",
    });
    return null;
  }
}

interface View {
  caller: { isSuperAdmin: boolean; homeTenantId: string | null; canSetParents: boolean };
  roots: string[];
  nodes: HierarchyNodeView[];
}

/**
 * The caller's estate, in tree order (each tenant followed by its children,
 * children by name). A superadmin's roots are every top-level tenant; anyone
 * else's single root is their home tenant, shown without its parent or link.
 */
async function buildView(snap: HierarchySnapshot, caller: Caller): Promise<View> {
  const names = new Map<string, string>();
  const access = new Map<string, HierarchyNodeView["access"]>();
  let roots: string[];
  if (caller.isSuperAdmin) {
    const rows = await db.select({ id: tenantsTable.id, name: tenantsTable.name }).from(tenantsTable);
    for (const r of rows as Array<{ id: string; name: string }>) { names.set(r.id, r.name); access.set(r.id, "superadmin"); }
    roots = [...names.keys()].filter((id) => !snap.links.has(id));
  } else {
    const below = descendantsOf(snap, caller.homeTenantId);
    access.set(caller.homeTenantId, "home");
    for (const d of below) access.set(d.tenantId, d.access);
    const ids = [...access.keys()];
    for (const [id, name] of Object.entries(await namesOf(ids))) if (name != null) names.set(id, name);
    roots = [caller.homeTenantId];
  }
  const byName = (a: string, b: string) => (names.get(a) ?? a).localeCompare(names.get(b) ?? b) || a.localeCompare(b);
  const visibleChildren = (id: string) => (snap.children.get(id) ?? []).filter((c) => names.has(c) && access.has(c)).sort(byName);

  const nodes: HierarchyNodeView[] = [];
  const placed = new Set<string>();
  const walk = (id: string, depth: number, path: string[]) => {
    if (placed.has(id) || !names.has(id)) return;
    placed.add(id);
    const link = depth === 0 ? undefined : snap.stored.get(id);
    const how = access.get(id) ?? "triage";
    const node: HierarchyNodeView = {
      id,
      name: names.get(id)!,
      parentTenantId: link ? link.parentTenantId : null,
      depth,
      path: [...path, names.get(id)!],
      childCount: 0,
      descendantCount: 0,
      link: link ? {
        policyPropagationEnabled: link.policyPropagationEnabled,
        detectionAggregationEnabled: link.detectionAggregationEnabled,
        parentAccess: link.parentAccess,
        parentVisibleToChild: link.parentVisibleToChild,
        updatedAt: link.updatedAt,
        updatedBy: link.updatedBy,
      } : null,
      access: how,
      canEditLink: !!link && (caller.isSuperAdmin || (how === "manage" && roleAtLeast(caller.homeRole, "admin"))),
    };
    nodes.push(node);
    const kids = visibleChildren(id);
    node.childCount = kids.length;
    const before = nodes.length;
    for (const k of kids) walk(k, depth + 1, node.path);
    node.descendantCount = nodes.length - before;
  };
  // Estates first (a root with children), then the standalone tenants, each by
  // name — so a superadmin's view opens on the trees rather than on a list of
  // single tenants.
  const hasKids = (id: string) => (visibleChildren(id).length > 0 ? 1 : 0);
  for (const r of roots.sort((a, b) => hasKids(b) - hasKids(a) || byName(a, b))) walk(r, 0, []);
  // A tenant no root reaches can only sit in a loop the database refuses to
  // create; list it at the top rather than lose it from the superadmin's view.
  if (caller.isSuperAdmin) for (const id of [...names.keys()].sort(byName)) if (!placed.has(id)) walk(id, 0, []);

  // Policy propagation (phase 2): what each tenant in the view propagates and
  // inherits. Three bounded reads for the whole view; a failure leaves the
  // counts off the nodes rather than failing the overview.
  try {
    const counts = await propagationCountsFor(snap, nodes.map((n) => n.id));
    for (const n of nodes) n.propagation = counts.get(n.id) ?? emptyPropagationCounts();
  } catch (err: any) {
    routeLog.warn(`propagation counts unavailable for the overview: ${err?.message ?? String(err)}`);
  }

  // Detection aggregation (phase 3): per tenant, whether its own link sends
  // its detections up, and how many open offenses it holds — the number its
  // parent sees from it in the aggregated view. One grouped read for the
  // whole view; a failure leaves the numbers off rather than failing the page.
  try {
    const ids = nodes.map((n) => n.id);
    const rows: any = ids.length === 0 ? { rows: [] } : await db.execute(sql`
      SELECT tenant_id, COUNT(*)::int AS n FROM offenses
      WHERE tenant_id IN (${sql.join(ids.map((id) => sql`${id}`), sql`, `)}) AND status IN ('open','investigating')
      GROUP BY tenant_id`);
    const open = new Map<string, number>((rows.rows ?? rows).map((r: any) => [String(r.tenant_id), Number(r.n) || 0]));
    for (const n of nodes) n.aggregation = { toParent: n.link ? n.link.detectionAggregationEnabled : null, openOffenses: open.get(n.id) ?? 0 };
  } catch (err: any) {
    routeLog.warn(`open-offense counts unavailable for the overview: ${err?.message ?? String(err)}`);
  }

  return {
    caller: { isSuperAdmin: caller.isSuperAdmin, homeTenantId: caller.isSuperAdmin ? null : caller.homeTenantId, canSetParents: caller.isSuperAdmin },
    roots: nodes.filter((n) => n.depth === 0).map((n) => n.id),
    nodes,
  };
}

type TreeNode = HierarchyNodeView & { children: TreeNode[] };

function nest(nodes: HierarchyNodeView[]): TreeNode[] {
  const out: TreeNode[] = [];
  const stack: TreeNode[] = [];
  for (const n of nodes) {
    const t: TreeNode = { ...n, children: [] };
    while (stack.length && stack[stack.length - 1].depth >= n.depth) stack.pop();
    if (stack.length) stack[stack.length - 1].children.push(t); else out.push(t);
    stack.push(t);
  }
  return out;
}

/**
 * Durably audit a hierarchy change — and file it where only people allowed to
 * know the estate can read it.
 *
 * auditLog files a row under the request's tenant, and a request switched into
 * a child carries the CHILD's tenant: a parent admin editing a link from inside
 * that child would put the parent's id (in before/after) into the child's own
 * audit log. So the row is filed under the ACTOR'S HOME tenant — which is at or
 * above everything a non-superadmin's change touches — and, for a superadmin,
 * under no tenant at all: an estate change is a platform event, listed in the
 * superadmin's all-tenants audit view. Object.create keeps the request's own
 * getters (ip, path) working for the audit line.
 */
function audit(req: any, caller: Caller, action: "set_parent" | "clear_parent" | "update_link", change: HierarchyChange, names: Record<string, string | null>) {
  const who = names[change.tenantId] ?? change.tenantId;
  const description =
    action === "set_parent" ? `Tenant ${who} placed under ${names[change.after?.parentTenantId ?? ""] ?? change.after?.parentTenantId}`
    : action === "clear_parent" ? `Tenant ${who} made top-level (was under ${names[change.before?.parentTenantId ?? ""] ?? change.before?.parentTenantId})`
    : `Link settings of tenant ${who} changed`;
  const filedUnder = Object.create(req);
  filedUnder.user = { ...(req.user ?? {}), tenantId: caller.isSuperAdmin ? null : caller.homeTenantId };
  auditLog(SecurityEvents.TENANT_HIERARCHY_CHANGED, {
    action,
    childTenantId: change.tenantId,
    resourceType: "tenant_link",
    resourceId: change.tenantId,
    before: change.before,
    after: change.after,
    description,
  }, filedUnder);
}

/** Names for a set of tenant ids — one query, whatever the size of the estate. */
async function namesOf(ids: Array<string | null | undefined>): Promise<Record<string, string | null>> {
  const want = [...new Set(ids.filter((x): x is string => typeof x === "string" && x.length > 0))];
  if (want.length === 0) return {};
  // Past a few thousand ids a bound parameter list is the slow (and, near
  // 65,535, the failing) way; read the two columns of every tenant instead.
  const rows = want.length > 5000
    ? await db.select({ id: tenantsTable.id, name: tenantsTable.name }).from(tenantsTable)
    : await db.select({ id: tenantsTable.id, name: tenantsTable.name }).from(tenantsTable).where(inArray(tenantsTable.id, want));
  const wanted = new Set(want);
  return Object.fromEntries((rows as Array<{ id: string; name: string }>).filter((r) => wanted.has(r.id)).map((r) => [r.id, r.name]));
}

export function registerTenantHierarchyRoutes(app: Express): void {
  // enforceTenantIsolation is async; asyncHandler hands a rejection to next().
  // It keeps the guard's NAME so the route inventory and the scope ratchet
  // record these routes as tenant-isolated. Every handler below also answers
  // on its own catch path.
  const tenantIsolation = asyncHandler(enforceTenantIsolation);
  Object.defineProperty(tenantIsolation, "name", { value: "enforceTenantIsolation" });

  // The switcher: home + every tenant below it, with the path to each.
  app.get("/api/tenant-hierarchy/switchable", isAuthenticated, apiLimiter, denyApiKey, tenantIsolation, asyncHandler(async (req: any, res: any) => {
    try {
      const caller = callerOf(req);
      res.set("Cache-Control", "no-store, private");
      // Superadmins already hold the full switcher; an empty list keeps the
      // client on that path.
      if (caller.isSuperAdmin) return res.json({ homeTenantId: null, homeTenantName: null, descendants: [] });
      const snap = await loadHierarchyOr503(res);
      if (!snap) return;
      const below = descendantsOf(snap, caller.homeTenantId);
      const names = await namesOf([caller.homeTenantId, ...below.map((d) => d.tenantId)]);
      res.json({
        homeTenantId: caller.homeTenantId,
        homeTenantName: names[caller.homeTenantId] ?? null,
        descendants: below
          .filter((d) => names[d.tenantId] != null)
          .map((d) => ({
            tenantId: d.tenantId,
            tenantName: names[d.tenantId],
            depth: d.depth,
            // Names from the home tenant's child down to this tenant.
            path: d.path.slice(1).map((id) => names[id] ?? id),
            access: d.access,
          }))
          .sort((a, b) => a.path.join("\u0000").localeCompare(b.path.join("\u0000"))),
      });
    } catch (err: any) { fail(res, err, "GET /api/tenant-hierarchy/switchable"); }
  }));

  // The aggregated view (phase 3): what X-Tenant-Scope: aggregated reads for
  // this user — their home tenant plus every tenant below it whose link path
  // has detection aggregation on at every hop. The top-bar toggle and the
  // tenant facets read it. A tenant below a link with aggregation off is not
  // listed — not even by name. Read WITHOUT the scope header: with it, a home
  // that has nothing aggregating is refused before any route runs.
  app.get("/api/tenant-hierarchy/aggregation-scope", isAuthenticated, apiLimiter, denyApiKey, tenantIsolation, asyncHandler(async (req: any, res: any) => {
    try {
      const caller = callerOf(req);
      res.set("Cache-Control", "no-store, private");
      // The tenant the view is read FROM: the home tenant, or a superadmin's concrete selection.
      const home: string | null = caller.isSuperAdmin ? (req.viewAllTenants ? null : (req.tenantId ?? null)) : caller.homeTenantId;
      const switched = !caller.isSuperAdmin && req.tenantId !== caller.homeTenantId;
      if (!home || switched) {
        return res.json({ available: false, active: false, reason: switched ? "switched" : "all_tenants", homeTenantId: home, homeTenantName: null, tenants: [] });
      }
      const snap = await loadHierarchyOr503(res);
      if (!snap) return;
      const scope = aggregationScopeOf(snap, home);
      const names = await namesOf(scope.tenantIds);
      res.json({
        available: scope.targets.length > 0,
        // Whether THIS request was answered in the aggregated view (the header was sent and accepted).
        active: isAggregated(req),
        homeTenantId: home,
        homeTenantName: names[home] ?? null,
        tenants: scope.targets
          .filter((t) => names[t.tenantId] != null)
          .map((t) => ({ tenantId: t.tenantId, tenantName: names[t.tenantId], depth: t.depth, access: t.access })),
      });
    } catch (err: any) { fail(res, err, "GET /api/tenant-hierarchy/aggregation-scope"); }
  }));

  // Policy propagation (phases 2 and 2b): this workspace's place in it, for
  // the pages that author propagatable content — whether the switches have
  // anything to reach (descendants), whether what it inherits is visible to
  // it, and how many items of each kind it propagates, inherits and opted
  // out of. Answered for the request's WORKSPACE tenant (a superadmin's
  // selection included), never for anything above it.
  app.get("/api/tenant-hierarchy/propagation", isAuthenticated, apiLimiter, denyApiKey, tenantIsolation, asyncHandler(async (req: any, res: any) => {
    try {
      res.set("Cache-Control", "no-store, private");
      const tenantId: string | null = req.tenantId ?? null;
      if (!tenantId) return res.json({ tenantId: null, descendants: 0, inheritedVisible: false, types: emptyPropagationCounts().types });
      res.json(await propagationScopeFor(tenantId));
    } catch (err: any) { fail(res, err, "GET /api/tenant-hierarchy/propagation"); }
  }));

  const readGuard = (req: any, res: any): Caller | null => {
    const caller = callerOf(req);
    if (!caller.isSuperAdmin && !roleAtLeast(caller.homeRole, "admin")) {
      res.status(403).json({ error: "forbidden", message: "The tenant overview is for superadmins and the administrators of a parent tenant." });
      return null;
    }
    return caller;
  };

  app.get("/api/tenant-hierarchy", isAuthenticated, apiLimiter, denyApiKey, tenantIsolation, asyncHandler(async (req: any, res: any) => {
    try {
      const caller = readGuard(req, res);
      if (!caller) return;
      const snap = await loadHierarchyOr503(res);
      if (!snap) return;
      const view = await buildView(snap, caller);
      res.set("Cache-Control", "no-store, private");
      res.json({ ...view, counts: hierarchyCounts(view.nodes) });
    } catch (err: any) { fail(res, err, "GET /api/tenant-hierarchy"); }
  }));

  app.get("/api/tenant-hierarchy/tree", isAuthenticated, apiLimiter, denyApiKey, tenantIsolation, asyncHandler(async (req: any, res: any) => {
    try {
      const caller = readGuard(req, res);
      if (!caller) return;
      const snap = await loadHierarchyOr503(res);
      if (!snap) return;
      const view = await buildView(snap, caller);
      res.set("Cache-Control", "no-store, private");
      res.json({ caller: view.caller, counts: hierarchyCounts(view.nodes), tree: nest(view.nodes) });
    } catch (err: any) { fail(res, err, "GET /api/tenant-hierarchy/tree"); }
  }));

  const superadminOnly = (req: any, res: any): Caller | null => {
    const caller = callerOf(req);
    if (!caller.isSuperAdmin) {
      res.status(403).json({ error: "forbidden", message: "Only a superadmin can set or clear a tenant's parent — moving a tenant between MSSPs is an estate decision." });
      return null;
    }
    return caller;
  };

  app.put("/api/tenant-hierarchy/:tenantId/parent", isAuthenticated, apiLimiter, denyApiKey, tenantIsolation, asyncHandler(async (req: any, res: any) => {
    try {
      const caller = superadminOnly(req, res);
      if (!caller) return;
      const childId = String(req.params.tenantId);
      const parentId = req.body?.parentTenantId;
      if (!TENANT_ID_RE.test(childId)) return res.status(400).json({ error: "invalid_tenant", message: "Invalid tenant id" });
      if (typeof parentId !== "string" || !TENANT_ID_RE.test(parentId)) {
        return res.status(400).json({ error: "invalid_parent", message: "parentTenantId must be a tenant id. To make a tenant top-level, DELETE its parent instead." });
      }
      const settings = parseLinkSettings(req.body, ["parentTenantId"]);
      const change = await setTenantParent(childId, parentId, settings, caller.userId);
      audit(req, caller, "set_parent", change, await namesOf([childId, parentId, change.before?.parentTenantId]));
      res.json(change);
    } catch (err: any) { fail(res, err, "PUT /api/tenant-hierarchy/:tenantId/parent"); }
  }));

  app.delete("/api/tenant-hierarchy/:tenantId/parent", isAuthenticated, apiLimiter, denyApiKey, tenantIsolation, asyncHandler(async (req: any, res: any) => {
    try {
      const caller = superadminOnly(req, res);
      if (!caller) return;
      const childId = String(req.params.tenantId);
      if (!TENANT_ID_RE.test(childId)) return res.status(400).json({ error: "invalid_tenant", message: "Invalid tenant id" });
      const change = await clearTenantParent(childId);
      if (change.before) audit(req, caller, "clear_parent", change, await namesOf([childId, change.before.parentTenantId]));
      res.json({ ...change, changed: change.before !== null });
    } catch (err: any) { fail(res, err, "DELETE /api/tenant-hierarchy/:tenantId/parent"); }
  }));

  app.patch("/api/tenant-hierarchy/:tenantId/link", isAuthenticated, apiLimiter, denyApiKey, tenantIsolation, asyncHandler(async (req: any, res: any) => {
    try {
      const caller = callerOf(req);
      const childId = String(req.params.tenantId);
      if (!TENANT_ID_RE.test(childId)) return res.status(400).json({ error: "invalid_tenant", message: "Invalid tenant id" });
      const settings = parseLinkSettings(req.body);
      // Decided again INSIDE the write's transaction, under the hierarchy lock,
      // against the links as they are at that moment — not against a snapshot a
      // concurrent change could already have made stale.
      const authorize = caller.isSuperAdmin ? undefined : (index: Parameters<typeof resolveHierarchyAccess>[0]) => {
        const reach = resolveHierarchyAccess(index, caller.homeTenantId, childId);
        // Not below the caller's home — their own tenant, its parent, a sibling,
        // an unrelated tenant — is indistinguishable from "no such tenant".
        if (!reach) throw new HierarchyError(404, "tenant_not_found", "Tenant not found");
        if (!roleAtLeast(caller.homeRole, "admin")) {
          throw new HierarchyError(403, "forbidden", "Changing a link's settings requires an administrator of a parent tenant.");
        }
        if (reach.access !== "manage") {
          throw new HierarchyError(403, "link_not_managed",
            "You can change a tenant's link only while you manage that tenant. A 'triage' link on the way down to it means a superadmin changes it.");
        }
      };
      const change = await updateTenantLink(childId, settings, caller.userId, authorize);
      audit(req, caller, "update_link", change, await namesOf([childId]));
      res.json(change);
    } catch (err: any) { fail(res, err, "PATCH /api/tenant-hierarchy/:tenantId/link"); }
  }));
}
