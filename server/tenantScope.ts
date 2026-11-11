/**
 * The tenant SET scope — detection aggregation to a parent tenant (tenant
 * hierarchy, phase 3).
 *
 * enforceTenantIsolation (server/security.ts) resolves every request to ONE
 * tenant, req.tenantId, and the only wider mode it knows is the superadmin's
 * "all tenants" (req.viewAllTenants, tenantId null — the whole server). This
 * module adds the third mode: an explicit tenant SET, for READS only.
 *
 *   X-Tenant-Scope: aggregated
 *
 * A parent tenant's user sends it from their HOME tenant and reads, in one
 * list, their own rows plus the rows of every tenant below them whose link
 * path has detection aggregation on at every hop (shared/tenantHierarchy.ts,
 * aggregationScope). The request still resolves to req.tenantId = home — a
 * write that takes the request's tenant lands at home, as before — and
 * carries req.tenantScope = { kind: "set", tenantIds } for the reads that
 * honour it (the offense queue and counts, the alert list, the case list, the
 * dashboard KPIs and Log Search, which runs the existing sweep over the set).
 *
 * WHAT IT NEVER DOES. The set never contains anything above or beside the
 * parent, never a descendant below a link with aggregation off, and it never
 * widens viewAllTenants. It is refused — 403 with a stable code, never
 * silently narrowed to a single tenant — for an API key, for a request that is
 * switched into another tenant (X-Selected-Tenant ≠ home), and for a home with
 * nothing aggregating to it; and it is unavailable (503) while the hierarchy
 * cannot be read, because answering a narrower list as if it were the whole
 * estate is the one thing an aggregated queue must not do.
 *
 * ACTING ON A ROW. A row addressed by id (GET/PATCH/DELETE …/:id) that belongs
 * to a tenant in the set is handled as if the caller had switched into that
 * tenant: the request is BOUND to the row's tenant (req.tenantId, the audit
 * actor's tenant, the cache keys the handler invalidates) and the caller's role
 * is the one the links give there — their own under 'manage', at most analyst
 * under 'triage', exactly the phase-1 rule. A route that demanded more than the
 * clamped role allows (an admin-only delete under a triage link) is refused
 * with 403 aggregation_triage_only. A row outside the set is 404, as any other
 * tenant's row is. assertTenantAccess (security.ts), the case access check and
 * the alert tenant resolver all go through bindRequestToRowTenant below.
 */
// No static import of ./db or ./tenantHierarchy: security.ts imports this
// module and is itself imported by tests that run without a database. The two
// readers that need them are async and import them when called, as the
// isolation middleware already does for the hierarchy.
import type { SQL } from "drizzle-orm";
import { eq, inArray, sql } from "drizzle-orm";
import type { PgColumn } from "drizzle-orm/pg-core";
import { tenants as tenantsTable } from "@shared/schema";
import type { ParentAccess } from "@shared/tenantHierarchy";
import { ancestorsOf, descendantsOf } from "@shared/tenantHierarchy";
import type { AggregationScope } from "./tenantHierarchy";
import { peekHierarchy, getHierarchy } from "./tenantHierarchy";
import { runWithRowScope } from "./lib/rowSecurityContext";

/** The request header; its only meaningful value is `aggregated`. */
export const TENANT_SCOPE_HEADER = "x-tenant-scope";
export const AGGREGATED_SCOPE = "aggregated";
/** A list may be narrowed to ONE tenant of the set with this query parameter (the tenant facet). */
export const SCOPE_TENANT_PARAM = "scopeTenant";

export interface TenantSetScope {
  kind: "set";
  /** The caller's home tenant — where a write that takes the request's tenant lands. */
  home: string;
  /** home + every aggregating descendant, home first. */
  tenantIds: string[];
  /** What the links give the caller in each descendant. */
  access: Record<string, ParentAccess>;
}

/** Did the request ask for the aggregated view? */
export function aggregatedScopeRequested(req: any): boolean {
  return String(req?.headers?.[TENANT_SCOPE_HEADER] ?? "").trim().toLowerCase() === AGGREGATED_SCOPE;
}

function refuse(res: any, status: number, error: string, message: string): false {
  res.status(status).json({ error, message });
  return false;
}

/**
 * Resolve the aggregated view for a request whose effective tenant is known.
 * Returns true with req.tenantScope set, or false having answered the request.
 * Called by enforceTenantIsolation only; `switched` is whether the request
 * selected a tenant other than `home`.
 */
export async function applyAggregatedScope(req: any, res: any, opts: { home: string; switched: boolean }): Promise<boolean> {
  if (req.authMethod === "api_key") {
    return refuse(res, 403, "aggregation_not_for_api_keys",
      "The aggregated tenant view is not available to API keys: a key is confined to its own tenant.");
  }
  if (opts.switched) {
    return refuse(res, 403, "aggregation_requires_home_tenant",
      "The aggregated tenant view is read from your home tenant. Switch back to it (clear X-Selected-Tenant) to use X-Tenant-Scope: aggregated.");
  }
  let scope: AggregationScope;
  try {
    const { aggregationScopeFor } = await import("./tenantHierarchy");
    scope = await aggregationScopeFor(opts.home);
  } catch {
    return refuse(res, 503, "aggregation_unavailable",
      "The tenant hierarchy could not be read, so the aggregated view cannot be answered. Has the database been migrated (npm run db:migrate)?");
  }
  if (scope.targets.length === 0) {
    return refuse(res, 403, "aggregation_no_descendants",
      "No tenant aggregates its detections to this one, so there is no aggregated view to show. Use the single-tenant view.");
  }
  req.tenantScope = {
    kind: "set",
    home: opts.home,
    tenantIds: scope.tenantIds,
    access: Object.fromEntries(scope.access),
  } satisfies TenantSetScope;
  // Confirms to the client which mode answered (a cached or proxied response
  // without it is a single-tenant one).
  res.setHeader("X-Tenant-Scope", AGGREGATED_SCOPE);
  return true;
}

/** The set scope of a request, or null for the single-tenant and all-tenants modes. */
export function tenantScopeOf(req: any): TenantSetScope | null {
  const s = req?.tenantScope;
  return s && s.kind === "set" && Array.isArray(s.tenantIds) ? (s as TenantSetScope) : null;
}

export function isAggregated(req: any): boolean {
  return tenantScopeOf(req) !== null;
}

/**
 * Narrow an aggregated list to one tenant of the set (`?scopeTenant=<id>`).
 * Returns false having answered 400 when the parameter names a tenant outside
 * the set — a tenant the caller cannot see is not silently ignored. Outside
 * the aggregated view the parameter is ignored (the single-tenant list is
 * already one tenant).
 */
export function narrowScopeToParam(req: any, res: any): boolean {
  const scope = tenantScopeOf(req);
  const want = req?.query?.[SCOPE_TENANT_PARAM];
  if (!scope || typeof want !== "string" || !want) return true;
  if (!scope.tenantIds.includes(want)) {
    res.status(400).json({ error: "scope_tenant_outside_view", message: `${SCOPE_TENANT_PARAM} must name a tenant in the aggregated view` });
    return false;
  }
  req.tenantScope = { ...scope, tenantIds: [want] };
  return true;
}

/**
 * The tenants a READ covers: null for every tenant on the server (the
 * superadmin all-tenants view, or no tenant at all — exactly where existing
 * code drops its predicate), otherwise a concrete list: the set, or the one
 * request tenant.
 */
export function scopeTenantIds(req: any): string[] | null {
  const scope = tenantScopeOf(req);
  if (scope) return scope.tenantIds;
  return req?.tenantId ? [String(req.tenantId)] : null;
}

/**
 * The tenants the DATABASE should let this request touch, for row-level
 * security (server/lib/rowSecurityContext.ts): what the request is scoped to,
 * plus those tenants' place in the hierarchy —
 *
 *   - ANCESTORS: a child reads the rules, playbooks and searches its parents
 *     publish to it, and those rows carry the parent's tenant id;
 *   - DESCENDANTS: a parent's own pages count and name what is below it (how
 *     many tenants a search applies to, which child opted out) from a request
 *     scoped to the parent alone. A parent may already switch into any tenant
 *     below it, so this exposes nothing the hierarchy has not granted.
 *
 * Siblings and unrelated tenants are never in it — which is the isolation an
 * MSSP's customers need from each other.
 *
 * The hierarchy is read UNCONFINED: this function is what decides the scope of
 * the very query that read would make. If it cannot be read, the scope is the
 * request's own tenants and nothing more.
 *
 * null — the superadmin all-tenants view, or no tenant resolved — means the
 * query is not confined, exactly as today.
 */
export async function rowScopeTenantIds(req: any): Promise<string[] | null> {
  const ids = scopeTenantIds(req);
  if (!ids) return null;
  let snap = peekHierarchy();
  if (!snap) {
    try { snap = await runWithRowScope(null, () => getHierarchy()); }
    catch { return ids; }
  }
  if (snap.links.size === 0) return ids;
  const out = new Set(ids);
  for (const id of ids) {
    for (const a of ancestorsOf(snap, id)) out.add(a);
    for (const d of descendantsOf(snap, id)) out.add(d.tenantId);
  }
  return [...out];
}

/**
 * The tenant predicate of a read as a raw-SQL fragment: `TRUE`, `col = $1` or
 * `col = ANY($1)`. The single-tenant form is byte-for-byte what the callers
 * wrote before, so the single-tenant query plan is unchanged.
 */
export function tenantScopeSql(req: any, column: SQL = sql`tenant_id`): SQL {
  const ids = scopeTenantIds(req);
  if (ids === null) return sql`TRUE`;
  if (ids.length === 1) return sql`${column} = ${ids[0]}`;
  // One bound parameter per id (drizzle expands a JS array into a tuple, not
  // an array literal); the planner turns the list into `= ANY(ARRAY[...])`.
  return sql`${column} IN (${sql.join(ids.map((id) => sql`${id}`), sql`, `)})`;
}

/** The same predicate for the query builder: undefined, eq() or inArray(). */
export function tenantScopeWhere(req: any, column: PgColumn): SQL | undefined {
  const ids = scopeTenantIds(req);
  if (ids === null) return undefined;
  return ids.length === 1 ? eq(column, ids[0]) : inArray(column, ids);
}

/**
 * The cache-key fragment for a read: the tenant id as before, or the set.
 * A set key names its members, so two parents with different sets never
 * share an entry, and an entry written in the aggregated view is never
 * served to the single-tenant one (or the reverse).
 */
export function scopeCacheKey(req: any): string {
  const scope = tenantScopeOf(req);
  if (!scope) return String(req?.tenantId ?? "all");
  return `agg:${scope.home}:${scope.tenantIds.length}:${scope.tenantIds.join(",")}`;
}

// ── Tenant names on aggregated rows ──────────────────────────────────────────

const NAME_TTL_MS = 30_000;
const nameCache = new Map<string, { name: string; at: number }>();

/** Names for tenant ids — one query for the ids not cached in the last 30 s. */
export async function tenantNamesFor(ids: Iterable<string>): Promise<Map<string, string>> {
  const out = new Map<string, string>();
  const missing: string[] = [];
  const now = Date.now();
  for (const id of new Set(ids)) {
    if (!id) continue;
    const hit = nameCache.get(id);
    if (hit && now - hit.at < NAME_TTL_MS) out.set(id, hit.name); else missing.push(id);
  }
  if (missing.length) {
    const { db } = await import("./db");
    const rows = await db.select({ id: tenantsTable.id, name: tenantsTable.name }).from(tenantsTable).where(inArray(tenantsTable.id, missing));
    for (const r of rows as Array<{ id: string; name: string }>) {
      nameCache.set(r.id, { name: r.name, at: now });
      out.set(r.id, r.name);
    }
  }
  return out;
}

/**
 * In the aggregated view every row carries its tenant's NAME beside its id,
 * so a queue of several customers reads as one. Outside it rows are returned
 * untouched — a single-tenant payload is unchanged by this phase.
 */
export async function withTenantNames<T extends { tenantId?: string | null }>(req: any, rows: T[]): Promise<Array<T & { tenantName?: string }>> {
  // A request bound to one row's tenant (a detail route) was still read from the aggregated view.
  if ((!isAggregated(req) && !req?.tenantScopeBound) || rows.length === 0) return rows;
  const names = await tenantNamesFor(rows.map((r) => r.tenantId ?? "").filter(Boolean));
  return rows.map((r) => ({ ...r, tenantName: r.tenantId ? (names.get(r.tenantId) ?? r.tenantId) : undefined }));
}

/** `{ tenantName }` for ONE row answered from the aggregated view (or by a request bound to one of its rows); `{}` otherwise. */
export async function tenantNameField(req: any, tenantId: string | null | undefined): Promise<{ tenantName?: string }> {
  if ((!isAggregated(req) && !req?.tenantScopeBound) || !tenantId) return {};
  const names = await tenantNamesFor([tenantId]);
  return { tenantName: names.get(tenantId) ?? tenantId };
}

// ── Acting on one row of the set ─────────────────────────────────────────────

export type BindOutcome =
  | "home"         // the row is the request's own tenant's: nothing to change
  | "bound"        // the row's tenant is in the set: the request now runs as a switch into it
  | "outside"      // not in the set: to this caller the row does not exist
  | "refused"      // in the set, but the route demands more than the link / the row tenant's role policy allows
  | "unavailable"; // in the set, but the row tenant's permission state could not be read (fail closed)

/**
 * The role the caller holds in `tenantId` through the aggregation links: their
 * own under 'manage', at most analyst under 'triage' — the phase-1 clamp.
 * Shared by the binding below and by rbac.ts, which pre-evaluates fine-grained
 * permissions per tenant of the set (AC-01).
 */
export function roleUnderAggregationLink(req: any, tenantId: string): string {
  const scope = tenantScopeOf(req) ?? (req?.tenantScopeBound as TenantSetScope | undefined) ?? null;
  const access: ParentAccess = scope?.access?.[tenantId] === "manage" ? "manage" : "triage";
  let role: string = req?.user?.role ?? "viewer";
  if (!req?.isSuperAdmin && access !== "manage" && (role === "admin" || role === "content_developer")) role = "analyst";
  return role;
}

/**
 * Bind a request in the aggregated view to the tenant of the row it addresses.
 * Mirrors enforceTenantIsolation's hierarchy switch: the row's tenant becomes
 * the request's tenant for everything that follows (writes, audit, cache
 * invalidation), and the caller's role is clamped to analyst under a 'triage'
 * link. Returns `refused` when a role guard this route ran (recorded by
 * rbac.ts) would not have admitted that clamped role — the guard ran with the
 * home role before the row's tenant was known.
 */
export function bindRequestToRowTenant(req: any, rowTenantId: string | null | undefined): BindOutcome {
  const scope = tenantScopeOf(req);
  if (!scope) return "outside";
  if (!rowTenantId) return "outside";
  if (rowTenantId === req.tenantId) return "home";
  if (!scope.tenantIds.includes(rowTenantId)) return "outside";
  const access: ParentAccess = scope.access[rowTenantId] === "manage" ? "manage" : "triage";
  const user = req.user ?? {};
  const role = roleUnderAggregationLink(req, rowTenantId);
  if (!req.isSuperAdmin) {
    for (const allowed of (req.routeRoles ?? []) as string[][]) {
      if (!allowed.includes(role)) { req.aggregationRefusal = "role"; return "refused"; }
    }
    // Fine-grained permission guards (rbac.ts requirePermission) admitted the
    // request with the HOME tenant's role policy. Re-check them in the ROW's
    // tenant, with the role the link gives there, before anything is bound or
    // written (AC-01): a home admin under a 'triage' link is an analyst there,
    // and even under 'manage' the row tenant's own same-name role may grant
    // less. The decisions were pre-computed asynchronously by requirePermission
    // for every tenant of the set; a missing decision fails closed.
    const required = (req.routePermissions ?? []) as string[][];
    if (required.some((r) => Array.isArray(r) && r.length > 0)) {
      const decided = (req.aggregatePermissionDecisions ?? {}) as Record<string, { role: string; decision: string } | undefined>;
      const d = decided[rowTenantId];
      if (!d || d.role !== role) { req.aggregationRefusal = "permission"; return "refused"; }
      if (d.decision === "unavailable") return "unavailable";
      if (d.decision !== "granted") { req.aggregationRefusal = "permission"; return "refused"; }
    }
  }
  user.role = role;
  user.tenantId = rowTenantId;
  req.user = user;
  req.tenantId = rowTenantId;
  req.hierarchySwitched = true;
  req.tenantAccess = { tenantId: rowTenantId, via: "aggregation", access };
  // The request is about ONE row now; a list read further down the handler
  // must not widen back out to the set.
  req.tenantScopeBound = scope;
  req.tenantScope = undefined;
  return "bound";
}

/**
 * The HTTP half of bindRequestToRowTenant for a handler that holds `res`:
 * true when the handler may continue (home or bound), false having answered
 * 404 (outside) or 403 aggregation_triage_only (refused).
 */
export function assertRowInScope(req: any, res: any, rowTenantId: string | null | undefined, label = "Resource"): boolean {
  const outcome = bindRequestToRowTenant(req, rowTenantId);
  if (outcome === "home" || outcome === "bound") return true;
  if (outcome === "unavailable") {
    res.status(503).json({
      error: "permission_state_unavailable",
      message: "Authorization state for this tenant is temporarily unavailable. This request was denied because permission could not be established there, not because it was refused.",
    });
    return false;
  }
  if (outcome === "refused" && req.aggregationRefusal === "permission") {
    res.status(403).json({
      error: "aggregation_permission_denied",
      message: `Your role in the tenant that owns this ${label.toLowerCase()} does not grant this action.`,
    });
    return false;
  }
  if (outcome === "refused") {
    res.status(403).json({
      error: "aggregation_triage_only",
      message: `The link to this tenant allows triage only: ${label.toLowerCase()} actions there are limited to an analyst's.`,
    });
    return false;
  }
  res.status(404).json({ message: `${label} not found` });
  return false;
}
