/**
 * Role-Based Access Control middleware and helpers.
 *
 * Roles (lowest → highest privilege):
 *   viewer            — read-only; cannot mutate anything
 *   analyst           — read + investigate + triage; cannot modify detection content or system config
 *   content_developer — analyst + create/edit correlation rules, playbooks, MITRE mappings, IOC feeds
 *   admin             — content_developer + user management, system config, storage, billing
 *   superadmin        — admin + cross-tenant operations
 *
 * Usage:
 *   app.post('/api/rules', isAuthenticated, requireRole('admin','content_developer'), handler)
 *   app.delete('/api/users/:id', isAuthenticated, requireAdmin, handler)
 *
 * #StumpIndustriesLLC;)
 */

import type { Request, Response, NextFunction } from "express";

// The ladder itself lives in ./lib/roleRank, which imports nothing. This file
// imports ./db further down, and module imports hoist — so a caller that wanted
// only the comparison used to get a database connection with it, and threw on a
// host with no DATABASE_URL. Re-exported here so every existing caller is
// unchanged. See the header of ./lib/roleRank.ts.
export { type Role, ROLE_ORDER, roleAtLeast } from "./lib/roleRank";
import { roleAtLeast, ROLE_ORDER, type Role } from "./lib/roleRank";
import { peekHierarchyAccess } from "./tenantHierarchy";
import { tenantScopeOf, roleUnderAggregationLink, type TenantSetScope } from "./tenantScope";
import { requirePlatformSession } from "./middleware/interactiveSession";

/**
 * The role an API key authenticates with: the LOWER of its owner's current role
 * and the ceiling the key was issued under.
 *
 * Authentication used to compose the key's TENANT with the owner's stored ROLE,
 * and those two come from different authorization decisions. Inside a switched
 * MSSP view the caller is clamped to analyst — view and triage only — but a key
 * minted there stored the CUSTOMER's tenant against the OWNER's id, so the next
 * request rebuilt a home administrator scoped to a tenant the grant never
 * allowed them to administer. Persistently, long after the per-request clamp was
 * gone (V89-002).
 *
 * `issuedRole` is NULL on keys created before the column existed, and NULL is
 * NOT read as unlimited. A key whose tenant differs from its owner's home tenant
 * could only have been created from a switched session, so it is inferred to
 * analyst; a same-tenant legacy key keeps the owner's role, which is what it
 * always meant.
 */
export function apiKeyEffectiveRole(opts: {
  ownerRole: string | null | undefined;
  ownerHomeTenantId: string | null | undefined;
  keyTenantId: string | null | undefined;
  issuedRole: string | null | undefined;
}): Role {
  // Fail closed on an unknown owner role, exactly as the session paths do.
  const owner = (ROLE_ORDER.includes((opts.ownerRole ?? "") as Role) ? opts.ownerRole : "viewer") as Role;
  const inferred: Role =
    opts.ownerHomeTenantId && opts.keyTenantId && opts.keyTenantId !== opts.ownerHomeTenantId
      ? "analyst"
      : owner;
  const declared = opts.issuedRole && ROLE_ORDER.includes(opts.issuedRole as Role)
    ? (opts.issuedRole as Role)
    : inferred;
  return roleAtLeast(owner, declared) ? declared : owner;
}

/** Returns true if the user has one of the specified roles (exact match) */
export function hasAnyRole(userRole: string | undefined, ...roles: Role[]): boolean {
  return roles.includes((userRole ?? "viewer") as Role);
}

/**
 * The role this request may actually act with, INDEPENDENT OF MIDDLEWARE ORDER.
 *
 * An MSSP grant is view/triage only, so `enforceTenantIsolation` clamps a
 * switched request's role to at most analyst (server/security.ts). But that
 * clamp is a middleware, and a role guard registered BEFORE it has already
 * decided by the time it runs — `requireAdmin, enforceTenantIsolation` admits
 * the caller as their HOME admin and only then narrows the tenant to the
 * customer's. Measured on `GET /api/backups`: admitted_as_home_admin=true,
 * role_after_isolation=analyst, request continued. That ordering appears on
 * ~250 route registrations across 16 modules, so reordering them one by one
 * would leave the property depending on a convention nothing enforces.
 *
 * This derives the answer from the REQUEST rather than from what has run so
 * far: if a tenant switch is being asked for, the effective role is at most
 * analyst, whether or not the clamp has happened yet. Order stops mattering.
 *
 * The one switch that keeps the caller's role is into a tenant BELOW their home
 * tenant in the tenant hierarchy, through links that all allow 'manage'
 * (shared/tenantHierarchy.ts). That answer also comes from the request — the
 * selected tenant and the caller's home — and from a per-worker snapshot of
 * the links that is invalidated fleet-wide on every change; when the snapshot
 * is missing the answer is analyst, as for any other switch.
 *
 * The switch conditions mirror server/security.ts exactly — same header, same
 * "all"/"*" handling, same api_key exemption — because two places deciding what
 * "switched" means is how they drift apart.
 */
export function effectiveRoleFor(req: Request): Role {
  const user = (req as any).user as { role?: string; tenantId?: string } | undefined;
  const rawRole = user?.role;
  const role = ((rawRole && ROLE_ORDER.includes(rawRole as Role) ? rawRole : "viewer") as Role);

  // superadmin is cross-tenant by definition and never reaches the clamp in
  // enforceTenantIsolation either.
  if (role === "superadmin") return role;
  // Nothing above analyst to give up.
  if (!roleAtLeast(role, "content_developer")) return role;

  const sel = String((req.headers as any)?.["x-selected-tenant"] ?? "");
  if (!sel) return role;
  // "all"/"*" is a superadmin-only view; for anyone else it is not a grant
  // switch and security.ts rejects it separately.
  if (sel === "all" || sel === "*") return role;
  // An API key is confined to its own tenant and cannot switch, so a header on
  // one is not a switch — matching security.ts, which skips the branch too.
  if ((req as any).authMethod === "api_key") return role;

  // homeTenantId is set by the isolation middleware; before it runs, the user
  // object still carries the home tenant. Reading both makes this correct on
  // either side of that middleware. If neither is known, treat it as a switch:
  // the unknown case fails closed.
  const home = (req as any).homeTenantId ?? user?.tenantId;
  if (home && sel === home) return role;

  // A tenant BELOW the caller's home in the tenant hierarchy, reached through
  // links that all allow 'manage': the caller keeps their own role there. Any
  // 'triage' link on the path, a tenant that is not below home (a parent, a
  // sibling, an unrelated tenant), and an answer this worker does not have yet
  // all fall through to analyst — the same clamp as a tenant grant.
  //
  // Same order-independence as above. After isolation, its recorded decision
  // for THIS selection is the answer, so a guard after it agrees with the
  // middleware even if a hierarchy change lands mid-request; before isolation,
  // the worker's fresh snapshot is (primeTenantHierarchy loads it ahead of the
  // route, and an invalidated or cold one is no answer at all).
  const decided = (req as any).tenantAccess as { tenantId?: string; access?: string } | undefined;
  if (decided && decided.tenantId === sel) return decided.access === "manage" ? role : "analyst";
  if (home && peekHierarchyAccess(home, sel) === "manage") return role;

  return "analyst";
}

/**
 * Express middleware factory.
 * Passes if the authenticated user's EFFECTIVE role is in the allowed list.
 * Always allows superadmin.
 */
export function requireRole(...allowedRoles: Role[]) {
  return (req: Request, res: Response, next: NextFunction) => {
    // The effective role, not the stored one: a guard registered before
    // enforceTenantIsolation would otherwise authorize the caller's HOME role
    // against the CUSTOMER tenant the handler goes on to read (V88-001).
    const role = effectiveRoleFor(req);

    // What this route demanded, recorded for the one decision that is made
    // AFTER the guard: a request in the aggregated tenant view (phase 3,
    // server/tenantScope.ts) is admitted here with the caller's HOME role and
    // only learns which tenant's row it is acting on inside the handler. If
    // that row's link says 'triage', the handler re-checks the clamped role
    // against this list before the request binds to that tenant.
    ((req as any).routeRoles ??= [] as Role[][]).push(allowedRoles);

    // superadmin bypasses all role checks
    if (role === "superadmin") return next();

    if (allowedRoles.includes(role)) return next();

    return res.status(403).json({
      message: `Access denied. Required role: ${allowedRoles.join(" or ")}. Your role: ${role}.`,
    });
  };
}

/** Shorthand: admin or superadmin only */
export const requireAdmin = requireRole("admin", "superadmin");

/**
 * Shorthand: superadmin only. For platform telemetry that exposes host or
 * infrastructure detail beyond what a tenant administrator needs
 * (`/api/performance/system`). Exists so that policy is expressed with the same
 * middleware as every other route rather than a hand-rolled role comparison —
 * an inline `["superadmin"].includes(role)` is correct but invisible to any
 * audit of middleware chains, which is how v81/v82's routes went unnoticed.
 *
 * On anything but a read (GET/HEAD/OPTIONS) it also refuses an API key, with
 * 403 interactive_session_required: a superadmin-only WRITE acts on the whole
 * deployment, and that takes a signed-in operator, not a bearer key
 * (server/middleware/interactiveSession.ts, requirePlatformSession). Reads stay
 * key-reachable for monitoring. Use this, never requireRole("superadmin"), so
 * the refusal cannot be skipped by spelling the guard differently.
 */
const superAdminRole = requireRole("superadmin");
const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
export function requireSuperAdmin(req: Request, res: Response, next: NextFunction) {
  return superAdminRole(req, res, (err?: any) => {
    if (err) return next(err);
    if (SAFE_METHODS.has(String(req.method).toUpperCase())) return next();
    return requirePlatformSession(req, res, next);
  });
}

/** Shorthand: content_developer, admin, or superadmin */
export const requireContentDev = requireRole("content_developer", "admin", "superadmin");

/** Shorthand: analyst or higher — write-capable users, blocks viewer */
export const requireAnalyst = requireRole("analyst", "content_developer", "admin", "superadmin");

/** Shorthand: any authenticated user including viewer (clarity alias) */
export const requireAuthenticatedAny = requireRole("viewer", "analyst", "content_developer", "admin", "superadmin");

// ─────────────────────────────────────────────────────────────────────────────
// Fine-grained, permission-string RBAC (roles.permissions jsonb)
//
// The 5-level hierarchy above is coarse: it can't say "this custom role may edit
// playbooks but not users". The `roles` table already stores a `permissions`
// string array per role per tenant ("logs:read", "rules:*", "users:*"), but
// nothing enforced it. requirePermission() closes that: it resolves the caller's
// role → its permission set (DB-backed, tenant-scoped, briefly cached) and admits
// the request only if the set grants the required "resource:action".
//
// Backwards-compatible by construction: when a role has no row in the DB (an
// install still running purely on the hierarchy), it falls back to the built-in
// permission set for that role name — so a route converted to requirePermission
// keeps admitting exactly the roles it did before.
// ─────────────────────────────────────────────────────────────────────────────

import { db } from "./db";
import { roles as rolesTable } from "@shared/schema";
import { and, eq, isNull, or } from "drizzle-orm";
import { createChildLogger } from "./logger";

const log = createChildLogger("rbac");

/**
 * Built-in permission sets, used as the fallback when a role name has NO DB ROW.
 *
 * These do NOT mirror seedDefaultRoles.defaultRolesFor, despite what this
 * comment claimed for as long as the file has existed. `backups:*` and `agents:*`
 * appear here and in NEITHER seeder (seedDefaultRoles.ts, fullIntegrationSeeder.ts).
 * That divergence is what made the fail-open below reachable on a stock install
 * with no role customization at all: an admin whose persisted row grants thirteen
 * families gained fifteen the moment the role table could not be read.
 *
 * They are deliberately NOT reconciled by widening the seeders — that would
 * ratify the expansion. The fallback is now reachable only for an affirmatively
 * established absence of a row (see resolvePermissions).
 *
 * content_developer and superadmin are never seeded as rows and are defined here
 * so the hierarchy roles all resolve. superadmin is "*" — short-circuited before
 * any lookup.
 */
const BUILTIN_PERMISSIONS: Record<string, string[]> = {
  superadmin: ["*"],
  admin: [
    "users:*", "tenants:*", "roles:*", "settings:*", "logs:*", "alerts:*",
    "offenses:*", "iocs:*", "rules:*", "playbooks:*", "reports:*",
    "integrations:*", "ai:*", "backups:*", "agents:*",
  ],
  content_developer: [
    "logs:read", "logs:search", "alerts:*", "offenses:*", "iocs:*",
    "rules:*", "playbooks:*", "reports:read", "reports:create", "ai:use",
  ],
  analyst: [
    "logs:read", "logs:search", "alerts:*", "offenses:*", "iocs:*",
    "rules:read", "rules:create", "playbooks:read", "playbooks:execute",
    "reports:read", "reports:create", "ai:use",
  ],
  viewer: ["logs:read", "alerts:read", "offenses:read", "iocs:read", "reports:read"],
};

// Short-TTL cache of (tenantId|roleName) → permission set, so a hot route doesn't
// hit the DB per request. 30s is well under how often role permissions change.
const PERM_CACHE_TTL_MS = 30_000;
const permCache = new Map<string, { res: PermissionResolution; expires: number }>();

/**
 * The outcome of resolving a role to a permission set. Three states, because
 * there are three conditions and they need three answers:
 *
 *   resolved     a row exists and its `permissions` array governs
 *   builtin      the query SUCCEEDED and found no row — the documented
 *                backward-compatibility contract, so the built-in set applies
 *   unavailable  the query THREW — we do not know what this role may do
 *
 * The previous contract was a bare `string[]`, and all three conditions
 * collapsed onto one `perms === undefined` check. The catch was empty and the
 * comment defended it as "fail-safe, not fail-open: the built-in set is the same
 * privilege the hierarchy would have granted". Two things were wrong with that.
 * The built-in set is NOT the same privilege as the persisted row — it carries
 * `backups:*` and `agents:*` that neither seeder grants — so a role-table error
 * WIDENED an admin on a stock install. And the boundary that failed is not the
 * hierarchy, it is the persisted role definition layered on top of it.
 *
 * This is the same defect, and the same fix, as server/aiAclState.ts: an
 * unanswered authorization question denies. It is a state rather than a thrown
 * error for the same reason given there — a caller cannot accidentally route a
 * state into an error path that resumes.
 */
type PermissionResolution =
  | { status: "resolved"; perms: string[] }
  | { status: "builtin"; perms: string[] }
  | { status: "unavailable"; reason: string };

async function resolvePermissions(roleName: string, tenantId: string | null | undefined): Promise<PermissionResolution> {
  const key = `${tenantId ?? "-"}|${roleName}`;
  const hit = permCache.get(key);
  const now = Date.now();
  if (hit && hit.expires > now) return hit.res;

  let res: PermissionResolution;
  try {
    // Prefer the tenant's own role row; fall back to a global (tenantId NULL) row.
    // The tenant predicate is applied in BOTH branches: without one, a null
    // tenantId selected `rows[0]` from every tenant's row of that name, so a
    // global lookup could be governed by an unrelated tenant's customisation.
    const rows = await db.select().from(rolesTable).where(
      tenantId
        ? and(eq(rolesTable.name, roleName), or(eq(rolesTable.tenantId, tenantId), isNull(rolesTable.tenantId)))
        : and(eq(rolesTable.name, roleName), isNull(rolesTable.tenantId)),
    );
    // Tenant-specific row wins over the global one.
    const chosen = rows.find((r: any) => r.tenantId === tenantId) ?? rows[0];
    res = chosen && Array.isArray((chosen as any).permissions)
      ? { status: "resolved", perms: (chosen as any).permissions as string[] }
      // Query succeeded, no usable row: the backward-compatibility path.
      : { status: "builtin", perms: BUILTIN_PERMISSIONS[roleName] ?? BUILTIN_PERMISSIONS.viewer };
  } catch (e: any) {
    // error, not silence: this DENIES the request, so it must be visible as a
    // condition rather than swallowed by an empty catch block.
    const reason = e?.message ?? String(e);
    log.error(`role lookup failed for "${roleName}" (tenant ${tenantId ?? "-"}) — denying (fail closed): ${reason}`);
    return { status: "unavailable", reason };
  }

  // Only a determined answer is cached. Caching "unavailable" would convert a
  // momentary blip into a fixed window of denials; caching the old fabricated
  // built-in set converted it into a 30-second window of ELEVATED privilege
  // across subsequent healthy requests, which is how one transient error became
  // a lasting one.
  permCache.set(key, { res, expires: now + PERM_CACHE_TTL_MS });
  return res;
}

/** Clear the permission cache (call after a role's permissions are edited). */
export function invalidatePermissionCache(): void {
  permCache.clear();
}

/**
 * Does `perms` grant `required` ("resource:action")? Matches exact,
 * "resource:*" (all actions on a resource), "*" / "*:*" (everything).
 */
export function permissionSetGrants(perms: string[], required: string): boolean {
  if (!Array.isArray(perms)) return false;
  const [resource] = required.split(":");
  return perms.some((p) => p === "*" || p === "*:*" || p === required || p === `${resource}:*`);
}

/**
 * The permission decision for a user: granted, denied, or undeterminable.
 *
 * `userHasPermission` returns a plain boolean and therefore cannot say "we could
 * not find out" — which is exactly the distinction that was missing. It is kept
 * (many callers only need a boolean) and now denies on `unavailable`; callers
 * that must tell an outage from a misconfiguration use this instead.
 */
export type PermissionDecision = "granted" | "denied" | "unavailable";

export async function userPermissionDecision(
  user: { role?: string; tenantId?: string | null } | undefined,
  required: string,
): Promise<PermissionDecision> {
  // Use the role name AS-IS — including a tenant's CUSTOM role name — so its DB
  // permission set governs. Only truly-missing roles default to viewer.
  const role = user?.role || "viewer";
  if (role === "superadmin") return "granted";
  const res = await resolvePermissions(role, user?.tenantId ?? null);
  if (res.status === "unavailable") return "unavailable";
  return permissionSetGrants(res.perms, required) ? "granted" : "denied";
}

/**
 * True if the authenticated user's role grants `required`. superadmin always.
 * An unreadable role table is NOT a grant — it returns false here.
 */
export async function userHasPermission(
  user: { role?: string; tenantId?: string | null } | undefined,
  required: string,
): Promise<boolean> {
  return (await userPermissionDecision(user, required)) === "granted";
}

/**
 * For a request in the aggregated tenant view: the decision for EVERY permission
 * the route's guards recorded, per tenant of the set (home excluded — the guard
 * itself decided that one), under the role the aggregation link gives there and
 * that tenant's own role policy. Read by bindRequestToRowTenant (tenantScope.ts).
 * "unavailable" is kept distinct so the binding answers 503, not 403.
 */
export async function primeAggregatePermissionDecisions(req: Request, scope: TenantSetScope): Promise<void> {
  const perms = ([] as string[]).concat(...(((req as any).routePermissions ?? []) as string[][]));
  const out: Record<string, { role: string; decision: PermissionDecision }> = {};
  for (const tenantId of scope.tenantIds) {
    if (tenantId === scope.home) continue;
    const role = roleUnderAggregationLink(req, tenantId);
    let decision: PermissionDecision = "granted";
    for (const perm of perms) {
      const d = await userPermissionDecision({ role, tenantId }, perm);
      if (d !== "granted") { decision = d; break; }
    }
    out[tenantId] = { role, decision };
  }
  (req as any).aggregatePermissionDecisions = out;
}

/**
 * Express middleware factory: admit the request only if the caller's role grants
 * EVERY listed permission ("resource:action"). superadmin bypasses. Use for
 * routes where the coarse hierarchy is too blunt.
 *
 *   app.post('/api/rules', isAuthenticated, requirePermission('rules:create'), handler)
 */
export function requirePermission(...required: string[]) {
  return async (req: Request, res: Response, next: NextFunction) => {
    // Recorded like requireRole's routeRoles (AC-01): a request in the
    // aggregated tenant view is admitted here with the HOME tenant's policy and
    // only learns which tenant's row it acts on inside the handler.
    // bindRequestToRowTenant re-checks these permissions in that row's tenant.
    ((req as any).routePermissions ??= [] as string[][]).push(required);
    // The EFFECTIVE role against the SELECTED tenant, not the stored home
    // role/tenant: a home admin with a view-only grant on tenant B sending
    // X-Selected-Tenant: B was authorised as admin-of-A and then wrote into B
    // (V88-001, which requireRole fixed and this guard did not).
    const stored = (req as any).user as { role?: string; tenantId?: string | null } | undefined;
    const sel = String((req.headers as any)?.["x-selected-tenant"] ?? "");
    const tenantForPerms = (req as any).tenantId
      ?? (sel && sel !== "all" && sel !== "*" && (req as any).authMethod !== "api_key" ? sel : undefined)
      ?? stored?.tenantId ?? null;
    const user = stored ? { role: effectiveRoleFor(req), tenantId: tenantForPerms } : undefined;
    try {
      for (const perm of required) {
        const decision = await userPermissionDecision(user, perm);
        // 503, not 403: the caller may well hold this permission — we could not
        // read the role table to find out. Answering 403 would tell an operator
        // their role is misconfigured during what is actually an outage, and
        // send them to fix the wrong thing.
        if (decision === "unavailable") {
          return res.status(503).json({
            error: "permission_state_unavailable",
            message: "Authorization state is temporarily unavailable. This request was denied because permission could not be established, not because it was refused.",
          });
        }
        if (decision === "denied") {
          const role = user?.role ?? "viewer";
          return res.status(403).json({
            message: `Access denied. Required permission: ${required.join(" + ")}. Your role (${role}) is missing '${perm}'.`,
          });
        }
      }
      // Aggregated view: decide the same permissions for every other tenant of
      // the set NOW (async), with the role the links give there and that
      // tenant's own role policy, so the synchronous row binding can refuse
      // before any side effect (AC-01).
      const scope = tenantScopeOf(req);
      if (scope && user?.role !== "superadmin") await primeAggregatePermissionDecisions(req, scope);
      return next();
    } catch (err: any) {
      // On an unexpected error, fail CLOSED — deny rather than admit. This used
      // to be unreachable for the case it was written for: resolvePermissions
      // swallowed every DB error itself, so a role-table outage never propagated
      // here and the "fail CLOSED" guarantee was written down but not delivered.
      return res.status(403).json({ message: "Access denied (permission check failed)." });
    }
  };
}
