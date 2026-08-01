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

export type Role = "viewer" | "analyst" | "content_developer" | "admin" | "superadmin";

/** Ordered privilege levels — higher index = more privilege */
const ROLE_ORDER: Role[] = ["viewer", "analyst", "content_developer", "admin", "superadmin"];

/** Returns true if `userRole` meets or exceeds `minimumRole` */
export function roleAtLeast(userRole: string | null | undefined, minimumRole: Role): boolean {
  // Default unknown/undefined roles to viewer (fail-safe: minimal privilege)
  const userIdx = ROLE_ORDER.indexOf((userRole ?? "viewer") as Role);
  const minIdx = ROLE_ORDER.indexOf(minimumRole);
  return userIdx >= 0 && minIdx >= 0 && userIdx >= minIdx;
}

/** Returns true if the user has one of the specified roles (exact match) */
export function hasAnyRole(userRole: string | undefined, ...roles: Role[]): boolean {
  return roles.includes((userRole ?? "viewer") as Role);
}

/**
 * Express middleware factory.
 * Passes if the authenticated user's role is in the allowed list.
 * Always allows superadmin.
 */
export function requireRole(...allowedRoles: Role[]) {
  return (req: Request, res: Response, next: NextFunction) => {
    const user = (req as any).user as { role?: string } | undefined;
    const rawRole = user?.role;
    // Default missing/unknown roles to viewer (fail-safe: minimal privilege)
    const role = ((rawRole && ROLE_ORDER.includes(rawRole as Role) ? rawRole : "viewer") as Role);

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

/**
 * Built-in permission sets, used as the fallback when a role name has no DB row.
 * admin/analyst/viewer mirror seedDefaultRoles.defaultRolesFor; content_developer
 * and superadmin (never seeded as rows) are defined here so the hierarchy roles
 * all resolve. superadmin is "*" — it is also short-circuited before any lookup.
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
const permCache = new Map<string, { perms: string[]; expires: number }>();

async function resolvePermissions(roleName: string, tenantId: string | null | undefined): Promise<string[]> {
  const key = `${tenantId ?? "-"}|${roleName}`;
  const hit = permCache.get(key);
  const now = Date.now();
  if (hit && hit.expires > now) return hit.perms;

  let perms: string[] | undefined;
  try {
    // Prefer the tenant's own role row; fall back to a global (tenantId NULL) row.
    const rows = await db.select().from(rolesTable).where(
      tenantId
        ? and(eq(rolesTable.name, roleName), or(eq(rolesTable.tenantId, tenantId), isNull(rolesTable.tenantId)))
        : eq(rolesTable.name, roleName),
    );
    // Tenant-specific row wins over the global one.
    const chosen = rows.find((r: any) => r.tenantId === tenantId) ?? rows[0];
    if (chosen && Array.isArray((chosen as any).permissions)) {
      perms = (chosen as any).permissions as string[];
    }
  } catch {
    // DB unreachable — fall through to the built-in set (fail-safe, not fail-open:
    // the built-in set is the same privilege the hierarchy would have granted).
  }
  if (!perms) perms = BUILTIN_PERMISSIONS[roleName] ?? BUILTIN_PERMISSIONS.viewer;

  permCache.set(key, { perms, expires: now + PERM_CACHE_TTL_MS });
  return perms;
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

/** True if the authenticated user's role grants `required`. superadmin always. */
export async function userHasPermission(
  user: { role?: string; tenantId?: string | null } | undefined,
  required: string,
): Promise<boolean> {
  // Use the role name AS-IS — including a tenant's CUSTOM role name — so its DB
  // permission set governs. Only truly-missing roles default to viewer.
  const role = user?.role || "viewer";
  if (role === "superadmin") return true;
  const perms = await resolvePermissions(role, user?.tenantId ?? null);
  return permissionSetGrants(perms, required);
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
    const user = (req as any).user as { role?: string; tenantId?: string | null } | undefined;
    try {
      for (const perm of required) {
        if (!(await userHasPermission(user, perm))) {
          const role = user?.role ?? "viewer";
          return res.status(403).json({
            message: `Access denied. Required permission: ${required.join(" + ")}. Your role (${role}) is missing '${perm}'.`,
          });
        }
      }
      return next();
    } catch (err: any) {
      // On an unexpected error, fail CLOSED — deny rather than admit.
      return res.status(403).json({ message: "Access denied (permission check failed)." });
    }
  };
}
