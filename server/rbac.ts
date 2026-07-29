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
