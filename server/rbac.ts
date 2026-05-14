/**
 * Role-Based Access Control middleware and helpers.
 *
 * Roles (lowest → highest privilege):
 *   analyst           — read + investigate + triage; cannot modify detection content or system config
 *   content_developer — analyst + create/edit correlation rules, playbooks, MITRE mappings, IOC feeds
 *   admin             — content_developer + user management, system config, storage, billing
 *   superadmin        — admin + cross-tenant operations
 *
 * Usage:
 *   app.post('/api/rules', isAuthenticated, requireRole('admin','content_developer'), handler)
 *   app.delete('/api/users/:id', isAuthenticated, requireAdmin, handler)
 */

import type { Request, Response, NextFunction } from "express";

export type Role = "analyst" | "content_developer" | "admin" | "superadmin";

/** Ordered privilege levels — higher index = more privilege */
const ROLE_ORDER: Role[] = ["analyst", "content_developer", "admin", "superadmin"];

/** Returns true if `userRole` meets or exceeds `minimumRole` */
export function roleAtLeast(userRole: string | undefined, minimumRole: Role): boolean {
  const userIdx = ROLE_ORDER.indexOf((userRole ?? "analyst") as Role);
  const minIdx = ROLE_ORDER.indexOf(minimumRole);
  return userIdx >= minIdx;
}

/** Returns true if the user has one of the specified roles (exact match) */
export function hasAnyRole(userRole: string | undefined, ...roles: Role[]): boolean {
  return roles.includes((userRole ?? "analyst") as Role);
}

/**
 * Express middleware factory.
 * Passes if the authenticated user's role is in the allowed list.
 * Always allows superadmin.
 */
export function requireRole(...allowedRoles: Role[]) {
  return (req: Request, res: Response, next: NextFunction) => {
    const user = (req as any).user as { role?: string } | undefined;
    const role = (user?.role ?? "analyst") as Role;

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

/** Shorthand: any authenticated user (all roles allowed) — clarity alias */
export const requireAnalyst = requireRole("analyst", "content_developer", "admin", "superadmin");
