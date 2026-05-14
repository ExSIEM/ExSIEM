/**
 * Role-based access helpers for the ExSIEM frontend.
 *
 * Role hierarchy (lowest → highest):
 *   analyst          — read, investigate, triage
 *   content_developer — analyst + create/edit detection content (rules, playbooks, IOCs, MITRE)
 *   admin             — content_developer + system config, users, billing, storage
 *   superadmin        — admin + cross-tenant operations
 */
import { useAuth } from "@/hooks/useAuth";

export type Role = "analyst" | "content_developer" | "admin" | "superadmin";

const ROLE_ORDER: Role[] = ["analyst", "content_developer", "admin", "superadmin"];

function roleIndex(role: string | undefined): number {
  return ROLE_ORDER.indexOf((role ?? "analyst") as Role);
}

export function useRole() {
  const { user } = useAuth();
  const rawRole = (user as { role?: string } | undefined)?.role ?? "analyst";
  const role = rawRole as Role;
  const idx = roleIndex(role);

  return {
    role,

    /** True for admin and superadmin */
    isAdmin: idx >= roleIndex("admin"),

    /** True for superadmin only */
    isSuperAdmin: role === "superadmin",

    /** True for content_developer, admin, superadmin */
    isContentDev: idx >= roleIndex("content_developer"),

    /** True for any authenticated user (all roles) */
    isAnalyst: true,

    /**
     * True if the user's role meets or exceeds the given minimum role.
     * Example: canAccess("content_developer") returns false for analysts.
     */
    canAccess: (minimum: Role) => idx >= roleIndex(minimum),

    /**
     * True if the user has exactly one of the specified roles.
     */
    hasRole: (...roles: Role[]) => roles.includes(role),

    /**
     * Human-readable label for the current role.
     */
    roleLabel: {
      analyst:           "Analyst",
      content_developer: "Content Developer",
      admin:             "Administrator",
      superadmin:        "Super Admin",
    }[role] ?? "Analyst",
  };
}
