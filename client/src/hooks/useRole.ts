/**
 * Role-based access helpers for the ExSIEM frontend.
 *
 * Role hierarchy (lowest → highest):
 *   viewer            — read-only, sees pages but can't mutate
 *   analyst           — read, investigate, triage
 *   content_developer — analyst + create/edit detection content (rules, playbooks, IOCs, MITRE)
 *   admin             — content_developer + system config, users, billing, storage
 *   superadmin        — admin + cross-tenant operations
 *
 * #StumpIndustriesLLC;)
 */
import { useAuth } from "@/hooks/useAuth";

export type Role = "viewer" | "analyst" | "content_developer" | "admin" | "superadmin";

const ROLE_ORDER: Role[] = ["viewer", "analyst", "content_developer", "admin", "superadmin"];

function roleIndex(role: string | undefined): number {
  const idx = ROLE_ORDER.indexOf((role ?? "analyst") as Role);
  // Unknown roles fall back to analyst-level access rather than -1 (which would
  // lock the user out of every page). Server-side enforcement is authoritative.
  return idx < 0 ? ROLE_ORDER.indexOf("analyst") : idx;
}

export function useRole() {
  const { user } = useAuth();
  const rawRole = (user as { role?: string } | undefined)?.role ?? "analyst";
  const role = (ROLE_ORDER.includes(rawRole as Role) ? rawRole : "analyst") as Role;
  const idx = roleIndex(role);

  return {
    role,

    /** True for admin and superadmin */
    isAdmin: idx >= roleIndex("admin"),

    /** True for superadmin only */
    isSuperAdmin: role === "superadmin",

    /** True for content_developer, admin, superadmin */
    isContentDev: idx >= roleIndex("content_developer"),

    /** True for analyst-or-higher (i.e. write-capable users). False for viewer. */
    isAnalyst: idx >= roleIndex("analyst"),

    /** True for viewer only — use to hide mutation controls. */
    isViewer: role === "viewer",

    /** Convenience inverse of isViewer — viewer is the only read-only role. */
    canWrite: idx >= roleIndex("analyst"),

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
      viewer:            "Viewer (Read-only)",
      analyst:           "Analyst",
      content_developer: "Content Developer",
      admin:             "Administrator",
      superadmin:        "Super Admin",
    }[role] ?? "Analyst",
  };
}
