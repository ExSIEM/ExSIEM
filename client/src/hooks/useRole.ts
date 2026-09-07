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
  const idx = ROLE_ORDER.indexOf((role ?? "viewer") as Role);
  // Unknown roles fall back to VIEWER, the same fail-closed default the
  // server's roleAtLeast/effectiveRoleFor apply. Falling back to analyst here
  // showed write controls that the server then refused with 403.
  return idx < 0 ? ROLE_ORDER.indexOf("viewer") : idx;
}

export function useRole() {
  const { user } = useAuth();
  // effectiveRole is what /api/auth/user says this REQUEST context may act as:
  // the stored role clamped to analyst when the user has switched into a
  // granted tenant. Prefer it so the sidebar and every RoleGuard agree with
  // what the server will actually allow.
  const u = user as { role?: string; effectiveRole?: string } | undefined;
  const rawRole = u?.effectiveRole ?? u?.role ?? "viewer";
  const role = (ROLE_ORDER.includes(rawRole as Role) ? rawRole : "viewer") as Role;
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
    }[role] ?? "Viewer (Read-only)",
  };
}
