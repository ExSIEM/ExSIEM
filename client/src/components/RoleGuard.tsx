/**
 * RoleGuard — renders children only when the user meets the minimum role.
 * On failure, renders a styled access-denied message (or redirects if `redirect` is set).
 *
 * Usage:
 *   <RoleGuard minimum="admin">
 *     <AdminPage />
 *   </RoleGuard>
 *
 *   <RoleGuard minimum="content_developer" fallback={null}>
 *     <CreateRuleButton />
 *   </RoleGuard>
 *
 * #StumpIndustriesLLC;)
 */
import { useRole, type Role } from "@/hooks/useRole";
import { useLocation } from "wouter";
import { Shield, Lock } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Link } from "wouter";

interface RoleGuardProps {
  /** Minimum role required */
  minimum: Role;
  children: React.ReactNode;
  /**
   * What to render when access is denied.
   *   "page"    — full-page access denied UI (default for page routes)
   *   null      — render nothing (best for hiding buttons/sections)
   *   ReactNode — custom fallback
   */
  fallback?: "page" | null | React.ReactNode;
}

function AccessDeniedPage({ required, actual }: { required: Role; actual: Role }) {
  const [, navigate] = useLocation();

  const labels: Record<Role, string> = {
    viewer:            "Viewer",
    analyst:           "Analyst",
    content_developer: "Content Developer",
    admin:             "Administrator",
    superadmin:        "Super Admin",
  };

  return (
    <div className="flex flex-col items-center justify-center h-full min-h-[60vh] gap-4 p-8">
      <div className="rounded-full bg-red-500/10 p-4 border border-red-500/20">
        <Lock className="h-8 w-8 text-red-400" />
      </div>
      <div className="text-center max-w-sm">
        <h2 className="text-base font-semibold text-slate-200 mb-1">Access Restricted</h2>
        <p className="text-sm text-slate-500 dark:text-slate-400">
          This page requires <span className="text-amber-400 font-medium">{labels[required]}</span> access or higher.
        </p>
        <p className="text-xs text-slate-600 mt-1">
          Your current role: <span className="font-mono text-slate-500 dark:text-slate-400">{labels[actual]}</span>
        </p>
      </div>
      <div className="flex gap-2 mt-2">
        <Button size="sm" variant="outline" onClick={() => navigate("/")}>
          Go home
        </Button>
        <Button size="sm" variant="ghost" onClick={() => window.history.back()}>
          Go back
        </Button>
      </div>
    </div>
  );
}

export function RoleGuard({ minimum, children, fallback = "page" }: RoleGuardProps) {
  const { canAccess, role } = useRole();

  if (canAccess(minimum)) return <>{children}</>;

  if (fallback === "page") return <AccessDeniedPage required={minimum} actual={role} />;
  if (fallback === null) return null;
  return <>{fallback}</>;
}

/** Convenience: admin-only guard */
export function AdminOnly({ children, fallback = null }: { children: React.ReactNode; fallback?: RoleGuardProps["fallback"] }) {
  return <RoleGuard minimum="admin" fallback={fallback}>{children}</RoleGuard>;
}

/** Convenience: content_developer and above */
export function ContentDevOnly({ children, fallback = null }: { children: React.ReactNode; fallback?: RoleGuardProps["fallback"] }) {
  return <RoleGuard minimum="content_developer" fallback={fallback}>{children}</RoleGuard>;
}
